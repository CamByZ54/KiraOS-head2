#include "kira_fast_lpc.h"

#include <string.h>

static kira_lpc_peer_t *find_peer(kira_lpc_broker_t *b, uint32_t port_id) {
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_PEERS; ++i) {
        if (b->peers[i].active && b->peers[i].port_id == port_id) {
            return &b->peers[i];
        }
    }
    return NULL;
}

void kira_lpc_init(kira_lpc_broker_t *b) {
    if (b == NULL) {
        return;
    }
    memset(b, 0, sizeof(*b));
}

kira_lpc_err_t kira_lpc_connect(kira_lpc_broker_t *b,
                                uint32_t port_id,
                                uint32_t peer_uid,
                                int32_t peer_pid) {
    if (b == NULL || port_id == 0u || peer_pid <= 0) {
        return KIRA_LPC_ERR_INVALID;
    }
    if (find_peer(b, port_id) != NULL) {
        return KIRA_LPC_ERR_INVALID;
    }
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_PEERS; ++i) {
        if (!b->peers[i].active) {
            memset(&b->peers[i], 0, sizeof(b->peers[i]));
            b->peers[i].port_id = port_id;
            b->peers[i].peer_uid = peer_uid;
            b->peers[i].peer_pid = peer_pid;
            b->peers[i].active = true;
            b->active_peers++;
            return KIRA_LPC_OK;
        }
    }
    return KIRA_LPC_ERR_FULL;
}

kira_lpc_err_t kira_lpc_send_inline(kira_lpc_broker_t *b,
                                    uint32_t port_id,
                                    uint32_t caller_uid,
                                    size_t payload_len) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->peer_uid != caller_uid) {
        return KIRA_LPC_ERR_CRED_MISMATCH;
    }
    if (payload_len == 0u || payload_len > KIRA_LPC_INLINE_MAX) {
        return KIRA_LPC_ERR_PAYLOAD_TOO_BIG;
    }
    p->msgs_inline++;
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_send_section(kira_lpc_broker_t *b,
                                     uint32_t port_id,
                                     uint32_t caller_uid,
                                     uint32_t memfd_seals) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->peer_uid != caller_uid) {
        return KIRA_LPC_ERR_CRED_MISMATCH;
    }
    if ((memfd_seals & KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_SEAL_REQUIRED) {
        b->rejected_seal++;
        return KIRA_LPC_ERR_UNSEALED_MEMFD;
    }
    if (p->inflight_fds >= KIRA_LPC_MAX_INFLIGHT_FDS) {
        b->rejected_quota++;
        return KIRA_LPC_ERR_QUOTA_EXCEEDED;
    }
    p->inflight_fds++;
    p->msgs_section++;
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_release_section(kira_lpc_broker_t *b,
                                        uint32_t port_id) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    if (p->inflight_fds > 0u) {
        p->inflight_fds--;
    }
    return KIRA_LPC_OK;
}

kira_lpc_err_t kira_lpc_disconnect_hup(kira_lpc_broker_t *b,
                                       uint32_t port_id) {
    if (b == NULL || port_id == 0u) {
        return KIRA_LPC_ERR_INVALID;
    }
    kira_lpc_peer_t *p = find_peer(b, port_id);
    if (p == NULL) {
        return KIRA_LPC_ERR_NOT_FOUND;
    }
    memset(p, 0, sizeof(*p));
    if (b->active_peers > 0u) {
        b->active_peers--;
    }
    return KIRA_LPC_OK;
}

int kira_fast_lpc_selftest(void) {
    kira_lpc_broker_t b;
    kira_lpc_init(&b);
    if (kira_lpc_connect(&b, 100u, 1000u, 4242) != KIRA_LPC_OK) {
        return -1;
    }
    if (kira_lpc_send_inline(&b, 100u, 9999u, 64u) != KIRA_LPC_ERR_CRED_MISMATCH) {
        return -2;
    }
    if (kira_lpc_send_inline(&b, 100u, 1000u, 512u) != KIRA_LPC_ERR_PAYLOAD_TOO_BIG) {
        return -3;
    }
    if (kira_lpc_send_inline(&b, 100u, 1000u, 128u) != KIRA_LPC_OK) {
        return -4;
    }
    if (kira_lpc_send_section(&b, 100u, 1000u, 0x03u) != KIRA_LPC_ERR_UNSEALED_MEMFD) {
        return -5;
    }
    for (uint32_t i = 0u; i < KIRA_LPC_MAX_INFLIGHT_FDS; ++i) {
        if (kira_lpc_send_section(&b, 100u, 1000u, KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_OK) {
            return -6;
        }
    }
    if (kira_lpc_send_section(&b, 100u, 1000u, KIRA_LPC_SEAL_REQUIRED) != KIRA_LPC_ERR_QUOTA_EXCEEDED) {
        return -7;
    }
    if (kira_lpc_disconnect_hup(&b, 100u) != KIRA_LPC_OK || b.active_peers != 0u) {
        return -8;
    }
    return 0;
}
