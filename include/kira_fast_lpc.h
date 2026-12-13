#ifndef KIRA_FAST_LPC_H
#define KIRA_FAST_LPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N129 Kira-FastLPC: Unified zero-copy section-backed IPC state machine
 * (inline <= 256 B fast-path + sealed-memfd credit-quota large-payload path)
 * bridging NT LPC, Darwin Mach/XPC (N123), and Android Binder (N120).
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_LPC_MAX_PEERS        16u
#define KIRA_LPC_MAX_INFLIGHT_FDS  8u
#define KIRA_LPC_INLINE_MAX      256u
#define KIRA_LPC_SEAL_REQUIRED   0x0Fu /* F_SEAL_SEAL|SHRINK|GROW|WRITE */

typedef enum {
    KIRA_LPC_OK = 0,
    KIRA_LPC_ERR_INVALID = -1,
    KIRA_LPC_ERR_FULL = -2,
    KIRA_LPC_ERR_NOT_FOUND = -3,
    KIRA_LPC_ERR_QUOTA_EXCEEDED = -4,
    KIRA_LPC_ERR_UNSEALED_MEMFD = -5,
    KIRA_LPC_ERR_CRED_MISMATCH = -6,
    KIRA_LPC_ERR_PAYLOAD_TOO_BIG = -7
} kira_lpc_err_t;

typedef struct {
    uint32_t port_id;
    uint32_t peer_uid;
    int32_t  peer_pid;
    uint8_t  inflight_fds;
    uint32_t msgs_inline;
    uint32_t msgs_section;
    bool     active;
} kira_lpc_peer_t;

typedef struct {
    kira_lpc_peer_t peers[KIRA_LPC_MAX_PEERS];
    uint32_t        active_peers;
    uint32_t        rejected_quota;
    uint32_t        rejected_seal;
} kira_lpc_broker_t;

void kira_lpc_init(kira_lpc_broker_t *b);
kira_lpc_err_t kira_lpc_connect(kira_lpc_broker_t *b,
                                uint32_t port_id,
                                uint32_t peer_uid,
                                int32_t peer_pid);
kira_lpc_err_t kira_lpc_send_inline(kira_lpc_broker_t *b,
                                    uint32_t port_id,
                                    uint32_t caller_uid,
                                    size_t payload_len);
kira_lpc_err_t kira_lpc_send_section(kira_lpc_broker_t *b,
                                     uint32_t port_id,
                                     uint32_t caller_uid,
                                     uint32_t memfd_seals);
kira_lpc_err_t kira_lpc_release_section(kira_lpc_broker_t *b,
                                        uint32_t port_id);
kira_lpc_err_t kira_lpc_disconnect_hup(kira_lpc_broker_t *b,
                                       uint32_t port_id);
int kira_fast_lpc_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FAST_LPC_H */
