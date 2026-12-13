#ifndef KIRA_LEASE_SEAL_H
#define KIRA_LEASE_SEAL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_LS_QUAR_TABLE_BASE  1000U
#define KIRA_LS_QUAR_PRIO        600U
#define KIRA_LS_VPN_MAX_PRIO     199U
#define KIRA_LS_FLAG_CAPPORT     (1u << 0)
#define KIRA_LS_FLAG_V6ONLY      (1u << 1)
#define KIRA_LS_FLAG_DROPPED_121 (1u << 2)
#define KIRA_LS_FLAG_DROPPED_252 (1u << 3)

typedef enum {
    KLS_QUARANTINE = 0,
    KLS_CAPTIVE    = 1,
    KLS_V6ONLY     = 2,
    KLS_ACTIVE     = 3
} kira_ls_state_t;

typedef struct {
    uint32_t ifindex;
    uint32_t yiaddr;
    uint32_t mask;
    uint32_t gw;
    uint32_t dns[2];
    uint32_t lease_s;
    uint32_t v6only_wait_s;
    uint64_t nonce_monotonic;
    char     capport_uri[128];
    uint8_t  gw_mac[6];
    uint8_t  flags;
    uint8_t  pad;
    uint8_t  hmac_tag[32];
} kira_lease_seal_t;

typedef struct {
    uint32_t ifindex;
    uint32_t rt_table;
    uint32_t fra_prio;
    uint64_t last_nonce;
    kira_ls_state_t state;
    kira_lease_seal_t active_seal;
} kira_ls_iface_t;

int  kira_ls_parse_and_seal(const uint8_t *pkt, size_t len, uint32_t ifindex,
                            uint64_t nonce, const uint8_t boot_key[32],
                            kira_lease_seal_t *out);
bool kira_ls_route_is_forbidden(uint32_t prefix_be, uint8_t prefix_len,
                                uint32_t vpn_net_be, uint8_t vpn_len);
int  kira_ls_commit_quarantine(kira_ls_iface_t *iface, const kira_lease_seal_t *seal,
                               const uint8_t boot_key[32]);
int  kira_ls_promote_atomic(kira_ls_iface_t *iface, bool gw_reachable, bool portal_cleared);
int  kira_ls_selftest(void);
#endif
