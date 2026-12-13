#include "kira_lease_seal.h"
#include "kira_crypto.h"

#include <stddef.h>
#include <string.h>

#define KIRA_DHCP_MIN_LEN     244U
#define KIRA_DHCP_YIADDR_OFF  16U
#define KIRA_DHCP_MAGIC_OFF   236U
#define KIRA_DHCP_OPTS_OFF    240U
#define KIRA_DHCP_MIN_LEASE_S 60U

static uint32_t ls_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static uint32_t ls_be32_to_host(uint32_t be)
{
    uint8_t b[4];
    memcpy(b, &be, sizeof(b));
    return ls_read_be32(b);
}

static uint32_t ls_host_to_be32(uint32_t h)
{
    uint8_t b[4] = {
        (uint8_t)((h >> 24) & 0xFFU), (uint8_t)((h >> 16) & 0xFFU),
        (uint8_t)((h >> 8)  & 0xFFU), (uint8_t)(h & 0xFFU)
    };
    uint32_t be = 0U;
    memcpy(&be, b, sizeof(be));
    return be;
}

static bool ls_valid_capport_uri(const uint8_t *val, size_t olen)
{
    static const char prefix[9] = "https://";
    const size_t prefix_len = 8U;
    if (olen <= prefix_len || olen >= sizeof(((kira_lease_seal_t *)0)->capport_uri))
        return false;
    if (memcmp(val, prefix, prefix_len) != 0)
        return false;
    for (size_t i = 0U; i < olen; ++i) {
        if (val[i] < 0x21U || val[i] >= 0x7FU)
            return false;
    }
    return true;
}

int kira_ls_parse_and_seal(const uint8_t *pkt, size_t len, uint32_t ifindex,
                           uint64_t nonce, const uint8_t boot_key[32],
                           kira_lease_seal_t *out)
{
    if (!pkt || !boot_key || !out || len < KIRA_DHCP_MIN_LEN)
        return -1;
    if (pkt[KIRA_DHCP_MAGIC_OFF] != 99U || pkt[KIRA_DHCP_MAGIC_OFF + 1U] != 130U ||
        pkt[KIRA_DHCP_MAGIC_OFF + 2U] != 83U || pkt[KIRA_DHCP_MAGIC_OFF + 3U] != 99U)
        return -1;

    kira_lease_seal_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.ifindex = ifindex;
    tmp.yiaddr = ls_read_be32(pkt + KIRA_DHCP_YIADDR_OFF);
    tmp.nonce_monotonic = nonce;

    size_t pos = KIRA_DHCP_OPTS_OFF;
    while (pos < len) {
        uint8_t opt = pkt[pos++];
        if (opt == 0U)
            continue;
        if (opt == 255U)
            break;
        if (pos >= len)
            return -1;
        uint8_t olen = pkt[pos++];
        if ((size_t)olen > len - pos)
            return -1;
        const uint8_t *val = pkt + pos;
        pos += (size_t)olen;

        switch (opt) {
        case 1U:
            if (olen == 4U) tmp.mask = ls_read_be32(val);
            break;
        case 3U:
            if (olen >= 4U) tmp.gw = ls_read_be32(val);
            break;
        case 6U:
            if (olen >= 4U) tmp.dns[0] = ls_read_be32(val);
            if (olen >= 8U) tmp.dns[1] = ls_read_be32(val + 4U);
            break;
        case 51U:
            if (olen == 4U) {
                uint32_t lease = ls_read_be32(val);
                tmp.lease_s = (lease < KIRA_DHCP_MIN_LEASE_S) ? KIRA_DHCP_MIN_LEASE_S : lease;
            }
            break;
        case 108U:
            if (olen == 4U) {
                tmp.v6only_wait_s = ls_read_be32(val);
                tmp.flags |= KIRA_LS_FLAG_V6ONLY;
            }
            break;
        case 114U:
            if (ls_valid_capport_uri(val, (size_t)olen)) {
                memcpy(tmp.capport_uri, val, (size_t)olen);
                tmp.capport_uri[olen] = '\0';
                tmp.flags |= KIRA_LS_FLAG_CAPPORT;
            }
            break;
        case 121U:
        case 249U:
            tmp.flags |= KIRA_LS_FLAG_DROPPED_121;
            break;
        case 252U:
            tmp.flags |= KIRA_LS_FLAG_DROPPED_252;
            break;
        default:
            break;
        }
    }

    if (tmp.lease_s < KIRA_DHCP_MIN_LEASE_S)
        tmp.lease_s = KIRA_DHCP_MIN_LEASE_S;

    kira_hmac_sha256(boot_key, 32U, (const uint8_t *)&tmp,
                     offsetof(kira_lease_seal_t, hmac_tag), tmp.hmac_tag);
    *out = tmp;
    return 0;
}

bool kira_ls_route_is_forbidden(uint32_t prefix_be, uint8_t prefix_len,
                                uint32_t vpn_net_be, uint8_t vpn_len)
{
    if (prefix_len <= 1U || prefix_len > 32U)
        return true;
    if (vpn_len == 0U)
        return false;
    if (vpn_len > 32U)
        return true;

    uint8_t min_len = (prefix_len < vpn_len) ? prefix_len : vpn_len;
    uint32_t mask = (min_len == 32U) ? 0xFFFFFFFFU : (0xFFFFFFFFU << (32U - min_len));
    return (ls_be32_to_host(prefix_be) & mask) == (ls_be32_to_host(vpn_net_be) & mask);
}

int kira_ls_commit_quarantine(kira_ls_iface_t *iface, const kira_lease_seal_t *seal,
                              const uint8_t boot_key[32])
{
    if (!iface || !seal || !boot_key)
        return -1;
    if (kira_hmac_sha256_verify(boot_key, 32U, (const uint8_t *)seal,
                                offsetof(kira_lease_seal_t, hmac_tag),
                                seal->hmac_tag) != 0)
        return -1;
    if (seal->nonce_monotonic <= iface->last_nonce)
        return -1;
    if (seal->ifindex == 0U || seal->ifindex > UINT32_MAX - KIRA_LS_QUAR_TABLE_BASE)
        return -1;
    if (iface->ifindex != 0U && iface->ifindex != seal->ifindex)
        return -1;

    iface->ifindex = seal->ifindex;
    iface->rt_table = KIRA_LS_QUAR_TABLE_BASE + seal->ifindex;
    iface->fra_prio = KIRA_LS_QUAR_PRIO;
    iface->last_nonce = seal->nonce_monotonic;
    iface->active_seal = *seal;

    if ((seal->flags & KIRA_LS_FLAG_V6ONLY) != 0U)
        iface->state = KLS_V6ONLY;
    else if ((seal->flags & KIRA_LS_FLAG_CAPPORT) != 0U)
        iface->state = KLS_CAPTIVE;
    else
        iface->state = KLS_QUARANTINE;
    return 0;
}

int kira_ls_promote_atomic(kira_ls_iface_t *iface, bool gw_reachable, bool portal_cleared)
{
    if (!iface || !gw_reachable)
        return -1;
    switch (iface->state) {
    case KLS_V6ONLY:
        return -1;
    case KLS_CAPTIVE:
        if (!portal_cleared)
            return -1;
        iface->state = KLS_ACTIVE;
        return 0;
    case KLS_QUARANTINE:
    case KLS_ACTIVE:
        iface->state = KLS_ACTIVE;
        return 0;
    default:
        return -1;
    }
}

static size_t ls_build_base_pkt(uint8_t pkt[512], uint32_t yiaddr)
{
    memset(pkt, 0, 512U);
    pkt[KIRA_DHCP_YIADDR_OFF + 0U] = (uint8_t)((yiaddr >> 24) & 0xFFU);
    pkt[KIRA_DHCP_YIADDR_OFF + 1U] = (uint8_t)((yiaddr >> 16) & 0xFFU);
    pkt[KIRA_DHCP_YIADDR_OFF + 2U] = (uint8_t)((yiaddr >> 8)  & 0xFFU);
    pkt[KIRA_DHCP_YIADDR_OFF + 3U] = (uint8_t)(yiaddr & 0xFFU);
    pkt[KIRA_DHCP_MAGIC_OFF + 0U] = 99U;
    pkt[KIRA_DHCP_MAGIC_OFF + 1U] = 130U;
    pkt[KIRA_DHCP_MAGIC_OFF + 2U] = 83U;
    pkt[KIRA_DHCP_MAGIC_OFF + 3U] = 99U;
    return KIRA_DHCP_OPTS_OFF;
}

static size_t ls_append_opt(uint8_t *pkt, size_t pos, uint8_t code,
                            const void *data, uint8_t len)
{
    pkt[pos++] = code;
    pkt[pos++] = len;
    if (len > 0U && data) {
        memcpy(pkt + pos, data, len);
        pos += len;
    }
    return pos;
}

int kira_ls_selftest(void)
{
    const uint8_t key[32] = {
        0x4B, 0x69, 0x72, 0x61, 0x4C, 0x53, 0x53, 0x65,
        0x61, 0x6C, 0x4B, 0x65, 0x79, 0x56, 0x31, 0x21,
        0x10, 0x22, 0x34, 0x46, 0x58, 0x6A, 0x7C, 0x8E,
        0x91, 0xA3, 0xB5, 0xC7, 0xD9, 0xEB, 0xFD, 0x0F
    };
    uint8_t pkt[512];
    kira_lease_seal_t seal, bad_cap, tampered, v6seal;
    kira_ls_iface_t iface;
    memset(&iface, 0, sizeof(iface));

    /* 1. Reject short packet and invalid magic cookie */
    size_t pos = ls_build_base_pkt(pkt, 0xC0A80164U);
    if (kira_ls_parse_and_seal(pkt, 200U, 2U, 1U, key, &seal) == 0) return -1;
    pkt[KIRA_DHCP_MAGIC_OFF] = 0U;
    if (kira_ls_parse_and_seal(pkt, 260U, 2U, 1U, key, &seal) == 0) return -2;

    /* 2. Parse valid captive lease with dropped 121/252 and short lease clamp */
    pos = ls_build_base_pkt(pkt, 0xC0A80164U);
    const uint8_t mask_v[4] = { 255U, 255U, 255U, 0U };
    const uint8_t gw_v[4]   = { 192U, 168U, 1U, 1U };
    const uint8_t dns_v[8]  = { 1U, 1U, 1U, 1U, 9U, 9U, 9U, 9U };
    const uint8_t lse_v[4]  = { 0U, 0U, 0U, 15U };
    const uint8_t r121[5]   = { 1U, 0U, 192U, 168U, 1U };
    const char *uri  = "https://portal.kira.test/cap";
    const char *wpad = "http://evil.test/wpad.dat";

    pos = ls_append_opt(pkt, pos, 1U, mask_v, 4U);
    pos = ls_append_opt(pkt, pos, 3U, gw_v, 4U);
    pos = ls_append_opt(pkt, pos, 6U, dns_v, 8U);
    pos = ls_append_opt(pkt, pos, 51U, lse_v, 4U);
    pos = ls_append_opt(pkt, pos, 114U, uri, (uint8_t)strlen(uri));
    pos = ls_append_opt(pkt, pos, 121U, r121, 5U);
    pos = ls_append_opt(pkt, pos, 252U, wpad, (uint8_t)strlen(wpad));
    pkt[pos++] = 255U;

    if (kira_ls_parse_and_seal(pkt, pos, 3U, 10U, key, &seal) != 0) return -3;
    uint8_t want_flags = KIRA_LS_FLAG_CAPPORT | KIRA_LS_FLAG_DROPPED_121 | KIRA_LS_FLAG_DROPPED_252;
    if (seal.yiaddr != 0xC0A80164U || seal.mask != 0xFFFFFF00U || seal.gw != 0xC0A80101U ||
        seal.dns[0] != 0x01010101U || seal.dns[1] != 0x09090909U || seal.lease_s != 60U ||
        strcmp(seal.capport_uri, uri) != 0 || (seal.flags & want_flags) != want_flags)
        return -4;

    /* 3. Reject insecure http:// and control-char Option 114 URIs */
    pos = ls_build_base_pkt(pkt, 0xC0A80165U);
    pos = ls_append_opt(pkt, pos, 114U, "http://portal.kira.test/cap", 27U);
    pos = ls_append_opt(pkt, pos, 114U, "https://portal.kira.test/\n", 26U);
    pkt[pos++] = 255U;
    if (kira_ls_parse_and_seal(pkt, pos, 3U, 11U, key, &bad_cap) != 0 ||
        (bad_cap.flags & KIRA_LS_FLAG_CAPPORT) != 0U || bad_cap.capport_uri[0] != '\0')
        return -5;

    /* 4. Route forbidden checks (TunnelVision /0, /1, VPN overlap) */
    uint32_t vpn = ls_host_to_be32(0x0A080100U);
    if (!kira_ls_route_is_forbidden(ls_host_to_be32(0x00000000U), 0U, vpn, 24U) ||
        !kira_ls_route_is_forbidden(ls_host_to_be32(0x00000000U), 1U, vpn, 24U) ||
        !kira_ls_route_is_forbidden(ls_host_to_be32(0x80000000U), 1U, vpn, 24U) ||
        !kira_ls_route_is_forbidden(ls_host_to_be32(0x0A080000U), 33U, vpn, 24U) ||
        !kira_ls_route_is_forbidden(ls_host_to_be32(0x0A080000U), 16U, vpn, 24U) ||
        !kira_ls_route_is_forbidden(ls_host_to_be32(0x0A080180U), 25U, vpn, 24U) ||
        kira_ls_route_is_forbidden(ls_host_to_be32(0xC0A83200U), 24U, vpn, 24U))
        return -6;

    /* 5. Commit quarantine: tamper rejection, valid commit, anti-replay */
    tampered = seal;
    tampered.yiaddr ^= 1U;
    if (kira_ls_commit_quarantine(&iface, &tampered, key) == 0) return -7;
    if (kira_ls_commit_quarantine(&iface, &seal, key) != 0 ||
        iface.rt_table != KIRA_LS_QUAR_TABLE_BASE + 3U ||
        iface.fra_prio != KIRA_LS_QUAR_PRIO || iface.state != KLS_CAPTIVE)
        return -8;
    if (kira_ls_commit_quarantine(&iface, &seal, key) == 0) return -9;

    /* 6. Atomic promotion gating for captive and v6-only leases */
    if (kira_ls_promote_atomic(&iface, true, false) == 0 ||
        kira_ls_promote_atomic(&iface, false, true) == 0 ||
        kira_ls_promote_atomic(&iface, true, true) != 0 || iface.state != KLS_ACTIVE)
        return -10;

    pos = ls_build_base_pkt(pkt, 0xC0A80166U);
    const uint8_t v6w[4] = { 0U, 0U, 0x07U, 0x08U };
    pos = ls_append_opt(pkt, pos, 108U, v6w, 4U);
    pkt[pos++] = 255U;
    if (kira_ls_parse_and_seal(pkt, pos, 3U, 12U, key, &v6seal) != 0 ||
        (v6seal.flags & KIRA_LS_FLAG_V6ONLY) == 0U || v6seal.v6only_wait_s != 1800U ||
        kira_ls_commit_quarantine(&iface, &v6seal, key) != 0 ||
        iface.state != KLS_V6ONLY || kira_ls_promote_atomic(&iface, true, true) == 0)
        return -11;

    return 0;
}
