#include "kira_lease_seal.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t build_dhcp_pkt(uint8_t *buf, size_t cap,
                             const uint8_t *extra_opts, size_t extra_len) {
    assert(cap >= 300);
    memset(buf, 0, cap);
    buf[0] = 2; /* BOOTREPLY */
    buf[1] = 1; /* Ethernet */
    buf[2] = 6;
    /* yiaddr = 192.168.10.42 */
    buf[16] = 192; buf[17] = 168; buf[18] = 10; buf[19] = 42;
    /* Magic cookie */
    buf[236] = 99; buf[237] = 130; buf[238] = 83; buf[239] = 99;
    size_t pos = 240;
    /* Option 1: Subnet Mask 255.255.255.0 */
    buf[pos++] = 1; buf[pos++] = 4;
    buf[pos++] = 255; buf[pos++] = 255; buf[pos++] = 255; buf[pos++] = 0;
    /* Option 3: Router 192.168.10.1 */
    buf[pos++] = 3; buf[pos++] = 4;
    buf[pos++] = 192; buf[pos++] = 168; buf[pos++] = 10; buf[pos++] = 1;
    /* Option 6: DNS 1.1.1.1, 8.8.8.8 */
    buf[pos++] = 6; buf[pos++] = 8;
    buf[pos++] = 1; buf[pos++] = 1; buf[pos++] = 1; buf[pos++] = 1;
    buf[pos++] = 8; buf[pos++] = 8; buf[pos++] = 8; buf[pos++] = 8;
    /* Option 51: Lease Time = 3600s */
    buf[pos++] = 51; buf[pos++] = 4;
    buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0x0E; buf[pos++] = 0x10;
    if (extra_opts && extra_len > 0) {
        assert(pos + extra_len + 1 <= cap);
        memcpy(buf + pos, extra_opts, extra_len);
        pos += extra_len;
    }
    buf[pos++] = 255; /* END */
    return pos;
}

int main(void) {
    uint8_t key[32];
    for (size_t i = 0; i < sizeof(key); ++i) key[i] = (uint8_t)(0xA5U ^ (uint8_t)i);

    /* 1. Valid DHCP ACK + TunnelVision Opt 121 + WPAD Opt 252 -> both dropped */
    uint8_t pkt[512];
    const uint8_t evil_opts[] = {
        121, 5, 1, 0, 192, 168, 10, /* 0.0.0.0/1 rogue route */
        252, 4, 'h', 't', 't', 'p'  /* WPAD */
    };
    size_t len = build_dhcp_pkt(pkt, sizeof(pkt), evil_opts, sizeof(evil_opts));
    kira_lease_seal_t seal;
    assert(kira_ls_parse_and_seal(pkt, len, 3, 1, key, &seal) == 0);
    assert((seal.flags & KIRA_LS_FLAG_DROPPED_121) != 0);
    assert((seal.flags & KIRA_LS_FLAG_DROPPED_252) != 0);

    kira_ls_iface_t iface;
    memset(&iface, 0, sizeof(iface));
    assert(kira_ls_commit_quarantine(&iface, &seal, key) == 0);
    assert(iface.state == KLS_QUARANTINE);
    assert(iface.rt_table == KIRA_LS_QUAR_TABLE_BASE + 3);
    assert(iface.fra_prio == KIRA_LS_QUAR_PRIO);
    assert(iface.fra_prio > KIRA_LS_VPN_MAX_PRIO);

    /* 2. Replay attack rejected */
    assert(kira_ls_commit_quarantine(&iface, &seal, key) != 0);

    /* 3. Tampered HMAC rejected */
    kira_lease_seal_t bad = seal;
    bad.nonce_monotonic = 2;
    bad.hmac_tag[0] ^= 0xFFU;
    assert(kira_ls_commit_quarantine(&iface, &bad, key) != 0);

    /* 4. Truncated / bad cookie rejected */
    assert(kira_ls_parse_and_seal(pkt, 100, 3, 2, key, &seal) != 0);
    pkt[236] ^= 0x01U;
    assert(kira_ls_parse_and_seal(pkt, len, 3, 2, key, &seal) != 0);

    /* 5. Route filter: /1 split-defaults & VPN overlap forbidden (network byte order) */
    uint32_t vpn_be = (10U) | (8U << 8);
    uint32_t overlap_be = (10U) | (8U << 8) | (5U << 16);
    uint32_t safe_be = (192U) | (168U << 8) | (50U << 16);
    assert(kira_ls_route_is_forbidden(0x00000000U, 1, vpn_be, 16));
    assert(kira_ls_route_is_forbidden(0x00000080U, 1, vpn_be, 16));
    assert(kira_ls_route_is_forbidden(overlap_be, 24, vpn_be, 16));
    assert(!kira_ls_route_is_forbidden(safe_be, 24, vpn_be, 16));

    /* 6. RFC 8910 Option 114 HTTPS accepted, HTTP rejected */
    const char *https_uri = "https://portal.example/api";
    uint8_t opt114[64];
    opt114[0] = 114;
    opt114[1] = (uint8_t)strlen(https_uri);
    memcpy(opt114 + 2, https_uri, opt114[1]);
    len = build_dhcp_pkt(pkt, sizeof(pkt), opt114, (size_t)opt114[1] + 2);
    assert(kira_ls_parse_and_seal(pkt, len, 3, 10, key, &seal) == 0);
    assert((seal.flags & KIRA_LS_FLAG_CAPPORT) != 0);
    assert(kira_ls_commit_quarantine(&iface, &seal, key) == 0);
    assert(iface.state == KLS_CAPTIVE);
    assert(kira_ls_promote_atomic(&iface, true, false) != 0);
    assert(kira_ls_promote_atomic(&iface, true, true) == 0);
    assert(iface.state == KLS_ACTIVE);

    const char *http_uri = "http://insecure.example/api";
    opt114[1] = (uint8_t)strlen(http_uri);
    memcpy(opt114 + 2, http_uri, opt114[1]);
    len = build_dhcp_pkt(pkt, sizeof(pkt), opt114, (size_t)opt114[1] + 2);
    assert(kira_ls_parse_and_seal(pkt, len, 3, 11, key, &seal) == 0);
    assert((seal.flags & KIRA_LS_FLAG_CAPPORT) == 0);

    /* 7. RFC 8925 Option 108 V6ONLY_WAIT */
    const uint8_t opt108[] = { 108, 4, 0, 0, 0x07, 0x08 }; /* 1800s */
    len = build_dhcp_pkt(pkt, sizeof(pkt), opt108, sizeof(opt108));
    assert(kira_ls_parse_and_seal(pkt, len, 3, 12, key, &seal) == 0);
    assert((seal.flags & KIRA_LS_FLAG_V6ONLY) != 0);
    assert(kira_ls_commit_quarantine(&iface, &seal, key) == 0);
    assert(iface.state == KLS_V6ONLY);
    assert(kira_ls_promote_atomic(&iface, true, true) != 0);

    /* 8. Selftest */
    assert(kira_ls_selftest() == 0);
    printf("PASS: test_lease_seal (all N57 assertions passed)\n");
    return 0;
}
