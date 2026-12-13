/*
 * KiraOS v0.1.0-alpha — Unit Tests for Z7 KiraNetIso
 */

#include "kira_net_iso.h"

#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define EXPECT(cond, msg)                                                      \
    do {                                                                       \
        ++g_tests_run;                                                         \
        if (!(cond)) {                                                         \
            ++g_tests_failed;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static uint16_t decode_be16(uint16_t v) {
    uint8_t b[2];
    memcpy(b, &v, sizeof(b));
    return (uint16_t)(((uint16_t)b[0] << 8U) | (uint16_t)b[1]);
}

static void test_parse_manifest_valid_modes(void) {
    kira_net_policy_t pol;
    char err[128];

    /* Empty manifest defaults fail-closed to mode=none, dns=system */
    EXPECT(kira_net_iso_parse_manifest("", &pol, err, sizeof(err)) == 0, "empty manifest ok");
    EXPECT(pol.mode == KIRA_NET_MODE_NONE, "default mode none");
    EXPECT(pol.dns == KIRA_DNS_MODE_SYSTEM, "default dns system");
    EXPECT(pol.flags == 0U, "default flags 0");
    EXPECT(pol.vpn_iface[0] == '\0', "default vpn_iface empty");

    /* vpn-strict + encrypted-only + wg0 with comments and other sections */
    const char *ini_strict =
        "# KiraOS app manifest\n"
        "[package]\n"
        "name = secure-browser\n"
        "mode = ignored-outside-net\n"
        "\n"
        "[net]\n"
        "; strict VPN + encrypted DNS\n"
        "  mode = vpn-strict  \n"
        "  dns = encrypted-only\n"
        "  vpn_iface = wg0\n"
        "[exec]\n"
        "cmd = /bin/browser\n";
    EXPECT(kira_net_iso_parse_manifest(ini_strict, &pol, err, sizeof(err)) == 0, "vpn-strict ok");
    EXPECT(pol.mode == KIRA_NET_MODE_VPN_STRICT, "mode == VPN_STRICT");
    EXPECT(pol.dns == KIRA_DNS_MODE_ENCRYPTED_ONLY, "dns == ENCRYPTED_ONLY");
    EXPECT(pol.flags == (KIRA_NET_FLAG_VPN_STRICT | KIRA_NET_FLAG_DNS_STRICT), "flags bit0|bit1");
    EXPECT(strcmp(pol.vpn_iface, "wg0") == 0, "vpn_iface == wg0");

    /* vpn-lan + system + tailscale0 */
    const char *ini_lan =
        "[net]\r\n"
        "mode = vpn-lan\r\n"
        "dns = system\r\n"
        "vpn_iface = tailscale0\r\n";
    EXPECT(kira_net_iso_parse_manifest(ini_lan, &pol, err, sizeof(err)) == 0, "vpn-lan CRLF ok");
    EXPECT(pol.mode == KIRA_NET_MODE_VPN_LAN, "mode == VPN_LAN");
    EXPECT(pol.dns == KIRA_DNS_MODE_SYSTEM, "dns == SYSTEM");
    EXPECT(pol.flags == (KIRA_NET_FLAG_VPN_STRICT | KIRA_NET_FLAG_ALLOW_LAN), "flags bit0|bit2");
    EXPECT(strcmp(pol.vpn_iface, "tailscale0") == 0, "vpn_iface == tailscale0");

    /* direct + encrypted-only without optional vpn_iface */
    const char *ini_direct =
        "[net]\n"
        "mode = direct\n"
        "dns = encrypted-only\n";
    EXPECT(kira_net_iso_parse_manifest(ini_direct, &pol, err, sizeof(err)) == 0, "direct ok");
    EXPECT(pol.mode == KIRA_NET_MODE_DIRECT, "mode == DIRECT");
    EXPECT(pol.dns == KIRA_DNS_MODE_ENCRYPTED_ONLY, "dns == ENCRYPTED_ONLY");
    EXPECT(pol.flags == KIRA_NET_FLAG_DNS_STRICT, "flags bit1 only");
    EXPECT(pol.vpn_iface[0] == '\0', "optional vpn_iface omitted");

    /* none explicit */
    const char *ini_none = "[net]\nmode = none\ndns = system\n";
    EXPECT(kira_net_iso_parse_manifest(ini_none, &pol, err, sizeof(err)) == 0, "none ok");
    EXPECT(pol.mode == KIRA_NET_MODE_NONE, "mode == NONE");
    EXPECT(pol.flags == 0U, "none flags 0");
}

static void test_parse_manifest_fail_closed(void) {
    kira_net_policy_t pol;
    char err[128];

    /* NULL args */
    EXPECT(kira_net_iso_parse_manifest(NULL, &pol, err, sizeof(err)) == -1, "NULL ini rejected");
    EXPECT(err[0] != '\0', "err populated on NULL ini");
    EXPECT(kira_net_iso_parse_manifest("[net]\nmode=none\n", NULL, err, sizeof(err)) == -1, "NULL out rejected");

    /* Unknown enum values */
    EXPECT(kira_net_iso_parse_manifest("[net]\nmode = vpn-loose\n", &pol, err, sizeof(err)) == -1,
           "unknown mode rejected");
    EXPECT(pol.mode == KIRA_NET_MODE_NONE, "failed parse leaves policy fail-closed NONE");
    EXPECT(kira_net_iso_parse_manifest("[net]\ndns = doh-maybe\n", &pol, err, sizeof(err)) == -1,
           "unknown dns rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nunknown_key = 1\n", &pol, err, sizeof(err)) == -1,
           "unknown key rejected");

    /* Invalid vpn_iface injection attempts & length overflow */
    EXPECT(kira_net_iso_parse_manifest("[net]\nvpn_iface = wg0;drop\n", &pol, err, sizeof(err)) == -1,
           "semicolon in iface rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nvpn_iface = wg0\" }\n", &pol, err, sizeof(err)) == -1,
           "quote/brace in iface rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nvpn_iface = -wg0\n", &pol, err, sizeof(err)) == -1,
           "leading dash in iface rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nvpn_iface = ../eth0\n", &pol, err, sizeof(err)) == -1,
           "slash in iface rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nvpn_iface = abcdefghijklmnop\n", &pol, err, sizeof(err)) == -1,
           "16-char iface (> IFNAMSIZ-1) rejected");

    /* Malformed syntax */
    EXPECT(kira_net_iso_parse_manifest("[net\nmode = direct\n", &pol, err, sizeof(err)) == -1,
           "unclosed section header rejected");
    EXPECT(kira_net_iso_parse_manifest("[]\n", &pol, err, sizeof(err)) == -1,
           "empty section header rejected");
    EXPECT(kira_net_iso_parse_manifest("[net]\nno_equals_sign\n", &pol, err, sizeof(err)) == -1,
           "line without '=' in [net] rejected");
}

static void verify_nft_batch_wire(uint64_t ino, bool add_elem, const char *set_name) {
    uint8_t buf[512];
    size_t len = 0U;

    EXPECT(kira_net_iso_build_nft_batch(ino, add_elem, set_name, buf, sizeof(buf), &len) == 0,
           "build_nft_batch succeeded");
    EXPECT(len > 0U && (len % 4U) == 0U, "batch total length 4-byte aligned");

    /* Message 1: NFNL_MSG_BATCH_BEGIN */
    size_t pos = 0U;
    struct nlmsghdr h1;
    struct nfgenmsg g1;
    memcpy(&h1, buf + pos, sizeof(h1));
    memcpy(&g1, buf + pos + NLMSG_HDRLEN, sizeof(g1));
    EXPECT(h1.nlmsg_type == NFNL_MSG_BATCH_BEGIN, "msg1 is NFNL_MSG_BATCH_BEGIN");
    EXPECT((h1.nlmsg_flags & NLM_F_REQUEST) != 0U, "msg1 has NLM_F_REQUEST");
    EXPECT(g1.nfgen_family == AF_UNSPEC, "msg1 family AF_UNSPEC");
    EXPECT(g1.version == NFNETLINK_V0, "msg1 version NFNETLINK_V0");
    EXPECT(decode_be16(g1.res_id) == NFNL_SUBSYS_NFTABLES, "msg1 res_id == NFNL_SUBSYS_NFTABLES");
    pos += NLMSG_ALIGN(h1.nlmsg_len);

    /* Message 2: NFT_MSG_NEWSETELEM or NFT_MSG_DELSETELEM */
    struct nlmsghdr h2;
    struct nfgenmsg g2;
    memcpy(&h2, buf + pos, sizeof(h2));
    memcpy(&g2, buf + pos + NLMSG_HDRLEN, sizeof(g2));
    uint16_t expected_type = (uint16_t)((NFNL_SUBSYS_NFTABLES << 8U) |
                                        (add_elem ? NFT_MSG_NEWSETELEM : NFT_MSG_DELSETELEM));
    EXPECT(h2.nlmsg_type == expected_type, "msg2 type matches NEWSETELEM/DELSETELEM");
    EXPECT((h2.nlmsg_flags & (NLM_F_REQUEST | NLM_F_ACK)) == (NLM_F_REQUEST | NLM_F_ACK),
           "msg2 has REQUEST|ACK");
    if (add_elem) {
        EXPECT((h2.nlmsg_flags & NLM_F_CREATE) != 0U, "add_elem has NLM_F_CREATE");
    } else {
        EXPECT((h2.nlmsg_flags & NLM_F_CREATE) == 0U, "del_elem omits NLM_F_CREATE");
    }
    EXPECT(g2.nfgen_family == NFPROTO_INET, "msg2 family NFPROTO_INET");

    /* Walk top-level nlattrs inside msg2 */
    size_t apos = pos + NLMSG_LENGTH(sizeof(struct nfgenmsg));
    size_t msg2_end = pos + h2.nlmsg_len;
    bool found_table = false;
    bool found_set = false;
    bool found_ino = false;

    while (apos + sizeof(struct nlattr) <= msg2_end) {
        struct nlattr attr;
        memcpy(&attr, buf + apos, sizeof(attr));
        EXPECT(attr.nla_len >= sizeof(struct nlattr), "attr len >= header");
        const uint8_t *payload = buf + apos + sizeof(struct nlattr);
        size_t plen = (size_t)attr.nla_len - sizeof(struct nlattr);

        if (attr.nla_type == NFTA_SET_ELEM_LIST_TABLE) {
            found_table = (plen == sizeof("kira_net") && memcmp(payload, "kira_net", plen) == 0);
        } else if (attr.nla_type == NFTA_SET_ELEM_LIST_SET) {
            found_set = (plen == strlen(set_name) + 1U && memcmp(payload, set_name, plen) == 0);
        } else if (attr.nla_type == (uint16_t)(NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED)) {
            /* Drill down: LIST_ELEM -> SET_ELEM_KEY -> DATA_VALUE */
            struct nlattr a_elem, a_key, a_val;
            size_t off = 0U;
            memcpy(&a_elem, payload + off, sizeof(a_elem));
            EXPECT(a_elem.nla_type == (uint16_t)(NFTA_LIST_ELEM | NLA_F_NESTED), "nested NFTA_LIST_ELEM");
            off += sizeof(struct nlattr);

            memcpy(&a_key, payload + off, sizeof(a_key));
            EXPECT(a_key.nla_type == (uint16_t)(NFTA_SET_ELEM_KEY | NLA_F_NESTED), "nested NFTA_SET_ELEM_KEY");
            off += sizeof(struct nlattr);

            memcpy(&a_val, payload + off, sizeof(a_val));
            EXPECT(a_val.nla_type == NFTA_DATA_VALUE, "leaf NFTA_DATA_VALUE");
            EXPECT(a_val.nla_len == sizeof(struct nlattr) + sizeof(uint64_t), "DATA_VALUE is 8 bytes");
            uint64_t got_ino = 0U;
            memcpy(&got_ino, payload + off + sizeof(struct nlattr), sizeof(got_ino));
            found_ino = (got_ino == ino);
        }
        apos += NLA_ALIGN(attr.nla_len);
    }
    EXPECT(found_table, "NFTA_SET_ELEM_LIST_TABLE == kira_net");
    EXPECT(found_set, "NFTA_SET_ELEM_LIST_SET matches set_name");
    EXPECT(found_ino, "64-bit cgroup_ino round-tripped in NFTA_DATA_VALUE");
    pos += NLMSG_ALIGN(h2.nlmsg_len);

    /* Message 3: NFNL_MSG_BATCH_END */
    struct nlmsghdr h3;
    struct nfgenmsg g3;
    memcpy(&h3, buf + pos, sizeof(h3));
    memcpy(&g3, buf + pos + NLMSG_HDRLEN, sizeof(g3));
    EXPECT(h3.nlmsg_type == NFNL_MSG_BATCH_END, "msg3 is NFNL_MSG_BATCH_END");
    EXPECT(decode_be16(g3.res_id) == NFNL_SUBSYS_NFTABLES, "msg3 res_id == NFNL_SUBSYS_NFTABLES");
    pos += NLMSG_ALIGN(h3.nlmsg_len);
    EXPECT(pos == len, "exact 3-message batch length");
}

static void test_build_nft_batch(void) {
    verify_nft_batch_wire(0xDEADBEEFCAFEBABEULL, true, "cg_vpn_strict");
    verify_nft_batch_wire(0x000000000000042AULL, false, "cg_dns_strict");

    uint8_t small[16];
    size_t len = 99U;
    EXPECT(kira_net_iso_build_nft_batch(42U, true, "cg_none", small, sizeof(small), &len) == -1,
           "small buffer rejected");
    EXPECT(len == 0U, "out_len zeroed on error");
    EXPECT(kira_net_iso_build_nft_batch(0U, true, "cg_none", small, sizeof(small), &len) == -1,
           "zero cgroup_ino rejected");
    EXPECT(kira_net_iso_build_nft_batch(42U, true, "bad;set", small, sizeof(small), &len) == -1,
           "invalid set_name rejected");
    EXPECT(kira_net_iso_build_nft_batch(42U, true, NULL, small, sizeof(small), &len) == -1,
           "NULL set_name rejected");
}

static void test_render_rules_and_json(void) {
    kira_net_policy_t pol;
    char err[128];
    const char *ini =
        "[net]\n"
        "mode = vpn-lan\n"
        "dns = encrypted-only\n"
        "vpn_iface = wg_work\n";
    EXPECT(kira_net_iso_parse_manifest(ini, &pol, err, sizeof(err)) == 0, "parse vpn-lan ok");

    char rules[2048];
    int rlen = kira_net_iso_render_rules(&pol, rules, sizeof(rules));
    EXPECT(rlen > 0 && (size_t)rlen == strlen(rules), "render_rules returned exact length");
    EXPECT(strstr(rules, "table inet kira_net {") != NULL, "contains table inet kira_net");
    EXPECT(strstr(rules, "\"wg_work\"") != NULL, "contains configured vpn_iface");
    EXPECT(strstr(rules, "oifname != @vpn_ifaces") != NULL, "contains TunnelVision defense");
    EXPECT(strstr(rules, "meta l4proto { tcp, udp } th dport { 53, 853 } counter drop") != NULL,
           "contains encrypted-only DNS drop rule");
    EXPECT(strstr(rules, "CVE-2024-3661") != NULL, "documents CVE-2024-3661");

    /* Truncation / invalid policy checks */
    char tiny[32];
    EXPECT(kira_net_iso_render_rules(&pol, tiny, sizeof(tiny)) == -1, "tiny rules buffer rejected");
    EXPECT(kira_net_iso_render_rules(NULL, rules, sizeof(rules)) == -1, "NULL policy rejected");

    kira_net_policy_t bad = pol;
    memcpy(bad.vpn_iface, "wg0;bad", 8U);
    EXPECT(kira_net_iso_render_rules(&bad, rules, sizeof(rules)) == -1, "tampered vpn_iface rejected in render");

    /* JSON formatting */
    char json[512];
    int jlen = kira_net_iso_format_json(&pol, 9876543210123ULL, json, sizeof(json));
    EXPECT(jlen > 0 && (size_t)jlen == strlen(json), "format_json returned exact length");
    EXPECT(strstr(json, "\"mode\":\"vpn-lan\"") != NULL, "json mode");
    EXPECT(strstr(json, "\"dns\":\"encrypted-only\"") != NULL, "json dns");
    EXPECT(strstr(json, "\"flags\":7") != NULL, "json flags == 7 (bit0|bit1|bit2)");
    EXPECT(strstr(json, "\"vpn_strict\":true") != NULL, "json vpn_strict");
    EXPECT(strstr(json, "\"dns_strict\":true") != NULL, "json dns_strict");
    EXPECT(strstr(json, "\"allow_lan\":true") != NULL, "json allow_lan");
    EXPECT(strstr(json, "\"vpn_iface\":\"wg_work\"") != NULL, "json vpn_iface");
    EXPECT(strstr(json, "\"cgroup_ino\":9876543210123") != NULL, "json cgroup_ino");

    EXPECT(kira_net_iso_format_json(&pol, 1U, tiny, sizeof(tiny)) == -1, "tiny json buffer rejected");
    EXPECT(kira_net_iso_format_json(&bad, 1U, json, sizeof(json)) == -1, "tampered vpn_iface rejected in json");
}

static void test_dns_strict_before_vpn_lan_accept(void) {
    kira_net_policy_t pol;
    char err[128];
    const char *ini =
        "[net]\n"
        "mode = vpn-lan\n"
        "dns = encrypted-only\n"
        "vpn_iface = wg0\n";
    EXPECT(kira_net_iso_parse_manifest(ini, &pol, err, sizeof(err)) == 0,
           "parse vpn-lan + encrypted-only ok");

    char rules[2048];
    int rlen = kira_net_iso_render_rules(&pol, rules, sizeof(rules));
    EXPECT(rlen > 0 && (size_t)rlen == strlen(rules), "render_rules ok for ordering check");

    const char *dns_drop = strstr(
        rules,
        "socket cgroupv2 level 2 @cg_dns_strict meta l4proto { tcp, udp } th dport { 53, 853 } counter drop");
    const char *lan_v4_accept = strstr(
        rules,
        "socket cgroupv2 level 2 @cg_vpn_lan ip daddr @lan_v4 counter accept");
    const char *lan_v6_accept = strstr(
        rules,
        "socket cgroupv2 level 2 @cg_vpn_lan ip6 daddr @lan_v6 counter accept");

    EXPECT(dns_drop != NULL, "rendered rules contain @cg_dns_strict drop");
    EXPECT(lan_v4_accept != NULL, "rendered rules contain @cg_vpn_lan v4 accept");
    EXPECT(lan_v6_accept != NULL, "rendered rules contain @cg_vpn_lan v6 accept");
    if (dns_drop != NULL && lan_v4_accept != NULL) {
        EXPECT(dns_drop < lan_v4_accept,
               "P0 regression: @cg_dns_strict drop must appear strictly before @cg_vpn_lan v4 accept");
    }
    if (dns_drop != NULL && lan_v6_accept != NULL) {
        EXPECT(dns_drop < lan_v6_accept,
               "P0 regression: @cg_dns_strict drop must appear strictly before @cg_vpn_lan v6 accept");
    }
}

static void test_iwd_privacy_validator_and_renderers(void) {
    char buf[512];
    char tiny[16];

    /* 1. NULL and empty SSID rejection */
    EXPECT(kira_net_iso_validate_iwd_privacy(NULL) == -EINVAL, "NULL iwd cfg rejected with -EINVAL");

    kira_iwd_privacy_t empty_cfg;
    memset(&empty_cfg, 0, sizeof(empty_cfg));
    EXPECT(kira_net_iso_validate_iwd_privacy(&empty_cfg) == -EINVAL, "empty ssid rejected with -EINVAL");

    /* Non-NUL-terminated SSID rejection */
    kira_iwd_privacy_t unterminated;
    memset(&unterminated, 0, sizeof(unterminated));
    memset(unterminated.ssid, 'A', sizeof(unterminated.ssid));
    EXPECT(kira_net_iso_validate_iwd_privacy(&unterminated) == -EINVAL,
           "unterminated ssid rejected with -EINVAL");

    /* 2. INI injection & forbidden character rejection */
    kira_iwd_privacy_t inj;
    memset(&inj, 0, sizeof(inj));
    (void)snprintf(inj.ssid, sizeof(inj.ssid), "Cafe\n[General]\nSendHostname=true");
    EXPECT(kira_net_iso_validate_iwd_privacy(&inj) == -EINVAL,
           "INI newline/section injection rejected with -EINVAL");
    EXPECT(kira_net_iso_render_iwd_network(&inj, buf, sizeof(buf)) == -EINVAL,
           "render_iwd_network rejects INI injection with -EINVAL");

    const char *bad_ssids[] = {
        "Cafe\rWiFi",
        "Cafe\tWiFi",
        "Cafe\x7F" "WiFi",
        "Net[0]",
        "Net]0",
        "Key=Val",
        "Semi;Comment",
        "Hash#Comment"
    };
    for (size_t i = 0U; i < sizeof(bad_ssids) / sizeof(bad_ssids[0]); ++i) {
        kira_iwd_privacy_t bad_c;
        memset(&bad_c, 0, sizeof(bad_c));
        (void)snprintf(bad_c.ssid, sizeof(bad_c.ssid), "%s", bad_ssids[i]);
        EXPECT(kira_net_iso_validate_iwd_privacy(&bad_c) == -EINVAL,
               "forbidden char in ssid rejected with -EINVAL");
    }

    /* 3. Privacy policy: untrusted SSID must not enable send_hostname or multicast_dns */
    kira_iwd_privacy_t untrusted_host;
    memset(&untrusted_host, 0, sizeof(untrusted_host));
    (void)snprintf(untrusted_host.ssid, sizeof(untrusted_host.ssid), "AirportFreeWiFi");
    untrusted_host.trusted_network = false;
    untrusted_host.address_randomization_per_network = true;
    untrusted_host.send_hostname = true;
    untrusted_host.multicast_dns = false;
    EXPECT(kira_net_iso_validate_iwd_privacy(&untrusted_host) == -EACCES,
           "untrusted ssid with send_hostname=true rejected with -EACCES");
    EXPECT(kira_net_iso_render_iwd_network(&untrusted_host, buf, sizeof(buf)) == -EACCES,
           "render_iwd_network rejects untrusted send_hostname=true with -EACCES");

    kira_iwd_privacy_t untrusted_mdns = untrusted_host;
    untrusted_mdns.send_hostname = false;
    untrusted_mdns.multicast_dns = true;
    EXPECT(kira_net_iso_validate_iwd_privacy(&untrusted_mdns) == -EACCES,
           "untrusted ssid with multicast_dns=true rejected with -EACCES");
    EXPECT(kira_net_iso_render_iwd_network(&untrusted_mdns, buf, sizeof(buf)) == -EACCES,
           "render_iwd_network rejects untrusted multicast_dns=true with -EACCES");

    /* 4. Valid untrusted config: validates and renders hardened main.conf + network profile */
    kira_iwd_privacy_t untrusted_ok;
    memset(&untrusted_ok, 0, sizeof(untrusted_ok));
    (void)snprintf(untrusted_ok.ssid, sizeof(untrusted_ok.ssid), "Coffee Shop Guest 5G");
    untrusted_ok.trusted_network = false;
    untrusted_ok.address_randomization_per_network = true;
    untrusted_ok.send_hostname = false;
    untrusted_ok.multicast_dns = false;
    EXPECT(kira_net_iso_validate_iwd_privacy(&untrusted_ok) == 0,
           "valid untrusted iwd config accepted");

    int mlen = kira_net_iso_render_iwd_main(&untrusted_ok, buf, sizeof(buf));
    EXPECT(mlen > 0 && (size_t)mlen == strlen(buf), "render_iwd_main returned exact length");
    EXPECT(strstr(buf, "[General]") != NULL, "main.conf has [General]");
    EXPECT(strstr(buf, "EnableNetworkConfiguration=true") != NULL,
           "main.conf has EnableNetworkConfiguration=true");
    EXPECT(strstr(buf, "AddressRandomization=network") != NULL,
           "main.conf has AddressRandomization=network");
    EXPECT(strstr(buf, "[Network]") != NULL, "main.conf has [Network]");
    EXPECT(strstr(buf, "SendHostname=false") != NULL, "main.conf has SendHostname=false");

    int nlen = kira_net_iso_render_iwd_network(&untrusted_ok, buf, sizeof(buf));
    EXPECT(nlen > 0 && (size_t)nlen == strlen(buf), "render_iwd_network returned exact length");
    EXPECT(strstr(buf, "[Settings]") != NULL, "network profile has [Settings]");
    EXPECT(strstr(buf, "MulticastDNS=false") != NULL, "untrusted network has MulticastDNS=false");
    EXPECT(strstr(buf, "[IPv4]") != NULL, "network profile has [IPv4]");
    EXPECT(strstr(buf, "SendHostname=false") != NULL, "untrusted network has SendHostname=false");

    /* 5. Valid trusted config: allows send_hostname + multicast_dns */
    kira_iwd_privacy_t trusted_ok;
    memset(&trusted_ok, 0, sizeof(trusted_ok));
    (void)snprintf(trusted_ok.ssid, sizeof(trusted_ok.ssid), "HomeLab-WPA3");
    trusted_ok.trusted_network = true;
    trusted_ok.address_randomization_per_network = false;
    trusted_ok.send_hostname = true;
    trusted_ok.multicast_dns = true;
    EXPECT(kira_net_iso_validate_iwd_privacy(&trusted_ok) == 0,
           "valid trusted iwd config accepted");

    mlen = kira_net_iso_render_iwd_main(&trusted_ok, buf, sizeof(buf));
    EXPECT(mlen > 0 && (size_t)mlen == strlen(buf), "render_iwd_main trusted ok");
    EXPECT(strstr(buf, "AddressRandomization=disabled") != NULL,
           "main.conf disables per-network randomization when false");
    EXPECT(strstr(buf, "SendHostname=false") != NULL,
           "main.conf keeps global SendHostname=false");

    nlen = kira_net_iso_render_iwd_network(&trusted_ok, buf, sizeof(buf));
    EXPECT(nlen > 0 && (size_t)nlen == strlen(buf), "render_iwd_network trusted ok");
    EXPECT(strstr(buf, "[Settings]") != NULL, "trusted network has [Settings]");
    EXPECT(strstr(buf, "MulticastDNS=true") != NULL, "trusted network renders MulticastDNS=true");
    EXPECT(strstr(buf, "[IPv4]") != NULL, "trusted network has [IPv4]");
    EXPECT(strstr(buf, "SendHostname=true") != NULL, "trusted network renders SendHostname=true");

    /* 6. Buffer/NULL safety for renderers */
    EXPECT(kira_net_iso_render_iwd_main(NULL, buf, sizeof(buf)) == -EINVAL,
           "render_iwd_main rejects NULL cfg");
    EXPECT(kira_net_iso_render_iwd_main(&untrusted_ok, NULL, sizeof(buf)) == -EINVAL,
           "render_iwd_main rejects NULL buf");
    EXPECT(kira_net_iso_render_iwd_main(&untrusted_ok, tiny, sizeof(tiny)) == -ENOSPC,
           "render_iwd_main rejects tiny buf with -ENOSPC");
    EXPECT(tiny[0] == '\0', "render_iwd_main clears tiny buf on overflow");

    EXPECT(kira_net_iso_render_iwd_network(&untrusted_ok, NULL, sizeof(buf)) == -EINVAL,
           "render_iwd_network rejects NULL buf");
    EXPECT(kira_net_iso_render_iwd_network(&untrusted_ok, tiny, sizeof(tiny)) == -ENOSPC,
           "render_iwd_network rejects tiny buf with -ENOSPC");
    EXPECT(tiny[0] == '\0', "render_iwd_network clears tiny buf on overflow");
}

static void test_horizon_dns_policy(void) {
    char json[256];
    char tiny[16];

    /* 1. Valid policy with CIDRs renders compact JSON */
    kira_net_iso_horizon_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    pol.default_deny_raw_ip = true;
    pol.block_rfc1918_rebind = true;
    pol.max_ttl_sec = 300U;
    pol.raw_ip_cidr_count = 2U;
    (void)snprintf(pol.raw_ip_cidrs[0], sizeof(pol.raw_ip_cidrs[0]), "10.0.0.0/8");
    (void)snprintf(pol.raw_ip_cidrs[1], sizeof(pol.raw_ip_cidrs[1]), "203.0.113.5/32");

    EXPECT(kira_net_iso_validate_horizon_policy(&pol) == 0, "valid horizon policy accepted");
    int jlen = kira_net_iso_render_horizon_json(&pol, json, sizeof(json));
    EXPECT(jlen > 0 && (size_t)jlen == strlen(json), "render_horizon_json returned exact length");
    EXPECT(strcmp(json,
                  "{\"default_deny_raw_ip\":true,\"block_rfc1918_rebind\":true,"
                  "\"max_ttl_sec\":300,\"raw_ip_cidr_count\":2}") == 0,
           "render_horizon_json compact output matches expected JSON");

    /* Boundary valid values: 0 CIDRs, /0 prefix, max_ttl_sec == 3600, false booleans */
    kira_net_iso_horizon_policy_t edge;
    memset(&edge, 0, sizeof(edge));
    edge.default_deny_raw_ip = false;
    edge.block_rfc1918_rebind = false;
    edge.max_ttl_sec = 3600U;
    edge.raw_ip_cidr_count = 1U;
    (void)snprintf(edge.raw_ip_cidrs[0], sizeof(edge.raw_ip_cidrs[0]), "0.0.0.0/0");
    EXPECT(kira_net_iso_validate_horizon_policy(&edge) == 0, "boundary valid horizon policy accepted");
    jlen = kira_net_iso_render_horizon_json(&edge, json, sizeof(json));
    EXPECT(jlen > 0 && strcmp(json,
                              "{\"default_deny_raw_ip\":false,\"block_rfc1918_rebind\":false,"
                              "\"max_ttl_sec\":3600,\"raw_ip_cidr_count\":1}") == 0,
           "boundary horizon JSON matches");

    edge.raw_ip_cidr_count = 0U;
    EXPECT(kira_net_iso_validate_horizon_policy(&edge) == 0, "zero CIDR count accepted");

    /* 2. NULL and buffer safety */
    EXPECT(kira_net_iso_validate_horizon_policy(NULL) == -EINVAL, "NULL horizon policy rejected");
    EXPECT(kira_net_iso_render_horizon_json(NULL, json, sizeof(json)) == -EINVAL,
           "render_horizon_json rejects NULL policy");
    EXPECT(kira_net_iso_render_horizon_json(&pol, NULL, sizeof(json)) == -EINVAL,
           "render_horizon_json rejects NULL buf");
    EXPECT(kira_net_iso_render_horizon_json(&pol, tiny, sizeof(tiny)) == -ENOSPC,
           "render_horizon_json rejects tiny buf with -ENOSPC");
    EXPECT(tiny[0] == '\0', "render_horizon_json clears tiny buf on overflow");

    /* 3. Zero and excessive TTL rejection */
    kira_net_iso_horizon_policy_t bad_ttl = pol;
    bad_ttl.max_ttl_sec = 0U;
    EXPECT(kira_net_iso_validate_horizon_policy(&bad_ttl) == -EINVAL, "max_ttl_sec == 0 rejected");
    EXPECT(kira_net_iso_render_horizon_json(&bad_ttl, json, sizeof(json)) == -EINVAL,
           "render rejects max_ttl_sec == 0");

    bad_ttl.max_ttl_sec = 3601U;
    EXPECT(kira_net_iso_validate_horizon_policy(&bad_ttl) == -EINVAL, "max_ttl_sec > 3600 rejected");
    EXPECT(kira_net_iso_render_horizon_json(&bad_ttl, json, sizeof(json)) == -EINVAL,
           "render rejects excessive TTL");

    /* 4. raw_ip_cidr_count > 4 rejection */
    kira_net_iso_horizon_policy_t bad_cnt = pol;
    bad_cnt.raw_ip_cidr_count = 5U;
    EXPECT(kira_net_iso_validate_horizon_policy(&bad_cnt) == -EINVAL, "raw_ip_cidr_count > 4 rejected");
    EXPECT(kira_net_iso_render_horizon_json(&bad_cnt, json, sizeof(json)) == -EINVAL,
           "render rejects raw_ip_cidr_count > 4");

    /* 5. Malformed and injected CIDR rejection */
    const char *bad_cidrs[] = {
        "10.0.0.0/33",
        "10.0.0.0/",
        "10.0.0.0",
        "10.0.0.0/8/16",
        "10.0.0.0/8;drop",
        "10.0.0.0/8\naccept",
        "10.0.0.0/8\"",
        "10.0.0.0/ 8",
        "999.0.0.1/24",
        "10.0.0/8",
        "10..0.1/8",
        ""
    };
    for (size_t i = 0U; i < sizeof(bad_cidrs) / sizeof(bad_cidrs[0]); ++i) {
        kira_net_iso_horizon_policy_t bad_cidr = pol;
        bad_cidr.raw_ip_cidr_count = 1U;
        memset(bad_cidr.raw_ip_cidrs[0], 0, sizeof(bad_cidr.raw_ip_cidrs[0]));
        (void)snprintf(bad_cidr.raw_ip_cidrs[0], sizeof(bad_cidr.raw_ip_cidrs[0]), "%s", bad_cidrs[i]);
        EXPECT(kira_net_iso_validate_horizon_policy(&bad_cidr) == -EINVAL,
               "malformed/injected CIDR rejected with -EINVAL");
        EXPECT(kira_net_iso_render_horizon_json(&bad_cidr, json, sizeof(json)) == -EINVAL,
               "render_horizon_json rejects malformed/injected CIDR with -EINVAL");
    }

    /* Non-NUL-terminated CIDR buffer */
    kira_net_iso_horizon_policy_t unterminated = pol;
    unterminated.raw_ip_cidr_count = 1U;
    memset(unterminated.raw_ip_cidrs[0], '1', sizeof(unterminated.raw_ip_cidrs[0]));
    EXPECT(kira_net_iso_validate_horizon_policy(&unterminated) == -EINVAL,
           "unterminated CIDR buffer rejected with -EINVAL");
}

int main(void) {
    test_parse_manifest_valid_modes();
    test_parse_manifest_fail_closed();
    test_build_nft_batch();
    test_render_rules_and_json();
    test_dns_strict_before_vpn_lan_accept();
    test_iwd_privacy_validator_and_renderers();
    test_horizon_dns_policy();
    EXPECT(kira_net_iso_selftest() == 0, "kira_net_iso_selftest passes");

    if (g_tests_failed != 0) {
        fprintf(stderr, "test_net_iso: %d/%d assertions FAILED\n", g_tests_failed, g_tests_run);
        return 1;
    }
    printf("test_net_iso: %d/%d assertions PASSED\n", g_tests_run, g_tests_run);
    return 0;
}
