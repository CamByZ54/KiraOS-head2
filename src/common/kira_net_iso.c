/*
 * KiraOS v0.1.0-alpha — Z7 KiraNetIso Implementation
 *
 * Pure C11 (-std=c11 -O2 -Wall -Wextra -Werror), zero external dependencies.
 */

#include "kira_net_iso.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <sys/socket.h>

#define KIRA_NET_TABLE_NAME    "kira_net"
#define KIRA_NET_SET_NAME_MAX  63U
#define KIRA_NET_IFACE_MAX     15U
#define KIRA_NET_NL_ALIGN(len) (((len) + 3U) & ~3U)

static void set_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf != NULL && err_cap > 0U) {
        (void)snprintf(err_buf, err_cap, "%s", (msg != NULL) ? msg : "error");
    }
}

static bool is_ascii_space(unsigned char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f');
}

static bool is_ascii_alnum(unsigned char c) {
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'));
}

static bool is_valid_iface_name(const char *s, size_t len) {
    if (s == NULL || len == 0U || len > KIRA_NET_IFACE_MAX) {
        return false;
    }
    if (!is_ascii_alnum((unsigned char)s[0])) {
        return false;
    }
    for (size_t i = 1U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!is_ascii_alnum(c) && c != '_' && c != '-' && c != '.') {
            return false;
        }
    }
    return true;
}

static bool is_valid_iface_cstr(const char *s, size_t buf_cap) {
    if (s == NULL) {
        return false;
    }
    size_t len = 0U;
    while (len < buf_cap && s[len] != '\0') {
        ++len;
    }
    if (len == buf_cap) {
        return false; /* missing NUL terminator */
    }
    if (len == 0U) {
        return true; /* optional empty vpn_iface */
    }
    return is_valid_iface_name(s, len);
}

static bool is_valid_set_name(const char *s, size_t *out_len) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    size_t len = 0U;
    unsigned char c0 = (unsigned char)s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_')) {
        return false;
    }
    while (s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        if (len >= KIRA_NET_SET_NAME_MAX) {
            return false;
        }
        if (!is_ascii_alnum(c) && c != '_' && c != '-') {
            return false;
        }
        ++len;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

static const char *net_mode_name(kira_net_mode_t mode) {
    switch (mode) {
    case KIRA_NET_MODE_NONE:
        return "none";
    case KIRA_NET_MODE_DIRECT:
        return "direct";
    case KIRA_NET_MODE_VPN_STRICT:
        return "vpn-strict";
    case KIRA_NET_MODE_VPN_LAN:
        return "vpn-lan";
    default:
        return NULL;
    }
}

static const char *dns_mode_name(kira_dns_mode_t dns) {
    switch (dns) {
    case KIRA_DNS_MODE_SYSTEM:
        return "system";
    case KIRA_DNS_MODE_ENCRYPTED_ONLY:
        return "encrypted-only";
    default:
        return NULL;
    }
}

static bool span_eq(const char *p, size_t len, const char *lit) {
    size_t lit_len = strlen(lit);
    return (len == lit_len && memcmp(p, lit, len) == 0);
}

static void trim_span(const char **p, size_t *len) {
    const char *s = *p;
    size_t n = *len;
    while (n > 0U && is_ascii_space((unsigned char)s[0])) {
        ++s;
        --n;
    }
    while (n > 0U && is_ascii_space((unsigned char)s[n - 1U])) {
        --n;
    }
    *p = s;
    *len = n;
}

static uint16_t encode_be16(uint16_t v) {
    uint8_t b[2];
    b[0] = (uint8_t)((v >> 8U) & 0xFFU);
    b[1] = (uint8_t)(v & 0xFFU);
    uint16_t out = 0U;
    memcpy(&out, b, sizeof(out));
    return out;
}

static int validate_policy(const kira_net_policy_t *p) {
    if (p == NULL) {
        return -1;
    }
    if (net_mode_name(p->mode) == NULL) {
        return -1;
    }
    if (dns_mode_name(p->dns) == NULL) {
        return -1;
    }
    if (!is_valid_iface_cstr(p->vpn_iface, sizeof(p->vpn_iface))) {
        return -1;
    }
    return 0;
}

int kira_net_iso_parse_manifest(const char *ini_text, kira_net_policy_t *out, char *err_buf, size_t err_cap) {
    if (err_buf != NULL && err_cap > 0U) {
        err_buf[0] = '\0';
    }
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (ini_text == NULL || out == NULL) {
        set_err(err_buf, err_cap, "invalid NULL argument");
        return -1;
    }

    kira_net_policy_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.mode = KIRA_NET_MODE_NONE;
    tmp.dns = KIRA_DNS_MODE_SYSTEM;

    bool in_net_section = false;
    const char *cur = ini_text;

    while (*cur != '\0') {
        const char *line_start = cur;
        while (*cur != '\0' && *cur != '\n') {
            ++cur;
        }
        size_t line_len = (size_t)(cur - line_start);
        if (*cur == '\n') {
            ++cur;
        }

        const char *p = line_start;
        size_t len = line_len;
        trim_span(&p, &len);

        if (len == 0U || p[0] == '#' || p[0] == ';') {
            continue;
        }

        if (p[0] == '[') {
            if (len < 3U || p[len - 1U] != ']') {
                set_err(err_buf, err_cap, "malformed section header");
                return -1;
            }
            const char *sec = p + 1U;
            size_t sec_len = len - 2U;
            trim_span(&sec, &sec_len);
            if (sec_len == 0U) {
                set_err(err_buf, err_cap, "empty section header");
                return -1;
            }
            in_net_section = span_eq(sec, sec_len, "net");
            continue;
        }

        if (!in_net_section) {
            continue;
        }

        const char *eq = (const char *)memchr(p, '=', len);
        if (eq == NULL) {
            set_err(err_buf, err_cap, "malformed key/value line in [net]");
            return -1;
        }

        const char *key = p;
        size_t key_len = (size_t)(eq - p);
        trim_span(&key, &key_len);

        const char *val = eq + 1U;
        size_t val_len = len - (size_t)(eq - p) - 1U;
        trim_span(&val, &val_len);

        if (key_len == 0U || val_len == 0U) {
            set_err(err_buf, err_cap, "empty key or value in [net]");
            return -1;
        }

        if (span_eq(key, key_len, "mode")) {
            if (span_eq(val, val_len, "none")) {
                tmp.mode = KIRA_NET_MODE_NONE;
            } else if (span_eq(val, val_len, "direct")) {
                tmp.mode = KIRA_NET_MODE_DIRECT;
            } else if (span_eq(val, val_len, "vpn-strict")) {
                tmp.mode = KIRA_NET_MODE_VPN_STRICT;
            } else if (span_eq(val, val_len, "vpn-lan")) {
                tmp.mode = KIRA_NET_MODE_VPN_LAN;
            } else {
                set_err(err_buf, err_cap, "unknown [net] mode value");
                return -1;
            }
        } else if (span_eq(key, key_len, "dns")) {
            if (span_eq(val, val_len, "system")) {
                tmp.dns = KIRA_DNS_MODE_SYSTEM;
            } else if (span_eq(val, val_len, "encrypted-only")) {
                tmp.dns = KIRA_DNS_MODE_ENCRYPTED_ONLY;
            } else {
                set_err(err_buf, err_cap, "unknown [net] dns value");
                return -1;
            }
        } else if (span_eq(key, key_len, "vpn_iface")) {
            if (!is_valid_iface_name(val, val_len)) {
                set_err(err_buf, err_cap, "invalid [net] vpn_iface");
                return -1;
            }
            memset(tmp.vpn_iface, 0, sizeof(tmp.vpn_iface));
            memcpy(tmp.vpn_iface, val, val_len);
            tmp.vpn_iface[val_len] = '\0';
        } else {
            set_err(err_buf, err_cap, "unknown key in [net]");
            return -1;
        }
    }

    uint32_t flags = 0U;
    if (tmp.mode == KIRA_NET_MODE_VPN_STRICT) {
        flags |= KIRA_NET_FLAG_VPN_STRICT;
    } else if (tmp.mode == KIRA_NET_MODE_VPN_LAN) {
        flags |= KIRA_NET_FLAG_VPN_STRICT | KIRA_NET_FLAG_ALLOW_LAN;
    }
    if (tmp.dns == KIRA_DNS_MODE_ENCRYPTED_ONLY) {
        flags |= KIRA_NET_FLAG_DNS_STRICT;
    }
    tmp.flags = flags;

    *out = tmp;
    return 0;
}

static void write_nlattr_hdr(uint8_t *dst, uint16_t type, uint16_t len) {
    struct nlattr hdr;
    hdr.nla_len = len;
    hdr.nla_type = type;
    memcpy(dst, &hdr, sizeof(hdr));
}

int kira_net_iso_build_nft_batch(uint64_t cgroup_ino, bool add_elem, const char *set_name,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    size_t set_len = 0U;
    if (cgroup_ino == 0U || !is_valid_set_name(set_name, &set_len) ||
        out_buf == NULL || out_len == NULL) {
        return -1;
    }

    const size_t table_str_len = sizeof(KIRA_NET_TABLE_NAME); /* includes NUL */
    const size_t set_str_len = set_len + 1U;                 /* includes NUL */

    /* Netlink attribute sizes (each aligned to 4 bytes). */
    const size_t attr_hdr_sz = sizeof(struct nlattr);
    const size_t attr_table_raw = attr_hdr_sz + table_str_len;
    const size_t attr_table_al = KIRA_NET_NL_ALIGN(attr_table_raw);

    const size_t attr_set_raw = attr_hdr_sz + set_str_len;
    const size_t attr_set_al = KIRA_NET_NL_ALIGN(attr_set_raw);

    /* Nested element:
     * NFTA_SET_ELEM_LIST_ELEMENTS (NLA_F_NESTED)
     *   -> NFTA_LIST_ELEM (NLA_F_NESTED)
     *        -> NFTA_SET_ELEM_KEY (NLA_F_NESTED)
     *             -> NFTA_DATA_VALUE (8-byte cgroup_ino)
     */
    const size_t attr_data_raw = attr_hdr_sz + sizeof(uint64_t);
    const size_t attr_data_al = KIRA_NET_NL_ALIGN(attr_data_raw);

    const size_t attr_key_raw = attr_hdr_sz + attr_data_al;
    const size_t attr_key_al = KIRA_NET_NL_ALIGN(attr_key_raw);

    const size_t attr_elem_raw = attr_hdr_sz + attr_key_al;
    const size_t attr_elem_al = KIRA_NET_NL_ALIGN(attr_elem_raw);

    const size_t attr_list_raw = attr_hdr_sz + attr_elem_al;
    const size_t attr_list_al = KIRA_NET_NL_ALIGN(attr_list_raw);

    const size_t hdr_base = NLMSG_LENGTH(sizeof(struct nfgenmsg));
    const size_t msg_begin_len = hdr_base;
    const size_t msg_begin_al = KIRA_NET_NL_ALIGN(msg_begin_len);

    const size_t msg_elem_len = hdr_base + attr_table_al + attr_set_al + attr_list_al;
    const size_t msg_elem_al = KIRA_NET_NL_ALIGN(msg_elem_len);

    const size_t msg_end_len = hdr_base;
    const size_t msg_end_al = KIRA_NET_NL_ALIGN(msg_end_len);

    const size_t total_len = msg_begin_al + msg_elem_al + msg_end_al;
    if (out_cap < total_len) {
        return -1;
    }

    memset(out_buf, 0, total_len);
    size_t pos = 0U;

    /* 1. NFNL_MSG_BATCH_BEGIN */
    {
        struct nlmsghdr nlh;
        struct nfgenmsg nfg;
        memset(&nlh, 0, sizeof(nlh));
        memset(&nfg, 0, sizeof(nfg));

        nlh.nlmsg_len = (uint32_t)msg_begin_len;
        nlh.nlmsg_type = (uint16_t)NFNL_MSG_BATCH_BEGIN;
        nlh.nlmsg_flags = NLM_F_REQUEST;
        nlh.nlmsg_seq = 1U;
        nlh.nlmsg_pid = 0U;

        nfg.nfgen_family = AF_UNSPEC;
        nfg.version = NFNETLINK_V0;
        nfg.res_id = encode_be16((uint16_t)NFNL_SUBSYS_NFTABLES);

        memcpy(out_buf + pos, &nlh, sizeof(nlh));
        memcpy(out_buf + pos + NLMSG_HDRLEN, &nfg, sizeof(nfg));
        pos += msg_begin_al;
    }

    /* 2. NFT_MSG_NEWSETELEM / NFT_MSG_DELSETELEM */
    {
        struct nlmsghdr nlh;
        struct nfgenmsg nfg;
        memset(&nlh, 0, sizeof(nlh));
        memset(&nfg, 0, sizeof(nfg));

        uint16_t nft_cmd = add_elem ? (uint16_t)NFT_MSG_NEWSETELEM : (uint16_t)NFT_MSG_DELSETELEM;
        nlh.nlmsg_len = (uint32_t)msg_elem_len;
        nlh.nlmsg_type = (uint16_t)(((uint16_t)NFNL_SUBSYS_NFTABLES << 8U) | nft_cmd);
        nlh.nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | (add_elem ? NLM_F_CREATE : 0U));
        nlh.nlmsg_seq = 2U;
        nlh.nlmsg_pid = 0U;

        nfg.nfgen_family = NFPROTO_INET;
        nfg.version = NFNETLINK_V0;
        nfg.res_id = 0U;

        memcpy(out_buf + pos, &nlh, sizeof(nlh));
        memcpy(out_buf + pos + NLMSG_HDRLEN, &nfg, sizeof(nfg));

        size_t apos = pos + hdr_base;

        /* NFTA_SET_ELEM_LIST_TABLE */
        write_nlattr_hdr(out_buf + apos, (uint16_t)NFTA_SET_ELEM_LIST_TABLE, (uint16_t)attr_table_raw);
        memcpy(out_buf + apos + attr_hdr_sz, KIRA_NET_TABLE_NAME, table_str_len);
        apos += attr_table_al;

        /* NFTA_SET_ELEM_LIST_SET */
        write_nlattr_hdr(out_buf + apos, (uint16_t)NFTA_SET_ELEM_LIST_SET, (uint16_t)attr_set_raw);
        memcpy(out_buf + apos + attr_hdr_sz, set_name, set_str_len);
        apos += attr_set_al;

        /* NFTA_SET_ELEM_LIST_ELEMENTS (nested) */
        write_nlattr_hdr(out_buf + apos,
                         (uint16_t)(NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED),
                         (uint16_t)attr_list_raw);
        apos += attr_hdr_sz;

        /* NFTA_LIST_ELEM (nested) */
        write_nlattr_hdr(out_buf + apos,
                         (uint16_t)(NFTA_LIST_ELEM | NLA_F_NESTED),
                         (uint16_t)attr_elem_raw);
        apos += attr_hdr_sz;

        /* NFTA_SET_ELEM_KEY (nested) */
        write_nlattr_hdr(out_buf + apos,
                         (uint16_t)(NFTA_SET_ELEM_KEY | NLA_F_NESTED),
                         (uint16_t)attr_key_raw);
        apos += attr_hdr_sz;

        /* NFTA_DATA_VALUE (64-bit cgroup_ino) */
        write_nlattr_hdr(out_buf + apos,
                         (uint16_t)NFTA_DATA_VALUE,
                         (uint16_t)attr_data_raw);
        memcpy(out_buf + apos + attr_hdr_sz, &cgroup_ino, sizeof(uint64_t));

        pos += msg_elem_al;
    }

    /* 3. NFNL_MSG_BATCH_END */
    {
        struct nlmsghdr nlh;
        struct nfgenmsg nfg;
        memset(&nlh, 0, sizeof(nlh));
        memset(&nfg, 0, sizeof(nfg));

        nlh.nlmsg_len = (uint32_t)msg_end_len;
        nlh.nlmsg_type = (uint16_t)NFNL_MSG_BATCH_END;
        nlh.nlmsg_flags = NLM_F_REQUEST;
        nlh.nlmsg_seq = 3U;
        nlh.nlmsg_pid = 0U;

        nfg.nfgen_family = AF_UNSPEC;
        nfg.version = NFNETLINK_V0;
        nfg.res_id = encode_be16((uint16_t)NFNL_SUBSYS_NFTABLES);

        memcpy(out_buf + pos, &nlh, sizeof(nlh));
        memcpy(out_buf + pos + NLMSG_HDRLEN, &nfg, sizeof(nfg));
        pos += msg_end_al;
    }

    *out_len = pos;
    return 0;
}

int kira_net_iso_render_rules(const kira_net_policy_t *p, char *out_buf, size_t out_cap) {
    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }
    if (validate_policy(p) != 0 || out_buf == NULL || out_cap == 0U) {
        return -1;
    }

    const char *mode_str = net_mode_name(p->mode);
    const char *dns_str = dns_mode_name(p->dns);
    const char *iface = (p->vpn_iface[0] != '\0') ? p->vpn_iface : "wg0";

    int n = snprintf(
        out_buf, out_cap,
        "# KiraOS Z7 KiraNetIso schema (mode=%s dns=%s vpn_iface=%s CVE-2024-3661)\n"
        "table inet kira_net {\n"
        "    set vpn_ifaces {\n"
        "        type ifname\n"
        "        elements = { \"%s\" }\n"
        "    }\n"
        "    set lan_v4 {\n"
        "        type ipv4_addr\n"
        "        flags interval\n"
        "        elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }\n"
        "    }\n"
        "    set lan_v6 {\n"
        "        type ipv6_addr\n"
        "        flags interval\n"
        "        elements = { fc00::/7, fe80::/10 }\n"
        "    }\n"
        "    set cg_none {\n"
        "        typeof socket cgroupv2 level 2\n"
        "    }\n"
        "    set cg_vpn_strict {\n"
        "        typeof socket cgroupv2 level 2\n"
        "    }\n"
        "    set cg_vpn_lan {\n"
        "        typeof socket cgroupv2 level 2\n"
        "    }\n"
        "    set cg_dns_strict {\n"
        "        typeof socket cgroupv2 level 2\n"
        "    }\n"
        "    chain output {\n"
        "        type filter hook output priority 0; policy accept;\n"
        "        oifname \"lo\" accept\n"
        "        socket cgroupv2 level 2 @cg_none counter drop\n"
        "        socket cgroupv2 level 2 @cg_vpn_strict oifname != @vpn_ifaces counter drop\n"
        "        socket cgroupv2 level 2 @cg_dns_strict meta l4proto { tcp, udp } th dport { 53, 853 } counter drop\n"
        "        socket cgroupv2 level 2 @cg_vpn_lan ip daddr @lan_v4 counter accept\n"
        "        socket cgroupv2 level 2 @cg_vpn_lan ip6 daddr @lan_v6 counter accept\n"
        "        socket cgroupv2 level 2 @cg_vpn_lan oifname != @vpn_ifaces counter drop\n"
        "    }\n"
        "}\n",
        mode_str, dns_str, iface, iface);

    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return n;
}

int kira_net_iso_format_json(const kira_net_policy_t *p, uint64_t cg_ino, char *out_buf, size_t out_cap) {
    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }
    if (validate_policy(p) != 0 || out_buf == NULL || out_cap == 0U) {
        return -1;
    }

    const char *mode_str = net_mode_name(p->mode);
    const char *dns_str = dns_mode_name(p->dns);
    const char *vpn_strict_b = ((p->flags & KIRA_NET_FLAG_VPN_STRICT) != 0U) ? "true" : "false";
    const char *dns_strict_b = ((p->flags & KIRA_NET_FLAG_DNS_STRICT) != 0U) ? "true" : "false";
    const char *allow_lan_b = ((p->flags & KIRA_NET_FLAG_ALLOW_LAN) != 0U) ? "true" : "false";

    int n = snprintf(
        out_buf, out_cap,
        "{\"mode\":\"%s\",\"dns\":\"%s\",\"flags\":%" PRIu32
        ",\"vpn_strict\":%s,\"dns_strict\":%s,\"allow_lan\":%s"
        ",\"vpn_iface\":\"%s\",\"cgroup_ino\":%" PRIu64 "}",
        mode_str, dns_str, p->flags,
        vpn_strict_b, dns_strict_b, allow_lan_b,
        p->vpn_iface, cg_ino);

    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return n;
}

int kira_net_iso_validate_iwd_privacy(const kira_iwd_privacy_t *cfg) {
    if (cfg == NULL) {
        return -EINVAL;
    }

    size_t len = 0U;
    while (len < sizeof(cfg->ssid) && cfg->ssid[len] != '\0') {
        unsigned char c = (unsigned char)cfg->ssid[len];
        if (c < 0x20U || c == 0x7FU ||
            c == '\r' || c == '\n' ||
            c == '[' || c == ']' || c == '=' || c == ';' || c == '#') {
            return -EINVAL;
        }
        ++len;
    }
    if (len == 0U || len == sizeof(cfg->ssid)) {
        return -EINVAL;
    }

    if (!cfg->trusted_network) {
        if (cfg->send_hostname || cfg->multicast_dns) {
            return -EACCES;
        }
    }

    return 0;
}

int kira_net_iso_render_iwd_main(const kira_iwd_privacy_t *cfg, char *buf, size_t cap) {
    if (buf != NULL && cap > 0U) {
        buf[0] = '\0';
    }
    if (cfg == NULL || buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    const char *rand_mode = cfg->address_randomization_per_network ? "network" : "disabled";
    int n = snprintf(
        buf, cap,
        "[General]\n"
        "EnableNetworkConfiguration=true\n"
        "AddressRandomization=%s\n"
        "\n"
        "[Network]\n"
        "SendHostname=false\n",
        rand_mode);

    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return -ENOSPC;
    }
    return n;
}

int kira_net_iso_render_iwd_network(const kira_iwd_privacy_t *cfg, char *buf, size_t cap) {
    if (buf != NULL && cap > 0U) {
        buf[0] = '\0';
    }
    int rc = kira_net_iso_validate_iwd_privacy(cfg);
    if (rc != 0) {
        return rc;
    }
    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    const bool allow_hostname = cfg->trusted_network && cfg->send_hostname;
    const bool allow_mdns = cfg->trusted_network && cfg->multicast_dns;

    int n = snprintf(
        buf, cap,
        "# KiraOS iwd network profile: %s\n"
        "[Settings]\n"
        "AutoConnect=true\n"
        "MulticastDNS=%s\n"
        "\n"
        "[IPv4]\n"
        "SendHostname=%s\n",
        cfg->ssid,
        allow_mdns ? "true" : "false",
        allow_hostname ? "true" : "false");

    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return -ENOSPC;
    }
    return n;
}

static bool is_valid_ipv4_cidr(const char *s, size_t buf_cap) {
    if (s == NULL) {
        return false;
    }

    size_t len = 0U;
    size_t slash_pos = 0U;
    size_t slash_count = 0U;
    while (len < buf_cap && s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        if (!((c >= '0' && c <= '9') || c == '.' || c == '/')) {
            return false;
        }
        if (c == '/') {
            slash_pos = len;
            ++slash_count;
        }
        ++len;
    }
    if (len == 0U || len == buf_cap || slash_count != 1U || slash_pos == 0U || slash_pos + 1U >= len) {
        return false;
    }

    /* Validate 4 IPv4 decimal octets before '/' */
    size_t idx = 0U;
    uint32_t octets = 0U;
    while (idx < slash_pos) {
        if (octets >= 4U) {
            return false;
        }
        size_t digits = 0U;
        uint32_t val = 0U;
        while (idx < slash_pos && s[idx] != '.') {
            unsigned char c = (unsigned char)s[idx];
            if (c < '0' || c > '9' || digits >= 3U) {
                return false;
            }
            val = val * 10U + (uint32_t)(c - '0');
            ++digits;
            ++idx;
        }
        if (digits == 0U || val > 255U) {
            return false;
        }
        ++octets;
        if (idx < slash_pos) {
            if (s[idx] != '.' || idx + 1U >= slash_pos) {
                return false;
            }
            ++idx;
        }
    }
    if (octets != 4U) {
        return false;
    }

    /* Validate prefix length (0..32) after '/' */
    size_t p_idx = slash_pos + 1U;
    size_t p_digits = 0U;
    uint32_t prefix = 0U;
    while (p_idx < len) {
        unsigned char c = (unsigned char)s[p_idx];
        if (c < '0' || c > '9' || p_digits >= 2U) {
            return false;
        }
        prefix = prefix * 10U + (uint32_t)(c - '0');
        ++p_digits;
        ++p_idx;
    }
    if (p_digits == 0U || prefix > 32U) {
        return false;
    }

    return true;
}

int kira_net_iso_validate_horizon_policy(const kira_net_iso_horizon_policy_t *pol) {
    if (pol == NULL) {
        return -EINVAL;
    }
    if (pol->max_ttl_sec == 0U || pol->max_ttl_sec > 3600U) {
        return -EINVAL;
    }
    if (pol->raw_ip_cidr_count > 4U) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < pol->raw_ip_cidr_count; ++i) {
        if (!is_valid_ipv4_cidr(pol->raw_ip_cidrs[i], sizeof(pol->raw_ip_cidrs[i]))) {
            return -EINVAL;
        }
    }
    return 0;
}

int kira_net_iso_render_horizon_json(const kira_net_iso_horizon_policy_t *pol, char *buf, size_t cap) {
    if (buf != NULL && cap > 0U) {
        buf[0] = '\0';
    }
    int rc = kira_net_iso_validate_horizon_policy(pol);
    if (rc != 0) {
        return rc;
    }
    if (buf == NULL || cap == 0U) {
        return -EINVAL;
    }

    int n = snprintf(
        buf, cap,
        "{\"default_deny_raw_ip\":%s,\"block_rfc1918_rebind\":%s,"
        "\"max_ttl_sec\":%" PRIu32 ",\"raw_ip_cidr_count\":%" PRIu32 "}",
        pol->default_deny_raw_ip ? "true" : "false",
        pol->block_rfc1918_rebind ? "true" : "false",
        pol->max_ttl_sec,
        pol->raw_ip_cidr_count);

    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return -ENOSPC;
    }
    return n;
}

int kira_net_iso_selftest(void) {
    kira_net_policy_t pol;
    char err[128];

    /* 1. Valid manifest parse */
    const char *good_ini =
        "[package]\n"
        "name = browser\n"
        "[net]\n"
        "mode = vpn-strict\n"
        "dns = encrypted-only\n"
        "vpn_iface = wg0\n";
    if (kira_net_iso_parse_manifest(good_ini, &pol, err, sizeof(err)) != 0) {
        return -1;
    }
    if (pol.mode != KIRA_NET_MODE_VPN_STRICT ||
        pol.dns != KIRA_DNS_MODE_ENCRYPTED_ONLY ||
        pol.flags != (KIRA_NET_FLAG_VPN_STRICT | KIRA_NET_FLAG_DNS_STRICT) ||
        strcmp(pol.vpn_iface, "wg0") != 0) {
        return -1;
    }

    /* 2. Fail-closed manifest rejection */
    if (kira_net_iso_parse_manifest("[net]\nmode = bogus\n", &pol, err, sizeof(err)) == 0) {
        return -1;
    }
    if (kira_net_iso_parse_manifest("[net]\nvpn_iface = wg0;id\n", &pol, err, sizeof(err)) == 0) {
        return -1;
    }

    /* 3. Netlink batch build and structural check */
    uint8_t batch[512];
    size_t blen = 0U;
    const uint64_t test_ino = 0x0102030405060708ULL;
    if (kira_net_iso_build_nft_batch(test_ino, true, "cg_vpn_strict",
                                     batch, sizeof(batch), &blen) != 0) {
        return -1;
    }
    if (blen < 3U * NLMSG_LENGTH(sizeof(struct nfgenmsg))) {
        return -1;
    }
    struct nlmsghdr h1;
    memcpy(&h1, batch, sizeof(h1));
    if (h1.nlmsg_type != NFNL_MSG_BATCH_BEGIN) {
        return -1;
    }

    /* 4. Ruleset render check */
    char rules[2048];
    if (kira_net_iso_parse_manifest(good_ini, &pol, err, sizeof(err)) != 0) {
        return -1;
    }
    if (kira_net_iso_render_rules(&pol, rules, sizeof(rules)) <= 0) {
        return -1;
    }
    if (strstr(rules, "table inet kira_net") == NULL ||
        strstr(rules, "oifname != @vpn_ifaces") == NULL ||
        strstr(rules, "meta l4proto { tcp, udp } th dport { 53, 853 } counter drop") == NULL) {
        return -1;
    }

    /* 5. JSON format check */
    char json[512];
    if (kira_net_iso_format_json(&pol, test_ino, json, sizeof(json)) <= 0) {
        return -1;
    }
    if (strstr(json, "\"mode\":\"vpn-strict\"") == NULL ||
        strstr(json, "\"dns\":\"encrypted-only\"") == NULL ||
        strstr(json, "\"vpn_iface\":\"wg0\"") == NULL) {
        return -1;
    }

    return 0;
}

static bool netguard_is_zero_sha256(const uint8_t digest[32]) {
    uint8_t acc = 0U;
    for (size_t i = 0U; i < 32U; ++i) {
        acc |= digest[i];
    }
    return (acc == 0U);
}

static bool netguard_is_known_doh_resolver(uint32_t ipv4_host) {
    return (ipv4_host == 0x01010101U || /* 1.1.1.1 */
            ipv4_host == 0x01000001U || /* 1.0.0.1 */
            ipv4_host == 0x08080808U || /* 8.8.8.8 */
            ipv4_host == 0x08080404U || /* 8.8.4.4 */
            ipv4_host == 0x09090909U);  /* 9.9.9.9 */
}

static bool netguard_loopback_port_pinned(const kira_netguard_token_t *tok, uint16_t dst_port) {
    if (dst_port == 0U) {
        return false;
    }
    for (uint8_t i = 0U; i < tok->allowed_loopback_count; ++i) {
        if (tok->allowed_loopback_ports[i] == dst_port) {
            return true;
        }
    }
    return false;
}

uint32_t kira_netguard_classify_ipv4(uint32_t ipv4_host_order) {
    if ((ipv4_host_order & 0xFF000000U) == 0x7F000000U) {
        return KIRA_NET_ZONE_LOOPBACK_EXPLICIT;
    }
    if ((ipv4_host_order & 0xFF000000U) == 0x0A000000U ||
        (ipv4_host_order & 0xFFF00000U) == 0xAC100000U ||
        (ipv4_host_order & 0xFFFF0000U) == 0xC0A80000U ||
        (ipv4_host_order & 0xFFFF0000U) == 0xA9FE0000U ||
        (ipv4_host_order & 0xFF000000U) == 0x00000000U) {
        return KIRA_NET_ZONE_LAN;
    }
    return KIRA_NET_ZONE_WAN;
}

int kira_netguard_check_flow(const kira_netguard_token_t *tok,
                             uint32_t dst_ipv4_host,
                             uint16_t dst_port,
                             uint8_t proto) {
    if (tok == NULL ||
        tok->app_cap_id == 0U ||
        netguard_is_zero_sha256(tok->binary_sha256) ||
        tok->allowed_loopback_count > KIRA_NETGUARD_MAX_LOOPBACK_PORTS) {
        return -EPERM;
    }

    const uint32_t zone = kira_netguard_classify_ipv4(dst_ipv4_host);
    if ((tok->zone_mask & zone) == 0U) {
        return -EPERM;
    }

    if (zone == KIRA_NET_ZONE_LOOPBACK_EXPLICIT) {
        if (!netguard_loopback_port_pinned(tok, dst_port)) {
            return -EPERM;
        }
    }

    if (proto == KIRA_NET_PROTO_UDP && dst_port == 443U &&
        (tok->cap_flags & KIRA_NET_CAP_QUIC) == 0U) {
        return -EPERM;
    }

    if ((dst_port == 443U || dst_port == 853U) &&
        netguard_is_known_doh_resolver(dst_ipv4_host) &&
        (tok->cap_flags & KIRA_NET_CAP_DIRECT_DOH) == 0U) {
        return -EPERM;
    }

    return 0;
}
