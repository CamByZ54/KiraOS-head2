#define _POSIX_C_SOURCE 200809L

#include "kira_vpn.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Valid 32-byte WireGuard test keys (non-zero, canonical RFC 4648 Base64) */
static const char *kTestPrivKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
static const char *kTestPubKey1 = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
static const char *kTestPubKey2 = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
static const char *kTestPsk     = "FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=";

typedef struct {
    int              count;
    kira_vpn_state_t last_old;
    kira_vpn_state_t last_new;
} cb_tracker_t;

static void on_state_change(kira_vpn_state_t old_s, kira_vpn_state_t new_s, void *ud) {
    cb_tracker_t *tr = (cb_tracker_t *)ud;
    tr->count++;
    tr->last_old = old_s;
    tr->last_new = new_s;
}

static void test_base64_32byte_keys(void) {
    uint8_t raw[KIRA_VPN_KEY_BYTES];
    char encoded[KIRA_VPN_KEY_B64_BUF];

    /* Valid keys decode and round-trip identically */
    assert(kira_vpn_key_validate(kTestPrivKey) == KIRA_VPN_OK);
    assert(kira_vpn_key_decode(kTestPrivKey, raw) == KIRA_VPN_OK);
    assert(kira_vpn_key_encode(raw, encoded) == KIRA_VPN_OK);
    assert(strcmp(encoded, kTestPrivKey) == 0);

    assert(kira_vpn_key_validate(kTestPubKey1) == KIRA_VPN_OK);
    assert(kira_vpn_key_validate(kTestPubKey2) == KIRA_VPN_OK);
    assert(kira_vpn_key_validate(kTestPsk) == KIRA_VPN_OK);

    /* Encode arbitrary 32-byte sequence and verify decode round-trip */
    uint8_t seq[KIRA_VPN_KEY_BYTES];
    uint8_t dec[KIRA_VPN_KEY_BYTES];
    for (size_t i = 0U; i < KIRA_VPN_KEY_BYTES; ++i) {
        seq[i] = (uint8_t)(i * 7U + 1U);
    }
    assert(kira_vpn_key_encode(seq, encoded) == KIRA_VPN_OK);
    assert(strlen(encoded) == KIRA_VPN_KEY_B64_LEN);
    assert(encoded[43] == '=');
    assert(kira_vpn_key_decode(encoded, dec) == KIRA_VPN_OK);
    assert(memcmp(seq, dec, KIRA_VPN_KEY_BYTES) == 0);

    /* Reject NULL, wrong length, missing '=', bad chars */
    assert(kira_vpn_key_validate(NULL) == KIRA_VPN_ERR_INVAL);
    assert(kira_vpn_key_decode(kTestPrivKey, NULL) == KIRA_VPN_ERR_INVAL);
    assert(kira_vpn_key_encode(NULL, encoded) == KIRA_VPN_ERR_INVAL);
    assert(kira_vpn_key_validate("") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("shortkey=") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk==") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmkA") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("yAnz5TF-lXXJte14tji3zlMNq_hd2rYUIgJBgB3fBmk=") == KIRA_VPN_ERR_KEY_INVALID);
    assert(kira_vpn_key_validate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBm!=") == KIRA_VPN_ERR_KEY_INVALID);

    /* Reject non-canonical trailing 2 bits (k='36'=100100b -> l='37'=100101b has bit 0 set) */
    assert(kira_vpn_key_validate("yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBml=") == KIRA_VPN_ERR_KEY_INVALID);

    /* Reject all-zero 32-byte WireGuard key */
    assert(kira_vpn_key_validate("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=") == KIRA_VPN_ERR_KEY_INVALID);

    printf("[PASS] WireGuard Base64 32-byte key validation & codec\n");
}

static void test_cidr_parsing_and_matching(void) {
    kira_vpn_cidr_t net, ip;

    assert(kira_vpn_parse_cidr("10.20.0.0/16", true, &net) == KIRA_VPN_OK);
    assert(net.family == KIRA_VPN_AF_IPV4);
    assert(net.prefix_len == 16U && net.has_prefix);
    assert(net.bytes[0] == 10U && net.bytes[1] == 20U);

    assert(kira_vpn_parse_cidr("10.20.99.42", false, &ip) == KIRA_VPN_OK);
    assert(ip.family == KIRA_VPN_AF_IPV4 && ip.prefix_len == 32U && !ip.has_prefix);
    assert(kira_vpn_cidr_contains(&net, &ip));

    assert(kira_vpn_parse_cidr("10.21.0.1", false, &ip) == KIRA_VPN_OK);
    assert(!kira_vpn_cidr_contains(&net, &ip));

    /* IPv6 CIDR */
    assert(kira_vpn_parse_cidr("fd00:1234::/32", true, &net) == KIRA_VPN_OK);
    assert(net.family == KIRA_VPN_AF_IPV6 && net.prefix_len == 32U);
    assert(kira_vpn_parse_cidr("fd00:1234:abcd::1", false, &ip) == KIRA_VPN_OK);
    assert(kira_vpn_cidr_contains(&net, &ip));
    assert(kira_vpn_parse_cidr("fd00:1235::1", false, &ip) == KIRA_VPN_OK);
    assert(!kira_vpn_cidr_contains(&net, &ip));

    /* Default routes */
    assert(kira_vpn_parse_cidr("0.0.0.0/0", true, &net) == KIRA_VPN_OK);
    assert(kira_vpn_parse_cidr("203.0.113.5", false, &ip) == KIRA_VPN_OK);
    assert(kira_vpn_cidr_contains(&net, &ip));

    assert(kira_vpn_parse_cidr("::/0", true, &net) == KIRA_VPN_OK);
    assert(kira_vpn_parse_cidr("2606:4700:4700::1111", false, &ip) == KIRA_VPN_OK);
    assert(kira_vpn_cidr_contains(&net, &ip));

    /* Invalid CIDRs */
    assert(kira_vpn_parse_cidr("10.0.0.1", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("256.0.0.1/24", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("01.2.3.4/24", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("10.0.0.1/33", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("fe80::1::2/64", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("::1/129", true, &net) == KIRA_VPN_ERR_ADDR_INVALID);

    printf("[PASS] IPv4/IPv6 CIDR parsing & containment\n");
}

static void test_conf_parser_full_and_roundtrip(void) {
    const char *conf =
        "# KiraOS WireGuard Profile\r\n"
        "[Interface]\r\n"
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\r\n"
        "Address = 10.66.66.2/32, fd42:42:42::2/128  # dual-stack\r\n"
        "DNS = 1.1.1.1, 2606:4700:4700::1111\r\n"
        "ListenPort = 51820\r\n"
        "MTU = 1420\r\n"
        "\r\n"
        "[Peer]\r\n"
        "; Primary IPv4 gateway\r\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\r\n"
        "PresharedKey = FpCyhws9cxwWoV4xELtfJvjJN+zQVRPISllRWgeopVE=\r\n"
        "Endpoint = 198.51.100.10:51820\r\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\r\n"
        "PersistentKeepalive = 25\r\n"
        "\r\n"
        "[peer]\r\n"
        "publickey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\r\n"
        "endpoint = [2001:db8:cafe::1]:51821\r\n"
        "allowedips = 10.100.0.0/16\r\n"
        "persistentkeepalive = off\r\n";

    kira_vpn_config_t *cfg = calloc(1, sizeof(*cfg));
    kira_vpn_config_t *reparsed = calloc(1, sizeof(*reparsed));
    kira_vpn_config_t *from_file = calloc(1, sizeof(*from_file));
    assert(cfg != NULL && reparsed != NULL && from_file != NULL);

    assert(kira_vpn_parse_config(conf, cfg) == KIRA_VPN_OK);
    assert(cfg->has_interface);
    assert(cfg->iface.has_private_key);
    assert(strcmp(cfg->iface.private_key_b64, kTestPrivKey) == 0);
    assert(cfg->iface.address_count == 2U);
    assert(cfg->iface.addresses[0].family == KIRA_VPN_AF_IPV4);
    assert(cfg->iface.addresses[0].prefix_len == 32U);
    assert(cfg->iface.addresses[1].family == KIRA_VPN_AF_IPV6);
    assert(cfg->iface.addresses[1].prefix_len == 128U);
    assert(cfg->iface.dns_count == 2U);
    assert(cfg->iface.dns[0].family == KIRA_VPN_AF_IPV4);
    assert(cfg->iface.dns[1].family == KIRA_VPN_AF_IPV6);
    assert(cfg->iface.has_listen_port && cfg->iface.listen_port == 51820U);
    assert(cfg->iface.has_mtu && cfg->iface.mtu == 1420U);

    assert(cfg->peer_count == 2U);
    assert(strcmp(cfg->peers[0].public_key_b64, kTestPubKey1) == 0);
    assert(cfg->peers[0].has_preshared_key);
    assert(strcmp(cfg->peers[0].preshared_key_b64, kTestPsk) == 0);
    assert(cfg->peers[0].endpoint.present);
    assert(cfg->peers[0].endpoint.host_is_ip);
    assert(strcmp(cfg->peers[0].endpoint.host, "198.51.100.10") == 0);
    assert(cfg->peers[0].endpoint.port == 51820U);
    assert(cfg->peers[0].allowed_ip_count == 2U);
    assert(cfg->peers[0].has_persistent_keepalive && cfg->peers[0].persistent_keepalive == 25U);

    assert(strcmp(cfg->peers[1].public_key_b64, kTestPubKey2) == 0);
    assert(!cfg->peers[1].has_preshared_key);
    assert(cfg->peers[1].endpoint.present && cfg->peers[1].endpoint.host_is_ip);
    assert(cfg->peers[1].endpoint.host_ip.family == KIRA_VPN_AF_IPV6);
    assert(cfg->peers[1].endpoint.port == 51821U);
    assert(cfg->peers[1].allowed_ip_count == 1U);
    assert(cfg->peers[1].has_persistent_keepalive && cfg->peers[1].persistent_keepalive == 0U);

    /* Format & round-trip re-parse */
    char formatted[2048];
    size_t flen = 0U;
    assert(kira_vpn_format_config(cfg, false, formatted, sizeof(formatted), &flen) == KIRA_VPN_OK);
    assert(flen > 0U && strstr(formatted, kTestPrivKey) != NULL);

    assert(kira_vpn_parse_config(formatted, reparsed) == KIRA_VPN_OK);
    assert(reparsed->peer_count == 2U);
    assert(reparsed->iface.listen_port == 51820U);
    assert(memcmp(reparsed->iface.private_key, cfg->iface.private_key, KIRA_VPN_KEY_BYTES) == 0);

    /* Redacted format must hide private and preshared keys */
    assert(kira_vpn_format_config(cfg, true, formatted, sizeof(formatted), &flen) == KIRA_VPN_OK);
    assert(strstr(formatted, kTestPrivKey) == NULL);
    assert(strstr(formatted, kTestPsk) == NULL);
    assert(strstr(formatted, "<REDACTED>") != NULL);

    /* File-based parsing round-trip */
    const char *tmp_path = "/tmp/kira_vpn_test_profile.conf";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    assert(fwrite(conf, 1U, strlen(conf), fp) == strlen(conf));
    fclose(fp);

    assert(kira_vpn_parse_config_file(tmp_path, from_file) == KIRA_VPN_OK);
    assert(from_file->peer_count == 2U);
    remove(tmp_path);

    free(from_file);
    free(reparsed);
    free(cfg);
    printf("[PASS] WireGuard .conf parser, formatter & file loader\n");
}

static void test_conf_parser_error_cases(void) {
    kira_vpn_config_t cfg;

    /* Missing [Interface] */
    assert(kira_vpn_parse_config(
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n",
        &cfg) == KIRA_VPN_ERR_MISSING_FIELD);

    /* Duplicate [Interface] */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Interface]\nListenPort = 51820\n",
        &cfg) == KIRA_VPN_ERR_SECTION);

    /* Unknown section */
    assert(kira_vpn_parse_config(
        "[Global]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
        &cfg) == KIRA_VPN_ERR_SECTION);

    /* Key outside section */
    assert(kira_vpn_parse_config(
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
        &cfg) == KIRA_VPN_ERR_SECTION);

    /* Invalid PrivateKey */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = invalid_base64_key\n",
        &cfg) == KIRA_VPN_ERR_KEY_INVALID);

    /* Peer missing PublicKey */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nEndpoint = vpn.kiraos.dev:51820\n",
        &cfg) == KIRA_VPN_ERR_MISSING_FIELD);

    /* Invalid ListenPort */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "ListenPort = 0\n",
        &cfg) == KIRA_VPN_ERR_PORT_INVALID);

    /* Invalid Endpoint port */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = vpn.kiraos.dev:70000\n",
        &cfg) == KIRA_VPN_ERR_PORT_INVALID);

    /* AllowedIPs without CIDR prefix */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "AllowedIPs = 10.0.0.1\n",
        &cfg) == KIRA_VPN_ERR_ADDR_INVALID);

    /* DNS with CIDR prefix (forbidden) */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "DNS = 1.1.1.1/32\n",
        &cfg) == KIRA_VPN_ERR_ADDR_INVALID);

    /* Missing '=' */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
        &cfg) == KIRA_VPN_ERR_SYNTAX);

    /* Hostname endpoint is accepted */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = wg-eu1.kiraos.dev:51820\n"
        "AllowedIPs = 0.0.0.0/0\n",
        &cfg) == KIRA_VPN_OK);
    assert(!cfg.peers[0].endpoint.host_is_ip);
    assert(strcmp(cfg.peers[0].endpoint.host, "wg-eu1.kiraos.dev") == 0);
    assert(cfg.peers[0].endpoint.port == 51820U);

    printf("[PASS] WireGuard .conf malformed input & error validation\n");
}

static void test_tunnel_state_machine(void) {
    const char *conf =
        "[Interface]\n"
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "Address = 10.8.0.2/24\n"
        "DNS = 1.1.1.1\n"
        "[Peer]\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = 198.51.100.10:51820\n"
        "AllowedIPs = 0.0.0.0/0\n"
        "[Peer]\n"
        "PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\n"
        "Endpoint = 203.0.113.20:51820\n"
        "AllowedIPs = 0.0.0.0/0\n";

    kira_vpn_manager_t mgr;
    cb_tracker_t tr = {0, KIRA_VPN_STATE_DISCONNECTED, KIRA_VPN_STATE_DISCONNECTED};

    assert(kira_vpn_manager_init(&mgr) == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_DISCONNECTED);
    kira_vpn_manager_set_callback(&mgr, on_state_change, &tr);

    /* Cannot connect without config */
    assert(kira_vpn_manager_connect(&mgr, 0U) == KIRA_VPN_ERR_NO_CONFIG);

    /* Load config */
    assert(kira_vpn_manager_load_conf_str(&mgr, conf) == KIRA_VPN_OK);
    assert(mgr.config_loaded && mgr.config.peer_count == 2U);

    /* Cannot skip straight to CONNECTED */
    assert(kira_vpn_manager_mark_connected(&mgr, 1000U) == KIRA_VPN_ERR_STATE);
    /* Cannot notify drop when already DISCONNECTED */
    assert(kira_vpn_manager_notify_drop(&mgr, "err") == KIRA_VPN_ERR_STATE);
    /* Invalid peer index */
    assert(kira_vpn_manager_connect(&mgr, 2U) == KIRA_VPN_ERR_INVAL);

    /* DISCONNECTED -> CONNECTING */
    assert(kira_vpn_manager_connect(&mgr, 0U) == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_CONNECTING);
    assert(tr.count == 1 && tr.last_old == KIRA_VPN_STATE_DISCONNECTED &&
           tr.last_new == KIRA_VPN_STATE_CONNECTING);

    /* Cannot reload config while CONNECTING */
    assert(kira_vpn_manager_load_conf_str(&mgr, conf) == KIRA_VPN_ERR_STATE);
    /* Cannot update stats while CONNECTING */
    assert(kira_vpn_manager_update_stats(&mgr, 1000U, 100U, 200U) == KIRA_VPN_ERR_STATE);

    /* CONNECTING -> CONNECTED */
    assert(kira_vpn_manager_mark_connected(&mgr, 2000U) == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_CONNECTED);
    assert(mgr.connected_since_ms == 2000U);
    assert(tr.count == 2 && tr.last_old == KIRA_VPN_STATE_CONNECTING &&
           tr.last_new == KIRA_VPN_STATE_CONNECTED);

    /* Update stats while CONNECTED */
    assert(kira_vpn_manager_update_stats(&mgr, 2500U, 4096U, 1024U) == KIRA_VPN_OK);
    assert(mgr.rx_bytes == 4096U && mgr.tx_bytes == 1024U);

    /* CONNECTED -> CONNECTING (roam to peer 1) */
    assert(kira_vpn_manager_reconnect(&mgr, 1U) == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_CONNECTING);
    assert(mgr.active_peer_index == 1U);

    /* CONNECTING -> DISCONNECTED */
    assert(kira_vpn_manager_disconnect(&mgr) == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_DISCONNECTED);
    assert(mgr.transition_count == 4U);

    printf("[PASS] Tunnel state machine transitions & callbacks\n");
}

static void test_killswitch_strict_and_on_drop(void) {
    const char *conf =
        "[Interface]\n"
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "Address = 10.8.0.2/24\n"
        "DNS = 1.1.1.1, 9.9.9.9\n"
        "[Peer]\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = 198.51.100.10:51820\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n";

    kira_vpn_manager_t mgr;
    assert(kira_vpn_manager_init(&mgr) == KIRA_VPN_OK);
    assert(kira_vpn_manager_load_conf_str(&mgr, conf) == KIRA_VPN_OK);

    kira_vpn_packet_t wan_https = { "93.184.216.34", 443U, KIRA_VPN_PROTO_TCP, false };
    kira_vpn_packet_t tun_https = { "93.184.216.34", 443U, KIRA_VPN_PROTO_TCP, true };
    kira_vpn_packet_t loopback  = { "127.0.0.1", 8080U, KIRA_VPN_PROTO_TCP, false };
    kira_vpn_packet_t loopback6 = { "::1", 8080U, KIRA_VPN_PROTO_TCP, false };
    kira_vpn_packet_t lan_pkt   = { "192.168.1.50", 80U, KIRA_VPN_PROTO_TCP, false };
    kira_vpn_packet_t ep_udp    = { "198.51.100.10", 51820U, KIRA_VPN_PROTO_UDP, false };
    kira_vpn_packet_t ep_tcp    = { "198.51.100.10", 51820U, KIRA_VPN_PROTO_TCP, false };
    kira_vpn_packet_t dns_leak  = { "8.8.8.8", 53U, KIRA_VPN_PROTO_UDP, false };

    /* 1. KS_OFF allows everything */
    assert(!kira_vpn_manager_is_killswitch_engaged(&mgr));
    kira_vpn_decision_t d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_KILLSWITCH_OFF);

    /* 2. KS_STRICT while DISCONNECTED */
    kira_vpn_killswitch_policy_t pol = kira_vpn_default_killswitch_policy(KIRA_VPN_KS_STRICT);
    assert(kira_vpn_manager_set_killswitch(&mgr, &pol) == KIRA_VPN_OK);
    assert(kira_vpn_manager_is_killswitch_engaged(&mgr));

    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_BLOCK && d.reason == KIRA_VPN_REASON_KS_DISCONNECTED);

    d = kira_vpn_manager_eval_egress(&mgr, &loopback);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_LOOPBACK_EXEMPT);

    d = kira_vpn_manager_eval_egress(&mgr, &loopback6);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_LOOPBACK_EXEMPT);

    d = kira_vpn_manager_eval_egress(&mgr, &ep_udp);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_ENDPOINT_EXEMPT);

    d = kira_vpn_manager_eval_egress(&mgr, &ep_tcp);
    assert(d.action == KIRA_VPN_ACTION_BLOCK);

    /* LAN blocked by default, allowed when allow_lan = true */
    d = kira_vpn_manager_eval_egress(&mgr, &lan_pkt);
    assert(d.action == KIRA_VPN_ACTION_BLOCK);

    pol.allow_lan = true;
    assert(kira_vpn_manager_set_killswitch(&mgr, &pol) == KIRA_VPN_OK);
    d = kira_vpn_manager_eval_egress(&mgr, &lan_pkt);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_LAN_EXEMPT);

    /* 3. KS_STRICT while CONNECTING */
    assert(kira_vpn_manager_connect(&mgr, 0U) == KIRA_VPN_OK);
    assert(kira_vpn_manager_is_killswitch_engaged(&mgr));
    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_BLOCK && d.reason == KIRA_VPN_REASON_KS_CONNECTING);
    d = kira_vpn_manager_eval_egress(&mgr, &ep_udp);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_ENDPOINT_EXEMPT);

    /* 4. KS_STRICT while CONNECTED */
    assert(kira_vpn_manager_mark_connected(&mgr, 5000U) == KIRA_VPN_OK);
    assert(!kira_vpn_manager_is_killswitch_engaged(&mgr));

    d = kira_vpn_manager_eval_egress(&mgr, &tun_https);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_TUNNEL_ACTIVE);

    /* Non-tunnel DNS leak blocked */
    d = kira_vpn_manager_eval_egress(&mgr, &dns_leak);
    assert(d.action == KIRA_VPN_ACTION_BLOCK && d.reason == KIRA_VPN_REASON_DNS_LEAK_BLOCKED);

    /* Non-tunnel WAN bypass blocked in STRICT mode */
    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_BLOCK);

    /* 5. KS_ON_DROP behavior */
    assert(kira_vpn_manager_disconnect(&mgr) == KIRA_VPN_OK);
    pol = kira_vpn_default_killswitch_policy(KIRA_VPN_KS_ON_DROP);
    assert(kira_vpn_manager_set_killswitch(&mgr, &pol) == KIRA_VPN_OK);

    /* Intentional disconnect does not engage ON_DROP kill-switch */
    assert(!kira_vpn_manager_is_killswitch_engaged(&mgr));
    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_ALLOW);

    /* Connect then experience unexpected drop -> lockdown engages */
    assert(kira_vpn_manager_connect(&mgr, 0U) == KIRA_VPN_OK);
    assert(kira_vpn_manager_mark_connected(&mgr, 6000U) == KIRA_VPN_OK);
    assert(kira_vpn_manager_notify_drop(&mgr, "peer handshake timeout") == KIRA_VPN_OK);
    assert(mgr.state == KIRA_VPN_STATE_DISCONNECTED);
    assert(mgr.dropped_lockdown);
    assert(strcmp(mgr.last_error, "peer handshake timeout") == 0);
    assert(kira_vpn_manager_is_killswitch_engaged(&mgr));

    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_BLOCK && d.reason == KIRA_VPN_REASON_KS_DROPPED);

    /* VPN endpoint UDP remains allowed to re-establish tunnel */
    d = kira_vpn_manager_eval_egress(&mgr, &ep_udp);
    assert(d.action == KIRA_VPN_ACTION_ALLOW && d.reason == KIRA_VPN_REASON_ENDPOINT_EXEMPT);

    /* Manual lockdown reset releases block */
    assert(kira_vpn_manager_reset_lockdown(&mgr) == KIRA_VPN_OK);
    assert(!kira_vpn_manager_is_killswitch_engaged(&mgr));
    d = kira_vpn_manager_eval_egress(&mgr, &wan_https);
    assert(d.action == KIRA_VPN_ACTION_ALLOW);

    /* Invalid packet IP is always blocked */
    kira_vpn_packet_t bad_pkt = { "not-an-ip", 443U, KIRA_VPN_PROTO_TCP, false };
    d = kira_vpn_manager_eval_egress(&mgr, &bad_pkt);
    assert(d.action == KIRA_VPN_ACTION_BLOCK && d.reason == KIRA_VPN_REASON_INVALID_PACKET);

    printf("[PASS] Kill-switch STRICT, ON_DROP, DNS leak & exemption policies\n");
}

static void test_diagnostic_strings(void) {
    assert(strcmp(kira_vpn_state_str(KIRA_VPN_STATE_DISCONNECTED), "DISCONNECTED") == 0);
    assert(strcmp(kira_vpn_state_str(KIRA_VPN_STATE_CONNECTING), "CONNECTING") == 0);
    assert(strcmp(kira_vpn_state_str(KIRA_VPN_STATE_CONNECTED), "CONNECTED") == 0);
    assert(strcmp(kira_vpn_ks_mode_str(KIRA_VPN_KS_OFF), "OFF") == 0);
    assert(strcmp(kira_vpn_ks_mode_str(KIRA_VPN_KS_ON_DROP), "ON_DROP") == 0);
    assert(strcmp(kira_vpn_ks_mode_str(KIRA_VPN_KS_STRICT), "STRICT") == 0);
    assert(strcmp(kira_vpn_action_str(KIRA_VPN_ACTION_ALLOW), "ALLOW") == 0);
    assert(strcmp(kira_vpn_action_str(KIRA_VPN_ACTION_BLOCK), "BLOCK") == 0);
    assert(strlen(kira_vpn_err_str(KIRA_VPN_OK)) > 0U);
    assert(strlen(kira_vpn_reason_str(KIRA_VPN_REASON_KS_DROPPED)) > 0U);

    printf("[PASS] Diagnostic string helpers\n");
}

static void test_config_injection_and_symlink_defense(void) {
    kira_vpn_config_t *cfg = calloc(1, sizeof(*cfg));
    kira_vpn_config_t *poisoned = calloc(1, sizeof(*poisoned));
    assert(cfg != NULL && poisoned != NULL);
    kira_vpn_cidr_t cidr;

    /* Reject newlines, CR, control chars, and shell metachars in CIDR */
    assert(kira_vpn_parse_cidr("10.0.0.1/24\n", true, &cidr) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("10.0.0.1/24\r", true, &cidr) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("10.0.0.1/24;id", true, &cidr) == KIRA_VPN_ERR_ADDR_INVALID);
    assert(kira_vpn_parse_cidr("10.0.0.1/24$(id)", true, &cidr) == KIRA_VPN_ERR_ADDR_INVALID);

    /* Reject embedded CR and control chars in config text */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = vpn.kiraos.dev:51820\rPostUp = id\n",
        cfg) == KIRA_VPN_ERR_SYNTAX);
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = vpn.kiraos.dev\x07:51820\n",
        cfg) == KIRA_VPN_ERR_SYNTAX);

    /* Reject shell metachars in endpoint */
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = vpn$(id).kiraos.dev:51820\n",
        cfg) == KIRA_VPN_ERR_ENDPOINT_INVALID);
    assert(kira_vpn_parse_config(
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = 198.51.100.10:51820|nc\n",
        cfg) == KIRA_VPN_ERR_ENDPOINT_INVALID);

    /* Struct-level injection defense in validate_config & format_config */
    const char *valid_conf =
        "[Interface]\n"
        "PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n"
        "Address = 10.8.0.2/24\n"
        "[Peer]\n"
        "PublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\n"
        "Endpoint = 198.51.100.10:51820\n"
        "AllowedIPs = 0.0.0.0/0\n";
    assert(kira_vpn_parse_config(valid_conf, cfg) == KIRA_VPN_OK);

    *poisoned = *cfg;
    char out_buf[1024];
    size_t out_len = 0U;
    strcpy(poisoned->peers[0].endpoint.raw, "198.51.100.10:51820\nPostUp = /bin/sh");
    assert(kira_vpn_validate_config(poisoned) == KIRA_VPN_ERR_ENDPOINT_INVALID);
    assert(kira_vpn_format_config(poisoned, false, out_buf, sizeof(out_buf), &out_len) ==
           KIRA_VPN_ERR_ENDPOINT_INVALID);

    *poisoned = *cfg;
    strcpy(poisoned->iface.addresses[0].text, "10.8.0.2/24\nPostUp = id");
    assert(kira_vpn_validate_config(poisoned) == KIRA_VPN_ERR_ADDR_INVALID);

    *poisoned = *cfg;
    strcpy(poisoned->peers[0].allowed_ips[0].text, "0.0.0.0/0;id");
    assert(kira_vpn_validate_config(poisoned) == KIRA_VPN_ERR_ADDR_INVALID);

    /* O_NOFOLLOW defense in kira_vpn_parse_config_file */
    const char *real_path = "./build/kira_vpn_real.conf";
    const char *link_path = "./build/kira_vpn_link.conf";
    unlink(real_path);
    unlink(link_path);
    FILE *fp = fopen(real_path, "wb");
    assert(fp != NULL);
    assert(fwrite(valid_conf, 1U, strlen(valid_conf), fp) == strlen(valid_conf));
    fclose(fp);
    assert(symlink(real_path, link_path) == 0);
    assert(kira_vpn_parse_config_file(real_path, cfg) == KIRA_VPN_OK);
    assert(kira_vpn_parse_config_file(link_path, cfg) == KIRA_VPN_ERR_IO);
    unlink(link_path);
    unlink(real_path);

    free(poisoned);
    free(cfg);
    printf("[PASS] Config injection & O_NOFOLLOW symlink defense\n");
}

int main(void) {
    test_base64_32byte_keys();
    test_cidr_parsing_and_matching();
    test_conf_parser_full_and_roundtrip();
    test_conf_parser_error_cases();
    test_tunnel_state_machine();
    test_killswitch_strict_and_on_drop();
    test_diagnostic_strings();
    test_config_injection_and_symlink_defense();
    printf("ALL KIRA_VPN TESTS PASSED (8/8 suites)\n");
    return 0;
}
