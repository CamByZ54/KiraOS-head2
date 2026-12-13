#ifndef KIRA_VPN_H
#define KIRA_VPN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_VPN_VERSION              "1.2.0"

/* WireGuard key constants */
#define KIRA_VPN_KEY_BYTES            32U
#define KIRA_VPN_KEY_B64_LEN          44U
#define KIRA_VPN_KEY_B64_BUF          45U

/* Configuration limits */
#define KIRA_VPN_MAX_ADDRESSES        8U
#define KIRA_VPN_MAX_DNS              8U
#define KIRA_VPN_MAX_PEERS            16U
#define KIRA_VPN_MAX_ALLOWED_IPS      16U
#define KIRA_VPN_MAX_ADDR_STR         64U
#define KIRA_VPN_MAX_HOST_STR         128U
#define KIRA_VPN_MAX_ENDPOINT_STR     144U
#define KIRA_VPN_MAX_REASON_STR       128U

typedef enum {
    KIRA_VPN_OK                     =  0,
    KIRA_VPN_ERR_INVAL              = -1,
    KIRA_VPN_ERR_SYNTAX             = -2,
    KIRA_VPN_ERR_SECTION            = -3,
    KIRA_VPN_ERR_KEY_INVALID        = -4,
    KIRA_VPN_ERR_MISSING_FIELD      = -5,
    KIRA_VPN_ERR_ADDR_INVALID       = -6,
    KIRA_VPN_ERR_PORT_INVALID       = -7,
    KIRA_VPN_ERR_ENDPOINT_INVALID   = -8,
    KIRA_VPN_ERR_OVERFLOW           = -9,
    KIRA_VPN_ERR_STATE              = -10,
    KIRA_VPN_ERR_NO_CONFIG          = -11,
    KIRA_VPN_ERR_BUFFER             = -12,
    KIRA_VPN_ERR_IO                 = -13
} kira_vpn_err_t;

typedef enum {
    KIRA_VPN_AF_NONE = 0,
    KIRA_VPN_AF_IPV4 = 4,
    KIRA_VPN_AF_IPV6 = 6
} kira_vpn_af_t;

typedef struct {
    kira_vpn_af_t family;
    uint8_t       bytes[16];     /* 4 bytes used for IPv4, 16 for IPv6 */
    uint8_t       prefix_len;    /* 0..32 for IPv4, 0..128 for IPv6; 32/128 for bare IP */
    bool          has_prefix;
    char          text[KIRA_VPN_MAX_ADDR_STR];
} kira_vpn_cidr_t;

typedef struct {
    bool          present;
    char          raw[KIRA_VPN_MAX_ENDPOINT_STR];
    char          host[KIRA_VPN_MAX_HOST_STR];
    uint16_t      port;
    bool          host_is_ip;
    kira_vpn_cidr_t host_ip;     /* Populated if host is a literal IPv4/IPv6 */
} kira_vpn_endpoint_t;

typedef struct {
    bool          has_private_key;
    char          private_key_b64[KIRA_VPN_KEY_B64_BUF];
    uint8_t       private_key[KIRA_VPN_KEY_BYTES];

    kira_vpn_cidr_t addresses[KIRA_VPN_MAX_ADDRESSES];
    size_t        address_count;

    kira_vpn_cidr_t dns[KIRA_VPN_MAX_DNS];
    size_t        dns_count;

    uint16_t      listen_port;   /* 0 if unspecified */
    bool          has_listen_port;

    uint16_t      mtu;           /* 0 if unspecified */
    bool          has_mtu;
} kira_vpn_interface_t;

typedef struct {
    bool          has_public_key;
    char          public_key_b64[KIRA_VPN_KEY_B64_BUF];
    uint8_t       public_key[KIRA_VPN_KEY_BYTES];

    bool          has_preshared_key;
    char          preshared_key_b64[KIRA_VPN_KEY_B64_BUF];
    uint8_t       preshared_key[KIRA_VPN_KEY_BYTES];

    kira_vpn_endpoint_t endpoint;

    kira_vpn_cidr_t allowed_ips[KIRA_VPN_MAX_ALLOWED_IPS];
    size_t        allowed_ip_count;

    uint16_t      persistent_keepalive; /* 0 = disabled */
    bool          has_persistent_keepalive;
} kira_vpn_peer_t;

typedef struct {
    bool                 has_interface;
    kira_vpn_interface_t iface;
    kira_vpn_peer_t      peers[KIRA_VPN_MAX_PEERS];
    size_t               peer_count;
} kira_vpn_config_t;

/* Tunnel connection state */
typedef enum {
    KIRA_VPN_STATE_DISCONNECTED = 0,
    KIRA_VPN_STATE_CONNECTING   = 1,
    KIRA_VPN_STATE_CONNECTED    = 2
} kira_vpn_state_t;

/* Kill-switch policy modes */
typedef enum {
    KIRA_VPN_KS_OFF     = 0,  /* Never block traffic */
    KIRA_VPN_KS_ON_DROP = 1,  /* Engage lockdown if an active tunnel drops unexpectedly */
    KIRA_VPN_KS_STRICT  = 2   /* Block all non-tunnel traffic whenever state != CONNECTED */
} kira_vpn_killswitch_mode_t;

typedef enum {
    KIRA_VPN_PROTO_ANY  = 0,
    KIRA_VPN_PROTO_UDP  = 17,
    KIRA_VPN_PROTO_TCP  = 6,
    KIRA_VPN_PROTO_ICMP = 1
} kira_vpn_proto_t;

typedef enum {
    KIRA_VPN_ACTION_ALLOW = 0,
    KIRA_VPN_ACTION_BLOCK = 1
} kira_vpn_action_t;

typedef enum {
    KIRA_VPN_REASON_KILLSWITCH_OFF = 0,
    KIRA_VPN_REASON_TUNNEL_ACTIVE,
    KIRA_VPN_REASON_LOOPBACK_EXEMPT,
    KIRA_VPN_REASON_LAN_EXEMPT,
    KIRA_VPN_REASON_ENDPOINT_EXEMPT,
    KIRA_VPN_REASON_KS_DISCONNECTED,
    KIRA_VPN_REASON_KS_CONNECTING,
    KIRA_VPN_REASON_KS_DROPPED,
    KIRA_VPN_REASON_DNS_LEAK_BLOCKED,
    KIRA_VPN_REASON_INVALID_PACKET
} kira_vpn_reason_t;

typedef struct {
    kira_vpn_killswitch_mode_t mode;
    bool                       allow_loopback;       /* Default: true */
    bool                       allow_lan;            /* Default: false */
    bool                       allow_vpn_endpoint;   /* Default: true (UDP handshake) */
    bool                       block_dns_leaks;      /* Default: true when KS active */
} kira_vpn_killswitch_policy_t;

typedef struct {
    const char      *dst_ip;       /* Destination IPv4 or IPv6 literal string */
    uint16_t         dst_port;
    kira_vpn_proto_t proto;
    bool             via_tunnel;   /* True if egressing via wg0 tunnel interface */
} kira_vpn_packet_t;

typedef struct {
    kira_vpn_action_t action;
    kira_vpn_reason_t reason;
} kira_vpn_decision_t;

typedef void (*kira_vpn_state_cb_t)(kira_vpn_state_t old_state,
                                    kira_vpn_state_t new_state,
                                    void *user_data);

typedef struct {
    kira_vpn_state_t             state;
    bool                         config_loaded;
    kira_vpn_config_t            config;
    kira_vpn_killswitch_policy_t ks_policy;

    bool                         dropped_lockdown;   /* True after unexpected drop */
    size_t                       active_peer_index;
    uint64_t                     connected_since_ms;
    uint64_t                     last_handshake_ms;
    uint64_t                     rx_bytes;
    uint64_t                     tx_bytes;
    uint32_t                     transition_count;
    char                         last_error[KIRA_VPN_MAX_REASON_STR];

    kira_vpn_state_cb_t          state_cb;
    void                        *state_cb_user_data;
} kira_vpn_manager_t;

/* -------------------------------------------------------------------------
 * Base64 32-Byte WireGuard Key Validation & Encoding/Decoding
 * ------------------------------------------------------------------------- */

/* Validate a WireGuard Base64 32-byte key (strict RFC 4648 + non-zero check). */
kira_vpn_err_t kira_vpn_key_validate(const char *b64_key);

/* Decode a validated WireGuard Base64 key into 32 raw bytes. */
kira_vpn_err_t kira_vpn_key_decode(const char *b64_key,
                                   uint8_t out_key[KIRA_VPN_KEY_BYTES]);

/* Encode 32 raw bytes into canonical 44-char WireGuard Base64 (+ NUL). */
kira_vpn_err_t kira_vpn_key_encode(const uint8_t key[KIRA_VPN_KEY_BYTES],
                                   char out_b64[KIRA_VPN_KEY_B64_BUF]);

/* -------------------------------------------------------------------------
 * IP / CIDR Parsing & Matching Helpers
 * ------------------------------------------------------------------------- */

/* Parse an IPv4 or IPv6 address with optional /prefix CIDR suffix. */
kira_vpn_err_t kira_vpn_parse_cidr(const char *str,
                                   bool require_prefix,
                                   kira_vpn_cidr_t *out);

/* Return true if address `addr` falls within network `net`. */
bool kira_vpn_cidr_contains(const kira_vpn_cidr_t *net,
                            const kira_vpn_cidr_t *addr);

/* -------------------------------------------------------------------------
 * WireGuard .conf Parser & Formatter
 * ------------------------------------------------------------------------- */

/* Parse a WireGuard .conf text buffer into `out_cfg`. */
kira_vpn_err_t kira_vpn_parse_config(const char *conf_text,
                                     kira_vpn_config_t *out_cfg);

/* Load and parse a WireGuard .conf file from disk. */
kira_vpn_err_t kira_vpn_parse_config_file(const char *path,
                                          kira_vpn_config_t *out_cfg);

/* Validate an already-populated config structure. */
kira_vpn_err_t kira_vpn_validate_config(const kira_vpn_config_t *cfg);

/* Serialize a config back into WireGuard .conf format. */
kira_vpn_err_t kira_vpn_format_config(const kira_vpn_config_t *cfg,
                                      bool redact_private_key,
                                      char *out_buf,
                                      size_t buf_size,
                                      size_t *out_len);

/* -------------------------------------------------------------------------
 * Tunnel State & Kill-Switch Manager
 * ------------------------------------------------------------------------- */

/* Initialize manager in DISCONNECTED state with default policy (KS_OFF). */
kira_vpn_err_t kira_vpn_manager_init(kira_vpn_manager_t *mgr);

/* Attach an optional state-transition callback. */
void kira_vpn_manager_set_callback(kira_vpn_manager_t *mgr,
                                   kira_vpn_state_cb_t cb,
                                   void *user_data);

/* Load a validated WireGuard config into the manager (must be DISCONNECTED). */
kira_vpn_err_t kira_vpn_manager_load_config(kira_vpn_manager_t *mgr,
                                            const kira_vpn_config_t *cfg);

/* Parse and load a WireGuard .conf string directly into the manager. */
kira_vpn_err_t kira_vpn_manager_load_conf_str(kira_vpn_manager_t *mgr,
                                              const char *conf_text);

/* Configure kill-switch policy. */
kira_vpn_err_t kira_vpn_manager_set_killswitch(
    kira_vpn_manager_t *mgr,
    const kira_vpn_killswitch_policy_t *policy);

/* Return a default kill-switch policy initialized for `mode`. */
kira_vpn_killswitch_policy_t kira_vpn_default_killswitch_policy(
    kira_vpn_killswitch_mode_t mode);

/* State transitions:
 *   DISCONNECTED -> CONNECTING (start_connect)
 *   CONNECTING   -> CONNECTED  (mark_connected)
 *   CONNECTED    -> CONNECTING (reconnect)
 *   ANY          -> DISCONNECTED (disconnect: intentional; notify_drop: unexpected)
 */
kira_vpn_err_t kira_vpn_manager_connect(kira_vpn_manager_t *mgr,
                                        size_t peer_index);

kira_vpn_err_t kira_vpn_manager_mark_connected(kira_vpn_manager_t *mgr,
                                               uint64_t now_ms);

kira_vpn_err_t kira_vpn_manager_reconnect(kira_vpn_manager_t *mgr,
                                          size_t peer_index);

kira_vpn_err_t kira_vpn_manager_disconnect(kira_vpn_manager_t *mgr);

kira_vpn_err_t kira_vpn_manager_notify_drop(kira_vpn_manager_t *mgr,
                                            const char *reason);

/* Clear unexpected-drop lockdown state (e.g., user explicitly resets). */
kira_vpn_err_t kira_vpn_manager_reset_lockdown(kira_vpn_manager_t *mgr);

/* Update runtime handshake and traffic counters (only while CONNECTED). */
kira_vpn_err_t kira_vpn_manager_update_stats(kira_vpn_manager_t *mgr,
                                             uint64_t handshake_ms,
                                             uint64_t rx_bytes,
                                             uint64_t tx_bytes);

/* Return true if the kill-switch is currently actively blocking non-tunnel egress. */
bool kira_vpn_manager_is_killswitch_engaged(const kira_vpn_manager_t *mgr);

/* Evaluate whether an outbound packet should be allowed or blocked. */
kira_vpn_decision_t kira_vpn_manager_eval_egress(const kira_vpn_manager_t *mgr,
                                                 const kira_vpn_packet_t *pkt);

/* -------------------------------------------------------------------------
 * Human-Readable Diagnostic Strings
 * ------------------------------------------------------------------------- */

const char *kira_vpn_err_str(kira_vpn_err_t err);
const char *kira_vpn_state_str(kira_vpn_state_t state);
const char *kira_vpn_ks_mode_str(kira_vpn_killswitch_mode_t mode);
const char *kira_vpn_action_str(kira_vpn_action_t action);
const char *kira_vpn_reason_str(kira_vpn_reason_t reason);


/* -------------------------------------------------------------------------
 * Wave 47 N208: Kira-NetworkExtension-VPN (Per-App NetNS Tunnel & Kill-Switch)
 * ------------------------------------------------------------------------- */

typedef enum {
    KIRA_W47_VPN_DOWN              = 0,
    KIRA_W47_VPN_CONNECTING        = 1,
    KIRA_W47_VPN_UP                = 2,
    KIRA_W47_VPN_KILLSWITCH_LOCKED = 3
} kira_w47_vpn_state_t;

typedef struct kira_w47_netext_policy {
    char     app_id[64];
    char     bind_iface[16];
    uint32_t netns_id;
    uint8_t  state;
    uint8_t  killswitch_enabled;
    uint8_t  allow_lan_bypass;
    uint64_t dropped_packets;
} kira_w47_netext_policy_t;

/* Initialize a per-app NetworkExtension VPN policy with strict validation. */
int kira_w47_netext_init(kira_w47_netext_policy_t *pol,
                         const char *app_id,
                         const char *bind_iface,
                         uint32_t netns_id,
                         uint8_t killswitch);

/* Transition tunnel state; automatically engages KILLSWITCH_LOCKED on UP->DOWN drop. */
int kira_w47_netext_on_tunnel_event(kira_w47_netext_policy_t *pol,
                                    uint8_t new_state);

/* Fail-closed egress evaluation: returns 0 (ALLOW) or -EPERM (DROP). */
int kira_w47_netext_eval_egress(kira_w47_netext_policy_t *pol,
                                const char *egress_iface,
                                uint8_t is_lan);

/* Self-test verifying tunnel allow, bypass rejection, kill-switch lock, and iface validation. */
int kira_w47_netext_vpn_selftest(void);

#endif /* KIRA_VPN_H */
