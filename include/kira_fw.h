#ifndef KIRA_FW_H
#define KIRA_FW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_FW_MAX_APPS          32
#define KIRA_FW_MAX_RULES_PER_APP 32
#define KIRA_FW_APP_ID_LEN        48
#define KIRA_FW_COMMENT_LEN       48
#define KIRA_FW_LOG_CAP           64
#define KIRA_FW_GLOBAL_APP_ID     "*"

typedef enum {
    KIRA_FW_DIR_ANY = 0,
    KIRA_FW_DIR_IN  = 1,
    KIRA_FW_DIR_OUT = 2
} kira_fw_dir_t;

typedef enum {
    KIRA_FW_PROTO_ANY = 0,
    KIRA_FW_PROTO_TCP = 1,
    KIRA_FW_PROTO_UDP = 2
} kira_fw_proto_t;

typedef enum {
    KIRA_FW_ACTION_DENY  = 0,
    KIRA_FW_ACTION_ALLOW = 1,
    KIRA_FW_ACTION_LOG   = 2
} kira_fw_action_t;

/* IPv4 CIDR block stored in host byte order.
 * network is always canonicalized as (ip & mask). */
typedef struct {
    uint32_t network;
    uint32_t mask;
    uint8_t  prefix_len;
} kira_fw_cidr_t;

/* Specification used when adding or inserting a firewall rule.
 * port_min == 0 && port_max == 0 matches any port (0..65535). */
typedef struct {
    kira_fw_dir_t    direction;
    kira_fw_proto_t  proto;
    kira_fw_cidr_t   cidr;
    uint16_t         port_min;
    uint16_t         port_max;
    kira_fw_action_t action;
    bool             enabled;
    const char      *comment;
} kira_fw_rule_spec_t;

typedef struct {
    uint32_t         id;
    bool             enabled;
    kira_fw_dir_t    direction;
    kira_fw_proto_t  proto;
    kira_fw_cidr_t   cidr;
    uint16_t         port_min;
    uint16_t         port_max;
    kira_fw_action_t action;
    uint64_t         hit_count;
    uint64_t         byte_count;
    char             comment[KIRA_FW_COMMENT_LEN];
} kira_fw_rule_t;

typedef struct {
    uint64_t total_evals;
    uint64_t allowed_packets;
    uint64_t denied_packets;
    uint64_t logged_packets;
    uint64_t default_allowed_packets;
    uint64_t default_denied_packets;
    uint64_t total_bytes;
} kira_fw_stats_t;

typedef struct {
    bool             in_use;
    uint32_t         app_hash;
    char             app_id[KIRA_FW_APP_ID_LEN];
    kira_fw_action_t default_action; /* Must be ALLOW or DENY; default is DENY */
    kira_fw_rule_t   rules[KIRA_FW_MAX_RULES_PER_APP];
    size_t           rule_count;
    kira_fw_stats_t  stats;
} kira_fw_app_policy_t;

typedef struct {
    const char     *app_id;
    kira_fw_dir_t   direction;     /* Must be IN or OUT */
    kira_fw_proto_t proto;         /* Must be TCP or UDP */
    uint32_t        remote_ip;     /* Host byte order */
    uint16_t        remote_port;
    uint16_t        local_port;
    uint32_t        payload_bytes;
} kira_fw_packet_t;

typedef struct {
    kira_fw_action_t action;            /* Final terminating action: ALLOW or DENY */
    bool             logged;            /* True if at least one LOG rule matched */
    bool             is_default_policy; /* True if no terminating rule matched */
    bool             matched_global;    /* True if a global ("*") rule decided the verdict */
    uint32_t         matched_rule_id;   /* Terminating rule ID, or 0 if default policy */
    uint32_t         log_rule_id;       /* Last LOG rule ID matched, or 0 if none */
} kira_fw_verdict_t;

typedef struct {
    uint64_t         seq;
    char             app_id[KIRA_FW_APP_ID_LEN];
    uint32_t         rule_id;
    kira_fw_dir_t    direction;
    kira_fw_proto_t  proto;
    uint32_t         remote_ip;
    uint16_t         remote_port;
    uint32_t         payload_bytes;
    kira_fw_action_t action;
} kira_fw_log_entry_t;

typedef void (*kira_fw_log_cb_t)(const kira_fw_log_entry_t *entry, void *user_data);

typedef struct {
    kira_fw_action_t     default_action; /* Sandbox default: KIRA_FW_ACTION_DENY */
    uint32_t             next_rule_id;
    kira_fw_app_policy_t apps[KIRA_FW_MAX_APPS];
    size_t               app_count;
    kira_fw_rule_t       global_rules[KIRA_FW_MAX_RULES_PER_APP];
    size_t               global_rule_count;
    kira_fw_stats_t      global_stats;
    kira_fw_log_entry_t  logs[KIRA_FW_LOG_CAP];
    size_t               log_head;
    size_t               log_count;
    uint64_t             log_seq;
    kira_fw_log_cb_t     log_cb;
    void                *log_cb_user;
} kira_fw_engine_t;

/* --- IPv4 & CIDR Utilities --- */

/* Returns the host-byte-order netmask for prefix_len (0..32). */
uint32_t kira_fw_cidr_mask(uint8_t prefix_len);

/* Parses a dotted-quad IPv4 address (e.g. "192.168.1.10") into host byte order.
 * Rejects leading zeros (except "0"), whitespace, signs, and out-of-range octets.
 * Returns 0 on success, -1 on error. */
int kira_fw_parse_ipv4(const char *str, uint32_t *out_ip);

/* Formats a host-byte-order IPv4 address into dotted-quad notation.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_fw_format_ipv4(uint32_t ip, char *buf, size_t cap);

/* Parses an IPv4 CIDR string (e.g. "192.168.1.0/24", "127.0.0.0/8", "0.0.0.0/0")
 * or a bare IPv4 address (treated as /32). Canonicalizes network = ip & mask.
 * Returns 0 on success, -1 on error. */
int kira_fw_parse_cidr(const char *str, kira_fw_cidr_t *out_cidr);

/* Formats a CIDR block into canonical "<ip>/<prefix>" notation.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_fw_format_cidr(const kira_fw_cidr_t *cidr, char *buf, size_t cap);

/* Returns true if host-byte-order ip falls within cidr. */
bool kira_fw_cidr_contains(const kira_fw_cidr_t *cidr, uint32_t ip);

/* --- Engine Lifecycle & Policy Management --- */

/* Initializes the firewall engine with a default-deny sandbox policy.
 * Returns 0 on success, -1 on error. */
int kira_fw_engine_init(kira_fw_engine_t *eng);

/* Sets the engine-wide default action for unregistered apps or fallback.
 * Only KIRA_FW_ACTION_ALLOW and KIRA_FW_ACTION_DENY are valid.
 * Returns 0 on success, -1 on error. */
int kira_fw_set_default_action(kira_fw_engine_t *eng, kira_fw_action_t action);

/* Registers an optional callback invoked whenever a LOG rule matches. */
void kira_fw_set_log_callback(kira_fw_engine_t *eng,
                              kira_fw_log_cb_t cb,
                              void *user_data);

/* Registers a per-app policy slot with the given default action (ALLOW or DENY).
 * Returns 0 on success, -1 if invalid, full, or already registered. */
int kira_fw_register_app(kira_fw_engine_t *eng,
                         const char *app_id,
                         kira_fw_action_t default_action);

/* Removes an app and all its rules from the engine.
 * Returns 0 on success, -1 if not found or invalid. */
int kira_fw_unregister_app(kira_fw_engine_t *eng, const char *app_id);

/* Updates the default policy (ALLOW or DENY) for an already-registered app.
 * Returns 0 on success, -1 on error. */
int kira_fw_set_app_default_action(kira_fw_engine_t *eng,
                                   const char *app_id,
                                   kira_fw_action_t default_action);

/* --- Ordered Rule Management --- */

/* Appends a rule to an app's ordered rule list (auto-registers the app with
 * default-deny if not yet registered). Pass KIRA_FW_GLOBAL_APP_ID ("*") to
 * add a global rule evaluated after per-app rules.
 * Returns 0 on success, -1 on error. */
int kira_fw_add_rule(kira_fw_engine_t *eng,
                     const char *app_id,
                     const kira_fw_rule_spec_t *spec,
                     uint32_t *out_rule_id);

/* Inserts a rule at a specific 0-based index (<= current rule count).
 * Returns 0 on success, -1 on error. */
int kira_fw_insert_rule(kira_fw_engine_t *eng,
                        const char *app_id,
                        size_t index,
                        const kira_fw_rule_spec_t *spec,
                        uint32_t *out_rule_id);

/* Removes a rule by ID from an app (or global "*") rule list.
 * Returns 0 on success, -1 if not found. */
int kira_fw_remove_rule(kira_fw_engine_t *eng,
                        const char *app_id,
                        uint32_t rule_id);

/* Enables or disables a rule without removing it.
 * Returns 0 on success, -1 if not found. */
int kira_fw_set_rule_enabled(kira_fw_engine_t *eng,
                             const char *app_id,
                             uint32_t rule_id,
                             bool enabled);

/* Reorders an existing rule to new_index (0 .. rule_count - 1).
 * Returns 0 on success, -1 on error. */
int kira_fw_move_rule(kira_fw_engine_t *eng,
                      const char *app_id,
                      uint32_t rule_id,
                      size_t new_index);

/* Clears all rules for an app (or global "*") without unregistering the app.
 * Returns 0 on success, -1 if not found. */
int kira_fw_flush_app_rules(kira_fw_engine_t *eng, const char *app_id);

/* Looks up a rule by ID for inspection (hit counters, config).
 * Returns NULL if not found. */
const kira_fw_rule_t *kira_fw_get_rule(const kira_fw_engine_t *eng,
                                       const char *app_id,
                                       uint32_t rule_id);

/* --- Fast Packet-Tuple Evaluation & Telemetry --- */

/* Evaluates a packet tuple against ordered per-app rules, then global rules,
 * then the default-deny sandbox policy. Updates rule hit counters, byte counters,
 * aggregate statistics, and audit log entries for LOG rules.
 * Returns 0 on success, -1 if arguments or packet fields are invalid. */
int kira_fw_evaluate(kira_fw_engine_t *eng,
                     const kira_fw_packet_t *pkt,
                     kira_fw_verdict_t *out_verdict);

/* Resets all rule hit/byte counters and aggregate statistics to zero. */
void kira_fw_reset_counters(kira_fw_engine_t *eng);

/* Copies aggregate statistics for a specific app. Returns 0 on success, -1 if not found. */
int kira_fw_get_app_stats(const kira_fw_engine_t *eng,
                          const char *app_id,
                          kira_fw_stats_t *out_stats);

/* Copies aggregate statistics across the entire firewall engine. */
int kira_fw_get_global_stats(const kira_fw_engine_t *eng,
                             kira_fw_stats_t *out_stats);

/* --- Audit Log Ring Buffer --- */

size_t kira_fw_log_count(const kira_fw_engine_t *eng);

/* Retrieves the index-th oldest retained log entry (0 = oldest, count-1 = newest).
 * Returns 0 on success, -1 if out of range. */
int kira_fw_log_get(const kira_fw_engine_t *eng,
                    size_t index,
                    kira_fw_log_entry_t *out_entry);

void kira_fw_log_clear(kira_fw_engine_t *eng);

/* --- Formatting Helpers --- */

const char *kira_fw_dir_name(kira_fw_dir_t dir);
const char *kira_fw_proto_name(kira_fw_proto_t proto);
const char *kira_fw_action_name(kira_fw_action_t action);

/* Formats a compact single-line status summary for the KiraOS Control Center.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_fw_format_summary(const kira_fw_engine_t *eng, char *buf, size_t cap);

#endif
