#ifndef KIRA_PERM_H
#define KIRA_PERM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_PERM_VERSION          "1.8.0"

#define KIRA_PERM_MAX_APPS         64
#define KIRA_PERM_APP_ID_MAX       64
#define KIRA_PERM_AUDIT_CAPACITY   256
#define KIRA_PERM_DETAIL_MAX       96

#define KIRA_PERM_BIT(p)           (1u << (unsigned)(p))

/* --------------------------------------------------------------------------
 * Status Codes & Enumerations
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_PERM_OK               =  0,
    KIRA_PERM_ERR_INVALID      = -1,
    KIRA_PERM_ERR_NOT_FOUND    = -2,
    KIRA_PERM_ERR_EXISTS       = -3,
    KIRA_PERM_ERR_FULL         = -4,
    KIRA_PERM_ERR_DENIED       = -5,
    KIRA_PERM_ERR_BUF_TOO_SMALL = -6
} kira_perm_err_t;

typedef enum {
    KIRA_PERM_CAMERA    = 0,
    KIRA_PERM_MIC       = 1,
    KIRA_PERM_LOCATION  = 2,
    KIRA_PERM_FILES     = 3,
    KIRA_PERM_NETWORK   = 4,
    KIRA_PERM_GPU       = 5,
    KIRA_PERM_CLIPBOARD = 6,
    KIRA_PERM_COUNT     = 7
} kira_perm_t;

typedef enum {
    KIRA_PERM_STATE_DENIED  = 0, /* Default-deny policy */
    KIRA_PERM_STATE_GRANTED = 1, /* Persistent grant (or until optional TTL) */
    KIRA_PERM_STATE_ONCE    = 2, /* Single-use token; transitions ONCE -> PROMPT */
    KIRA_PERM_STATE_PROMPT  = 3  /* Requires interactive user approval */
} kira_perm_state_t;

typedef enum {
    KIRA_PERM_DECISION_DENY            = 0,
    KIRA_PERM_DECISION_ALLOW           = 1,
    KIRA_PERM_DECISION_PROMPT_REQUIRED = 2
} kira_perm_decision_code_t;

typedef enum {
    KIRA_PERM_AUDIT_APP_REGISTERED      = 0,
    KIRA_PERM_AUDIT_APP_UNREGISTERED    = 1,
    KIRA_PERM_AUDIT_STATE_CHANGED       = 2,
    KIRA_PERM_AUDIT_REVOKED_ALL         = 3,
    KIRA_PERM_AUDIT_ALLOW               = 4,
    KIRA_PERM_AUDIT_ALLOW_ONCE_CONSUMED = 5,
    KIRA_PERM_AUDIT_DENY                = 6,
    KIRA_PERM_AUDIT_DENY_UNREGISTERED   = 7,
    KIRA_PERM_AUDIT_DENY_EXPIRED        = 8,
    KIRA_PERM_AUDIT_PROMPT_REQUIRED     = 9,
    KIRA_PERM_AUDIT_PROMPT_GRANTED      = 10,
    KIRA_PERM_AUDIT_PROMPT_ALLOW_ONCE   = 11,
    KIRA_PERM_AUDIT_PROMPT_DENIED       = 12,
    KIRA_PERM_AUDIT_PROMPT_DEFERRED     = 13
} kira_perm_audit_action_t;

/* --------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------- */

/* Optional interactive prompt callback invoked when an app requests a
 * permission currently in KIRA_PERM_STATE_PROMPT.
 * Return the user's chosen state (GRANTED, ONCE, DENIED, or PROMPT if dismissed). */
typedef kira_perm_state_t (*kira_perm_prompt_cb_t)(
    const char *app_id,
    kira_perm_t perm,
    void *user_data
);

/* Per-permission slot inside an app's capability table. */
typedef struct {
    kira_perm_state_t state;
    uint64_t          token_id;       /* Non-zero while GRANTED or ONCE */
    uint64_t          updated_at_ms;
    uint64_t          expires_at_ms;  /* 0 = no expiration */
    uint64_t          last_used_ms;
    uint64_t          use_count;
} kira_perm_slot_t;

/* Registered application permission record. */
typedef struct {
    bool             active;
    char             app_id[KIRA_PERM_APP_ID_MAX];
    uint32_t         uid;
    uint64_t         registered_at_ms;
    kira_perm_slot_t slots[KIRA_PERM_COUNT];
} kira_perm_app_t;

/* Outcome of a broker capability request or read-only check. */
typedef struct {
    bool                      allowed;
    kira_perm_decision_code_t code;
    kira_perm_state_t         prev_state;
    kira_perm_state_t         next_state;
    uint64_t                  token_id;
    uint64_t                  audit_seq;
} kira_perm_decision_t;

/* Single entry in the bounded audit ring buffer. */
typedef struct {
    uint64_t                 seq;           /* 1-based monotonic sequence */
    uint64_t                 timestamp_ms;
    char                     app_id[KIRA_PERM_APP_ID_MAX];
    kira_perm_t              perm;
    kira_perm_audit_action_t action;
    kira_perm_state_t        prev_state;
    kira_perm_state_t        new_state;
    bool                     allowed;
    uint64_t                 token_id;
    char                     detail[KIRA_PERM_DETAIL_MAX];
} kira_perm_audit_entry_t;

/* Aggregate broker statistics. */
typedef struct {
    size_t   registered_apps;
    uint64_t total_allows;
    uint64_t total_denies;
    uint64_t total_once_consumed;
    uint64_t total_prompts;
    size_t   audit_stored;
    uint64_t audit_total;
    uint64_t audit_dropped;
} kira_perm_stats_t;

/* Bounded audit ring buffer. */
typedef struct {
    kira_perm_audit_entry_t entries[KIRA_PERM_AUDIT_CAPACITY];
    size_t                  head;         /* Next write slot */
    size_t                  count;        /* Currently retained entries */
    uint64_t                total_events; /* Monotonic total written */
    uint64_t                dropped;      /* Overwritten oldest entries */
} kira_perm_audit_log_t;

/* Runtime Permission & Capability Broker state (100% stack/static friendly). */
typedef struct {
    kira_perm_app_t       apps[KIRA_PERM_MAX_APPS];
    size_t                app_count;
    uint64_t              next_token_id;
    kira_perm_prompt_cb_t prompt_cb;
    void                 *prompt_user_data;
    kira_perm_audit_log_t audit;
    uint64_t              total_allows;
    uint64_t              total_denies;
    uint64_t              total_once_consumed;
    uint64_t              total_prompts;
} kira_perm_broker_t;

/* --------------------------------------------------------------------------
 * Broker Lifecycle & Configuration
 * -------------------------------------------------------------------------- */

kira_perm_err_t kira_perm_broker_init(kira_perm_broker_t *broker);

kira_perm_err_t kira_perm_set_prompt_callback(
    kira_perm_broker_t *broker,
    kira_perm_prompt_cb_t cb,
    void *user_data
);

/* --------------------------------------------------------------------------
 * Application Registration
 * -------------------------------------------------------------------------- */

/* Registers an app with strict default-deny across all permissions. */
kira_perm_err_t kira_perm_register_app(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint32_t uid,
    uint64_t now_ms
);

kira_perm_err_t kira_perm_unregister_app(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms
);

bool kira_perm_has_app(const kira_perm_broker_t *broker, const char *app_id);

size_t kira_perm_app_count(const kira_perm_broker_t *broker);

kira_perm_err_t kira_perm_get_app(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_app_t *out_app
);

/* --------------------------------------------------------------------------
 * Permission Policy Management
 * -------------------------------------------------------------------------- */

/* Sets a permission state with optional expiration (ttl_ms == 0 means no TTL). */
kira_perm_err_t kira_perm_set_state(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    kira_perm_state_t state,
    uint64_t now_ms,
    uint64_t ttl_ms,
    const char *reason
);

kira_perm_err_t kira_perm_get_state(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    kira_perm_state_t *out_state
);

kira_perm_err_t kira_perm_grant(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
);

kira_perm_err_t kira_perm_grant_once(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
);

kira_perm_err_t kira_perm_deny(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
);

kira_perm_err_t kira_perm_set_prompt(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms
);

/* Revokes every permission for an app back to KIRA_PERM_STATE_DENIED. */
kira_perm_err_t kira_perm_revoke_all(
    kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms,
    const char *reason
);

/* Expires any timed GRANTED/ONCE slots whose expires_at_ms <= now_ms back to
 * KIRA_PERM_STATE_DENIED. Returns number of expired slots via out_expired. */
kira_perm_err_t kira_perm_prune_expired(
    kira_perm_broker_t *broker,
    uint64_t now_ms,
    size_t *out_expired
);

/* --------------------------------------------------------------------------
 * Runtime Capability Enforcement
 * -------------------------------------------------------------------------- */

/* Non-mutating check: inspects effective permission without consuming ONCE
 * tokens, invoking prompt callbacks, or writing to the audit log. */
kira_perm_err_t kira_perm_check(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms,
    kira_perm_decision_t *out_decision
);

/* Enforcing runtime request:
 * - Unregistered apps are denied (default-deny).
 * - DENIED -> DENY.
 * - GRANTED -> ALLOW (unless expired -> DENIED).
 * - ONCE -> ALLOW and consumes the one-time token (ONCE -> PROMPT).
 * - PROMPT -> invokes prompt callback if set; otherwise PROMPT_REQUIRED (not allowed).
 * Every request is recorded in the bounded audit trail. */
kira_perm_err_t kira_perm_request(
    kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_t perm,
    uint64_t now_ms,
    kira_perm_decision_t *out_decision
);

/* Returns bitmask of permissions currently ALLOW-able (GRANTED or ONCE,
 * non-expired) for the given app. Returns 0 for unregistered/invalid apps. */
uint32_t kira_perm_effective_mask(
    const kira_perm_broker_t *broker,
    const char *app_id,
    uint64_t now_ms
);

/* --------------------------------------------------------------------------
 * Bounded Audit Trail & Statistics
 * -------------------------------------------------------------------------- */

size_t kira_perm_audit_count(const kira_perm_broker_t *broker);
uint64_t kira_perm_audit_total(const kira_perm_broker_t *broker);
uint64_t kira_perm_audit_dropped(const kira_perm_broker_t *broker);

/* Retrieves retained entry by chronological index (0 = oldest retained,
 * count - 1 = newest). */
kira_perm_err_t kira_perm_audit_get(
    const kira_perm_broker_t *broker,
    size_t index,
    kira_perm_audit_entry_t *out_entry
);

/* Copies up to max_entries most recent audit entries in newest-first order. */
kira_perm_err_t kira_perm_audit_get_recent(
    const kira_perm_broker_t *broker,
    kira_perm_audit_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
);

/* Copies up to max_entries retained audit entries matching app_id in
 * chronological (oldest-to-newest) order. */
kira_perm_err_t kira_perm_audit_filter_app(
    const kira_perm_broker_t *broker,
    const char *app_id,
    kira_perm_audit_entry_t *out_entries,
    size_t max_entries,
    size_t *out_count
);

kira_perm_err_t kira_perm_audit_clear(kira_perm_broker_t *broker);

kira_perm_err_t kira_perm_get_stats(
    const kira_perm_broker_t *broker,
    kira_perm_stats_t *out_stats
);

/* --------------------------------------------------------------------------
 * String & Formatting Helpers
 * -------------------------------------------------------------------------- */

const char *kira_perm_name(kira_perm_t perm);
bool kira_perm_from_name(const char *name, kira_perm_t *out_perm);

const char *kira_perm_state_name(kira_perm_state_t state);
bool kira_perm_state_from_name(const char *name, kira_perm_state_t *out_state);

const char *kira_perm_decision_name(kira_perm_decision_code_t code);
const char *kira_perm_audit_action_name(kira_perm_audit_action_t action);
const char *kira_perm_err_name(kira_perm_err_t err);

kira_perm_err_t kira_perm_format_audit_entry(
    const kira_perm_audit_entry_t *entry,
    char *buf,
    size_t buf_size
);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PERM_H */
