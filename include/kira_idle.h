#ifndef KIRA_IDLE_H
#define KIRA_IDLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.2.0 Idle Timer, Sleep Inhibit & Screen-Lock Manager
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Provides:
 *   - Monotonic user activity tracking (keyboard, pointer, touch, gamepad, etc.)
 *   - Deterministic power-state machine: ACTIVE -> DIMMED -> LOCKED -> SUSPENDED
 *     with configurable timeouts and ordered intermediate transitions
 *   - Ref-counted inhibit tokens (INHIBIT_GAMING, INHIBIT_MEDIA, INHIBIT_DOWNLOAD)
 *     with per-token ref-counting, per-category ref-counting, optional TTL expiry,
 *     and granular dim/lock/suspend blocking masks
 *   - Manual lock, unlock, suspend, and resume controls with lock-screen protection
 *   - Next-deadline computation for tickless event-loop scheduling and state telemetry
 */

#define KIRA_IDLE_MAX_INHIBITORS    64U
#define KIRA_IDLE_OWNER_MAX         64U
#define KIRA_IDLE_REASON_MAX        128U

/* Status / error codes */
#define KIRA_IDLE_OK                 0
#define KIRA_IDLE_ERR_ARGS          -1
#define KIRA_IDLE_ERR_CONFIG        -2
#define KIRA_IDLE_ERR_STATE         -3
#define KIRA_IDLE_ERR_FULL          -4
#define KIRA_IDLE_ERR_NOT_FOUND     -5
#define KIRA_IDLE_ERR_INHIBITED     -6
#define KIRA_IDLE_ERR_TIME          -7

/* Power / idle states */
typedef enum {
    KIRA_IDLE_ACTIVE    = 0,
    KIRA_IDLE_DIMMED    = 1,
    KIRA_IDLE_LOCKED    = 2,
    KIRA_IDLE_SUSPENDED = 3,
    KIRA_IDLE_STATE_COUNT = 4
} kira_idle_state_t;

/* Ref-counted inhibit token categories */
typedef enum {
    INHIBIT_GAMING     = 0,
    INHIBIT_MEDIA      = 1,
    INHIBIT_DOWNLOAD   = 2,
    INHIBIT_KIND_COUNT = 3
} kira_inhibit_kind_t;

/* Bitmask specifying which transitions an inhibit token blocks */
#define KIRA_INHIBIT_BLOCK_NONE     0x00U
#define KIRA_INHIBIT_BLOCK_DIM      0x01U
#define KIRA_INHIBIT_BLOCK_LOCK     0x02U
#define KIRA_INHIBIT_BLOCK_SUSPEND  0x04U
#define KIRA_INHIBIT_BLOCK_ALL      (KIRA_INHIBIT_BLOCK_DIM | \
                                     KIRA_INHIBIT_BLOCK_LOCK | \
                                     KIRA_INHIBIT_BLOCK_SUSPEND)

/* User activity source categories */
typedef enum {
    KIRA_ACTIVITY_KEYBOARD = 0,
    KIRA_ACTIVITY_POINTER  = 1,
    KIRA_ACTIVITY_TOUCH    = 2,
    KIRA_ACTIVITY_GAMEPAD  = 3,
    KIRA_ACTIVITY_SYSTEM   = 4
} kira_activity_kind_t;

/* Reason for a state transition */
typedef enum {
    KIRA_IDLE_REASON_TIMEOUT  = 0,
    KIRA_IDLE_REASON_ACTIVITY = 1,
    KIRA_IDLE_REASON_INHIBIT  = 2,
    KIRA_IDLE_REASON_MANUAL   = 3,
    KIRA_IDLE_REASON_UNLOCK   = 4,
    KIRA_IDLE_REASON_RESUME   = 5
} kira_idle_reason_t;

/* State transition observer callback */
typedef void (*kira_idle_transition_cb_t)(kira_idle_state_t from_state,
                                          kira_idle_state_t to_state,
                                          kira_idle_reason_t reason,
                                          uint64_t timestamp_ms,
                                          void *user_data);

/* Configurable idle timeouts and policy */
typedef struct {
    uint64_t dim_timeout_ms;           /* 0 disables dimming */
    uint64_t lock_timeout_ms;          /* 0 disables auto-lock */
    uint64_t suspend_timeout_ms;       /* 0 disables auto-suspend */
    uint8_t  active_brightness_pct;    /* 1..100, default 100 */
    uint8_t  dim_brightness_pct;       /* 0..100, default 20 */
    bool     require_unlock_from_lock; /* default true: activity cannot bypass lock */
    bool     lock_on_resume;           /* default true: resume enters LOCKED */
    bool     reset_idle_on_uninhibit;  /* default false: if true, resets idle timer when last inhibit drops */
} kira_idle_config_t;

/* Individual ref-counted inhibit token entry */
typedef struct {
    uint32_t            token_id;
    kira_inhibit_kind_t kind;
    uint32_t            block_mask;
    uint32_t            ref_count;
    uint64_t            acquired_at_ms;
    uint64_t            expires_at_ms; /* 0 = no automatic expiry */
    bool                in_use;
    char                owner[KIRA_IDLE_OWNER_MAX];
    char                reason[KIRA_IDLE_REASON_MAX];
} kira_inhibit_token_t;

/* Cumulative manager statistics */
typedef struct {
    uint64_t total_activities;
    uint64_t total_transitions;
    uint64_t dim_count;
    uint64_t lock_count;
    uint64_t suspend_count;
    uint64_t unlock_count;
    uint64_t resume_count;
    uint64_t inhibits_acquired;
    uint64_t inhibits_released;
    uint64_t inhibits_expired;
    uint64_t time_in_state_ms[KIRA_IDLE_STATE_COUNT];
} kira_idle_stats_t;

/* Idle manager instance (100% static/stack-allocatable, zero heap usage) */
typedef struct {
    kira_idle_config_t        config;
    kira_idle_state_t         state;
    uint64_t                  last_activity_ms;
    uint64_t                  last_tick_ms;
    uint64_t                  state_entered_ms;
    kira_activity_kind_t      last_activity_kind;

    kira_inhibit_token_t      tokens[KIRA_IDLE_MAX_INHIBITORS];
    size_t                    active_token_count;
    uint32_t                  category_ref_count[INHIBIT_KIND_COUNT];
    uint32_t                  next_token_id;

    kira_idle_transition_cb_t on_transition;
    void                     *cb_user_data;
    kira_idle_stats_t         stats;
} kira_idle_manager_t;

/* Configuration & lifecycle */
void kira_idle_default_config(kira_idle_config_t *out_cfg);

int kira_idle_init(kira_idle_manager_t *mgr,
                   const kira_idle_config_t *cfg,
                   uint64_t now_ms);

int kira_idle_set_config(kira_idle_manager_t *mgr,
                         const kira_idle_config_t *cfg);

int kira_idle_set_callback(kira_idle_manager_t *mgr,
                           kira_idle_transition_cb_t cb,
                           void *user_data);

/* Activity & time progression */
int kira_idle_report_activity(kira_idle_manager_t *mgr,
                              uint64_t now_ms,
                              kira_activity_kind_t kind);

int kira_idle_tick(kira_idle_manager_t *mgr, uint64_t now_ms);

/* Manual screen-lock & power controls */
int kira_idle_lock_now(kira_idle_manager_t *mgr, uint64_t now_ms);

int kira_idle_unlock(kira_idle_manager_t *mgr, uint64_t now_ms);

int kira_idle_suspend_now(kira_idle_manager_t *mgr,
                          uint64_t now_ms,
                          bool force);

int kira_idle_resume(kira_idle_manager_t *mgr, uint64_t now_ms);

/* Ref-counted inhibit token management */
int kira_idle_inhibit_acquire(kira_idle_manager_t *mgr,
                              kira_inhibit_kind_t kind,
                              const char *owner,
                              const char *reason,
                              uint64_t now_ms,
                              uint32_t *out_token_id);

int kira_idle_inhibit_acquire_ex(kira_idle_manager_t *mgr,
                                 kira_inhibit_kind_t kind,
                                 uint32_t block_mask,
                                 uint64_t ttl_ms,
                                 const char *owner,
                                 const char *reason,
                                 uint64_t now_ms,
                                 uint32_t *out_token_id);

int kira_idle_inhibit_addref(kira_idle_manager_t *mgr, uint32_t token_id);

int kira_idle_inhibit_release(kira_idle_manager_t *mgr,
                              uint32_t token_id,
                              uint64_t now_ms);

int kira_idle_inhibit_get(const kira_idle_manager_t *mgr,
                          uint32_t token_id,
                          kira_inhibit_token_t *out_token);

uint32_t kira_idle_inhibit_count(const kira_idle_manager_t *mgr,
                                 kira_inhibit_kind_t kind);

uint32_t kira_idle_inhibit_total_count(const kira_idle_manager_t *mgr);

uint32_t kira_idle_effective_block_mask(const kira_idle_manager_t *mgr);

bool kira_idle_is_inhibited(const kira_idle_manager_t *mgr,
                            kira_idle_state_t target_state);

/* State queries & diagnostics */
kira_idle_state_t kira_idle_get_state(const kira_idle_manager_t *mgr);

uint64_t kira_idle_get_idle_ms(const kira_idle_manager_t *mgr,
                               uint64_t now_ms);

uint8_t kira_idle_get_brightness_pct(const kira_idle_manager_t *mgr);

int kira_idle_time_until_next_ms(const kira_idle_manager_t *mgr,
                                 uint64_t now_ms,
                                 uint64_t *out_wait_ms,
                                 kira_idle_state_t *out_next_state);

int kira_idle_get_stats(const kira_idle_manager_t *mgr,
                        kira_idle_stats_t *out_stats);

const char *kira_idle_state_name(kira_idle_state_t state);
const char *kira_inhibit_kind_name(kira_inhibit_kind_t kind);
const char *kira_idle_reason_name(kira_idle_reason_t reason);

#endif /* KIRA_IDLE_H */
