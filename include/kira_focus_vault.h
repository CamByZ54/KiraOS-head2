#ifndef KIRA_FOCUS_VAULT_H
#define KIRA_FOCUS_VAULT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * KiraOS v0.1.0-alpha — N138 Kira-FocusVault (RFC-W39):
 * C11 Secure Input Focus & Exclusive Grab Isolation Engine.
 *
 * Enforces trust-tiered focus governance (SYSTEM > APP > SANDBOX),
 * exclusive secure-input vault isolation for password/PIN/Spotlight/Vault
 * prompts (blocking background/lower-tier focus steals and keystroke/IME
 * snooping), monotonic grab lease expiry, and audit counters.
 *
 * Clean-room pure ISO C11, 0 B static .bss, zero heap allocations,
 * stack-safe <= 4 KiB.
 */

#define KIRA_FV_MAX_SURFACES          32U
#define KIRA_FV_SURFACE_NONE          0U
#define KIRA_FV_DEFAULT_LEASE_MS      5000ULL
#define KIRA_FV_MAX_LEASE_MS          60000ULL

#define KIRA_FV_FLAG_NONE             0U
#define KIRA_FV_FLAG_CAN_SECURE_VAULT (1U << 0)
#define KIRA_FV_FLAG_ALLOW_IME        (1U << 1)
#define KIRA_FV_FLAG_BACKGROUND_ONLY  (1U << 2)

typedef enum {
    KIRA_FOCUS_TIER_SANDBOX = 0,
    KIRA_FOCUS_TIER_APP     = 1,
    KIRA_FOCUS_TIER_SYSTEM  = 2
} kira_focus_tier_t;

typedef enum {
    KIRA_FV_KEY_NORMAL       = 0,
    KIRA_FV_KEY_IME          = 1,
    KIRA_FV_KEY_SYSTEM_CHORD = 2
} kira_fv_key_kind_t;

typedef enum {
    KIRA_FV_OK                = 0,
    KIRA_FV_ERR_INVALID_ARG   = -1,
    KIRA_FV_ERR_FULL          = -2,
    KIRA_FV_ERR_NOT_FOUND     = -3,
    KIRA_FV_ERR_DUPLICATE     = -4,
    KIRA_FV_ERR_DENIED_VAULT  = -5,
    KIRA_FV_ERR_DENIED_TIER   = -6,
    KIRA_FV_ERR_DENIED_POLICY = -7,
    KIRA_FV_ERR_NO_FOCUS      = -8
} kira_fv_status_t;

typedef struct {
    uint32_t          surface_id;
    kira_focus_tier_t tier;
    uint32_t          flags;
    bool              active;
} kira_fv_surface_t;

typedef struct {
    uint32_t           keycode;
    uint32_t           modifiers;
    kira_fv_key_kind_t kind;
    bool               pressed;
} kira_fv_key_event_t;

typedef struct {
    bool     delivered;
    uint32_t target_surface_id;
    bool     ime_suppressed;
    int      status;
} kira_fv_route_result_t;

typedef struct {
    kira_fv_surface_t surfaces[KIRA_FV_MAX_SURFACES];
    uint32_t          surface_count;

    uint32_t          focused_surface_id;
    uint32_t          pre_vault_surface_id;

    bool              secure_vault_active;
    uint32_t          vault_owner_id;
    kira_focus_tier_t vault_owner_tier;
    uint64_t          vault_lease_start_ms;
    uint64_t          vault_lease_expiry_ms;
    uint64_t          last_tick_ms;

    uint64_t          denied_steals;
    uint64_t          expired_grabs;
    uint64_t          routed_events;
    uint64_t          blocked_events;
} kira_focus_vault_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__cplusplus)
_Static_assert(sizeof(kira_focus_vault_t) <= 4096U,
               "kira_focus_vault_t must remain <= 4 KiB for stack safety");
#endif

/* Initialize a stack- or caller-owned FocusVault instance at monotonic now_ms. */
int kira_fv_init(kira_focus_vault_t *fv, uint64_t now_ms);

/* Register a compositor surface with its trust tier and capability flags. */
int kira_fv_register_surface(kira_focus_vault_t *fv,
                             uint32_t surface_id,
                             kira_focus_tier_t tier,
                             uint32_t flags);

/*
 * Request normal input focus for surface_id at monotonic now_ms.
 * Blocked while an active secure-vault grab is held by another surface.
 */
int kira_fv_request_focus(kira_focus_vault_t *fv,
                          uint32_t surface_id,
                          uint64_t now_ms);

/*
 * Enter exclusive secure-vault mode for surface_id with a monotonic lease.
 * SANDBOX surfaces are never permitted; APP surfaces require
 * KIRA_FV_FLAG_CAN_SECURE_VAULT; SYSTEM surfaces may preempt lower tiers.
 * lease_ms == 0 selects KIRA_FV_DEFAULT_LEASE_MS; clamped to KIRA_FV_MAX_LEASE_MS.
 */
int kira_fv_enter_secure_vault(kira_focus_vault_t *fv,
                               uint32_t surface_id,
                               uint64_t now_ms,
                               uint64_t lease_ms);

/*
 * Exit secure-vault mode and restore pre-vault focus.
 * Permitted only for the current vault owner or a KIRA_FOCUS_TIER_SYSTEM surface.
 */
int kira_fv_exit_secure_vault(kira_focus_vault_t *fv,
                              uint32_t requester_surface_id);

/*
 * Route a keyboard or IME event at monotonic now_ms.
 * Pass candidate_surface_id == KIRA_FV_SURFACE_NONE to route to the active
 * focus/vault target, or a specific surface_id to enforce isolation against
 * snooping. IME events are suppressed during active secure-vault sessions.
 */
int kira_fv_route_key_event(kira_focus_vault_t *fv,
                            uint32_t candidate_surface_id,
                            const kira_fv_key_event_t *ev,
                            uint64_t now_ms,
                            kira_fv_route_result_t *out);

/*
 * Advance monotonic clock and auto-release any expired exclusive vault grab.
 * Returns the number of expired grabs released (0 or 1), or < 0 on error.
 */
int kira_fv_tick_leases(kira_focus_vault_t *fv, uint64_t now_ms);

/* Built-in stack-local self-test; returns 0 on success. */
int kira_focus_vault_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FOCUS_VAULT_H */
