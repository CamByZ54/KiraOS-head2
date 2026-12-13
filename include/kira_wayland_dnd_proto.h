#ifndef KIRA_WAYLAND_DND_PROTO_H
#define KIRA_WAYLAND_DND_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ==========================================================================
 * KiraOS v3.1.0 — Wayland wl_data_device Drag-and-Drop Action Negotiator
 *                 & Cross-Window Drop State Machine
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_wldnd_ / KIRA_WLDND_.
 *
 * Implements Wayland wl_data_device / wl_data_source / wl_data_offer (v3):
 *   - Drag session lifecycle:
 *       IDLE -> DRAGGING -> DROPPED -> FINISHED / CANCELLED
 *   - Source surface, optional drag icon surface + hotspot, offered MIME
 *     type list, source action bitmask (COPY=1, MOVE=2, ASK=4), target
 *     accepted MIME + allowed/preferred actions, and serial tracking
 *   - Wayland spec action negotiation (kira_wldnd_negotiate_action):
 *       intersects src_actions & dst_actions, prefers dst_preferred if in
 *       intersection, else picks lowest-bit match (COPY > MOVE > ASK), or
 *       NONE if disjoint
 *   - Cross-window pointer crossing (enter / motion / leave) with per-window
 *     offer IDs and automatic target state reset on leave/re-enter
 *   - Drop acceptance validation and clean cancellation on invalid drops
 *   - Privacy-hint MIME blocking (x-kde-passwordManagerHint), case-insensitive
 *     MIME deduplication, and drop/focus-gated receive verification
 *   - Protocol event queue for compositor-to-client verification
 * ========================================================================== */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_WLDND_VERSION          "3.1.0"
#define KIRA_WLDND_MAX_MIMES        32U
#define KIRA_WLDND_MIME_MAX         128U
#define KIRA_WLDND_EVENT_QUEUE_CAP  64U

/* --------------------------------------------------------------------------
 * Status Codes
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WLDND_OK                     =  0,
    KIRA_WLDND_ERR_INVALID_ARG        = -1,
    KIRA_WLDND_ERR_INVALID_STATE      = -2,
    KIRA_WLDND_ERR_INVALID_ACTION     = -3,
    KIRA_WLDND_ERR_INVALID_MIME       = -4,
    KIRA_WLDND_ERR_MIME_FULL          = -5,
    KIRA_WLDND_ERR_UNSUPPORTED_MIME   = -6,
    KIRA_WLDND_ERR_NO_TARGET          = -7,
    KIRA_WLDND_ERR_STALE_SERIAL       = -8,
    KIRA_WLDND_ERR_DROP_REJECTED      = -9,
    KIRA_WLDND_ERR_UNRESOLVED_ACTION  = -10,
    KIRA_WLDND_ERR_PRIVACY_BLOCKED    = -11,
    KIRA_WLDND_ERR_RECEIVE_DENIED     = -12
} kira_wldnd_status_t;

/* --------------------------------------------------------------------------
 * Wayland wl_data_device_manager.dnd_action Bitmask
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WLDND_ACTION_NONE = 0U,
    KIRA_WLDND_ACTION_COPY = 1U << 0, /* 1 */
    KIRA_WLDND_ACTION_MOVE = 1U << 1, /* 2 */
    KIRA_WLDND_ACTION_ASK  = 1U << 2, /* 4 */
    KIRA_WLDND_ACTION_ALL  = (1U << 0) | (1U << 1) | (1U << 2)
} kira_wldnd_action_t;

/* --------------------------------------------------------------------------
 * Drag Session Lifecycle State Machine
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WLDND_STATE_IDLE      = 0,
    KIRA_WLDND_STATE_DRAGGING  = 1,
    KIRA_WLDND_STATE_DROPPED   = 2,
    KIRA_WLDND_STATE_FINISHED  = 3,
    KIRA_WLDND_STATE_CANCELLED = 4
} kira_wldnd_state_t;

/* --------------------------------------------------------------------------
 * Cancellation Reasons
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WLDND_CANCEL_NONE             = 0,
    KIRA_WLDND_CANCEL_USER             = 1,
    KIRA_WLDND_CANCEL_NO_TARGET        = 2,
    KIRA_WLDND_CANCEL_NO_ACCEPTED_MIME = 3,
    KIRA_WLDND_CANCEL_NO_ACTION        = 4,
    KIRA_WLDND_CANCEL_SOURCE_DESTROYED = 5
} kira_wldnd_cancel_reason_t;

/* --------------------------------------------------------------------------
 * Protocol Events (Compositor -> Source / Target Clients)
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WLDND_EVENT_NONE = 0,
    KIRA_WLDND_EVENT_TARGET_ENTER,             /* wl_data_device.enter */
    KIRA_WLDND_EVENT_TARGET_MOTION,            /* wl_data_device.motion */
    KIRA_WLDND_EVENT_TARGET_LEAVE,             /* wl_data_device.leave */
    KIRA_WLDND_EVENT_TARGET_DROP,              /* wl_data_device.drop */
    KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS,     /* wl_data_offer.source_actions */
    KIRA_WLDND_EVENT_OFFER_ACTION,             /* wl_data_offer.action */
    KIRA_WLDND_EVENT_SOURCE_TARGET,            /* wl_data_source.target */
    KIRA_WLDND_EVENT_SOURCE_ACTION,            /* wl_data_source.action */
    KIRA_WLDND_EVENT_SOURCE_SEND,              /* wl_data_source.send */
    KIRA_WLDND_EVENT_SOURCE_DND_DROP_PERFORMED,/* wl_data_source.dnd_drop_performed */
    KIRA_WLDND_EVENT_SOURCE_DND_FINISHED,      /* wl_data_source.dnd_finished */
    KIRA_WLDND_EVENT_SOURCE_CANCELLED          /* wl_data_source.cancelled */
} kira_wldnd_event_type_t;

typedef struct {
    kira_wldnd_event_type_t    type;
    uint32_t                   surface_id;
    uint32_t                   offer_id;
    uint32_t                   serial;
    uint32_t                   time_ms;
    int32_t                    x;
    int32_t                    y;
    uint32_t                   action;
    kira_wldnd_cancel_reason_t cancel_reason;
    char                       mime[KIRA_WLDND_MIME_MAX];
} kira_wldnd_event_t;

/* --------------------------------------------------------------------------
 * Drag Session Context
 * -------------------------------------------------------------------------- */

typedef struct {
    uint32_t surface_id;
    int32_t  hotspot_x;
    int32_t  hotspot_y;
    bool     attached;
} kira_wldnd_icon_t;

typedef struct {
    kira_wldnd_state_t         state;
    kira_wldnd_cancel_reason_t cancel_reason;

    /* Source side */
    uint32_t          source_surface_id;
    kira_wldnd_icon_t icon;
    char              offered_mimes[KIRA_WLDND_MAX_MIMES][KIRA_WLDND_MIME_MAX];
    size_t            offered_mime_count;
    uint32_t          src_actions;

    /* Active target & offer side */
    bool              has_target;
    uint32_t          target_surface_id;
    uint32_t          offer_id;
    int32_t           pointer_x;
    int32_t           pointer_y;
    uint32_t          last_motion_time_ms;

    bool              has_accepted_mime;
    char              accepted_mime[KIRA_WLDND_MIME_MAX];
    uint32_t          dst_actions;
    uint32_t          dst_preferred;
    uint32_t          negotiated_action;

    /* Serial & ID tracking */
    uint32_t          start_serial;
    uint32_t          enter_serial;
    uint32_t          last_accept_serial;
    uint32_t          next_offer_id;
    uint32_t          next_serial;

    /* Telemetry counters */
    uint32_t          window_crossings;
    uint32_t          motion_events;

    /* Bounded FIFO event queue */
    kira_wldnd_event_t event_queue[KIRA_WLDND_EVENT_QUEUE_CAP];
    size_t             event_head;
    size_t             event_count;
    uint32_t           dropped_events;
} kira_wldnd_session_t;

/* --------------------------------------------------------------------------
 * Core Action Negotiation (Wayland wl_data_offer / wl_data_source v3)
 * -------------------------------------------------------------------------- */

/* Intersects src_actions & dst_actions (masked to COPY|MOVE|ASK).
 * If dst_preferred is a single action bit present in the intersection,
 * returns dst_preferred. Otherwise picks lowest-bit match (COPY > MOVE > ASK),
 * or KIRA_WLDND_ACTION_NONE if disjoint. */
uint32_t kira_wldnd_negotiate_action(uint32_t src_actions,
                                     uint32_t dst_actions,
                                     uint32_t dst_preferred);

/* Returns true if mask contains only valid dnd_action bits. */
bool kira_wldnd_action_mask_valid(uint32_t mask);

/* Returns true if action is NONE or a single valid action bit (COPY/MOVE/ASK). */
bool kira_wldnd_action_is_single_or_none(uint32_t action);

/* Returns true if mime_type is a blocked privacy-hint MIME such as
 * x-kde-passwordManagerHint (case-insensitive, with or without type/ prefix
 * or MIME parameters). */
bool kira_wldnd_is_privacy_hint_mime(const char *mime_type);

/* --------------------------------------------------------------------------
 * Session Initialization & Lifecycle API
 * -------------------------------------------------------------------------- */

kira_wldnd_status_t kira_wldnd_init(kira_wldnd_session_t *session);

/* Resets a completed/cancelled (or active) session back to IDLE while
 * preserving monotonic offer_id and serial generators. */
kira_wldnd_status_t kira_wldnd_reset(kira_wldnd_session_t *session);

/* Starts a new drag session (IDLE -> DRAGGING).
 * source_surface_id must be non-zero.
 * icon_surface_id may be 0 (no icon); hotspot_x/y apply when icon != 0.
 * mimes must contain at least 1 valid MIME type (mime_count in [1..MAX_MIMES]).
 * Deduplicates MIME types case-insensitively and rejects privacy-hint MIMEs
 * (e.g., x-kde-passwordManagerHint) with KIRA_WLDND_ERR_PRIVACY_BLOCKED.
 * src_actions must be a non-empty valid bitmask of COPY/MOVE/ASK.
 * If start_serial == 0, an internal monotonic serial is assigned. */
kira_wldnd_status_t kira_wldnd_start_drag(kira_wldnd_session_t *session,
                                          uint32_t source_surface_id,
                                          uint32_t icon_surface_id,
                                          int32_t icon_hotspot_x,
                                          int32_t icon_hotspot_y,
                                          const char *const *mimes,
                                          size_t mime_count,
                                          uint32_t src_actions,
                                          uint32_t start_serial);

/* Updates or clears (icon_surface_id == 0) the drag icon and hotspot. */
kira_wldnd_status_t kira_wldnd_set_icon(kira_wldnd_session_t *session,
                                        uint32_t icon_surface_id,
                                        int32_t hotspot_x,
                                        int32_t hotspot_y);

/* Updates source offered actions during DRAGGING and re-negotiates if needed. */
kira_wldnd_status_t kira_wldnd_set_source_actions(kira_wldnd_session_t *session,
                                                  uint32_t src_actions);

/* Checks if mime_type is in the current session's offered MIME list
 * (case-insensitive). */
bool kira_wldnd_is_mime_offered(const kira_wldnd_session_t *session,
                                const char *mime_type);

/* --------------------------------------------------------------------------
 * Cross-Window Pointer Crossing (enter / motion / leave)
 * -------------------------------------------------------------------------- */

/* Enters target_surface_id at (x, y) during DRAGGING.
 * If already inside another target surface, emits TARGET_LEAVE for the
 * previous surface and resets offer negotiation state before entering the new
 * surface. If serial == 0, assigns the next monotonic serial. */
kira_wldnd_status_t kira_wldnd_enter(kira_wldnd_session_t *session,
                                     uint32_t target_surface_id,
                                     int32_t x,
                                     int32_t y,
                                     uint32_t serial);

/* Reports pointer motion inside the currently entered target surface. */
kira_wldnd_status_t kira_wldnd_motion(kira_wldnd_session_t *session,
                                      uint32_t time_ms,
                                      int32_t x,
                                      int32_t y);

/* Leaves the currently entered target surface and clears target offer state. */
kira_wldnd_status_t kira_wldnd_leave(kira_wldnd_session_t *session);

/* --------------------------------------------------------------------------
 * Target Offer Negotiation (accept / set_actions / receive)
 * -------------------------------------------------------------------------- */

/* Target client accepts an offered MIME type (or NULL / "" to reject).
 * serial must match the current enter_serial. */
kira_wldnd_status_t kira_wldnd_accept_mime(kira_wldnd_session_t *session,
                                           uint32_t serial,
                                           const char *mime_type);

/* Target client sets supported actions bitmask and preferred action.
 * Re-runs kira_wldnd_negotiate_action and emits action events on change.
 * Permitted in DRAGGING, and in DROPPED when resolving KIRA_WLDND_ACTION_ASK. */
kira_wldnd_status_t kira_wldnd_set_target_actions(kira_wldnd_session_t *session,
                                                  uint32_t dst_actions,
                                                  uint32_t dst_preferred);

/* Target client requests data transfer for an offered MIME type. */
kira_wldnd_status_t kira_wldnd_request_receive(kira_wldnd_session_t *session,
                                               const char *mime_type);

/* Security-gated receive request verifying active drop/focus state before
 * permitting data transfer:
 *   - requester_surface_id must match session->target_surface_id
 *   - offer_id must match session->offer_id and serial must match enter_serial
 *   - target must have an accepted MIME and negotiated_action != NONE
 *   - when require_dropped is true, session must be in DROPPED state
 *   - privacy-hint MIMEs are unconditionally rejected */
kira_wldnd_status_t kira_wldnd_request_receive_gated(
    kira_wldnd_session_t *session,
    uint32_t requester_surface_id,
    uint32_t offer_id,
    uint32_t serial,
    const char *mime_type,
    bool require_dropped);

/* --------------------------------------------------------------------------
 * Drop Validation, Finish & Cancellation
 * -------------------------------------------------------------------------- */

/* Returns true iff the current DRAGGING session satisfies all drop conditions:
 * active target surface, accepted offered MIME, and negotiated_action != NONE. */
bool kira_wldnd_can_drop(const kira_wldnd_session_t *session);

/* Performs drop during DRAGGING.
 * If valid: transitions DRAGGING -> DROPPED and emits TARGET_DROP +
 * SOURCE_DND_DROP_PERFORMED.
 * If invalid: cleanly cancels the session (DRAGGING -> CANCELLED), emits
 * TARGET_LEAVE (if over a target) + SOURCE_CANCELLED with exact cancel_reason,
 * and returns KIRA_WLDND_ERR_DROP_REJECTED. */
kira_wldnd_status_t kira_wldnd_drop(kira_wldnd_session_t *session);

/* Target client signals transfer completion (DROPPED -> FINISHED).
 * Rejects with KIRA_WLDND_ERR_UNRESOLVED_ACTION if negotiated_action is
 * NONE or ASK (ASK must be resolved to COPY or MOVE before finishing). */
kira_wldnd_status_t kira_wldnd_finish(kira_wldnd_session_t *session);

/* Explicitly cancels an active DRAGGING or DROPPED session. */
kira_wldnd_status_t kira_wldnd_cancel(kira_wldnd_session_t *session,
                                      kira_wldnd_cancel_reason_t reason);

/* --------------------------------------------------------------------------
 * Protocol Event Queue & Diagnostics
 * -------------------------------------------------------------------------- */

size_t kira_wldnd_event_count(const kira_wldnd_session_t *session);
bool kira_wldnd_poll_event(kira_wldnd_session_t *session,
                           kira_wldnd_event_t *out_event);
void kira_wldnd_clear_events(kira_wldnd_session_t *session);

const char *kira_wldnd_state_name(kira_wldnd_state_t state);
const char *kira_wldnd_action_name(uint32_t action);
const char *kira_wldnd_cancel_reason_name(kira_wldnd_cancel_reason_t reason);
const char *kira_wldnd_event_type_name(kira_wldnd_event_type_t type);
const char *kira_wldnd_status_name(kira_wldnd_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_DND_PROTO_H */
