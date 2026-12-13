#include "kira_wayland_dnd_proto.h"

#include <string.h>

/* ==========================================================================
 * Internal Helpers
 * ========================================================================== */

static unsigned char wldnd_ascii_tolower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c - 'A' + 'a');
    }
    return c;
}

static bool wldnd_str_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (wldnd_ascii_tolower((unsigned char)*a) !=
            wldnd_ascii_tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool wldnd_str_ieq_n(const char *a, size_t a_len, const char *b) {
    size_t i = 0U;
    if (!a || !b) {
        return false;
    }
    while (i < a_len && b[i] != '\0') {
        if (wldnd_ascii_tolower((unsigned char)a[i]) !=
            wldnd_ascii_tolower((unsigned char)b[i])) {
            return false;
        }
        i++;
    }
    return i == a_len && b[i] == '\0';
}

static bool wldnd_copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (!dst || dst_cap == 0U || !src) {
        return false;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        return false;
    }
    memcpy(dst, src, len + 1U);
    return true;
}

static bool wldnd_mime_valid(const char *mime) {
    size_t len;
    size_t slash_pos = 0U;
    size_t slash_count = 0U;
    size_t i;

    if (!mime || mime[0] == '\0') {
        return false;
    }
    len = strlen(mime);
    if (len >= KIRA_WLDND_MIME_MAX) {
        return false;
    }

    for (i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)mime[i];
        /* Disallow control chars and whitespace */
        if (c <= 0x20U || c >= 0x7FU) {
            return false;
        }
        if (c == '/') {
            slash_pos = i;
            slash_count++;
        }
    }

    /* Require standard type/subtype structure (single '/' with non-empty sides) */
    if (slash_count != 1U || slash_pos == 0U || slash_pos + 1U >= len) {
        return false;
    }
    return true;
}

static void wldnd_push_event(kira_wldnd_session_t *session,
                             const kira_wldnd_event_t *ev) {
    size_t idx;
    if (!session || !ev) {
        return;
    }
    if (session->event_count >= KIRA_WLDND_EVENT_QUEUE_CAP) {
        session->dropped_events++;
        return;
    }
    idx = (session->event_head + session->event_count) % KIRA_WLDND_EVENT_QUEUE_CAP;
    session->event_queue[idx] = *ev;
    session->event_count++;
}

static void wldnd_emit_simple(kira_wldnd_session_t *session,
                              kira_wldnd_event_type_t type,
                              uint32_t surface_id,
                              uint32_t offer_id,
                              uint32_t serial,
                              uint32_t action,
                              kira_wldnd_cancel_reason_t cancel_reason,
                              const char *mime) {
    kira_wldnd_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = type;
    ev.surface_id = surface_id;
    ev.offer_id = offer_id;
    ev.serial = serial;
    ev.action = action;
    ev.cancel_reason = cancel_reason;
    if (mime && mime[0] != '\0') {
        (void)wldnd_copy_str(ev.mime, sizeof(ev.mime), mime);
    }
    wldnd_push_event(session, &ev);
}

static void wldnd_clear_target_state(kira_wldnd_session_t *session) {
    session->has_target = false;
    session->target_surface_id = 0U;
    session->offer_id = 0U;
    session->pointer_x = 0;
    session->pointer_y = 0;
    session->last_motion_time_ms = 0U;
    session->has_accepted_mime = false;
    session->accepted_mime[0] = '\0';
    session->dst_actions = KIRA_WLDND_ACTION_NONE;
    session->dst_preferred = KIRA_WLDND_ACTION_NONE;
    session->negotiated_action = KIRA_WLDND_ACTION_NONE;
    session->enter_serial = 0U;
    session->last_accept_serial = 0U;
}

static uint32_t wldnd_alloc_serial(kira_wldnd_session_t *session) {
    if (session->next_serial == 0U) {
        session->next_serial = 1U;
    }
    return session->next_serial++;
}

static uint32_t wldnd_alloc_offer_id(kira_wldnd_session_t *session) {
    if (session->next_offer_id == 0U) {
        session->next_offer_id = 1U;
    }
    return session->next_offer_id++;
}

/* ==========================================================================
 * Core Action Negotiation
 * ========================================================================== */

bool kira_wldnd_action_mask_valid(uint32_t mask) {
    return (mask & ~KIRA_WLDND_ACTION_ALL) == 0U;
}

bool kira_wldnd_action_is_single_or_none(uint32_t action) {
    if (action == KIRA_WLDND_ACTION_NONE) {
        return true;
    }
    if (!kira_wldnd_action_mask_valid(action)) {
        return false;
    }
    return (action & (action - 1U)) == 0U;
}

bool kira_wldnd_is_privacy_hint_mime(const char *mime_type) {
    size_t len = 0U;
    size_t i;
    size_t slash_pos = 0U;
    bool has_slash = false;

    if (!mime_type || mime_type[0] == '\0') {
        return false;
    }

    /* Strip leading ASCII spaces/tabs */
    while (*mime_type == ' ' || *mime_type == '\t') {
        mime_type++;
    }

    /* Measure MIME essence up to ';' parameter separator */
    while (mime_type[len] != '\0' && mime_type[len] != ';') {
        len++;
    }
    while (len > 0U && (mime_type[len - 1U] == ' ' || mime_type[len - 1U] == '\t')) {
        len--;
    }
    if (len == 0U) {
        return false;
    }

    if (wldnd_str_ieq_n(mime_type, len, "x-kde-passwordmanagerhint")) {
        return true;
    }

    for (i = 0U; i < len; ++i) {
        if (mime_type[i] == '/') {
            slash_pos = i;
            has_slash = true;
            break;
        }
    }
    if (has_slash && slash_pos + 1U < len) {
        const char *subtype = mime_type + slash_pos + 1U;
        size_t subtype_len = len - (slash_pos + 1U);
        if (wldnd_str_ieq_n(subtype, subtype_len, "x-kde-passwordmanagerhint")) {
            return true;
        }
    }

    return false;
}

uint32_t kira_wldnd_negotiate_action(uint32_t src_actions,
                                     uint32_t dst_actions,
                                     uint32_t dst_preferred) {
    uint32_t common = (src_actions & dst_actions) & KIRA_WLDND_ACTION_ALL;
    if (common == KIRA_WLDND_ACTION_NONE) {
        return KIRA_WLDND_ACTION_NONE;
    }

    /* Honor dst_preferred if it is a single valid action in the intersection */
    if (dst_preferred != KIRA_WLDND_ACTION_NONE &&
        kira_wldnd_action_is_single_or_none(dst_preferred) &&
        (common & dst_preferred) != 0U) {
        return dst_preferred;
    }

    /* Fallback to lowest-bit match: COPY (1) > MOVE (2) > ASK (4) */
    if ((common & KIRA_WLDND_ACTION_COPY) != 0U) {
        return KIRA_WLDND_ACTION_COPY;
    }
    if ((common & KIRA_WLDND_ACTION_MOVE) != 0U) {
        return KIRA_WLDND_ACTION_MOVE;
    }
    if ((common & KIRA_WLDND_ACTION_ASK) != 0U) {
        return KIRA_WLDND_ACTION_ASK;
    }
    return KIRA_WLDND_ACTION_NONE;
}

/* ==========================================================================
 * Session Initialization & Lifecycle
 * ========================================================================== */

kira_wldnd_status_t kira_wldnd_init(kira_wldnd_session_t *session) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    memset(session, 0, sizeof(*session));
    session->state = KIRA_WLDND_STATE_IDLE;
    session->cancel_reason = KIRA_WLDND_CANCEL_NONE;
    session->next_offer_id = 1U;
    session->next_serial = 1U;
    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_reset(kira_wldnd_session_t *session) {
    uint32_t saved_offer_id;
    uint32_t saved_serial;
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    saved_offer_id = (session->next_offer_id == 0U) ? 1U : session->next_offer_id;
    saved_serial = (session->next_serial == 0U) ? 1U : session->next_serial;

    memset(session, 0, sizeof(*session));
    session->state = KIRA_WLDND_STATE_IDLE;
    session->cancel_reason = KIRA_WLDND_CANCEL_NONE;
    session->next_offer_id = saved_offer_id;
    session->next_serial = saved_serial;
    return KIRA_WLDND_OK;
}

bool kira_wldnd_is_mime_offered(const kira_wldnd_session_t *session,
                                const char *mime_type) {
    size_t i;
    if (!session || !mime_type || mime_type[0] == '\0') {
        return false;
    }
    for (i = 0U; i < session->offered_mime_count; ++i) {
        if (wldnd_str_ieq(session->offered_mimes[i], mime_type)) {
            return true;
        }
    }
    return false;
}

kira_wldnd_status_t kira_wldnd_start_drag(kira_wldnd_session_t *session,
                                          uint32_t source_surface_id,
                                          uint32_t icon_surface_id,
                                          int32_t icon_hotspot_x,
                                          int32_t icon_hotspot_y,
                                          const char *const *mimes,
                                          size_t mime_count,
                                          uint32_t src_actions,
                                          uint32_t start_serial) {
    size_t i;
    size_t unique_count = 0U;

    if (!session || source_surface_id == 0U || !mimes || mime_count == 0U) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_IDLE) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (src_actions == KIRA_WLDND_ACTION_NONE ||
        !kira_wldnd_action_mask_valid(src_actions)) {
        return KIRA_WLDND_ERR_INVALID_ACTION;
    }
    if (mime_count > KIRA_WLDND_MAX_MIMES) {
        return KIRA_WLDND_ERR_MIME_FULL;
    }

    /* Validate all MIME types before mutating state (block privacy hints first) */
    for (i = 0U; i < mime_count; ++i) {
        if (kira_wldnd_is_privacy_hint_mime(mimes[i])) {
            return KIRA_WLDND_ERR_PRIVACY_BLOCKED;
        }
        if (!wldnd_mime_valid(mimes[i])) {
            return KIRA_WLDND_ERR_INVALID_MIME;
        }
    }

    /* Reset per-session fields while keeping monotonic generators */
    session->cancel_reason = KIRA_WLDND_CANCEL_NONE;
    session->source_surface_id = source_surface_id;
    session->src_actions = src_actions;
    session->offered_mime_count = 0U;
    wldnd_clear_target_state(session);
    session->window_crossings = 0U;
    session->motion_events = 0U;

    if (icon_surface_id != 0U) {
        session->icon.surface_id = icon_surface_id;
        session->icon.hotspot_x = icon_hotspot_x;
        session->icon.hotspot_y = icon_hotspot_y;
        session->icon.attached = true;
    } else {
        memset(&session->icon, 0, sizeof(session->icon));
    }

    /* Copy and deduplicate MIME types (case-insensitive) */
    for (i = 0U; i < mime_count; ++i) {
        size_t j;
        bool duplicate = false;
        for (j = 0U; j < unique_count; ++j) {
            if (wldnd_str_ieq(session->offered_mimes[j], mimes[i])) {
                duplicate = true;
                break;
            }
        }
        if (!duplicate) {
            (void)wldnd_copy_str(session->offered_mimes[unique_count],
                                 KIRA_WLDND_MIME_MAX,
                                 mimes[i]);
            unique_count++;
        }
    }
    session->offered_mime_count = unique_count;

    if (start_serial != 0U) {
        session->start_serial = start_serial;
        if (start_serial >= session->next_serial) {
            session->next_serial = start_serial + 1U;
        }
    } else {
        session->start_serial = wldnd_alloc_serial(session);
    }

    session->state = KIRA_WLDND_STATE_DRAGGING;
    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_set_icon(kira_wldnd_session_t *session,
                                        uint32_t icon_surface_id,
                                        int32_t hotspot_x,
                                        int32_t hotspot_y) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (icon_surface_id == 0U) {
        memset(&session->icon, 0, sizeof(session->icon));
    } else {
        session->icon.surface_id = icon_surface_id;
        session->icon.hotspot_x = hotspot_x;
        session->icon.hotspot_y = hotspot_y;
        session->icon.attached = true;
    }
    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_set_source_actions(kira_wldnd_session_t *session,
                                                  uint32_t src_actions) {
    uint32_t new_action;

    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (src_actions == KIRA_WLDND_ACTION_NONE ||
        !kira_wldnd_action_mask_valid(src_actions)) {
        return KIRA_WLDND_ERR_INVALID_ACTION;
    }

    session->src_actions = src_actions;

    if (session->has_target) {
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS,
                          session->target_surface_id,
                          session->offer_id,
                          session->enter_serial,
                          session->src_actions,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);

        new_action = kira_wldnd_negotiate_action(session->src_actions,
                                                 session->dst_actions,
                                                 session->dst_preferred);
        if (new_action != session->negotiated_action) {
            session->negotiated_action = new_action;
            wldnd_emit_simple(session,
                              KIRA_WLDND_EVENT_OFFER_ACTION,
                              session->target_surface_id,
                              session->offer_id,
                              session->enter_serial,
                              new_action,
                              KIRA_WLDND_CANCEL_NONE,
                              NULL);
            wldnd_emit_simple(session,
                              KIRA_WLDND_EVENT_SOURCE_ACTION,
                              session->source_surface_id,
                              session->offer_id,
                              session->enter_serial,
                              new_action,
                              KIRA_WLDND_CANCEL_NONE,
                              NULL);
        }
    }

    return KIRA_WLDND_OK;
}

/* ==========================================================================
 * Cross-Window Pointer Crossing (enter / motion / leave)
 * ========================================================================== */

kira_wldnd_status_t kira_wldnd_enter(kira_wldnd_session_t *session,
                                     uint32_t target_surface_id,
                                     int32_t x,
                                     int32_t y,
                                     uint32_t serial) {
    kira_wldnd_event_t ev;
    uint32_t assigned_serial;
    uint32_t offer_id;

    if (!session || target_surface_id == 0U) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }

    /* If already focused on a target surface, cleanly leave it first */
    if (session->has_target) {
        uint32_t prev_surface = session->target_surface_id;
        uint32_t prev_offer = session->offer_id;
        uint32_t prev_serial = session->enter_serial;
        bool had_mime = session->has_accepted_mime;
        uint32_t prev_action = session->negotiated_action;

        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_TARGET_LEAVE,
                          prev_surface,
                          prev_offer,
                          prev_serial,
                          KIRA_WLDND_ACTION_NONE,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);

        if (had_mime) {
            wldnd_emit_simple(session,
                              KIRA_WLDND_EVENT_SOURCE_TARGET,
                              session->source_surface_id,
                              prev_offer,
                              prev_serial,
                              KIRA_WLDND_ACTION_NONE,
                              KIRA_WLDND_CANCEL_NONE,
                              NULL);
        }
        if (prev_action != KIRA_WLDND_ACTION_NONE) {
            wldnd_emit_simple(session,
                              KIRA_WLDND_EVENT_SOURCE_ACTION,
                              session->source_surface_id,
                              prev_offer,
                              prev_serial,
                              KIRA_WLDND_ACTION_NONE,
                              KIRA_WLDND_CANCEL_NONE,
                              NULL);
        }

        wldnd_clear_target_state(session);
    }

    if (serial != 0U) {
        assigned_serial = serial;
        if (serial >= session->next_serial) {
            session->next_serial = serial + 1U;
        }
    } else {
        assigned_serial = wldnd_alloc_serial(session);
    }

    offer_id = wldnd_alloc_offer_id(session);

    session->has_target = true;
    session->target_surface_id = target_surface_id;
    session->offer_id = offer_id;
    session->pointer_x = x;
    session->pointer_y = y;
    session->enter_serial = assigned_serial;
    session->window_crossings++;

    /* Emit wl_data_offer.source_actions then wl_data_device.enter */
    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS,
                      target_surface_id,
                      offer_id,
                      assigned_serial,
                      session->src_actions,
                      KIRA_WLDND_CANCEL_NONE,
                      NULL);

    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_WLDND_EVENT_TARGET_ENTER;
    ev.surface_id = target_surface_id;
    ev.offer_id = offer_id;
    ev.serial = assigned_serial;
    ev.x = x;
    ev.y = y;
    wldnd_push_event(session, &ev);

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_motion(kira_wldnd_session_t *session,
                                      uint32_t time_ms,
                                      int32_t x,
                                      int32_t y) {
    kira_wldnd_event_t ev;

    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }

    session->pointer_x = x;
    session->pointer_y = y;
    session->last_motion_time_ms = time_ms;
    session->motion_events++;

    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_WLDND_EVENT_TARGET_MOTION;
    ev.surface_id = session->target_surface_id;
    ev.offer_id = session->offer_id;
    ev.serial = session->enter_serial;
    ev.time_ms = time_ms;
    ev.x = x;
    ev.y = y;
    wldnd_push_event(session, &ev);

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_leave(kira_wldnd_session_t *session) {
    uint32_t prev_surface;
    uint32_t prev_offer;
    uint32_t prev_serial;
    bool had_mime;
    uint32_t prev_action;

    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }

    prev_surface = session->target_surface_id;
    prev_offer = session->offer_id;
    prev_serial = session->enter_serial;
    had_mime = session->has_accepted_mime;
    prev_action = session->negotiated_action;

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_TARGET_LEAVE,
                      prev_surface,
                      prev_offer,
                      prev_serial,
                      KIRA_WLDND_ACTION_NONE,
                      KIRA_WLDND_CANCEL_NONE,
                      NULL);

    if (had_mime) {
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_SOURCE_TARGET,
                          session->source_surface_id,
                          prev_offer,
                          prev_serial,
                          KIRA_WLDND_ACTION_NONE,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
    }
    if (prev_action != KIRA_WLDND_ACTION_NONE) {
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_SOURCE_ACTION,
                          session->source_surface_id,
                          prev_offer,
                          prev_serial,
                          KIRA_WLDND_ACTION_NONE,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
    }

    wldnd_clear_target_state(session);
    return KIRA_WLDND_OK;
}

/* ==========================================================================
 * Target Offer Negotiation (accept / set_actions / receive)
 * ========================================================================== */

kira_wldnd_status_t kira_wldnd_accept_mime(kira_wldnd_session_t *session,
                                           uint32_t serial,
                                           const char *mime_type) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }
    if (serial != session->enter_serial) {
        return KIRA_WLDND_ERR_STALE_SERIAL;
    }

    if (!mime_type || mime_type[0] == '\0') {
        session->has_accepted_mime = false;
        session->accepted_mime[0] = '\0';
        session->last_accept_serial = serial;
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_SOURCE_TARGET,
                          session->source_surface_id,
                          session->offer_id,
                          serial,
                          KIRA_WLDND_ACTION_NONE,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
        return KIRA_WLDND_OK;
    }

    if (kira_wldnd_is_privacy_hint_mime(mime_type)) {
        return KIRA_WLDND_ERR_PRIVACY_BLOCKED;
    }
    if (!kira_wldnd_is_mime_offered(session, mime_type)) {
        return KIRA_WLDND_ERR_UNSUPPORTED_MIME;
    }

    (void)wldnd_copy_str(session->accepted_mime, KIRA_WLDND_MIME_MAX, mime_type);
    session->has_accepted_mime = true;
    session->last_accept_serial = serial;

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_TARGET,
                      session->source_surface_id,
                      session->offer_id,
                      serial,
                      KIRA_WLDND_ACTION_NONE,
                      KIRA_WLDND_CANCEL_NONE,
                      session->accepted_mime);

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_set_target_actions(kira_wldnd_session_t *session,
                                                  uint32_t dst_actions,
                                                  uint32_t dst_preferred) {
    uint32_t new_action;

    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING &&
        !(session->state == KIRA_WLDND_STATE_DROPPED &&
          session->negotiated_action == KIRA_WLDND_ACTION_ASK)) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }
    if (!kira_wldnd_action_mask_valid(dst_actions) ||
        !kira_wldnd_action_is_single_or_none(dst_preferred)) {
        return KIRA_WLDND_ERR_INVALID_ACTION;
    }

    session->dst_actions = dst_actions;
    session->dst_preferred = dst_preferred;

    new_action = kira_wldnd_negotiate_action(session->src_actions,
                                             dst_actions,
                                             dst_preferred);
    if (new_action != session->negotiated_action) {
        session->negotiated_action = new_action;
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_OFFER_ACTION,
                          session->target_surface_id,
                          session->offer_id,
                          session->enter_serial,
                          new_action,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_SOURCE_ACTION,
                          session->source_surface_id,
                          session->offer_id,
                          session->enter_serial,
                          new_action,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
    }

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_request_receive(kira_wldnd_session_t *session,
                                               const char *mime_type) {
    if (!session || !mime_type || mime_type[0] == '\0') {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (kira_wldnd_is_privacy_hint_mime(mime_type)) {
        return KIRA_WLDND_ERR_PRIVACY_BLOCKED;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING &&
        session->state != KIRA_WLDND_STATE_DROPPED) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }
    if (!kira_wldnd_is_mime_offered(session, mime_type)) {
        return KIRA_WLDND_ERR_UNSUPPORTED_MIME;
    }

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_SEND,
                      session->source_surface_id,
                      session->offer_id,
                      session->enter_serial,
                      session->negotiated_action,
                      KIRA_WLDND_CANCEL_NONE,
                      mime_type);
    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_request_receive_gated(
    kira_wldnd_session_t *session,
    uint32_t requester_surface_id,
    uint32_t offer_id,
    uint32_t serial,
    const char *mime_type,
    bool require_dropped) {
    if (!session || requester_surface_id == 0U || offer_id == 0U ||
        serial == 0U || !mime_type || mime_type[0] == '\0') {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (kira_wldnd_is_privacy_hint_mime(mime_type)) {
        return KIRA_WLDND_ERR_PRIVACY_BLOCKED;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING &&
        session->state != KIRA_WLDND_STATE_DROPPED) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (require_dropped && session->state != KIRA_WLDND_STATE_DROPPED) {
        return KIRA_WLDND_ERR_RECEIVE_DENIED;
    }
    if (!session->has_target) {
        return KIRA_WLDND_ERR_NO_TARGET;
    }
    if (requester_surface_id != session->target_surface_id ||
        offer_id != session->offer_id) {
        return KIRA_WLDND_ERR_RECEIVE_DENIED;
    }
    if (serial != session->enter_serial) {
        return KIRA_WLDND_ERR_STALE_SERIAL;
    }
    if (!session->has_accepted_mime || session->accepted_mime[0] == '\0' ||
        session->negotiated_action == KIRA_WLDND_ACTION_NONE) {
        return KIRA_WLDND_ERR_RECEIVE_DENIED;
    }
    if (!kira_wldnd_is_mime_offered(session, mime_type)) {
        return KIRA_WLDND_ERR_UNSUPPORTED_MIME;
    }

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_SEND,
                      session->source_surface_id,
                      session->offer_id,
                      session->enter_serial,
                      session->negotiated_action,
                      KIRA_WLDND_CANCEL_NONE,
                      mime_type);
    return KIRA_WLDND_OK;
}

/* ==========================================================================
 * Drop Validation, Finish & Cancellation
 * ========================================================================== */

bool kira_wldnd_can_drop(const kira_wldnd_session_t *session) {
    if (!session || session->state != KIRA_WLDND_STATE_DRAGGING) {
        return false;
    }
    if (!session->has_target) {
        return false;
    }
    if (!session->has_accepted_mime || session->accepted_mime[0] == '\0') {
        return false;
    }
    if (session->negotiated_action == KIRA_WLDND_ACTION_NONE) {
        return false;
    }
    return true;
}

static void wldnd_cancel_internal(kira_wldnd_session_t *session,
                                  kira_wldnd_cancel_reason_t reason) {
    uint32_t prev_offer = session->offer_id;
    uint32_t prev_serial = session->enter_serial;

    if (session->state == KIRA_WLDND_STATE_DRAGGING && session->has_target) {
        wldnd_emit_simple(session,
                          KIRA_WLDND_EVENT_TARGET_LEAVE,
                          session->target_surface_id,
                          prev_offer,
                          prev_serial,
                          KIRA_WLDND_ACTION_NONE,
                          KIRA_WLDND_CANCEL_NONE,
                          NULL);
    }

    session->state = KIRA_WLDND_STATE_CANCELLED;
    session->cancel_reason = reason;
    wldnd_clear_target_state(session);

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_CANCELLED,
                      session->source_surface_id,
                      prev_offer,
                      prev_serial,
                      KIRA_WLDND_ACTION_NONE,
                      reason,
                      NULL);
}

kira_wldnd_status_t kira_wldnd_drop(kira_wldnd_session_t *session) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }

    if (!session->has_target) {
        wldnd_cancel_internal(session, KIRA_WLDND_CANCEL_NO_TARGET);
        return KIRA_WLDND_ERR_DROP_REJECTED;
    }
    if (!session->has_accepted_mime || session->accepted_mime[0] == '\0') {
        wldnd_cancel_internal(session, KIRA_WLDND_CANCEL_NO_ACCEPTED_MIME);
        return KIRA_WLDND_ERR_DROP_REJECTED;
    }
    if (session->negotiated_action == KIRA_WLDND_ACTION_NONE) {
        wldnd_cancel_internal(session, KIRA_WLDND_CANCEL_NO_ACTION);
        return KIRA_WLDND_ERR_DROP_REJECTED;
    }

    session->state = KIRA_WLDND_STATE_DROPPED;

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_TARGET_DROP,
                      session->target_surface_id,
                      session->offer_id,
                      session->enter_serial,
                      session->negotiated_action,
                      KIRA_WLDND_CANCEL_NONE,
                      session->accepted_mime);

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_DND_DROP_PERFORMED,
                      session->source_surface_id,
                      session->offer_id,
                      session->enter_serial,
                      session->negotiated_action,
                      KIRA_WLDND_CANCEL_NONE,
                      session->accepted_mime);

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_finish(kira_wldnd_session_t *session) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DROPPED) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (session->negotiated_action == KIRA_WLDND_ACTION_NONE ||
        session->negotiated_action == KIRA_WLDND_ACTION_ASK) {
        return KIRA_WLDND_ERR_UNRESOLVED_ACTION;
    }

    session->state = KIRA_WLDND_STATE_FINISHED;

    wldnd_emit_simple(session,
                      KIRA_WLDND_EVENT_SOURCE_DND_FINISHED,
                      session->source_surface_id,
                      session->offer_id,
                      session->enter_serial,
                      session->negotiated_action,
                      KIRA_WLDND_CANCEL_NONE,
                      session->accepted_mime);

    return KIRA_WLDND_OK;
}

kira_wldnd_status_t kira_wldnd_cancel(kira_wldnd_session_t *session,
                                      kira_wldnd_cancel_reason_t reason) {
    if (!session) {
        return KIRA_WLDND_ERR_INVALID_ARG;
    }
    if (session->state != KIRA_WLDND_STATE_DRAGGING &&
        session->state != KIRA_WLDND_STATE_DROPPED) {
        return KIRA_WLDND_ERR_INVALID_STATE;
    }
    if (reason == KIRA_WLDND_CANCEL_NONE) {
        reason = KIRA_WLDND_CANCEL_USER;
    }
    wldnd_cancel_internal(session, reason);
    return KIRA_WLDND_OK;
}

/* ==========================================================================
 * Protocol Event Queue & Stringifiers
 * ========================================================================== */

size_t kira_wldnd_event_count(const kira_wldnd_session_t *session) {
    return session ? session->event_count : 0U;
}

bool kira_wldnd_poll_event(kira_wldnd_session_t *session,
                           kira_wldnd_event_t *out_event) {
    if (!session || !out_event || session->event_count == 0U) {
        return false;
    }
    *out_event = session->event_queue[session->event_head];
    session->event_head = (session->event_head + 1U) % KIRA_WLDND_EVENT_QUEUE_CAP;
    session->event_count--;
    return true;
}

void kira_wldnd_clear_events(kira_wldnd_session_t *session) {
    if (!session) {
        return;
    }
    session->event_head = 0U;
    session->event_count = 0U;
}

const char *kira_wldnd_state_name(kira_wldnd_state_t state) {
    switch (state) {
        case KIRA_WLDND_STATE_IDLE:      return "IDLE";
        case KIRA_WLDND_STATE_DRAGGING:  return "DRAGGING";
        case KIRA_WLDND_STATE_DROPPED:   return "DROPPED";
        case KIRA_WLDND_STATE_FINISHED:  return "FINISHED";
        case KIRA_WLDND_STATE_CANCELLED: return "CANCELLED";
        default:                         return "UNKNOWN";
    }
}

const char *kira_wldnd_action_name(uint32_t action) {
    switch (action) {
        case KIRA_WLDND_ACTION_NONE: return "NONE";
        case KIRA_WLDND_ACTION_COPY: return "COPY";
        case KIRA_WLDND_ACTION_MOVE: return "MOVE";
        case KIRA_WLDND_ACTION_ASK:  return "ASK";
        default:                     return "MASK";
    }
}

const char *kira_wldnd_cancel_reason_name(kira_wldnd_cancel_reason_t reason) {
    switch (reason) {
        case KIRA_WLDND_CANCEL_NONE:             return "NONE";
        case KIRA_WLDND_CANCEL_USER:             return "USER";
        case KIRA_WLDND_CANCEL_NO_TARGET:        return "NO_TARGET";
        case KIRA_WLDND_CANCEL_NO_ACCEPTED_MIME: return "NO_ACCEPTED_MIME";
        case KIRA_WLDND_CANCEL_NO_ACTION:        return "NO_ACTION";
        case KIRA_WLDND_CANCEL_SOURCE_DESTROYED: return "SOURCE_DESTROYED";
        default:                                 return "UNKNOWN";
    }
}

const char *kira_wldnd_event_type_name(kira_wldnd_event_type_t type) {
    switch (type) {
        case KIRA_WLDND_EVENT_NONE:                      return "NONE";
        case KIRA_WLDND_EVENT_TARGET_ENTER:              return "TARGET_ENTER";
        case KIRA_WLDND_EVENT_TARGET_MOTION:             return "TARGET_MOTION";
        case KIRA_WLDND_EVENT_TARGET_LEAVE:              return "TARGET_LEAVE";
        case KIRA_WLDND_EVENT_TARGET_DROP:               return "TARGET_DROP";
        case KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS:      return "OFFER_SOURCE_ACTIONS";
        case KIRA_WLDND_EVENT_OFFER_ACTION:              return "OFFER_ACTION";
        case KIRA_WLDND_EVENT_SOURCE_TARGET:             return "SOURCE_TARGET";
        case KIRA_WLDND_EVENT_SOURCE_ACTION:             return "SOURCE_ACTION";
        case KIRA_WLDND_EVENT_SOURCE_SEND:               return "SOURCE_SEND";
        case KIRA_WLDND_EVENT_SOURCE_DND_DROP_PERFORMED: return "SOURCE_DND_DROP_PERFORMED";
        case KIRA_WLDND_EVENT_SOURCE_DND_FINISHED:       return "SOURCE_DND_FINISHED";
        case KIRA_WLDND_EVENT_SOURCE_CANCELLED:          return "SOURCE_CANCELLED";
        default:                                         return "UNKNOWN";
    }
}

const char *kira_wldnd_status_name(kira_wldnd_status_t status) {
    switch (status) {
        case KIRA_WLDND_OK:                    return "OK";
        case KIRA_WLDND_ERR_INVALID_ARG:       return "ERR_INVALID_ARG";
        case KIRA_WLDND_ERR_INVALID_STATE:     return "ERR_INVALID_STATE";
        case KIRA_WLDND_ERR_INVALID_ACTION:    return "ERR_INVALID_ACTION";
        case KIRA_WLDND_ERR_INVALID_MIME:      return "ERR_INVALID_MIME";
        case KIRA_WLDND_ERR_MIME_FULL:         return "ERR_MIME_FULL";
        case KIRA_WLDND_ERR_UNSUPPORTED_MIME:  return "ERR_UNSUPPORTED_MIME";
        case KIRA_WLDND_ERR_NO_TARGET:         return "ERR_NO_TARGET";
        case KIRA_WLDND_ERR_STALE_SERIAL:      return "ERR_STALE_SERIAL";
        case KIRA_WLDND_ERR_DROP_REJECTED:     return "ERR_DROP_REJECTED";
        case KIRA_WLDND_ERR_UNRESOLVED_ACTION: return "ERR_UNRESOLVED_ACTION";
        case KIRA_WLDND_ERR_PRIVACY_BLOCKED:   return "ERR_PRIVACY_BLOCKED";
        case KIRA_WLDND_ERR_RECEIVE_DENIED:    return "ERR_RECEIVE_DENIED";
        default:                               return "ERR_UNKNOWN";
    }
}
