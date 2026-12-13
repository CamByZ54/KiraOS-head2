#include "kira_wayland_dnd_proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void test_action_negotiation_matrix(void) {
    const uint32_t C = KIRA_WLDND_ACTION_COPY;
    const uint32_t M = KIRA_WLDND_ACTION_MOVE;
    const uint32_t A = KIRA_WLDND_ACTION_ASK;
    const uint32_t N = KIRA_WLDND_ACTION_NONE;

    /* Preferred action honored when present in intersection */
    CHECK(kira_wldnd_negotiate_action(C | M | A, C | M | A, M) == M);
    CHECK(kira_wldnd_negotiate_action(C | M | A, C | M | A, A) == A);
    CHECK(kira_wldnd_negotiate_action(C | M, M | A, M) == M);

    /* Lowest-bit fallback (COPY > MOVE > ASK) when preferred not in intersection */
    CHECK(kira_wldnd_negotiate_action(C | M | A, C | M | A, N) == C);
    CHECK(kira_wldnd_negotiate_action(C | M, C | M, A) == C);
    CHECK(kira_wldnd_negotiate_action(M | A, M | A, C) == M);
    CHECK(kira_wldnd_negotiate_action(M | A, M | A, N) == M);
    CHECK(kira_wldnd_negotiate_action(A, C | M | A, C) == A);
    CHECK(kira_wldnd_negotiate_action(C | M | A, A, M) == A);

    /* Disjoint or zero masks yield NONE */
    CHECK(kira_wldnd_negotiate_action(C, M, C) == N);
    CHECK(kira_wldnd_negotiate_action(M, A, M) == N);
    CHECK(kira_wldnd_negotiate_action(N, C | M | A, C) == N);
    CHECK(kira_wldnd_negotiate_action(C | M | A, N, C) == N);

    /* Multi-bit preferred is ignored; falls back to lowest bit in intersection */
    CHECK(kira_wldnd_negotiate_action(C | M, C | M, C | M) == C);
    CHECK(kira_wldnd_negotiate_action(M | A, M | A, M | A) == M);

    /* Unknown high bits are masked off safely */
    CHECK(kira_wldnd_negotiate_action(0x80U | M, 0x80U | M, 0x80U) == M);
    CHECK(kira_wldnd_negotiate_action(0xF0U, 0xF0U, 0x10U) == N);

    /* Mask validators */
    CHECK(kira_wldnd_action_mask_valid(N));
    CHECK(kira_wldnd_action_mask_valid(C | M | A));
    CHECK(!kira_wldnd_action_mask_valid(0x08U));
    CHECK(kira_wldnd_action_is_single_or_none(N));
    CHECK(kira_wldnd_action_is_single_or_none(C));
    CHECK(kira_wldnd_action_is_single_or_none(M));
    CHECK(kira_wldnd_action_is_single_or_none(A));
    CHECK(!kira_wldnd_action_is_single_or_none(C | M));
}

static void test_full_drag_drop_finish_lifecycle(void) {
    kira_wldnd_session_t s;
    kira_wldnd_event_t ev;
    const char *mimes[] = { "text/uri-list", "text/plain;charset=utf-8", "text/uri-list" };

    CHECK(kira_wldnd_init(&s) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_IDLE);
    CHECK(strcmp(kira_wldnd_state_name(s.state), "IDLE") == 0);

    /* Start drag with source surface 10, icon surface 99 + hotspot (-8, -12) */
    CHECK(kira_wldnd_start_drag(&s, 10U, 99U, -8, -12, mimes, 3U,
                                KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_MOVE,
                                100U) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_DRAGGING);
    CHECK(s.source_surface_id == 10U);
    CHECK(s.icon.attached);
    CHECK(s.icon.surface_id == 99U);
    CHECK(s.icon.hotspot_x == -8);
    CHECK(s.icon.hotspot_y == -12);
    CHECK(s.offered_mime_count == 2U); /* deduplicated */
    CHECK(s.start_serial == 100U);
    CHECK(kira_wldnd_is_mime_offered(&s, "text/uri-list"));
    CHECK(kira_wldnd_is_mime_offered(&s, "text/plain;charset=utf-8"));
    CHECK(!kira_wldnd_is_mime_offered(&s, "image/png"));

    /* Update icon hotspot */
    CHECK(kira_wldnd_set_icon(&s, 99U, -4, -6) == KIRA_WLDND_OK);
    CHECK(s.icon.hotspot_x == -4 && s.icon.hotspot_y == -6);

    /* Enter target window 20 */
    CHECK(kira_wldnd_enter(&s, 20U, 120, 240, 101U) == KIRA_WLDND_OK);
    CHECK(s.has_target);
    CHECK(s.target_surface_id == 20U);
    CHECK(s.enter_serial == 101U);
    CHECK(s.offer_id == 1U);
    CHECK(!kira_wldnd_can_drop(&s)); /* no accepted MIME or action yet */

    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS);
    CHECK(ev.action == (KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_MOVE));

    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_ENTER);
    CHECK(ev.surface_id == 20U && ev.x == 120 && ev.y == 240 && ev.serial == 101U);

    /* Motion inside window 20 */
    CHECK(kira_wldnd_motion(&s, 500U, 135, 255) == KIRA_WLDND_OK);
    CHECK(s.pointer_x == 135 && s.pointer_y == 255 && s.last_motion_time_ms == 500U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_MOTION && ev.time_ms == 500U);

    /* Stale serial rejected */
    CHECK(kira_wldnd_accept_mime(&s, 100U, "text/uri-list") == KIRA_WLDND_ERR_STALE_SERIAL);
    /* Unoffered MIME rejected */
    CHECK(kira_wldnd_accept_mime(&s, 101U, "application/pdf") == KIRA_WLDND_ERR_UNSUPPORTED_MIME);

    /* Accept offered MIME with matching serial */
    CHECK(kira_wldnd_accept_mime(&s, 101U, "text/uri-list") == KIRA_WLDND_OK);
    CHECK(s.has_accepted_mime);
    CHECK(strcmp(s.accepted_mime, "text/uri-list") == 0);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_TARGET);
    CHECK(strcmp(ev.mime, "text/uri-list") == 0);

    /* Target sets allowed actions (COPY|MOVE) preferring MOVE */
    CHECK(kira_wldnd_set_target_actions(&s,
                                        KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_MOVE,
                                        KIRA_WLDND_ACTION_MOVE) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_MOVE);
    CHECK(kira_wldnd_can_drop(&s));

    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_OFFER_ACTION && ev.action == KIRA_WLDND_ACTION_MOVE);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_ACTION && ev.action == KIRA_WLDND_ACTION_MOVE);

    /* Drop succeeds: DRAGGING -> DROPPED */
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_DROPPED);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_DROP && ev.surface_id == 20U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_DND_DROP_PERFORMED && ev.surface_id == 10U);

    /* Target requests data receive */
    CHECK(kira_wldnd_request_receive(&s, "text/uri-list") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_SEND);
    CHECK(strcmp(ev.mime, "text/uri-list") == 0);

    /* Target finishes transfer: DROPPED -> FINISHED */
    CHECK(kira_wldnd_finish(&s) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_FINISHED);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_DND_FINISHED);
    CHECK(ev.action == KIRA_WLDND_ACTION_MOVE);
    CHECK(kira_wldnd_event_count(&s) == 0U);
}

static void test_cross_window_crossing_and_renegotiation(void) {
    kira_wldnd_session_t s;
    kira_wldnd_event_t ev;
    const char *mimes[] = { "text/plain", "text/html" };

    CHECK(kira_wldnd_init(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_start_drag(&s, 1U, 0U, 0, 0, mimes, 2U,
                                KIRA_WLDND_ACTION_ALL, 0U) == KIRA_WLDND_OK);
    CHECK(!s.icon.attached);

    /* Enter Window A (surface 2) */
    CHECK(kira_wldnd_enter(&s, 2U, 10, 20, 0U) == KIRA_WLDND_OK);
    uint32_t serial_a = s.enter_serial;
    uint32_t offer_a = s.offer_id;
    CHECK(kira_wldnd_accept_mime(&s, serial_a, "text/html") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_COPY);
    kira_wldnd_clear_events(&s);

    /* Directly cross into Window B (surface 3) without explicit leave */
    CHECK(kira_wldnd_enter(&s, 3U, 5, 5, 0U) == KIRA_WLDND_OK);
    CHECK(s.target_surface_id == 3U);
    CHECK(s.offer_id == offer_a + 1U);
    CHECK(s.enter_serial > serial_a);
    CHECK(s.window_crossings == 2U);
    CHECK(!s.has_accepted_mime);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_NONE);

    /* Verify leave + source resets + new offer/enter sequence */
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_LEAVE && ev.surface_id == 2U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_TARGET && ev.mime[0] == '\0');
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_ACTION && ev.action == KIRA_WLDND_ACTION_NONE);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_OFFER_SOURCE_ACTIONS && ev.surface_id == 3U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_ENTER && ev.surface_id == 3U);

    /* Old serial from Window A must be rejected on Window B */
    CHECK(kira_wldnd_accept_mime(&s, serial_a, "text/plain") == KIRA_WLDND_ERR_STALE_SERIAL);

    /* Window B negotiates ASK, drops, cannot finish until ASK resolves to COPY */
    CHECK(kira_wldnd_accept_mime(&s, s.enter_serial, "text/plain") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_ASK,
                                        KIRA_WLDND_ACTION_ASK) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_ASK);
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_DROPPED);

    /* Finishing while still ASK must fail per Wayland v3 spec */
    CHECK(kira_wldnd_finish(&s) == KIRA_WLDND_ERR_UNRESOLVED_ACTION);
    CHECK(s.state == KIRA_WLDND_STATE_DROPPED);

    /* User picks COPY from ASK menu -> now finish succeeds */
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_COPY);
    CHECK(kira_wldnd_finish(&s) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_FINISHED);
}

static void test_invalid_drop_clean_cancellation(void) {
    kira_wldnd_session_t s;
    kira_wldnd_event_t ev;
    const char *mimes[] = { "image/png" };

    CHECK(kira_wldnd_init(&s) == KIRA_WLDND_OK);

    /* Case 1: Drop with no target surface -> clean cancel (NO_TARGET) */
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, mimes, 1U,
                                KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_ERR_DROP_REJECTED);
    CHECK(s.state == KIRA_WLDND_STATE_CANCELLED);
    CHECK(s.cancel_reason == KIRA_WLDND_CANCEL_NO_TARGET);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_CANCELLED &&
          ev.cancel_reason == KIRA_WLDND_CANCEL_NO_TARGET);

    /* Case 2: Drop over target that did not accept any MIME -> LEAVE + CANCELLED */
    CHECK(kira_wldnd_reset(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, mimes, 1U,
                                KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_enter(&s, 30U, 0, 0, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    kira_wldnd_clear_events(&s);
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_ERR_DROP_REJECTED);
    CHECK(s.state == KIRA_WLDND_STATE_CANCELLED);
    CHECK(s.cancel_reason == KIRA_WLDND_CANCEL_NO_ACCEPTED_MIME);
    CHECK(!s.has_target);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_LEAVE && ev.surface_id == 30U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_CANCELLED &&
          ev.cancel_reason == KIRA_WLDND_CANCEL_NO_ACCEPTED_MIME);

    /* Case 3: Drop with accepted MIME but disjoint actions -> LEAVE + CANCELLED */
    CHECK(kira_wldnd_reset(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, mimes, 1U,
                                KIRA_WLDND_ACTION_MOVE, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_enter(&s, 40U, 15, 25, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_accept_mime(&s, s.enter_serial, "image/png") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_NONE);
    kira_wldnd_clear_events(&s);
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_ERR_DROP_REJECTED);
    CHECK(s.state == KIRA_WLDND_STATE_CANCELLED);
    CHECK(s.cancel_reason == KIRA_WLDND_CANCEL_NO_ACTION);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_TARGET_LEAVE && ev.surface_id == 40U);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_CANCELLED &&
          ev.cancel_reason == KIRA_WLDND_CANCEL_NO_ACTION);

    /* Case 4: Explicit leave then drop -> NO_TARGET */
    CHECK(kira_wldnd_reset(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, mimes, 1U,
                                KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_enter(&s, 50U, 1, 1, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_accept_mime(&s, s.enter_serial, "image/png") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_leave(&s) == KIRA_WLDND_OK);
    CHECK(!s.has_target);
    CHECK(kira_wldnd_motion(&s, 10U, 2, 2) == KIRA_WLDND_ERR_NO_TARGET);
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_ERR_DROP_REJECTED);
    CHECK(s.state == KIRA_WLDND_STATE_CANCELLED);
    CHECK(s.cancel_reason == KIRA_WLDND_CANCEL_NO_TARGET);
}

static void test_dynamic_source_action_update_and_validation(void) {
    kira_wldnd_session_t s;
    const char *bad_mimes[] = { "notamime" };
    const char *good_mimes[] = { "text/plain" };

    CHECK(kira_wldnd_init(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, bad_mimes, 1U,
                                KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_ERR_INVALID_MIME);
    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, good_mimes, 1U,
                                KIRA_WLDND_ACTION_NONE, 0U) == KIRA_WLDND_ERR_INVALID_ACTION);

    CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, good_mimes, 1U,
                                KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_MOVE,
                                0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_enter(&s, 60U, 0, 0, 0U) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY | KIRA_WLDND_ACTION_MOVE,
                                        KIRA_WLDND_ACTION_MOVE) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_MOVE);

    /* Source drops MOVE capability -> compositor renegotiates to COPY */
    CHECK(kira_wldnd_set_source_actions(&s, KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    CHECK(s.negotiated_action == KIRA_WLDND_ACTION_COPY);

    /* Explicit user cancel during DRAGGING */
    CHECK(kira_wldnd_cancel(&s, KIRA_WLDND_CANCEL_USER) == KIRA_WLDND_OK);
    CHECK(s.state == KIRA_WLDND_STATE_CANCELLED);
    CHECK(s.cancel_reason == KIRA_WLDND_CANCEL_USER);

    /* Stringifier sanity */
    CHECK(strcmp(kira_wldnd_action_name(KIRA_WLDND_ACTION_ASK), "ASK") == 0);
    CHECK(strcmp(kira_wldnd_cancel_reason_name(KIRA_WLDND_CANCEL_USER), "USER") == 0);
    CHECK(strcmp(kira_wldnd_event_type_name(KIRA_WLDND_EVENT_TARGET_DROP), "TARGET_DROP") == 0);
    CHECK(strcmp(kira_wldnd_status_name(KIRA_WLDND_OK), "OK") == 0);
}

static void test_privacy_hint_case_dedup_and_gated_receive(void) {
    kira_wldnd_session_t s;
    kira_wldnd_event_t ev;

    /* Privacy-hint MIME detection (case-insensitive, with/without type prefix or params) */
    CHECK(kira_wldnd_is_privacy_hint_mime("x-kde-passwordManagerHint"));
    CHECK(kira_wldnd_is_privacy_hint_mime("X-KDE-PASSWORDMANAGERHINT"));
    CHECK(kira_wldnd_is_privacy_hint_mime("application/x-kde-passwordManagerHint"));
    CHECK(kira_wldnd_is_privacy_hint_mime("text/x-kde-passwordManagerHint;charset=utf-8"));
    CHECK(!kira_wldnd_is_privacy_hint_mime("text/plain"));
    CHECK(!kira_wldnd_is_privacy_hint_mime(NULL));

    /* Privacy-hint MIMEs must be blocked in drag offers without mutating state */
    CHECK(kira_wldnd_init(&s) == KIRA_WLDND_OK);
    {
        const char *priv1[] = { "text/plain", "x-kde-passwordManagerHint" };
        const char *priv2[] = { "application/X-KDE-PasswordManagerHint" };
        CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, priv1, 2U,
                                    KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_ERR_PRIVACY_BLOCKED);
        CHECK(s.state == KIRA_WLDND_STATE_IDLE);
        CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, priv2, 1U,
                                    KIRA_WLDND_ACTION_COPY, 0U) == KIRA_WLDND_ERR_PRIVACY_BLOCKED);
        CHECK(s.state == KIRA_WLDND_STATE_IDLE);
    }

    /* Case-insensitive MIME deduplication and lookup */
    {
        const char *mixed_mimes[] = {
            "TEXT/URI-LIST",
            "text/uri-list",
            "Text/Plain;Charset=UTF-8",
            "text/plain;charset=utf-8"
        };
        CHECK(kira_wldnd_start_drag(&s, 10U, 0U, 0, 0, mixed_mimes, 4U,
                                    KIRA_WLDND_ACTION_COPY, 200U) == KIRA_WLDND_OK);
        CHECK(s.offered_mime_count == 2U);
        CHECK(kira_wldnd_is_mime_offered(&s, "text/uri-list"));
        CHECK(kira_wldnd_is_mime_offered(&s, "TEXT/PLAIN;CHARSET=UTF-8"));
    }

    /* Gated receive before entering any target -> NO_TARGET (or RECEIVE_DENIED if require_dropped) */
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, 1U, 201U, "text/uri-list", false) ==
          KIRA_WLDND_ERR_NO_TARGET);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, 1U, 201U, "text/uri-list", true) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);

    /* Enter target surface 20 */
    CHECK(kira_wldnd_enter(&s, 20U, 50, 60, 201U) == KIRA_WLDND_OK);
    uint32_t active_offer = s.offer_id;
    uint32_t active_serial = s.enter_serial;
    kira_wldnd_clear_events(&s);

    /* Gated receive denied before MIME acceptance & action negotiation */
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "text/uri-list", false) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);

    /* Accept MIME and negotiate COPY */
    CHECK(kira_wldnd_accept_mime(&s, active_serial, "text/uri-list") == KIRA_WLDND_OK);
    CHECK(kira_wldnd_set_target_actions(&s, KIRA_WLDND_ACTION_COPY,
                                        KIRA_WLDND_ACTION_COPY) == KIRA_WLDND_OK);
    kira_wldnd_clear_events(&s);

    /* Spoofed surface ID, wrong offer ID, stale serial, or require_dropped during DRAGGING denied */
    CHECK(kira_wldnd_request_receive_gated(&s, 999U, active_offer, active_serial,
                                           "text/uri-list", false) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer + 1U, active_serial,
                                           "text/uri-list", false) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial - 1U,
                                           "text/uri-list", false) ==
          KIRA_WLDND_ERR_STALE_SERIAL);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "text/uri-list", true) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "x-kde-passwordManagerHint", false) ==
          KIRA_WLDND_ERR_PRIVACY_BLOCKED);

    /* Focused target preview receive (require_dropped == false) permitted during DRAGGING */
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "text/uri-list", false) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_SEND);

    /* Drop -> now require_dropped == true succeeds for focused surface, still blocks spoofed surface */
    CHECK(kira_wldnd_drop(&s) == KIRA_WLDND_OK);
    kira_wldnd_clear_events(&s);
    CHECK(kira_wldnd_request_receive_gated(&s, 999U, active_offer, active_serial,
                                           "text/uri-list", true) ==
          KIRA_WLDND_ERR_RECEIVE_DENIED);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "text/uri-list", true) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_poll_event(&s, &ev));
    CHECK(ev.type == KIRA_WLDND_EVENT_SOURCE_SEND);
    CHECK(strcmp(ev.mime, "text/uri-list") == 0);

    /* After finish, gated receive is rejected with INVALID_STATE */
    CHECK(kira_wldnd_finish(&s) == KIRA_WLDND_OK);
    CHECK(kira_wldnd_request_receive_gated(&s, 20U, active_offer, active_serial,
                                           "text/uri-list", true) ==
          KIRA_WLDND_ERR_INVALID_STATE);

    /* Status names for new error codes */
    CHECK(strcmp(kira_wldnd_status_name(KIRA_WLDND_ERR_PRIVACY_BLOCKED),
                 "ERR_PRIVACY_BLOCKED") == 0);
    CHECK(strcmp(kira_wldnd_status_name(KIRA_WLDND_ERR_RECEIVE_DENIED),
                 "ERR_RECEIVE_DENIED") == 0);
}

int main(void) {
    test_action_negotiation_matrix();
    test_full_drag_drop_finish_lifecycle();
    test_cross_window_crossing_and_renegotiation();
    test_invalid_drop_clean_cancellation();
    test_dynamic_source_action_update_and_validation();
    test_privacy_hint_case_dedup_and_gated_receive();

    printf("PASS: test_wayland_dnd_proto (%d assertions verified)\n", g_checks);
    return 0;
}
