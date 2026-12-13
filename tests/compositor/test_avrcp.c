#include "kira_avrcp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn)                                     \
    do {                                                 \
        fn();                                            \
        g_tests_passed++;                                \
        printf("[PASS] %s\n", #fn);                      \
    } while (0)

/* =========================================================================
 * Mock Media Player Fixture & Event Recorder
 * ========================================================================= */

typedef struct {
    kira_avrcp_controller_t *ctrl;
    const kira_avrcp_track_t *playlist;
    size_t playlist_len;
    size_t track_idx;
    bool reject_commands;
    kira_avrcp_cmd_t last_cmd;
    int cmd_count;
} mock_player_ctx_t;

static bool mock_player_on_cmd(uint32_t player_id,
                               kira_avrcp_cmd_t cmd,
                               void *user_data) {
    mock_player_ctx_t *ctx = (mock_player_ctx_t *)user_data;
    if (ctx == NULL) {
        return true;
    }
    if (ctx->reject_commands) {
        return false;
    }

    ctx->last_cmd = cmd;
    ctx->cmd_count++;

    if (ctx->playlist != NULL && ctx->playlist_len > 0U) {
        if (cmd == KIRA_AVRCP_CMD_NEXT) {
            ctx->track_idx = (ctx->track_idx + 1U) % ctx->playlist_len;
            (void)kira_avrcp_set_track(ctx->ctrl, player_id, &ctx->playlist[ctx->track_idx]);
        } else if (cmd == KIRA_AVRCP_CMD_PREV) {
            ctx->track_idx = (ctx->track_idx == 0U)
                                 ? (ctx->playlist_len - 1U)
                                 : (ctx->track_idx - 1U);
            (void)kira_avrcp_set_track(ctx->ctrl, player_id, &ctx->playlist[ctx->track_idx]);
        }
    }
    return true;
}

typedef struct {
    int registered_count;
    int unregistered_count;
    int focus_changed_count;
    int playback_changed_count;
    int track_changed_count;
    int position_changed_count;
    int volume_changed_count;
    int command_dispatched_count;
    int bt_link_changed_count;
    kira_avrcp_event_t last_event;
} event_log_t;

static void record_event(const kira_avrcp_event_t *evt, void *user_data) {
    event_log_t *log = (event_log_t *)user_data;
    if (log == NULL || evt == NULL) {
        return;
    }
    log->last_event = *evt;
    switch (evt->type) {
        case KIRA_AVRCP_EVT_PLAYER_REGISTERED:
            log->registered_count++;
            break;
        case KIRA_AVRCP_EVT_PLAYER_UNREGISTERED:
            log->unregistered_count++;
            break;
        case KIRA_AVRCP_EVT_FOCUS_CHANGED:
            log->focus_changed_count++;
            break;
        case KIRA_AVRCP_EVT_PLAYBACK_CHANGED:
            log->playback_changed_count++;
            break;
        case KIRA_AVRCP_EVT_TRACK_CHANGED:
            log->track_changed_count++;
            break;
        case KIRA_AVRCP_EVT_POSITION_CHANGED:
            log->position_changed_count++;
            break;
        case KIRA_AVRCP_EVT_VOLUME_CHANGED:
            log->volume_changed_count++;
            break;
        case KIRA_AVRCP_EVT_COMMAND_DISPATCHED:
            log->command_dispatched_count++;
            break;
        case KIRA_AVRCP_EVT_BT_LINK_CHANGED:
            log->bt_link_changed_count++;
            break;
    }
}

/* =========================================================================
 * Test Cases
 * ========================================================================= */

static void test_init_and_empty_state(void) {
    kira_avrcp_controller_t ctrl;
    kira_avrcp_init(&ctrl);

    assert(ctrl.player_count == 0U);
    assert(kira_avrcp_get_focus(&ctrl) == KIRA_AVRCP_INVALID_ID);
    assert(kira_avrcp_get_focused_player(&ctrl) == NULL);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_ERR_NO_FOCUS);

    kira_avrcp_track_t track;
    assert(kira_avrcp_get_active_track(&ctrl, &track) == KIRA_AVRCP_ERR_NO_FOCUS);

    kira_avrcp_volume_t vol;
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.percent == 50U);
    assert(vol.avrcp_level == 64U);
    assert(!vol.muted);

    char buf[128];
    int len = kira_avrcp_format_now_playing(&ctrl, buf, sizeof(buf));
    assert(len > 0);
    assert(strstr(buf, "No active media session") != NULL);
}

static void test_multi_player_registration_and_focus(void) {
    kira_avrcp_controller_t ctrl;
    event_log_t log;
    memset(&log, 0, sizeof(log));
    kira_avrcp_init(&ctrl);
    kira_avrcp_set_event_callback(&ctrl, record_event, &log);

    uint32_t spotify_id = 0U, browser_id = 0U, kiramedia_id = 0U;

    kira_avrcp_player_desc_t spotify = {
        .name = "Spotify",
        .app_id = "com.spotify.music",
        .type = KIRA_AVRCP_PLAYER_AUDIO,
        .capabilities = KIRA_AVRCP_CAP_ALL_TRANSPORT,
        .on_command = NULL,
        .user_data = NULL
    };
    kira_avrcp_player_desc_t browser = {
        .name = "Browser",
        .app_id = "org.kiraos.browser",
        .type = KIRA_AVRCP_PLAYER_BROWSER,
        .capabilities = KIRA_AVRCP_CAP_ALL_TRANSPORT,
        .on_command = NULL,
        .user_data = NULL
    };
    kira_avrcp_player_desc_t kiramedia = {
        .name = "KiraMedia",
        .app_id = "org.kiraos.media",
        .type = KIRA_AVRCP_PLAYER_SYSTEM,
        .capabilities = 0U, /* Defaults to ALL_TRANSPORT */
        .on_command = NULL,
        .user_data = NULL
    };

    assert(kira_avrcp_register_player(&ctrl, &spotify, &spotify_id) == KIRA_AVRCP_OK);
    assert(kira_avrcp_register_player(&ctrl, &browser, &browser_id) == KIRA_AVRCP_OK);
    assert(kira_avrcp_register_player(&ctrl, &kiramedia, &kiramedia_id) == KIRA_AVRCP_OK);

    assert(ctrl.player_count == 3U);
    assert(log.registered_count == 3);
    /* First registered player auto-acquires focus */
    assert(kira_avrcp_get_focus(&ctrl) == spotify_id);

    uint32_t ids[8];
    size_t n = kira_avrcp_list_players(&ctrl, ids, 8U);
    assert(n == 3U);

    /* Explicit focus switch by name */
    assert(kira_avrcp_set_focus_by_name(&ctrl, "Browser") == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focus(&ctrl) == browser_id);
    assert(strcmp(kira_avrcp_get_focused_player(&ctrl)->name, "Browser") == 0);

    /* Playing on KiraMedia auto-focuses it and pauses previous playing player */
    assert(kira_avrcp_set_playback_state(&ctrl, browser_id, KIRA_AVRCP_STATE_PLAYING) == KIRA_AVRCP_OK);
    assert(kira_avrcp_find_player(&ctrl, browser_id)->state == KIRA_AVRCP_STATE_PLAYING);

    assert(kira_avrcp_set_playback_state(&ctrl, kiramedia_id, KIRA_AVRCP_STATE_PLAYING) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focus(&ctrl) == kiramedia_id);
    assert(kira_avrcp_find_player(&ctrl, browser_id)->state == KIRA_AVRCP_STATE_PAUSED);

    /* Unregister focused player -> falls back to MRU remaining player (Browser) */
    assert(kira_avrcp_unregister_player(&ctrl, kiramedia_id) == KIRA_AVRCP_OK);
    assert(ctrl.player_count == 2U);
    assert(kira_avrcp_get_focus(&ctrl) == browser_id);

    /* Unregister remaining players -> focus returns to INVALID_ID */
    assert(kira_avrcp_unregister_player(&ctrl, browser_id) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focus(&ctrl) == spotify_id);
    assert(kira_avrcp_unregister_player(&ctrl, spotify_id) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focus(&ctrl) == KIRA_AVRCP_INVALID_ID);
    assert(ctrl.player_count == 0U);
}

static void test_transport_commands_and_playlist_callback(void) {
    kira_avrcp_controller_t ctrl;
    kira_avrcp_init(&ctrl);

    const kira_avrcp_track_t playlist[3] = {
        {
            .title = "Midnight City",
            .artist = "M83",
            .album = "Hurry Up, We're Dreaming",
            .duration_ms = 243000U,
            .position_ms = 0U,
            .track_number = 1U,
            .total_tracks = 3U,
            .track_uid = 101U
        },
        {
            .title = "Nightcall",
            .artist = "Kavinsky",
            .album = "OutRun",
            .duration_ms = 258000U,
            .position_ms = 0U,
            .track_number = 2U,
            .total_tracks = 3U,
            .track_uid = 102U
        },
        {
            .title = "Resonance",
            .artist = "HOME",
            .album = "Odyssey",
            .duration_ms = 212000U,
            .position_ms = 0U,
            .track_number = 3U,
            .total_tracks = 3U,
            .track_uid = 103U
        }
    };

    mock_player_ctx_t ctx = {
        .ctrl = &ctrl,
        .playlist = playlist,
        .playlist_len = 3U,
        .track_idx = 0U,
        .reject_commands = false,
        .last_cmd = KIRA_AVRCP_CMD_STOP,
        .cmd_count = 0
    };

    kira_avrcp_player_desc_t desc = {
        .name = "Spotify",
        .app_id = "com.spotify.music",
        .type = KIRA_AVRCP_PLAYER_AUDIO,
        .capabilities = KIRA_AVRCP_CAP_ALL_TRANSPORT,
        .on_command = mock_player_on_cmd,
        .user_data = &ctx
    };

    uint32_t pid = 0U;
    assert(kira_avrcp_register_player(&ctrl, &desc, &pid) == KIRA_AVRCP_OK);
    assert(kira_avrcp_set_track(&ctrl, pid, &playlist[0]) == KIRA_AVRCP_OK);

    /* PLAY */
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->state == KIRA_AVRCP_STATE_PLAYING);

    /* Advance position while playing */
    assert(kira_avrcp_advance_position(&ctrl, pid, 45000U) == KIRA_AVRCP_OK);
    kira_avrcp_track_t active;
    assert(kira_avrcp_get_active_track(&ctrl, &active) == KIRA_AVRCP_OK);
    assert(active.position_ms == 45000U);

    /* PAUSE */
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PAUSE) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->state == KIRA_AVRCP_STATE_PAUSED);
    /* Advancing while paused does not move position */
    assert(kira_avrcp_advance_position(&ctrl, pid, 10000U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->track.position_ms == 45000U);

    /* TOGGLE_PLAY_PAUSE -> PLAYING, then PAUSED */
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->state == KIRA_AVRCP_STATE_PLAYING);

    /* NEXT via AVRCP Pass-Through OpID 0x4B */
    assert(kira_avrcp_handle_passthrough_op(&ctrl, KIRA_AVRCP_OP_FORWARD) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_active_track(&ctrl, &active) == KIRA_AVRCP_OK);
    assert(strcmp(active.title, "Nightcall") == 0);
    assert(strcmp(active.artist, "Kavinsky") == 0);
    assert(active.track_uid == 102U);

    /* PREV via AVRCP Pass-Through OpID 0x4C */
    assert(kira_avrcp_handle_passthrough_op(&ctrl, KIRA_AVRCP_OP_BACKWARD) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_active_track(&ctrl, &active) == KIRA_AVRCP_OK);
    assert(strcmp(active.title, "Midnight City") == 0);
    assert(active.track_uid == 101U);

    /* STOP resets position to 0 */
    assert(kira_avrcp_set_position(&ctrl, pid, 99000U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_STOP) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->state == KIRA_AVRCP_STATE_STOPPED);
    assert(kira_avrcp_get_focused_player(&ctrl)->track.position_ms == 0U);

    /* Rejected command leaves state untouched */
    ctx.reject_commands = true;
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_ERR_REJECTED);
    assert(kira_avrcp_get_focused_player(&ctrl)->state == KIRA_AVRCP_STATE_STOPPED);
}

static void test_metadata_clamping_and_formatting(void) {
    kira_avrcp_controller_t ctrl;
    kira_avrcp_init(&ctrl);

    kira_avrcp_player_desc_t desc = {
        .name = "KiraMedia",
        .app_id = "org.kiraos.media",
        .type = KIRA_AVRCP_PLAYER_SYSTEM
    };
    uint32_t pid = 0U;
    assert(kira_avrcp_register_player(&ctrl, &desc, &pid) == KIRA_AVRCP_OK);

    kira_avrcp_track_t track = {
        .title = "Time",
        .artist = "Hans Zimmer",
        .album = "Inception OST",
        .duration_ms = 275000U,
        .position_ms = 999999U, /* Exceeds duration -> must clamp */
        .track_number = 12U,
        .total_tracks = 12U,
        .track_uid = 500U
    };
    assert(kira_avrcp_set_track(&ctrl, pid, &track) == KIRA_AVRCP_OK);

    kira_avrcp_track_t out;
    assert(kira_avrcp_get_active_track(&ctrl, &out) == KIRA_AVRCP_OK);
    assert(strcmp(out.title, "Time") == 0);
    assert(strcmp(out.artist, "Hans Zimmer") == 0);
    assert(strcmp(out.album, "Inception OST") == 0);
    assert(out.duration_ms == 275000U);
    assert(out.position_ms == 275000U);

    /* Seek to 01:23 (83000ms) and verify overflow-safe advance */
    assert(kira_avrcp_set_position(&ctrl, pid, 83000U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_OK);
    assert(kira_avrcp_advance_position(&ctrl, pid, UINT64_MAX) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_focused_player(&ctrl)->track.position_ms == 275000U);

    assert(kira_avrcp_set_position(&ctrl, pid, 83000U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_set_volume_avrcp(&ctrl, 80U) == KIRA_AVRCP_OK);

    char line[256];
    int n = kira_avrcp_format_now_playing(&ctrl, line, sizeof(line));
    assert(n > 0);
    assert(strstr(line, "[KiraMedia] PLAYING: Hans Zimmer - Time (01:23/04:35)") != NULL);
    assert(strstr(line, "Vol: 63% (AVRCP 80)") != NULL);
}

static void test_absolute_volume_sync_exhaustive(void) {
    /* Exhaustively verify every percent 0..100 round-trips cleanly through 0..127 */
    uint8_t prev_vol = 0U;
    for (uint8_t pct = 0U; pct <= 100U; ++pct) {
        uint8_t avrcp = kira_avrcp_percent_to_vol(pct);
        assert(avrcp <= KIRA_AVRCP_VOL_MAX);
        if (pct > 0U) {
            assert(avrcp > prev_vol); /* Strictly increasing */
        }
        prev_vol = avrcp;

        uint8_t round_trip = kira_avrcp_vol_to_percent(avrcp);
        assert(round_trip == pct);
    }

    /* Exhaustively verify every AVRCP 0..127 level maps monotonically into 0..100 */
    uint8_t prev_pct = 0U;
    for (uint8_t lvl = 0U; lvl <= 127U; ++lvl) {
        uint8_t pct = kira_avrcp_vol_to_percent(lvl);
        assert(pct <= 100U);
        assert(pct >= prev_pct);
        prev_pct = pct;
    }

    /* Exact boundary anchors */
    assert(kira_avrcp_percent_to_vol(0U) == 0U);
    assert(kira_avrcp_percent_to_vol(50U) == 64U);
    assert(kira_avrcp_percent_to_vol(100U) == 127U);
    assert(kira_avrcp_vol_to_percent(0U) == 0U);
    assert(kira_avrcp_vol_to_percent(64U) == 50U);
    assert(kira_avrcp_vol_to_percent(127U) == 100U);

    /* Controller sync & mute/unmute */
    kira_avrcp_controller_t ctrl;
    event_log_t log;
    memset(&log, 0, sizeof(log));
    kira_avrcp_init(&ctrl);
    kira_avrcp_set_event_callback(&ctrl, record_event, &log);

    assert(kira_avrcp_set_volume_percent(&ctrl, 75U) == KIRA_AVRCP_OK);
    kira_avrcp_volume_t vol;
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.percent == 75U);
    assert(vol.avrcp_level == 95U);
    assert(vol.last_source == KIRA_AVRCP_VOL_SRC_LOCAL);

    /* Remote BT headset adjusts volume to 127 (100%) */
    assert(kira_avrcp_set_volume_avrcp(&ctrl, 127U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.avrcp_level == 127U);
    assert(vol.percent == 100U);
    assert(vol.last_source == KIRA_AVRCP_VOL_SRC_REMOTE_BT);

    /* Out-of-range inputs rejected */
    assert(kira_avrcp_set_volume_avrcp(&ctrl, 128U) == KIRA_AVRCP_ERR_RANGE);
    assert(kira_avrcp_set_volume_percent(&ctrl, 101U) == KIRA_AVRCP_ERR_RANGE);

    /* Step adjust with clamping */
    assert(kira_avrcp_adjust_volume_percent(&ctrl, -40) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.percent == 60U);
    assert(kira_avrcp_adjust_volume_percent(&ctrl, -200) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.percent == 0U && vol.avrcp_level == 0U && vol.muted);

    /* Mute & unmute restoration */
    assert(kira_avrcp_set_volume_percent(&ctrl, 80U) == KIRA_AVRCP_OK);
    assert(kira_avrcp_set_muted(&ctrl, true) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(vol.muted && vol.avrcp_level == 0U && vol.percent == 0U);
    assert(kira_avrcp_set_muted(&ctrl, false) == KIRA_AVRCP_OK);
    assert(kira_avrcp_get_volume(&ctrl, &vol) == KIRA_AVRCP_OK);
    assert(!vol.muted && vol.percent == 80U && vol.avrcp_level == kira_avrcp_percent_to_vol(80U));
    assert(log.volume_changed_count >= 6);
}

static void test_capabilities_bt_link_and_limits(void) {
    kira_avrcp_controller_t ctrl;
    kira_avrcp_init(&ctrl);

    /* BT peer connect/disconnect */
    assert(kira_avrcp_bt_connect(&ctrl, "Sony WH-1000XM5", "AA:BB:CC:DD:EE:FF", true) == KIRA_AVRCP_OK);
    assert(ctrl.bt_link.connected);
    assert(ctrl.bt_link.absolute_volume_supported);
    assert(strcmp(ctrl.bt_link.peer_name, "Sony WH-1000XM5") == 0);
    assert(kira_avrcp_bt_disconnect(&ctrl) == KIRA_AVRCP_OK);
    assert(!ctrl.bt_link.connected);

    /* Restricted capability player (PLAY/PAUSE only, no NEXT/PREV) */
    kira_avrcp_player_desc_t radio = {
        .name = "LiveRadio",
        .app_id = "org.kiraos.radio",
        .type = KIRA_AVRCP_PLAYER_AUDIO,
        .capabilities = KIRA_AVRCP_CAP_PLAY | KIRA_AVRCP_CAP_PAUSE
    };
    uint32_t radio_id = 0U;
    assert(kira_avrcp_register_player(&ctrl, &radio, &radio_id) == KIRA_AVRCP_OK);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_OK);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_NEXT) == KIRA_AVRCP_ERR_UNSUPPORTED);
    assert(kira_avrcp_send_command(&ctrl, KIRA_AVRCP_CMD_STOP) == KIRA_AVRCP_ERR_UNSUPPORTED);

    /* Invalid AV/C OpID */
    assert(kira_avrcp_handle_passthrough_op(&ctrl, 0xFFU) == KIRA_AVRCP_ERR_UNSUPPORTED);
    assert(kira_avrcp_cmd_to_op_id(KIRA_AVRCP_CMD_PLAY) == KIRA_AVRCP_OP_PLAY);
    assert(kira_avrcp_cmd_to_op_id(KIRA_AVRCP_CMD_PAUSE) == KIRA_AVRCP_OP_PAUSE);
    assert(kira_avrcp_cmd_to_op_id(KIRA_AVRCP_CMD_STOP) == KIRA_AVRCP_OP_STOP);
    assert(kira_avrcp_cmd_to_op_id(KIRA_AVRCP_CMD_NEXT) == KIRA_AVRCP_OP_FORWARD);
    assert(kira_avrcp_cmd_to_op_id(KIRA_AVRCP_CMD_PREV) == KIRA_AVRCP_OP_BACKWARD);

    /* Fill remaining registry capacity and confirm FULL error */
    for (size_t i = 1U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        char pname[32];
        snprintf(pname, sizeof(pname), "Player_%zu", i);
        kira_avrcp_player_desc_t d = {
            .name = pname,
            .type = KIRA_AVRCP_PLAYER_AUDIO
        };
        assert(kira_avrcp_register_player(&ctrl, &d, NULL) == KIRA_AVRCP_OK);
    }
    assert(ctrl.player_count == KIRA_AVRCP_MAX_PLAYERS);

    kira_avrcp_player_desc_t overflow = {
        .name = "OverflowPlayer",
        .type = KIRA_AVRCP_PLAYER_AUDIO
    };
    assert(kira_avrcp_register_player(&ctrl, &overflow, NULL) == KIRA_AVRCP_ERR_FULL);

    /* Human-readable label helpers */
    assert(strcmp(kira_avrcp_cmd_name(KIRA_AVRCP_CMD_NEXT), "NEXT") == 0);
    assert(strcmp(kira_avrcp_state_name(KIRA_AVRCP_STATE_PAUSED), "PAUSED") == 0);
    assert(strcmp(kira_avrcp_player_type_name(KIRA_AVRCP_PLAYER_BROWSER), "BROWSER") == 0);
}

static void test_volume_transport_routing(void) {
    /* Enum values match ABI contract */
    assert(KIRA_VOL_TRANSPORT_AVRCP == 0);
    assert(KIRA_VOL_TRANSPORT_VCP_BAP == 1);

    /* Classic Bluetooth (is_le_audio_bap == 0) routes via AVRCP */
    assert(kira_avrcp_volume_transport(0) == KIRA_VOL_TRANSPORT_AVRCP);

    /* LE Audio BAP (any non-zero value) routes via VCP/BAP to avoid collisions */
    assert(kira_avrcp_volume_transport(1) == KIRA_VOL_TRANSPORT_VCP_BAP);
    assert(kira_avrcp_volume_transport(42) == KIRA_VOL_TRANSPORT_VCP_BAP);
    assert(kira_avrcp_volume_transport(-1) == KIRA_VOL_TRANSPORT_VCP_BAP);
}

int main(void) {
    printf("=== KiraOS v%s Bluetooth AVRCP & Media Session Controller Tests ===\n",
           KIRA_AVRCP_VERSION);

    RUN_TEST(test_init_and_empty_state);
    RUN_TEST(test_multi_player_registration_and_focus);
    RUN_TEST(test_transport_commands_and_playlist_callback);
    RUN_TEST(test_metadata_clamping_and_formatting);
    RUN_TEST(test_absolute_volume_sync_exhaustive);
    RUN_TEST(test_capabilities_bt_link_and_limits);
    RUN_TEST(test_volume_transport_routing);

    printf("ALL %d AVRCP TEST SUITES PASSED (100%%)\n", g_tests_passed);
    return 0;
}
