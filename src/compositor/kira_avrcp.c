#include "kira_avrcp.h"

#include <stdio.h>
#include <string.h>

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static void copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void emit_event(const kira_avrcp_controller_t *ctrl,
                       const kira_avrcp_event_t *evt) {
    if (ctrl != NULL && ctrl->event_cb != NULL && evt != NULL) {
        ctrl->event_cb(evt, ctrl->event_user_data);
    }
}

static kira_avrcp_player_t *find_player_mut(kira_avrcp_controller_t *ctrl,
                                            uint32_t player_id) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        if (ctrl->players[i].active && ctrl->players[i].id == player_id) {
            return &ctrl->players[i];
        }
    }
    return NULL;
}

static uint32_t cmd_to_cap(kira_avrcp_cmd_t cmd) {
    switch (cmd) {
        case KIRA_AVRCP_CMD_PLAY:
            return KIRA_AVRCP_CAP_PLAY;
        case KIRA_AVRCP_CMD_PAUSE:
            return KIRA_AVRCP_CAP_PAUSE;
        case KIRA_AVRCP_CMD_STOP:
            return KIRA_AVRCP_CAP_STOP;
        case KIRA_AVRCP_CMD_NEXT:
            return KIRA_AVRCP_CAP_NEXT;
        case KIRA_AVRCP_CMD_PREV:
            return KIRA_AVRCP_CAP_PREV;
        case KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE:
            return KIRA_AVRCP_CAP_PLAY | KIRA_AVRCP_CAP_PAUSE;
        default:
            return 0U;
    }
}

static uint64_t clamp_position(uint64_t pos_ms, uint64_t duration_ms) {
    if (duration_ms > 0U && pos_ms > duration_ms) {
        return duration_ms;
    }
    return pos_ms;
}

static void set_focus_internal(kira_avrcp_controller_t *ctrl, uint32_t new_id) {
    if (ctrl->focused_player_id == new_id) {
        kira_avrcp_player_t *p = find_player_mut(ctrl, new_id);
        if (p != NULL) {
            p->last_active_tick = ++ctrl->activity_clock;
        }
        return;
    }

    uint32_t prev_id = ctrl->focused_player_id;
    ctrl->focused_player_id = new_id;

    kira_avrcp_player_t *p = find_player_mut(ctrl, new_id);
    if (p != NULL) {
        p->last_active_tick = ++ctrl->activity_clock;
    }

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_FOCUS_CHANGED;
    evt.player_id = new_id;
    evt.previous_player_id = prev_id;
    evt.playback_state = (p != NULL) ? p->state : KIRA_AVRCP_STATE_STOPPED;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);
}

static uint32_t select_fallback_focus(const kira_avrcp_controller_t *ctrl) {
    uint32_t best_playing_id = KIRA_AVRCP_INVALID_ID;
    uint64_t best_playing_tick = 0U;
    uint32_t best_any_id = KIRA_AVRCP_INVALID_ID;
    uint64_t best_any_tick = 0U;

    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        const kira_avrcp_player_t *p = &ctrl->players[i];
        if (!p->active) {
            continue;
        }
        if (p->state == KIRA_AVRCP_STATE_PLAYING) {
            if (best_playing_id == KIRA_AVRCP_INVALID_ID ||
                p->last_active_tick >= best_playing_tick) {
                best_playing_id = p->id;
                best_playing_tick = p->last_active_tick;
            }
        }
        if (best_any_id == KIRA_AVRCP_INVALID_ID ||
            p->last_active_tick >= best_any_tick) {
            best_any_id = p->id;
            best_any_tick = p->last_active_tick;
        }
    }

    return (best_playing_id != KIRA_AVRCP_INVALID_ID) ? best_playing_id : best_any_id;
}

static void handle_playing_transition(kira_avrcp_controller_t *ctrl,
                                      kira_avrcp_player_t *player) {
    if (ctrl->auto_pause_previous &&
        ctrl->focused_player_id != KIRA_AVRCP_INVALID_ID &&
        ctrl->focused_player_id != player->id) {
        kira_avrcp_player_t *prev = find_player_mut(ctrl, ctrl->focused_player_id);
        if (prev != NULL && prev->state == KIRA_AVRCP_STATE_PLAYING) {
            prev->state = KIRA_AVRCP_STATE_PAUSED;
            kira_avrcp_event_t pause_evt;
            memset(&pause_evt, 0, sizeof(pause_evt));
            pause_evt.type = KIRA_AVRCP_EVT_PLAYBACK_CHANGED;
            pause_evt.player_id = prev->id;
            pause_evt.playback_state = prev->state;
            pause_evt.volume = ctrl->volume;
            pause_evt.bt_connected = ctrl->bt_link.connected;
            emit_event(ctrl, &pause_evt);
        }
    }

    if (ctrl->auto_focus_on_play) {
        set_focus_internal(ctrl, player->id);
    } else {
        player->last_active_tick = ++ctrl->activity_clock;
    }
}

/* =========================================================================
 * Lifecycle & Configuration
 * ========================================================================= */

void kira_avrcp_init(kira_avrcp_controller_t *ctrl) {
    if (ctrl == NULL) {
        return;
    }
    memset(ctrl, 0, sizeof(*ctrl));
    ctrl->focused_player_id = KIRA_AVRCP_INVALID_ID;
    ctrl->next_player_id = 1U;
    ctrl->auto_focus_on_play = true;
    ctrl->auto_pause_previous = true;

    /* Default system volume: 50% (AVRCP level 64) */
    ctrl->volume.percent = 50U;
    ctrl->volume.avrcp_level = kira_avrcp_percent_to_vol(50U);
    ctrl->volume.saved_avrcp_level = ctrl->volume.avrcp_level;
    ctrl->volume.muted = false;
    ctrl->volume.last_source = KIRA_AVRCP_VOL_SRC_LOCAL;
}

void kira_avrcp_reset(kira_avrcp_controller_t *ctrl) {
    if (ctrl == NULL) {
        return;
    }
    kira_avrcp_event_cb_t saved_cb = ctrl->event_cb;
    void *saved_ud = ctrl->event_user_data;
    kira_avrcp_init(ctrl);
    ctrl->event_cb = saved_cb;
    ctrl->event_user_data = saved_ud;
}

void kira_avrcp_set_event_callback(kira_avrcp_controller_t *ctrl,
                                   kira_avrcp_event_cb_t cb,
                                   void *user_data) {
    if (ctrl == NULL) {
        return;
    }
    ctrl->event_cb = cb;
    ctrl->event_user_data = user_data;
}

void kira_avrcp_set_focus_policy(kira_avrcp_controller_t *ctrl,
                                 bool auto_focus_on_play,
                                 bool auto_pause_previous) {
    if (ctrl == NULL) {
        return;
    }
    ctrl->auto_focus_on_play = auto_focus_on_play;
    ctrl->auto_pause_previous = auto_pause_previous;
}

/* =========================================================================
 * Bluetooth Peer Link State
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_bt_connect(kira_avrcp_controller_t *ctrl,
                                       const char *peer_name,
                                       const char *peer_addr,
                                       bool absolute_volume_supported) {
    if (ctrl == NULL || peer_name == NULL || peer_name[0] == '\0') {
        return KIRA_AVRCP_ERR_INVAL;
    }

    ctrl->bt_link.connected = true;
    ctrl->bt_link.absolute_volume_supported = absolute_volume_supported;
    copy_str(ctrl->bt_link.peer_name, sizeof(ctrl->bt_link.peer_name), peer_name);
    copy_str(ctrl->bt_link.peer_addr, sizeof(ctrl->bt_link.peer_addr),
             (peer_addr != NULL) ? peer_addr : "");

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_BT_LINK_CHANGED;
    evt.player_id = ctrl->focused_player_id;
    evt.volume = ctrl->volume;
    evt.bt_connected = true;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_bt_disconnect(kira_avrcp_controller_t *ctrl) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    ctrl->bt_link.connected = false;
    ctrl->bt_link.absolute_volume_supported = false;
    ctrl->bt_link.peer_name[0] = '\0';
    ctrl->bt_link.peer_addr[0] = '\0';

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_BT_LINK_CHANGED;
    evt.player_id = ctrl->focused_player_id;
    evt.volume = ctrl->volume;
    evt.bt_connected = false;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

/* =========================================================================
 * Media Player Registration & Discovery
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_register_player(kira_avrcp_controller_t *ctrl,
                                            const kira_avrcp_player_desc_t *desc,
                                            uint32_t *out_player_id) {
    if (ctrl == NULL || desc == NULL || desc->name == NULL || desc->name[0] == '\0') {
        return KIRA_AVRCP_ERR_INVAL;
    }

    kira_avrcp_player_t *slot = NULL;
    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        if (!ctrl->players[i].active) {
            slot = &ctrl->players[i];
            break;
        }
    }
    if (slot == NULL) {
        return KIRA_AVRCP_ERR_FULL;
    }

    memset(slot, 0, sizeof(*slot));
    uint32_t assigned_id = ctrl->next_player_id++;
    if (assigned_id == KIRA_AVRCP_INVALID_ID) {
        assigned_id = ctrl->next_player_id++;
    }

    slot->id = assigned_id;
    slot->active = true;
    copy_str(slot->name, sizeof(slot->name), desc->name);
    copy_str(slot->app_id, sizeof(slot->app_id),
             (desc->app_id != NULL) ? desc->app_id : "");
    slot->type = desc->type;
    slot->capabilities = (desc->capabilities != 0U)
                             ? desc->capabilities
                             : KIRA_AVRCP_CAP_ALL_TRANSPORT;
    slot->state = KIRA_AVRCP_STATE_STOPPED;
    slot->last_active_tick = ++ctrl->activity_clock;
    slot->on_command = desc->on_command;
    slot->user_data = desc->user_data;

    ctrl->player_count++;

    if (out_player_id != NULL) {
        *out_player_id = assigned_id;
    }

    kira_avrcp_event_t reg_evt;
    memset(&reg_evt, 0, sizeof(reg_evt));
    reg_evt.type = KIRA_AVRCP_EVT_PLAYER_REGISTERED;
    reg_evt.player_id = assigned_id;
    reg_evt.playback_state = slot->state;
    reg_evt.volume = ctrl->volume;
    reg_evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &reg_evt);

    /* Automatically focus the first registered player */
    if (ctrl->focused_player_id == KIRA_AVRCP_INVALID_ID) {
        set_focus_internal(ctrl, assigned_id);
    }

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_unregister_player(kira_avrcp_controller_t *ctrl,
                                              uint32_t player_id) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    kira_avrcp_player_t *slot = find_player_mut(ctrl, player_id);
    if (slot == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    bool was_focused = (ctrl->focused_player_id == player_id);
    memset(slot, 0, sizeof(*slot));
    if (ctrl->player_count > 0U) {
        ctrl->player_count--;
    }

    kira_avrcp_event_t unreg_evt;
    memset(&unreg_evt, 0, sizeof(unreg_evt));
    unreg_evt.type = KIRA_AVRCP_EVT_PLAYER_UNREGISTERED;
    unreg_evt.player_id = player_id;
    unreg_evt.volume = ctrl->volume;
    unreg_evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &unreg_evt);

    if (was_focused) {
        uint32_t fallback_id = select_fallback_focus(ctrl);
        set_focus_internal(ctrl, fallback_id);
    }

    return KIRA_AVRCP_OK;
}

const kira_avrcp_player_t *kira_avrcp_find_player(const kira_avrcp_controller_t *ctrl,
                                                  uint32_t player_id) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        if (ctrl->players[i].active && ctrl->players[i].id == player_id) {
            return &ctrl->players[i];
        }
    }
    return NULL;
}

const kira_avrcp_player_t *kira_avrcp_find_player_by_name(const kira_avrcp_controller_t *ctrl,
                                                          const char *name) {
    if (ctrl == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        if (ctrl->players[i].active && strcmp(ctrl->players[i].name, name) == 0) {
            return &ctrl->players[i];
        }
    }
    return NULL;
}

size_t kira_avrcp_list_players(const kira_avrcp_controller_t *ctrl,
                               uint32_t *out_ids,
                               size_t max_ids) {
    if (ctrl == NULL) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < KIRA_AVRCP_MAX_PLAYERS; ++i) {
        if (ctrl->players[i].active) {
            if (out_ids != NULL && count < max_ids) {
                out_ids[count] = ctrl->players[i].id;
            }
            count++;
        }
    }
    return count;
}

/* =========================================================================
 * Active Focus Management
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_set_focus(kira_avrcp_controller_t *ctrl,
                                      uint32_t player_id) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (find_player_mut(ctrl, player_id) == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }
    set_focus_internal(ctrl, player_id);
    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_set_focus_by_name(kira_avrcp_controller_t *ctrl,
                                              const char *name) {
    if (ctrl == NULL || name == NULL || name[0] == '\0') {
        return KIRA_AVRCP_ERR_INVAL;
    }
    const kira_avrcp_player_t *p = kira_avrcp_find_player_by_name(ctrl, name);
    if (p == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }
    set_focus_internal(ctrl, p->id);
    return KIRA_AVRCP_OK;
}

uint32_t kira_avrcp_get_focus(const kira_avrcp_controller_t *ctrl) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_INVALID_ID;
    }
    return ctrl->focused_player_id;
}

const kira_avrcp_player_t *kira_avrcp_get_focused_player(const kira_avrcp_controller_t *ctrl) {
    if (ctrl == NULL) {
        return NULL;
    }
    return kira_avrcp_find_player(ctrl, ctrl->focused_player_id);
}

/* =========================================================================
 * Playback State & Track Metadata
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_set_playback_state(kira_avrcp_controller_t *ctrl,
                                               uint32_t player_id,
                                               kira_avrcp_playback_state_t state) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (state < KIRA_AVRCP_STATE_STOPPED || state > KIRA_AVRCP_STATE_ERROR) {
        return KIRA_AVRCP_ERR_RANGE;
    }

    kira_avrcp_player_t *player = find_player_mut(ctrl, player_id);
    if (player == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    player->state = state;
    if (state == KIRA_AVRCP_STATE_STOPPED) {
        player->track.position_ms = 0U;
    }

    if (state == KIRA_AVRCP_STATE_PLAYING) {
        handle_playing_transition(ctrl, player);
    }

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_PLAYBACK_CHANGED;
    evt.player_id = player->id;
    evt.playback_state = player->state;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_set_track(kira_avrcp_controller_t *ctrl,
                                      uint32_t player_id,
                                      const kira_avrcp_track_t *track) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID || track == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    kira_avrcp_player_t *player = find_player_mut(ctrl, player_id);
    if (player == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    copy_str(player->track.title, sizeof(player->track.title), track->title);
    copy_str(player->track.artist, sizeof(player->track.artist), track->artist);
    copy_str(player->track.album, sizeof(player->track.album), track->album);
    player->track.duration_ms = track->duration_ms;
    player->track.position_ms = clamp_position(track->position_ms, track->duration_ms);
    player->track.track_number = track->track_number;
    player->track.total_tracks = track->total_tracks;
    player->track.track_uid = track->track_uid;

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_TRACK_CHANGED;
    evt.player_id = player->id;
    evt.playback_state = player->state;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_set_position(kira_avrcp_controller_t *ctrl,
                                         uint32_t player_id,
                                         uint64_t position_ms) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    kira_avrcp_player_t *player = find_player_mut(ctrl, player_id);
    if (player == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    player->track.position_ms = clamp_position(position_ms, player->track.duration_ms);

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_POSITION_CHANGED;
    evt.player_id = player->id;
    evt.playback_state = player->state;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_advance_position(kira_avrcp_controller_t *ctrl,
                                             uint32_t player_id,
                                             uint64_t delta_ms) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    kira_avrcp_player_t *player = find_player_mut(ctrl, player_id);
    if (player == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    if (player->state != KIRA_AVRCP_STATE_PLAYING) {
        return KIRA_AVRCP_OK;
    }

    uint64_t next_pos;
    if (UINT64_MAX - player->track.position_ms < delta_ms) {
        next_pos = UINT64_MAX;
    } else {
        next_pos = player->track.position_ms + delta_ms;
    }
    player->track.position_ms = clamp_position(next_pos, player->track.duration_ms);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_get_active_track(const kira_avrcp_controller_t *ctrl,
                                             kira_avrcp_track_t *out_track) {
    if (ctrl == NULL || out_track == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    const kira_avrcp_player_t *focused = kira_avrcp_get_focused_player(ctrl);
    if (focused == NULL) {
        return KIRA_AVRCP_ERR_NO_FOCUS;
    }
    *out_track = focused->track;
    return KIRA_AVRCP_OK;
}

/* =========================================================================
 * AVRCP Transport Commands
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_send_command_to(kira_avrcp_controller_t *ctrl,
                                            uint32_t player_id,
                                            kira_avrcp_cmd_t cmd) {
    if (ctrl == NULL || player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (cmd < KIRA_AVRCP_CMD_PLAY || cmd > KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE) {
        return KIRA_AVRCP_ERR_RANGE;
    }

    kira_avrcp_player_t *player = find_player_mut(ctrl, player_id);
    if (player == NULL) {
        return KIRA_AVRCP_ERR_NOT_FOUND;
    }

    kira_avrcp_cmd_t resolved = cmd;
    if (cmd == KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE) {
        resolved = (player->state == KIRA_AVRCP_STATE_PLAYING)
                       ? KIRA_AVRCP_CMD_PAUSE
                       : KIRA_AVRCP_CMD_PLAY;
    }

    uint32_t req_cap = cmd_to_cap(resolved);
    if ((player->capabilities & req_cap) == 0U) {
        return KIRA_AVRCP_ERR_UNSUPPORTED;
    }

    uint64_t prev_uid = player->track.track_uid;
    uint64_t prev_pos = player->track.position_ms;

    if (player->on_command != NULL) {
        if (!player->on_command(player->id, resolved, player->user_data)) {
            return KIRA_AVRCP_ERR_REJECTED;
        }
    }

    player->commands_received++;
    player->last_command = resolved;

    bool state_changed = false;
    switch (resolved) {
        case KIRA_AVRCP_CMD_PLAY:
            if (player->state != KIRA_AVRCP_STATE_PLAYING) {
                player->state = KIRA_AVRCP_STATE_PLAYING;
                state_changed = true;
            }
            handle_playing_transition(ctrl, player);
            break;

        case KIRA_AVRCP_CMD_PAUSE:
            if (player->state != KIRA_AVRCP_STATE_PAUSED) {
                player->state = KIRA_AVRCP_STATE_PAUSED;
                state_changed = true;
            }
            break;

        case KIRA_AVRCP_CMD_STOP:
            if (player->state != KIRA_AVRCP_STATE_STOPPED) {
                player->state = KIRA_AVRCP_STATE_STOPPED;
                state_changed = true;
            }
            player->track.position_ms = 0U;
            break;

        case KIRA_AVRCP_CMD_NEXT:
        case KIRA_AVRCP_CMD_PREV:
            /* If the callback did not already swap tracks or reposition, reset position to 0 */
            if (player->track.track_uid == prev_uid && player->track.position_ms == prev_pos) {
                player->track.position_ms = 0U;
            }
            break;

        case KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE:
            /* Already resolved above */
            break;
    }

    kira_avrcp_event_t cmd_evt;
    memset(&cmd_evt, 0, sizeof(cmd_evt));
    cmd_evt.type = KIRA_AVRCP_EVT_COMMAND_DISPATCHED;
    cmd_evt.player_id = player->id;
    cmd_evt.command = resolved;
    cmd_evt.playback_state = player->state;
    cmd_evt.volume = ctrl->volume;
    cmd_evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &cmd_evt);

    if (state_changed) {
        kira_avrcp_event_t st_evt;
        memset(&st_evt, 0, sizeof(st_evt));
        st_evt.type = KIRA_AVRCP_EVT_PLAYBACK_CHANGED;
        st_evt.player_id = player->id;
        st_evt.command = resolved;
        st_evt.playback_state = player->state;
        st_evt.volume = ctrl->volume;
        st_evt.bt_connected = ctrl->bt_link.connected;
        emit_event(ctrl, &st_evt);
    }

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_send_command(kira_avrcp_controller_t *ctrl,
                                         kira_avrcp_cmd_t cmd) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (ctrl->focused_player_id == KIRA_AVRCP_INVALID_ID) {
        return KIRA_AVRCP_ERR_NO_FOCUS;
    }
    return kira_avrcp_send_command_to(ctrl, ctrl->focused_player_id, cmd);
}

bool kira_avrcp_cmd_from_op_id(uint8_t avc_op_id, kira_avrcp_cmd_t *out_cmd) {
    if (out_cmd == NULL) {
        return false;
    }
    switch (avc_op_id) {
        case KIRA_AVRCP_OP_PLAY:
            *out_cmd = KIRA_AVRCP_CMD_PLAY;
            return true;
        case KIRA_AVRCP_OP_STOP:
            *out_cmd = KIRA_AVRCP_CMD_STOP;
            return true;
        case KIRA_AVRCP_OP_PAUSE:
            *out_cmd = KIRA_AVRCP_CMD_PAUSE;
            return true;
        case KIRA_AVRCP_OP_FORWARD:
            *out_cmd = KIRA_AVRCP_CMD_NEXT;
            return true;
        case KIRA_AVRCP_OP_BACKWARD:
            *out_cmd = KIRA_AVRCP_CMD_PREV;
            return true;
        default:
            return false;
    }
}

uint8_t kira_avrcp_cmd_to_op_id(kira_avrcp_cmd_t cmd) {
    switch (cmd) {
        case KIRA_AVRCP_CMD_PLAY:
            return KIRA_AVRCP_OP_PLAY;
        case KIRA_AVRCP_CMD_STOP:
            return KIRA_AVRCP_OP_STOP;
        case KIRA_AVRCP_CMD_PAUSE:
            return KIRA_AVRCP_OP_PAUSE;
        case KIRA_AVRCP_CMD_NEXT:
            return KIRA_AVRCP_OP_FORWARD;
        case KIRA_AVRCP_CMD_PREV:
            return KIRA_AVRCP_OP_BACKWARD;
        default:
            return 0U;
    }
}

kira_avrcp_err_t kira_avrcp_handle_passthrough_op(kira_avrcp_controller_t *ctrl,
                                                  uint8_t avc_op_id) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    kira_avrcp_cmd_t cmd;
    if (!kira_avrcp_cmd_from_op_id(avc_op_id, &cmd)) {
        return KIRA_AVRCP_ERR_UNSUPPORTED;
    }
    return kira_avrcp_send_command(ctrl, cmd);
}

/* =========================================================================
 * Absolute Volume Sync (0..127 AVRCP <-> 0..100% System)
 * ========================================================================= */

uint8_t kira_avrcp_vol_to_percent(uint8_t avrcp_level) {
    if (avrcp_level > KIRA_AVRCP_VOL_MAX) {
        avrcp_level = KIRA_AVRCP_VOL_MAX;
    }
    return (uint8_t)(((uint32_t)avrcp_level * 100U + 63U) / 127U);
}

uint8_t kira_avrcp_percent_to_vol(uint8_t percent) {
    if (percent > KIRA_AVRCP_PERCENT_MAX) {
        percent = KIRA_AVRCP_PERCENT_MAX;
    }
    return (uint8_t)(((uint32_t)percent * 127U + 50U) / 100U);
}

kira_avrcp_err_t kira_avrcp_set_volume_percent(kira_avrcp_controller_t *ctrl,
                                               uint8_t percent) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (percent > KIRA_AVRCP_PERCENT_MAX) {
        return KIRA_AVRCP_ERR_RANGE;
    }

    ctrl->volume.percent = percent;
    ctrl->volume.avrcp_level = kira_avrcp_percent_to_vol(percent);
    ctrl->volume.last_source = KIRA_AVRCP_VOL_SRC_LOCAL;
    if (percent > 0U) {
        ctrl->volume.muted = false;
        ctrl->volume.saved_avrcp_level = ctrl->volume.avrcp_level;
    } else {
        ctrl->volume.muted = true;
    }

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_VOLUME_CHANGED;
    evt.player_id = ctrl->focused_player_id;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_set_volume_avrcp(kira_avrcp_controller_t *ctrl,
                                             uint8_t avrcp_level) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    if (avrcp_level > KIRA_AVRCP_VOL_MAX) {
        return KIRA_AVRCP_ERR_RANGE;
    }

    ctrl->volume.avrcp_level = avrcp_level;
    ctrl->volume.percent = kira_avrcp_vol_to_percent(avrcp_level);
    ctrl->volume.last_source = KIRA_AVRCP_VOL_SRC_REMOTE_BT;
    if (avrcp_level > 0U) {
        ctrl->volume.muted = false;
        ctrl->volume.saved_avrcp_level = avrcp_level;
    } else {
        ctrl->volume.muted = true;
    }

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_VOLUME_CHANGED;
    evt.player_id = ctrl->focused_player_id;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_adjust_volume_percent(kira_avrcp_controller_t *ctrl,
                                                  int delta_percent) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    int next = (int)ctrl->volume.percent + delta_percent;
    if (next < (int)KIRA_AVRCP_PERCENT_MIN) {
        next = (int)KIRA_AVRCP_PERCENT_MIN;
    } else if (next > (int)KIRA_AVRCP_PERCENT_MAX) {
        next = (int)KIRA_AVRCP_PERCENT_MAX;
    }
    return kira_avrcp_set_volume_percent(ctrl, (uint8_t)next);
}

kira_avrcp_err_t kira_avrcp_set_muted(kira_avrcp_controller_t *ctrl,
                                      bool muted) {
    if (ctrl == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }

    if (muted) {
        if (!ctrl->volume.muted && ctrl->volume.avrcp_level > 0U) {
            ctrl->volume.saved_avrcp_level = ctrl->volume.avrcp_level;
        }
        ctrl->volume.muted = true;
        ctrl->volume.avrcp_level = 0U;
        ctrl->volume.percent = 0U;
    } else {
        ctrl->volume.muted = false;
        uint8_t restore = (ctrl->volume.saved_avrcp_level > 0U)
                              ? ctrl->volume.saved_avrcp_level
                              : kira_avrcp_percent_to_vol(50U);
        ctrl->volume.avrcp_level = restore;
        ctrl->volume.percent = kira_avrcp_vol_to_percent(restore);
    }
    ctrl->volume.last_source = KIRA_AVRCP_VOL_SRC_LOCAL;

    kira_avrcp_event_t evt;
    memset(&evt, 0, sizeof(evt));
    evt.type = KIRA_AVRCP_EVT_VOLUME_CHANGED;
    evt.player_id = ctrl->focused_player_id;
    evt.volume = ctrl->volume;
    evt.bt_connected = ctrl->bt_link.connected;
    emit_event(ctrl, &evt);

    return KIRA_AVRCP_OK;
}

kira_avrcp_err_t kira_avrcp_get_volume(const kira_avrcp_controller_t *ctrl,
                                       kira_avrcp_volume_t *out_vol) {
    if (ctrl == NULL || out_vol == NULL) {
        return KIRA_AVRCP_ERR_INVAL;
    }
    *out_vol = ctrl->volume;
    return KIRA_AVRCP_OK;
}

kira_vol_transport_t kira_avrcp_volume_transport(int is_le_audio_bap) {
    return (is_le_audio_bap != 0)
               ? KIRA_VOL_TRANSPORT_VCP_BAP
               : KIRA_VOL_TRANSPORT_AVRCP;
}

/* =========================================================================
 * Formatting & Human-Readable Labels
 * ========================================================================= */

const char *kira_avrcp_cmd_name(kira_avrcp_cmd_t cmd) {
    switch (cmd) {
        case KIRA_AVRCP_CMD_PLAY:
            return "PLAY";
        case KIRA_AVRCP_CMD_PAUSE:
            return "PAUSE";
        case KIRA_AVRCP_CMD_STOP:
            return "STOP";
        case KIRA_AVRCP_CMD_NEXT:
            return "NEXT";
        case KIRA_AVRCP_CMD_PREV:
            return "PREV";
        case KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE:
            return "TOGGLE_PLAY_PAUSE";
        default:
            return "UNKNOWN";
    }
}

const char *kira_avrcp_state_name(kira_avrcp_playback_state_t state) {
    switch (state) {
        case KIRA_AVRCP_STATE_STOPPED:
            return "STOPPED";
        case KIRA_AVRCP_STATE_PLAYING:
            return "PLAYING";
        case KIRA_AVRCP_STATE_PAUSED:
            return "PAUSED";
        case KIRA_AVRCP_STATE_FWD_SEEK:
            return "FWD_SEEK";
        case KIRA_AVRCP_STATE_REV_SEEK:
            return "REV_SEEK";
        case KIRA_AVRCP_STATE_ERROR:
            return "ERROR";
        default:
            return "UNKNOWN";
    }
}

const char *kira_avrcp_player_type_name(kira_avrcp_player_type_t type) {
    switch (type) {
        case KIRA_AVRCP_PLAYER_AUDIO:
            return "AUDIO";
        case KIRA_AVRCP_PLAYER_VIDEO:
            return "VIDEO";
        case KIRA_AVRCP_PLAYER_BROWSER:
            return "BROWSER";
        case KIRA_AVRCP_PLAYER_SYSTEM:
            return "SYSTEM";
        case KIRA_AVRCP_PLAYER_UNKNOWN:
        default:
            return "UNKNOWN";
    }
}

int kira_avrcp_format_now_playing(const kira_avrcp_controller_t *ctrl,
                                  char *buf,
                                  size_t buf_cap) {
    if (ctrl == NULL || buf == NULL || buf_cap == 0U) {
        return -1;
    }

    const kira_avrcp_player_t *p = kira_avrcp_get_focused_player(ctrl);
    int n;
    if (p == NULL) {
        n = snprintf(buf, buf_cap, "No active media session | Vol: %u%% (AVRCP %u)",
                     (unsigned)ctrl->volume.percent,
                     (unsigned)ctrl->volume.avrcp_level);
    } else {
        unsigned pos_s = (unsigned)(p->track.position_ms / 1000U);
        unsigned dur_s = (unsigned)(p->track.duration_ms / 1000U);
        const char *title = (p->track.title[0] != '\0') ? p->track.title : "Untitled";
        const char *artist = (p->track.artist[0] != '\0') ? p->track.artist : "Unknown Artist";

        n = snprintf(buf, buf_cap,
                     "[%s] %s: %s - %s (%02u:%02u/%02u:%02u) | Vol: %u%% (AVRCP %u)",
                     p->name,
                     kira_avrcp_state_name(p->state),
                     artist,
                     title,
                     pos_s / 60U, pos_s % 60U,
                     dur_s / 60U, dur_s % 60U,
                     (unsigned)ctrl->volume.percent,
                     (unsigned)ctrl->volume.avrcp_level);
    }

    if (n < 0) {
        return -1;
    }
    if ((size_t)n >= buf_cap) {
        return (int)(buf_cap - 1U);
    }
    return n;
}
