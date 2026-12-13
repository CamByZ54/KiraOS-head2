#ifndef KIRA_AVRCP_H
#define KIRA_AVRCP_H

/*
 * KiraOS v1.3.0 — Bluetooth AVRCP & System Media Session Controller
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - Multi-player media session registry (Spotify, Browser, KiraMedia, etc.)
 *   - Active media focus selection with automatic play-focus & MRU fallback
 *   - Bluetooth AVRCP 1.6 transport command routing (PLAY, PAUSE, NEXT, PREV, STOP)
 *     including AV/C Pass-Through Operation ID mapping
 *   - Track metadata management (title, artist, album, duration, clamped position)
 *   - Bidirectional Absolute Volume sync (0..127 AVRCP scale <-> 0..100% system volume)
 *   - Event listener hooks for Bluetooth AVRCP Target & KiraOS Control Center UI
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_AVRCP_VERSION              "1.3.0"

/* Registry & string capacities */
#define KIRA_AVRCP_MAX_PLAYERS          16U
#define KIRA_AVRCP_PLAYER_NAME_MAX      64U
#define KIRA_AVRCP_APP_ID_MAX           64U
#define KIRA_AVRCP_META_STR_MAX         128U
#define KIRA_AVRCP_PEER_NAME_MAX        64U
#define KIRA_AVRCP_PEER_ADDR_MAX        24U

/* Sentinel player ID */
#define KIRA_AVRCP_INVALID_ID           0U

/* Bluetooth AVRCP Absolute Volume & System Volume bounds */
#define KIRA_AVRCP_VOL_MIN              0U
#define KIRA_AVRCP_VOL_MAX              127U
#define KIRA_AVRCP_PERCENT_MIN          0U
#define KIRA_AVRCP_PERCENT_MAX          100U

/* Standard Bluetooth AVRCP AV/C Pass-Through Operation IDs */
#define KIRA_AVRCP_OP_PLAY              0x44U
#define KIRA_AVRCP_OP_STOP              0x45U
#define KIRA_AVRCP_OP_PAUSE             0x46U
#define KIRA_AVRCP_OP_FORWARD           0x4BU
#define KIRA_AVRCP_OP_BACKWARD          0x4CU

/* Player capability bitmask flags */
#define KIRA_AVRCP_CAP_PLAY             (1U << 0)
#define KIRA_AVRCP_CAP_PAUSE            (1U << 1)
#define KIRA_AVRCP_CAP_STOP             (1U << 2)
#define KIRA_AVRCP_CAP_NEXT             (1U << 3)
#define KIRA_AVRCP_CAP_PREV             (1U << 4)
#define KIRA_AVRCP_CAP_SEEK             (1U << 5)
#define KIRA_AVRCP_CAP_ALL_TRANSPORT \
    (KIRA_AVRCP_CAP_PLAY | KIRA_AVRCP_CAP_PAUSE | KIRA_AVRCP_CAP_STOP | \
     KIRA_AVRCP_CAP_NEXT | KIRA_AVRCP_CAP_PREV | KIRA_AVRCP_CAP_SEEK)

/* =========================================================================
 * Enumerations
 * ========================================================================= */

typedef enum {
    KIRA_AVRCP_OK = 0,
    KIRA_AVRCP_ERR_INVAL = -1,       /* NULL pointer or invalid argument */
    KIRA_AVRCP_ERR_FULL = -2,        /* Player registry is at capacity */
    KIRA_AVRCP_ERR_NOT_FOUND = -3,   /* Player ID or name not found */
    KIRA_AVRCP_ERR_NO_FOCUS = -4,    /* No active focused media player */
    KIRA_AVRCP_ERR_UNSUPPORTED = -5, /* Focused player lacks capability */
    KIRA_AVRCP_ERR_RANGE = -6,       /* Value out of valid protocol range */
    KIRA_AVRCP_ERR_REJECTED = -7     /* Player callback rejected the command */
} kira_avrcp_err_t;

typedef enum {
    KIRA_AVRCP_PLAYER_UNKNOWN = 0,
    KIRA_AVRCP_PLAYER_AUDIO,         /* Dedicated music app (e.g. Spotify) */
    KIRA_AVRCP_PLAYER_VIDEO,         /* Video player */
    KIRA_AVRCP_PLAYER_BROWSER,       /* Web browser media session */
    KIRA_AVRCP_PLAYER_SYSTEM         /* Built-in KiraMedia player */
} kira_avrcp_player_type_t;

typedef enum {
    KIRA_AVRCP_STATE_STOPPED = 0,
    KIRA_AVRCP_STATE_PLAYING,
    KIRA_AVRCP_STATE_PAUSED,
    KIRA_AVRCP_STATE_FWD_SEEK,
    KIRA_AVRCP_STATE_REV_SEEK,
    KIRA_AVRCP_STATE_ERROR
} kira_avrcp_playback_state_t;

typedef enum {
    KIRA_AVRCP_CMD_PLAY = 0,
    KIRA_AVRCP_CMD_PAUSE,
    KIRA_AVRCP_CMD_STOP,
    KIRA_AVRCP_CMD_NEXT,
    KIRA_AVRCP_CMD_PREV,
    KIRA_AVRCP_CMD_TOGGLE_PLAY_PAUSE
} kira_avrcp_cmd_t;

typedef enum {
    KIRA_AVRCP_VOL_SRC_LOCAL = 0,    /* Changed via KiraOS system mixer/UI */
    KIRA_AVRCP_VOL_SRC_REMOTE_BT     /* Changed via Bluetooth AVRCP remote */
} kira_avrcp_vol_source_t;

/* Volume transport selection (prevents VCP/MCP vs AVRCP volume collisions) */
typedef enum {
    KIRA_VOL_TRANSPORT_AVRCP = 0,
    KIRA_VOL_TRANSPORT_VCP_BAP = 1
} kira_vol_transport_t;

typedef enum {
    KIRA_AVRCP_EVT_PLAYER_REGISTERED = 0,
    KIRA_AVRCP_EVT_PLAYER_UNREGISTERED,
    KIRA_AVRCP_EVT_FOCUS_CHANGED,
    KIRA_AVRCP_EVT_PLAYBACK_CHANGED,
    KIRA_AVRCP_EVT_TRACK_CHANGED,
    KIRA_AVRCP_EVT_POSITION_CHANGED,
    KIRA_AVRCP_EVT_VOLUME_CHANGED,
    KIRA_AVRCP_EVT_COMMAND_DISPATCHED,
    KIRA_AVRCP_EVT_BT_LINK_CHANGED
} kira_avrcp_event_type_t;

/* =========================================================================
 * Data Structures
 * ========================================================================= */

typedef struct {
    char     title[KIRA_AVRCP_META_STR_MAX];
    char     artist[KIRA_AVRCP_META_STR_MAX];
    char     album[KIRA_AVRCP_META_STR_MAX];
    uint64_t duration_ms;
    uint64_t position_ms;
    uint32_t track_number;
    uint32_t total_tracks;
    uint64_t track_uid;
} kira_avrcp_track_t;

typedef struct kira_avrcp_player kira_avrcp_player_t;

/* Optional per-player command callback.
 * Return true to accept the command, false to reject it.
 * The callback may update track metadata/position before returning. */
typedef bool (*kira_avrcp_cmd_handler_t)(uint32_t player_id,
                                         kira_avrcp_cmd_t cmd,
                                         void *user_data);

struct kira_avrcp_player {
    uint32_t                    id;
    bool                        active;
    char                        name[KIRA_AVRCP_PLAYER_NAME_MAX];
    char                        app_id[KIRA_AVRCP_APP_ID_MAX];
    kira_avrcp_player_type_t    type;
    uint32_t                    capabilities;
    kira_avrcp_playback_state_t state;
    kira_avrcp_track_t          track;
    uint64_t                    last_active_tick;
    kira_avrcp_cmd_handler_t    on_command;
    void                       *user_data;
    uint32_t                    commands_received;
    kira_avrcp_cmd_t            last_command;
};

typedef struct {
    const char                 *name;
    const char                 *app_id;
    kira_avrcp_player_type_t    type;
    uint32_t                    capabilities; /* 0 defaults to KIRA_AVRCP_CAP_ALL_TRANSPORT */
    kira_avrcp_cmd_handler_t    on_command;
    void                       *user_data;
} kira_avrcp_player_desc_t;

typedef struct {
    uint8_t                 avrcp_level;  /* 0..127 */
    uint8_t                 percent;      /* 0..100 */
    bool                    muted;
    uint8_t                 saved_avrcp_level;
    kira_avrcp_vol_source_t last_source;
} kira_avrcp_volume_t;

typedef struct {
    bool connected;
    bool absolute_volume_supported;
    char peer_name[KIRA_AVRCP_PEER_NAME_MAX];
    char peer_addr[KIRA_AVRCP_PEER_ADDR_MAX];
} kira_avrcp_bt_link_t;

typedef struct {
    kira_avrcp_event_type_t     type;
    uint32_t                    player_id;
    uint32_t                    previous_player_id;
    kira_avrcp_cmd_t            command;
    kira_avrcp_playback_state_t playback_state;
    kira_avrcp_volume_t         volume;
    bool                        bt_connected;
} kira_avrcp_event_t;

typedef void (*kira_avrcp_event_cb_t)(const kira_avrcp_event_t *event,
                                      void *user_data);

typedef struct {
    kira_avrcp_player_t   players[KIRA_AVRCP_MAX_PLAYERS];
    size_t                player_count;
    uint32_t              focused_player_id;
    uint32_t              next_player_id;
    uint64_t              activity_clock;
    bool                  auto_focus_on_play;
    bool                  auto_pause_previous;
    kira_avrcp_volume_t   volume;
    kira_avrcp_bt_link_t  bt_link;
    kira_avrcp_event_cb_t event_cb;
    void                 *event_user_data;
} kira_avrcp_controller_t;

/* =========================================================================
 * Lifecycle & Configuration
 * ========================================================================= */

void kira_avrcp_init(kira_avrcp_controller_t *ctrl);
void kira_avrcp_reset(kira_avrcp_controller_t *ctrl);

void kira_avrcp_set_event_callback(kira_avrcp_controller_t *ctrl,
                                   kira_avrcp_event_cb_t cb,
                                   void *user_data);

void kira_avrcp_set_focus_policy(kira_avrcp_controller_t *ctrl,
                                 bool auto_focus_on_play,
                                 bool auto_pause_previous);

/* =========================================================================
 * Bluetooth Peer Link State
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_bt_connect(kira_avrcp_controller_t *ctrl,
                                       const char *peer_name,
                                       const char *peer_addr,
                                       bool absolute_volume_supported);

kira_avrcp_err_t kira_avrcp_bt_disconnect(kira_avrcp_controller_t *ctrl);

/* =========================================================================
 * Media Player Registration & Discovery
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_register_player(kira_avrcp_controller_t *ctrl,
                                            const kira_avrcp_player_desc_t *desc,
                                            uint32_t *out_player_id);

kira_avrcp_err_t kira_avrcp_unregister_player(kira_avrcp_controller_t *ctrl,
                                              uint32_t player_id);

const kira_avrcp_player_t *kira_avrcp_find_player(const kira_avrcp_controller_t *ctrl,
                                                  uint32_t player_id);

const kira_avrcp_player_t *kira_avrcp_find_player_by_name(const kira_avrcp_controller_t *ctrl,
                                                          const char *name);

size_t kira_avrcp_list_players(const kira_avrcp_controller_t *ctrl,
                               uint32_t *out_ids,
                               size_t max_ids);

/* =========================================================================
 * Active Focus Management
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_set_focus(kira_avrcp_controller_t *ctrl,
                                      uint32_t player_id);

kira_avrcp_err_t kira_avrcp_set_focus_by_name(kira_avrcp_controller_t *ctrl,
                                              const char *name);

uint32_t kira_avrcp_get_focus(const kira_avrcp_controller_t *ctrl);

const kira_avrcp_player_t *kira_avrcp_get_focused_player(const kira_avrcp_controller_t *ctrl);

/* =========================================================================
 * Playback State & Track Metadata
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_set_playback_state(kira_avrcp_controller_t *ctrl,
                                               uint32_t player_id,
                                               kira_avrcp_playback_state_t state);

kira_avrcp_err_t kira_avrcp_set_track(kira_avrcp_controller_t *ctrl,
                                      uint32_t player_id,
                                      const kira_avrcp_track_t *track);

kira_avrcp_err_t kira_avrcp_set_position(kira_avrcp_controller_t *ctrl,
                                         uint32_t player_id,
                                         uint64_t position_ms);

kira_avrcp_err_t kira_avrcp_advance_position(kira_avrcp_controller_t *ctrl,
                                             uint32_t player_id,
                                             uint64_t delta_ms);

kira_avrcp_err_t kira_avrcp_get_active_track(const kira_avrcp_controller_t *ctrl,
                                             kira_avrcp_track_t *out_track);

/* =========================================================================
 * AVRCP Transport Commands
 * ========================================================================= */

kira_avrcp_err_t kira_avrcp_send_command(kira_avrcp_controller_t *ctrl,
                                         kira_avrcp_cmd_t cmd);

kira_avrcp_err_t kira_avrcp_send_command_to(kira_avrcp_controller_t *ctrl,
                                            uint32_t player_id,
                                            kira_avrcp_cmd_t cmd);

kira_avrcp_err_t kira_avrcp_handle_passthrough_op(kira_avrcp_controller_t *ctrl,
                                                  uint8_t avc_op_id);

bool kira_avrcp_cmd_from_op_id(uint8_t avc_op_id, kira_avrcp_cmd_t *out_cmd);
uint8_t kira_avrcp_cmd_to_op_id(kira_avrcp_cmd_t cmd);

/* =========================================================================
 * Absolute Volume Sync (0..127 AVRCP <-> 0..100% System)
 * ========================================================================= */

uint8_t kira_avrcp_vol_to_percent(uint8_t avrcp_level);
uint8_t kira_avrcp_percent_to_vol(uint8_t percent);

kira_avrcp_err_t kira_avrcp_set_volume_percent(kira_avrcp_controller_t *ctrl,
                                               uint8_t percent);

kira_avrcp_err_t kira_avrcp_set_volume_avrcp(kira_avrcp_controller_t *ctrl,
                                             uint8_t avrcp_level);

kira_avrcp_err_t kira_avrcp_adjust_volume_percent(kira_avrcp_controller_t *ctrl,
                                                  int delta_percent);

kira_avrcp_err_t kira_avrcp_set_muted(kira_avrcp_controller_t *ctrl,
                                      bool muted);

kira_avrcp_err_t kira_avrcp_get_volume(const kira_avrcp_controller_t *ctrl,
                                       kira_avrcp_volume_t *out_vol);

/* Routes volume control to VCP/BAP when LE Audio BAP is active, else AVRCP. */
kira_vol_transport_t kira_avrcp_volume_transport(int is_le_audio_bap);

/* =========================================================================
 * Formatting & Human-Readable Labels
 * ========================================================================= */

const char *kira_avrcp_cmd_name(kira_avrcp_cmd_t cmd);
const char *kira_avrcp_state_name(kira_avrcp_playback_state_t state);
const char *kira_avrcp_player_type_name(kira_avrcp_player_type_t type);

/* Formats a single-line summary of the active media session and volume for UI/logs.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_avrcp_format_now_playing(const kira_avrcp_controller_t *ctrl,
                                  char *buf,
                                  size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_AVRCP_H */
