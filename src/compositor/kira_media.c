/*
 * KiraOS v1.1.0 — Media Player Queue & ID3v1 Metadata Parser Implementation
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 */

#include "kira_media.h"

#include <limits.h>
#include <string.h>

/* =========================================================================
 * Internal Helpers
 * ========================================================================= */

static void sync_active_duration(kira_media_player_t *player)
{
    if (player->count == 0U || player->current_index < 0 ||
        (size_t)player->current_index >= player->count) {
        player->current_index = KIRA_MEDIA_NO_TRACK;
        player->duration_ms = 0U;
        player->position_ms = 0U;
        return;
    }

    player->duration_ms = player->queue[player->current_index].duration_ms;
    if (player->position_ms > player->duration_ms) {
        player->position_ms = player->duration_ms;
    }
}

static void copy_uri_clamped(char *dst, size_t dst_size, const char *src)
{
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }

    size_t i = 0U;
    while (i + 1U < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/*
 * Copies a fixed-width ID3v1 field into a NUL-terminated buffer:
 *   - Stops at the first embedded NUL byte (if any)
 *   - Trims trailing ASCII spaces (' ') and NULs
 */
static void extract_id3_field(char *dst, size_t dst_size, const uint8_t *src, size_t field_len)
{
    if (dst == NULL || dst_size == 0U) {
        return;
    }

    size_t max_copy = field_len;
    if (max_copy >= dst_size) {
        max_copy = dst_size - 1U;
    }

    size_t len = 0U;
    while (len < max_copy && src[len] != 0U) {
        dst[len] = (char)src[len];
        len++;
    }

    while (len > 0U && dst[len - 1U] == ' ') {
        len--;
    }

    dst[len] = '\0';
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

void kira_media_init(kira_media_player_t *player)
{
    if (player == NULL) {
        return;
    }
    memset(player, 0, sizeof(*player));
    player->state = KIRA_MEDIA_STATE_STOPPED;
    player->repeat_mode = KIRA_MEDIA_REPEAT_OFF;
    player->current_index = KIRA_MEDIA_NO_TRACK;
    player->next_track_id = 1U;
}

void kira_media_reset(kira_media_player_t *player)
{
    kira_media_init(player);
}

/* =========================================================================
 * Playback FSM
 * ========================================================================= */

kira_media_err_t kira_media_play(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U) {
        return KIRA_MEDIA_ERR_EMPTY;
    }

    if (player->current_index < 0 || (size_t)player->current_index >= player->count) {
        player->current_index = 0;
        player->position_ms = 0U;
    }

    sync_active_duration(player);

    if (player->state == KIRA_MEDIA_STATE_STOPPED &&
        player->duration_ms > 0U &&
        player->position_ms >= player->duration_ms) {
        player->position_ms = 0U;
    }

    player->state = KIRA_MEDIA_STATE_PLAYING;
    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_pause(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->state == KIRA_MEDIA_STATE_STOPPED) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    player->state = KIRA_MEDIA_STATE_PAUSED;
    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_toggle_play_pause(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->state == KIRA_MEDIA_STATE_PLAYING) {
        return kira_media_pause(player);
    }
    return kira_media_play(player);
}

kira_media_err_t kira_media_stop(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    player->state = KIRA_MEDIA_STATE_STOPPED;
    player->position_ms = 0U;
    return KIRA_MEDIA_OK;
}

kira_media_state_t kira_media_get_state(const kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_STATE_STOPPED;
    }
    return player->state;
}

const char *kira_media_state_name(kira_media_state_t state)
{
    switch (state) {
        case KIRA_MEDIA_STATE_STOPPED: return "STOPPED";
        case KIRA_MEDIA_STATE_PLAYING: return "PLAYING";
        case KIRA_MEDIA_STATE_PAUSED:  return "PAUSED";
        default:                       return "UNKNOWN";
    }
}

/* =========================================================================
 * Clamped Seek & Playback Time Advancement
 * ========================================================================= */

kira_media_err_t kira_media_seek(kira_media_player_t *player, int64_t target_ms)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U || player->current_index < 0) {
        return KIRA_MEDIA_ERR_EMPTY;
    }

    sync_active_duration(player);

    if (target_ms <= 0) {
        player->position_ms = 0U;
    } else if ((uint64_t)target_ms >= player->duration_ms) {
        player->position_ms = player->duration_ms;
    } else {
        player->position_ms = (uint64_t)target_ms;
    }

    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_seek_relative(kira_media_player_t *player, int64_t delta_ms)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U || player->current_index < 0) {
        return KIRA_MEDIA_ERR_EMPTY;
    }

    sync_active_duration(player);

    if (delta_ms < 0) {
        /* Compute magnitude safely even for INT64_MIN */
        uint64_t mag = (delta_ms == INT64_MIN)
                           ? ((uint64_t)INT64_MAX + 1ULL)
                           : (uint64_t)(-delta_ms);
        if (mag >= player->position_ms) {
            player->position_ms = 0U;
        } else {
            player->position_ms -= mag;
        }
    } else {
        uint64_t add = (uint64_t)delta_ms;
        if (add >= player->duration_ms - player->position_ms) {
            player->position_ms = player->duration_ms;
        } else {
            player->position_ms += add;
        }
    }

    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_advance(kira_media_player_t *player, uint64_t delta_ms)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->state != KIRA_MEDIA_STATE_PLAYING) {
        return KIRA_MEDIA_OK;
    }
    if (player->count == 0U || player->current_index < 0) {
        player->state = KIRA_MEDIA_STATE_STOPPED;
        player->position_ms = 0U;
        player->duration_ms = 0U;
        return KIRA_MEDIA_ERR_EMPTY;
    }

    sync_active_duration(player);

    if (delta_ms == 0U) {
        return KIRA_MEDIA_OK;
    }

    uint64_t remaining = player->duration_ms - player->position_ms;
    if (delta_ms < remaining) {
        player->position_ms += delta_ms;
        return KIRA_MEDIA_OK;
    }

    /* Track reached or exceeded duration_ms: apply repeat policy */
    switch (player->repeat_mode) {
        case KIRA_MEDIA_REPEAT_ONE:
            player->position_ms = 0U;
            break;

        case KIRA_MEDIA_REPEAT_ALL:
            player->current_index = (int32_t)(((size_t)player->current_index + 1U) % player->count);
            player->position_ms = 0U;
            sync_active_duration(player);
            break;

        case KIRA_MEDIA_REPEAT_OFF:
        default:
            if ((size_t)player->current_index + 1U < player->count) {
                player->current_index++;
                player->position_ms = 0U;
                sync_active_duration(player);
            } else {
                player->position_ms = player->duration_ms;
                player->state = KIRA_MEDIA_STATE_STOPPED;
            }
            break;
    }

    return KIRA_MEDIA_OK;
}

/* =========================================================================
 * Playlist Queue Management
 * ========================================================================= */

kira_media_err_t kira_media_queue_add(kira_media_player_t *player,
                                      const char *uri,
                                      uint64_t duration_ms,
                                      const kira_id3v1_tag_t *tag,
                                      uint32_t *out_track_id)
{
    if (player == NULL || uri == NULL || uri[0] == '\0') {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count >= KIRA_MEDIA_MAX_QUEUE) {
        return KIRA_MEDIA_ERR_FULL;
    }

    kira_media_track_t *slot = &player->queue[player->count];
    memset(slot, 0, sizeof(*slot));

    slot->id = player->next_track_id++;
    if (player->next_track_id == 0U) {
        player->next_track_id = 1U;
    }
    copy_uri_clamped(slot->uri, sizeof(slot->uri), uri);
    slot->duration_ms = duration_ms;

    if (tag != NULL) {
        slot->tag = *tag;
    }

    bool was_empty = (player->count == 0U);
    player->count++;

    if (was_empty) {
        player->current_index = 0;
        player->position_ms = 0U;
        player->duration_ms = duration_ms;
    }

    if (out_track_id != NULL) {
        *out_track_id = slot->id;
    }

    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_queue_remove(kira_media_player_t *player, size_t index)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U) {
        return KIRA_MEDIA_ERR_EMPTY;
    }
    if (index >= player->count) {
        return KIRA_MEDIA_ERR_RANGE;
    }

    size_t tail = player->count - index - 1U;
    if (tail > 0U) {
        memmove(&player->queue[index],
                &player->queue[index + 1U],
                tail * sizeof(kira_media_track_t));
    }
    memset(&player->queue[player->count - 1U], 0, sizeof(kira_media_track_t));
    player->count--;

    if (player->count == 0U) {
        player->current_index = KIRA_MEDIA_NO_TRACK;
        player->duration_ms = 0U;
        player->position_ms = 0U;
        player->state = KIRA_MEDIA_STATE_STOPPED;
        return KIRA_MEDIA_OK;
    }

    if (player->current_index >= 0) {
        size_t cur = (size_t)player->current_index;
        if (index < cur) {
            player->current_index--;
        } else if (index == cur) {
            player->position_ms = 0U;
            if (cur >= player->count) {
                if (player->repeat_mode == KIRA_MEDIA_REPEAT_ALL) {
                    player->current_index = 0;
                } else {
                    player->current_index = (int32_t)(player->count - 1U);
                    player->state = KIRA_MEDIA_STATE_STOPPED;
                }
            }
            sync_active_duration(player);
        }
    }

    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_queue_clear(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    memset(player->queue, 0, sizeof(player->queue));
    player->count = 0U;
    player->current_index = KIRA_MEDIA_NO_TRACK;
    player->position_ms = 0U;
    player->duration_ms = 0U;
    player->state = KIRA_MEDIA_STATE_STOPPED;
    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_queue_select(kira_media_player_t *player, size_t index)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U) {
        return KIRA_MEDIA_ERR_EMPTY;
    }
    if (index >= player->count) {
        return KIRA_MEDIA_ERR_RANGE;
    }

    player->current_index = (int32_t)index;
    player->position_ms = 0U;
    sync_active_duration(player);
    return KIRA_MEDIA_OK;
}

kira_media_err_t kira_media_next(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U || player->current_index < 0) {
        return KIRA_MEDIA_ERR_EMPTY;
    }

    switch (player->repeat_mode) {
        case KIRA_MEDIA_REPEAT_ONE:
            player->position_ms = 0U;
            sync_active_duration(player);
            return KIRA_MEDIA_OK;

        case KIRA_MEDIA_REPEAT_ALL:
            player->current_index = (int32_t)(((size_t)player->current_index + 1U) % player->count);
            player->position_ms = 0U;
            sync_active_duration(player);
            return KIRA_MEDIA_OK;

        case KIRA_MEDIA_REPEAT_OFF:
        default:
            if ((size_t)player->current_index + 1U < player->count) {
                player->current_index++;
                player->position_ms = 0U;
                sync_active_duration(player);
                return KIRA_MEDIA_OK;
            }
            player->state = KIRA_MEDIA_STATE_STOPPED;
            player->position_ms = 0U;
            return KIRA_MEDIA_ERR_RANGE;
    }
}

kira_media_err_t kira_media_prev(kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (player->count == 0U || player->current_index < 0) {
        return KIRA_MEDIA_ERR_EMPTY;
    }

    switch (player->repeat_mode) {
        case KIRA_MEDIA_REPEAT_ONE:
            player->position_ms = 0U;
            sync_active_duration(player);
            return KIRA_MEDIA_OK;

        case KIRA_MEDIA_REPEAT_ALL:
            if (player->current_index == 0) {
                player->current_index = (int32_t)(player->count - 1U);
            } else {
                player->current_index--;
            }
            player->position_ms = 0U;
            sync_active_duration(player);
            return KIRA_MEDIA_OK;

        case KIRA_MEDIA_REPEAT_OFF:
        default:
            if (player->current_index > 0) {
                player->current_index--;
                player->position_ms = 0U;
                sync_active_duration(player);
                return KIRA_MEDIA_OK;
            }
            player->position_ms = 0U;
            return KIRA_MEDIA_ERR_RANGE;
    }
}

const kira_media_track_t *kira_media_current_track(const kira_media_player_t *player)
{
    if (player == NULL || player->count == 0U ||
        player->current_index < 0 || (size_t)player->current_index >= player->count) {
        return NULL;
    }
    return &player->queue[player->current_index];
}

const kira_media_track_t *kira_media_get_track(const kira_media_player_t *player, size_t index)
{
    if (player == NULL || index >= player->count) {
        return NULL;
    }
    return &player->queue[index];
}

size_t kira_media_queue_count(const kira_media_player_t *player)
{
    if (player == NULL) {
        return 0U;
    }
    return player->count;
}

/* =========================================================================
 * Repeat Mode
 * ========================================================================= */

kira_media_err_t kira_media_set_repeat(kira_media_player_t *player, kira_media_repeat_t mode)
{
    if (player == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (mode != KIRA_MEDIA_REPEAT_OFF &&
        mode != KIRA_MEDIA_REPEAT_ONE &&
        mode != KIRA_MEDIA_REPEAT_ALL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    player->repeat_mode = mode;
    return KIRA_MEDIA_OK;
}

kira_media_repeat_t kira_media_get_repeat(const kira_media_player_t *player)
{
    if (player == NULL) {
        return KIRA_MEDIA_REPEAT_OFF;
    }
    return player->repeat_mode;
}

const char *kira_media_repeat_name(kira_media_repeat_t mode)
{
    switch (mode) {
        case KIRA_MEDIA_REPEAT_OFF: return "OFF";
        case KIRA_MEDIA_REPEAT_ONE: return "ONE";
        case KIRA_MEDIA_REPEAT_ALL: return "ALL";
        default:                    return "UNKNOWN";
    }
}

/* =========================================================================
 * ID3v1 128-Byte Metadata Tag Parser
 * ========================================================================= */

kira_media_err_t kira_id3v1_parse(const uint8_t *buf, size_t len, kira_id3v1_tag_t *out_tag)
{
    if (buf == NULL || out_tag == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }

    memset(out_tag, 0, sizeof(*out_tag));
    out_tag->genre = 0xFFU;

    if (len < KIRA_MEDIA_ID3V1_SIZE) {
        return KIRA_MEDIA_ERR_NO_TAG;
    }

    const uint8_t *tag = buf + (len - KIRA_MEDIA_ID3V1_SIZE);
    if (tag[0] != (uint8_t)'T' || tag[1] != (uint8_t)'A' || tag[2] != (uint8_t)'G') {
        return KIRA_MEDIA_ERR_NO_TAG;
    }

    extract_id3_field(out_tag->title, sizeof(out_tag->title), tag + 3U, 30U);
    extract_id3_field(out_tag->artist, sizeof(out_tag->artist), tag + 33U, 30U);
    extract_id3_field(out_tag->album, sizeof(out_tag->album), tag + 63U, 30U);
    extract_id3_field(out_tag->year, sizeof(out_tag->year), tag + 93U, 4U);

    /* ID3v1.1 extension: byte 125 == 0 and byte 126 != 0 stores track number */
    if (tag[125] == 0U && tag[126] != 0U) {
        extract_id3_field(out_tag->comment, sizeof(out_tag->comment), tag + 97U, 28U);
        out_tag->track_number = tag[126];
        out_tag->has_track_number = true;
    } else {
        extract_id3_field(out_tag->comment, sizeof(out_tag->comment), tag + 97U, 30U);
        out_tag->track_number = 0U;
        out_tag->has_track_number = false;
    }

    out_tag->genre = tag[127];
    out_tag->valid = true;
    return KIRA_MEDIA_OK;
}

const char *kira_id3v1_genre_name(uint8_t genre)
{
    static const char *const k_genres[] = {
        "Blues", "Classic Rock", "Country", "Dance", "Disco",
        "Funk", "Grunge", "Hip-Hop", "Jazz", "Metal",
        "New Age", "Oldies", "Other", "Pop", "R&B",
        "Rap", "Reggae", "Rock", "Techno", "Industrial",
        "Alternative", "Ska", "Death Metal", "Pranks", "Soundtrack",
        "Euro-Techno", "Ambient", "Trip-Hop", "Vocal", "Jazz+Funk",
        "Fusion", "Trance", "Classical", "Instrumental", "Acid",
        "House", "Game", "Sound Clip", "Gospel", "Noise",
        "AlternRock", "Bass", "Soul", "Punk", "Space",
        "Meditative", "Instrumental Pop", "Instrumental Rock", "Ethnic", "Gothic",
        "Darkwave", "Techno-Industrial", "Electronic", "Pop-Folk", "Eurodance",
        "Dream", "Southern Rock", "Comedy", "Cult", "Gangsta",
        "Top 40", "Christian Rap", "Pop/Funk", "Jungle", "Native American",
        "Cabaret", "New Wave", "Psychedelic", "Rave", "Showtunes",
        "Trailer", "Lo-Fi", "Tribal", "Acid Punk", "Acid Jazz",
        "Polka", "Retro", "Musical", "Rock & Roll", "Hard Rock"
    };

    const size_t n = sizeof(k_genres) / sizeof(k_genres[0]);
    if ((size_t)genre < n) {
        return k_genres[genre];
    }
    return "Unknown";
}

/* =========================================================================
 * Shared-Mode Audio Mixer Policy & Sample-Frame Bounds Validator
 * ========================================================================= */

kira_media_err_t kira_media_validate_shared_audio(const kira_media_audio_cfg_t *cfg,
                                                  size_t *out_buffer_bytes)
{
    if (cfg == NULL) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if ((cfg->mode_flags & KIRA_AUDIO_MODE_FORBIDDEN_MASK) != 0U ||
        (cfg->mode_flags & KIRA_AUDIO_MODE_SHARED) == 0U) {
        return KIRA_MEDIA_ERR_POLICY;
    }
    if ((cfg->mode_flags & ~KIRA_AUDIO_MODE_ALLOWED_MASK) != 0U) {
        return KIRA_MEDIA_ERR_INVAL;
    }
    if (cfg->sample_rate_hz < KIRA_AUDIO_RATE_MIN_HZ ||
        cfg->sample_rate_hz > KIRA_AUDIO_RATE_MAX_HZ ||
        cfg->channels < KIRA_AUDIO_CHANNELS_MIN ||
        cfg->channels > KIRA_AUDIO_CHANNELS_MAX ||
        cfg->bytes_per_sample < 1U || cfg->bytes_per_sample > 4U ||
        cfg->frame_count == 0U) {
        return KIRA_MEDIA_ERR_RANGE;
    }

    size_t frame_bytes = (size_t)cfg->channels * (size_t)cfg->bytes_per_sample;
    if (cfg->frame_count > SIZE_MAX / frame_bytes) {
        return KIRA_MEDIA_ERR_OVERFLOW;
    }
    if (out_buffer_bytes != NULL) {
        *out_buffer_bytes = cfg->frame_count * frame_bytes;
    }
    return KIRA_MEDIA_OK;
}

int kira_media_shared_audio_selftest(void)
{
    size_t bytes = 0U;
    kira_media_audio_cfg_t cfg = { KIRA_AUDIO_MODE_SHARED, 48000U, 2U, 2U, 1024U };

    if (kira_media_validate_shared_audio(NULL, &bytes) != KIRA_MEDIA_ERR_INVAL) return -1;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_OK || bytes != 4096U) return -2;

    cfg.mode_flags = KIRA_AUDIO_MODE_SHARED | KIRA_AUDIO_MODE_LOW_LATENCY;
    cfg.sample_rate_hz = KIRA_AUDIO_RATE_MIN_HZ; cfg.channels = 1U; cfg.bytes_per_sample = 1U; cfg.frame_count = 64U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_OK || bytes != 64U) return -3;

    cfg.sample_rate_hz = KIRA_AUDIO_RATE_MAX_HZ; cfg.channels = 8U; cfg.bytes_per_sample = 4U; cfg.frame_count = 256U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_OK || bytes != 8192U) return -4;

    cfg.mode_flags = KIRA_AUDIO_MODE_SHARED | KIRA_AUDIO_MODE_EXCLUSIVE;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_POLICY) return -5;
    cfg.mode_flags = KIRA_AUDIO_MODE_PRIORITY_LOCK;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_POLICY) return -6;
    cfg.mode_flags = KIRA_AUDIO_MODE_SHARED | KIRA_AUDIO_MODE_WRITEPRIMARY;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_POLICY) return -7;
    cfg.mode_flags = 0U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_POLICY) return -8;
    cfg.mode_flags = KIRA_AUDIO_MODE_SHARED | 0x80000000U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_INVAL) return -9;

    cfg.mode_flags = KIRA_AUDIO_MODE_SHARED;
    cfg.sample_rate_hz = 7999U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -10;
    cfg.sample_rate_hz = 192001U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -11;
    cfg.sample_rate_hz = 48000U; cfg.channels = 0U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -12;
    cfg.channels = 9U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -13;
    cfg.channels = 2U; cfg.bytes_per_sample = 0U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -14;
    cfg.bytes_per_sample = 5U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -15;
    cfg.bytes_per_sample = 2U; cfg.frame_count = 0U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_RANGE) return -16;
    cfg.frame_count = (SIZE_MAX / 4U) + 1U;
    if (kira_media_validate_shared_audio(&cfg, &bytes) != KIRA_MEDIA_ERR_OVERFLOW) return -17;
    return 0;
}
