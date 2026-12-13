/*
 * KiraOS v1.1.0 — Media Player Queue & ID3v1 Metadata Parser Test Suite
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 */

#include "kira_media.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do {                                           \
    if (cond) {                                                               \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
    }                                                                         \
} while (0)

#define EXPECT_EQ_I32(actual, expected, msg) do {                             \
    int32_t _a = (int32_t)(actual);                                           \
    int32_t _e = (int32_t)(expected);                                         \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n",           \
                __FILE__, __LINE__, (msg), _a, _e);                           \
    }                                                                         \
} while (0)

#define EXPECT_EQ_U64(actual, expected, msg) do {                             \
    uint64_t _a = (uint64_t)(actual);                                         \
    uint64_t _e = (uint64_t)(expected);                                       \
    if (_a == _e) {                                                           \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n",       \
                __FILE__, __LINE__, (msg),                                    \
                (unsigned long long)_a, (unsigned long long)_e);              \
    }                                                                         \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do {                             \
    if (strcmp((actual), (expected)) == 0) {                                  \
        g_pass++;                                                             \
    } else {                                                                  \
        g_fail++;                                                             \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n",   \
                __FILE__, __LINE__, (msg), (actual), (expected));             \
    }                                                                         \
} while (0)

static void build_id3v1_block(uint8_t out[128],
                              const char *title,
                              const char *artist,
                              const char *album,
                              const char *year,
                              const char *comment,
                              uint8_t track_num,
                              uint8_t genre,
                              uint8_t pad_byte)
{
    memset(out, pad_byte, 128U);
    out[0] = (uint8_t)'T';
    out[1] = (uint8_t)'A';
    out[2] = (uint8_t)'G';

    if (title != NULL) {
        size_t n = strlen(title);
        if (n > 30U) n = 30U;
        memcpy(out + 3U, title, n);
    }
    if (artist != NULL) {
        size_t n = strlen(artist);
        if (n > 30U) n = 30U;
        memcpy(out + 33U, artist, n);
    }
    if (album != NULL) {
        size_t n = strlen(album);
        if (n > 30U) n = 30U;
        memcpy(out + 63U, album, n);
    }
    if (year != NULL) {
        size_t n = strlen(year);
        if (n > 4U) n = 4U;
        memcpy(out + 93U, year, n);
    }
    if (comment != NULL) {
        size_t max_c = (track_num != 0U) ? 28U : 30U;
        size_t n = strlen(comment);
        if (n > max_c) n = max_c;
        memcpy(out + 97U, comment, n);
    }
    if (track_num != 0U) {
        out[125] = 0U;
        out[126] = track_num;
    }
    out[127] = genre;
}

/* -------------------------------------------------------------------------
 * 1. Playback FSM (STOPPED / PLAYING / PAUSED)
 * ------------------------------------------------------------------------- */
static void test_playback_fsm(void)
{
    kira_media_player_t p;
    kira_media_init(&p);

    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_STOPPED, "init state is STOPPED");
    EXPECT_STR_EQ(kira_media_state_name(p.state), "STOPPED", "STOPPED name");
    EXPECT_EQ_I32(p.current_index, KIRA_MEDIA_NO_TRACK, "init current_index is -1");
    EXPECT_EQ_U64(p.position_ms, 0U, "init position_ms is 0");
    EXPECT_EQ_U64(p.duration_ms, 0U, "init duration_ms is 0");

    /* Empty queue guards */
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_ERR_EMPTY, "play on empty queue fails");
    EXPECT_EQ_I32(kira_media_pause(&p), KIRA_MEDIA_ERR_INVAL, "pause while STOPPED fails");
    EXPECT_EQ_I32(kira_media_stop(&p), KIRA_MEDIA_OK, "stop while STOPPED succeeds");

    /* Add a track and exercise transitions */
    uint32_t id = 0U;
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/alpha.mp3", 180000U, NULL, &id),
                  KIRA_MEDIA_OK, "add first track");
    EXPECT_EQ_I32((int32_t)id, 1, "first track id == 1");
    EXPECT_EQ_I32(p.current_index, 0, "first track auto-selected");
    EXPECT_EQ_U64(p.duration_ms, 180000U, "duration mirrors active track");

    /* STOPPED -> PLAYING */
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "STOPPED -> PLAYING");
    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_PLAYING, "state is PLAYING");
    EXPECT_STR_EQ(kira_media_state_name(p.state), "PLAYING", "PLAYING name");

    /* Advance 25s, then PLAYING -> PAUSED preserves position */
    EXPECT_EQ_I32(kira_media_advance(&p, 25000U), KIRA_MEDIA_OK, "advance 25s");
    EXPECT_EQ_U64(p.position_ms, 25000U, "position is 25000ms");

    EXPECT_EQ_I32(kira_media_pause(&p), KIRA_MEDIA_OK, "PLAYING -> PAUSED");
    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_PAUSED, "state is PAUSED");
    EXPECT_STR_EQ(kira_media_state_name(p.state), "PAUSED", "PAUSED name");
    EXPECT_EQ_U64(p.position_ms, 25000U, "pause preserves position");

    /* Advance while PAUSED does not move position */
    EXPECT_EQ_I32(kira_media_advance(&p, 10000U), KIRA_MEDIA_OK, "advance while PAUSED is no-op");
    EXPECT_EQ_U64(p.position_ms, 25000U, "position unchanged while PAUSED");

    /* Toggle PAUSED -> PLAYING -> PAUSED */
    EXPECT_EQ_I32(kira_media_toggle_play_pause(&p), KIRA_MEDIA_OK, "toggle PAUSED -> PLAYING");
    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_PLAYING, "state is PLAYING after toggle");
    EXPECT_EQ_I32(kira_media_toggle_play_pause(&p), KIRA_MEDIA_OK, "toggle PLAYING -> PAUSED");
    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_PAUSED, "state is PAUSED after toggle");

    /* PAUSED -> STOPPED resets position_ms to 0 */
    EXPECT_EQ_I32(kira_media_stop(&p), KIRA_MEDIA_OK, "PAUSED -> STOPPED");
    EXPECT_EQ_I32(kira_media_get_state(&p), KIRA_MEDIA_STATE_STOPPED, "state is STOPPED");
    EXPECT_EQ_U64(p.position_ms, 0U, "stop resets position to 0");
}

/* -------------------------------------------------------------------------
 * 2. Clamped Seek (Absolute & Relative)
 * ------------------------------------------------------------------------- */
static void test_clamped_seek(void)
{
    kira_media_player_t p;
    kira_media_init(&p);

    EXPECT_EQ_I32(kira_media_seek(&p, 5000), KIRA_MEDIA_ERR_EMPTY, "seek on empty queue fails");
    EXPECT_EQ_I32(kira_media_seek_relative(&p, 5000), KIRA_MEDIA_ERR_EMPTY, "rel seek on empty fails");

    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/track.mp3", 120000U, NULL, NULL),
                  KIRA_MEDIA_OK, "add track for seek test");

    /* Mid-track seek */
    EXPECT_EQ_I32(kira_media_seek(&p, 45000), KIRA_MEDIA_OK, "seek to 45000ms");
    EXPECT_EQ_U64(p.position_ms, 45000U, "position == 45000ms");

    /* Negative clamp to 0 */
    EXPECT_EQ_I32(kira_media_seek(&p, -99999), KIRA_MEDIA_OK, "negative seek clamps");
    EXPECT_EQ_U64(p.position_ms, 0U, "negative seek clamped to 0");

    /* Past-end clamp to duration_ms */
    EXPECT_EQ_I32(kira_media_seek(&p, 9999999), KIRA_MEDIA_OK, "overshoot seek clamps");
    EXPECT_EQ_U64(p.position_ms, 120000U, "overshoot seek clamped to duration_ms");

    /* Relative seek backward and forward with overflow-safe clamping */
    EXPECT_EQ_I32(kira_media_seek_relative(&p, -30000), KIRA_MEDIA_OK, "rel seek -30s");
    EXPECT_EQ_U64(p.position_ms, 90000U, "position == 90000ms");

    EXPECT_EQ_I32(kira_media_seek_relative(&p, INT64_MIN), KIRA_MEDIA_OK, "rel seek INT64_MIN");
    EXPECT_EQ_U64(p.position_ms, 0U, "INT64_MIN clamped to 0");

    EXPECT_EQ_I32(kira_media_seek_relative(&p, INT64_MAX), KIRA_MEDIA_OK, "rel seek INT64_MAX");
    EXPECT_EQ_U64(p.position_ms, 120000U, "INT64_MAX clamped to duration_ms");

    /* Re-playing after reaching end while STOPPED restarts from 0 */
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "play from clamped end restarts");
    EXPECT_EQ_U64(p.position_ms, 0U, "position reset to 0 on play from end");
}

/* -------------------------------------------------------------------------
 * 3. Playlist Queue Operations (add / remove / select / next / prev)
 * ------------------------------------------------------------------------- */
static void test_playlist_queue(void)
{
    kira_media_player_t p;
    kira_media_init(&p);

    uint32_t id1 = 0U, id2 = 0U, id3 = 0U;
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/01.mp3", 100000U, NULL, &id1), KIRA_MEDIA_OK, "add 01");
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/02.mp3", 200000U, NULL, &id2), KIRA_MEDIA_OK, "add 02");
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/03.mp3", 300000U, NULL, &id3), KIRA_MEDIA_OK, "add 03");
    EXPECT_EQ_U64(kira_media_queue_count(&p), 3U, "queue count == 3");
    EXPECT_TRUE(id1 == 1U && id2 == 2U && id3 == 3U, "monotonic track IDs");

    /* Invalid add/remove checks */
    EXPECT_EQ_I32(kira_media_queue_add(&p, "", 1000U, NULL, NULL), KIRA_MEDIA_ERR_INVAL, "empty URI rejected");
    EXPECT_EQ_I32(kira_media_queue_remove(&p, 99U), KIRA_MEDIA_ERR_RANGE, "remove out-of-range rejected");

    /* Select middle track, seek, and remove track before it -> current_index shifts down */
    EXPECT_EQ_I32(kira_media_queue_select(&p, 1U), KIRA_MEDIA_OK, "select track 1");
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "play track 1");
    EXPECT_EQ_I32(kira_media_seek(&p, 50000), KIRA_MEDIA_OK, "seek to 50s on track 1");

    EXPECT_EQ_I32(kira_media_queue_remove(&p, 0U), KIRA_MEDIA_OK, "remove track 0 before active");
    EXPECT_EQ_U64(kira_media_queue_count(&p), 2U, "queue count == 2");
    EXPECT_EQ_I32(p.current_index, 0, "current_index shifted from 1 to 0");
    EXPECT_EQ_U64(p.position_ms, 50000U, "position preserved when earlier track removed");
    EXPECT_STR_EQ(kira_media_current_track(&p)->uri, "/music/02.mp3", "active track still 02.mp3");

    /* Remove currently playing track -> advances to shifted track at index 0, resets pos */
    EXPECT_EQ_I32(kira_media_queue_remove(&p, 0U), KIRA_MEDIA_OK, "remove active track");
    EXPECT_EQ_U64(kira_media_queue_count(&p), 1U, "queue count == 1");
    EXPECT_EQ_I32(p.current_index, 0, "current_index stays 0");
    EXPECT_EQ_U64(p.position_ms, 0U, "position reset to 0");
    EXPECT_EQ_U64(p.duration_ms, 300000U, "duration updated to 03.mp3");
    EXPECT_STR_EQ(kira_media_current_track(&p)->uri, "/music/03.mp3", "active track is now 03.mp3");
    EXPECT_EQ_I32(p.state, KIRA_MEDIA_STATE_PLAYING, "remains PLAYING on next shifted track");

    /* Remove last remaining track -> queue empty & STOPPED */
    EXPECT_EQ_I32(kira_media_queue_remove(&p, 0U), KIRA_MEDIA_OK, "remove final track");
    EXPECT_EQ_U64(kira_media_queue_count(&p), 0U, "queue count == 0");
    EXPECT_EQ_I32(p.current_index, KIRA_MEDIA_NO_TRACK, "current_index == -1");
    EXPECT_EQ_I32(p.state, KIRA_MEDIA_STATE_STOPPED, "state == STOPPED on empty");
    EXPECT_TRUE(kira_media_current_track(&p) == NULL, "current track NULL when empty");

    /* Capacity limit test */
    for (size_t i = 0U; i < KIRA_MEDIA_MAX_QUEUE; i++) {
        EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/fill.mp3", 1000U, NULL, NULL),
                      KIRA_MEDIA_OK, "fill queue to max capacity");
    }
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/overflow.mp3", 1000U, NULL, NULL),
                  KIRA_MEDIA_ERR_FULL, "overflow add returns ERR_FULL");

    EXPECT_EQ_I32(kira_media_queue_clear(&p), KIRA_MEDIA_OK, "clear queue");
    EXPECT_EQ_U64(kira_media_queue_count(&p), 0U, "count == 0 after clear");
}

/* -------------------------------------------------------------------------
 * 4. Repeat Modes (OFF / ONE / ALL) with next / prev / advance
 * ------------------------------------------------------------------------- */
static void test_repeat_modes(void)
{
    kira_media_player_t p;
    kira_media_init(&p);

    kira_media_queue_add(&p, "/music/t1.mp3", 10000U, NULL, NULL);
    kira_media_queue_add(&p, "/music/t2.mp3", 20000U, NULL, NULL);
    kira_media_queue_add(&p, "/music/t3.mp3", 30000U, NULL, NULL);

    /* REPEAT_OFF */
    EXPECT_EQ_I32(kira_media_set_repeat(&p, KIRA_MEDIA_REPEAT_OFF), KIRA_MEDIA_OK, "set REPEAT_OFF");
    EXPECT_STR_EQ(kira_media_repeat_name(kira_media_get_repeat(&p)), "OFF", "repeat name OFF");

    EXPECT_EQ_I32(kira_media_prev(&p), KIRA_MEDIA_ERR_RANGE, "prev at index 0 under OFF returns ERR_RANGE");
    EXPECT_EQ_I32(p.current_index, 0, "index stays 0");

    EXPECT_EQ_I32(kira_media_next(&p), KIRA_MEDIA_OK, "next 0 -> 1");
    EXPECT_EQ_I32(p.current_index, 1, "index == 1");
    EXPECT_EQ_I32(kira_media_next(&p), KIRA_MEDIA_OK, "next 1 -> 2");
    EXPECT_EQ_I32(p.current_index, 2, "index == 2");

    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "play track 2");
    EXPECT_EQ_I32(kira_media_advance(&p, 35000U), KIRA_MEDIA_OK, "advance past end of final track");
    EXPECT_EQ_I32(p.state, KIRA_MEDIA_STATE_STOPPED, "REPEAT_OFF stops at end of queue");
    EXPECT_EQ_U64(p.position_ms, 30000U, "position clamped to final duration");

    EXPECT_EQ_I32(kira_media_next(&p), KIRA_MEDIA_ERR_RANGE, "next at end under OFF returns ERR_RANGE");

    /* REPEAT_ONE */
    EXPECT_EQ_I32(kira_media_set_repeat(&p, KIRA_MEDIA_REPEAT_ONE), KIRA_MEDIA_OK, "set REPEAT_ONE");
    EXPECT_STR_EQ(kira_media_repeat_name(kira_media_get_repeat(&p)), "ONE", "repeat name ONE");
    EXPECT_EQ_I32(kira_media_queue_select(&p, 1U), KIRA_MEDIA_OK, "select track 1");
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "play track 1");
    EXPECT_EQ_I32(kira_media_seek(&p, 15000), KIRA_MEDIA_OK, "seek to 15s");

    EXPECT_EQ_I32(kira_media_advance(&p, 6000U), KIRA_MEDIA_OK, "advance past track 1 end under ONE");
    EXPECT_EQ_I32(p.current_index, 1, "REPEAT_ONE keeps track 1");
    EXPECT_EQ_U64(p.position_ms, 0U, "REPEAT_ONE restarts at 0ms");
    EXPECT_EQ_I32(p.state, KIRA_MEDIA_STATE_PLAYING, "REPEAT_ONE stays PLAYING");

    EXPECT_EQ_I32(kira_media_next(&p), KIRA_MEDIA_OK, "next under ONE restarts track");
    EXPECT_EQ_I32(p.current_index, 1, "index stays 1 on next under ONE");
    EXPECT_EQ_I32(kira_media_prev(&p), KIRA_MEDIA_OK, "prev under ONE restarts track");
    EXPECT_EQ_I32(p.current_index, 1, "index stays 1 on prev under ONE");

    /* REPEAT_ALL */
    EXPECT_EQ_I32(kira_media_set_repeat(&p, KIRA_MEDIA_REPEAT_ALL), KIRA_MEDIA_OK, "set REPEAT_ALL");
    EXPECT_STR_EQ(kira_media_repeat_name(kira_media_get_repeat(&p)), "ALL", "repeat name ALL");
    EXPECT_EQ_I32(kira_media_queue_select(&p, 2U), KIRA_MEDIA_OK, "select last track");
    EXPECT_EQ_I32(kira_media_play(&p), KIRA_MEDIA_OK, "play last track");

    EXPECT_EQ_I32(kira_media_advance(&p, 30000U), KIRA_MEDIA_OK, "advance end of last track under ALL");
    EXPECT_EQ_I32(p.current_index, 0, "REPEAT_ALL wraps 2 -> 0");
    EXPECT_EQ_U64(p.position_ms, 0U, "wrapped track starts at 0ms");
    EXPECT_EQ_U64(p.duration_ms, 10000U, "duration updated to track 0");
    EXPECT_EQ_I32(p.state, KIRA_MEDIA_STATE_PLAYING, "REPEAT_ALL stays PLAYING");

    EXPECT_EQ_I32(kira_media_prev(&p), KIRA_MEDIA_OK, "prev wraps 0 -> 2 under ALL");
    EXPECT_EQ_I32(p.current_index, 2, "index wrapped to 2");
    EXPECT_EQ_I32(kira_media_next(&p), KIRA_MEDIA_OK, "next wraps 2 -> 0 under ALL");
    EXPECT_EQ_I32(p.current_index, 0, "index wrapped to 0");
}

/* -------------------------------------------------------------------------
 * 5. ID3v1 / ID3v1.1 128-Byte Metadata Parser
 * ------------------------------------------------------------------------- */
static void test_id3v1_parser(void)
{
    uint8_t raw[128];
    kira_id3v1_tag_t tag;

    /* Exact 128-byte ID3v1.0 block padded with ASCII spaces */
    build_id3v1_block(raw,
                      "Midnight Horizon",
                      "Kira Synth Ensemble",
                      "Neon Horizons",
                      "2026",
                      "Mastered for KiraOS",
                      0U,
                      52U, /* Electronic */
                      (uint8_t)' ');

    EXPECT_EQ_I32(kira_id3v1_parse(raw, sizeof(raw), &tag), KIRA_MEDIA_OK, "parse ID3v1.0 space-padded");
    EXPECT_TRUE(tag.valid, "tag.valid == true");
    EXPECT_STR_EQ(tag.title, "Midnight Horizon", "title matches");
    EXPECT_STR_EQ(tag.artist, "Kira Synth Ensemble", "artist matches");
    EXPECT_STR_EQ(tag.album, "Neon Horizons", "album matches");
    EXPECT_STR_EQ(tag.year, "2026", "year matches");
    EXPECT_STR_EQ(tag.comment, "Mastered for KiraOS", "comment matches");
    EXPECT_TRUE(!tag.has_track_number, "ID3v1.0 has no track number");
    EXPECT_EQ_I32(tag.genre, 52, "genre == 52");
    EXPECT_STR_EQ(kira_id3v1_genre_name(tag.genre), "Electronic", "genre name Electronic");

    /* Full audio buffer with leading payload + trailing 128-byte ID3v1.1 tag (NUL-padded) */
    uint8_t fake_mp3[512];
    memset(fake_mp3, 0xFF, sizeof(fake_mp3));
    build_id3v1_block(fake_mp3 + (sizeof(fake_mp3) - 128U),
                      "123456789012345678901234567890", /* exact 30 chars */
                      "Aria Nova",
                      "Starlight",
                      "2025",
                      "Track comment",
                      7U,
                      17U, /* Rock */
                      0U);

    EXPECT_EQ_I32(kira_id3v1_parse(fake_mp3, sizeof(fake_mp3), &tag),
                  KIRA_MEDIA_OK, "parse trailing ID3v1.1 in larger buffer");
    EXPECT_TRUE(tag.valid, "ID3v1.1 valid");
    EXPECT_STR_EQ(tag.title, "123456789012345678901234567890", "full 30-byte title preserved");
    EXPECT_STR_EQ(tag.artist, "Aria Nova", "ID3v1.1 artist matches");
    EXPECT_STR_EQ(tag.album, "Starlight", "ID3v1.1 album matches");
    EXPECT_STR_EQ(tag.year, "2025", "ID3v1.1 year matches");
    EXPECT_STR_EQ(tag.comment, "Track comment", "ID3v1.1 comment matches");
    EXPECT_TRUE(tag.has_track_number, "ID3v1.1 has_track_number == true");
    EXPECT_EQ_I32(tag.track_number, 7, "ID3v1.1 track_number == 7");
    EXPECT_STR_EQ(kira_id3v1_genre_name(tag.genre), "Rock", "genre name Rock");

    /* Attach parsed tag to player queue track */
    kira_media_player_t p;
    kira_media_init(&p);
    EXPECT_EQ_I32(kira_media_queue_add(&p, "/music/starlight.mp3", 215000U, &tag, NULL),
                  KIRA_MEDIA_OK, "queue_add with parsed ID3v1 tag");
    const kira_media_track_t *cur = kira_media_current_track(&p);
    EXPECT_TRUE(cur != NULL && cur->tag.valid, "queued track preserves parsed tag");
    EXPECT_STR_EQ(cur->tag.artist, "Aria Nova", "queued track artist matches");

    /* Invalid / negative cases */
    EXPECT_EQ_I32(kira_id3v1_parse(NULL, 128U, &tag), KIRA_MEDIA_ERR_INVAL, "NULL buf rejected");
    EXPECT_EQ_I32(kira_id3v1_parse(raw, 128U, NULL), KIRA_MEDIA_ERR_INVAL, "NULL out_tag rejected");
    EXPECT_EQ_I32(kira_id3v1_parse(raw, 127U, &tag), KIRA_MEDIA_ERR_NO_TAG, "short buffer (<128) rejected");
    EXPECT_TRUE(!tag.valid, "short buffer sets valid=false");

    raw[0] = (uint8_t)'X'; /* corrupt magic */
    EXPECT_EQ_I32(kira_id3v1_parse(raw, 128U, &tag), KIRA_MEDIA_ERR_NO_TAG, "bad magic rejected");
    EXPECT_TRUE(!tag.valid, "bad magic sets valid=false");
    EXPECT_STR_EQ(kira_id3v1_genre_name(0xFFU), "Unknown", "unknown genre name");
}

int main(void)
{
    test_playback_fsm();
    test_clamped_seek();
    test_playlist_queue();
    test_repeat_modes();
    test_id3v1_parser();

    printf("kira_media tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
