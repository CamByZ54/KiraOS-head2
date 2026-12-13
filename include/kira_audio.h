#ifndef KIRA_AUDIO_H
#define KIRA_AUDIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_AUDIO_MAX_CARDS      16
#define KIRA_AUDIO_ID_LEN         32
#define KIRA_AUDIO_NAME_LEN       64
#define KIRA_AUDIO_DESC_LEN       128
#define KIRA_AUDIO_PATH_LEN       256
#define KIRA_AUDIO_DEFAULT_VOLUME 75

typedef enum {
    KIRA_AUDIO_BACKEND_NONE = 0,
    KIRA_AUDIO_BACKEND_ALSA,
    KIRA_AUDIO_BACKEND_PULSEAUDIO,
    KIRA_AUDIO_BACKEND_PIPEWIRE
} kira_audio_backend_t;

typedef struct {
    int  index;
    char id[KIRA_AUDIO_ID_LEN];
    char short_name[KIRA_AUDIO_NAME_LEN];
    char long_name[KIRA_AUDIO_DESC_LEN];
} kira_audio_card_t;

typedef struct {
    bool     dev_snd_present;
    uint32_t total_nodes;
    uint32_t control_nodes;
    uint32_t playback_nodes;
    uint32_t capture_nodes;
} kira_audio_dev_snd_t;

typedef struct {
    kira_audio_backend_t active_backend;
    bool                 proc_asound_available;
    size_t               card_count;
    kira_audio_card_t    cards[KIRA_AUDIO_MAX_CARDS];
    kira_audio_dev_snd_t dev_snd;
    bool                 pipewire_socket_found;
    bool                 pulseaudio_socket_found;
    char                 pipewire_socket_path[KIRA_AUDIO_PATH_LEN];
    char                 pulseaudio_socket_path[KIRA_AUDIO_PATH_LEN];
    uint8_t              master_volume; /* 0..100 */
    bool                 muted;
} kira_audio_status_t;

typedef struct {
    kira_audio_status_t status;
    uint8_t             master_volume; /* 0..100 */
    bool                muted;
} kira_audio_mixer_t;

/* Initializes mixer state with defaults and probes live Linux audio hardware/daemons. */
int kira_audio_init(kira_audio_mixer_t *mixer);

/* Re-probes live Linux /proc/asound/cards, /dev/snd, and PipeWire/PulseAudio sockets. */
int kira_audio_probe(kira_audio_mixer_t *mixer);

/* Probes explicit paths (NULL falls back to default Linux system paths). Useful for testing. */
int kira_audio_probe_paths(kira_audio_mixer_t *mixer,
                           const char *proc_cards_path,
                           const char *dev_snd_dir,
                           const char *runtime_dir);

/* Parses /proc/asound/cards text into out_cards; returns number of parsed cards. */
size_t kira_audio_parse_proc_cards(const char *text,
                                   kira_audio_card_t *out_cards,
                                   size_t max_cards);

/* Copies current audio status snapshot (including live volume & mute state). */
int kira_audio_get_status(const kira_audio_mixer_t *mixer, kira_audio_status_t *out_status);

/* Returns human-readable backend string ("pipewire", "pulseaudio", "alsa", "none"). */
const char *kira_audio_backend_name(kira_audio_backend_t backend);

/* Formats a concise single-line status summary suitable for KiraOS IPC or status bar. */
int kira_audio_format_status(const kira_audio_mixer_t *mixer, char *buf, size_t buf_cap);

/* Master volume control (0..100, clamped). Returns new volume or -1 on invalid mixer. */
int     kira_audio_set_volume(kira_audio_mixer_t *mixer, int volume);
int     kira_audio_adjust_volume(kira_audio_mixer_t *mixer, int delta);
uint8_t kira_audio_get_volume(const kira_audio_mixer_t *mixer);
uint8_t kira_audio_get_effective_volume(const kira_audio_mixer_t *mixer);

/* Mute control. */
int  kira_audio_set_mute(kira_audio_mixer_t *mixer, bool muted);
bool kira_audio_toggle_mute(kira_audio_mixer_t *mixer);
bool kira_audio_is_muted(const kira_audio_mixer_t *mixer);

/*
 * 16-bit signed PCM software mixer with master volume scaling (0..100), mute support,
 * and saturation clamping to [INT16_MIN, INT16_MAX].
 * Either src_a or src_b (or both) may be NULL (treated as silence).
 * In-place mixing (dst == src_a or dst == src_b) is safe.
 * Returns number of samples written to dst.
 */
size_t kira_audio_mix_s16(int16_t *dst,
                          const int16_t *src_a,
                          const int16_t *src_b,
                          size_t sample_count,
                          uint8_t master_volume,
                          bool muted);

/* Convenience wrapper applying mixer's current master_volume and muted state. */
size_t kira_audio_mix_s16_ctx(const kira_audio_mixer_t *mixer,
                              int16_t *dst,
                              const int16_t *src_a,
                              const int16_t *src_b,
                              size_t sample_count);

#endif /* KIRA_AUDIO_H */
