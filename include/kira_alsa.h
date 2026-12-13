#ifndef KIRA_ALSA_H
#define KIRA_ALSA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.2.0 Linux ALSA /proc/asound/cards Scanner &
 * PCM Hardware Parameter Negotiator
 *
 * Pure C11, self-contained (standard C11 library only, no external deps).
 * All public symbols are prefixed with kira_alsa_ / KIRA_ALSA_ to avoid
 * collisions with kira_audio and kira_mixer.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ALSA_PROC_CARDS_PATH      "/proc/asound/cards"
#define KIRA_ALSA_MAX_CARDS            32U
#define KIRA_ALSA_ID_MAX               32U
#define KIRA_ALSA_DRIVER_MAX           64U
#define KIRA_ALSA_NAME_MAX             128U
#define KIRA_ALSA_LONG_NAME_MAX        256U

#define KIRA_ALSA_MIN_CHANNELS         1U
#define KIRA_ALSA_MAX_CHANNELS         8U

#define KIRA_ALSA_MIN_PERIOD_FRAMES    32U
#define KIRA_ALSA_MAX_PERIOD_FRAMES    16384U
#define KIRA_ALSA_MIN_BUFFER_FRAMES    64U
#define KIRA_ALSA_MAX_BUFFER_FRAMES    65536U
#define KIRA_ALSA_MIN_PERIODS          2U
#define KIRA_ALSA_MAX_PERIODS          8U
#define KIRA_ALSA_DEFAULT_PERIODS      4U

typedef enum {
    KIRA_ALSA_FMT_S16_LE   = 0, /* Signed 16-bit little-endian (2 bytes/sample) */
    KIRA_ALSA_FMT_S24_3LE  = 1, /* Signed 24-bit packed 3-byte LE (3 bytes/sample) */
    KIRA_ALSA_FMT_S32_LE   = 2, /* Signed 32-bit little-endian (4 bytes/sample) */
    KIRA_ALSA_FMT_FLOAT_LE = 3  /* IEEE-754 32-bit float LE (4 bytes/sample) */
} kira_alsa_pcm_format_t;

typedef struct {
    int  index;
    char id[KIRA_ALSA_ID_MAX];
    char driver[KIRA_ALSA_DRIVER_MAX];
    char name[KIRA_ALSA_NAME_MAX];
    char long_name[KIRA_ALSA_LONG_NAME_MAX];
} kira_alsa_card_t;

typedef struct {
    uint32_t               sample_rate;        /* 44100, 48000, 96000, or 192000 */
    uint32_t               channels;           /* 1..8 */
    kira_alsa_pcm_format_t format;             /* S16_LE, S24_3LE, S32_LE, FLOAT_LE */
    uint32_t               target_latency_us;  /* Desired total buffer latency in us */
    uint32_t               periods_per_buffer; /* 0 = default (4), or power-of-two in [2, 8] */
} kira_alsa_hw_request_t;

typedef struct {
    uint32_t               sample_rate;
    uint32_t               channels;
    kira_alsa_pcm_format_t format;
    uint32_t               sample_bytes;       /* Bytes per sample (2, 3, or 4) */
    uint32_t               sample_bits;        /* Bits per sample (16, 24, or 32) */
    uint32_t               bytes_per_frame;    /* channels * sample_bytes */
    uint64_t               bytes_per_sec;      /* sample_rate * bytes_per_frame */
    uint32_t               period_frames;      /* Power-of-two frames per period */
    uint32_t               periods;            /* Power-of-two periods per buffer */
    uint32_t               buffer_frames;      /* period_frames * periods (power-of-two) */
    uint32_t               period_bytes;       /* period_frames * bytes_per_frame */
    uint32_t               buffer_bytes;       /* buffer_frames * bytes_per_frame */
    uint32_t               period_latency_us;  /* Actual period duration in microseconds */
    uint32_t               buffer_latency_us;  /* Actual buffer duration in microseconds */
} kira_alsa_hw_params_t;

/* /proc/asound/cards parsing & host scanning */
int kira_alsa_parse_cards(const char *cards_text, kira_alsa_card_t *out,
                          size_t max_cards);
int kira_alsa_scan_cards_file(const char *path, kira_alsa_card_t *out,
                              size_t max_cards);
int kira_alsa_scan_host_cards(kira_alsa_card_t *out, size_t max_cards);

/* Card lookup & ALSA PCM device string formatting */
const kira_alsa_card_t *kira_alsa_find_card_by_id(const kira_alsa_card_t *cards,
                                                  size_t count, const char *id);
int kira_alsa_format_device_name(int card_index, int device_index, bool plughw,
                                 char *buf, size_t buf_size);

/* PCM format metadata & hardware parameter negotiation */
size_t      kira_alsa_format_sample_bytes(kira_alsa_pcm_format_t fmt);
uint32_t    kira_alsa_format_sample_bits(kira_alsa_pcm_format_t fmt);
const char *kira_alsa_format_name(kira_alsa_pcm_format_t fmt);
bool        kira_alsa_rate_supported(uint32_t sample_rate);
int         kira_alsa_negotiate_hw(const kira_alsa_hw_request_t *req,
                                   kira_alsa_hw_params_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ALSA_H */
