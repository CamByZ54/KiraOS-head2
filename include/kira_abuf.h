#ifndef KIRA_ABUF_H
#define KIRA_ABUF_H

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Low-Latency PCM Audio Ring Buffer & Xrun Monitor
 * Pure C11, 100% self-contained, zero external dependencies (zero -lm).
 *
 * Implements:
 *   - Power-of-two lock-free C11 atomic SPSC ring buffer for interleaved
 *     16-bit signed PCM frames (1 to 8 channels) using caller-supplied storage
 *   - Two-segment memcpy wrap-around read, write, and non-destructive peek
 *   - Atomic underrun and overrun (xrun) event/frame counters plus watermarks
 *   - Fill-level percentage (floating-point and integer permille) and buffered
 *     latency calculation in microseconds
 *   - Opt-in per-channel and overall peak-amplitude meter with INT16_MIN-safe
 *     absolute value handling and clipping detection
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Ring buffer limits */
#define KIRA_ABUF_MIN_CAPACITY_FRAMES  2U
#define KIRA_ABUF_MAX_CAPACITY_FRAMES  (1U << 20) /* 1,048,576 frames */
#define KIRA_ABUF_MIN_CHANNELS         1U
#define KIRA_ABUF_MAX_CHANNELS         8U
#define KIRA_ABUF_PCM_PEAK_MAX         32768U     /* |INT16_MIN| */
#define KIRA_ABUF_CACHE_LINE           64U

/* Status / error codes */
#define KIRA_ABUF_OK                   0
#define KIRA_ABUF_ERR_ARGS             (-1)
#define KIRA_ABUF_ERR_CAPACITY         (-2)

/* Xrun and throughput statistics (public snapshot) */
typedef struct {
    uint64_t underrun_events;
    uint64_t underrun_frames;
    uint64_t overrun_events;
    uint64_t overrun_frames;
    uint64_t total_frames_written;
    uint64_t total_frames_read;
    uint32_t high_water_frames;
    uint32_t low_water_frames;
} kira_abuf_xrun_stats_t;

/* Lock-free atomic backing counters for concurrent producer/consumer stats */
typedef struct {
    _Atomic uint64_t underrun_events;
    _Atomic uint64_t underrun_frames;
    _Atomic uint64_t overrun_events;
    _Atomic uint64_t overrun_frames;
    _Atomic uint64_t total_frames_written;
    _Atomic uint64_t total_frames_read;
    _Atomic uint32_t high_water_frames;
    _Atomic uint32_t low_water_frames;
} kira_abuf_atomic_stats_t;

/* Peak-amplitude meter snapshot */
typedef struct {
    uint16_t overall_peak;                         /* Max |sample| in [0, 32768] */
    uint16_t channel_peak[KIRA_ABUF_MAX_CHANNELS]; /* Per-channel max |sample|   */
    uint16_t peak_permille;                        /* Overall peak in [0, 1000]  */
    uint16_t channel_permille[KIRA_ABUF_MAX_CHANNELS];
    bool     clipping;                             /* True if any |sample| >= 32767 */
} kira_abuf_peak_meter_t;

/* Low-latency 16-bit PCM lock-free SPSC ring buffer context */
typedef struct {
    /* Read-mostly configuration */
    int16_t                  *storage;
    uint32_t                  capacity_frames;
    uint32_t                  mask;
    uint32_t                  sample_rate;
    uint8_t                   channels;
    bool                      initialized;
    _Atomic bool              metering_enabled;

    /* Producer-owned cache line (acquire/release synchronized) */
    _Alignas(64) _Atomic uint64_t write_pos;

    /* Consumer-owned cache line (acquire/release synchronized) */
    _Alignas(64) _Atomic uint64_t read_pos;

    /* Atomic xrun and throughput counters */
    _Alignas(64) kira_abuf_atomic_stats_t stats;

    kira_abuf_peak_meter_t    last_write_meter;
    kira_abuf_peak_meter_t    last_read_meter;
} kira_abuf_t;

/*
 * Return true if `value` is a non-zero power of two.
 */
bool kira_abuf_is_power_of_two(uint32_t value);

/*
 * Initialize an audio ring buffer over caller-provided `storage`.
 * `storage` must hold at least `capacity_frames * channels` int16_t samples.
 * `capacity_frames` must be a power of two in
 * [KIRA_ABUF_MIN_CAPACITY_FRAMES, KIRA_ABUF_MAX_CAPACITY_FRAMES].
 * `channels` must be in [KIRA_ABUF_MIN_CHANNELS, KIRA_ABUF_MAX_CHANNELS].
 * `sample_rate` is informational (Hz) for latency queries (0 allowed if unknown).
 * Peak metering defaults to enabled (`true`).
 *
 * Returns KIRA_ABUF_OK on success, KIRA_ABUF_ERR_ARGS on NULL/bad channels,
 * or KIRA_ABUF_ERR_CAPACITY on invalid capacity.
 */
int kira_abuf_init(kira_abuf_t *rb,
                   int16_t *storage,
                   uint32_t capacity_frames,
                   uint8_t channels,
                   uint32_t sample_rate);

/*
 * Enable or disable automatic per-write/per-read peak amplitude metering.
 * Defaults to `true` after `kira_abuf_init()`. Real-time audio callbacks may
 * pass `false` to skip per-callback peak scanning.
 */
void kira_abuf_set_metering(kira_abuf_t *rb, bool enabled);

/*
 * Reset buffer read/write positions to empty and clear peak meters.
 * Preserves configuration, metering preference, and cumulative xrun counters.
 */
void kira_abuf_reset(kira_abuf_t *rb);

/*
 * Reset cumulative xrun and frame throughput counters; re-anchors high/low
 * watermarks to the current buffered frame count.
 */
void kira_abuf_reset_stats(kira_abuf_t *rb);

/*
 * Query buffered frames ready to read, free frames available to write,
 * total capacity in frames, and empty/full predicates.
 */
uint32_t kira_abuf_available_read(const kira_abuf_t *rb);
uint32_t kira_abuf_available_write(const kira_abuf_t *rb);
uint32_t kira_abuf_capacity_frames(const kira_abuf_t *rb);
bool     kira_abuf_is_empty(const kira_abuf_t *rb);
bool     kira_abuf_is_full(const kira_abuf_t *rb);

/*
 * Write up to `frames` interleaved 16-bit PCM frames into the ring buffer.
 * Handles wrap-around automatically. If fewer than `frames` slots are free,
 * writes as many frames as fit and records an overrun event and dropped frame
 * count. Updates `last_write_meter` when metering is enabled.
 *
 * Returns the number of frames actually written.
 */
size_t kira_abuf_write(kira_abuf_t *rb, const int16_t *pcm_in, size_t frames);

/*
 * Read up to `frames` interleaved 16-bit PCM frames from the ring buffer.
 * Handles wrap-around automatically. If fewer than `frames` are buffered,
 * reads all available frames, records an underrun event and shortfall count,
 * and (when `zero_pad_underrun` is true) zero-fills the remaining tail of
 * `pcm_out`. Updates `last_read_meter` when metering is enabled.
 *
 * Returns the number of valid frames read from the ring buffer.
 */
size_t kira_abuf_read(kira_abuf_t *rb,
                      int16_t *pcm_out,
                      size_t frames,
                      bool zero_pad_underrun);

/*
 * Non-destructive wrap-around read of up to `frames` buffered frames.
 * Does not advance `read_pos` and does not affect xrun counters.
 * Returns the number of frames copied into `pcm_out`.
 */
size_t kira_abuf_peek(const kira_abuf_t *rb, int16_t *pcm_out, size_t frames);

/*
 * Advance `read_pos` by up to `frames` without copying samples.
 * Returns the number of frames skipped.
 */
size_t kira_abuf_skip(kira_abuf_t *rb, size_t frames);

/*
 * Return current buffer fill level as a percentage in [0.0, 100.0]
 * or integer permille in [0, 1000]. Returns 0 on invalid/uninitialized rb.
 */
double   kira_abuf_fill_percent(const kira_abuf_t *rb);
uint32_t kira_abuf_fill_permille(const kira_abuf_t *rb);

/*
 * Return the currently buffered audio duration in microseconds.
 * Returns 0 if `rb` is invalid or `sample_rate` is 0.
 */
uint32_t kira_abuf_buffered_us(const kira_abuf_t *rb);

/*
 * Compute peak-amplitude meter metrics over an interleaved 16-bit PCM buffer.
 * Returns KIRA_ABUF_OK on success or KIRA_ABUF_ERR_ARGS on invalid parameters.
 */
int kira_abuf_compute_peak(const int16_t *pcm,
                           size_t frames,
                           uint8_t channels,
                           kira_abuf_peak_meter_t *out_meter);

/*
 * Compute peak-amplitude meter metrics directly across all currently buffered
 * frames in `rb` (handling wrap-around without copying).
 * Returns KIRA_ABUF_OK on success or KIRA_ABUF_ERR_ARGS on invalid parameters.
 */
int kira_abuf_measure_buffered_peak(const kira_abuf_t *rb,
                                    kira_abuf_peak_meter_t *out_meter);

/*
 * Copy the current xrun and throughput statistics snapshot into `out_stats`.
 * Returns KIRA_ABUF_OK on success or KIRA_ABUF_ERR_ARGS on invalid parameters.
 */
int kira_abuf_get_stats(const kira_abuf_t *rb,
                        kira_abuf_xrun_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ABUF_H */
