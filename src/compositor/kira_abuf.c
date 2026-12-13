/*
 * KiraOS v0.1.0-alpha Low-Latency PCM Audio Ring Buffer & Xrun Monitor
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_abuf.h"

#include <limits.h>
#include <string.h>

static uint16_t abuf_abs_i16(int16_t sample) {
    int32_t v = (int32_t)sample;
    if (v < 0) {
        v = -v;
    }
    return (uint16_t)v;
}

static uint16_t abuf_peak_to_permille(uint16_t peak) {
    uint32_t scaled = ((uint32_t)peak * 1000U + (KIRA_ABUF_PCM_PEAK_MAX / 2U))
                      / KIRA_ABUF_PCM_PEAK_MAX;
    if (scaled > 1000U) {
        scaled = 1000U;
    }
    return (uint16_t)scaled;
}

static void abuf_scan_segment_peak(const int16_t *pcm,
                                   size_t frames,
                                   uint8_t channels,
                                   kira_abuf_peak_meter_t *meter) {
    for (size_t f = 0; f < frames; f++) {
        const int16_t *frame_ptr = pcm + (f * (size_t)channels);
        for (uint8_t ch = 0; ch < channels; ch++) {
            uint16_t mag = abuf_abs_i16(frame_ptr[ch]);
            if (mag > meter->channel_peak[ch]) {
                meter->channel_peak[ch] = mag;
            }
            if (mag > meter->overall_peak) {
                meter->overall_peak = mag;
            }
            if (mag >= (uint16_t)INT16_MAX) {
                meter->clipping = true;
            }
        }
    }
}

static void abuf_finalize_meter(uint8_t channels, kira_abuf_peak_meter_t *meter) {
    meter->peak_permille = abuf_peak_to_permille(meter->overall_peak);
    for (uint8_t ch = 0; ch < channels; ch++) {
        meter->channel_permille[ch] = abuf_peak_to_permille(meter->channel_peak[ch]);
    }
}

static void abuf_update_high_water(kira_abuf_t *rb, uint32_t fill_now) {
    uint32_t prev = atomic_load_explicit(&rb->stats.high_water_frames,
                                         memory_order_relaxed);
    while (fill_now > prev &&
           !atomic_compare_exchange_weak_explicit(
               &rb->stats.high_water_frames, &prev, fill_now,
               memory_order_relaxed, memory_order_relaxed)) {
    }
}

static void abuf_update_low_water(kira_abuf_t *rb, uint32_t fill_now) {
    uint32_t prev = atomic_load_explicit(&rb->stats.low_water_frames,
                                         memory_order_relaxed);
    while (fill_now < prev &&
           !atomic_compare_exchange_weak_explicit(
               &rb->stats.low_water_frames, &prev, fill_now,
               memory_order_relaxed, memory_order_relaxed)) {
    }
}

bool kira_abuf_is_power_of_two(uint32_t value) {
    return (value != 0U) && ((value & (value - 1U)) == 0U);
}

int kira_abuf_init(kira_abuf_t *rb,
                   int16_t *storage,
                   uint32_t capacity_frames,
                   uint8_t channels,
                   uint32_t sample_rate) {
    if (rb == NULL || storage == NULL) {
        return KIRA_ABUF_ERR_ARGS;
    }
    if (channels < KIRA_ABUF_MIN_CHANNELS || channels > KIRA_ABUF_MAX_CHANNELS) {
        return KIRA_ABUF_ERR_ARGS;
    }
    if (!kira_abuf_is_power_of_two(capacity_frames) ||
        capacity_frames < KIRA_ABUF_MIN_CAPACITY_FRAMES ||
        capacity_frames > KIRA_ABUF_MAX_CAPACITY_FRAMES) {
        return KIRA_ABUF_ERR_CAPACITY;
    }

    memset(rb, 0, sizeof(*rb));
    memset(storage, 0, (size_t)capacity_frames * (size_t)channels * sizeof(int16_t));

    rb->storage         = storage;
    rb->capacity_frames = capacity_frames;
    rb->mask            = capacity_frames - 1U;
    rb->sample_rate     = sample_rate;
    rb->channels        = channels;
    rb->initialized     = true;

    atomic_init(&rb->metering_enabled, true);
    atomic_init(&rb->write_pos, 0U);
    atomic_init(&rb->read_pos, 0U);

    atomic_init(&rb->stats.underrun_events, 0U);
    atomic_init(&rb->stats.underrun_frames, 0U);
    atomic_init(&rb->stats.overrun_events, 0U);
    atomic_init(&rb->stats.overrun_frames, 0U);
    atomic_init(&rb->stats.total_frames_written, 0U);
    atomic_init(&rb->stats.total_frames_read, 0U);
    atomic_init(&rb->stats.high_water_frames, 0U);
    atomic_init(&rb->stats.low_water_frames, 0U);

    return KIRA_ABUF_OK;
}

void kira_abuf_set_metering(kira_abuf_t *rb, bool enabled) {
    if (rb == NULL || !rb->initialized) {
        return;
    }
    atomic_store_explicit(&rb->metering_enabled, enabled, memory_order_release);
}

void kira_abuf_reset(kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return;
    }
    atomic_store_explicit(&rb->write_pos, 0U, memory_order_release);
    atomic_store_explicit(&rb->read_pos, 0U, memory_order_release);
    memset(&rb->last_write_meter, 0, sizeof(rb->last_write_meter));
    memset(&rb->last_read_meter, 0, sizeof(rb->last_read_meter));
}

void kira_abuf_reset_stats(kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return;
    }
    uint32_t avail = kira_abuf_available_read(rb);
    atomic_store_explicit(&rb->stats.underrun_events, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.underrun_frames, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.overrun_events, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.overrun_frames, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.total_frames_written, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.total_frames_read, 0U, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.high_water_frames, avail, memory_order_relaxed);
    atomic_store_explicit(&rb->stats.low_water_frames, avail, memory_order_relaxed);
}

uint32_t kira_abuf_available_read(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return 0U;
    }
    uint64_t w = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint64_t r = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    if (w <= r) {
        return 0U;
    }
    uint64_t diff = w - r;
    if (diff > (uint64_t)rb->capacity_frames) {
        diff = (uint64_t)rb->capacity_frames;
    }
    return (uint32_t)diff;
}

uint32_t kira_abuf_available_write(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return 0U;
    }
    uint32_t used = kira_abuf_available_read(rb);
    return rb->capacity_frames - used;
}

uint32_t kira_abuf_capacity_frames(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return 0U;
    }
    return rb->capacity_frames;
}

bool kira_abuf_is_empty(const kira_abuf_t *rb) {
    return kira_abuf_available_read(rb) == 0U;
}

bool kira_abuf_is_full(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized) {
        return false;
    }
    return kira_abuf_available_read(rb) == rb->capacity_frames;
}

size_t kira_abuf_write(kira_abuf_t *rb, const int16_t *pcm_in, size_t frames) {
    if (rb == NULL || !rb->initialized || frames == 0U) {
        return 0U;
    }
    if (pcm_in == NULL) {
        return 0U;
    }

    uint64_t w           = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint64_t r           = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    uint32_t used        = (w >= r) ? (uint32_t)(w - r) : 0U;
    uint32_t free_frames = (used <= rb->capacity_frames)
                               ? (rb->capacity_frames - used)
                               : 0U;
    size_t   to_write    = frames;

    if (to_write > (size_t)free_frames) {
        atomic_fetch_add_explicit(&rb->stats.overrun_events, 1U, memory_order_relaxed);
        atomic_fetch_add_explicit(&rb->stats.overrun_frames,
                                  (uint64_t)(to_write - (size_t)free_frames),
                                  memory_order_relaxed);
        to_write = (size_t)free_frames;
    }

    if (to_write > 0U) {
        uint32_t write_idx   = (uint32_t)(w & (uint64_t)rb->mask);
        size_t   first_part  = (size_t)(rb->capacity_frames - write_idx);
        if (first_part > to_write) {
            first_part = to_write;
        }
        size_t second_part = to_write - first_part;

        size_t frame_bytes = (size_t)rb->channels * sizeof(int16_t);
        memcpy(rb->storage + ((size_t)write_idx * (size_t)rb->channels),
               pcm_in,
               first_part * frame_bytes);

        if (second_part > 0U) {
            memcpy(rb->storage,
                   pcm_in + (first_part * (size_t)rb->channels),
                   second_part * frame_bytes);
        }

        uint64_t new_w = w + (uint64_t)to_write;
        atomic_store_explicit(&rb->write_pos, new_w, memory_order_release);
        atomic_fetch_add_explicit(&rb->stats.total_frames_written,
                                  (uint64_t)to_write,
                                  memory_order_relaxed);

        uint32_t fill_now = (new_w >= r) ? (uint32_t)(new_w - r) : 0U;
        if (fill_now > rb->capacity_frames) {
            fill_now = rb->capacity_frames;
        }
        abuf_update_high_water(rb, fill_now);

        if (atomic_load_explicit(&rb->metering_enabled, memory_order_acquire)) {
            (void)kira_abuf_compute_peak(pcm_in, to_write, rb->channels,
                                         &rb->last_write_meter);
        }
    }

    return to_write;
}

size_t kira_abuf_read(kira_abuf_t *rb,
                      int16_t *pcm_out,
                      size_t frames,
                      bool zero_pad_underrun) {
    if (rb == NULL || !rb->initialized || frames == 0U) {
        return 0U;
    }
    if (pcm_out == NULL) {
        return 0U;
    }

    uint64_t r            = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    uint64_t w            = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint32_t avail_frames = (w >= r) ? (uint32_t)(w - r) : 0U;
    if (avail_frames > rb->capacity_frames) {
        avail_frames = rb->capacity_frames;
    }
    size_t to_read = frames;

    if (to_read > (size_t)avail_frames) {
        atomic_fetch_add_explicit(&rb->stats.underrun_events, 1U, memory_order_relaxed);
        atomic_fetch_add_explicit(&rb->stats.underrun_frames,
                                  (uint64_t)(to_read - (size_t)avail_frames),
                                  memory_order_relaxed);
        to_read = (size_t)avail_frames;
    }

    size_t   frame_bytes = (size_t)rb->channels * sizeof(int16_t);
    bool     metering    = atomic_load_explicit(&rb->metering_enabled,
                                                memory_order_acquire);
    uint64_t total_read;

    if (to_read > 0U) {
        uint32_t read_idx   = (uint32_t)(r & (uint64_t)rb->mask);
        size_t   first_part = (size_t)(rb->capacity_frames - read_idx);
        if (first_part > to_read) {
            first_part = to_read;
        }
        size_t second_part = to_read - first_part;

        memcpy(pcm_out,
               rb->storage + ((size_t)read_idx * (size_t)rb->channels),
               first_part * frame_bytes);

        if (second_part > 0U) {
            memcpy(pcm_out + (first_part * (size_t)rb->channels),
                   rb->storage,
                   second_part * frame_bytes);
        }

        uint64_t new_r = r + (uint64_t)to_read;
        atomic_store_explicit(&rb->read_pos, new_r, memory_order_release);
        total_read = atomic_fetch_add_explicit(&rb->stats.total_frames_read,
                                               (uint64_t)to_read,
                                               memory_order_relaxed) +
                     (uint64_t)to_read;

        if (metering) {
            (void)kira_abuf_compute_peak(pcm_out, to_read, rb->channels,
                                         &rb->last_read_meter);
        }
    } else {
        total_read = atomic_load_explicit(&rb->stats.total_frames_read,
                                          memory_order_relaxed);
        if (metering) {
            memset(&rb->last_read_meter, 0, sizeof(rb->last_read_meter));
        }
    }

    uint32_t fill_now = kira_abuf_available_read(rb);
    if (total_read == (uint64_t)to_read) {
        atomic_store_explicit(&rb->stats.low_water_frames, fill_now,
                              memory_order_relaxed);
    } else {
        abuf_update_low_water(rb, fill_now);
    }

    if (zero_pad_underrun && to_read < frames) {
        size_t missing = frames - to_read;
        memset(pcm_out + (to_read * (size_t)rb->channels),
               0,
               missing * frame_bytes);
    }

    return to_read;
}

size_t kira_abuf_peek(const kira_abuf_t *rb, int16_t *pcm_out, size_t frames) {
    if (rb == NULL || !rb->initialized || pcm_out == NULL || frames == 0U) {
        return 0U;
    }

    uint64_t r            = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    uint64_t w            = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint32_t avail_frames = (w >= r) ? (uint32_t)(w - r) : 0U;
    if (avail_frames > rb->capacity_frames) {
        avail_frames = rb->capacity_frames;
    }
    size_t to_peek = (frames < (size_t)avail_frames) ? frames : (size_t)avail_frames;
    if (to_peek == 0U) {
        return 0U;
    }

    uint32_t read_idx   = (uint32_t)(r & (uint64_t)rb->mask);
    size_t   first_part = (size_t)(rb->capacity_frames - read_idx);
    if (first_part > to_peek) {
        first_part = to_peek;
    }
    size_t second_part = to_peek - first_part;

    size_t frame_bytes = (size_t)rb->channels * sizeof(int16_t);
    memcpy(pcm_out,
           rb->storage + ((size_t)read_idx * (size_t)rb->channels),
           first_part * frame_bytes);

    if (second_part > 0U) {
        memcpy(pcm_out + (first_part * (size_t)rb->channels),
               rb->storage,
               second_part * frame_bytes);
    }

    return to_peek;
}

size_t kira_abuf_skip(kira_abuf_t *rb, size_t frames) {
    if (rb == NULL || !rb->initialized || frames == 0U) {
        return 0U;
    }

    uint64_t r            = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    uint64_t w            = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint32_t avail_frames = (w >= r) ? (uint32_t)(w - r) : 0U;
    if (avail_frames > rb->capacity_frames) {
        avail_frames = rb->capacity_frames;
    }
    size_t to_skip = (frames < (size_t)avail_frames) ? frames : (size_t)avail_frames;
    if (to_skip > 0U) {
        atomic_store_explicit(&rb->read_pos, r + (uint64_t)to_skip,
                              memory_order_release);
    }

    uint32_t fill_now = kira_abuf_available_read(rb);
    abuf_update_low_water(rb, fill_now);

    return to_skip;
}

double kira_abuf_fill_percent(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized || rb->capacity_frames == 0U) {
        return 0.0;
    }
    uint32_t used = kira_abuf_available_read(rb);
    return ((double)used * 100.0) / (double)rb->capacity_frames;
}

uint32_t kira_abuf_fill_permille(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized || rb->capacity_frames == 0U) {
        return 0U;
    }
    uint64_t used = (uint64_t)kira_abuf_available_read(rb);
    return (uint32_t)((used * 1000U + (uint64_t)(rb->capacity_frames / 2U))
                      / (uint64_t)rb->capacity_frames);
}

uint32_t kira_abuf_buffered_us(const kira_abuf_t *rb) {
    if (rb == NULL || !rb->initialized || rb->sample_rate == 0U) {
        return 0U;
    }
    uint64_t used = (uint64_t)kira_abuf_available_read(rb);
    return (uint32_t)((used * 1000000ULL) / (uint64_t)rb->sample_rate);
}

int kira_abuf_compute_peak(const int16_t *pcm,
                           size_t frames,
                           uint8_t channels,
                           kira_abuf_peak_meter_t *out_meter) {
    if (out_meter == NULL) {
        return KIRA_ABUF_ERR_ARGS;
    }
    if (channels < KIRA_ABUF_MIN_CHANNELS || channels > KIRA_ABUF_MAX_CHANNELS) {
        return KIRA_ABUF_ERR_ARGS;
    }
    if (frames > 0U && pcm == NULL) {
        return KIRA_ABUF_ERR_ARGS;
    }

    memset(out_meter, 0, sizeof(*out_meter));
    if (frames == 0U) {
        return KIRA_ABUF_OK;
    }

    abuf_scan_segment_peak(pcm, frames, channels, out_meter);
    abuf_finalize_meter(channels, out_meter);
    return KIRA_ABUF_OK;
}

int kira_abuf_measure_buffered_peak(const kira_abuf_t *rb,
                                    kira_abuf_peak_meter_t *out_meter) {
    if (rb == NULL || !rb->initialized || out_meter == NULL) {
        return KIRA_ABUF_ERR_ARGS;
    }

    memset(out_meter, 0, sizeof(*out_meter));
    uint64_t r     = atomic_load_explicit(&rb->read_pos, memory_order_acquire);
    uint64_t w     = atomic_load_explicit(&rb->write_pos, memory_order_acquire);
    uint32_t avail = (w >= r) ? (uint32_t)(w - r) : 0U;
    if (avail > rb->capacity_frames) {
        avail = rb->capacity_frames;
    }
    if (avail == 0U) {
        return KIRA_ABUF_OK;
    }

    uint32_t read_idx   = (uint32_t)(r & (uint64_t)rb->mask);
    size_t   first_part = (size_t)(rb->capacity_frames - read_idx);
    if (first_part > (size_t)avail) {
        first_part = (size_t)avail;
    }
    size_t second_part = (size_t)avail - first_part;

    abuf_scan_segment_peak(rb->storage + ((size_t)read_idx * (size_t)rb->channels),
                           first_part,
                           rb->channels,
                           out_meter);

    if (second_part > 0U) {
        abuf_scan_segment_peak(rb->storage,
                               second_part,
                               rb->channels,
                               out_meter);
    }

    abuf_finalize_meter(rb->channels, out_meter);
    return KIRA_ABUF_OK;
}

int kira_abuf_get_stats(const kira_abuf_t *rb,
                        kira_abuf_xrun_stats_t *out_stats) {
    if (rb == NULL || !rb->initialized || out_stats == NULL) {
        return KIRA_ABUF_ERR_ARGS;
    }
    out_stats->underrun_events =
        atomic_load_explicit(&rb->stats.underrun_events, memory_order_acquire);
    out_stats->underrun_frames =
        atomic_load_explicit(&rb->stats.underrun_frames, memory_order_acquire);
    out_stats->overrun_events =
        atomic_load_explicit(&rb->stats.overrun_events, memory_order_acquire);
    out_stats->overrun_frames =
        atomic_load_explicit(&rb->stats.overrun_frames, memory_order_acquire);
    out_stats->total_frames_written =
        atomic_load_explicit(&rb->stats.total_frames_written, memory_order_acquire);
    out_stats->total_frames_read =
        atomic_load_explicit(&rb->stats.total_frames_read, memory_order_acquire);
    out_stats->high_water_frames =
        atomic_load_explicit(&rb->stats.high_water_frames, memory_order_acquire);
    out_stats->low_water_frames =
        atomic_load_explicit(&rb->stats.low_water_frames, memory_order_acquire);
    return KIRA_ABUF_OK;
}
