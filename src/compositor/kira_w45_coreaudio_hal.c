#include "kira_w45_coreaudio_hal.h"

#include <string.h>

_Static_assert((KIRA_CAHAL_RING_FRAMES != 0u) &&
                   ((KIRA_CAHAL_RING_FRAMES & (KIRA_CAHAL_RING_FRAMES - 1u)) == 0u),
               "KIRA_CAHAL_RING_FRAMES must be a power of two");
_Static_assert(KIRA_CAHAL_MAX_SUBDEVS == 8u, "KIRA_CAHAL_MAX_SUBDEVS must be 8");
_Static_assert(KIRA_CAHAL_MAX_CHANNELS == 8u, "KIRA_CAHAL_MAX_CHANNELS must be 8");

static bool cahal_is_valid_rate(uint32_t sample_rate_hz) {
    return (sample_rate_hz == 44100u) || (sample_rate_hz == 48000u) ||
           (sample_rate_hz == 96000u) || (sample_rate_hz == 192000u);
}

static bool cahal_is_valid_channels(uint32_t channels) {
    return (channels >= KIRA_CAHAL_MIN_CHANNELS) && (channels <= KIRA_CAHAL_MAX_CHANNELS);
}

static bool cahal_is_pow2_frames(uint32_t frames) {
    return (frames != 0u) && (frames <= KIRA_CAHAL_RING_FRAMES) &&
           ((frames & (frames - 1u)) == 0u);
}

static int32_t cahal_clamp_drift(int32_t drift_ppm) {
    if (drift_ppm < KIRA_CAHAL_MIN_DRIFT_PPM) {
        return KIRA_CAHAL_MIN_DRIFT_PPM;
    }
    if (drift_ppm > KIRA_CAHAL_MAX_DRIFT_PPM) {
        return KIRA_CAHAL_MAX_DRIFT_PPM;
    }
    return drift_ppm;
}

static void cahal_select_clock_master(kira_w45_cahal_engine_t *eng) {
    uint32_t best_idx = KIRA_CAHAL_NO_MASTER;
    bool best_explicit = false;

    for (uint32_t i = 0u; i < eng->subdev_count; ++i) {
        const kira_w45_cahal_subdev_t *sd = &eng->subdevs[i];
        if (!sd->active) {
            continue;
        }
        if (best_idx == KIRA_CAHAL_NO_MASTER) {
            best_idx = i;
            best_explicit = sd->requested_master;
            continue;
        }
        if (sd->requested_master && !best_explicit) {
            best_idx = i;
            best_explicit = true;
        } else if ((sd->requested_master == best_explicit) &&
                   (sd->dev_id < eng->subdevs[best_idx].dev_id)) {
            best_idx = i;
        }
    }

    eng->clock_master_index = best_idx;
    if (best_idx != KIRA_CAHAL_NO_MASTER) {
        eng->clock_master_dev_id = eng->subdevs[best_idx].dev_id;
        eng->master_drift_ppm = cahal_clamp_drift(eng->subdevs[best_idx].drift_ppm);
    } else {
        eng->clock_master_dev_id = 0u;
        eng->master_drift_ppm = 0;
    }
}

int kira_w45_cahal_init(kira_w45_cahal_engine_t *eng,
                        uint32_t sample_rate_hz,
                        uint32_t channels) {
    if (eng == NULL) {
        return KIRA_CAHAL_ERR_NULL;
    }
    if (!cahal_is_valid_rate(sample_rate_hz)) {
        return KIRA_CAHAL_ERR_RATE;
    }
    if (!cahal_is_valid_channels(channels)) {
        return KIRA_CAHAL_ERR_CHANNELS;
    }

    memset(eng, 0, sizeof(*eng));
    eng->sample_rate_hz = sample_rate_hz;
    eng->channels = channels;
    eng->clock_master_index = KIRA_CAHAL_NO_MASTER;
    eng->initialized = true;
    return KIRA_CAHAL_OK;
}

int kira_w45_cahal_add_subdevice(kira_w45_cahal_engine_t *eng,
                                 uint32_t dev_id,
                                 int32_t drift_ppm,
                                 bool is_clock_master) {
    if (eng == NULL) {
        return KIRA_CAHAL_ERR_NULL;
    }
    if (!eng->initialized) {
        return KIRA_CAHAL_ERR_STATE;
    }
    if ((drift_ppm < KIRA_CAHAL_MIN_DRIFT_PPM) || (drift_ppm > KIRA_CAHAL_MAX_DRIFT_PPM)) {
        return KIRA_CAHAL_ERR_DRIFT;
    }
    if (eng->subdev_count >= KIRA_CAHAL_MAX_SUBDEVS) {
        return KIRA_CAHAL_ERR_FULL;
    }
    for (uint32_t i = 0u; i < eng->subdev_count; ++i) {
        if (eng->subdevs[i].active && (eng->subdevs[i].dev_id == dev_id)) {
            return KIRA_CAHAL_ERR_DUP_DEV;
        }
    }

    kira_w45_cahal_subdev_t *slot = &eng->subdevs[eng->subdev_count];
    slot->dev_id = dev_id;
    slot->drift_ppm = cahal_clamp_drift(drift_ppm);
    slot->requested_master = is_clock_master;
    slot->active = true;
    eng->subdev_count++;

    cahal_select_clock_master(eng);
    return KIRA_CAHAL_OK;
}

int kira_w45_cahal_ioproc_push(kira_w45_cahal_engine_t *eng,
                               const int16_t *pcm,
                               uint32_t frames) {
    if ((eng == NULL) || (pcm == NULL)) {
        return KIRA_CAHAL_ERR_NULL;
    }
    if (!eng->initialized) {
        return KIRA_CAHAL_ERR_STATE;
    }
    if (!cahal_is_pow2_frames(frames)) {
        return KIRA_CAHAL_ERR_FRAMES;
    }

    const uint32_t used = eng->write_pos - eng->read_pos;
    const uint32_t free_frames = KIRA_CAHAL_RING_FRAMES - used;
    if (frames > free_frames) {
        eng->overrun_count++;
        return KIRA_CAHAL_ERR_OVERRUN;
    }

    const uint32_t start_frame = eng->write_pos & KIRA_CAHAL_RING_MASK;
    const uint32_t tail_space = KIRA_CAHAL_RING_FRAMES - start_frame;
    const uint32_t first_frames = (frames <= tail_space) ? frames : tail_space;
    const uint32_t second_frames = frames - first_frames;
    const size_t ch = (size_t)eng->channels;

    memcpy(&eng->ring[(size_t)start_frame * ch],
           pcm,
           (size_t)first_frames * ch * sizeof(int16_t));
    if (second_frames > 0u) {
        memcpy(&eng->ring[0],
               &pcm[(size_t)first_frames * ch],
               (size_t)second_frames * ch * sizeof(int16_t));
    }

    eng->write_pos += frames;
    eng->frames_pushed += frames;
    return KIRA_CAHAL_OK;
}

int kira_w45_cahal_ioproc_pop(kira_w45_cahal_engine_t *eng,
                              int16_t *pcm_out,
                              uint32_t frames) {
    if ((eng == NULL) || (pcm_out == NULL)) {
        return KIRA_CAHAL_ERR_NULL;
    }
    if (!eng->initialized) {
        return KIRA_CAHAL_ERR_STATE;
    }
    if (!cahal_is_pow2_frames(frames)) {
        return KIRA_CAHAL_ERR_FRAMES;
    }

    const size_t ch = (size_t)eng->channels;
    const uint32_t used = eng->write_pos - eng->read_pos;
    if (frames > used) {
        eng->underrun_count++;
        memset(pcm_out, 0, (size_t)frames * ch * sizeof(int16_t));
        return KIRA_CAHAL_ERR_UNDERRUN;
    }

    const uint32_t start_frame = eng->read_pos & KIRA_CAHAL_RING_MASK;
    const uint32_t tail_avail = KIRA_CAHAL_RING_FRAMES - start_frame;
    const uint32_t first_frames = (frames <= tail_avail) ? frames : tail_avail;
    const uint32_t second_frames = frames - first_frames;

    memcpy(pcm_out,
           &eng->ring[(size_t)start_frame * ch],
           (size_t)first_frames * ch * sizeof(int16_t));
    if (second_frames > 0u) {
        memcpy(&pcm_out[(size_t)first_frames * ch],
               &eng->ring[0],
               (size_t)second_frames * ch * sizeof(int16_t));
    }

    eng->read_pos += frames;
    eng->frames_popped += frames;
    return KIRA_CAHAL_OK;
}

int kira_w45_cahal_selftest(void) {
    kira_w45_cahal_engine_t eng;
    int16_t tx[KIRA_CAHAL_RING_FRAMES * 2u];
    int16_t rx[KIRA_CAHAL_RING_FRAMES * 2u];

    if (kira_w45_cahal_init(NULL, 48000u, 2u) != KIRA_CAHAL_ERR_NULL) {
        return 1;
    }
    if (kira_w45_cahal_init(&eng, 32000u, 2u) != KIRA_CAHAL_ERR_RATE) {
        return 2;
    }
    if ((kira_w45_cahal_init(&eng, 48000u, 0u) != KIRA_CAHAL_ERR_CHANNELS) ||
        (kira_w45_cahal_init(&eng, 48000u, 9u) != KIRA_CAHAL_ERR_CHANNELS)) {
        return 3;
    }
    if ((kira_w45_cahal_init(&eng, 44100u, 1u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_init(&eng, 96000u, 4u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_init(&eng, 192000u, 8u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_init(&eng, 48000u, 2u) != KIRA_CAHAL_OK)) {
        return 4;
    }

    if ((kira_w45_cahal_add_subdevice(&eng, 1u, -501, false) != KIRA_CAHAL_ERR_DRIFT) ||
        (kira_w45_cahal_add_subdevice(&eng, 1u, 501, false) != KIRA_CAHAL_ERR_DRIFT)) {
        return 5;
    }
    if ((kira_w45_cahal_add_subdevice(&eng, 20u, 12, false) != KIRA_CAHAL_OK) ||
        (eng.clock_master_dev_id != 20u)) {
        return 6;
    }
    if ((kira_w45_cahal_add_subdevice(&eng, 10u, -25, false) != KIRA_CAHAL_OK) ||
        (eng.clock_master_dev_id != 10u)) {
        return 7;
    }
    if ((kira_w45_cahal_add_subdevice(&eng, 30u, 500, true) != KIRA_CAHAL_OK) ||
        (eng.clock_master_dev_id != 30u)) {
        return 8;
    }
    if ((kira_w45_cahal_add_subdevice(&eng, 5u, -500, true) != KIRA_CAHAL_OK) ||
        (eng.clock_master_dev_id != 5u) || (eng.master_drift_ppm != -500)) {
        return 9;
    }
    if (kira_w45_cahal_add_subdevice(&eng, 5u, 0, false) != KIRA_CAHAL_ERR_DUP_DEV) {
        return 10;
    }
    for (uint32_t d = 100u; d < 104u; ++d) {
        if (kira_w45_cahal_add_subdevice(&eng, d, 0, false) != KIRA_CAHAL_OK) {
            return 11;
        }
    }
    if (kira_w45_cahal_add_subdevice(&eng, 104u, 0, false) != KIRA_CAHAL_ERR_FULL) {
        return 12;
    }

    for (uint32_t i = 0u; i < (KIRA_CAHAL_RING_FRAMES * 2u); ++i) {
        tx[i] = (int16_t)((int32_t)i - 256);
    }

    if ((kira_w45_cahal_ioproc_push(&eng, tx, 0u) != KIRA_CAHAL_ERR_FRAMES) ||
        (kira_w45_cahal_ioproc_push(&eng, tx, 3u) != KIRA_CAHAL_ERR_FRAMES) ||
        (kira_w45_cahal_ioproc_push(&eng, tx, 512u) != KIRA_CAHAL_ERR_FRAMES) ||
        (kira_w45_cahal_ioproc_pop(&eng, rx, 24u) != KIRA_CAHAL_ERR_FRAMES)) {
        return 13;
    }

    if ((kira_w45_cahal_ioproc_push(&eng, &tx[0], 128u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_ioproc_pop(&eng, &rx[0], 64u) != KIRA_CAHAL_OK) ||
        (memcmp(&rx[0], &tx[0], 64u * 2u * sizeof(int16_t)) != 0)) {
        return 14;
    }
    if ((kira_w45_cahal_ioproc_push(&eng, &tx[256], 128u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_ioproc_push(&eng, &tx[0], 64u) != KIRA_CAHAL_OK) ||
        (kira_w45_cahal_ioproc_push(&eng, &tx[0], 1u) != KIRA_CAHAL_ERR_OVERRUN) ||
        (eng.overrun_count != 1u)) {
        return 15;
    }
    if ((kira_w45_cahal_ioproc_pop(&eng, &rx[0], 64u) != KIRA_CAHAL_OK) ||
        (memcmp(&rx[0], &tx[128], 64u * 2u * sizeof(int16_t)) != 0) ||
        (kira_w45_cahal_ioproc_pop(&eng, &rx[0], 128u) != KIRA_CAHAL_OK) ||
        (memcmp(&rx[0], &tx[256], 128u * 2u * sizeof(int16_t)) != 0) ||
        (kira_w45_cahal_ioproc_pop(&eng, &rx[0], 64u) != KIRA_CAHAL_OK) ||
        (memcmp(&rx[0], &tx[0], 64u * 2u * sizeof(int16_t)) != 0)) {
        return 16;
    }

    memset(rx, 0x55, 16u * 2u * sizeof(int16_t));
    if ((kira_w45_cahal_ioproc_pop(&eng, rx, 16u) != KIRA_CAHAL_ERR_UNDERRUN) ||
        (eng.underrun_count != 1u)) {
        return 17;
    }
    for (uint32_t i = 0u; i < 32u; ++i) {
        if (rx[i] != 0) {
            return 18;
        }
    }
    if ((eng.frames_pushed != 320u) || (eng.frames_popped != 320u)) {
        return 19;
    }
    return KIRA_CAHAL_OK;
}
