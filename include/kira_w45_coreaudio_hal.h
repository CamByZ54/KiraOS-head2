#ifndef KIRA_W45_COREAUDIO_HAL_H
#define KIRA_W45_COREAUDIO_HAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CAHAL_MAX_SUBDEVS    8u
#define KIRA_CAHAL_RING_FRAMES    256u
#define KIRA_CAHAL_RING_MASK      (KIRA_CAHAL_RING_FRAMES - 1u)
#define KIRA_CAHAL_MIN_CHANNELS   1u
#define KIRA_CAHAL_MAX_CHANNELS   8u
#define KIRA_CAHAL_RING_SAMPLES   (KIRA_CAHAL_RING_FRAMES * KIRA_CAHAL_MAX_CHANNELS)
#define KIRA_CAHAL_MIN_DRIFT_PPM  (-500)
#define KIRA_CAHAL_MAX_DRIFT_PPM  500
#define KIRA_CAHAL_NO_MASTER      0xFFFFFFFFu

enum kira_w45_cahal_status {
    KIRA_CAHAL_OK           =  0,
    KIRA_CAHAL_ERR_NULL     = -1,
    KIRA_CAHAL_ERR_RATE     = -2,
    KIRA_CAHAL_ERR_CHANNELS = -3,
    KIRA_CAHAL_ERR_DRIFT    = -4,
    KIRA_CAHAL_ERR_FULL     = -5,
    KIRA_CAHAL_ERR_DUP_DEV  = -6,
    KIRA_CAHAL_ERR_FRAMES   = -7,
    KIRA_CAHAL_ERR_OVERRUN  = -8,
    KIRA_CAHAL_ERR_UNDERRUN = -9,
    KIRA_CAHAL_ERR_STATE    = -10
};

typedef struct kira_w45_cahal_subdev {
    uint32_t dev_id;
    int32_t  drift_ppm;
    bool     requested_master;
    bool     active;
} kira_w45_cahal_subdev_t;

typedef struct kira_w45_cahal_engine {
    uint32_t                sample_rate_hz;
    uint32_t                channels;
    uint32_t                subdev_count;
    uint32_t                clock_master_index;
    uint32_t                clock_master_dev_id;
    int32_t                 master_drift_ppm;
    uint32_t                write_pos;
    uint32_t                read_pos;
    uint64_t                frames_pushed;
    uint64_t                frames_popped;
    uint32_t                overrun_count;
    uint32_t                underrun_count;
    bool                    initialized;
    kira_w45_cahal_subdev_t subdevs[KIRA_CAHAL_MAX_SUBDEVS];
    int16_t                 ring[KIRA_CAHAL_RING_SAMPLES];
} kira_w45_cahal_engine_t;

int kira_w45_cahal_init(kira_w45_cahal_engine_t *eng,
                        uint32_t sample_rate_hz,
                        uint32_t channels);

int kira_w45_cahal_add_subdevice(kira_w45_cahal_engine_t *eng,
                                 uint32_t dev_id,
                                 int32_t drift_ppm,
                                 bool is_clock_master);

int kira_w45_cahal_ioproc_push(kira_w45_cahal_engine_t *eng,
                               const int16_t *pcm,
                               uint32_t frames);

int kira_w45_cahal_ioproc_pop(kira_w45_cahal_engine_t *eng,
                              int16_t *pcm_out,
                              uint32_t frames);

int kira_w45_cahal_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_W45_COREAUDIO_HAL_H */
