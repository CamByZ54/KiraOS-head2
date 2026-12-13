#ifndef KIRA_FHR_RING_H
#define KIRA_FHR_RING_H

#include <stdatomic.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_FHR_MAGIC 0x5248464BU /* "KFHR" */
#define KIRA_FHR_VERSION 1U
#define KIRA_FHR_RING_CAP 64U
#define KIRA_FHR_HAPTIC_MIN_INTERVAL_NS 4000000ULL /* 250 Hz pacing */
#define KIRA_FHR_SHM_SIZE 8192U                    /* 2 pages (8 KiB) */

typedef enum {
    KIRA_EV_KEY = 1,
    KIRA_EV_AXIS = 2,
    KIRA_EV_FOCUS_NEUTRAL = 3
} kira_fhr_ev_kind_t;

typedef struct {
    uint32_t kind;
    uint32_t code;
    int32_t value;
    uint32_t focus_epoch;
    uint64_t mono_ns;
} kira_fhr_input_ev_t;

typedef struct {
    uint16_t left_motor;
    uint16_t right_motor;
    uint32_t duration_ms;
    uint64_t mono_ns;
} kira_fhr_haptic_ev_t;

typedef struct {
    uint32_t magic;
    uint32_t version;
    _Atomic uint32_t focus_epoch;
    _Atomic uint32_t want_wake;
    _Atomic uint32_t in_head;
    _Atomic uint32_t in_tail;
    _Atomic uint32_t hap_head;
    _Atomic uint32_t hap_tail;
    uint64_t last_haptic_ns;
    kira_fhr_input_ev_t inputs[KIRA_FHR_RING_CAP];
    kira_fhr_haptic_ev_t haptics[KIRA_FHR_RING_CAP];
} kira_fhr_shm_t;

_Static_assert(sizeof(kira_fhr_shm_t) <= 8192U, "kira_fhr_shm_t must fit in 2 pages (8 KiB)");
_Static_assert((KIRA_FHR_RING_CAP & (KIRA_FHR_RING_CAP - 1U)) == 0U, "KIRA_FHR_RING_CAP must be a power of 2");

int kira_fhr_ring_create(int *out_memfd, kira_fhr_shm_t **out_shm);
void kira_fhr_ring_destroy(int memfd, kira_fhr_shm_t *shm);
int kira_fhr_ring_push_input(kira_fhr_shm_t *shm, const kira_fhr_input_ev_t *ev);
int kira_fhr_ring_pop_input(kira_fhr_shm_t *shm, kira_fhr_input_ev_t *out_ev);
int kira_fhr_ring_emit_focus_neutral(kira_fhr_shm_t *shm, uint64_t now_ns);
int kira_fhr_ring_push_haptic(kira_fhr_shm_t *shm, const kira_fhr_haptic_ev_t *ev);
int kira_fhr_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FHR_RING_H */
