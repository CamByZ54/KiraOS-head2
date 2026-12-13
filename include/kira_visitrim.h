#ifndef KIRA_VISITRIM_H
#define KIRA_VISITRIM_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/types.h>

#define KIRA_VIS_SHM_MAGIC        0x4B564953U /* "KVIS" */
#define KIRA_VIS_MAX_SLOTS        64U
#define KIRA_VIS_SEQLOCK_RETRIES  3U
#define KIRA_VIS_REFAULT_HYST_MS  2000U
#define KIRA_VIS_MAPS_MIN_INT_MS  1000U

/* N228 PSI some avg10 basis-point thresholds (100 bp = 1.00%) & majflt backoff */
#define KIRA_WS_PSI_PASS1_BP      500U
#define KIRA_WS_PSI_PASS2_BP      1500U
#define KIRA_WS_PSI_PASS3_BP      3000U
#define KIRA_WS_PSI_PASS4_BP      5000U
#define KIRA_WS_MAJFLT_HALF_THR   4U
#define KIRA_WS_MAJFLT_SKIP_THR   16U

typedef enum {
    KIRA_VIS_FOCUSED   = 0,
    KIRA_VIS_BG        = 1,
    KIRA_VIS_OCCLUDED  = 2,
    KIRA_VIS_MINIMIZED = 3
} kira_vis_state_t;

typedef enum {
    KIRA_AI_PHASE_IDLE    = 0,
    KIRA_AI_PHASE_PREFILL = 1,
    KIRA_AI_PHASE_DECODE  = 2
} kira_ai_phase_t;

typedef struct {
    int32_t  pid;
    uint32_t vis_state;
    uint64_t starttime_ticks;
    uint64_t last_trim_ms;
    uint64_t last_refault_ms;
    uint64_t trimmed_bytes;
} kira_vis_slot_t;

typedef struct {
    uint32_t         magic;
    _Atomic uint32_t seq;
    uint32_t         slot_count;
    uint32_t         _pad;
    kira_vis_slot_t  slots[KIRA_VIS_MAX_SLOTS];
} kira_vis_ledger_page_t;
_Static_assert(sizeof(kira_vis_ledger_page_t) <= 4096U, "vis ledger > 4 KiB");

typedef struct {
    uint32_t         magic;
    _Atomic uint32_t seq;
    uint32_t         phase;
    int32_t          gguf_pid;
    uint64_t         hot_va_start;
    uint64_t         hot_va_end;
    uint64_t         active_rss_kib;
    uint64_t         updated_ms;
} kira_ai_phase_page_t;
_Static_assert(sizeof(kira_ai_phase_page_t) <= 4096U, "ai phase page > 4 KiB");

int kira_vis_shm_create_sealed(const char *name, size_t size_4k, int *out_fd, void **out_map);
int kira_vis_read_vis_snapshot(const kira_vis_ledger_page_t *pg, kira_vis_slot_t *out,
                               size_t cap, size_t *out_n);
int kira_vis_read_ai_phase(const kira_ai_phase_page_t *pg, kira_ai_phase_page_t *out);
int kira_vis_parse_proc_stat_buf(const char *buf, uint64_t *out_starttime, uint64_t *out_majflt);
int kira_vis_read_proc_stat(pid_t pid, uint64_t *out_starttime, uint64_t *out_majflt);
int kira_vis_read_proc_starttime(pid_t pid, uint64_t *out_starttime);
uint64_t kira_ws_pass_eval(uint32_t psi_avg10_bp, kira_vis_state_t vis_state,
                           uint64_t rss_bytes, uint64_t ws_min_bytes,
                           uint64_t majflt_delta, uint8_t *out_pass);
int kira_vis_trim_pid_advise(int pidfd, pid_t pid, uint64_t expected_starttime,
                             uint64_t now_ms, const kira_vis_slot_t *slot,
                             kira_ai_phase_t ai_phase, uint64_t *out_bytes_advised);
int kira_visitrim_selftest(void);
int kira_visitrim_w48_selftest(void);
#endif
