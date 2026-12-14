#ifndef KIRA_SCENE_FSM_H
#define KIRA_SCENE_FSM_H

#include <stdint.h>

/*
 * KiraOS Clean-Room iOS/iPadOS UIScene Lifecycle FSM
 *
 * Clean-room iOS/iPadOS UIScene Lifecycle FSM, 30s Background Budget Reaper,
 * JetSam Foreground-Safe Eviction Selector, CATransaction Commit Barrier,
 * /proc/<pid>/statm RSS Sampler, cgroup.freeze & POSIX SIGSTOP/SIGCONT Gate.
 *
 * Pure ISO C11, zero heap allocations, 0 B static .bss, caller-owned state.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum number of tracked scenes per caller-owned scene table */
#define KIRA_SCENE_MAX_SLOTS    16U

/* Background execution time budget before suspension (30 seconds) */
#define KIRA_SCENE_BG_BUDGET_MS 30000U

/* Clean-room iOS/iPadOS UIScene activation & suspension states */
typedef enum {
    KIRA_SCENE_UNATTACHED  = 0,
    KIRA_SCENE_FG_ACTIVE   = 1,
    KIRA_SCENE_FG_INACTIVE = 2,
    KIRA_SCENE_BACKGROUND  = 3,
    KIRA_SCENE_SUSPENDED   = 4
} kira_scene_state_t;

/* Per-scene lifecycle and resource accounting record */
typedef struct {
    uint32_t           scene_id;
    int32_t            pid;
    kira_scene_state_t state;
    uint64_t           bg_enter_ms;
    uint64_t           rss_kb;
    uint8_t            priority;
    uint8_t            frozen;
} kira_scene_entry_t;

/* Caller-owned fixed-capacity scene lifecycle table (0 B static .bss) */
typedef struct {
    kira_scene_entry_t slots[KIRA_SCENE_MAX_SLOTS];
    uint32_t           count;
} kira_scene_table_t;

/* Scene geometry/presentation settings with CATransaction commit barrier */
typedef struct {
    uint32_t scene_id;
    uint32_t width_px;
    uint32_t height_px;
    uint32_t scale_factor;
    uint32_t safe_top_px;
    uint32_t safe_bottom_px;
    uint64_t settings_seq;
    uint64_t committed_seq;
    uint8_t  foreground;
    uint8_t  occluded;
    uint8_t  reserved[6];
} kira_scene_settings_t;

/*
 * Contract: kira_scene_table_init
 *   requires:   tbl != NULL (no-op if NULL).
 *   ensures:    zero-initializes *tbl.
 *   terminates: O(1)
 *   effects:    writes *tbl.
 */
void kira_scene_table_init(kira_scene_table_t *tbl);

/*
 * Contract: kira_scene_register
 *   requires:   tbl != NULL, scene_id != 0, pid > 1.
 *   ensures:    adds scene in KIRA_SCENE_UNATTACHED or returns -EINVAL/-EEXIST/-ENOSPC.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    mutates *tbl.
 */
int kira_scene_register(kira_scene_table_t *tbl,
                        uint32_t scene_id,
                        int32_t pid,
                        uint8_t priority);

/*
 * Contract: kira_scene_unregister
 *   requires:   tbl != NULL, scene_id != 0.
 *   ensures:    removes scene_id, compacts slots, and zeroes vacated tail slot.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    mutates *tbl.
 */
int kira_scene_unregister(kira_scene_table_t *tbl, uint32_t scene_id);

/*
 * Contract: kira_scene_transition
 *   requires:   tbl != NULL, scene_id != 0.
 *   ensures:    validates UIScene FSM transition, updates bg_enter_ms and frozen state.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    mutates matching slot in *tbl.
 */
int kira_scene_transition(kira_scene_table_t *tbl,
                          uint32_t scene_id,
                          kira_scene_state_t next,
                          uint64_t now_ms);

/*
 * Contract: kira_scene_reap_expired_bg
 *   requires:   tbl != NULL.
 *   ensures:    transitions expired BACKGROUND scenes (> 30000 ms) to SUSPENDED with frozen=1.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    mutates *tbl and writes up to max_out IDs to out_suspended_ids.
 */
uint32_t kira_scene_reap_expired_bg(kira_scene_table_t *tbl,
                                    uint64_t now_ms,
                                    uint32_t *out_suspended_ids,
                                    uint32_t max_out);

/*
 * Contract: kira_scene_pick_jetsam_victim
 *   requires:   tbl != NULL, out_scene_id != NULL.
 *   ensures:    never selects FG_ACTIVE/FG_INACTIVE/UNATTACHED; picks lowest-priority BG/SUSPENDED victim.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    writes *out_scene_id on 0.
 */
int kira_scene_pick_jetsam_victim(const kira_scene_table_t *tbl,
                                  uint64_t mem_limit_kb,
                                  uint32_t *out_scene_id);

/*
 * Contract: kira_scene_apply_posix_freeze
 *   requires:   pid > 1, freeze in {0, 1}.
 *   ensures:    sends SIGSTOP/SIGCONT to pid; refuses pid <= 1 with -EINVAL.
 *   terminates: O(1)
 *   effects:    sends POSIX signal to pid.
 */
int kira_scene_apply_posix_freeze(int32_t pid, int freeze);

/*
 * Contract: kira_scene_settings_init
 *   requires:   settings != NULL (no-op if NULL).
 *   ensures:    zero-initializes *settings with scene_id and scale_factor = 1.
 *   terminates: O(1)
 *   effects:    writes *settings.
 */
void kira_scene_settings_init(kira_scene_settings_t *settings, uint32_t scene_id);

/*
 * Contract: kira_scene_settings_bump
 *   requires:   settings != NULL, settings->settings_seq < UINT64_MAX.
 *   ensures:    increments settings_seq or returns -EOVERFLOW.
 *   terminates: O(1)
 *   effects:    mutates *settings.
 */
int kira_scene_settings_bump(kira_scene_settings_t *settings);

/*
 * Contract: kira_scene_catransaction_commit
 *   requires:   settings != NULL, committed_seq <= seq <= settings_seq.
 *   ensures:    advances settings->committed_seq to seq.
 *   terminates: O(1)
 *   effects:    mutates *settings.
 */
int kira_scene_catransaction_commit(kira_scene_settings_t *settings, uint64_t seq);

/*
 * Contract: kira_scene_commit_barrier
 *   requires:   settings != NULL.
 *   ensures:    returns 0 iff settings_seq == committed_seq, -EBUSY if behind, -EINVAL if corrupt.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_scene_commit_barrier(const kira_scene_settings_t *settings);

/*
 * Contract: kira_scene_sample_proc_rss_kb
 *   requires:   pid > 0, out_rss_kb != NULL.
 *   ensures:    parses /proc/<pid>/statm without overflow and writes RSS in KiB.
 *   terminates: O(1)
 *   effects:    opens/reads/closes /proc/<pid>/statm; writes *out_rss_kb.
 */
int kira_scene_sample_proc_rss_kb(int32_t pid, uint64_t *out_rss_kb);

/*
 * Contract: kira_scene_refresh_rss
 *   requires:   tbl != NULL, scene_id != 0.
 *   ensures:    updates matching slot's rss_kb from /proc/<pid>/statm.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    reads /proc/<pid>/statm; mutates matching slot in *tbl.
 */
int kira_scene_refresh_rss(kira_scene_table_t *tbl, uint32_t scene_id);

/*
 * Contract: kira_scene_apply_cgroup_freeze
 *   requires:   cgroup_dir != NULL (no '..' traversal or control chars), freeze in {0, 1}.
 *   ensures:    opens cgroup_dir and cgroup.freeze with O_NOFOLLOW and writes "1\n" or "0\n".
 *   terminates: O(1)
 *   effects:    writes <cgroup_dir>/cgroup.freeze.
 */
int kira_scene_apply_cgroup_freeze(const char *cgroup_dir, int freeze);

/*
 * Contract: kira_scene_reap_and_freeze
 *   requires:   tbl != NULL.
 *   ensures:    reaps expired BACKGROUND scenes and freezes via cgroup.freeze or SIGSTOP.
 *   terminates: O(KIRA_SCENE_MAX_SLOTS)
 *   effects:    mutates *tbl, freezes processes, writes out_frozen_ids and *out_frozen_count.
 */
int kira_scene_reap_and_freeze(kira_scene_table_t *tbl,
                               uint64_t now_ms,
                               const char *cgroup_dir,
                               uint32_t *out_frozen_ids,
                               uint32_t max_out,
                               uint32_t *out_frozen_count);

/*
 * Contract: kira_scene_fsm_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all FSM, JetSam, SIGSTOP/SIGCONT, RSS, and cgroup freeze checks pass.
 *   terminates: O(1)
 *   effects:    forks temporary child process and creates/removes temp cgroup file in /tmp.
 */
int kira_scene_fsm_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCENE_FSM_H */
