#define _POSIX_C_SOURCE 200809L

#include "kira_scene_fsm.h"

/*
 * Contract: kira_scene_fsm_module
 *   requires:   non-NULL scene table/settings and valid scene_id/PID/cgroup_dir.
 *   ensures:    enforces legal UIScene FSM transitions, bounded slot/RSS math,
 *               and traversal-safe cgroup/POSIX freeze operations.
 *   terminates: bounded by KIRA_SCENE_MAX_SLOTS and fixed-size I/O buffers.
 *   effects:    updates scene table/settings and target cgroup/process state.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/*
 * Contract: is_valid_state
 *   requires:   none.
 *   ensures:    returns true iff st is a defined kira_scene_state_t enum value.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_valid_state(kira_scene_state_t st) {
    switch (st) {
    case KIRA_SCENE_UNATTACHED:
    case KIRA_SCENE_FG_ACTIVE:
    case KIRA_SCENE_FG_INACTIVE:
    case KIRA_SCENE_BACKGROUND:
    case KIRA_SCENE_SUSPENDED:
        return true;
    default:
        return false;
    }
}

/*
 * Contract: is_legal_transition
 *   requires:   none.
 *   ensures:    returns true iff cur -> next is a legal UIScene FSM transition.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_legal_transition(kira_scene_state_t cur, kira_scene_state_t next) {
    if (!is_valid_state(cur) || !is_valid_state(next) || cur == next) {
        return false;
    }

    switch (cur) {
    case KIRA_SCENE_UNATTACHED:
        return next == KIRA_SCENE_FG_INACTIVE ||
               next == KIRA_SCENE_BACKGROUND;

    case KIRA_SCENE_FG_INACTIVE:
        return next == KIRA_SCENE_FG_ACTIVE ||
               next == KIRA_SCENE_BACKGROUND ||
               next == KIRA_SCENE_UNATTACHED;

    case KIRA_SCENE_FG_ACTIVE:
        return next == KIRA_SCENE_FG_INACTIVE;

    case KIRA_SCENE_BACKGROUND:
        return next == KIRA_SCENE_FG_INACTIVE ||
               next == KIRA_SCENE_SUSPENDED ||
               next == KIRA_SCENE_UNATTACHED;

    case KIRA_SCENE_SUSPENDED:
        return next == KIRA_SCENE_BACKGROUND ||
               next == KIRA_SCENE_FG_INACTIVE ||
               next == KIRA_SCENE_UNATTACHED;

    default:
        return false;
    }
}

/*
 * Contract: find_scene_slot
 *   requires:   tbl may be NULL; tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    returns pointer to matching slot or NULL if not found/invalid.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    none (read-only)
 */
static kira_scene_entry_t *find_scene_slot(kira_scene_table_t *tbl, uint32_t scene_id) {
    if (tbl == NULL || tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return NULL;
    }
    for (uint32_t i = 0U; i < tbl->count; ++i) {
        if (tbl->slots[i].scene_id == scene_id) {
            return &tbl->slots[i];
        }
    }
    return NULL;
}

/*
 * Contract: saturating_add_u64
 *   requires:   none.
 *   ensures:    returns a + b clamped to UINT64_MAX on overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t saturating_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

/*
 * Contract: is_better_jetsam_victim
 *   requires:   cand != NULL.
 *   ensures:    returns true iff cand is strictly preferred for JetSam eviction over best.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_better_jetsam_victim(const kira_scene_entry_t *cand,
                                    const kira_scene_entry_t *best) {
    if (best == NULL) {
        return true;
    }
    if (cand->priority != best->priority) {
        return cand->priority < best->priority;
    }
    if (cand->state != best->state) {
        return cand->state == KIRA_SCENE_SUSPENDED;
    }
    if (cand->rss_kb != best->rss_kb) {
        return cand->rss_kb > best->rss_kb;
    }
    return cand->scene_id < best->scene_id;
}

/*
 * Contract: kira_scene_table_init
 *   requires:   tbl may be NULL (no-op).
 *   ensures:    zero-initializes *tbl.
 *   terminates: O(1)
 *   effects:    writes *tbl.
 */
void kira_scene_table_init(kira_scene_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_scene_register
 *   requires:   tbl != NULL, scene_id != 0, pid > 1, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    registers scene_id in KIRA_SCENE_UNATTACHED state or returns negative errno.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    updates *tbl on success.
 */
int kira_scene_register(kira_scene_table_t *tbl,
                        uint32_t scene_id,
                        int32_t pid,
                        uint8_t priority) {
    if (tbl == NULL || scene_id == 0U || pid <= 1) {
        return -EINVAL;
    }
    if (tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }
    if (find_scene_slot(tbl, scene_id) != NULL) {
        return -EEXIST;
    }
    if (tbl->count >= KIRA_SCENE_MAX_SLOTS) {
        return -ENOSPC;
    }

    kira_scene_entry_t *slot = &tbl->slots[tbl->count];
    slot->scene_id    = scene_id;
    slot->pid         = pid;
    slot->state       = KIRA_SCENE_UNATTACHED;
    slot->bg_enter_ms = 0ULL;
    slot->rss_kb      = 0ULL;
    slot->priority    = priority;
    slot->frozen      = 0U;
    tbl->count++;

    return 0;
}

/*
 * Contract: kira_scene_unregister
 *   requires:   tbl != NULL, scene_id != 0, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    removes scene_id from *tbl, compacting slots, or returns -ENOENT/-EINVAL.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    updates *tbl on success.
 */
int kira_scene_unregister(kira_scene_table_t *tbl, uint32_t scene_id) {
    if (tbl == NULL || scene_id == 0U || tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }

    for (uint32_t i = 0U; i < tbl->count; ++i) {
        if (tbl->slots[i].scene_id == scene_id) {
            uint32_t tail_count = tbl->count - 1U - i;
            if (tail_count > 0U) {
                memmove(&tbl->slots[i],
                        &tbl->slots[i + 1U],
                        (size_t)tail_count * sizeof(tbl->slots[0]));
            }
            memset(&tbl->slots[tbl->count - 1U], 0, sizeof(tbl->slots[0]));
            tbl->count--;
            return 0;
        }
    }

    return -ENOENT;
}

/*
 * Contract: kira_scene_transition
 *   requires:   tbl != NULL, scene_id != 0, valid next state, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    transitions scene_id iff legal, updating bg_enter_ms/frozen; else -EINVAL/-ENOENT.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    mutates matching slot in *tbl on success.
 */
int kira_scene_transition(kira_scene_table_t *tbl,
                          uint32_t scene_id,
                          kira_scene_state_t next,
                          uint64_t now_ms) {
    if (tbl == NULL || scene_id == 0U || !is_valid_state(next)) {
        return -EINVAL;
    }
    if (tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }

    kira_scene_entry_t *slot = find_scene_slot(tbl, scene_id);
    if (slot == NULL) {
        return -ENOENT;
    }

    if (!is_legal_transition(slot->state, next)) {
        return -EINVAL;
    }

    slot->state = next;
    switch (next) {
    case KIRA_SCENE_BACKGROUND:
        slot->bg_enter_ms = now_ms;
        slot->frozen      = 0U;
        break;
    case KIRA_SCENE_SUSPENDED:
        slot->frozen      = 1U;
        break;
    case KIRA_SCENE_FG_INACTIVE:
    case KIRA_SCENE_FG_ACTIVE:
    case KIRA_SCENE_UNATTACHED:
        slot->bg_enter_ms = 0ULL;
        slot->frozen      = 0U;
        break;
    default:
        break;
    }

    return 0;
}

/*
 * Contract: kira_scene_reap_expired_bg
 *   requires:   tbl may be NULL; if out_suspended_ids != NULL, capacity >= max_out.
 *   ensures:    suspends BACKGROUND scenes exceeding KIRA_SCENE_BG_BUDGET_MS and returns count.
 *   terminates: O(min(tbl->count, KIRA_SCENE_MAX_SLOTS))
 *   effects:    mutates expired slots in *tbl and writes up to max_out entries to out_suspended_ids.
 */
uint32_t kira_scene_reap_expired_bg(kira_scene_table_t *tbl,
                                    uint64_t now_ms,
                                    uint32_t *out_suspended_ids,
                                    uint32_t max_out) {
    if (tbl == NULL) {
        return 0U;
    }

    uint32_t limit = tbl->count <= KIRA_SCENE_MAX_SLOTS
                         ? tbl->count
                         : KIRA_SCENE_MAX_SLOTS;
    uint32_t reaped = 0U;

    for (uint32_t i = 0U; i < limit; ++i) {
        kira_scene_entry_t *slot = &tbl->slots[i];
        if (slot->state != KIRA_SCENE_BACKGROUND) {
            continue;
        }
        if (now_ms >= slot->bg_enter_ms &&
            (now_ms - slot->bg_enter_ms) > (uint64_t)KIRA_SCENE_BG_BUDGET_MS) {
            slot->state  = KIRA_SCENE_SUSPENDED;
            slot->frozen = 1U;
            if (out_suspended_ids != NULL && reaped < max_out) {
                out_suspended_ids[reaped] = slot->scene_id;
            }
            reaped++;
        }
    }

    return reaped;
}

/*
 * Contract: kira_scene_pick_jetsam_victim
 *   requires:   tbl != NULL, out_scene_id != NULL, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    if total_rss_kb > mem_limit_kb and an eligible SUSPENDED/BACKGROUND scene exists,
 *               writes its scene_id to *out_scene_id and returns 0; else -ENOENT/-EINVAL.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    writes *out_scene_id on 0.
 */
int kira_scene_pick_jetsam_victim(const kira_scene_table_t *tbl,
                                  uint64_t mem_limit_kb,
                                  uint32_t *out_scene_id) {
    if (out_scene_id != NULL) {
        *out_scene_id = 0U;
    }
    if (tbl == NULL || out_scene_id == NULL || tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }

    uint64_t total_rss_kb = 0ULL;
    for (uint32_t i = 0U; i < tbl->count; ++i) {
        if (tbl->slots[i].state != KIRA_SCENE_UNATTACHED) {
            total_rss_kb = saturating_add_u64(total_rss_kb, tbl->slots[i].rss_kb);
        }
    }

    if (total_rss_kb <= mem_limit_kb) {
        return -ENOENT;
    }

    const kira_scene_entry_t *best = NULL;
    for (uint32_t i = 0U; i < tbl->count; ++i) {
        const kira_scene_entry_t *cand = &tbl->slots[i];
        if (cand->state != KIRA_SCENE_SUSPENDED &&
            cand->state != KIRA_SCENE_BACKGROUND) {
            continue;
        }
        if (is_better_jetsam_victim(cand, best)) {
            best = cand;
        }
    }

    if (best == NULL) {
        return -ENOENT;
    }

    *out_scene_id = best->scene_id;
    return 0;
}

/*
 * Contract: kira_scene_apply_posix_freeze
 *   requires:   pid > 1, pid != getpid(), freeze in {0, 1}.
 *   ensures:    sends SIGSTOP (freeze==1) or SIGCONT (freeze==0) to pid; returns 0 or -errno.
 *   terminates: O(1) syscall.
 *   effects:    signals target process pid.
 */
int kira_scene_apply_posix_freeze(int32_t pid, int freeze) {
    if (pid <= 1 || pid == (int32_t)getpid()) {
        return -EINVAL;
    }
    if (freeze != 0 && freeze != 1) {
        return -EINVAL;
    }

    int sig = (freeze == 1) ? SIGSTOP : SIGCONT;
    if (kill((pid_t)pid, sig) != 0) {
        int err = errno;
        return (err > 0) ? -err : -EPERM;
    }

    return 0;
}

/*
 * Contract: kira_scene_settings_init
 *   requires:   settings may be NULL (no-op).
 *   ensures:    initializes *settings with scene_id and scale_factor = 1.
 *   terminates: O(1)
 *   effects:    writes *settings.
 */
void kira_scene_settings_init(kira_scene_settings_t *settings, uint32_t scene_id) {
    if (settings == NULL) {
        return;
    }
    memset(settings, 0, sizeof(*settings));
    settings->scene_id     = scene_id;
    settings->scale_factor = 1U;
}

/*
 * Contract: kira_scene_settings_bump
 *   requires:   settings != NULL, settings->scene_id != 0.
 *   ensures:    increments settings_seq or returns -EOVERFLOW/-EINVAL.
 *   terminates: O(1)
 *   effects:    mutates settings->settings_seq.
 */
int kira_scene_settings_bump(kira_scene_settings_t *settings) {
    if (settings == NULL || settings->scene_id == 0U) {
        return -EINVAL;
    }
    if (settings->settings_seq == UINT64_MAX) {
        return -EOVERFLOW;
    }
    settings->settings_seq++;
    return 0;
}

/*
 * Contract: kira_scene_catransaction_commit
 *   requires:   settings != NULL, settings->scene_id != 0.
 *   ensures:    advances committed_seq to seq iff committed_seq <= seq <= settings_seq.
 *   terminates: O(1)
 *   effects:    mutates settings->committed_seq.
 */
int kira_scene_catransaction_commit(kira_scene_settings_t *settings, uint64_t seq) {
    if (settings == NULL || settings->scene_id == 0U) {
        return -EINVAL;
    }
    if (seq < settings->committed_seq || seq > settings->settings_seq) {
        return -EINVAL;
    }
    settings->committed_seq = seq;
    return 0;
}

/*
 * Contract: kira_scene_commit_barrier
 *   requires:   settings != NULL, settings->scene_id != 0.
 *   ensures:    returns 0 iff committed_seq == settings_seq; -EBUSY if pending; -EINVAL if invalid.
 *   terminates: O(1)
 *   effects:    none (read-only)
 */
int kira_scene_commit_barrier(const kira_scene_settings_t *settings) {
    if (settings == NULL || settings->scene_id == 0U) {
        return -EINVAL;
    }
    if (settings->committed_seq > settings->settings_seq) {
        return -EINVAL;
    }
    if (settings->settings_seq > settings->committed_seq) {
        return -EBUSY;
    }
    return 0;
}

/*
 * Contract: kira_scene_sample_proc_rss_kb
 *   requires:   pid > 0, out_rss_kb != NULL.
 *   ensures:    reads /proc/<pid>/statm with O_NOFOLLOW and writes overflow-checked RSS KiB to *out_rss_kb.
 *   terminates: bounded I/O (< 128 B read).
 *   effects:    opens/reads/closes /proc/<pid>/statm; writes *out_rss_kb.
 */
int kira_scene_sample_proc_rss_kb(int32_t pid, uint64_t *out_rss_kb) {
    if (pid <= 0 || out_rss_kb == NULL) {
        return -EINVAL;
    }
    *out_rss_kb = 0ULL;

    char path[64];
    int path_len = snprintf(path, sizeof(path), "/proc/%d/statm", (int)pid);
    if (path_len <= 0 || (size_t)path_len >= sizeof(path)) {
        return -EINVAL;
    }

    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -ENOENT;
    }

    char buf[128];
    size_t total = 0U;
    while (total < sizeof(buf) - 1U) {
        ssize_t n = read(fd, buf + total, (sizeof(buf) - 1U) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            (void)close(fd);
            return (err > 0) ? -err : -EIO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);
    buf[total] = '\0';

    /* /proc/<pid>/statm format: "<size_pages> <resident_pages> ..." */
    if (buf[0] < '0' || buf[0] > '9') {
        return -EPROTO;
    }
    char *end1 = NULL;
    errno = 0;
    (void)strtoull(buf, &end1, 10);
    if (errno != 0 || end1 == buf || (*end1 != ' ' && *end1 != '\t')) {
        return -EPROTO;
    }
    const char *p2 = end1;
    while (*p2 == ' ' || *p2 == '\t') {
        p2++;
    }
    if (*p2 < '0' || *p2 > '9') {
        return -EPROTO;
    }

    char *end2 = NULL;
    errno = 0;
    unsigned long long resident_pages = strtoull(p2, &end2, 10);
    if (errno != 0 || end2 == p2) {
        return -EPROTO;
    }

    long page_sz = sysconf(_SC_PAGESIZE);
    if (page_sz <= 0) {
        page_sz = 4096L;
    }

    uint64_t pages = (uint64_t)resident_pages;
    uint64_t psize = (uint64_t)page_sz;
    if (pages > UINT64_MAX / psize) {
        return -EOVERFLOW;
    }

    *out_rss_kb = (pages * psize) / 1024ULL;
    return 0;
}

/*
 * Contract: kira_scene_refresh_rss
 *   requires:   tbl != NULL, scene_id != 0, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    samples RSS for scene_id and updates slot->rss_kb on 0; else -EINVAL/-ENOENT/-errno.
 *   terminates: O(tbl->count) + bounded /proc read.
 *   effects:    mutates slot->rss_kb on success.
 */
int kira_scene_refresh_rss(kira_scene_table_t *tbl, uint32_t scene_id) {
    if (tbl == NULL || scene_id == 0U || tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }

    kira_scene_entry_t *slot = find_scene_slot(tbl, scene_id);
    if (slot == NULL) {
        return -ENOENT;
    }

    uint64_t rss_kb = 0ULL;
    int rc = kira_scene_sample_proc_rss_kb(slot->pid, &rss_kb);
    if (rc != 0) {
        return rc;
    }

    slot->rss_kb = rss_kb;
    return 0;
}

/*
 * Contract: is_valid_cgroup_dir
 *   requires:   none.
 *   ensures:    returns true iff cgroup_dir is non-empty, free of '..', '\\', and control bytes.
 *   terminates: O(min(strlen(cgroup_dir), 256))
 *   effects:    none (pure)
 */
static bool is_valid_cgroup_dir(const char *cgroup_dir) {
    if (cgroup_dir == NULL || cgroup_dir[0] == '\0') {
        return false;
    }
    if (strstr(cgroup_dir, "..") != NULL) {
        return false;
    }
    for (size_t i = 0U; i < 256U && cgroup_dir[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)cgroup_dir[i];
        if (c < 0x20U || c == 0x7FU || c == (unsigned char)'\\') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_scene_apply_cgroup_freeze
 *   requires:   cgroup_dir valid (no '..', '\\', or control chars), freeze in {0, 1}.
 *   ensures:    opens cgroup_dir and cgroup.freeze with O_NOFOLLOW and writes "1\n" or "0\n".
 *   terminates: bounded I/O (2 bytes write).
 *   effects:    writes <cgroup_dir>/cgroup.freeze.
 */
int kira_scene_apply_cgroup_freeze(const char *cgroup_dir, int freeze) {
    if (!is_valid_cgroup_dir(cgroup_dir)) {
        return -EINVAL;
    }
    if (freeze != 0 && freeze != 1) {
        return -EINVAL;
    }
    size_t dir_len = strnlen(cgroup_dir, 256U);
    if (dir_len > 256U - sizeof("/cgroup.freeze")) {
        return -ENAMETOOLONG;
    }

    int dir_fd = open(cgroup_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (dir_fd < 0) {
        int err = errno;
        return (err > 0) ? -err : -EACCES;
    }

    int fd = openat(dir_fd, "cgroup.freeze", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    int open_err = errno;
    (void)close(dir_fd);
    if (fd < 0) {
        return (open_err > 0) ? -open_err : -EACCES;
    }

    const char *val = (freeze == 1) ? "1\n" : "0\n";
    size_t remaining = 2U;
    size_t offset = 0U;
    while (remaining > 0U) {
        ssize_t n = write(fd, val + offset, remaining);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            (void)close(fd);
            return (err > 0) ? -err : -EIO;
        }
        offset += (size_t)n;
        remaining -= (size_t)n;
    }

    if (close(fd) != 0) {
        int err = errno;
        return (err > 0) ? -err : -EIO;
    }
    return 0;
}

/*
 * Contract: kira_scene_reap_and_freeze
 *   requires:   tbl != NULL, tbl->count <= KIRA_SCENE_MAX_SLOTS.
 *   ensures:    reaps expired BACKGROUND scenes to SUSPENDED and freezes via cgroup or SIGSTOP.
 *   terminates: O(tbl->count) bounded by KIRA_SCENE_MAX_SLOTS.
 *   effects:    mutates *tbl, out_frozen_ids, *out_frozen_count, and target cgroup/processes.
 */
int kira_scene_reap_and_freeze(kira_scene_table_t *tbl,
                               uint64_t now_ms,
                               const char *cgroup_dir,
                               uint32_t *out_frozen_ids,
                               uint32_t max_out,
                               uint32_t *out_frozen_count) {
    if (out_frozen_count != NULL) {
        *out_frozen_count = 0U;
    }
    if (tbl == NULL || tbl->count > KIRA_SCENE_MAX_SLOTS) {
        return -EINVAL;
    }

    uint32_t frozen_count = 0U;
    int first_err = 0;
    bool cgroup_applied = false;

    for (uint32_t i = 0U; i < tbl->count; ++i) {
        kira_scene_entry_t *slot = &tbl->slots[i];
        if (slot->state != KIRA_SCENE_BACKGROUND) {
            continue;
        }
        if (now_ms < slot->bg_enter_ms ||
            (now_ms - slot->bg_enter_ms) <= (uint64_t)KIRA_SCENE_BG_BUDGET_MS) {
            continue;
        }

        slot->state  = KIRA_SCENE_SUSPENDED;
        slot->frozen = 1U;

        if (out_frozen_ids != NULL && frozen_count < max_out) {
            out_frozen_ids[frozen_count] = slot->scene_id;
        }
        frozen_count++;

        int rc = -ENOENT;
        if (cgroup_dir != NULL && cgroup_dir[0] != '\0') {
            if (cgroup_applied) {
                rc = 0;
            } else {
                rc = kira_scene_apply_cgroup_freeze(cgroup_dir, 1);
                if (rc == 0) {
                    cgroup_applied = true;
                }
            }
        }

        if (rc != 0) {
            rc = kira_scene_apply_posix_freeze(slot->pid, 1);
            if (rc == -ESRCH) {
                /* Process already exited; cannot hold ClassA FDs. */
                rc = 0;
            }
        }

        if (rc != 0 && first_err == 0) {
            first_err = rc;
        }
    }

    if (out_frozen_count != NULL) {
        *out_frozen_count = frozen_count;
    }

    return first_err;
}

/*
 * Contract: waitpid_retry
 *   requires:   pid > 0.
 *   ensures:    retries waitpid on EINTR; returns 0 iff rc == pid.
 *   terminates: until child state change.
 *   effects:    reaps/waits on child pid; writes *status if non-NULL.
 */
static int waitpid_retry(pid_t pid, int *status, int options) {
    pid_t rc;
    do {
        rc = waitpid(pid, status, options);
    } while (rc < 0 && errno == EINTR);
    return (rc == pid) ? 0 : -1;
}

/*
 * Contract: kira_scene_fsm_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff FSM transitions, bg reap, JetSam, SIGSTOP/SIGCONT,
 *               CATransaction barrier, /proc RSS, and cgroup.freeze tests pass.
 *   terminates: bounded (forked test children are SIGKILLed and reaped).
 *   effects:    forks temporary test children and creates/removes temporary /tmp cgroup dir.
 */
int kira_scene_fsm_selftest(void) {
    kira_scene_table_t tbl;
    kira_scene_table_init(&tbl);

    /* 1. Register scenes and verify legal/illegal UIScene transitions */
    if (kira_scene_register(&tbl, 100U, 2001, 10U) != 0 ||
        kira_scene_register(&tbl, 200U, 2002, 2U) != 0 ||
        kira_scene_register(&tbl, 300U, 2003, 2U) != 0) {
        return -1;
    }

    /* Illegal jump UNATTACHED -> FG_ACTIVE must fail */
    if (kira_scene_transition(&tbl, 100U, KIRA_SCENE_FG_ACTIVE, 1000ULL) != -EINVAL) {
        return -2;
    }

    /* Scene 100: UNATTACHED -> FG_INACTIVE -> FG_ACTIVE */
    if (kira_scene_transition(&tbl, 100U, KIRA_SCENE_FG_INACTIVE, 1000ULL) != 0 ||
        kira_scene_transition(&tbl, 100U, KIRA_SCENE_FG_ACTIVE, 1100ULL) != 0) {
        return -3;
    }

    /* Illegal jump FG_ACTIVE -> SUSPENDED must fail */
    if (kira_scene_transition(&tbl, 100U, KIRA_SCENE_SUSPENDED, 1200ULL) != -EINVAL) {
        return -4;
    }

    /* Scene 200 & 300 enter BACKGROUND */
    if (kira_scene_transition(&tbl, 200U, KIRA_SCENE_BACKGROUND, 2000ULL) != 0 ||
        kira_scene_transition(&tbl, 300U, KIRA_SCENE_BACKGROUND, 5000ULL) != 0) {
        return -5;
    }

    /* 2. Background 30s expiration reap */
    uint32_t suspended_ids[4] = {0U, 0U, 0U, 0U};
    if (kira_scene_reap_expired_bg(&tbl, 32000ULL, suspended_ids, 4U) != 0U) {
        return -6;
    }
    if (kira_scene_reap_expired_bg(&tbl, 32001ULL, suspended_ids, 4U) != 1U ||
        suspended_ids[0] != 200U ||
        tbl.slots[1].state != KIRA_SCENE_SUSPENDED ||
        tbl.slots[1].frozen != 1U) {
        return -7;
    }

    /* 3. JetSam eviction: FG_ACTIVE protected; SUSPENDED preferred over BACKGROUND */
    tbl.slots[0].rss_kb = 512000ULL; /* scene 100: FG_ACTIVE, huge RSS */
    tbl.slots[1].rss_kb = 64000ULL;  /* scene 200: SUSPENDED, priority 2 */
    tbl.slots[2].rss_kb = 128000ULL; /* scene 300: BACKGROUND, priority 2 */

    uint32_t victim_id = 0U;
    if (kira_scene_pick_jetsam_victim(&tbl, 1000000ULL, &victim_id) != -ENOENT) {
        return -8;
    }
    if (kira_scene_pick_jetsam_victim(&tbl, 256000ULL, &victim_id) != 0 ||
        victim_id != 200U) {
        return -9;
    }

    /* 4. PID <= 1 refusal */
    if (kira_scene_apply_posix_freeze(-1, 1) != -EINVAL ||
        kira_scene_apply_posix_freeze(0, 1) != -EINVAL ||
        kira_scene_apply_posix_freeze(1, 1) != -EINVAL ||
        kira_scene_apply_posix_freeze(1, 0) != -EINVAL) {
        return -10;
    }

    /* 5. Live fork() -> SIGSTOP -> waitpid(WUNTRACED) -> SIGCONT -> SIGKILL + waitpid */
    pid_t child = fork();
    if (child < 0) {
        return -11;
    }
    if (child == 0) {
        for (;;) {
            (void)pause();
        }
        _exit(0);
    }

    int status = 0;
    if (kira_scene_apply_posix_freeze((int32_t)child, 1) != 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid_retry(child, &status, 0);
        return -12;
    }

    if (waitpid_retry(child, &status, WUNTRACED) != 0 ||
        !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGSTOP) {
        (void)kill(child, SIGKILL);
        (void)waitpid_retry(child, &status, 0);
        return -13;
    }

    if (kira_scene_apply_posix_freeze((int32_t)child, 0) != 0) {
        (void)kill(child, SIGKILL);
        (void)waitpid_retry(child, &status, 0);
        return -14;
    }

    if (kill(child, SIGKILL) != 0) {
        (void)waitpid_retry(child, &status, 0);
        return -15;
    }

    if (waitpid_retry(child, &status, 0) != 0 ||
        !WIFSIGNALED(status) ||
        WTERMSIG(status) != SIGKILL) {
        return -16;
    }

    /* 6. kira_scene_unregister() fixes 16-slot leak */
    kira_scene_table_t reuse_tbl;
    kira_scene_table_init(&reuse_tbl);
    for (uint32_t i = 0U; i < KIRA_SCENE_MAX_SLOTS; ++i) {
        if (kira_scene_register(&reuse_tbl, 1000U + i, (int32_t)(3000U + i), 1U) != 0) {
            return -17;
        }
    }
    if (kira_scene_register(&reuse_tbl, 9999U, 3999, 1U) != -ENOSPC ||
        kira_scene_unregister(&reuse_tbl, 1005U) != 0 ||
        kira_scene_unregister(&reuse_tbl, 1005U) != -ENOENT ||
        kira_scene_unregister(NULL, 1000U) != -EINVAL ||
        kira_scene_unregister(&reuse_tbl, 0U) != -EINVAL ||
        reuse_tbl.count != KIRA_SCENE_MAX_SLOTS - 1U ||
        kira_scene_register(&reuse_tbl, 9999U, 3999, 1U) != 0) {
        return -18;
    }

    /* 7. CATransaction commit barrier (settings_seq > committed_seq -> -EBUSY) */
    kira_scene_settings_t settings;
    kira_scene_settings_init(&settings, 100U);
    if (kira_scene_commit_barrier(&settings) != 0 ||
        kira_scene_settings_bump(&settings) != 0 ||
        kira_scene_commit_barrier(&settings) != -EBUSY ||
        kira_scene_catransaction_commit(&settings, 2ULL) != -EINVAL ||
        kira_scene_catransaction_commit(&settings, 1ULL) != 0 ||
        kira_scene_commit_barrier(&settings) != 0) {
        return -19;
    }

    /* 8. /proc/<pid>/statm RSS sampling */
    uint64_t self_rss_kb = 0ULL;
    if (kira_scene_sample_proc_rss_kb(0, &self_rss_kb) != -EINVAL ||
        kira_scene_sample_proc_rss_kb(1, NULL) != -EINVAL ||
        kira_scene_sample_proc_rss_kb((int32_t)getpid(), &self_rss_kb) != 0 ||
        self_rss_kb == 0ULL) {
        return -20;
    }

    /* 9. cgroup.freeze enforcement helper */
    if (kira_scene_apply_cgroup_freeze(NULL, 1) != -EINVAL ||
        kira_scene_apply_cgroup_freeze("", 1) != -EINVAL ||
        kira_scene_apply_cgroup_freeze("/tmp", 2) != -EINVAL) {
        return -21;
    }

    char cg_dir[64];
    (void)snprintf(cg_dir, sizeof(cg_dir), "/tmp/kira_cg_test_%d", (int)getpid());
    if (mkdir(cg_dir, 0700) == 0) {
        char cg_file[96];
        (void)snprintf(cg_file, sizeof(cg_file), "%s/cgroup.freeze", cg_dir);
        int cg_fd = open(cg_file, O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (cg_fd >= 0) {
            (void)close(cg_fd);
            int cg_rc1 = kira_scene_apply_cgroup_freeze(cg_dir, 1);
            int cg_rc0 = kira_scene_apply_cgroup_freeze(cg_dir, 0);
            (void)unlink(cg_file);
            (void)rmdir(cg_dir);
            if (cg_rc1 != 0 || cg_rc0 != 0) {
                return -22;
            }
        } else {
            (void)rmdir(cg_dir);
        }
    }

    /* 10. kira_scene_reap_and_freeze() on live forked background scene */
    pid_t bg_child = fork();
    if (bg_child < 0) {
        return -23;
    }
    if (bg_child == 0) {
        for (;;) {
            (void)pause();
        }
        _exit(0);
    }

    kira_scene_table_t rf_tbl;
    kira_scene_table_init(&rf_tbl);
    if (kira_scene_register(&rf_tbl, 777U, (int32_t)bg_child, 1U) != 0 ||
        kira_scene_transition(&rf_tbl, 777U, KIRA_SCENE_BACKGROUND, 1000ULL) != 0) {
        (void)kill(bg_child, SIGKILL);
        (void)waitpid_retry(bg_child, &status, 0);
        return -24;
    }

    uint32_t frozen_ids[2] = {0U, 0U};
    uint32_t frozen_cnt = 0U;
    if (kira_scene_reap_and_freeze(&rf_tbl, 32000ULL, NULL, frozen_ids, 2U, &frozen_cnt) != 0 ||
        frozen_cnt != 1U ||
        frozen_ids[0] != 777U ||
        rf_tbl.slots[0].state != KIRA_SCENE_SUSPENDED ||
        rf_tbl.slots[0].frozen != 1U) {
        (void)kill(bg_child, SIGKILL);
        (void)waitpid_retry(bg_child, &status, 0);
        return -25;
    }

    if (waitpid_retry(bg_child, &status, WUNTRACED) != 0 ||
        !WIFSTOPPED(status) ||
        WSTOPSIG(status) != SIGSTOP) {
        (void)kill(bg_child, SIGKILL);
        (void)waitpid_retry(bg_child, &status, 0);
        return -26;
    }

    (void)kill(bg_child, SIGKILL);
    (void)waitpid_retry(bg_child, &status, 0);

    return 0;
}
