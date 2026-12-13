#define _GNU_SOURCE
#include "kira_visitrim.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef MADV_COLD
#define MADV_COLD 20
#endif
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif
#ifndef __NR_process_madvise
#define __NR_process_madvise 440
#endif

int kira_vis_shm_create_sealed(const char *name, size_t size_4k, int *out_fd, void **out_map) {
    if (!name || !*name || size_4k == 0U || (size_4k & 4095U) != 0U || !out_fd || !out_map)
        return -EINVAL;
    int fd = memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return -errno;
    if (ftruncate(fd, (off_t)size_4k) < 0 ||
        fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    void *map = mmap(NULL, size_4k, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        int err = errno;
        close(fd);
        return -err;
    }
    *out_fd = fd;
    *out_map = map;
    return 0;
}

int kira_vis_read_vis_snapshot(const kira_vis_ledger_page_t *pg, kira_vis_slot_t *out,
                               size_t cap, size_t *out_n) {
    if (!pg || !out || !out_n) return -EINVAL;
    for (uint32_t i = 0; i < KIRA_VIS_SEQLOCK_RETRIES; i++) {
        uint32_t s1 = atomic_load_explicit(&pg->seq, memory_order_acquire);
        if ((s1 & 1U) != 0U) continue;
        if (pg->magic != KIRA_VIS_SHM_MAGIC) return -EINVAL;
        uint32_t n = pg->slot_count;
        if (n > KIRA_VIS_MAX_SLOTS) n = KIRA_VIS_MAX_SLOTS;
        if ((size_t)n > cap) n = (uint32_t)cap;
        if (n > 0U) memcpy(out, pg->slots, (size_t)n * sizeof(kira_vis_slot_t));
        atomic_thread_fence(memory_order_acquire);
        if (atomic_load_explicit(&pg->seq, memory_order_acquire) == s1) {
            *out_n = (size_t)n;
            return 0;
        }
    }
    *out_n = 0U;
    return -EAGAIN;
}

int kira_vis_read_ai_phase(const kira_ai_phase_page_t *pg, kira_ai_phase_page_t *out) {
    if (!pg || !out) return -EINVAL;
    for (uint32_t i = 0; i < KIRA_VIS_SEQLOCK_RETRIES; i++) {
        uint32_t s1 = atomic_load_explicit(&pg->seq, memory_order_acquire);
        if ((s1 & 1U) != 0U) continue;
        if (pg->magic != KIRA_VIS_SHM_MAGIC) return -EINVAL;
        kira_ai_phase_page_t tmp;
        tmp.magic = pg->magic;
        atomic_init(&tmp.seq, s1);
        tmp.phase = pg->phase;
        tmp.gguf_pid = pg->gguf_pid;
        tmp.hot_va_start = pg->hot_va_start;
        tmp.hot_va_end = pg->hot_va_end;
        tmp.active_rss_kib = pg->active_rss_kib;
        tmp.updated_ms = pg->updated_ms;
        atomic_thread_fence(memory_order_acquire);
        if (atomic_load_explicit(&pg->seq, memory_order_acquire) == s1) {
            memcpy(out, &tmp, sizeof(tmp));
            return 0;
        }
    }
    return -EAGAIN;
}

int kira_vis_parse_proc_stat_buf(const char *buf, uint64_t *out_starttime, uint64_t *out_majflt) {
    if (!buf || (!out_starttime && !out_majflt)) return -EINVAL;
    const char *p = strrchr(buf, ')');
    if (!p || p[1] != ' ') return -EINVAL;
    p += 2;
    uint64_t majflt = 0U, starttime = 0U;
    for (int field = 3; field <= 22; field++) {
        if ((field == 12 && out_majflt) || (field == 22 && out_starttime)) {
            if (*p < '0' || *p > '9') return -EINVAL;
            char *end = NULL;
            errno = 0;
            unsigned long long val = strtoull(p, &end, 10);
            if (errno != 0 || end == p || (*end != ' ' && *end != '\n' && *end != '\0'))
                return -EINVAL;
            if (field == 12) majflt = (uint64_t)val;
            else starttime = (uint64_t)val;
            p = end;
            if (field == 22 || (field == 12 && !out_starttime)) break;
        } else {
            while (*p && *p != ' ') p++;
        }
        if (*p != ' ') return -EINVAL;
        p++;
    }
    if (out_majflt) *out_majflt = majflt;
    if (out_starttime) *out_starttime = starttime;
    return 0;
}

int kira_vis_read_proc_stat(pid_t pid, uint64_t *out_starttime, uint64_t *out_majflt) {
    if (pid <= 0 || (!out_starttime && !out_majflt)) return -EINVAL;
    char path[64], buf[1024];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -errno;
    ssize_t n = read(fd, buf, sizeof(buf) - 1U);
    int rerr = errno;
    close(fd);
    if (n <= 0) return n < 0 ? -rerr : -EIO;
    buf[n] = '\0';
    return kira_vis_parse_proc_stat_buf(buf, out_starttime, out_majflt);
}

int kira_vis_read_proc_starttime(pid_t pid, uint64_t *out_starttime) {
    if (!out_starttime) return -EINVAL;
    return kira_vis_read_proc_stat(pid, out_starttime, NULL);
}

uint64_t kira_ws_pass_eval(uint32_t psi_avg10_bp, kira_vis_state_t vis_state,
                           uint64_t rss_bytes, uint64_t ws_min_bytes,
                           uint64_t majflt_delta, uint8_t *out_pass) {
    if (out_pass) *out_pass = 0U;
    if (vis_state == KIRA_VIS_FOCUSED || rss_bytes <= ws_min_bytes) return 0U;
    if (majflt_delta >= KIRA_WS_MAJFLT_SKIP_THR) return 0U;
    uint8_t pass = 0U;
    if (psi_avg10_bp >= KIRA_WS_PSI_PASS4_BP) pass = 4U;
    else if (psi_avg10_bp >= KIRA_WS_PSI_PASS3_BP) pass = 3U;
    else if (psi_avg10_bp >= KIRA_WS_PSI_PASS2_BP) pass = 2U;
    else if (psi_avg10_bp >= KIRA_WS_PSI_PASS1_BP) pass = 1U;
    else return 0U;
    unsigned shift = (unsigned)(5U - pass); /* pass 1..4 -> shift 4..1 */
    if (vis_state == KIRA_VIS_MINIMIZED && shift > 1U) shift--;
    if (majflt_delta >= KIRA_WS_MAJFLT_HALF_THR) shift++;
    if (out_pass) *out_pass = pass;
    return (rss_bytes - ws_min_bytes) >> shift;
}

static size_t collect_anon_iovs(pid_t pid, struct iovec *iovs, size_t cap) {
    char path[64], rbuf[4096], line[256];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0U;
    size_t cnt = 0U, llen = 0U;
    ssize_t nr;
    while (cnt < cap && (nr = read(fd, rbuf, sizeof(rbuf))) > 0) {
        for (ssize_t i = 0; i < nr && cnt < cap; i++) {
            char c = rbuf[i];
            if (c != '\n') {
                if (llen + 1U < sizeof(line)) line[llen++] = c;
                continue;
            }
            line[llen] = '\0';
            llen = 0U;
            char *e1 = NULL, *e2 = NULL;
            unsigned long long s = strtoull(line, &e1, 16);
            if (!e1 || *e1 != '-') continue;
            unsigned long long e = strtoull(e1 + 1, &e2, 16);
            if (!e2 || *e2 != ' ' || e <= s) continue;
            const char *perm = e2 + 1;
            if (strncmp(perm, "rw-p ", 5) != 0) continue;
            const char *path_col = strchr(perm + 5, '/');
            if (path_col || strstr(perm + 5, "[stack") || strstr(perm + 5, "[vdso") ||
                strstr(perm + 5, "[vvar") || strstr(perm + 5, "[vsyscall"))
                continue;
            iovs[cnt].iov_base = (void *)(uintptr_t)s;
            iovs[cnt].iov_len = (size_t)(e - s);
            cnt++;
        }
    }
    close(fd);
    return cnt;
}

int kira_vis_trim_pid_advise(int pidfd, pid_t pid, uint64_t expected_starttime,
                             uint64_t now_ms, const kira_vis_slot_t *slot,
                             kira_ai_phase_t ai_phase, uint64_t *out_bytes_advised) {
    if (!slot || pid <= 0) return -EINVAL;
    if (out_bytes_advised) *out_bytes_advised = 0U;
    if (slot->vis_state == KIRA_VIS_FOCUSED) return 0;
    if (slot->last_refault_ms != 0U &&
        (now_ms < slot->last_refault_ms ||
         (now_ms - slot->last_refault_ms) < KIRA_VIS_REFAULT_HYST_MS))
        return 0;
    if (slot->last_trim_ms != 0U &&
        (now_ms < slot->last_trim_ms ||
         (now_ms - slot->last_trim_ms) < KIRA_VIS_MAPS_MIN_INT_MS))
        return 0;
    uint64_t actual_st = 0U, majflt = 0U;
    if (kira_vis_read_proc_stat(pid, &actual_st, &majflt) != 0 || actual_st != expected_starttime)
        return -ESRCH;
    (void)majflt;
    int advice = (slot->vis_state == KIRA_VIS_MINIMIZED || ai_phase == KIRA_AI_PHASE_PREFILL)
                     ? MADV_PAGEOUT : MADV_COLD;
    if (pidfd < 0) return 0;
    struct iovec iovs[32];
    size_t iov_cnt = collect_anon_iovs(pid, iovs, 32U);
    if (iov_cnt == 0U) return 0;
    ssize_t r = syscall(__NR_process_madvise, pidfd, iovs, iov_cnt, advice, 0U);
    if (r < 0) {
        int err = errno;
        if (err == ENOSYS || err == EPERM || err == EACCES || err == EINVAL) return 0;
        return -err;
    }
    if (out_bytes_advised) *out_bytes_advised = (uint64_t)r;
    return 0;
}

int kira_visitrim_selftest(void) {
    int fd = -1;
    void *map = NULL;
    int rc = kira_vis_shm_create_sealed("kira_vis_st", 4096U, &fd, &map);
    if (rc != 0) {
        fprintf(stderr, "[kira-visitrim] selftest subcheck -1 failed: kira_vis_shm_create_sealed rc=%d (%s)\n",
                rc, strerror(-rc));
        return -1;
    }
    errno = 0;
    if (ftruncate(fd, 8192) == 0) {
        fprintf(stderr, "[kira-visitrim] selftest subcheck -2 failed: F_SEAL_GROW did not block ftruncate (errno=%d)\n",
                errno);
        munmap(map, 4096U);
        close(fd);
        return -2;
    }
    kira_vis_ledger_page_t *pg = (kira_vis_ledger_page_t *)map;
    uint64_t st = 0U;
    pid_t me = getpid();
    bool proc_available = true;
    int st_rc = kira_vis_read_proc_starttime(me, &st);
    if (st_rc == -ENOENT || st_rc == -ENOSYS || st_rc == -EPERM) {
        fprintf(stderr,
                "[kira-visitrim] selftest: /proc/%d/stat unavailable (rc=%d, errno=%d: %s); "
                "using synthetic starttime in unmounted-proc chroot\n",
                (int)me, st_rc, -st_rc, strerror(-st_rc));
        proc_available = false;
        st = 12345U;
    } else if (st_rc != 0 || st == 0U) {
        int err = (st_rc < 0) ? -st_rc : 0;
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -3 failed: kira_vis_read_proc_starttime(pid=%d) rc=%d st=%llu (errno=%d: %s)\n",
                (int)me, st_rc, (unsigned long long)st, err, strerror(err));
        munmap(map, 4096U);
        close(fd);
        return -3;
    }
    pg->magic = KIRA_VIS_SHM_MAGIC;
    pg->slot_count = 1U;
    pg->slots[0] = (kira_vis_slot_t){
        .pid = (int32_t)me, .vis_state = KIRA_VIS_BG, .starttime_ticks = st,
        .last_trim_ms = 1000U, .last_refault_ms = 1000U, .trimmed_bytes = 0U
    };
    atomic_store_explicit(&pg->seq, 2U, memory_order_release);
    kira_vis_slot_t snap[4];
    size_t n = 0U;
    rc = kira_vis_read_vis_snapshot(pg, snap, 4U, &n);
    if (rc != 0 || n != 1U || snap[0].pid != (int32_t)me) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -4 failed: kira_vis_read_vis_snapshot rc=%d n=%zu pid=%d expected=%d\n",
                rc, n, (n > 0U) ? (int)snap[0].pid : -1, (int)me);
        munmap(map, 4096U);
        close(fd);
        return -4;
    }
    atomic_store_explicit(&pg->seq, 3U, memory_order_release);
    rc = kira_vis_read_vis_snapshot(pg, snap, 4U, &n);
    if (rc != -EAGAIN) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -5 failed: odd seqlock expected -EAGAIN (-%d), got rc=%d\n",
                EAGAIN, rc);
        munmap(map, 4096U);
        close(fd);
        return -5;
    }
    munmap(map, 4096U);
    close(fd);
    kira_ai_phase_page_t aip = { .magic = KIRA_VIS_SHM_MAGIC, .phase = KIRA_AI_PHASE_PREFILL };
    atomic_init(&aip.seq, 4U);
    kira_ai_phase_page_t aout;
    rc = kira_vis_read_ai_phase(&aip, &aout);
    if (rc != 0 || aout.phase != KIRA_AI_PHASE_PREFILL) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -6 failed: kira_vis_read_ai_phase rc=%d phase=%u\n",
                rc, aout.phase);
        return -6;
    }
    uint64_t adv = 99U;
    kira_vis_slot_t foc = snap[0];
    foc.vis_state = KIRA_VIS_FOCUSED;
    rc = kira_vis_trim_pid_advise(-1, me, st, 5000U, &foc, KIRA_AI_PHASE_IDLE, &adv);
    if (rc != 0 || adv != 0U) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -7 failed: focused bypass rc=%d adv=%llu\n",
                rc, (unsigned long long)adv);
        return -7;
    }
    rc = kira_vis_trim_pid_advise(-1, me, st, 2500U, &snap[0], KIRA_AI_PHASE_IDLE, &adv);
    if (rc != 0) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -8 failed: refault hysteresis bypass rc=%d\n",
                rc);
        return -8;
    }
    rc = kira_vis_trim_pid_advise(-1, me, st + 1U, 5000U, &snap[0], KIRA_AI_PHASE_IDLE, &adv);
    if (rc != -ESRCH) {
        fprintf(stderr,
                "[kira-visitrim] selftest subcheck -9 failed: starttime mismatch expected -ESRCH (-%d), got rc=%d\n",
                ESRCH, rc);
        return -9;
    }
    rc = kira_vis_trim_pid_advise(-1, me, st, 5000U, &snap[0], KIRA_AI_PHASE_PREFILL, &adv);
    if (proc_available) {
        if (rc != 0) {
            fprintf(stderr,
                    "[kira-visitrim] selftest subcheck -10 failed: live prefill advise rc=%d (errno=%d: %s)\n",
                    rc, (rc < 0) ? -rc : 0, (rc < 0) ? strerror(-rc) : "ok");
            return -10;
        }
    } else {
        if (rc != -ESRCH) {
            fprintf(stderr,
                    "[kira-visitrim] selftest subcheck -10 failed: unmounted-proc fail-closed expected -ESRCH (-%d), got rc=%d\n",
                    ESRCH, rc);
            return -10;
        }
        fprintf(stderr,
                "[kira-visitrim] selftest: skipped live /proc starttime match check (unmounted /proc; verified fail-closed rc=%d)\n",
                rc);
    }
    return 0;
}

int kira_visitrim_w48_selftest(void) {
    const uint64_t rss = 100U * 1024U * 1024U;
    const uint64_t ws_min = 36U * 1024U * 1024U;
    const uint64_t excess = rss - ws_min; /* 64 MiB */
    uint8_t pass = 99U;
    /* 1. Focused exemption & below-threshold checks */
    if (kira_ws_pass_eval(9500U, KIRA_VIS_FOCUSED, rss, ws_min, 0U, &pass) != 0U || pass != 0U)
        return -1;
    if (kira_ws_pass_eval(499U, KIRA_VIS_BG, rss, ws_min, 0U, &pass) != 0U || pass != 0U)
        return -2;
    if (kira_ws_pass_eval(6000U, KIRA_VIS_BG, ws_min, ws_min, 0U, &pass) != 0U || pass != 0U)
        return -3;
    /* 2. 4-pass PSI tiers (BG + MINIMIZED aggressive shift) */
    uint64_t b1 = kira_ws_pass_eval(500U,  KIRA_VIS_BG, rss, ws_min, 0U, &pass);
    if (pass != 1U || b1 != (excess >> 4)) return -4;
    uint64_t b2 = kira_ws_pass_eval(1500U, KIRA_VIS_BG, rss, ws_min, 0U, &pass);
    if (pass != 2U || b2 != (excess >> 3)) return -5;
    uint64_t b3 = kira_ws_pass_eval(3000U, KIRA_VIS_BG, rss, ws_min, 0U, &pass);
    if (pass != 3U || b3 != (excess >> 2)) return -6;
    uint64_t b4 = kira_ws_pass_eval(5000U, KIRA_VIS_BG, rss, ws_min, 0U, &pass);
    if (pass != 4U || b4 != (excess >> 1) || !(b1 < b2 && b2 < b3 && b3 < b4)) return -7;
    uint64_t bm = kira_ws_pass_eval(500U, KIRA_VIS_MINIMIZED, rss, ws_min, 0U, &pass);
    if (pass != 1U || bm != (excess >> 3)) return -8;
    /* 3. majflt refault backoff (halve vs skip) */
    uint64_t bh = kira_ws_pass_eval(5000U, KIRA_VIS_BG, rss, ws_min, KIRA_WS_MAJFLT_HALF_THR, &pass);
    if (pass != 4U || bh != (b4 >> 1)) return -9;
    uint64_t bs = kira_ws_pass_eval(5000U, KIRA_VIS_BG, rss, ws_min, KIRA_WS_MAJFLT_SKIP_THR, &pass);
    if (pass != 0U || bs != 0U) return -10;
    /* 4. /proc/<pid>/stat field 12 (majflt) & 22 (starttime) with weird comm */
    const char *weird =
        "4242 (Web Content (1)) S 1 4242 4242 0 -1 4194304 123 0 77 0 10 5 0 0 20 0 4 0 987654321 0\n";
    uint64_t st = 0U, mf = 0U;
    if (kira_vis_parse_proc_stat_buf(weird, &st, &mf) != 0 || mf != 77U || st != 987654321U)
        return -11;
    if (kira_vis_parse_proc_stat_buf("4242 (broken S 1 2 3", &st, &mf) != -EINVAL)
        return -12;
    uint64_t live_st = 0U, live_mf = 0U;
    int lrc = kira_vis_read_proc_stat(getpid(), &live_st, &live_mf);
    if (lrc != 0 && lrc != -ENOENT && lrc != -ENOSYS && lrc != -EPERM)
        return -13;
    return 0;
}
