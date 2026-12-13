#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_seccomp_audit.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static bool sa_is_delim(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
            c == ';' || c == ':' || c == ',' || c == '(');
}

static bool sa_contains_token(const char *buf, size_t len,
                              const char *tok, size_t tok_len) {
    if (tok_len == 0u || len < tok_len) {
        return false;
    }
    for (size_t i = 0u; i + tok_len <= len; ++i) {
        if (memcmp(buf + i, tok, tok_len) == 0 &&
            (i == 0u || sa_is_delim(buf[i - 1u])) &&
            (i + tok_len == len || sa_is_delim(buf[i + tok_len]))) {
            return true;
        }
    }
    return false;
}

static bool sa_find_kv(const char *buf, size_t len,
                       const char *key, size_t key_len,
                       const char **val_out, size_t *val_len_out) {
    if (len <= key_len + 1u) {
        return false;
    }
    for (size_t i = 0u; i + key_len + 1u <= len; ++i) {
        if (i > 0u && !sa_is_delim(buf[i - 1u])) {
            continue;
        }
        if (buf[i + key_len] == '=' && memcmp(buf + i, key, key_len) == 0) {
            size_t start = i + key_len + 1u;
            size_t end = start;
            if (start < len && buf[start] == '"') {
                start++;
                end = start;
                while (end < len && buf[end] != '"') {
                    end++;
                }
            } else {
                while (end < len && buf[end] != ' ' && buf[end] != '\t' &&
                       buf[end] != '\r' && buf[end] != '\n' && buf[end] != '\0') {
                    end++;
                }
            }
            *val_out = buf + start;
            *val_len_out = end - start;
            return true;
        }
    }
    return false;
}

static bool sa_parse_u32_dec(const char *s, size_t len, uint32_t *out) {
    if (len == 0u || len > 10u) {
        return false;
    }
    uint64_t acc = 0u;
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        acc = acc * 10u + (uint64_t)(s[i] - '0');
        if (acc > UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)acc;
    return true;
}

static bool sa_parse_i32_dec(const char *s, size_t len, int32_t *out) {
    if (len == 0u) {
        return false;
    }
    bool neg = (s[0] == '-');
    size_t idx = neg ? 1u : 0u;
    if (neg && len == 1u) {
        return false;
    }
    uint32_t mag = 0u;
    if (!sa_parse_u32_dec(s + idx, len - idx, &mag)) {
        return false;
    }
    if (neg) {
        if (mag > (uint32_t)INT32_MAX + 1u) {
            return false;
        }
        *out = (mag == (uint32_t)INT32_MAX + 1u) ? INT32_MIN : -(int32_t)mag;
    } else {
        if (mag > (uint32_t)INT32_MAX) {
            return false;
        }
        *out = (int32_t)mag;
    }
    return true;
}

static bool sa_parse_u32_hex(const char *s, size_t len, uint32_t *out) {
    if (len >= 2u && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2u;
        len -= 2u;
    }
    if (len == 0u || len > 8u) {
        return false;
    }
    uint32_t acc = 0u;
    for (size_t i = 0u; i < len; ++i) {
        char c = s[i];
        uint32_t d;
        if (c >= '0' && c <= '9') {
            d = (uint32_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = 10u + (uint32_t)(c - 'a');
        } else if (c >= 'A' && c <= 'F') {
            d = 10u + (uint32_t)(c - 'A');
        } else {
            return false;
        }
        acc = (acc << 4u) | d;
    }
    *out = acc;
    return true;
}

static void sa_copy_sanitized(char *dst, size_t dst_cap,
                              const char *src, size_t src_len) {
    if (dst_cap == 0u) {
        return;
    }
    size_t n = (src_len < dst_cap - 1u) ? src_len : (dst_cap - 1u);
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c >= 0x20u && c < 0x7Fu) ? (char)c : '?';
    }
    dst[n] = '\0';
}

static const char *sa_state_str(kira_sa_state_t st) {
    switch (st) {
        case KIRA_SA_STATE_WARN:        return "WARN";
        case KIRA_SA_STATE_QUARANTINED: return "QUARANTINED";
        default:                        return "OK";
    }
}

static kira_sa_slot_t *sa_find_slot(kira_sa_t *sa, const char *svc_name) {
    for (uint32_t i = 0u; i < KIRA_SA_MAX_SLOTS; ++i) {
        if (sa->slots[i].in_use &&
            strncmp(sa->slots[i].svc_name, svc_name, KIRA_SA_SVC_NAME_LEN) == 0) {
            return &sa->slots[i];
        }
    }
    return NULL;
}

static kira_sa_slot_t *sa_get_or_alloc_slot(kira_sa_t *sa, const char *svc_name) {
    kira_sa_slot_t *slot = sa_find_slot(sa, svc_name);
    if (slot != NULL) {
        return slot;
    }
    for (uint32_t i = 0u; i < KIRA_SA_MAX_SLOTS; ++i) {
        if (!sa->slots[i].in_use) {
            slot = &sa->slots[i];
            memset(slot, 0, sizeof(*slot));
            sa_copy_sanitized(slot->svc_name, KIRA_SA_SVC_NAME_LEN,
                              svc_name, strlen(svc_name));
            slot->last_syscall = -1;
            slot->last_pid = -1;
            slot->state = (uint8_t)KIRA_SA_STATE_OK;
            slot->in_use = 1u;
            sa->active_slots++;
            return slot;
        }
    }
    return NULL;
}

void kira_sa_init(kira_sa_t *sa,
                  uint32_t window_ms,
                  uint32_t warn_threshold,
                  uint32_t quarantine_threshold,
                  uint32_t rate_limit_ms) {
    if (sa == NULL) {
        return;
    }
    memset(sa, 0, sizeof(*sa));
    sa->magic = KIRA_SA_MAGIC;
    sa->window_ms = (window_ms > 0u) ? window_ms : KIRA_SA_DEFAULT_WINDOW_MS;
    sa->quarantine_threshold = (quarantine_threshold > 0u)
                                   ? quarantine_threshold
                                   : KIRA_SA_DEFAULT_QUAR_THRESH;
    sa->warn_threshold = (warn_threshold > 0u)
                             ? warn_threshold
                             : KIRA_SA_DEFAULT_WARN_THRESH;
    if (sa->warn_threshold > sa->quarantine_threshold) {
        sa->warn_threshold = sa->quarantine_threshold;
    }
    sa->rate_limit_ms = (rate_limit_ms > 0u)
                            ? rate_limit_ms
                            : KIRA_SA_DEFAULT_RATELIMIT_MS;
}

void kira_sa_set_log_cb(kira_sa_t *sa, kira_sa_log_fn cb, void *ctx) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC) {
        return;
    }
    sa->log_cb = cb;
    sa->log_ctx = ctx;
}

int kira_sa_parse_kmsg_line(const char *line, size_t len, kira_sa_event_t *out) {
    if (line == NULL || out == NULL || len == 0u || len > KIRA_SA_MAX_KMSG_LINE) {
        return -EINVAL;
    }
    if (!sa_contains_token(line, len, "type=1326", 9u) &&
        !sa_contains_token(line, len, "AUDIT_SECCOMP", 13u)) {
        return -ENOENT;
    }

    kira_sa_event_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.pid = -1;
    tmp.syscall_nr = -1;

    const char *val = NULL;
    size_t vlen = 0u;

    if (!sa_find_kv(line, len, "pid", 3u, &val, &vlen) ||
        !sa_parse_i32_dec(val, vlen, &tmp.pid) || tmp.pid < 0) {
        return -EINVAL;
    }
    if (!sa_find_kv(line, len, "uid", 3u, &val, &vlen) ||
        !sa_parse_u32_dec(val, vlen, &tmp.uid)) {
        return -EINVAL;
    }
    if (!sa_find_kv(line, len, "syscall", 7u, &val, &vlen) ||
        !sa_parse_i32_dec(val, vlen, &tmp.syscall_nr) || tmp.syscall_nr < 0) {
        return -EINVAL;
    }
    if (!sa_find_kv(line, len, "sig", 3u, &val, &vlen) ||
        !sa_parse_i32_dec(val, vlen, &tmp.sig) ||
        tmp.sig < 0 || tmp.sig > 128) {
        return -EINVAL;
    }

    if (sa_find_kv(line, len, "arch", 4u, &val, &vlen)) {
        (void)sa_parse_u32_hex(val, vlen, &tmp.arch);
    }
    if (sa_find_kv(line, len, "code", 4u, &val, &vlen)) {
        (void)sa_parse_u32_hex(val, vlen, &tmp.code);
    }
    if (sa_find_kv(line, len, "comm", 4u, &val, &vlen)) {
        sa_copy_sanitized(tmp.comm, KIRA_SA_COMM_LEN, val, vlen);
    }

    *out = tmp;
    return 0;
}

int kira_sa_record_event(kira_sa_t *sa,
                         const char *svc_name,
                         kira_sa_event_t *ev,
                         uint64_t now_ms) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC || ev == NULL) {
        return -EINVAL;
    }

    char fallback_name[KIRA_SA_SVC_NAME_LEN];
    const char *resolved = svc_name;
    if (resolved == NULL || resolved[0] == '\0') {
        if (ev->comm[0] != '\0') {
            resolved = ev->comm;
        } else {
            (void)snprintf(fallback_name, sizeof(fallback_name), "pid-%d", ev->pid);
            resolved = fallback_name;
        }
    }

    kira_sa_slot_t *slot = sa_get_or_alloc_slot(sa, resolved);
    if (slot == NULL) {
        return -ENOSPC;
    }

    if (slot->window_count == 0u ||
        now_ms < slot->window_start_ms ||
        (now_ms - slot->window_start_ms) >= (uint64_t)sa->window_ms) {
        slot->window_start_ms = now_ms;
        slot->window_count = 0u;
        if (slot->state != (uint8_t)KIRA_SA_STATE_QUARANTINED) {
            slot->state = (uint8_t)KIRA_SA_STATE_OK;
        }
    }

    slot->window_count++;
    slot->total_count++;
    slot->last_viol_ms = now_ms;
    slot->last_syscall = ev->syscall_nr;
    slot->last_pid = ev->pid;
    slot->last_sig = (uint16_t)(ev->sig >= 0 ? ev->sig : 0);
    sa->total_events++;

    bool tripped = false;
    if (slot->state != (uint8_t)KIRA_SA_STATE_QUARANTINED) {
        if (slot->window_count >= sa->quarantine_threshold) {
            slot->state = (uint8_t)KIRA_SA_STATE_QUARANTINED;
            sa->total_quarantines++;
            tripped = true;
        } else if (slot->window_count >= sa->warn_threshold) {
            slot->state = (uint8_t)KIRA_SA_STATE_WARN;
        }
    }

    /*
     * Mandatory Critic P0 fix:
     * When the sliding-window threshold trips the quarantine breaker, ALWAYS
     * force-emit the breaker-trip log record (force_logged = true, raw syscall=%d)
     * even if the normal per-service log rate limiter is currently active.
     */
    bool rate_limited = (slot->last_log_ms != 0u &&
                         now_ms >= slot->last_log_ms &&
                         (now_ms - slot->last_log_ms) < (uint64_t)sa->rate_limit_ms);
    bool should_log = (!rate_limited) || tripped;

    ev->force_logged = tripped;
    slot->last_force_logged = tripped ? 1u : 0u;

    if (should_log) {
        (void)snprintf(sa->last_log_line, sizeof(sa->last_log_line),
                       "kira-seccomp-audit: svc=%s pid=%d uid=%u syscall=%d "
                       "sig=%d state=%s viol=%u/%u force=%d",
                       slot->svc_name,
                       ev->pid,
                       ev->uid,
                       ev->syscall_nr,
                       ev->sig,
                       sa_state_str((kira_sa_state_t)slot->state),
                       slot->window_count,
                       sa->quarantine_threshold,
                       tripped ? 1 : 0);
        slot->last_log_ms = now_ms;
        sa->total_logs_emitted++;
        if (tripped) {
            sa->total_force_logs++;
        }
        if (sa->log_cb != NULL) {
            sa->log_cb(sa->last_log_line, ev,
                       (kira_sa_state_t)slot->state, tripped, sa->log_ctx);
        }
    } else {
        sa->total_logs_suppressed++;
    }

    return tripped ? 1 : 0;
}

static int sa_poll_step_error(kira_sa_t *sa, int err_no, int ingested) {
    if (err_no == EPIPE) {
        /* Kernel /dev/kmsg ring buffer wrapped: recover and keep reading. */
        sa->total_epipe_recoveries++;
        return 1; /* continue */
    }
    if (err_no == EINTR) {
        return 1; /* continue */
    }
    if (err_no == EAGAIN || err_no == EWOULDBLOCK) {
        return 0; /* normal non-blocking drain complete */
    }
    return (ingested > 0) ? 0 : -err_no;
}

int kira_sa_poll_kmsg_fd(kira_sa_t *sa,
                         int kmsg_fd,
                         uint64_t now_ms,
                         kira_sa_pid_resolver_fn resolver,
                         void *resolver_ctx,
                         uint32_t max_records) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC || kmsg_fd < 0) {
        return -EINVAL;
    }

    uint32_t budget = (max_records > 0u) ? max_records : KIRA_SA_DEFAULT_POLL_BUDGET;
    uint32_t max_attempts = budget * 4u;
    int ingested = 0;
    char buf[KIRA_SA_MAX_KMSG_LINE + 1u];

    for (uint32_t attempt = 0u;
         attempt < max_attempts && (uint32_t)ingested < budget;
         ++attempt) {
        ssize_t n = read(kmsg_fd, buf, KIRA_SA_MAX_KMSG_LINE);
        if (n < 0) {
            int action = sa_poll_step_error(sa, errno, ingested);
            if (action > 0) {
                continue;
            }
            if (action < 0) {
                return action;
            }
            break;
        }
        if (n == 0) {
            break;
        }

        size_t len = (size_t)n;
        while (len > 0u && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r')) {
            len--;
        }
        buf[len] = '\0';

        kira_sa_event_t ev;
        int rc = kira_sa_parse_kmsg_line(buf, len, &ev);
        if (rc == -ENOENT) {
            continue;
        }
        if (rc < 0) {
            sa->total_parse_errors++;
            continue;
        }

        const char *svc = (resolver != NULL)
                              ? resolver((pid_t)ev.pid, resolver_ctx)
                              : NULL;
        sa->total_kmsg_events++;
        (void)kira_sa_record_event(sa, svc, &ev, now_ms);
        ingested++;
    }

    return ingested;
}

int kira_sa_on_waitpid_status(kira_sa_t *sa,
                              const char *svc_name,
                              pid_t pid,
                              int wait_status,
                              uint64_t now_ms) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC) {
        return -EINVAL;
    }
    if (!WIFSIGNALED(wait_status) || WTERMSIG(wait_status) != SIGSYS) {
        return 0;
    }

    kira_sa_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.pid = (int32_t)pid;
    ev.uid = 0u;
    ev.syscall_nr = -1;
    ev.sig = SIGSYS;
    ev.from_sigsys = true;

    if (svc_name != NULL && svc_name[0] != '\0') {
        kira_sa_slot_t *slot = sa_find_slot(sa, svc_name);
        if (slot != NULL && slot->last_pid == (int32_t)pid &&
            slot->last_syscall >= 0) {
            ev.syscall_nr = slot->last_syscall;
        }
    }

    sa->total_sigsys_events++;
    return kira_sa_record_event(sa, svc_name, &ev, now_ms);
}

kira_sa_state_t kira_sa_get_state(const kira_sa_t *sa, const char *svc_name) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC || svc_name == NULL) {
        return KIRA_SA_STATE_OK;
    }
    for (uint32_t i = 0u; i < KIRA_SA_MAX_SLOTS; ++i) {
        if (sa->slots[i].in_use &&
            strncmp(sa->slots[i].svc_name, svc_name, KIRA_SA_SVC_NAME_LEN) == 0) {
            return (kira_sa_state_t)sa->slots[i].state;
        }
    }
    return KIRA_SA_STATE_OK;
}

bool kira_sa_is_quarantined(const kira_sa_t *sa, const char *svc_name) {
    return kira_sa_get_state(sa, svc_name) == KIRA_SA_STATE_QUARANTINED;
}

int kira_sa_clear_quarantine(kira_sa_t *sa, const char *svc_name) {
    if (sa == NULL || sa->magic != KIRA_SA_MAGIC || svc_name == NULL) {
        return -EINVAL;
    }
    kira_sa_slot_t *slot = sa_find_slot(sa, svc_name);
    if (slot == NULL) {
        return -ENOENT;
    }
    slot->state = (uint8_t)KIRA_SA_STATE_OK;
    slot->window_count = 0u;
    slot->window_start_ms = 0u;
    slot->last_force_logged = 0u;
    return 0;
}

typedef struct {
    uint32_t calls;
    uint32_t force_calls;
    bool     saw_raw_syscall;
} sa_test_log_ctx_t;

static void sa_test_log_cb(const char *line,
                           const kira_sa_event_t *ev,
                           kira_sa_state_t state,
                           bool force_logged,
                           void *ctx) {
    (void)ev;
    (void)state;
    sa_test_log_ctx_t *tc = (sa_test_log_ctx_t *)ctx;
    tc->calls++;
    if (force_logged) {
        tc->force_calls++;
    }
    if (strstr(line, "syscall=130") != NULL) {
        tc->saw_raw_syscall = true;
    }
}

int kira_sa_selftest(void) {
    kira_sa_t sa;
    kira_sa_init(&sa, 60000u, 2u, 5u, 1000u);

    sa_test_log_ctx_t lctx = {0u, 0u, false};
    kira_sa_set_log_cb(&sa, sa_test_log_cb, &lctx);

    /* 1. Valid AUDIT_SECCOMP line with control char in comm */
    const char *kmsg_ok =
        "6,123,456789,-;audit: type=1326 audit(1700000000.123:42): "
        "auid=4294967295 uid=1000 gid=1000 pid=4321 comm=\"worker\x01\" "
        "sig=31 arch=c000003e syscall=130 compat=0 code=0x7ffc0000";
    kira_sa_event_t ev;
    if (kira_sa_parse_kmsg_line(kmsg_ok, strlen(kmsg_ok), &ev) != 0) {
        return -1;
    }
    if (ev.pid != 4321 || ev.uid != 1000u || ev.syscall_nr != 130 ||
        ev.sig != 31 || ev.arch != 0xc000003eu || ev.code != 0x7ffc0000u ||
        strcmp(ev.comm, "worker?") != 0) {
        return -2;
    }

    /* 2. Non-seccomp line -> -ENOENT; malformed/overflow -> -EINVAL */
    kira_sa_event_t bad_ev;
    const char *kmsg_other = "6,124,456800,-;usb 1-1: new high-speed device";
    if (kira_sa_parse_kmsg_line(kmsg_other, strlen(kmsg_other), &bad_ev) != -ENOENT) {
        return -3;
    }
    const char *kmsg_bad =
        "audit: type=1326 pid=99999999999999 uid=1 syscall=130 sig=31";
    if (kira_sa_parse_kmsg_line(kmsg_bad, strlen(kmsg_bad), &bad_ev) != -EINVAL) {
        return -4;
    }

    /* 3. Sliding window + rate limit + Critic P0 force-log on breaker trip */
    for (uint32_t i = 0u; i < 5u; ++i) {
        kira_sa_event_t e = ev;
        int rc = kira_sa_record_event(&sa, "kira-worker", &e, 10000u + (uint64_t)i * 50u);
        if (i < 4u && rc != 0) {
            return -5;
        }
        if (i == 4u && (rc != 1 || !e.force_logged)) {
            return -6;
        }
    }
    if (!kira_sa_is_quarantined(&sa, "kira-worker") ||
        sa.total_logs_emitted != 2u ||
        sa.total_logs_suppressed != 3u ||
        sa.total_force_logs != 1u ||
        lctx.calls != 2u || lctx.force_calls != 1u || !lctx.saw_raw_syscall) {
        return -7;
    }

    /* 4. Clear quarantine */
    if (kira_sa_clear_quarantine(&sa, "kira-worker") != 0 ||
        kira_sa_is_quarantined(&sa, "kira-worker")) {
        return -8;
    }

    /* 5. SIGSYS waitpid hook (WIFSIGNALED && WTERMSIG == SIGSYS) */
    int non_sigsys = (0 << 8);
    if (kira_sa_on_waitpid_status(&sa, "kira-net", 500, non_sigsys, 20000u) != 0 ||
        sa.total_sigsys_events != 0u) {
        return -9;
    }
    int sigsys_st = SIGSYS;
    for (uint32_t i = 0u; i < 5u; ++i) {
        int rc = kira_sa_on_waitpid_status(&sa, "kira-net", 500 + (pid_t)i,
                                           sigsys_st, 20000u + (uint64_t)i * 10u);
        if (i == 4u && rc != 1) {
            return -10;
        }
    }
    if (!kira_sa_is_quarantined(&sa, "kira-net") || sa.total_sigsys_events != 5u) {
        return -11;
    }

    /* 6. Non-blocking kmsg pipe poll + EPIPE recovery helper */
    int pfd[2];
    if (pipe(pfd) != 0) {
        return -12;
    }
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl < 0 || fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) != 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -13;
    }
    ssize_t wr = write(pfd[1], kmsg_ok, strlen(kmsg_ok));
    if (wr != (ssize_t)strlen(kmsg_ok)) {
        close(pfd[0]);
        close(pfd[1]);
        return -14;
    }
    int polled = kira_sa_poll_kmsg_fd(&sa, pfd[0], 30000u, NULL, NULL, 8u);
    close(pfd[0]);
    close(pfd[1]);
    if (polled != 1 || sa.total_kmsg_events != 1u) {
        return -15;
    }

    /* Verify -EPIPE ring-wrap recovery continues cleanly */
    if (sa_poll_step_error(&sa, EPIPE, 0) != 1 || sa.total_epipe_recoveries != 1u) {
        return -16;
    }

    /* 7. 32-slot capacity enforcement */
    kira_sa_t cap_sa;
    kira_sa_init(&cap_sa, 60000u, 2u, 5u, 1000u);
    for (uint32_t i = 0u; i < KIRA_SA_MAX_SLOTS; ++i) {
        char name[16];
        (void)snprintf(name, sizeof(name), "svc-%u", i);
        kira_sa_event_t e = ev;
        if (kira_sa_record_event(&cap_sa, name, &e, 1000u) != 0) {
            return -17;
        }
    }
    kira_sa_event_t extra = ev;
    if (kira_sa_record_event(&cap_sa, "svc-overflow", &extra, 1000u) != -ENOSPC) {
        return -18;
    }

    return 0;
}
