#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_cgroupv2.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define KIRA_CG2_MAX_PATH_LEN 4095U

static int validate_relpath_n(const char *relpath, size_t len) {
    if (!relpath || len == 0 || len > KIRA_CG2_MAX_PATH_LEN || relpath[0] == '/') {
        return KIRA_CG2_ERR_INVALID;
    }

    size_t pos = 0;
    while (pos < len) {
        size_t seg_start = pos;
        while (pos < len && relpath[pos] != '/') {
            unsigned char ch = (unsigned char)relpath[pos];
            if (ch < 0x20U || ch >= 0x7FU || isspace(ch) || ch == '\\') {
                return KIRA_CG2_ERR_INVALID;
            }
            pos++;
        }

        size_t seg_len = pos - seg_start;
        if (seg_len == 0) {
            return KIRA_CG2_ERR_INVALID;
        }
        if ((seg_len == 1 && relpath[seg_start] == '.') ||
            (seg_len == 2 && relpath[seg_start] == '.' && relpath[seg_start + 1U] == '.')) {
            return KIRA_CG2_ERR_INVALID;
        }

        if (pos < len && relpath[pos] == '/') {
            pos++;
            /* Reject trailing slash */
            if (pos == len) {
                return KIRA_CG2_ERR_INVALID;
            }
        }
    }

    return KIRA_CG2_OK;
}

int kira_cg2_validate_relpath(const char *relpath) {
    if (!relpath) {
        return KIRA_CG2_ERR_INVALID;
    }
    return validate_relpath_n(relpath, strlen(relpath));
}

int kira_cg2_build_path(const char *root, const char *relpath,
                        char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) {
        return KIRA_CG2_ERR_INVALID;
    }
    if (kira_cg2_validate_relpath(relpath) != KIRA_CG2_OK) {
        out_buf[0] = '\0';
        return KIRA_CG2_ERR_INVALID;
    }

    const char *base = (root && root[0] != '\0') ? root : KIRA_CG2_SYSFS_ROOT;
    if (base[0] != '/') {
        out_buf[0] = '\0';
        return KIRA_CG2_ERR_INVALID;
    }

    size_t base_len = strlen(base);
    while (base_len > 1 && base[base_len - 1] == '/') {
        base_len--;
    }

    if (base_len > 1) {
        if (validate_relpath_n(base + 1, base_len - 1U) != KIRA_CG2_OK) {
            out_buf[0] = '\0';
            return KIRA_CG2_ERR_INVALID;
        }
    }

    int written;
    if (base_len == 1) {
        written = snprintf(out_buf, out_cap, "/%s", relpath);
    } else {
        written = snprintf(out_buf, out_cap, "%.*s/%s", (int)base_len, base, relpath);
    }
    if (written < 0 || (size_t)written >= out_cap) {
        out_buf[0] = '\0';
        return KIRA_CG2_ERR_INVALID;
    }

    return KIRA_CG2_OK;
}

/* Skip horizontal whitespace (spaces and tabs). */
static const char *skip_hspace(const char *p) {
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return p;
}

/* Parse a strict unsigned 64-bit base-10 integer from [s, end). */
static int parse_u64_exact(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0 || !out) {
        return KIRA_CG2_ERR_PARSE;
    }
    if (len >= 32) {
        return KIRA_CG2_ERR_PARSE;
    }

    char buf[32];
    for (size_t i = 0; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return KIRA_CG2_ERR_PARSE;
        }
        buf[i] = s[i];
    }
    buf[len] = '\0';

    errno = 0;
    char *endptr = NULL;
    unsigned long long val = strtoull(buf, &endptr, 10);
    if (errno == ERANGE || endptr != buf + len) {
        return KIRA_CG2_ERR_PARSE;
    }

    *out = (uint64_t)val;
    return KIRA_CG2_OK;
}

/* Parse a strict non-negative percentage double in [0.0, 100.0] from [s, end). */
static int parse_psi_pct(const char *s, size_t len, double *out) {
    if (!s || len == 0 || !out || len >= 32) {
        return KIRA_CG2_ERR_PARSE;
    }
    if (!isdigit((unsigned char)s[0])) {
        return KIRA_CG2_ERR_PARSE;
    }

    char buf[32];
    bool seen_dot = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch == '.') {
            if (seen_dot) {
                return KIRA_CG2_ERR_PARSE;
            }
            seen_dot = true;
        } else if (!isdigit(ch)) {
            return KIRA_CG2_ERR_PARSE;
        }
        buf[i] = (char)ch;
    }
    buf[len] = '\0';

    errno = 0;
    char *endptr = NULL;
    double val = strtod(buf, &endptr);
    if (errno == ERANGE || endptr != buf + len || !isfinite(val)) {
        return KIRA_CG2_ERR_PARSE;
    }
    if (val < 0.0 || val > 100.0) {
        return KIRA_CG2_ERR_PARSE;
    }

    *out = val;
    return KIRA_CG2_OK;
}

/* Parse a single PSI line after the "some" or "full" prefix. */
static int parse_psi_line_fields(const char *p, const char *line_end, kira_cg2_psi_line_t *line) {
    bool has_avg10  = false;
    bool has_avg60  = false;
    bool has_avg300 = false;
    bool has_total  = false;

    kira_cg2_psi_line_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    while (p < line_end) {
        while (p < line_end && (*p == ' ' || *p == '\t')) {
            p++;
        }
        if (p >= line_end) {
            break;
        }

        const char *tok_start = p;
        while (p < line_end && *p != ' ' && *p != '\t') {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);

        const char *eq = memchr(tok_start, '=', tok_len);
        if (!eq) {
            return KIRA_CG2_ERR_PARSE;
        }

        size_t key_len = (size_t)(eq - tok_start);
        const char *val_start = eq + 1;
        size_t val_len = (size_t)((tok_start + tok_len) - val_start);

        if (key_len == 5 && memcmp(tok_start, "avg10", 5) == 0) {
            if (parse_psi_pct(val_start, val_len, &tmp.avg10) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
            has_avg10 = true;
        } else if (key_len == 5 && memcmp(tok_start, "avg60", 5) == 0) {
            if (parse_psi_pct(val_start, val_len, &tmp.avg60) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
            has_avg60 = true;
        } else if (key_len == 6 && memcmp(tok_start, "avg300", 6) == 0) {
            if (parse_psi_pct(val_start, val_len, &tmp.avg300) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
            has_avg300 = true;
        } else if (key_len == 5 && memcmp(tok_start, "total", 5) == 0) {
            if (parse_u64_exact(val_start, val_len, &tmp.total_us) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
            has_total = true;
        } else {
            return KIRA_CG2_ERR_PARSE;
        }
    }

    if (!has_avg10 || !has_avg60 || !has_avg300 || !has_total) {
        return KIRA_CG2_ERR_PARSE;
    }

    tmp.present = true;
    *line = tmp;
    return KIRA_CG2_OK;
}

int kira_cg2_parse_psi(const char *psi_text, kira_cg2_psi_t *out) {
    if (!psi_text || !out) {
        return KIRA_CG2_ERR_INVALID;
    }

    kira_cg2_psi_t result;
    memset(&result, 0, sizeof(result));

    const char *p = psi_text;
    while (*p != '\0') {
        const char *line_start = p;
        const char *nl = strchr(p, '\n');
        const char *line_end = nl ? nl : (p + strlen(p));
        p = nl ? (nl + 1) : line_end;

        /* Trim trailing CR and horizontal whitespace */
        while (line_end > line_start &&
               (line_end[-1] == '\r' || line_end[-1] == ' ' || line_end[-1] == '\t')) {
            line_end--;
        }
        /* Trim leading horizontal whitespace */
        while (line_start < line_end && (*line_start == ' ' || *line_start == '\t')) {
            line_start++;
        }
        if (line_start == line_end) {
            continue;
        }

        const char *tok_end = line_start;
        while (tok_end < line_end && *tok_end != ' ' && *tok_end != '\t') {
            tok_end++;
        }
        size_t prefix_len = (size_t)(tok_end - line_start);

        if (prefix_len == 4 && memcmp(line_start, "some", 4) == 0) {
            if (result.some.present) {
                return KIRA_CG2_ERR_PARSE;
            }
            if (parse_psi_line_fields(tok_end, line_end, &result.some) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
        } else if (prefix_len == 4 && memcmp(line_start, "full", 4) == 0) {
            if (result.full.present) {
                return KIRA_CG2_ERR_PARSE;
            }
            if (parse_psi_line_fields(tok_end, line_end, &result.full) != KIRA_CG2_OK) {
                return KIRA_CG2_ERR_PARSE;
            }
        } else {
            return KIRA_CG2_ERR_PARSE;
        }
    }

    if (!result.some.present) {
        return KIRA_CG2_ERR_PARSE;
    }

    *out = result;
    return KIRA_CG2_OK;
}

int kira_cg2_parse_cpu_max(const char *text, kira_cg2_cpu_quota_t *out) {
    if (!text || !out) {
        return KIRA_CG2_ERR_INVALID;
    }

    const char *p = skip_hspace(text);
    if (*p == '\0' || *p == '\n' || *p == '\r') {
        return KIRA_CG2_ERR_PARSE;
    }

    /* First token: "max" or positive/zero integer quota_us */
    const char *t1_start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
        p++;
    }
    size_t t1_len = (size_t)(p - t1_start);

    p = skip_hspace(p);
    if (*p == '\0' || *p == '\n' || *p == '\r') {
        return KIRA_CG2_ERR_PARSE;
    }

    /* Second token: period_us (> 0) */
    const char *t2_start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
        p++;
    }
    size_t t2_len = (size_t)(p - t2_start);

    /* Ensure only trailing whitespace / newlines remain */
    while (*p != '\0') {
        if (*p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
            return KIRA_CG2_ERR_PARSE;
        }
        p++;
    }

    uint64_t period_us = 0;
    if (parse_u64_exact(t2_start, t2_len, &period_us) != KIRA_CG2_OK || period_us == 0) {
        return KIRA_CG2_ERR_PARSE;
    }

    kira_cg2_cpu_quota_t result;
    memset(&result, 0, sizeof(result));
    result.period_us = period_us;

    if (t1_len == 3 && memcmp(t1_start, "max", 3) == 0) {
        result.unlimited   = true;
        result.quota_us    = 0;
        result.cpu_percent = -1.0;
    } else {
        uint64_t quota_us = 0;
        if (parse_u64_exact(t1_start, t1_len, &quota_us) != KIRA_CG2_OK) {
            return KIRA_CG2_ERR_PARSE;
        }
        result.unlimited   = false;
        result.quota_us    = quota_us;
        result.cpu_percent = ((double)quota_us / (double)period_us) * 100.0;
    }

    *out = result;
    return KIRA_CG2_OK;
}

int kira_cg2_parse_mem_stat(const char *text, kira_cg2_mem_stat_t *out) {
    if (!text || !out) {
        return KIRA_CG2_ERR_INVALID;
    }

    kira_cg2_mem_stat_t result;
    memset(&result, 0, sizeof(result));
    size_t valid_lines = 0;

    const char *p = text;
    while (*p != '\0') {
        const char *line_start = p;
        const char *nl = strchr(p, '\n');
        const char *line_end = nl ? nl : (p + strlen(p));
        p = nl ? (nl + 1) : line_end;

        while (line_end > line_start &&
               (line_end[-1] == '\r' || line_end[-1] == ' ' || line_end[-1] == '\t')) {
            line_end--;
        }
        while (line_start < line_end && (*line_start == ' ' || *line_start == '\t')) {
            line_start++;
        }
        if (line_start == line_end) {
            continue;
        }

        const char *key_start = line_start;
        const char *cur = line_start;
        while (cur < line_end && *cur != ' ' && *cur != '\t') {
            cur++;
        }
        size_t key_len = (size_t)(cur - key_start);

        while (cur < line_end && (*cur == ' ' || *cur == '\t')) {
            cur++;
        }
        if (cur >= line_end) {
            return KIRA_CG2_ERR_PARSE;
        }

        const char *val_start = cur;
        while (cur < line_end && *cur != ' ' && *cur != '\t') {
            cur++;
        }
        size_t val_len = (size_t)(cur - val_start);

        /* Reject extra tokens on the same line */
        if (cur != line_end) {
            return KIRA_CG2_ERR_PARSE;
        }

        uint64_t val = 0;
        if (parse_u64_exact(val_start, val_len, &val) != KIRA_CG2_OK) {
            return KIRA_CG2_ERR_PARSE;
        }

        valid_lines++;

        if (key_len == 4 && memcmp(key_start, "anon", 4) == 0) {
            result.anon = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_ANON;
        } else if (key_len == 4 && memcmp(key_start, "file", 4) == 0) {
            result.file = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_FILE;
        } else if (key_len == 6 && memcmp(key_start, "kernel", 6) == 0) {
            result.kernel = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_KERNEL;
        } else if (key_len == 4 && memcmp(key_start, "slab", 4) == 0) {
            result.slab = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_SLAB;
        } else if (key_len == 7 && memcmp(key_start, "pgfault", 7) == 0) {
            result.pgfault = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_PGFAULT;
        } else if (key_len == 10 && memcmp(key_start, "pgmajfault", 10) == 0) {
            result.pgmajfault = val;
            result.fields_found |= KIRA_CG2_MEMSTAT_PGMAJFAULT;
        }
    }

    if (valid_lines == 0) {
        return KIRA_CG2_ERR_PARSE;
    }

    *out = result;
    return KIRA_CG2_OK;
}

void kira_cg2_default_policy(kira_cg2_policy_t *policy) {
    if (!policy) {
        return;
    }
    policy->elevated_some_avg10 = 5.0;
    policy->elevated_some_avg60 = 2.5;
    policy->elevated_full_avg10 = 2.0;

    policy->critical_some_avg10 = 25.0;
    policy->critical_some_avg60 = 15.0;
    policy->critical_full_avg10 = 10.0;
    policy->critical_full_avg60 = 5.0;

    policy->oom_full_avg10      = 40.0;
    policy->oom_full_avg60      = 25.0;
    policy->oom_some_avg10      = 75.0;
}

kira_cg2_health_t kira_cg2_eval_pressure(const kira_cg2_psi_t *psi,
                                         const kira_cg2_policy_t *policy,
                                         kira_cg2_decision_t *decision) {
    kira_cg2_policy_t cfg;
    if (policy) {
        cfg = *policy;
    } else {
        kira_cg2_default_policy(&cfg);
    }

    kira_cg2_decision_t dec;
    memset(&dec, 0, sizeof(dec));
    dec.health = KIRA_CG2_HEALTH_NOMINAL;
    dec.recommended_cpu_scale = 1.0;

    if (!psi || !psi->some.present) {
        snprintf(dec.reason, sizeof(dec.reason), "no valid PSI sample");
        if (decision) {
            *decision = dec;
        }
        return dec.health;
    }

    double some10 = psi->some.avg10;
    double some60 = psi->some.avg60;
    double full10 = psi->full.present ? psi->full.avg10 : 0.0;
    double full60 = psi->full.present ? psi->full.avg60 : 0.0;

    if ((psi->full.present && (full10 >= cfg.oom_full_avg10 || full60 >= cfg.oom_full_avg60)) ||
        some10 >= cfg.oom_some_avg10) {
        dec.health                  = KIRA_CG2_HEALTH_OOM_IMMINENT;
        dec.should_throttle         = true;
        dec.should_reclaim          = true;
        dec.should_kill_lowest_prio = true;
        dec.recommended_cpu_scale   = 0.15;
        snprintf(dec.reason, sizeof(dec.reason),
                 "OOM_IMMINENT: some10=%.2f full10=%.2f full60=%.2f",
                 some10, full10, full60);
    } else if (some10 >= cfg.critical_some_avg10 ||
               some60 >= cfg.critical_some_avg60 ||
               (psi->full.present &&
                (full10 >= cfg.critical_full_avg10 || full60 >= cfg.critical_full_avg60))) {
        dec.health                  = KIRA_CG2_HEALTH_CRITICAL_THROTTLE;
        dec.should_throttle         = true;
        dec.should_reclaim          = true;
        dec.should_kill_lowest_prio = false;
        dec.recommended_cpu_scale   = 0.40;
        snprintf(dec.reason, sizeof(dec.reason),
                 "CRITICAL_THROTTLE: some10=%.2f some60=%.2f full10=%.2f",
                 some10, some60, full10);
    } else if (some10 >= cfg.elevated_some_avg10 ||
               some60 >= cfg.elevated_some_avg60 ||
               (psi->full.present && full10 >= cfg.elevated_full_avg10)) {
        dec.health                  = KIRA_CG2_HEALTH_ELEVATED;
        dec.should_throttle         = false;
        dec.should_reclaim          = true;
        dec.should_kill_lowest_prio = false;
        dec.recommended_cpu_scale   = 0.75;
        snprintf(dec.reason, sizeof(dec.reason),
                 "ELEVATED: some10=%.2f some60=%.2f full10=%.2f",
                 some10, some60, full10);
    } else {
        dec.health                  = KIRA_CG2_HEALTH_NOMINAL;
        dec.should_throttle         = false;
        dec.should_reclaim          = false;
        dec.should_kill_lowest_prio = false;
        dec.recommended_cpu_scale   = 1.00;
        snprintf(dec.reason, sizeof(dec.reason),
                 "NOMINAL: some10=%.2f some60=%.2f full10=%.2f",
                 some10, some60, full10);
    }

    if (decision) {
        *decision = dec;
    }
    return dec.health;
}

int kira_cg2_probe_live_psi(const char *path, kira_cg2_psi_t *out) {
    if (!out) {
        return KIRA_CG2_ERR_INVALID;
    }

    const char *target = KIRA_CG2_PROC_PSI_MEMORY;
    if (path && path[0] != '\0') {
        const char *rel = (path[0] == '/') ? (path + 1) : path;
        if (kira_cg2_validate_relpath(rel) != KIRA_CG2_OK) {
            return KIRA_CG2_ERR_INVALID;
        }
        target = path;
    }

    int fd = open(target, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) {
            return KIRA_CG2_ERR_INVALID;
        }
        if (errno == ENOENT || errno == EACCES || errno == ENOTSUP) {
            return KIRA_CG2_ERR_UNAVAIL;
        }
        return KIRA_CG2_ERR_IO;
    }

    char buf[512];
    size_t total = 0;
    while (total < sizeof(buf) - 1) {
        ssize_t n = read(fd, buf + total, (sizeof(buf) - 1) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return KIRA_CG2_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total == 0) {
        return KIRA_CG2_ERR_IO;
    }
    buf[total] = '\0';

    return kira_cg2_parse_psi(buf, out);
}

int kira_cg2_probe_live_memory_pressure(const kira_cg2_policy_t *policy,
                                        kira_cg2_psi_t *psi_out,
                                        kira_cg2_decision_t *decision_out) {
    kira_cg2_psi_t psi;
    int rc = kira_cg2_probe_live_psi(KIRA_CG2_PROC_PSI_MEMORY, &psi);
    if (rc != KIRA_CG2_OK) {
        return rc;
    }

    if (psi_out) {
        *psi_out = psi;
    }
    (void)kira_cg2_eval_pressure(&psi, policy, decision_out);
    return KIRA_CG2_OK;
}

const char *kira_cg2_health_name(kira_cg2_health_t health) {
    switch (health) {
        case KIRA_CG2_HEALTH_NOMINAL:
            return "NOMINAL";
        case KIRA_CG2_HEALTH_ELEVATED:
            return "ELEVATED";
        case KIRA_CG2_HEALTH_CRITICAL_THROTTLE:
            return "CRITICAL_THROTTLE";
        case KIRA_CG2_HEALTH_OOM_IMMINENT:
            return "OOM_IMMINENT";
        default:
            return "UNKNOWN";
    }
}

static bool is_valid_focus_band(kira_cg2_focus_band_t band) {
    return band == KIRA_CG2_FOCUS_FOCAL ||
           band == KIRA_CG2_FOCUS_VISIBLE ||
           band == KIRA_CG2_FOCUS_BACKGROUND ||
           band == KIRA_CG2_FOCUS_SUSPENDED;
}

static bool is_valid_health(kira_cg2_health_t health) {
    return health == KIRA_CG2_HEALTH_NOMINAL ||
           health == KIRA_CG2_HEALTH_ELEVATED ||
           health == KIRA_CG2_HEALTH_CRITICAL_THROTTLE ||
           health == KIRA_CG2_HEALTH_OOM_IMMINENT;
}

int kira_cg2_jetsam_compute_tier(kira_cg2_focus_band_t band,
                                 kira_cg2_health_t health,
                                 uint64_t total_ram,
                                 uint64_t *out_mem_high,
                                 int32_t *out_oom_adj) {
    if (!is_valid_focus_band(band) || !is_valid_health(health) ||
        total_ram == 0 || !out_mem_high || !out_oom_adj) {
        return KIRA_CG2_ERR_INVALID;
    }

    /* Percentage of total_ram allocated to memory.high per [band][health].
     * Strictly decreases as focus priority drops and as PSI pressure worsens. */
    static const uint64_t k_mem_high_pct[4][4] = {
        /* NOMINAL, ELEVATED, CRITICAL_THROTTLE, OOM_IMMINENT */
        { 80U, 64U, 44U, 24U }, /* KIRA_CG2_FOCUS_FOCAL */
        { 60U, 48U, 33U, 18U }, /* KIRA_CG2_FOCUS_VISIBLE */
        { 35U, 28U, 19U, 10U }, /* KIRA_CG2_FOCUS_BACKGROUND */
        { 15U, 12U,  8U,  4U }  /* KIRA_CG2_FOCUS_SUSPENDED */
    };

    static const int32_t k_oom_adj[4] = {
        -200, /* KIRA_CG2_FOCUS_FOCAL */
           0, /* KIRA_CG2_FOCUS_VISIBLE */
         400, /* KIRA_CG2_FOCUS_BACKGROUND */
         800  /* KIRA_CG2_FOCUS_SUSPENDED */
    };

    uint64_t pct = k_mem_high_pct[(int)band][(int)health];
    /* Overflow-safe computation of (total_ram * pct) / 100 */
    uint64_t mem_high = (total_ram / 100ULL) * pct + ((total_ram % 100ULL) * pct) / 100ULL;
    if (mem_high == 0) {
        mem_high = 1ULL;
    }

    *out_mem_high = mem_high;
    *out_oom_adj  = k_oom_adj[(int)band];
    return KIRA_CG2_OK;
}

int kira_cg2_jetsam_select_victim(const kira_cg2_jetsam_entry_t *apps,
                                  size_t n,
                                  kira_cg2_health_t health,
                                  size_t *out_idx) {
    if (!apps || n == 0 || !out_idx || !is_valid_health(health)) {
        return KIRA_CG2_ERR_INVALID;
    }

    /* Validate all entries up front (fail closed on malformed relpath or band). */
    for (size_t i = 0; i < n; i++) {
        if (!memchr(apps[i].relpath, '\0', sizeof(apps[i].relpath))) {
            return KIRA_CG2_ERR_INVALID;
        }
        if (kira_cg2_validate_relpath(apps[i].relpath) != KIRA_CG2_OK) {
            return KIRA_CG2_ERR_INVALID;
        }
        if (!is_valid_focus_band(apps[i].band)) {
            return KIRA_CG2_ERR_INVALID;
        }
    }

    /* Under NOMINAL health, jetsam does not select any victim. */
    if (health == KIRA_CG2_HEALTH_NOMINAL) {
        return KIRA_CG2_ERR_UNAVAIL;
    }

    /* Under ELEVATED PSI, spare VISIBLE apps (reclaim BACKGROUND/SUSPENDED only).
     * Under CRITICAL_THROTTLE / OOM_IMMINENT, VISIBLE is eligible; FOCAL is NEVER selected. */
    kira_cg2_focus_band_t min_band = (health == KIRA_CG2_HEALTH_ELEVATED)
                                     ? KIRA_CG2_FOCUS_BACKGROUND
                                     : KIRA_CG2_FOCUS_VISIBLE;

    bool found = false;
    size_t best_idx = 0;

    for (size_t i = 0; i < n; i++) {
        if (apps[i].band == KIRA_CG2_FOCUS_FOCAL || apps[i].band < min_band) {
            continue;
        }
        if (!found ||
            apps[i].band > apps[best_idx].band ||
            (apps[i].band == apps[best_idx].band && apps[i].rss_bytes > apps[best_idx].rss_bytes)) {
            found = true;
            best_idx = i;
        }
    }

    if (!found) {
        return KIRA_CG2_ERR_UNAVAIL;
    }

    *out_idx = best_idx;
    return KIRA_CG2_OK;
}

int kira_cg2_validate_mem_budget(const kira_cg2_mem_budget_t *b,
                                 uint64_t total_ram_bytes) {
    if (!b) {
        return KIRA_CG2_ERR_INVALID;
    }
    if (b->mem_max_bytes == 0 || b->mem_max_bytes > total_ram_bytes) {
        return KIRA_CG2_ERR_INVALID;
    }
    if (b->mem_min_bytes > b->mem_high_bytes ||
        b->mem_high_bytes > b->mem_max_bytes) {
        return KIRA_CG2_ERR_INVALID;
    }
    return KIRA_CG2_OK;
}

kira_psi_tier_t kira_cg2_classify_psi_avg10(double some_avg10,
                                            double full_avg10) {
    if (!isfinite(some_avg10) || !isfinite(full_avg10) ||
        some_avg10 < 0.0 || full_avg10 < 0.0) {
        return KIRA_PSI_CRITICAL;
    }
    if (full_avg10 >= 10.0 || some_avg10 >= 40.0) {
        return KIRA_PSI_CRITICAL;
    }
    if (some_avg10 >= 15.0) {
        return KIRA_PSI_THROTTLE;
    }
    return KIRA_PSI_OK;
}

/* ============================================================================
 * Wave 47 N206 Kira-iOS-BackgroundTask (in-place cgroups v2 leaf FSM)
 * ============================================================================ */

static bool w47_is_valid_bg_state(kira_w47_bg_state_t state) {
    return state == KIRA_BG_RUNNING ||
           state == KIRA_BG_FREEZE_PENDING ||
           state == KIRA_BG_FROZEN ||
           state == KIRA_BG_THAWED;
}

static uint32_t w47_cpu_pct_for_tier(kira_w47_thermal_tier_t tier) {
    switch (tier) {
        case KIRA_THERM_NOMINAL:
            return 50U;
        case KIRA_THERM_FAIR:
            return 30U;
        case KIRA_THERM_SERIOUS:
            return 10U;
        case KIRA_THERM_CRITICAL:
        default:
            return 0U;
    }
}

kira_w47_thermal_tier_t kira_w47_classify_thermal_mc(int32_t temp_mc) {
    if (temp_mc < KIRA_W47_THERM_MIN_VALID_MC) {
        /* Fail closed on broken/unplugged negative sensor readings */
        return KIRA_THERM_SERIOUS;
    }
    if (temp_mc >= KIRA_W47_THERM_CRITICAL_MC) {
        return KIRA_THERM_CRITICAL;
    }
    if (temp_mc >= KIRA_W47_THERM_SERIOUS_MC) {
        return KIRA_THERM_SERIOUS;
    }
    if (temp_mc >= KIRA_W47_THERM_FAIR_MC) {
        return KIRA_THERM_FAIR;
    }
    return KIRA_THERM_NOMINAL;
}

int kira_w47_bg_slice_path(const char *app_id, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return KIRA_CG2_ERR_INVALID;
    }
    out[0] = '\0';

    if (!app_id || app_id[0] == '\0' || app_id[0] == '.') {
        return KIRA_CG2_ERR_INVALID;
    }

    size_t len = 0;
    bool prev_dot = false;
    while (app_id[len] != '\0') {
        if (len >= KIRA_W47_BG_APP_ID_MAX - 1U) {
            return KIRA_CG2_ERR_INVALID;
        }
        unsigned char ch = (unsigned char)app_id[len];
        bool ok = (isalnum(ch) != 0) ||
                  ch == '.' || ch == '_' || ch == '-' || ch == ':' || ch == '@';
        if (!ok) {
            return KIRA_CG2_ERR_INVALID;
        }
        if (ch == '.') {
            if (prev_dot) {
                /* Reject any ".." traversal sequence */
                return KIRA_CG2_ERR_INVALID;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
        len++;
    }

    if (len == 0) {
        return KIRA_CG2_ERR_INVALID;
    }

    int written = snprintf(out, out_sz, "%s/%.*s",
                           KIRA_W47_BG_SLICE_ROOT, (int)len, app_id);
    if (written < 0 || (size_t)written >= out_sz) {
        out[0] = '\0';
        return KIRA_CG2_ERR_INVALID;
    }

    return KIRA_CG2_OK;
}

int kira_w47_bg_fsm_step(kira_w47_bg_task_t *task, int32_t temp_mc, uint64_t now_ms) {
    if (!task || !w47_is_valid_bg_state(task->state)) {
        return KIRA_CG2_ERR_INVALID;
    }
    if (task->last_step_ms > 0ULL && now_ms < task->last_step_ms) {
        return KIRA_CG2_ERR_INVALID;
    }

    kira_w47_thermal_tier_t tier = kira_w47_classify_thermal_mc(temp_mc);
    uint64_t grace_ms = (task->grace_window_ms > 0ULL)
                        ? task->grace_window_ms
                        : KIRA_W47_BG_GRACE_DEFAULT_MS;

    /* Immediate freeze on CRITICAL thermal tier, bypassing grace window */
    if (tier == KIRA_THERM_CRITICAL) {
        task->state         = KIRA_BG_FROZEN;
        task->cgroup_frozen = true;
        task->cpu_max_pct   = 0U;
        task->last_tier     = tier;
        task->last_step_ms  = now_ms;
        return KIRA_CG2_OK;
    }

    bool need_freeze = task->freeze_requested || (tier == KIRA_THERM_SERIOUS);

    switch (task->state) {
        case KIRA_BG_RUNNING:
        case KIRA_BG_THAWED:
            if (need_freeze) {
                task->state           = KIRA_BG_FREEZE_PENDING;
                task->freeze_req_ms   = now_ms;
                task->checkpoint_done = false;
                task->checkpoint_seq++;
                task->cgroup_frozen   = false;
                task->cpu_max_pct     = w47_cpu_pct_for_tier(tier);
            } else {
                task->state         = KIRA_BG_RUNNING;
                task->cgroup_frozen = false;
                task->cpu_max_pct   = w47_cpu_pct_for_tier(tier);
            }
            break;

        case KIRA_BG_FREEZE_PENDING:
            if (!need_freeze) {
                task->state         = KIRA_BG_THAWED;
                task->cgroup_frozen = false;
                task->cpu_max_pct   = w47_cpu_pct_for_tier(tier);
            } else {
                bool grace_elapsed = (now_ms >= task->freeze_req_ms) &&
                                     ((now_ms - task->freeze_req_ms) >= grace_ms);
                if (task->checkpoint_done || grace_elapsed) {
                    task->state         = KIRA_BG_FROZEN;
                    task->cgroup_frozen = true;
                    task->cpu_max_pct   = 0U;
                } else {
                    task->cgroup_frozen = false;
                    task->cpu_max_pct   = w47_cpu_pct_for_tier(tier);
                }
            }
            break;

        case KIRA_BG_FROZEN:
            if (!need_freeze) {
                task->state         = KIRA_BG_THAWED;
                task->cgroup_frozen = false;
                task->cpu_max_pct   = w47_cpu_pct_for_tier(tier);
            } else {
                task->cgroup_frozen = true;
                task->cpu_max_pct   = 0U;
            }
            break;

        default:
            return KIRA_CG2_ERR_INVALID;
    }

    task->last_tier    = tier;
    task->last_step_ms = now_ms;
    return KIRA_CG2_OK;
}

int kira_w47_bg_task_selftest(void) {
    /* 1. Thermal classifier boundaries + fail-closed negative out-of-range */
    if (kira_w47_classify_thermal_mc(25000) != KIRA_THERM_NOMINAL) {
        return -1;
    }
    if (kira_w47_classify_thermal_mc(59999) != KIRA_THERM_NOMINAL) {
        return -2;
    }
    if (kira_w47_classify_thermal_mc(60000) != KIRA_THERM_FAIR) {
        return -3;
    }
    if (kira_w47_classify_thermal_mc(74999) != KIRA_THERM_FAIR) {
        return -4;
    }
    if (kira_w47_classify_thermal_mc(75000) != KIRA_THERM_SERIOUS) {
        return -5;
    }
    if (kira_w47_classify_thermal_mc(84999) != KIRA_THERM_SERIOUS) {
        return -6;
    }
    if (kira_w47_classify_thermal_mc(85000) != KIRA_THERM_CRITICAL) {
        return -7;
    }
    if (kira_w47_classify_thermal_mc(-50000) != KIRA_THERM_SERIOUS) {
        return -8;
    }

    /* 2. Sanitized leaf slice path generation, traversal rejection, and truncation bounds */
    char path[128];
    if (kira_w47_bg_slice_path("com.kira.music-1", path, sizeof(path)) != KIRA_CG2_OK ||
        strcmp(path, "/sys/fs/cgroup/kira-bg.slice/com.kira.music-1") != 0) {
        return -9;
    }

    /* Reject invalid pointers, empty string, traversal, slashes, whitespace, and control chars */
    if (kira_w47_bg_slice_path(NULL, path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("ok", NULL, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("ok", path, 0) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path(".", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("..", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("../etc", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("a/b", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("a\\b", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("app..escape", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path(".hidden", path, sizeof(path)) == KIRA_CG2_OK ||
        kira_w47_bg_slice_path("bad name", path, sizeof(path)) == KIRA_CG2_OK) {
        return -10;
    }

    /* Truncation bound check (exact off-by-1 and too-small buffer) */
    const char *exact_expected = "/sys/fs/cgroup/kira-bg.slice/app1";
    size_t exact_len = strlen(exact_expected);
    if (kira_w47_bg_slice_path("app1", path, exact_len) == KIRA_CG2_OK || path[0] != '\0') {
        return -11;
    }
    if (kira_w47_bg_slice_path("app1", path, exact_len + 1U) != KIRA_CG2_OK ||
        strcmp(path, exact_expected) != 0) {
        return -12;
    }

    /* Overlong app_id rejection (>= KIRA_W47_BG_APP_ID_MAX) */
    char overlong[KIRA_W47_BG_APP_ID_MAX + 2U];
    memset(overlong, 'a', KIRA_W47_BG_APP_ID_MAX);
    overlong[KIRA_W47_BG_APP_ID_MAX] = '\0';
    if (kira_w47_bg_slice_path(overlong, path, sizeof(path)) == KIRA_CG2_OK) {
        return -13;
    }

    /* 3. FSM invalid input checks */
    kira_w47_bg_task_t task;
    memset(&task, 0, sizeof(task));
    if (kira_w47_bg_fsm_step(NULL, 40000, 1000ULL) == KIRA_CG2_OK) {
        return -14;
    }
    task.state = (kira_w47_bg_state_t)99;
    if (kira_w47_bg_fsm_step(&task, 40000, 1000ULL) == KIRA_CG2_OK) {
        return -15;
    }

    /* 4. FSM full lifecycle: RUNNING -> FREEZE_PENDING -> grace -> FROZEN -> THAWED -> RUNNING */
    memset(&task, 0, sizeof(task));
    memcpy(task.app_id, "com.kira.sync", sizeof("com.kira.sync"));
    task.state = KIRA_BG_RUNNING;
    task.grace_window_ms = 3000ULL;

    if (kira_w47_bg_fsm_step(&task, 45000, 1000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_RUNNING || task.cgroup_frozen || task.cpu_max_pct != 50U) {
        return -16;
    }

    /* Backward timestamp rejected */
    if (kira_w47_bg_fsm_step(&task, 45000, 999ULL) == KIRA_CG2_OK) {
        return -17;
    }

    /* SERIOUS triggers FREEZE_PENDING with checkpoint epoch */
    if (kira_w47_bg_fsm_step(&task, 76000, 2000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING || task.cgroup_frozen ||
        task.checkpoint_seq != 1U) {
        return -18;
    }

    /* Within grace window (2000 + 2999 < 5000): remains FREEZE_PENDING */
    if (kira_w47_bg_fsm_step(&task, 76000, 4999ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING || task.cgroup_frozen) {
        return -19;
    }

    /* Grace window elapsed (5000 - 2000 >= 3000): transitions to FROZEN */
    if (kira_w47_bg_fsm_step(&task, 76000, 5000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FROZEN || !task.cgroup_frozen || task.cpu_max_pct != 0U) {
        return -20;
    }

    /* Thermal cools to FAIR and no freeze_requested: FROZEN -> THAWED -> RUNNING */
    if (kira_w47_bg_fsm_step(&task, 62000, 6000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_THAWED || task.cgroup_frozen || task.cpu_max_pct != 30U) {
        return -21;
    }
    if (kira_w47_bg_fsm_step(&task, 50000, 7000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_RUNNING || task.cgroup_frozen || task.cpu_max_pct != 50U) {
        return -22;
    }

    /* 5. Early checkpoint_done completes FREEZE_PENDING -> FROZEN before grace expires */
    task.freeze_requested = true;
    if (kira_w47_bg_fsm_step(&task, 50000, 8000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING) {
        return -23;
    }
    task.checkpoint_done = true;
    if (kira_w47_bg_fsm_step(&task, 50000, 8100ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FROZEN || !task.cgroup_frozen) {
        return -24;
    }

    /* Thaw back to RUNNING, then verify FREEZE_PENDING cancellation */
    task.freeze_requested = false;
    if (kira_w47_bg_fsm_step(&task, 50000, 9000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_THAWED) {
        return -25;
    }
    task.freeze_requested = true;
    if (kira_w47_bg_fsm_step(&task, 50000, 9500ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FREEZE_PENDING) {
        return -26;
    }
    task.freeze_requested = false;
    if (kira_w47_bg_fsm_step(&task, 50000, 9600ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_THAWED || task.cgroup_frozen) {
        return -27;
    }

    /* 6. Immediate freeze on CRITICAL thermal tier (bypasses FREEZE_PENDING) */
    if (kira_w47_bg_fsm_step(&task, 50000, 10000ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_RUNNING) {
        return -28;
    }
    if (kira_w47_bg_fsm_step(&task, 86000, 10100ULL) != KIRA_CG2_OK ||
        task.state != KIRA_BG_FROZEN || !task.cgroup_frozen || task.cpu_max_pct != 0U) {
        return -29;
    }

    return KIRA_CG2_OK;
}
