#define _POSIX_C_SOURCE 200809L
#include "kira_scx_guard.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static uint32_t sat_inc_u32(uint32_t v) {
    return (v < UINT32_MAX) ? (v + 1u) : UINT32_MAX;
}

static bool is_ascii_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

void kira_scx_guard_default_cfg(kira_scx_guard_cfg_t *cfg) {
    if (!cfg) return;
    cfg->max_rss_bytes            = KIRA_SCX_DEFAULT_MAX_RSS_BYTES;
    cfg->max_rss_delta_bytes      = KIRA_SCX_DEFAULT_MAX_RSS_DELTA_BYTES;
    cfg->max_rss_growth_ticks     = KIRA_SCX_DEFAULT_MAX_RSS_GROWTH_TICKS;
    cfg->spin_cpu_permille        = KIRA_SCX_DEFAULT_SPIN_CPU_PERMILLE;
    cfg->max_spin_ticks           = KIRA_SCX_DEFAULT_MAX_SPIN_TICKS;
    cfg->recovery_ticks           = KIRA_SCX_DEFAULT_RECOVERY_TICKS;
    cfg->max_cooldown_ticks       = KIRA_SCX_DEFAULT_MAX_COOLDOWN_TICKS;
    cfg->max_flaps_before_lockout = KIRA_SCX_DEFAULT_MAX_FLAPS;
}

int kira_scx_guard_init(kira_scx_guard_t *g, const kira_scx_guard_cfg_t *cfg) {
    kira_scx_guard_cfg_t local;
    if (!g) return KIRA_SCX_ERR_ARG;
    if (cfg) {
        if (cfg->max_rss_bytes == 0u ||
            cfg->max_rss_growth_ticks == 0u ||
            cfg->spin_cpu_permille == 0u || cfg->spin_cpu_permille > 1000u ||
            cfg->max_spin_ticks == 0u ||
            cfg->recovery_ticks == 0u) {
            return KIRA_SCX_ERR_ARG;
        }
        local = *cfg;
        if (local.max_cooldown_ticks < local.recovery_ticks) {
            local.max_cooldown_ticks = local.recovery_ticks;
        }
    } else {
        kira_scx_guard_default_cfg(&local);
    }
    memset(g, 0, sizeof(*g));
    g->cfg = local;
    g->state = KIRA_SCX_STATE_IDLE;
    return KIRA_SCX_OK;
}

void kira_scx_guard_reset(kira_scx_guard_t *g) {
    if (!g) return;
    kira_scx_guard_cfg_t saved = g->cfg;
    memset(g, 0, sizeof(*g));
    g->cfg = saved;
    g->state = KIRA_SCX_STATE_IDLE;
}

static void trigger_fallback(kira_scx_guard_t *g,
                             kira_scx_reason_t reason,
                             kira_scx_action_t *out_action) {
    g->state = KIRA_SCX_STATE_FALLBACK_EEVDF;
    g->last_reason = reason;
    g->trip_count = sat_inc_u32(g->trip_count);
    g->healthy_streak = 0u;
    g->rss_growth_streak = 0u;
    g->spin_streak = 0u;

    uint32_t shift = (g->trip_count > 1u) ? (g->trip_count - 1u) : 0u;
    if (shift > 4u) shift = 4u;
    uint64_t scaled = (uint64_t)g->cfg.recovery_ticks << shift;
    uint32_t cap = g->cfg.max_cooldown_ticks;
    if (cap < g->cfg.recovery_ticks) cap = g->cfg.recovery_ticks;
    g->cooldown_target = (scaled > cap) ? cap : (uint32_t)scaled;

    if (g->cfg.max_flaps_before_lockout > 0u &&
        g->trip_count >= g->cfg.max_flaps_before_lockout) {
        g->latched_eevdf = true;
        g->last_reason = KIRA_SCX_REASON_FLAP_LOCKOUT;
    }
    *out_action = KIRA_SCX_FALLBACK_EEVDF;
}

int kira_scx_guard_step(kira_scx_guard_t *g,
                        const kira_scx_sample_t *sample,
                        kira_scx_action_t *out_action) {
    if (!g || !sample || !out_action || sample->cpu_permille > 1000u) {
        return KIRA_SCX_ERR_ARG;
    }
    if (sample->sysfs_state == KIRA_SCX_SYSFS_INVALID) {
        return KIRA_SCX_ERR_MALFORMED;
    }
    if (g->has_prev_sample && sample->timestamp_ms < g->last_timestamp_ms) {
        return KIRA_SCX_ERR_ARG;
    }

    bool had_prev = g->has_prev_sample;
    uint64_t rss_delta = (had_prev && sample->rss_bytes > g->prev_rss_bytes)
                             ? (sample->rss_bytes - g->prev_rss_bytes)
                             : 0u;
    g->last_rss_delta = rss_delta;
    g->prev_rss_bytes = sample->rss_bytes;
    g->last_timestamp_ms = sample->timestamp_ms;
    g->has_prev_sample = true;

    bool rss_ceiling_hit = (sample->rss_bytes > g->cfg.max_rss_bytes);
    bool rss_delta_hit   = had_prev && (g->cfg.max_rss_delta_bytes > 0u) &&
                           (rss_delta > g->cfg.max_rss_delta_bytes);
    bool spin_hit        = (sample->cpu_permille >= g->cfg.spin_cpu_permille) &&
                           (sample->dispatch_delta == 0u);

    if (g->state == KIRA_SCX_STATE_FALLBACK_EEVDF) {
        if (!g->latched_eevdf && !rss_ceiling_hit && !rss_delta_hit && !spin_hit) {
            g->healthy_streak = sat_inc_u32(g->healthy_streak);
            if (g->healthy_streak >= g->cooldown_target) {
                g->healthy_streak = 0u;
                g->state = (sample->sysfs_state == KIRA_SCX_SYSFS_ENABLED)
                               ? KIRA_SCX_STATE_HEALTHY
                               : KIRA_SCX_STATE_IDLE;
                *out_action = KIRA_SCX_ACTION_ALLOW_REENABLE;
                return KIRA_SCX_OK;
            }
        } else {
            g->healthy_streak = 0u;
        }
        *out_action = KIRA_SCX_FALLBACK_EEVDF;
        return KIRA_SCX_OK;
    }

    if (sample->sysfs_state != KIRA_SCX_SYSFS_ENABLED) {
        g->rss_growth_streak = 0u;
        g->spin_streak = 0u;
        g->state = KIRA_SCX_STATE_IDLE;
        *out_action = KIRA_SCX_ACTION_NONE;
        return KIRA_SCX_OK;
    }

    if (rss_ceiling_hit) {
        trigger_fallback(g, KIRA_SCX_REASON_RSS_CEILING, out_action);
        return KIRA_SCX_OK;
    }

    if (rss_delta_hit) {
        g->rss_growth_streak = sat_inc_u32(g->rss_growth_streak);
        if (g->rss_growth_streak >= g->cfg.max_rss_growth_ticks) {
            trigger_fallback(g, KIRA_SCX_REASON_RSS_LEAK_DELTA, out_action);
            return KIRA_SCX_OK;
        }
    } else if (g->rss_growth_streak > 0u) {
        g->rss_growth_streak--;
    }

    if (spin_hit) {
        g->spin_streak = sat_inc_u32(g->spin_streak);
        if (g->spin_streak >= g->cfg.max_spin_ticks) {
            trigger_fallback(g, KIRA_SCX_REASON_SPINLOOP_STALL, out_action);
            return KIRA_SCX_OK;
        }
    } else if (g->spin_streak > 0u) {
        g->spin_streak--;
    }

    bool warn = (g->rss_growth_streak > 0u || g->spin_streak > 0u);
    g->state = warn ? KIRA_SCX_STATE_WARN : KIRA_SCX_STATE_HEALTHY;
    *out_action = warn ? KIRA_SCX_ACTION_WARN : KIRA_SCX_ACTION_KEEP_SCX;
    return KIRA_SCX_OK;
}

int kira_scx_parse_sysfs_state(const char *buf,
                               size_t len,
                               kira_scx_sysfs_state_t *out_state) {
    static const struct {
        char    tok[10];
        uint8_t len;
        uint8_t st;
    } k_states[] = {
        { "enabled",   7u, (uint8_t)KIRA_SCX_SYSFS_ENABLED   },
        { "disabled",  8u, (uint8_t)KIRA_SCX_SYSFS_DISABLED  },
        { "enabling",  8u, (uint8_t)KIRA_SCX_SYSFS_ENABLING  },
        { "disabling", 9u, (uint8_t)KIRA_SCX_SYSFS_DISABLING }
    };

    if (!out_state) return KIRA_SCX_ERR_ARG;
    *out_state = KIRA_SCX_SYSFS_INVALID;
    if (!buf || len == 0u || len > KIRA_SCX_SYSFS_MAX_LEN) {
        return KIRA_SCX_ERR_MALFORMED;
    }

    for (size_t i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (!is_ascii_ws(c) && (c < 0x21u || c > 0x7Eu)) {
            return KIRA_SCX_ERR_MALFORMED;
        }
    }

    size_t start = 0u, end = len;
    while (start < end && is_ascii_ws((unsigned char)buf[start])) start++;
    while (end > start && is_ascii_ws((unsigned char)buf[end - 1u])) end--;

    size_t tok_len = end - start;
    for (size_t i = 0u; i < sizeof(k_states) / sizeof(k_states[0]); i++) {
        if (tok_len == k_states[i].len &&
            memcmp(buf + start, k_states[i].tok, tok_len) == 0) {
            *out_state = (kira_scx_sysfs_state_t)k_states[i].st;
            return KIRA_SCX_OK;
        }
    }
    return KIRA_SCX_ERR_MALFORMED;
}

int kira_scx_guard_read_sysfs(const char *sys_root,
                              kira_scx_sysfs_state_t *out_state) {
    char path[256];
    char raw[KIRA_SCX_SYSFS_MAX_LEN + 1u];
    if (!out_state) return KIRA_SCX_ERR_ARG;
    *out_state = KIRA_SCX_SYSFS_INVALID;

    const char *root = (sys_root && sys_root[0] != '\0') ? sys_root : "/sys";
    int plen = snprintf(path, sizeof(path), "%s/kernel/sched_ext/state", root);
    if (plen < 0 || (size_t)plen >= sizeof(path)) return KIRA_SCX_ERR_ARG;

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return KIRA_SCX_ERR_IO;

    ssize_t n;
    do {
        n = read(fd, raw, sizeof(raw));
    } while (n < 0 && errno == EINTR);
    close(fd);

    if (n <= 0 || (size_t)n > KIRA_SCX_SYSFS_MAX_LEN) {
        return KIRA_SCX_ERR_MALFORMED;
    }
    return kira_scx_parse_sysfs_state(raw, (size_t)n, out_state);
}

int kira_scx_guard_format_fallback(const kira_scx_guard_t *g,
                                   char *buf,
                                   size_t buf_sz) {
    static const char k_reasons[5][16] = {
        "none", "rss_ceiling", "rss_leak_delta", "spinloop_stall", "flap_lockout"
    };
    if (!g || !buf || buf_sz == 0u) return KIRA_SCX_ERR_ARG;
    unsigned ridx = (unsigned)g->last_reason;
    if (ridx >= 5u) ridx = 0u;

    int n = snprintf(buf, buf_sz,
        "{\"cmd\":\"KIRA_SCX_FALLBACK_EEVDF\",\"policy\":\"SCHED_OTHER\","
        "\"reason\":\"%s\",\"trips\":%u,\"latched\":%s,\"cooldown\":%u}",
        k_reasons[ridx],
        g->trip_count,
        g->latched_eevdf ? "true" : "false",
        g->cooldown_target);
    return (n < 0 || (size_t)n >= buf_sz) ? KIRA_SCX_ERR_BUF_SMALL : n;
}

int kira_scx_guard_selftest(void) {
    kira_scx_guard_t g;
    kira_scx_action_t act = KIRA_SCX_ACTION_NONE;
    kira_scx_sysfs_state_t st = KIRA_SCX_SYSFS_INVALID;
    char cmd[192];

    if (kira_scx_parse_sysfs_state("enabled\n", 8u, &st) != KIRA_SCX_OK ||
        st != KIRA_SCX_SYSFS_ENABLED ||
        kira_scx_parse_sysfs_state("evil\0x", 6u, &st) != KIRA_SCX_ERR_MALFORMED ||
        kira_scx_guard_init(&g, NULL) != KIRA_SCX_OK) {
        return -1;
    }

    kira_scx_sample_t s = { 1000u, 8u * 1024u * 1024u, 200u, 50u, KIRA_SCX_SYSFS_ENABLED };
    if (kira_scx_guard_step(&g, &s, &act) != KIRA_SCX_OK ||
        act != KIRA_SCX_ACTION_KEEP_SCX) return -1;

    s.timestamp_ms = 2000u;
    s.rss_bytes = KIRA_SCX_DEFAULT_MAX_RSS_BYTES + 1u;
    if (kira_scx_guard_step(&g, &s, &act) != KIRA_SCX_OK ||
        act != KIRA_SCX_FALLBACK_EEVDF ||
        g.last_reason != KIRA_SCX_REASON_RSS_CEILING ||
        kira_scx_guard_format_fallback(&g, cmd, sizeof(cmd)) <= 0 ||
        strstr(cmd, "KIRA_SCX_FALLBACK_EEVDF") == NULL) {
        return -1;
    }
    return 0;
}
