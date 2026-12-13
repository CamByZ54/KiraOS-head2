#include "kira_cgroup_io.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Internal overflow-safe integer helpers ---- */

static uint64_t kira_cgio_sat_add_u64(uint64_t a, uint64_t b) {
    if (UINT64_MAX - a < b) {
        return UINT64_MAX;
    }
    return a + b;
}

static uint64_t kira_cgio_sat_mul_u64(uint64_t a, uint64_t b) {
    if (a == 0U || b == 0U) {
        return 0U;
    }
    if (a > UINT64_MAX / b) {
        return UINT64_MAX;
    }
    return a * b;
}

static const char *kira_cgio_skip_ws(const char *p) {
    while (*p != '\0' && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static int kira_cgio_parse_u32_span(const char *start, size_t len, uint32_t *out) {
    if (start == NULL || len == 0U || out == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)start[i];
        if (!isdigit(c)) {
            return KIRA_CGIO_ERR_PARSE;
        }
        acc = acc * 10U + (uint64_t)(c - '0');
        if (acc > UINT32_MAX) {
            return KIRA_CGIO_ERR_RANGE;
        }
    }
    *out = (uint32_t)acc;
    return KIRA_CGIO_OK;
}

static int kira_cgio_parse_u64_span(const char *start, size_t len, uint64_t *out) {
    if (start == NULL || len == 0U || out == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)start[i];
        if (!isdigit(c)) {
            return KIRA_CGIO_ERR_PARSE;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (acc > (UINT64_MAX - digit) / 10U) {
            return KIRA_CGIO_ERR_RANGE;
        }
        acc = acc * 10U + digit;
    }
    *out = acc;
    return KIRA_CGIO_OK;
}

static int kira_cgio_parse_i64_span(const char *start, size_t len, int64_t *out) {
    if (start == NULL || len == 0U || out == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    size_t idx = 0U;
    bool neg = false;
    if (start[0] == '-') {
        neg = true;
        idx = 1U;
    } else if (start[0] == '+') {
        idx = 1U;
    }
    if (idx >= len) {
        return KIRA_CGIO_ERR_PARSE;
    }
    uint64_t mag = 0U;
    for (; idx < len; idx++) {
        unsigned char c = (unsigned char)start[idx];
        if (!isdigit(c)) {
            return KIRA_CGIO_ERR_PARSE;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (mag > (uint64_t)INT64_MAX / 10U) {
            mag = (uint64_t)INT64_MAX;
        } else {
            mag = mag * 10U + digit;
            if (mag > (uint64_t)INT64_MAX) {
                mag = (uint64_t)INT64_MAX;
            }
        }
    }
    *out = neg ? -(int64_t)mag : (int64_t)mag;
    return KIRA_CGIO_OK;
}

static int kira_cgio_parse_dev_token(const char *tok, size_t len, kira_cgio_dev_t *out_dev) {
    if (tok == NULL || len < 3U || out_dev == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    const char *colon = (const char *)memchr(tok, ':', len);
    if (colon == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    size_t maj_len = (size_t)(colon - tok);
    size_t min_len = len - maj_len - 1U;
    if (maj_len == 0U || min_len == 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }
    uint32_t major = 0U;
    uint32_t minor = 0U;
    int rc = kira_cgio_parse_u32_span(tok, maj_len, &major);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }
    rc = kira_cgio_parse_u32_span(colon + 1, min_len, &minor);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }
    out_dev->major = major;
    out_dev->minor = minor;
    return KIRA_CGIO_OK;
}

static int kira_cgio_parse_limit_val(const char *val, size_t len, uint64_t *out_val) {
    if (val == NULL || len == 0U || out_val == NULL) {
        return KIRA_CGIO_ERR_PARSE;
    }
    if (len == 3U && memcmp(val, "max", 3U) == 0) {
        *out_val = KIRA_CGIO_MAX_UNLIMITED;
        return KIRA_CGIO_OK;
    }
    uint64_t parsed = 0U;
    int rc = kira_cgio_parse_u64_span(val, len, &parsed);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }
    if (parsed == KIRA_CGIO_MAX_UNLIMITED) {
        return KIRA_CGIO_ERR_RANGE;
    }
    *out_val = parsed;
    return KIRA_CGIO_OK;
}

static size_t kira_cgio_next_token(const char **cursor, const char **tok_start) {
    const char *p = *cursor;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0' || *p == '\n' || *p == '\r') {
        *cursor = p;
        *tok_start = p;
        return 0U;
    }
    const char *start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
        p++;
    }
    *cursor = p;
    *tok_start = start;
    return (size_t)(p - start);
}

/* ---- Public weight & rule helpers ---- */

uint32_t kira_cgio_clamp_weight(int64_t raw_weight) {
    if (raw_weight < (int64_t)KIRA_CGIO_WEIGHT_MIN) {
        return KIRA_CGIO_WEIGHT_MIN;
    }
    if (raw_weight > (int64_t)KIRA_CGIO_WEIGHT_MAX) {
        return KIRA_CGIO_WEIGHT_MAX;
    }
    return (uint32_t)raw_weight;
}

void kira_cgio_rule_init_unlimited(kira_cgio_io_max_rule_t *rule,
                                   uint32_t major,
                                   uint32_t minor) {
    if (rule == NULL) {
        return;
    }
    rule->dev.major = major;
    rule->dev.minor = minor;
    rule->rbps = KIRA_CGIO_MAX_UNLIMITED;
    rule->wbps = KIRA_CGIO_MAX_UNLIMITED;
    rule->riops = KIRA_CGIO_MAX_UNLIMITED;
    rule->wiops = KIRA_CGIO_MAX_UNLIMITED;
}

/* ---- io.max parser & formatter ---- */

int kira_cgio_parse_io_max_line(const char *line, kira_cgio_io_max_rule_t *out_rule) {
    if (line == NULL || out_rule == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }

    const char *cursor = line;
    const char *tok = NULL;
    size_t tok_len = kira_cgio_next_token(&cursor, &tok);
    if (tok_len == 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }

    kira_cgio_io_max_rule_t parsed;
    kira_cgio_rule_init_unlimited(&parsed, 0U, 0U);

    int rc = kira_cgio_parse_dev_token(tok, tok_len, &parsed.dev);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }

    size_t kv_count = 0U;
    while ((tok_len = kira_cgio_next_token(&cursor, &tok)) > 0U) {
        const char *eq = (const char *)memchr(tok, '=', tok_len);
        if (eq == NULL) {
            return KIRA_CGIO_ERR_PARSE;
        }
        size_t key_len = (size_t)(eq - tok);
        const char *val = eq + 1;
        size_t val_len = tok_len - key_len - 1U;
        if (key_len == 0U || val_len == 0U) {
            return KIRA_CGIO_ERR_PARSE;
        }

        uint64_t limit_val = 0U;
        rc = kira_cgio_parse_limit_val(val, val_len, &limit_val);
        if (rc != KIRA_CGIO_OK) {
            return rc;
        }

        if (key_len == 4U && memcmp(tok, "rbps", 4U) == 0) {
            parsed.rbps = limit_val;
        } else if (key_len == 4U && memcmp(tok, "wbps", 4U) == 0) {
            parsed.wbps = limit_val;
        } else if (key_len == 5U && memcmp(tok, "riops", 5U) == 0) {
            parsed.riops = limit_val;
        } else if (key_len == 5U && memcmp(tok, "wiops", 5U) == 0) {
            parsed.wiops = limit_val;
        } else {
            return KIRA_CGIO_ERR_PARSE;
        }
        kv_count++;
    }

    if (kv_count == 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }

    *out_rule = parsed;
    return KIRA_CGIO_OK;
}

static void kira_cgio_fmt_limit(uint64_t val, char *buf, size_t buf_size) {
    if (val == KIRA_CGIO_MAX_UNLIMITED) {
        (void)snprintf(buf, buf_size, "max");
    } else {
        (void)snprintf(buf, buf_size, "%" PRIu64, val);
    }
}

int kira_cgio_format_io_max_line(const kira_cgio_io_max_rule_t *rule,
                                 char *out_buf,
                                 size_t out_size) {
    if (rule == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_CGIO_ERR_INVALID;
    }

    char rbps_s[32];
    char wbps_s[32];
    char riops_s[32];
    char wiops_s[32];
    kira_cgio_fmt_limit(rule->rbps, rbps_s, sizeof(rbps_s));
    kira_cgio_fmt_limit(rule->wbps, wbps_s, sizeof(wbps_s));
    kira_cgio_fmt_limit(rule->riops, riops_s, sizeof(riops_s));
    kira_cgio_fmt_limit(rule->wiops, wiops_s, sizeof(wiops_s));

    int n = snprintf(out_buf, out_size,
                     "%" PRIu32 ":%" PRIu32 " rbps=%s wbps=%s riops=%s wiops=%s",
                     rule->dev.major, rule->dev.minor,
                     rbps_s, wbps_s, riops_s, wiops_s);
    if (n < 0) {
        return KIRA_CGIO_ERR_IO;
    }
    if ((size_t)n >= out_size) {
        return KIRA_CGIO_ERR_NOSPC;
    }
    return n;
}

int kira_cgio_parse_io_max_table(const char *text, kira_cgio_io_max_table_t *out_table) {
    if (text == NULL || out_table == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }

    memset(out_table, 0, sizeof(*out_table));
    const char *p = text;

    while (*p != '\0') {
        const char *line_end = strchr(p, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - p) : strlen(p);

        char line_buf[256];
        if (line_len >= sizeof(line_buf)) {
            return KIRA_CGIO_ERR_NOSPC;
        }
        memcpy(line_buf, p, line_len);
        line_buf[line_len] = '\0';

        const char *trimmed = kira_cgio_skip_ws(line_buf);
        if (*trimmed != '\0' && *trimmed != '#') {
            if (out_table->count >= KIRA_CGIO_MAX_RULES) {
                return KIRA_CGIO_ERR_NOSPC;
            }
            kira_cgio_io_max_rule_t rule;
            int rc = kira_cgio_parse_io_max_line(trimmed, &rule);
            if (rc != KIRA_CGIO_OK) {
                return rc;
            }
            /* Update existing device rule in-place if duplicated, else append */
            bool updated = false;
            for (size_t i = 0U; i < out_table->count; i++) {
                if (out_table->rules[i].dev.major == rule.dev.major &&
                    out_table->rules[i].dev.minor == rule.dev.minor) {
                    out_table->rules[i] = rule;
                    updated = true;
                    break;
                }
            }
            if (!updated) {
                out_table->rules[out_table->count++] = rule;
            }
        }

        if (line_end == NULL) {
            break;
        }
        p = line_end + 1;
    }

    return KIRA_CGIO_OK;
}

int kira_cgio_format_io_max_table(const kira_cgio_io_max_table_t *table,
                                  char *out_buf,
                                  size_t out_size) {
    if (table == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_CGIO_ERR_INVALID;
    }
    if (table->count > KIRA_CGIO_MAX_RULES) {
        return KIRA_CGIO_ERR_INVALID;
    }

    size_t offset = 0U;
    out_buf[0] = '\0';
    for (size_t i = 0U; i < table->count; i++) {
        int written = kira_cgio_format_io_max_line(&table->rules[i],
                                                   out_buf + offset,
                                                   out_size - offset);
        if (written < 0) {
            return written;
        }
        offset += (size_t)written;
        if (offset + 2U > out_size) {
            return KIRA_CGIO_ERR_NOSPC;
        }
        out_buf[offset++] = '\n';
        out_buf[offset] = '\0';
    }
    return (int)offset;
}

/* ---- io.weight parser & formatter ---- */

int kira_cgio_parse_io_weight_line(const char *line,
                                   kira_cgio_io_weight_entry_t *out_entry) {
    if (line == NULL || out_entry == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }

    const char *cursor = line;
    const char *tok1 = NULL;
    size_t tok1_len = kira_cgio_next_token(&cursor, &tok1);
    if (tok1_len == 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }

    const char *tok2 = NULL;
    size_t tok2_len = kira_cgio_next_token(&cursor, &tok2);
    if (tok2_len == 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }

    /* Reject unexpected trailing tokens */
    const char *tok3 = NULL;
    if (kira_cgio_next_token(&cursor, &tok3) > 0U) {
        return KIRA_CGIO_ERR_PARSE;
    }

    kira_cgio_io_weight_entry_t parsed;
    memset(&parsed, 0, sizeof(parsed));

    if (tok1_len == 7U && memcmp(tok1, "default", 7U) == 0) {
        parsed.is_default = true;
    } else {
        parsed.is_default = false;
        int rc = kira_cgio_parse_dev_token(tok1, tok1_len, &parsed.dev);
        if (rc != KIRA_CGIO_OK) {
            return rc;
        }
    }

    int64_t raw_w = 0;
    int rc = kira_cgio_parse_i64_span(tok2, tok2_len, &raw_w);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }

    parsed.weight = kira_cgio_clamp_weight(raw_w);
    *out_entry = parsed;
    return KIRA_CGIO_OK;
}

int kira_cgio_format_io_weight_line(const kira_cgio_io_weight_entry_t *entry,
                                    char *out_buf,
                                    size_t out_size) {
    if (entry == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_CGIO_ERR_INVALID;
    }

    uint32_t clamped = kira_cgio_clamp_weight((int64_t)entry->weight);
    int n = 0;
    if (entry->is_default) {
        n = snprintf(out_buf, out_size, "default %" PRIu32, clamped);
    } else {
        n = snprintf(out_buf, out_size, "%" PRIu32 ":%" PRIu32 " %" PRIu32,
                     entry->dev.major, entry->dev.minor, clamped);
    }
    if (n < 0) {
        return KIRA_CGIO_ERR_IO;
    }
    if ((size_t)n >= out_size) {
        return KIRA_CGIO_ERR_NOSPC;
    }
    return n;
}

int kira_cgio_parse_io_weight_table(const char *text,
                                    kira_cgio_io_weight_table_t *out_table) {
    if (text == NULL || out_table == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }

    memset(out_table, 0, sizeof(*out_table));
    out_table->default_weight = KIRA_CGIO_WEIGHT_DEFAULT;

    const char *p = text;
    while (*p != '\0') {
        const char *line_end = strchr(p, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - p) : strlen(p);

        char line_buf[256];
        if (line_len >= sizeof(line_buf)) {
            return KIRA_CGIO_ERR_NOSPC;
        }
        memcpy(line_buf, p, line_len);
        line_buf[line_len] = '\0';

        const char *trimmed = kira_cgio_skip_ws(line_buf);
        if (*trimmed != '\0' && *trimmed != '#') {
            kira_cgio_io_weight_entry_t entry;
            int rc = kira_cgio_parse_io_weight_line(trimmed, &entry);
            if (rc != KIRA_CGIO_OK) {
                return rc;
            }
            if (entry.is_default) {
                out_table->has_default = true;
                out_table->default_weight = entry.weight;
            } else {
                bool updated = false;
                for (size_t i = 0U; i < out_table->override_count; i++) {
                    if (out_table->overrides[i].dev.major == entry.dev.major &&
                        out_table->overrides[i].dev.minor == entry.dev.minor) {
                        out_table->overrides[i] = entry;
                        updated = true;
                        break;
                    }
                }
                if (!updated) {
                    if (out_table->override_count >= KIRA_CGIO_MAX_RULES) {
                        return KIRA_CGIO_ERR_NOSPC;
                    }
                    out_table->overrides[out_table->override_count++] = entry;
                }
            }
        }

        if (line_end == NULL) {
            break;
        }
        p = line_end + 1;
    }

    return KIRA_CGIO_OK;
}

int kira_cgio_format_io_weight_table(const kira_cgio_io_weight_table_t *table,
                                     char *out_buf,
                                     size_t out_size) {
    if (table == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_CGIO_ERR_INVALID;
    }
    if (table->override_count > KIRA_CGIO_MAX_RULES) {
        return KIRA_CGIO_ERR_INVALID;
    }

    size_t offset = 0U;
    out_buf[0] = '\0';

    if (table->has_default) {
        kira_cgio_io_weight_entry_t def_entry;
        memset(&def_entry, 0, sizeof(def_entry));
        def_entry.is_default = true;
        def_entry.weight = kira_cgio_clamp_weight((int64_t)table->default_weight);

        int written = kira_cgio_format_io_weight_line(&def_entry,
                                                      out_buf + offset,
                                                      out_size - offset);
        if (written < 0) {
            return written;
        }
        offset += (size_t)written;
        if (offset + 2U > out_size) {
            return KIRA_CGIO_ERR_NOSPC;
        }
        out_buf[offset++] = '\n';
        out_buf[offset] = '\0';
    }

    for (size_t i = 0U; i < table->override_count; i++) {
        int written = kira_cgio_format_io_weight_line(&table->overrides[i],
                                                      out_buf + offset,
                                                      out_size - offset);
        if (written < 0) {
            return written;
        }
        offset += (size_t)written;
        if (offset + 2U > out_size) {
            return KIRA_CGIO_ERR_NOSPC;
        }
        out_buf[offset++] = '\n';
        out_buf[offset] = '\0';
    }

    return (int)offset;
}

uint32_t kira_cgio_weight_table_resolve(const kira_cgio_io_weight_table_t *table,
                                        uint32_t major,
                                        uint32_t minor) {
    if (table == NULL) {
        return KIRA_CGIO_WEIGHT_DEFAULT;
    }
    for (size_t i = 0U; i < table->override_count; i++) {
        if (table->overrides[i].dev.major == major &&
            table->overrides[i].dev.minor == minor) {
            return kira_cgio_clamp_weight((int64_t)table->overrides[i].weight);
        }
    }
    if (table->has_default) {
        return kira_cgio_clamp_weight((int64_t)table->default_weight);
    }
    return KIRA_CGIO_WEIGHT_DEFAULT;
}

/* ---- Dual Token-Bucket Bandwidth + IOPS Throttler ---- */

static void kira_cgio_channel_init(kira_cgio_channel_t *ch,
                                   uint64_t rate_per_sec,
                                   uint64_t burst_ms,
                                   uint64_t now_ms,
                                   bool is_iops) {
    ch->rate_per_sec = rate_per_sec;
    ch->last_ms = now_ms;

    if (rate_per_sec == KIRA_CGIO_MAX_UNLIMITED) {
        ch->capacity_milli = UINT64_MAX;
        ch->tokens_milli = UINT64_MAX;
        return;
    }
    if (rate_per_sec == 0U) {
        ch->capacity_milli = 0U;
        ch->tokens_milli = 0U;
        return;
    }

    /* rate_per_sec tokens/sec * burst_ms ms == rate_per_sec * burst_ms millitokens */
    uint64_t cap = kira_cgio_sat_mul_u64(rate_per_sec, burst_ms);
    /* Ensure at least 1 whole IOPS token capacity when rate > 0 */
    if (is_iops && cap < 1000U) {
        cap = 1000U;
    }
    ch->capacity_milli = cap;
    ch->tokens_milli = cap;
}

static void kira_cgio_channel_refill(kira_cgio_channel_t *ch, uint64_t now_ms) {
    if (ch->rate_per_sec == KIRA_CGIO_MAX_UNLIMITED || ch->rate_per_sec == 0U) {
        if (now_ms > ch->last_ms) {
            ch->last_ms = now_ms;
        }
        return;
    }
    if (now_ms <= ch->last_ms) {
        return;
    }
    uint64_t dt_ms = now_ms - ch->last_ms;
    uint64_t added_milli = kira_cgio_sat_mul_u64(dt_ms, ch->rate_per_sec);
    uint64_t next_tokens = kira_cgio_sat_add_u64(ch->tokens_milli, added_milli);
    ch->tokens_milli = (next_tokens > ch->capacity_milli) ? ch->capacity_milli : next_tokens;
    ch->last_ms = now_ms;
}

static uint64_t kira_cgio_channel_delay_ms(const kira_cgio_channel_t *ch, uint64_t cost_tokens) {
    if (cost_tokens == 0U || ch->rate_per_sec == KIRA_CGIO_MAX_UNLIMITED) {
        return 0U;
    }
    if (ch->rate_per_sec == 0U) {
        return KIRA_CGIO_DELAY_BLOCKED;
    }

    uint64_t need_milli = kira_cgio_sat_mul_u64(cost_tokens, 1000U);
    if (ch->tokens_milli >= need_milli) {
        return 0U;
    }

    uint64_t deficit_milli = need_milli - ch->tokens_milli;
    /* Refill rate is exactly ch->rate_per_sec millitokens per millisecond. */
    uint64_t delay = deficit_milli / ch->rate_per_sec;
    if ((deficit_milli % ch->rate_per_sec) != 0U) {
        delay = kira_cgio_sat_add_u64(delay, 1U);
    }
    return (delay == 0U) ? 1U : delay;
}

static void kira_cgio_channel_deduct(kira_cgio_channel_t *ch, uint64_t cost_tokens) {
    if (cost_tokens == 0U || ch->rate_per_sec == KIRA_CGIO_MAX_UNLIMITED) {
        return;
    }
    uint64_t need_milli = kira_cgio_sat_mul_u64(cost_tokens, 1000U);
    if (ch->tokens_milli >= need_milli) {
        ch->tokens_milli -= need_milli;
    } else {
        ch->tokens_milli = 0U;
    }
}

int kira_cgio_bucket_init(kira_cgio_bucket_t *bucket,
                          const kira_cgio_io_max_rule_t *rule,
                          uint64_t burst_ms,
                          uint64_t now_ms) {
    if (bucket == NULL || rule == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    memset(bucket, 0, sizeof(*bucket));
    bucket->rule = *rule;
    bucket->burst_ms = (burst_ms == 0U) ? KIRA_CGIO_DEFAULT_BURST_MS : burst_ms;

    kira_cgio_channel_init(&bucket->read_bps, rule->rbps, bucket->burst_ms, now_ms, false);
    kira_cgio_channel_init(&bucket->write_bps, rule->wbps, bucket->burst_ms, now_ms, false);
    kira_cgio_channel_init(&bucket->read_iops, rule->riops, bucket->burst_ms, now_ms, true);
    kira_cgio_channel_init(&bucket->write_iops, rule->wiops, bucket->burst_ms, now_ms, true);
    return KIRA_CGIO_OK;
}

int kira_cgio_bucket_reconfigure(kira_cgio_bucket_t *bucket,
                                 const kira_cgio_io_max_rule_t *rule,
                                 uint64_t burst_ms,
                                 uint64_t now_ms) {
    if (bucket == NULL || rule == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    kira_cgio_bucket_stats_t saved_stats = bucket->stats;
    int rc = kira_cgio_bucket_init(bucket, rule, burst_ms, now_ms);
    if (rc == KIRA_CGIO_OK) {
        bucket->stats = saved_stats;
    }
    return rc;
}

void kira_cgio_bucket_reset(kira_cgio_bucket_t *bucket, uint64_t now_ms) {
    if (bucket == NULL) {
        return;
    }
    kira_cgio_channel_init(&bucket->read_bps, bucket->rule.rbps, bucket->burst_ms, now_ms, false);
    kira_cgio_channel_init(&bucket->write_bps, bucket->rule.wbps, bucket->burst_ms, now_ms, false);
    kira_cgio_channel_init(&bucket->read_iops, bucket->rule.riops, bucket->burst_ms, now_ms, true);
    kira_cgio_channel_init(&bucket->write_iops, bucket->rule.wiops, bucket->burst_ms, now_ms, true);
}

uint64_t kira_cgio_bucket_consume(kira_cgio_bucket_t *bucket,
                                  uint64_t now_ms,
                                  uint64_t bytes,
                                  bool is_write) {
    if (bucket == NULL) {
        return KIRA_CGIO_DELAY_BLOCKED;
    }

    kira_cgio_channel_t *bw_ch = is_write ? &bucket->write_bps : &bucket->read_bps;
    kira_cgio_channel_t *iops_ch = is_write ? &bucket->write_iops : &bucket->read_iops;

    kira_cgio_channel_refill(bw_ch, now_ms);
    kira_cgio_channel_refill(iops_ch, now_ms);

    uint64_t bw_delay = kira_cgio_channel_delay_ms(bw_ch, bytes);
    uint64_t iops_delay = kira_cgio_channel_delay_ms(iops_ch, 1U);
    uint64_t req_delay = (bw_delay > iops_delay) ? bw_delay : iops_delay;

    if (req_delay == 0U) {
        kira_cgio_channel_deduct(bw_ch, bytes);
        kira_cgio_channel_deduct(iops_ch, 1U);
        bucket->stats.allowed_ops++;
        if (is_write) {
            bucket->stats.allowed_write_bytes =
                kira_cgio_sat_add_u64(bucket->stats.allowed_write_bytes, bytes);
        } else {
            bucket->stats.allowed_read_bytes =
                kira_cgio_sat_add_u64(bucket->stats.allowed_read_bytes, bytes);
        }
        return 0U;
    }

    bucket->stats.throttled_ops++;
    if (req_delay != KIRA_CGIO_DELAY_BLOCKED) {
        bucket->stats.total_delay_ms =
            kira_cgio_sat_add_u64(bucket->stats.total_delay_ms, req_delay);
        if (req_delay > bucket->stats.max_delay_ms) {
            bucket->stats.max_delay_ms = req_delay;
        }
    }
    return req_delay;
}

int kira_cgio_bucket_get_stats(const kira_cgio_bucket_t *bucket,
                               kira_cgio_bucket_stats_t *out_stats) {
    if (bucket == NULL || out_stats == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    *out_stats = bucket->stats;
    return KIRA_CGIO_OK;
}

/* ---- KiraOS NVMe Policy Engine ---- */

static void kira_cgio_load_mode_defaults(kira_cgio_policy_engine_t *engine,
                                         kira_cgio_mode_t mode,
                                         uint64_t now_ms) {
    uint32_t maj = engine->nvme_dev.major;
    uint32_t min = engine->nvme_dev.minor;

    /* 1. AAA Game class: always unrestricted bandwidth & IOPS */
    kira_cgio_io_max_rule_t game_rule;
    kira_cgio_rule_init_unlimited(&game_rule, maj, min);
    uint32_t game_w = (mode == KIRA_CGIO_MODE_AAA_GAMING) ? 10000U : 1000U;

    /* 2. Interactive UI/Audio class */
    kira_cgio_io_max_rule_t ui_rule;
    kira_cgio_rule_init_unlimited(&ui_rule, maj, min);
    uint32_t ui_w = 500U;
    if (mode == KIRA_CGIO_MODE_AAA_GAMING) {
        ui_rule.rbps = 268435456ULL;  /* 256 MiB/s */
        ui_rule.wbps = 134217728ULL;  /* 128 MiB/s */
        ui_rule.riops = 16000ULL;
        ui_rule.wiops = 8000ULL;
        ui_w = 500U;
    } else if (mode == KIRA_CGIO_MODE_BATTERY_SAVER) {
        ui_rule.rbps = 209715200ULL;  /* 200 MiB/s */
        ui_rule.wbps = 104857600ULL;  /* 100 MiB/s */
        ui_w = 400U;
    }

    /* 3. System daemons */
    kira_cgio_io_max_rule_t sys_rule;
    kira_cgio_rule_init_unlimited(&sys_rule, maj, min);
    uint32_t sys_w = 200U;
    if (mode == KIRA_CGIO_MODE_AAA_GAMING) {
        sys_rule.rbps = 104857600ULL; /* 100 MiB/s */
        sys_rule.wbps = 52428800ULL;  /* 50 MiB/s */
        sys_rule.riops = 4000ULL;
        sys_rule.wiops = 2000ULL;
        sys_w = 100U;
    } else if (mode == KIRA_CGIO_MODE_BATTERY_SAVER) {
        sys_rule.rbps = 157286400ULL; /* 150 MiB/s */
        sys_rule.wbps = 78643200ULL;  /* 75 MiB/s */
        sys_rule.riops = 8000ULL;
        sys_rule.wiops = 4000ULL;
        sys_w = 150U;
    }

    /* 4. Background tasks (updaters, indexers, cloud sync, telemetry) */
    kira_cgio_io_max_rule_t bg_rule;
    kira_cgio_rule_init_unlimited(&bg_rule, maj, min);
    uint32_t bg_w = 100U;
    if (mode == KIRA_CGIO_MODE_AAA_GAMING) {
        bg_rule.rbps = 26214400ULL;   /* 25 MiB/s */
        bg_rule.wbps = 10485760ULL;   /* 10 MiB/s */
        bg_rule.riops = 500ULL;
        bg_rule.wiops = 250ULL;
        bg_w = 10U;
    } else if (mode == KIRA_CGIO_MODE_BATTERY_SAVER) {
        bg_rule.rbps = 52428800ULL;   /* 50 MiB/s */
        bg_rule.wbps = 26214400ULL;   /* 25 MiB/s */
        bg_rule.riops = 1500ULL;
        bg_rule.wiops = 750ULL;
        bg_w = 25U;
    } else {
        bg_rule.rbps = 209715200ULL;  /* 200 MiB/s */
        bg_rule.wbps = 104857600ULL;  /* 100 MiB/s */
        bg_rule.riops = 8000ULL;
        bg_rule.wiops = 4000ULL;
        bg_w = 50U;
    }

    engine->mode = mode;

    const kira_cgio_io_max_rule_t rules[KIRA_CGIO_CLASS_COUNT] = {
        game_rule, ui_rule, sys_rule, bg_rule
    };
    const uint32_t weights[KIRA_CGIO_CLASS_COUNT] = {
        game_w, ui_w, sys_w, bg_w
    };

    for (size_t i = 0U; i < KIRA_CGIO_CLASS_COUNT; i++) {
        engine->classes[i].rule = rules[i];
        engine->classes[i].weight = kira_cgio_clamp_weight((int64_t)weights[i]);
        (void)kira_cgio_bucket_reconfigure(&engine->classes[i].bucket,
                                           &engine->classes[i].rule,
                                           engine->burst_ms,
                                           now_ms);
    }
}

int kira_cgio_policy_init(kira_cgio_policy_engine_t *engine,
                          uint32_t nvme_major,
                          uint32_t nvme_minor,
                          kira_cgio_mode_t mode,
                          uint64_t now_ms) {
    if (engine == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    if (mode != KIRA_CGIO_MODE_BALANCED &&
        mode != KIRA_CGIO_MODE_AAA_GAMING &&
        mode != KIRA_CGIO_MODE_BATTERY_SAVER) {
        return KIRA_CGIO_ERR_INVALID;
    }

    memset(engine, 0, sizeof(*engine));
    engine->nvme_dev.major = nvme_major;
    engine->nvme_dev.minor = nvme_minor;
    engine->burst_ms = KIRA_CGIO_DEFAULT_BURST_MS;
    kira_cgio_load_mode_defaults(engine, mode, now_ms);
    return KIRA_CGIO_OK;
}

int kira_cgio_policy_set_mode(kira_cgio_policy_engine_t *engine,
                              kira_cgio_mode_t mode,
                              uint64_t now_ms) {
    if (engine == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    if (mode != KIRA_CGIO_MODE_BALANCED &&
        mode != KIRA_CGIO_MODE_AAA_GAMING &&
        mode != KIRA_CGIO_MODE_BATTERY_SAVER) {
        return KIRA_CGIO_ERR_INVALID;
    }
    kira_cgio_load_mode_defaults(engine, mode, now_ms);
    return KIRA_CGIO_OK;
}

int kira_cgio_policy_set_class_rule(kira_cgio_policy_engine_t *engine,
                                    kira_cgio_class_t cls,
                                    const kira_cgio_io_max_rule_t *rule,
                                    int64_t raw_weight,
                                    uint64_t now_ms) {
    if (engine == NULL || rule == NULL || (unsigned int)cls >= KIRA_CGIO_CLASS_COUNT) {
        return KIRA_CGIO_ERR_INVALID;
    }
    engine->classes[cls].rule = *rule;
    engine->classes[cls].weight = kira_cgio_clamp_weight(raw_weight);
    return kira_cgio_bucket_reconfigure(&engine->classes[cls].bucket,
                                        &engine->classes[cls].rule,
                                        engine->burst_ms,
                                        now_ms);
}

uint64_t kira_cgio_policy_consume(kira_cgio_policy_engine_t *engine,
                                  kira_cgio_class_t cls,
                                  uint64_t now_ms,
                                  uint64_t bytes,
                                  bool is_write) {
    if (engine == NULL || (unsigned int)cls >= KIRA_CGIO_CLASS_COUNT) {
        return KIRA_CGIO_DELAY_BLOCKED;
    }
    return kira_cgio_bucket_consume(&engine->classes[cls].bucket, now_ms, bytes, is_write);
}

int kira_cgio_policy_render_io_max(const kira_cgio_policy_engine_t *engine,
                                   kira_cgio_class_t cls,
                                   char *out_buf,
                                   size_t out_size) {
    if (engine == NULL || (unsigned int)cls >= KIRA_CGIO_CLASS_COUNT) {
        return KIRA_CGIO_ERR_INVALID;
    }
    return kira_cgio_format_io_max_line(&engine->classes[cls].rule, out_buf, out_size);
}

int kira_cgio_policy_render_io_weight(const kira_cgio_policy_engine_t *engine,
                                      kira_cgio_class_t cls,
                                      char *out_buf,
                                      size_t out_size) {
    if (engine == NULL || (unsigned int)cls >= KIRA_CGIO_CLASS_COUNT) {
        return KIRA_CGIO_ERR_INVALID;
    }
    kira_cgio_io_weight_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));
    tbl.has_default = true;
    tbl.default_weight = engine->classes[cls].weight;
    tbl.override_count = 1U;
    tbl.overrides[0].is_default = false;
    tbl.overrides[0].dev = engine->nvme_dev;
    tbl.overrides[0].weight = engine->classes[cls].weight;
    return kira_cgio_format_io_weight_table(&tbl, out_buf, out_size);
}

/* ---- File I/O helpers for cgroup v2 sysfs or test directories ---- */

static int kira_cgio_write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return KIRA_CGIO_ERR_IO;
    }
    size_t len = strlen(content);
    size_t written = fwrite(content, 1U, len, fp);
    int close_rc = fclose(fp);
    if (written != len || close_rc != 0) {
        return KIRA_CGIO_ERR_IO;
    }
    return KIRA_CGIO_OK;
}

static int kira_cgio_read_text_file(const char *path, char *buf, size_t buf_size) {
    if (path == NULL || buf == NULL || buf_size < 2U) {
        return KIRA_CGIO_ERR_INVALID;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return (errno == ENOENT) ? KIRA_CGIO_ERR_NOTFOUND : KIRA_CGIO_ERR_IO;
    }
    size_t n = fread(buf, 1U, buf_size - 1U, fp);
    int err = ferror(fp);
    (void)fclose(fp);
    if (err != 0) {
        return KIRA_CGIO_ERR_IO;
    }
    buf[n] = '\0';
    return KIRA_CGIO_OK;
}

int kira_cgio_policy_apply_cgroup_dir(const kira_cgio_policy_engine_t *engine,
                                      kira_cgio_class_t cls,
                                      const char *cgroup_dir) {
    if (engine == NULL || cgroup_dir == NULL || cgroup_dir[0] == '\0' ||
        (unsigned int)cls >= KIRA_CGIO_CLASS_COUNT) {
        return KIRA_CGIO_ERR_INVALID;
    }

    char max_line[256];
    int n = kira_cgio_policy_render_io_max(engine, cls, max_line, sizeof(max_line) - 1U);
    if (n < 0) {
        return n;
    }
    max_line[n] = '\n';
    max_line[n + 1] = '\0';

    char weight_buf[256];
    n = kira_cgio_policy_render_io_weight(engine, cls, weight_buf, sizeof(weight_buf));
    if (n < 0) {
        return n;
    }

    char path_buf[512];
    int pn = snprintf(path_buf, sizeof(path_buf), "%s/io.max", cgroup_dir);
    if (pn < 0 || (size_t)pn >= sizeof(path_buf)) {
        return KIRA_CGIO_ERR_NOSPC;
    }
    int rc = kira_cgio_write_text_file(path_buf, max_line);
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }

    pn = snprintf(path_buf, sizeof(path_buf), "%s/io.weight", cgroup_dir);
    if (pn < 0 || (size_t)pn >= sizeof(path_buf)) {
        return KIRA_CGIO_ERR_NOSPC;
    }
    return kira_cgio_write_text_file(path_buf, weight_buf);
}

int kira_cgio_read_io_max_file(const char *path, kira_cgio_io_max_table_t *out_table) {
    if (path == NULL || out_table == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    char buf[4096];
    int rc = kira_cgio_read_text_file(path, buf, sizeof(buf));
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }
    return kira_cgio_parse_io_max_table(buf, out_table);
}

int kira_cgio_read_io_weight_file(const char *path,
                                  kira_cgio_io_weight_table_t *out_table) {
    if (path == NULL || out_table == NULL) {
        return KIRA_CGIO_ERR_INVALID;
    }
    char buf[4096];
    int rc = kira_cgio_read_text_file(path, buf, sizeof(buf));
    if (rc != KIRA_CGIO_OK) {
        return rc;
    }
    return kira_cgio_parse_io_weight_table(buf, out_table);
}

const char *kira_cgio_class_name(kira_cgio_class_t cls) {
    switch (cls) {
        case KIRA_CGIO_CLASS_AAA_GAME:    return "aaa_game";
        case KIRA_CGIO_CLASS_INTERACTIVE: return "interactive";
        case KIRA_CGIO_CLASS_SYSTEM:      return "system";
        case KIRA_CGIO_CLASS_BACKGROUND:  return "background";
        default:                          return "unknown";
    }
}

const char *kira_cgio_mode_name(kira_cgio_mode_t mode) {
    switch (mode) {
        case KIRA_CGIO_MODE_BALANCED:      return "balanced";
        case KIRA_CGIO_MODE_AAA_GAMING:    return "aaa_gaming";
        case KIRA_CGIO_MODE_BATTERY_SAVER: return "battery_saver";
        default:                           return "unknown";
    }
}
