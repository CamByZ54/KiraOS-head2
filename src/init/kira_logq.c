/*
 * kira_logq.c — KiraOS v1.9.0 Structured Log Query & Filter Engine
 *
 * Pure ISO C11 implementation with zero external dependencies and zero heap
 * allocations.
 */
#include "kira_logq.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal Pure-C11 ASCII & Bounded String Helpers
 * ------------------------------------------------------------------------- */

static unsigned char ascii_tolower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ascii_isspace(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static int ascii_strcasecmp(const char *a, const char *b) {
    if (a == b) {
        return 0;
    }
    if (!a) {
        return -1;
    }
    if (!b) {
        return 1;
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = ascii_tolower((unsigned char)*a);
        unsigned char cb = ascii_tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)ascii_tolower((unsigned char)*a) - (int)ascii_tolower((unsigned char)*b);
}

static bool starts_with(const char *str, const char *prefix, bool case_insensitive) {
    if (!prefix || prefix[0] == '\0') {
        return true;
    }
    if (!str) {
        return false;
    }
    while (*prefix != '\0') {
        if (*str == '\0') {
            return false;
        }
        if (case_insensitive) {
            if (ascii_tolower((unsigned char)*str) != ascii_tolower((unsigned char)*prefix)) {
                return false;
            }
        } else {
            if (*str != *prefix) {
                return false;
            }
        }
        str++;
        prefix++;
    }
    return true;
}

static bool contains_substr_ci(const char *haystack, const char *needle) {
    if (!needle || needle[0] == '\0') {
        return true;
    }
    if (!haystack) {
        return false;
    }
    unsigned char first = ascii_tolower((unsigned char)needle[0]);
    for (const char *p = haystack; *p != '\0'; p++) {
        if (ascii_tolower((unsigned char)*p) != first) {
            continue;
        }
        const char *h = p + 1;
        const char *n = needle + 1;
        while (*n != '\0' && *h != '\0' &&
               ascii_tolower((unsigned char)*h) == ascii_tolower((unsigned char)*n)) {
            h++;
            n++;
        }
        if (*n == '\0') {
            return true;
        }
    }
    return false;
}

static void copy_sanitized(char *dst, size_t dst_size, const char *src, const char *fallback) {
    if (!dst || dst_size == 0) {
        return;
    }
    const char *in = (src && src[0] != '\0') ? src : fallback;
    if (!in) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; i + 1u < dst_size && in[i] != '\0'; i++) {
        char c = in[i];
        if (c == '\r' || c == '\n') {
            c = ' ';
        }
        dst[i] = c;
    }
    dst[i] = '\0';
}

static bool level_is_valid(kira_logq_level_t level) {
    return (int)level >= (int)KIRA_LOGQ_DEBUG && (int)level <= (int)KIRA_LOGQ_ERROR;
}

static bool parse_u64_strict(const char *s, uint64_t *out_val) {
    if (!s || s[0] == '\0' || !out_val) {
        return false;
    }
    uint64_t acc = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < (unsigned char)'0' || c > (unsigned char)'9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - (unsigned char)'0');
        if (acc > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        acc = acc * 10u + digit;
    }
    *out_val = acc;
    return true;
}

static bool parse_bool_strict(const char *s, bool *out_val) {
    if (!s || !out_val) {
        return false;
    }
    if (ascii_strcasecmp(s, "1") == 0 || ascii_strcasecmp(s, "true") == 0 ||
        ascii_strcasecmp(s, "yes") == 0 || ascii_strcasecmp(s, "on") == 0) {
        *out_val = true;
        return true;
    }
    if (ascii_strcasecmp(s, "0") == 0 || ascii_strcasecmp(s, "false") == 0 ||
        ascii_strcasecmp(s, "no") == 0 || ascii_strcasecmp(s, "off") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Level & Filter Utilities
 * ------------------------------------------------------------------------- */

void kira_logq_filter_init(kira_logq_filter_t *filter) {
    if (!filter) {
        return;
    }
    memset(filter, 0, sizeof(*filter));
    filter->min_level = KIRA_LOGQ_DEBUG;
    filter->max_level = KIRA_LOGQ_ERROR;
}

int kira_logq_validate_filter(const kira_logq_filter_t *filter) {
    if (!filter) {
        return KIRA_LOGQ_OK;
    }
    if (!level_is_valid(filter->min_level)) {
        return KIRA_LOGQ_ERR_RANGE;
    }
    if (filter->has_max_level) {
        if (!level_is_valid(filter->max_level)) {
            return KIRA_LOGQ_ERR_RANGE;
        }
        if (filter->min_level > filter->max_level) {
            return KIRA_LOGQ_ERR_RANGE;
        }
    }
    if ((filter->has_until_ms || filter->until_ms > 0u) &&
        filter->since_ms > filter->until_ms) {
        return KIRA_LOGQ_ERR_RANGE;
    }
    return KIRA_LOGQ_OK;
}

const char *kira_logq_level_to_str(kira_logq_level_t level) {
    switch (level) {
        case KIRA_LOGQ_DEBUG: return "DEBUG";
        case KIRA_LOGQ_INFO:  return "INFO";
        case KIRA_LOGQ_WARN:  return "WARN";
        case KIRA_LOGQ_ERROR: return "ERROR";
        default:              return "UNKNOWN";
    }
}

int kira_logq_level_from_str(const char *str, kira_logq_level_t *out_level) {
    if (!str || !out_level) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    if (ascii_strcasecmp(str, "DEBUG") == 0 || ascii_strcasecmp(str, "DBG") == 0) {
        *out_level = KIRA_LOGQ_DEBUG;
        return KIRA_LOGQ_OK;
    }
    if (ascii_strcasecmp(str, "INFO") == 0 || ascii_strcasecmp(str, "INF") == 0) {
        *out_level = KIRA_LOGQ_INFO;
        return KIRA_LOGQ_OK;
    }
    if (ascii_strcasecmp(str, "WARN") == 0 || ascii_strcasecmp(str, "WARNING") == 0) {
        *out_level = KIRA_LOGQ_WARN;
        return KIRA_LOGQ_OK;
    }
    if (ascii_strcasecmp(str, "ERROR") == 0 || ascii_strcasecmp(str, "ERR") == 0) {
        *out_level = KIRA_LOGQ_ERROR;
        return KIRA_LOGQ_OK;
    }
    return KIRA_LOGQ_ERR_INVAL;
}

bool kira_logq_entry_matches(const kira_logq_entry_t *entry,
                             const kira_logq_filter_t *filter) {
    if (!entry) {
        return false;
    }
    if (!filter) {
        return true;
    }
    /* Severity lower bound */
    if (entry->level < filter->min_level) {
        return false;
    }
    /* Optional severity upper bound */
    if (filter->has_max_level && entry->level > filter->max_level) {
        return false;
    }
    /* Monotonic time range [since_ms, until_ms] */
    if (entry->mono_ms < filter->since_ms) {
        return false;
    }
    if ((filter->has_until_ms || filter->until_ms > 0u) &&
        entry->mono_ms > filter->until_ms) {
        return false;
    }
    /* Unit / tag prefix */
    if (filter->unit_prefix && filter->unit_prefix[0] != '\0') {
        if (!starts_with(entry->unit, filter->unit_prefix, filter->unit_case_insensitive)) {
            return false;
        }
    }
    /* Case-insensitive message substring */
    if (filter->msg_substr && filter->msg_substr[0] != '\0') {
        if (!contains_substr_ci(entry->message, filter->msg_substr)) {
            return false;
        }
    }
    return true;
}

int kira_logq_parse_query(const char *query_str,
                          kira_logq_filter_t *out_filter,
                          char *scratch,
                          size_t scratch_size) {
    if (!out_filter) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    kira_logq_filter_init(out_filter);
    if (!query_str || query_str[0] == '\0') {
        return KIRA_LOGQ_OK;
    }

    size_t scratch_used = 0;
    const char *p = query_str;

    while (*p != '\0') {
        while (*p != '\0' && ascii_isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        /* Extract key up to '=' */
        const char *key_start = p;
        while (*p != '\0' && *p != '=' && !ascii_isspace((unsigned char)*p)) {
            p++;
        }
        size_t key_len = (size_t)(p - key_start);
        if (key_len == 0u || *p != '=') {
            return KIRA_LOGQ_ERR_SYNTAX;
        }
        p++; /* skip '=' */

        char key_buf[32];
        if (key_len >= sizeof(key_buf)) {
            return KIRA_LOGQ_ERR_SYNTAX;
        }
        memcpy(key_buf, key_start, key_len);
        key_buf[key_len] = '\0';

        /* Extract value (quoted or bare token) into a temporary buffer */
        char val_tmp[KIRA_LOGQ_MSG_MAX];
        size_t val_len = 0;

        if (*p == '"') {
            p++; /* skip opening quote */
            bool closed = false;
            while (*p != '\0') {
                if (*p == '\\') {
                    p++;
                    if (*p == '\0') {
                        return KIRA_LOGQ_ERR_SYNTAX;
                    }
                    if (val_len + 1u >= sizeof(val_tmp)) {
                        return KIRA_LOGQ_ERR_NOMEM;
                    }
                    val_tmp[val_len++] = *p++;
                } else if (*p == '"') {
                    p++; /* skip closing quote */
                    closed = true;
                    break;
                } else {
                    if (val_len + 1u >= sizeof(val_tmp)) {
                        return KIRA_LOGQ_ERR_NOMEM;
                    }
                    val_tmp[val_len++] = *p++;
                }
            }
            if (!closed) {
                return KIRA_LOGQ_ERR_SYNTAX;
            }
            if (*p != '\0' && !ascii_isspace((unsigned char)*p)) {
                return KIRA_LOGQ_ERR_SYNTAX;
            }
        } else {
            while (*p != '\0' && !ascii_isspace((unsigned char)*p)) {
                if (val_len + 1u >= sizeof(val_tmp)) {
                    return KIRA_LOGQ_ERR_NOMEM;
                }
                val_tmp[val_len++] = *p++;
            }
        }
        val_tmp[val_len] = '\0';

        /* Apply key=value to filter */
        if (ascii_strcasecmp(key_buf, "level") == 0 ||
            ascii_strcasecmp(key_buf, "min_level") == 0) {
            kira_logq_level_t lvl;
            if (kira_logq_level_from_str(val_tmp, &lvl) != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->min_level = lvl;
        } else if (ascii_strcasecmp(key_buf, "max_level") == 0) {
            kira_logq_level_t lvl;
            if (kira_logq_level_from_str(val_tmp, &lvl) != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->has_max_level = true;
            out_filter->max_level = lvl;
        } else if (ascii_strcasecmp(key_buf, "unit") == 0 ||
                   ascii_strcasecmp(key_buf, "tag") == 0) {
            if (!scratch || scratch_size - scratch_used < val_len + 1u) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
            char *dst = scratch + scratch_used;
            memcpy(dst, val_tmp, val_len + 1u);
            scratch_used += val_len + 1u;
            out_filter->unit_prefix = dst;
        } else if (ascii_strcasecmp(key_buf, "unit_ci") == 0) {
            bool flag = false;
            if (!parse_bool_strict(val_tmp, &flag)) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->unit_case_insensitive = flag;
        } else if (ascii_strcasecmp(key_buf, "since") == 0 ||
                   ascii_strcasecmp(key_buf, "since_ms") == 0) {
            uint64_t ms = 0;
            if (!parse_u64_strict(val_tmp, &ms)) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->since_ms = ms;
        } else if (ascii_strcasecmp(key_buf, "until") == 0 ||
                   ascii_strcasecmp(key_buf, "until_ms") == 0) {
            uint64_t ms = 0;
            if (!parse_u64_strict(val_tmp, &ms)) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->until_ms = ms;
            out_filter->has_until_ms = true;
        } else if (ascii_strcasecmp(key_buf, "msg") == 0 ||
                   ascii_strcasecmp(key_buf, "contains") == 0) {
            if (!scratch || scratch_size - scratch_used < val_len + 1u) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
            char *dst = scratch + scratch_used;
            memcpy(dst, val_tmp, val_len + 1u);
            scratch_used += val_len + 1u;
            out_filter->msg_substr = dst;
        } else if (ascii_strcasecmp(key_buf, "limit") == 0) {
            uint64_t n = 0;
            if (!parse_u64_strict(val_tmp, &n) || n > (uint64_t)SIZE_MAX) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->limit = (size_t)n;
        } else if (ascii_strcasecmp(key_buf, "offset") == 0) {
            uint64_t n = 0;
            if (!parse_u64_strict(val_tmp, &n) || n > (uint64_t)SIZE_MAX) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->offset = (size_t)n;
        } else if (ascii_strcasecmp(key_buf, "reverse") == 0) {
            bool flag = false;
            if (!parse_bool_strict(val_tmp, &flag)) {
                return KIRA_LOGQ_ERR_INVAL;
            }
            out_filter->reverse = flag;
        } else if (ascii_strcasecmp(key_buf, "order") == 0) {
            if (ascii_strcasecmp(val_tmp, "desc") == 0) {
                out_filter->reverse = true;
            } else if (ascii_strcasecmp(val_tmp, "asc") == 0) {
                out_filter->reverse = false;
            } else {
                return KIRA_LOGQ_ERR_INVAL;
            }
        } else {
            return KIRA_LOGQ_ERR_SYNTAX;
        }
    }

    return kira_logq_validate_filter(out_filter);
}

/* -------------------------------------------------------------------------
 * Ring Store API
 * ------------------------------------------------------------------------- */

int kira_logq_store_init(kira_logq_store_t *store,
                         kira_logq_entry_t *backing,
                         size_t capacity) {
    if (!store || !backing || capacity == 0u) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    memset(store, 0, sizeof(*store));
    memset(backing, 0, capacity * sizeof(kira_logq_entry_t));
    store->entries = backing;
    store->capacity = capacity;
    store->next_seq = 1u;
    return KIRA_LOGQ_OK;
}

void kira_logq_store_clear(kira_logq_store_t *store) {
    if (!store) {
        return;
    }
    store->write_idx = 0u;
    store->count = 0u;
}

int kira_logq_store_push(kira_logq_store_t *store,
                         uint64_t mono_ms,
                         kira_logq_level_t level,
                         uint32_t pid,
                         const char *unit,
                         const char *message) {
    if (!store || !store->entries || store->capacity == 0u || !level_is_valid(level)) {
        return KIRA_LOGQ_ERR_INVAL;
    }

    kira_logq_entry_t *slot = &store->entries[store->write_idx];
    slot->seq = store->next_seq++;
    slot->mono_ms = mono_ms;
    slot->level = level;
    slot->pid = pid;
    copy_sanitized(slot->unit, sizeof(slot->unit), unit, "core");
    copy_sanitized(slot->message, sizeof(slot->message), message, "");

    store->write_idx = (store->write_idx + 1u) % store->capacity;
    if (store->count < store->capacity) {
        store->count++;
    } else {
        store->total_evicted++;
    }
    store->total_pushed++;
    return KIRA_LOGQ_OK;
}

size_t kira_logq_store_count(const kira_logq_store_t *store) {
    if (!store) {
        return 0u;
    }
    return store->count;
}

const kira_logq_entry_t *kira_logq_store_get(const kira_logq_store_t *store,
                                             size_t index) {
    if (!store || !store->entries || store->capacity == 0u || index >= store->count) {
        return NULL;
    }
    size_t oldest = (store->count < store->capacity) ? 0u : store->write_idx;
    size_t pos = (oldest + index) % store->capacity;
    return &store->entries[pos];
}

int kira_logq_store_stats(const kira_logq_store_t *store,
                          kira_logq_stats_t *out_stats) {
    if (!store || !out_stats) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->capacity = store->capacity;
    out_stats->count = store->count;
    out_stats->total_pushed = store->total_pushed;
    out_stats->total_evicted = store->total_evicted;

    for (size_t i = 0; i < store->count; i++) {
        const kira_logq_entry_t *e = kira_logq_store_get(store, i);
        if (!e) {
            continue;
        }
        if (i == 0u) {
            out_stats->oldest_ms = e->mono_ms;
        }
        out_stats->newest_ms = e->mono_ms;
        if (level_is_valid(e->level)) {
            out_stats->active_by_level[(size_t)e->level]++;
        }
    }
    return KIRA_LOGQ_OK;
}

/* -------------------------------------------------------------------------
 * Query & Pagination API
 * ------------------------------------------------------------------------- */

static void apply_match(const kira_logq_entry_t *entry,
                        const kira_logq_filter_t *filter,
                        kira_logq_entry_t *out_entries,
                        size_t max_collect,
                        kira_logq_result_t *res) {
    if (!kira_logq_entry_matches(entry, filter)) {
        return;
    }

    size_t match_idx = res->total_matched;
    res->total_matched++;
    if (level_is_valid(entry->level)) {
        res->matched_by_level[(size_t)entry->level]++;
    }

    size_t offset = filter ? filter->offset : 0u;
    if (match_idx < offset) {
        res->skipped++;
        return;
    }

    if (out_entries && res->returned < max_collect) {
        out_entries[res->returned] = *entry;
        res->returned++;
    } else {
        res->has_more = true;
    }
}

static size_t compute_max_collect(const kira_logq_filter_t *filter,
                                  const kira_logq_entry_t *out_entries,
                                  size_t out_cap) {
    if (!out_entries || out_cap == 0u) {
        return 0u;
    }
    if (filter && filter->limit > 0u && filter->limit < out_cap) {
        return filter->limit;
    }
    return out_cap;
}

int kira_logq_query_slice(const kira_logq_entry_t *entries,
                          size_t count,
                          const kira_logq_filter_t *filter,
                          kira_logq_entry_t *out_entries,
                          size_t out_cap,
                          kira_logq_result_t *out_result) {
    if (count > 0u && !entries) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    if (out_cap > 0u && !out_entries) {
        return KIRA_LOGQ_ERR_INVAL;
    }

    kira_logq_result_t res;
    memset(&res, 0, sizeof(res));

    size_t max_collect = compute_max_collect(filter, out_entries, out_cap);
    bool reverse = filter ? filter->reverse : false;

    if (!reverse) {
        for (size_t i = 0; i < count; i++) {
            apply_match(&entries[i], filter, out_entries, max_collect, &res);
        }
    } else {
        for (size_t i = count; i > 0u; i--) {
            apply_match(&entries[i - 1u], filter, out_entries, max_collect, &res);
        }
    }

    if (out_result) {
        *out_result = res;
    }
    return KIRA_LOGQ_OK;
}

int kira_logq_store_query(const kira_logq_store_t *store,
                          const kira_logq_filter_t *filter,
                          kira_logq_entry_t *out_entries,
                          size_t out_cap,
                          kira_logq_result_t *out_result) {
    if (!store) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    if (out_cap > 0u && !out_entries) {
        return KIRA_LOGQ_ERR_INVAL;
    }

    kira_logq_result_t res;
    memset(&res, 0, sizeof(res));

    size_t max_collect = compute_max_collect(filter, out_entries, out_cap);
    bool reverse = filter ? filter->reverse : false;
    size_t n = store->count;

    if (!reverse) {
        for (size_t i = 0; i < n; i++) {
            const kira_logq_entry_t *e = kira_logq_store_get(store, i);
            if (e) {
                apply_match(e, filter, out_entries, max_collect, &res);
            }
        }
    } else {
        for (size_t i = n; i > 0u; i--) {
            const kira_logq_entry_t *e = kira_logq_store_get(store, i - 1u);
            if (e) {
                apply_match(e, filter, out_entries, max_collect, &res);
            }
        }
    }

    if (out_result) {
        *out_result = res;
    }
    return KIRA_LOGQ_OK;
}

/* -------------------------------------------------------------------------
 * Formatting API
 * ------------------------------------------------------------------------- */

int kira_logq_format_entry(const kira_logq_entry_t *entry,
                           char *buf,
                           size_t buf_size) {
    if (!entry || !buf || buf_size == 0u) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    uint64_t secs = entry->mono_ms / 1000u;
    uint64_t ms = entry->mono_ms % 1000u;
    const char *lvl = kira_logq_level_to_str(entry->level);

    int written = snprintf(buf, buf_size,
                           "[%6llu.%03llu] #%06llu [%-5s] [%s] (pid=%u) %s",
                           (unsigned long long)secs,
                           (unsigned long long)ms,
                           (unsigned long long)entry->seq,
                           lvl,
                           entry->unit,
                           (unsigned int)entry->pid,
                           entry->message);
    if (written < 0) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    if ((size_t)written >= buf_size) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    return written;
}

static int json_append_raw(char *buf, size_t buf_size, size_t *pos, const char *s) {
    while (*s != '\0') {
        if (*pos + 1u >= buf_size) {
            return KIRA_LOGQ_ERR_NOMEM;
        }
        buf[(*pos)++] = *s++;
    }
    buf[*pos] = '\0';
    return KIRA_LOGQ_OK;
}

static int json_append_escaped(char *buf, size_t buf_size, size_t *pos, const char *s) {
    if (json_append_raw(buf, buf_size, pos, "\"") != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char esc[3] = { '\\', (char)c, '\0' };
            if (json_append_raw(buf, buf_size, pos, esc) != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c == '\b') {
            if (json_append_raw(buf, buf_size, pos, "\\b") != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c == '\f') {
            if (json_append_raw(buf, buf_size, pos, "\\f") != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c == '\n') {
            if (json_append_raw(buf, buf_size, pos, "\\n") != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c == '\r') {
            if (json_append_raw(buf, buf_size, pos, "\\r") != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c == '\t') {
            if (json_append_raw(buf, buf_size, pos, "\\t") != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else if (c < 0x20u) {
            char uesc[7];
            snprintf(uesc, sizeof(uesc), "\\u%04x", (unsigned int)c);
            if (json_append_raw(buf, buf_size, pos, uesc) != KIRA_LOGQ_OK) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
        } else {
            if (*pos + 1u >= buf_size) {
                return KIRA_LOGQ_ERR_NOMEM;
            }
            buf[(*pos)++] = (char)c;
        }
    }
    return json_append_raw(buf, buf_size, pos, "\"");
}

int kira_logq_format_json(const kira_logq_entry_t *entry,
                          char *buf,
                          size_t buf_size) {
    if (!entry || !buf || buf_size == 0u) {
        return KIRA_LOGQ_ERR_INVAL;
    }

    char head[160];
    int hlen = snprintf(head, sizeof(head),
                        "{\"seq\":%llu,\"mono_ms\":%llu,\"level\":\"%s\",\"pid\":%u,\"unit\":",
                        (unsigned long long)entry->seq,
                        (unsigned long long)entry->mono_ms,
                        kira_logq_level_to_str(entry->level),
                        (unsigned int)entry->pid);
    if (hlen < 0 || (size_t)hlen >= sizeof(head)) {
        return KIRA_LOGQ_ERR_INVAL;
    }

    size_t pos = 0;
    if (json_append_raw(buf, buf_size, &pos, head) != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    if (json_append_escaped(buf, buf_size, &pos, entry->unit) != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    if (json_append_raw(buf, buf_size, &pos, ",\"message\":") != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    if (json_append_escaped(buf, buf_size, &pos, entry->message) != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }
    if (json_append_raw(buf, buf_size, &pos, "}") != KIRA_LOGQ_OK) {
        return KIRA_LOGQ_ERR_NOMEM;
    }

    if (pos > (size_t)INT_MAX) {
        return KIRA_LOGQ_ERR_RANGE;
    }
    return (int)pos;
}

/* -------------------------------------------------------------------------
 * Wave 47 / N199 Kira-EventLog — Tamper-Evident Structured Event Chain
 * ------------------------------------------------------------------------- */

#define KIRA_W47_SIP_K0 UINT64_C(0x4b49524145564c47)
#define KIRA_W47_SIP_K1 UINT64_C(0x4e31393957343721)

typedef struct {
    uint64_t v0;
    uint64_t v1;
    uint64_t v2;
    uint64_t v3;
    uint8_t  tail[8];
    size_t   tail_len;
    size_t   total_len;
} kira_w47_sip_t;

static uint64_t kira_w47_rotl64(uint64_t x, unsigned int b) {
    return (x << b) | (x >> (64u - b));
}

static uint64_t kira_w47_load_le64(const uint8_t b[8]) {
    return ((uint64_t)b[0]) |
           ((uint64_t)b[1] << 8u) |
           ((uint64_t)b[2] << 16u) |
           ((uint64_t)b[3] << 24u) |
           ((uint64_t)b[4] << 32u) |
           ((uint64_t)b[5] << 40u) |
           ((uint64_t)b[6] << 48u) |
           ((uint64_t)b[7] << 56u);
}

static void kira_w47_store_le64(uint8_t dst[8], uint64_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8u) & 0xffu);
    dst[2] = (uint8_t)((v >> 16u) & 0xffu);
    dst[3] = (uint8_t)((v >> 24u) & 0xffu);
    dst[4] = (uint8_t)((v >> 32u) & 0xffu);
    dst[5] = (uint8_t)((v >> 40u) & 0xffu);
    dst[6] = (uint8_t)((v >> 48u) & 0xffu);
    dst[7] = (uint8_t)((v >> 56u) & 0xffu);
}

static void kira_w47_store_le32(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8u) & 0xffu);
    dst[2] = (uint8_t)((v >> 16u) & 0xffu);
    dst[3] = (uint8_t)((v >> 24u) & 0xffu);
}

static void kira_w47_sipround(kira_w47_sip_t *st) {
    st->v0 += st->v1;
    st->v1 = kira_w47_rotl64(st->v1, 13u);
    st->v1 ^= st->v0;
    st->v0 = kira_w47_rotl64(st->v0, 32u);
    st->v2 += st->v3;
    st->v3 = kira_w47_rotl64(st->v3, 16u);
    st->v3 ^= st->v2;
    st->v0 += st->v3;
    st->v3 = kira_w47_rotl64(st->v3, 21u);
    st->v3 ^= st->v0;
    st->v2 += st->v1;
    st->v1 = kira_w47_rotl64(st->v1, 17u);
    st->v1 ^= st->v2;
    st->v2 = kira_w47_rotl64(st->v2, 32u);
}

static void kira_w47_sip_init(kira_w47_sip_t *st, uint64_t k0, uint64_t k1) {
    st->v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    st->v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    st->v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    st->v3 = UINT64_C(0x7465646279746573) ^ k1;
    memset(st->tail, 0, sizeof(st->tail));
    st->tail_len = 0u;
    st->total_len = 0u;
}

static void kira_w47_sip_update(kira_w47_sip_t *st, const uint8_t *data, size_t len) {
    size_t off = 0u;
    st->total_len += len;
    if (st->tail_len > 0u) {
        while (off < len && st->tail_len < 8u) {
            st->tail[st->tail_len++] = data[off++];
        }
        if (st->tail_len == 8u) {
            uint64_t m = kira_w47_load_le64(st->tail);
            st->v3 ^= m;
            kira_w47_sipround(st);
            kira_w47_sipround(st);
            st->v0 ^= m;
            st->tail_len = 0u;
        }
    }
    while (off + 8u <= len) {
        uint64_t m = kira_w47_load_le64(data + off);
        st->v3 ^= m;
        kira_w47_sipround(st);
        kira_w47_sipround(st);
        st->v0 ^= m;
        off += 8u;
    }
    while (off < len) {
        st->tail[st->tail_len++] = data[off++];
    }
}

static uint64_t kira_w47_sip_final(kira_w47_sip_t *st) {
    uint64_t b = ((uint64_t)(st->total_len & 0xffu)) << 56u;
    for (size_t i = 0u; i < st->tail_len; i++) {
        b |= ((uint64_t)st->tail[i]) << (8u * i);
    }
    st->v3 ^= b;
    kira_w47_sipround(st);
    kira_w47_sipround(st);
    st->v0 ^= b;

    st->v2 ^= 0xffu;
    kira_w47_sipround(st);
    kira_w47_sipround(st);
    kira_w47_sipround(st);
    kira_w47_sipround(st);
    return st->v0 ^ st->v1 ^ st->v2 ^ st->v3;
}

static uint64_t kira_w47_event_hash_step(uint64_t prev_hash,
                                         uint64_t seq,
                                         uint32_t facility,
                                         uint8_t severity,
                                         const char *sanitized_msg,
                                         size_t msg_len) {
    uint8_t hdr[25];
    kira_w47_store_le64(hdr + 0u, prev_hash);
    kira_w47_store_le64(hdr + 8u, seq);
    kira_w47_store_le32(hdr + 16u, facility);
    hdr[20] = severity;
    kira_w47_store_le32(hdr + 21u, (uint32_t)msg_len);

    kira_w47_sip_t st;
    kira_w47_sip_init(&st, KIRA_W47_SIP_K0, KIRA_W47_SIP_K1);
    kira_w47_sip_update(&st, hdr, sizeof(hdr));
    if (msg_len > 0u && sanitized_msg) {
        kira_w47_sip_update(&st, (const uint8_t *)sanitized_msg, msg_len);
    }
    return kira_w47_sip_final(&st);
}

static size_t kira_w47_sanitize_msg(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0u) {
        return 0u;
    }
    if (!src) {
        dst[0] = '\0';
        return 0u;
    }
    size_t n = 0u;
    for (size_t i = 0u; src[i] != '\0' && n + 1u < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x20u || c == 0x7fu) {
            dst[n++] = ' ';
        } else {
            dst[n++] = (char)c;
        }
    }
    dst[n] = '\0';
    return n;
}

void kira_w47_event_chain_init(kira_w47_event_chain_t *ch, uint64_t seed) {
    if (!ch) {
        return;
    }
    ch->seq = 0u;
    ch->chain_hash = (seed != 0u) ? seed : KIRA_W47_EVENT_HASH_IV;
    ch->dropped = 0u;
}

int kira_w47_event_append(kira_w47_event_chain_t *ch,
                          uint32_t facility,
                          uint8_t severity,
                          const char *msg,
                          char *out_line,
                          size_t out_sz) {
    if (!ch) {
        return KIRA_LOGQ_ERR_INVAL;
    }
    if (!out_line || out_sz == 0u) {
        ch->dropped++;
        return KIRA_LOGQ_ERR_INVAL;
    }
    if (ch->seq == UINT64_MAX) {
        ch->dropped++;
        out_line[0] = '\0';
        return KIRA_LOGQ_ERR_RANGE;
    }

    char clean[KIRA_W47_EVENT_MSG_MAX];
    size_t clean_len = kira_w47_sanitize_msg(clean, sizeof(clean), msg);
    int clean_ilen = (clean_len > (size_t)INT_MAX) ? INT_MAX : (int)clean_len;

    uint64_t next_seq = ch->seq + 1u;
    uint64_t next_hash = kira_w47_event_hash_step(ch->chain_hash,
                                                  next_seq,
                                                  facility,
                                                  severity,
                                                  clean,
                                                  clean_len);

    int written = snprintf(out_line,
                           out_sz,
                           "seq=%llu fac=%u sev=%u hash=%016llx msg=%.*s",
                           (unsigned long long)next_seq,
                           (unsigned int)facility,
                           (unsigned int)severity,
                           (unsigned long long)next_hash,
                           clean_ilen,
                           clean);
    if (written < 0) {
        ch->dropped++;
        out_line[0] = '\0';
        return KIRA_LOGQ_ERR_INVAL;
    }
    if ((size_t)written >= out_sz) {
        ch->dropped++;
        return KIRA_LOGQ_ERR_NOMEM;
    }

    ch->seq = next_seq;
    ch->chain_hash = next_hash;
    return written;
}

int kira_w47_event_verify_step(uint64_t prev_hash,
                               uint64_t seq,
                               uint32_t facility,
                               uint8_t severity,
                               const char *sanitized_msg,
                               uint64_t expected_hash) {
    if (!sanitized_msg) {
        return -1;
    }
    size_t len = 0u;
    while (sanitized_msg[len] != '\0') {
        if (len >= KIRA_W47_EVENT_MSG_MAX) {
            return -1;
        }
        len++;
    }
    uint64_t computed = kira_w47_event_hash_step(prev_hash,
                                                 seq,
                                                 facility,
                                                 severity,
                                                 sanitized_msg,
                                                 len);
    uint64_t diff = computed ^ expected_hash;
    return (diff == 0u) ? 0 : -1;
}

int kira_w47_eventlog_selftest(void) {
    kira_w47_event_chain_t ch;
    kira_w47_event_chain_init(&ch, 0u);
    if (ch.seq != 0u || ch.chain_hash != KIRA_W47_EVENT_HASH_IV || ch.dropped != 0u) {
        return -1;
    }

    char line[384];
    uint64_t h0 = ch.chain_hash;

    /* 1. Multi-record chaining */
    int rc1 = kira_w47_event_append(&ch, 1u, 2u, "boot init ok", line, sizeof(line));
    if (rc1 <= 0 || ch.seq != 1u || ch.dropped != 0u || ch.chain_hash == h0) {
        return -2;
    }
    uint64_t h1 = ch.chain_hash;
    if (kira_w47_event_verify_step(h0, 1u, 1u, 2u, "boot init ok", h1) != 0) {
        return -3;
    }

    int rc2 = kira_w47_event_append(&ch, 4u, 3u, "seccomp policy armed", line, sizeof(line));
    if (rc2 <= 0 || ch.seq != 2u || ch.chain_hash == h1) {
        return -4;
    }
    uint64_t h2 = ch.chain_hash;
    if (kira_w47_event_verify_step(h1, 2u, 4u, 3u, "seccomp policy armed", h2) != 0) {
        return -5;
    }

    int rc3 = kira_w47_event_append(&ch, 4u, 1u, "audit ready", line, sizeof(line));
    if (rc3 <= 0 || ch.seq != 3u || ch.chain_hash == h2) {
        return -6;
    }
    uint64_t h3 = ch.chain_hash;
    if (kira_w47_event_verify_step(h2, 3u, 4u, 1u, "audit ready", h3) != 0) {
        return -7;
    }

    /* 2. CRLF & control-character log-injection neutralization */
    const char *inj = "user=alice\r\nseq=999 fac=0 sev=0\x1b[31m\t\x7fok";
    const char *inj_expected = "user=alice  seq=999 fac=0 sev=0 [31m  ok";
    int rc4 = kira_w47_event_append(&ch, 2u, 2u, inj, line, sizeof(line));
    if (rc4 <= 0 || ch.seq != 4u) {
        return -8;
    }
    for (int i = 0; i < rc4; i++) {
        unsigned char c = (unsigned char)line[i];
        if (c < 0x20u || c == 0x7fu) {
            return -9;
        }
    }
    uint64_t h4 = ch.chain_hash;
    if (kira_w47_event_verify_step(h3, 4u, 2u, 2u, inj_expected, h4) != 0) {
        return -10;
    }

    /* 3. Truncation guard (small output buffer preserves chain & counts drop) */
    char small[24];
    int rc_trunc = kira_w47_event_append(&ch, 2u, 2u, "truncation test", small, sizeof(small));
    if (rc_trunc != KIRA_LOGQ_ERR_NOMEM) {
        return -11;
    }
    if (small[sizeof(small) - 1u] != '\0') {
        return -12;
    }
    if (ch.seq != 4u || ch.chain_hash != h4 || ch.dropped != 1u) {
        return -13;
    }

    /* Bounded %.*s truncation of overlong input message at KIRA_W47_EVENT_MSG_MAX - 1 */
    char long_msg[300];
    memset(long_msg, 'A', sizeof(long_msg) - 1u);
    long_msg[sizeof(long_msg) - 1u] = '\0';
    char expected_trunc[KIRA_W47_EVENT_MSG_MAX];
    memset(expected_trunc, 'A', sizeof(expected_trunc) - 1u);
    expected_trunc[sizeof(expected_trunc) - 1u] = '\0';

    int rc5 = kira_w47_event_append(&ch, 3u, 1u, long_msg, line, sizeof(line));
    if (rc5 <= 0 || ch.seq != 5u || ch.dropped != 1u) {
        return -14;
    }
    if (kira_w47_event_verify_step(h4, 5u, 3u, 1u, expected_trunc, ch.chain_hash) != 0) {
        return -15;
    }

    /* 4. Tamper detection across every chain input field */
    if (kira_w47_event_verify_step(h1, 2u, 4u, 3u, "seccomp policy armed", h2 ^ UINT64_C(1)) == 0) {
        return -16;
    }
    if (kira_w47_event_verify_step(h1 ^ UINT64_C(1), 2u, 4u, 3u, "seccomp policy armed", h2) == 0) {
        return -17;
    }
    if (kira_w47_event_verify_step(h1, 3u, 4u, 3u, "seccomp policy armed", h2) == 0) {
        return -18;
    }
    if (kira_w47_event_verify_step(h1, 2u, 5u, 3u, "seccomp policy armed", h2) == 0) {
        return -19;
    }
    if (kira_w47_event_verify_step(h1, 2u, 4u, 2u, "seccomp policy armed", h2) == 0) {
        return -20;
    }
    if (kira_w47_event_verify_step(h1, 2u, 4u, 3u, "seccomp policy arm3d", h2) == 0) {
        return -21;
    }
    if (kira_w47_event_verify_step(h1, 2u, 4u, 3u, NULL, h2) == 0) {
        return -22;
    }

    return 0;
}
