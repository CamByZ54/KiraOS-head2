/*
 * kira_log.c — KiraOS v0.7.0 Zero-Systemd Structured Ring Logger (kira-journal)
 *
 * Pure C11 + POSIX implementation with zero external libraries.
 */
#define _POSIX_C_SOURCE 200809L

#include "kira_log.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static bool level_is_valid(kira_log_level_t level) {
    return level >= KIRA_LOG_DEBUG && level <= KIRA_LOG_ERROR;
}

static void copy_sanitized_string(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0u) {
        return;
    }
    size_t i = 0u;
    for (; i + 1u < dst_size && src[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            dst[i] = ' ';
        } else {
            dst[i] = (char)c;
        }
    }
    dst[i] = '\0';
}

static bool entry_matches_filter(const kira_log_entry_t *entry,
                                 const kira_log_filter_t *filter) {
    if (filter == NULL) {
        return true;
    }
    if (entry->level < filter->min_level) {
        return false;
    }
    if (filter->tag != NULL && filter->tag[0] != '\0') {
        if (strcmp(entry->tag, filter->tag) != 0) {
            return false;
        }
    }
    if (filter->since_mono_ns != 0u && entry->mono_ns < filter->since_mono_ns) {
        return false;
    }
    if (filter->since_seq != 0u && entry->seq < filter->since_seq) {
        return false;
    }
    return true;
}

void kira_log_init(kira_log_t *log) {
    if (log == NULL) {
        return;
    }
    memset(log, 0, sizeof(*log));
    log->next_seq  = 1u;
    log->min_level = KIRA_LOG_DEBUG;
}

void kira_log_clear(kira_log_t *log) {
    if (log == NULL) {
        return;
    }
    memset(log->entries, 0, sizeof(log->entries));
    log->head  = 0u;
    log->count = 0u;
}

int kira_log_set_min_level(kira_log_t *log, kira_log_level_t level) {
    if (log == NULL || !level_is_valid(level)) {
        return -EINVAL;
    }
    log->min_level = level;
    return 0;
}

kira_log_level_t kira_log_get_min_level(const kira_log_t *log) {
    if (log == NULL) {
        return KIRA_LOG_DEBUG;
    }
    return log->min_level;
}

const char *kira_log_level_str(kira_log_level_t level) {
    switch (level) {
        case KIRA_LOG_DEBUG: return "DEBUG";
        case KIRA_LOG_INFO:  return "INFO";
        case KIRA_LOG_WARN:  return "WARN";
        case KIRA_LOG_ERROR: return "ERROR";
        default:             return "UNKNOWN";
    }
}

static bool ascii_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (toupper((unsigned char)*a) != toupper((unsigned char)*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

int kira_log_parse_level(const char *str, kira_log_level_t *out_level) {
    if (str == NULL || out_level == NULL) {
        return -EINVAL;
    }
    if (ascii_ieq(str, "DEBUG")) {
        *out_level = KIRA_LOG_DEBUG;
        return 0;
    }
    if (ascii_ieq(str, "INFO")) {
        *out_level = KIRA_LOG_INFO;
        return 0;
    }
    if (ascii_ieq(str, "WARN") || ascii_ieq(str, "WARNING")) {
        *out_level = KIRA_LOG_WARN;
        return 0;
    }
    if (ascii_ieq(str, "ERROR") || ascii_ieq(str, "ERR")) {
        *out_level = KIRA_LOG_ERROR;
        return 0;
    }
    return -EINVAL;
}

uint64_t kira_log_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0u;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0u;
    }
    return ((uint64_t)ts.tv_sec * 1000000000ULL) + (uint64_t)ts.tv_nsec;
}

int kira_log_vwrite(kira_log_t *log,
                    kira_log_level_t level,
                    const char *tag,
                    const char *fmt,
                    va_list ap) {
    if (log == NULL || !level_is_valid(level) || fmt == NULL) {
        return -EINVAL;
    }

    if (level < log->min_level) {
        log->total_filtered++;
        return 0;
    }

    char raw_msg[KIRA_LOG_MSG_MAX];
    int formatted = vsnprintf(raw_msg, sizeof(raw_msg), fmt, ap);
    if (formatted < 0) {
        return -EIO;
    }

    size_t slot;
    if (log->count < KIRA_LOG_RING_CAPACITY) {
        slot = (log->head + log->count) % KIRA_LOG_RING_CAPACITY;
        log->count++;
    } else {
        slot = log->head;
        log->head = (log->head + 1u) % KIRA_LOG_RING_CAPACITY;
        log->total_dropped++;
    }

    kira_log_entry_t *entry = &log->entries[slot];
    entry->seq     = log->next_seq++;
    entry->mono_ns = kira_log_now_ns();
    entry->level   = level;

    const char *effective_tag = (tag != NULL && tag[0] != '\0') ? tag : "core";
    copy_sanitized_string(entry->tag, sizeof(entry->tag), effective_tag);
    copy_sanitized_string(entry->message, sizeof(entry->message), raw_msg);

    log->total_logged++;
    return 1;
}

int kira_log_write(kira_log_t *log,
                   kira_log_level_t level,
                   const char *tag,
                   const char *fmt,
                   ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = kira_log_vwrite(log, level, tag, fmt, ap);
    va_end(ap);
    return rc;
}

size_t kira_log_count(const kira_log_t *log) {
    if (log == NULL) {
        return 0u;
    }
    return log->count;
}

const kira_log_entry_t *kira_log_get(const kira_log_t *log, size_t index) {
    if (log == NULL || index >= log->count) {
        return NULL;
    }
    size_t slot = (log->head + index) % KIRA_LOG_RING_CAPACITY;
    return &log->entries[slot];
}

size_t kira_log_query(const kira_log_t *log,
                      const kira_log_filter_t *filter,
                      kira_log_entry_t *out_entries,
                      size_t max_entries) {
    if (log == NULL) {
        return 0u;
    }
    if (filter != NULL && !level_is_valid(filter->min_level)) {
        return 0u;
    }

    size_t matched = 0u;
    for (size_t i = 0u; i < log->count; ++i) {
        const kira_log_entry_t *entry = kira_log_get(log, i);
        if (entry == NULL) {
            continue;
        }
        if (!entry_matches_filter(entry, filter)) {
            continue;
        }
        if (out_entries != NULL && matched < max_entries) {
            out_entries[matched] = *entry;
        }
        matched++;
    }
    return matched;
}

int kira_log_format_entry(const kira_log_entry_t *entry,
                          char *buf,
                          size_t buf_size) {
    if (entry == NULL || buf == NULL || buf_size == 0u) {
        return -EINVAL;
    }

    uint64_t secs  = entry->mono_ns / 1000000000ULL;
    uint64_t usecs = (entry->mono_ns % 1000000000ULL) / 1000ULL;

    int n = snprintf(buf,
                     buf_size,
                     "[%6" PRIu64 ".%06" PRIu64 "] #%06" PRIu64 " [%-5s] [%s] %s",
                     secs,
                     usecs,
                     entry->seq,
                     kira_log_level_str(entry->level),
                     entry->tag,
                     entry->message);
    if (n < 0) {
        return -EIO;
    }
    if ((size_t)n >= buf_size) {
        return (int)(buf_size - 1u);
    }
    return n;
}

static int make_rotated_path(char *out,
                             size_t out_size,
                             const char *base_path,
                             unsigned int index) {
    int n = snprintf(out, out_size, "%s.%u", base_path, index);
    if (n < 0 || (size_t)n >= out_size) {
        return -ENAMETOOLONG;
    }
    return 0;
}

static int rotate_log_files(const char *path, unsigned int max_rotations) {
    if (max_rotations == 0u) {
        return 0;
    }

    char src_path[PATH_MAX];
    char dst_path[PATH_MAX];

    for (unsigned int i = max_rotations; i >= 2u; --i) {
        int rc = make_rotated_path(src_path, sizeof(src_path), path, i - 1u);
        if (rc != 0) {
            return rc;
        }
        rc = make_rotated_path(dst_path, sizeof(dst_path), path, i);
        if (rc != 0) {
            return rc;
        }
        if (rename(src_path, dst_path) != 0 && errno != ENOENT) {
            return -errno;
        }
    }

    int rc = make_rotated_path(dst_path, sizeof(dst_path), path, 1u);
    if (rc != 0) {
        return rc;
    }
    if (rename(path, dst_path) != 0 && errno != ENOENT) {
        return -errno;
    }
    return 0;
}

static int get_file_size(const char *path, size_t *out_size) {
    struct stat st;
    if (stat(path, &st) != 0) {
        if (errno == ENOENT) {
            *out_size = 0u;
            return 0;
        }
        return -errno;
    }
    if (st.st_size < 0) {
        *out_size = 0u;
        return 0;
    }
    *out_size = (size_t)st.st_size;
    return 0;
}

int kira_log_dump_file(const kira_log_t *log,
                       const char *path,
                       const kira_log_filter_t *filter,
                       size_t max_file_bytes,
                       unsigned int max_rotations) {
    if (log == NULL || path == NULL || path[0] == '\0') {
        return -EINVAL;
    }
    if (filter != NULL && !level_is_valid(filter->min_level)) {
        return -EINVAL;
    }

    size_t current_size = 0u;
    int rc = get_file_size(path, &current_size);
    if (rc != 0) {
        return rc;
    }

    FILE *fp = fopen(path, "a");
    if (fp == NULL) {
        return -errno;
    }

    int written_entries = 0;
    char line[KIRA_LOG_LINE_MAX];

    for (size_t i = 0u; i < log->count; ++i) {
        const kira_log_entry_t *entry = kira_log_get(log, i);
        if (entry == NULL || !entry_matches_filter(entry, filter)) {
            continue;
        }

        int len = kira_log_format_entry(entry, line, sizeof(line));
        if (len < 0) {
            fclose(fp);
            return len;
        }

        size_t line_bytes = (size_t)len + 1u; /* plus '\n' */

        if (max_file_bytes > 0u && current_size > 0u &&
            current_size + line_bytes > max_file_bytes) {
            if (fclose(fp) != 0) {
                return -errno;
            }
            fp = NULL;

            if (max_rotations > 0u) {
                rc = rotate_log_files(path, max_rotations);
                if (rc != 0) {
                    return rc;
                }
                fp = fopen(path, "a");
            } else {
                fp = fopen(path, "w");
            }
            if (fp == NULL) {
                return -errno;
            }
            current_size = 0u;
        }

        if (fwrite(line, 1u, (size_t)len, fp) != (size_t)len ||
            fputc('\n', fp) == EOF) {
            int err = errno != 0 ? -errno : -EIO;
            fclose(fp);
            return err;
        }

        current_size += line_bytes;
        written_entries++;
    }

    if (fclose(fp) != 0) {
        return -errno;
    }
    return written_entries;
}

int kira_log_get_stats(const kira_log_t *log, kira_log_stats_t *out_stats) {
    if (log == NULL || out_stats == NULL) {
        return -EINVAL;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->capacity       = KIRA_LOG_RING_CAPACITY;
    out_stats->count          = log->count;
    out_stats->total_logged   = log->total_logged;
    out_stats->total_dropped  = log->total_dropped;
    out_stats->total_filtered = log->total_filtered;

    for (size_t i = 0u; i < log->count; ++i) {
        const kira_log_entry_t *entry = kira_log_get(log, i);
        if (entry != NULL && level_is_valid(entry->level)) {
            out_stats->active_by_level[entry->level]++;
        }
    }
    return 0;
}
