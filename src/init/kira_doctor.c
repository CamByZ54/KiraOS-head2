#define _POSIX_C_SOURCE 200809L

#include "kira_doctor.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0
#endif

#define KIRA_BYTES_PER_MB (1024ULL * 1024ULL)

static uint64_t monotonic_us(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

static void safe_copy(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   overflow;
} doc_writer_t;

static void writer_init(doc_writer_t *w, char *buf, size_t cap) {
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->overflow = false;
    if (buf != NULL && cap > 0) {
        buf[0] = '\0';
    }
}

static void writer_printf(doc_writer_t *w, const char *fmt, ...) {
    if (w->overflow || w->buf == NULL || w->cap == 0) {
        w->overflow = true;
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    size_t avail = w->cap - w->len;
    int n = vsnprintf(w->buf + w->len, avail, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= avail) {
        w->overflow = true;
        if (w->cap > 0) {
            w->buf[w->cap - 1] = '\0';
        }
        return;
    }
    w->len += (size_t)n;
}

static void writer_json_escaped(doc_writer_t *w, const char *s) {
    writer_printf(w, "\"");
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            unsigned char c = *p;
            switch (c) {
                case '"':  writer_printf(w, "\\\""); break;
                case '\\': writer_printf(w, "\\\\"); break;
                case '\b': writer_printf(w, "\\b");  break;
                case '\f': writer_printf(w, "\\f");  break;
                case '\n': writer_printf(w, "\\n");  break;
                case '\r': writer_printf(w, "\\r");  break;
                case '\t': writer_printf(w, "\\t");  break;
                default:
                    if (c < 0x20U) {
                        writer_printf(w, "\\u%04x", (unsigned int)c);
                    } else {
                        writer_printf(w, "%c", (int)c);
                    }
                    break;
            }
            if (w->overflow) {
                return;
            }
        }
    }
    writer_printf(w, "\"");
}

static void format_utc_timestamp(int64_t *out_epoch, char *out_iso, size_t iso_size) {
    time_t now = time(NULL);
    if (out_epoch != NULL) {
        *out_epoch = (int64_t)now;
    }
    struct tm tm_utc;
    if (gmtime_r(&now, &tm_utc) != NULL) {
        if (strftime(out_iso, iso_size, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0) {
            safe_copy(out_iso, iso_size, "1970-01-01T00:00:00Z");
        }
    } else {
        safe_copy(out_iso, iso_size, "1970-01-01T00:00:00Z");
    }
}

static void build_fs_id(const char *path, char *out, size_t out_size) {
    if (strcmp(path, "/") == 0) {
        safe_copy(out, out_size, "fs_root");
        return;
    }
    if (strcmp(path, ".") == 0) {
        safe_copy(out, out_size, "fs_workdir");
        return;
    }
    char tmp[KIRA_DOC_ID_MAX];
    size_t pos = 0;
    const char *prefix = "fs_";
    for (size_t i = 0; prefix[i] != '\0' && pos + 1 < sizeof(tmp); ++i) {
        tmp[pos++] = prefix[i];
    }
    for (size_t i = 0; path[i] != '\0' && pos + 1 < sizeof(tmp); ++i) {
        unsigned char c = (unsigned char)path[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
            tmp[pos++] = (char)c;
        } else if (pos > 3 && tmp[pos - 1] != '_') {
            tmp[pos++] = '_';
        }
    }
    while (pos > 3 && tmp[pos - 1] == '_') {
        pos--;
    }
    tmp[pos] = '\0';
    safe_copy(out, out_size, tmp);
}

static bool parse_meminfo_available_mb(const char *proc_path, uint64_t *out_avail_mb,
                                       uint64_t *out_total_mb) {
    char meminfo_path[KIRA_DOC_PATH_MAX + 32];
    int n = snprintf(meminfo_path, sizeof(meminfo_path), "%s/meminfo", proc_path);
    if (n < 0 || (size_t)n >= sizeof(meminfo_path)) {
        return false;
    }
    FILE *fp = fopen(meminfo_path, "r");
    if (fp == NULL) {
        return false;
    }
    bool got_avail = false;
    bool got_total = false;
    uint64_t avail_kb = 0;
    uint64_t total_kb = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long long val = 0;
        if (!got_total && sscanf(line, "MemTotal: %llu kB", &val) == 1) {
            total_kb = (uint64_t)val;
            got_total = true;
        } else if (!got_avail && sscanf(line, "MemAvailable: %llu kB", &val) == 1) {
            avail_kb = (uint64_t)val;
            got_avail = true;
        }
        if (got_total && got_avail) {
            break;
        }
    }
    fclose(fp);
    if (!got_avail || !got_total || total_kb == 0) {
        return false;
    }
    *out_avail_mb = avail_kb / 1024ULL;
    *out_total_mb = total_kb / 1024ULL;
    return true;
}

void kira_doctor_config_init(kira_doctor_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    safe_copy(cfg->proc_path, sizeof(cfg->proc_path), KIRA_DOC_DEFAULT_PROC_PATH);
    cfg->ram_degraded_mb = KIRA_DOC_DEFAULT_RAM_DEGRADED_MB;
    cfg->ram_critical_mb = KIRA_DOC_DEFAULT_RAM_CRITICAL_MB;
    cfg->fs_degraded_mb  = KIRA_DOC_DEFAULT_FS_DEGRADED_MB;
    cfg->fs_critical_mb  = KIRA_DOC_DEFAULT_FS_CRITICAL_MB;
    cfg->fs_degraded_pct = KIRA_DOC_DEFAULT_FS_DEGRADED_PCT;
    cfg->fs_critical_pct = KIRA_DOC_DEFAULT_FS_CRITICAL_PCT;

    (void)kira_doctor_config_add_fs_path(cfg, "/");
    (void)kira_doctor_config_add_fs_path(cfg, ".");

    (void)kira_doctor_config_add_binary(cfg, "/bin/sh", true);
    (void)kira_doctor_config_add_binary(cfg, "/usr/bin/env", true);
}

int kira_doctor_config_add_fs_path(kira_doctor_config_t *cfg, const char *path) {
    if (cfg == NULL || path == NULL || path[0] == '\0') {
        return KIRA_DOC_ERR_INVALID;
    }
    if (cfg->fs_path_count >= KIRA_DOC_MAX_FS_PATHS) {
        return KIRA_DOC_ERR_LIMIT;
    }
    safe_copy(cfg->fs_paths[cfg->fs_path_count], KIRA_DOC_PATH_MAX, path);
    cfg->fs_path_count++;
    return KIRA_DOC_OK;
}

int kira_doctor_config_add_binary(kira_doctor_config_t *cfg, const char *path, bool required) {
    if (cfg == NULL || path == NULL || path[0] == '\0') {
        return KIRA_DOC_ERR_INVALID;
    }
    if (cfg->core_binary_count >= KIRA_DOC_MAX_BINARIES) {
        return KIRA_DOC_ERR_LIMIT;
    }
    safe_copy(cfg->core_binaries[cfg->core_binary_count], KIRA_DOC_PATH_MAX, path);
    cfg->binary_required[cfg->core_binary_count] = required;
    cfg->core_binary_count++;
    return KIRA_DOC_OK;
}

const char *kira_doctor_status_str(kira_doctor_status_t status) {
    switch (status) {
        case KIRA_DOC_HEALTHY:  return "HEALTHY";
        case KIRA_DOC_DEGRADED: return "DEGRADED";
        case KIRA_DOC_CRITICAL: return "CRITICAL";
        default:                return "UNKNOWN";
    }
}

const char *kira_doctor_category_str(kira_doctor_category_t cat) {
    switch (cat) {
        case KIRA_DOC_CAT_KERNEL:   return "kernel";
        case KIRA_DOC_CAT_MEMORY:   return "memory";
        case KIRA_DOC_CAT_STORAGE:  return "storage";
        case KIRA_DOC_CAT_BINARIES: return "binaries";
        case KIRA_DOC_CAT_RUNTIME:  return "runtime";
        default:                    return "unknown";
    }
}

int kira_doctor_check_proc(const kira_doctor_config_t *cfg, kira_doctor_check_t *out) {
    if (cfg == NULL || out == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    uint64_t t0 = monotonic_us();
    memset(out, 0, sizeof(*out));
    safe_copy(out->id, sizeof(out->id), "proc_mount");
    safe_copy(out->name, sizeof(out->name), "ProcFS Mount & Readability");
    out->category = KIRA_DOC_CAT_KERNEL;
    const char *proc_dir = (cfg->proc_path[0] != '\0') ? cfg->proc_path : KIRA_DOC_DEFAULT_PROC_PATH;
    safe_copy(out->target_path, sizeof(out->target_path), proc_dir);

    struct stat st;
    if (stat(proc_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        out->status = KIRA_DOC_CRITICAL;
        snprintf(out->message, sizeof(out->message),
                 "%.128s is missing or not a directory (%.64s)", proc_dir, strerror(errno));
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Mount procfs: mount -t proc proc /proc");
        out->duration_us = monotonic_us() - t0;
        return KIRA_DOC_OK;
    }

    bool is_default_proc = (strcmp(proc_dir, "/proc") == 0);
    bool magic_ok = true;
    if (is_default_proc) {
        struct statfs sfs;
        if (statfs(proc_dir, &sfs) != 0 || (unsigned long)sfs.f_type != (unsigned long)PROC_SUPER_MAGIC) {
            magic_ok = false;
        }
    }

    char stat_path[KIRA_DOC_PATH_MAX + 32];
    char mounts_path[KIRA_DOC_PATH_MAX + 32];
    snprintf(stat_path, sizeof(stat_path), "%s/stat", proc_dir);
    snprintf(mounts_path, sizeof(mounts_path), "%s/mounts", proc_dir);

    bool has_stat = (access(stat_path, R_OK) == 0);
    bool has_mounts = (access(mounts_path, R_OK) == 0);

    if (!magic_ok) {
        out->status = KIRA_DOC_CRITICAL;
        snprintf(out->message, sizeof(out->message),
                 "%.128s exists but is not mounted as procfs", proc_dir);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Mount procfs: mount -t proc proc /proc");
    } else if (!has_stat && !has_mounts) {
        out->status = KIRA_DOC_CRITICAL;
        snprintf(out->message, sizeof(out->message),
                 "%.128s is inaccessible (neither stat nor mounts readable)", proc_dir);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Verify procfs mount options and permissions on /proc");
    } else if (!has_stat || !has_mounts) {
        out->status = KIRA_DOC_DEGRADED;
        snprintf(out->message, sizeof(out->message),
                 "%.128s partially readable (stat=%s, mounts=%s)",
                 proc_dir, has_stat ? "ok" : "missing", has_mounts ? "ok" : "missing");
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Check hidepid or container procfs mount restrictions");
    } else {
        out->status = KIRA_DOC_HEALTHY;
        snprintf(out->message, sizeof(out->message),
                 "%.128s mounted and kernel interfaces (stat, mounts) readable", proc_dir);
    }

    out->duration_us = monotonic_us() - t0;
    return KIRA_DOC_OK;
}

int kira_doctor_check_ram(const kira_doctor_config_t *cfg, kira_doctor_check_t *out) {
    if (cfg == NULL || out == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    uint64_t t0 = monotonic_us();
    memset(out, 0, sizeof(*out));
    safe_copy(out->id, sizeof(out->id), "ram_available");
    safe_copy(out->name, sizeof(out->name), "Available System RAM");
    out->category = KIRA_DOC_CAT_MEMORY;
    safe_copy(out->unit, sizeof(out->unit), "MB");

    struct sysinfo si;
    if (sysinfo(&si) != 0) {
        out->status = KIRA_DOC_CRITICAL;
        snprintf(out->message, sizeof(out->message),
                 "sysinfo() failed: %s", strerror(errno));
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Verify kernel sysinfo syscall availability");
        out->duration_us = monotonic_us() - t0;
        return KIRA_DOC_OK;
    }

    uint64_t unit = (si.mem_unit > 0) ? (uint64_t)si.mem_unit : 1ULL;
    uint64_t total_mb = ((uint64_t)si.totalram * unit) / KIRA_BYTES_PER_MB;
    uint64_t free_plus_buf_mb = (((uint64_t)si.freeram + (uint64_t)si.bufferram) * unit) / KIRA_BYTES_PER_MB;

    uint64_t avail_mb = free_plus_buf_mb;
    const char *proc_dir = (cfg->proc_path[0] != '\0') ? cfg->proc_path : KIRA_DOC_DEFAULT_PROC_PATH;
    uint64_t meminfo_avail_mb = 0;
    uint64_t meminfo_total_mb = 0;
    if (parse_meminfo_available_mb(proc_dir, &meminfo_avail_mb, &meminfo_total_mb)) {
        avail_mb = meminfo_avail_mb;
        if (total_mb == 0) {
            total_mb = meminfo_total_mb;
        }
    }

    out->has_metric = true;
    out->metric_value = avail_mb;
    out->metric_total = total_mb;
    out->metric_threshold = cfg->ram_degraded_mb;
    out->metric_pct = (total_mb > 0) ? ((double)avail_mb * 100.0 / (double)total_mb) : 0.0;

    if (avail_mb < cfg->ram_critical_mb) {
        out->status = KIRA_DOC_CRITICAL;
        out->metric_threshold = cfg->ram_critical_mb;
        snprintf(out->message, sizeof(out->message),
                 "Available RAM %llu MB / %llu MB (%.1f%%) is below critical threshold %llu MB",
                 (unsigned long long)avail_mb, (unsigned long long)total_mb,
                 out->metric_pct, (unsigned long long)cfg->ram_critical_mb);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Terminate non-essential background tasks or reclaim page cache");
    } else if (avail_mb < cfg->ram_degraded_mb) {
        out->status = KIRA_DOC_DEGRADED;
        snprintf(out->message, sizeof(out->message),
                 "Available RAM %llu MB / %llu MB (%.1f%%) is below warning threshold %llu MB",
                 (unsigned long long)avail_mb, (unsigned long long)total_mb,
                 out->metric_pct, (unsigned long long)cfg->ram_degraded_mb);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Monitor memory pressure and trim idle KiraOS app containers");
    } else {
        out->status = KIRA_DOC_HEALTHY;
        snprintf(out->message, sizeof(out->message),
                 "Available RAM %llu MB / %llu MB (%.1f%%), threshold >= %llu MB",
                 (unsigned long long)avail_mb, (unsigned long long)total_mb,
                 out->metric_pct, (unsigned long long)cfg->ram_degraded_mb);
    }

    out->duration_us = monotonic_us() - t0;
    return KIRA_DOC_OK;
}

int kira_doctor_check_filesystem(const char *path, const kira_doctor_config_t *cfg,
                                 kira_doctor_check_t *out) {
    if (path == NULL || path[0] == '\0' || cfg == NULL || out == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    uint64_t t0 = monotonic_us();
    memset(out, 0, sizeof(*out));
    build_fs_id(path, out->id, sizeof(out->id));
    snprintf(out->name, sizeof(out->name), "Filesystem Free Space (%s)", path);
    out->category = KIRA_DOC_CAT_STORAGE;
    safe_copy(out->unit, sizeof(out->unit), "MB");
    safe_copy(out->target_path, sizeof(out->target_path), path);

    struct statvfs vfs;
    if (statvfs(path, &vfs) != 0) {
        out->status = KIRA_DOC_CRITICAL;
        snprintf(out->message, sizeof(out->message),
                 "statvfs(%s) failed: %s", path, strerror(errno));
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Verify mount point exists and filesystem is mounted");
        out->duration_us = monotonic_us() - t0;
        return KIRA_DOC_OK;
    }

    uint64_t frsize = (vfs.f_frsize > 0) ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
    uint64_t total_mb = ((uint64_t)vfs.f_blocks / KIRA_BYTES_PER_MB) * frsize +
                        (((uint64_t)vfs.f_blocks % KIRA_BYTES_PER_MB) * frsize) / KIRA_BYTES_PER_MB;
    uint64_t avail_mb = ((uint64_t)vfs.f_bavail / KIRA_BYTES_PER_MB) * frsize +
                        (((uint64_t)vfs.f_bavail % KIRA_BYTES_PER_MB) * frsize) / KIRA_BYTES_PER_MB;
    double free_pct = (total_mb > 0) ? ((double)avail_mb * 100.0 / (double)total_mb) : 0.0;

    out->has_metric = true;
    out->metric_value = avail_mb;
    out->metric_total = total_mb;
    out->metric_threshold = cfg->fs_degraded_mb;
    out->metric_pct = free_pct;

    if (avail_mb < cfg->fs_critical_mb || (total_mb > 0 && free_pct < cfg->fs_critical_pct)) {
        out->status = KIRA_DOC_CRITICAL;
        out->metric_threshold = cfg->fs_critical_mb;
        snprintf(out->message, sizeof(out->message),
                 "%s has %llu MB / %llu MB free (%.1f%%), below critical threshold (%llu MB / %.1f%%)",
                 path, (unsigned long long)avail_mb, (unsigned long long)total_mb, free_pct,
                 (unsigned long long)cfg->fs_critical_mb, cfg->fs_critical_pct);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Purge /var/cache, rotate logs, and remove stale OTA artifacts");
    } else if (avail_mb < cfg->fs_degraded_mb || (total_mb > 0 && free_pct < cfg->fs_degraded_pct)) {
        out->status = KIRA_DOC_DEGRADED;
        snprintf(out->message, sizeof(out->message),
                 "%s has %llu MB / %llu MB free (%.1f%%), below warning threshold (%llu MB / %.1f%%)",
                 path, (unsigned long long)avail_mb, (unsigned long long)total_mb, free_pct,
                 (unsigned long long)cfg->fs_degraded_mb, cfg->fs_degraded_pct);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Clean temporary files and archive old crash dumps");
    } else {
        out->status = KIRA_DOC_HEALTHY;
        snprintf(out->message, sizeof(out->message),
                 "%s has %llu MB / %llu MB free (%.1f%%)",
                 path, (unsigned long long)avail_mb, (unsigned long long)total_mb, free_pct);
    }

    out->duration_us = monotonic_us() - t0;
    return KIRA_DOC_OK;
}

int kira_doctor_check_binaries(const kira_doctor_config_t *cfg, kira_doctor_check_t *out) {
    if (cfg == NULL || out == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    uint64_t t0 = monotonic_us();
    memset(out, 0, sizeof(*out));
    safe_copy(out->id, sizeof(out->id), "core_binaries");
    safe_copy(out->name, sizeof(out->name), "Core Binary Executability");
    out->category = KIRA_DOC_CAT_BINARIES;
    safe_copy(out->unit, sizeof(out->unit), "bins");

    size_t total = cfg->core_binary_count;
    size_t ok_count = 0;
    size_t missing_required = 0;
    size_t missing_optional = 0;
    size_t non_exec_existing = 0;
    char first_failed[KIRA_DOC_PATH_MAX];
    first_failed[0] = '\0';

    for (size_t i = 0; i < total; ++i) {
        const char *bin = cfg->core_binaries[i];
        struct stat st;
        bool exists_reg = (stat(bin, &st) == 0 && S_ISREG(st.st_mode));
        bool is_exec = exists_reg && (access(bin, X_OK) == 0);
        if (is_exec) {
            ok_count++;
        } else {
            if (exists_reg) {
                non_exec_existing++;
            }
            if (cfg->binary_required[i]) {
                missing_required++;
            } else {
                missing_optional++;
            }
            if (first_failed[0] == '\0') {
                safe_copy(first_failed, sizeof(first_failed), bin);
            }
        }
    }

    out->has_metric = true;
    out->metric_value = (uint64_t)ok_count;
    out->metric_total = (uint64_t)total;
    out->metric_threshold = (uint64_t)total;
    out->metric_pct = (total > 0) ? ((double)ok_count * 100.0 / (double)total) : 100.0;
    if (first_failed[0] != '\0') {
        safe_copy(out->target_path, sizeof(out->target_path), first_failed);
    }

    if (total == 0) {
        out->status = KIRA_DOC_DEGRADED;
        safe_copy(out->message, sizeof(out->message), "No core binaries configured for verification");
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Register core binaries via kira_doctor_config_add_binary()");
    } else if (missing_required > 0) {
        out->status = KIRA_DOC_CRITICAL;
        out->repairable = (non_exec_existing > 0 && non_exec_existing == (missing_required + missing_optional));
        snprintf(out->message, sizeof(out->message),
                 "%zu/%zu core binaries executable (%zu required failed, first: %s)",
                 ok_count, total, missing_required, first_failed);
        if (out->repairable) {
            safe_copy(out->remediation, sizeof(out->remediation),
                      "Restore execute permissions (chmod +x) on core binaries");
        } else {
            safe_copy(out->remediation, sizeof(out->remediation),
                      "Reinstall or restore missing core binaries from KiraOS image");
        }
    } else if (missing_optional > 0) {
        out->status = KIRA_DOC_DEGRADED;
        out->repairable = (non_exec_existing == missing_optional);
        snprintf(out->message, sizeof(out->message),
                 "%zu/%zu core binaries executable (%zu optional unavailable, first: %s)",
                 ok_count, total, missing_optional, first_failed);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Install or chmod +x optional helper binaries");
    } else {
        out->status = KIRA_DOC_HEALTHY;
        snprintf(out->message, sizeof(out->message),
                 "All %zu/%zu core binaries present and executable", ok_count, total);
    }

    out->duration_us = monotonic_us() - t0;
    return KIRA_DOC_OK;
}

int kira_doctor_check_runtime_dir(const char *path, kira_doctor_check_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    uint64_t t0 = monotonic_us();
    memset(out, 0, sizeof(*out));
    safe_copy(out->id, sizeof(out->id), "runtime_dir");
    safe_copy(out->name, sizeof(out->name), "Runtime State Directory");
    out->category = KIRA_DOC_CAT_RUNTIME;
    safe_copy(out->target_path, sizeof(out->target_path), path);

    struct stat st;
    if (stat(path, &st) != 0) {
        out->status = KIRA_DOC_DEGRADED;
        out->repairable = true;
        snprintf(out->message, sizeof(out->message),
                 "Runtime directory %s does not exist", path);
        snprintf(out->remediation, sizeof(out->remediation),
                 "Create runtime directory: mkdir -p %s", path);
    } else if (!S_ISDIR(st.st_mode)) {
        out->status = KIRA_DOC_CRITICAL;
        out->repairable = false;
        snprintf(out->message, sizeof(out->message),
                 "Runtime path %s exists but is not a directory", path);
        safe_copy(out->remediation, sizeof(out->remediation),
                  "Remove conflicting file and recreate runtime directory");
    } else if (access(path, R_OK | W_OK | X_OK) != 0) {
        out->status = KIRA_DOC_DEGRADED;
        out->repairable = true;
        snprintf(out->message, sizeof(out->message),
                 "Runtime directory %s lacks rwx permissions", path);
        snprintf(out->remediation, sizeof(out->remediation),
                 "Restore permissions: chmod 0755 %s", path);
    } else {
        out->status = KIRA_DOC_HEALTHY;
        snprintf(out->message, sizeof(out->message),
                 "Runtime directory %s is present and writable", path);
    }

    out->duration_us = monotonic_us() - t0;
    return KIRA_DOC_OK;
}

int kira_doctor_add_check(kira_doctor_report_t *report, const kira_doctor_check_t *check) {
    if (report == NULL || check == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    if (report->check_count >= KIRA_DOC_MAX_CHECKS) {
        return KIRA_DOC_ERR_LIMIT;
    }
    report->checks[report->check_count] = *check;
    report->check_count++;
    kira_doctor_recompute_summary(report);
    return KIRA_DOC_OK;
}

void kira_doctor_recompute_summary(kira_doctor_report_t *report) {
    if (report == NULL) {
        return;
    }
    report->healthy_count = 0;
    report->degraded_count = 0;
    report->critical_count = 0;
    report->repairable_count = 0;
    report->repaired_count = 0;
    report->total_duration_us = 0;
    report->overall_status = KIRA_DOC_HEALTHY;

    for (size_t i = 0; i < report->check_count; ++i) {
        const kira_doctor_check_t *c = &report->checks[i];
        report->total_duration_us += c->duration_us;
        if (c->repairable && !c->repaired) {
            report->repairable_count++;
        }
        if (c->repaired) {
            report->repaired_count++;
        }
        switch (c->status) {
            case KIRA_DOC_HEALTHY:
                report->healthy_count++;
                break;
            case KIRA_DOC_DEGRADED:
                report->degraded_count++;
                if (report->overall_status < KIRA_DOC_DEGRADED) {
                    report->overall_status = KIRA_DOC_DEGRADED;
                }
                break;
            case KIRA_DOC_CRITICAL:
                report->critical_count++;
                report->overall_status = KIRA_DOC_CRITICAL;
                break;
        }
    }
}

int kira_doctor_run(const kira_doctor_config_t *cfg, kira_doctor_report_t *report) {
    if (report == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    kira_doctor_config_t default_cfg;
    const kira_doctor_config_t *use_cfg = cfg;
    if (use_cfg == NULL) {
        kira_doctor_config_init(&default_cfg);
        use_cfg = &default_cfg;
    }

    memset(report, 0, sizeof(*report));
    safe_copy(report->version, sizeof(report->version), KIRA_DOCTOR_VERSION);
    if (gethostname(report->hostname, sizeof(report->hostname) - 1) != 0) {
        safe_copy(report->hostname, sizeof(report->hostname), "kiraos-host");
    }
    report->hostname[sizeof(report->hostname) - 1] = '\0';
    format_utc_timestamp(&report->timestamp_epoch, report->timestamp_utc, sizeof(report->timestamp_utc));

    kira_doctor_check_t chk;

    if (kira_doctor_check_proc(use_cfg, &chk) == KIRA_DOC_OK) {
        (void)kira_doctor_add_check(report, &chk);
    }

    if (kira_doctor_check_ram(use_cfg, &chk) == KIRA_DOC_OK) {
        (void)kira_doctor_add_check(report, &chk);
    }

    for (size_t i = 0; i < use_cfg->fs_path_count; ++i) {
        if (kira_doctor_check_filesystem(use_cfg->fs_paths[i], use_cfg, &chk) == KIRA_DOC_OK) {
            (void)kira_doctor_add_check(report, &chk);
        }
    }

    if (kira_doctor_check_binaries(use_cfg, &chk) == KIRA_DOC_OK) {
        (void)kira_doctor_add_check(report, &chk);
    }

    if (use_cfg->runtime_dir[0] != '\0') {
        if (kira_doctor_check_runtime_dir(use_cfg->runtime_dir, &chk) == KIRA_DOC_OK) {
            (void)kira_doctor_add_check(report, &chk);
        }
    }

    kira_doctor_recompute_summary(report);
    return KIRA_DOC_OK;
}

int kira_doctor_self_repair(const kira_doctor_config_t *cfg, kira_doctor_report_t *report,
                            bool dry_run) {
    if (cfg == NULL || report == NULL) {
        return KIRA_DOC_ERR_INVALID;
    }
    int actions_performed = 0;

    for (size_t i = 0; i < report->check_count; ++i) {
        kira_doctor_check_t *c = &report->checks[i];
        if (c->status == KIRA_DOC_HEALTHY || !c->repairable) {
            continue;
        }

        if (strcmp(c->id, "runtime_dir") == 0 && c->target_path[0] != '\0') {
            if (dry_run) {
                actions_performed++;
                continue;
            }
            struct stat st;
            bool repaired = false;
            if (stat(c->target_path, &st) != 0) {
                if (mkdir(c->target_path, 0755) == 0) {
                    repaired = true;
                }
            } else if (S_ISDIR(st.st_mode)) {
                if (chmod(c->target_path, 0755) == 0) {
                    repaired = true;
                }
            }
            if (repaired) {
                kira_doctor_check_t recheck;
                if (kira_doctor_check_runtime_dir(c->target_path, &recheck) == KIRA_DOC_OK) {
                    *c = recheck;
                    c->repaired = (c->status == KIRA_DOC_HEALTHY);
                    if (c->repaired) {
                        actions_performed++;
                    }
                }
            }
        } else if (strcmp(c->id, "core_binaries") == 0) {
            if (dry_run) {
                actions_performed++;
                continue;
            }
            bool any_fixed = false;
            for (size_t b = 0; b < cfg->core_binary_count; ++b) {
                const char *bin = cfg->core_binaries[b];
                struct stat st;
                if (stat(bin, &st) == 0 && S_ISREG(st.st_mode) && access(bin, X_OK) != 0) {
                    mode_t new_mode = st.st_mode | S_IXUSR | S_IXGRP | S_IXOTH;
                    if (chmod(bin, new_mode) == 0) {
                        any_fixed = true;
                    }
                }
            }
            if (any_fixed) {
                kira_doctor_check_t recheck;
                if (kira_doctor_check_binaries(cfg, &recheck) == KIRA_DOC_OK) {
                    *c = recheck;
                    c->repaired = (c->status == KIRA_DOC_HEALTHY);
                    if (c->repaired) {
                        actions_performed++;
                    }
                }
            }
        }
    }

    kira_doctor_recompute_summary(report);
    return actions_performed;
}

int kira_doctor_format_text(const kira_doctor_report_t *report, char *buf, size_t buf_size,
                            size_t *out_len) {
    if (report == NULL || buf == NULL || buf_size == 0) {
        return KIRA_DOC_ERR_INVALID;
    }
    doc_writer_t w;
    writer_init(&w, buf, buf_size);

    writer_printf(&w, "KiraOS Doctor v%s | Host: %s | Time: %s\n",
                  report->version, report->hostname, report->timestamp_utc);
    writer_printf(&w, "Overall Status: %s (checks=%zu, healthy=%zu, degraded=%zu, critical=%zu, repaired=%zu)\n",
                  kira_doctor_status_str(report->overall_status),
                  report->check_count,
                  report->healthy_count,
                  report->degraded_count,
                  report->critical_count,
                  report->repaired_count);

    for (size_t i = 0; i < report->check_count; ++i) {
        const kira_doctor_check_t *c = &report->checks[i];
        writer_printf(&w, "  [%-8s] %-16s (%s): %s",
                      kira_doctor_status_str(c->status),
                      c->id,
                      kira_doctor_category_str(c->category),
                      c->message);
        if (c->repaired) {
            writer_printf(&w, " [REPAIRED]");
        }
        writer_printf(&w, "\n");
        if (c->status != KIRA_DOC_HEALTHY && c->remediation[0] != '\0') {
            writer_printf(&w, "             remediation: %s%s\n",
                          c->remediation,
                          c->repairable ? " (auto-repairable)" : "");
        }
    }

    if (w.overflow) {
        return KIRA_DOC_ERR_OVERFLOW;
    }
    if (out_len != NULL) {
        *out_len = w.len;
    }
    return KIRA_DOC_OK;
}

int kira_doctor_format_json(const kira_doctor_report_t *report, char *buf, size_t buf_size,
                            size_t *out_len) {
    if (report == NULL || buf == NULL || buf_size == 0) {
        return KIRA_DOC_ERR_INVALID;
    }
    doc_writer_t w;
    writer_init(&w, buf, buf_size);

    writer_printf(&w, "{");
    writer_printf(&w, "\"tool\":\"kira-doctor\",");
    writer_printf(&w, "\"version\":");
    writer_json_escaped(&w, report->version);
    writer_printf(&w, ",\"hostname\":");
    writer_json_escaped(&w, report->hostname);
    writer_printf(&w, ",\"timestamp_utc\":");
    writer_json_escaped(&w, report->timestamp_utc);
    writer_printf(&w, ",\"timestamp_epoch\":%lld,", (long long)report->timestamp_epoch);
    writer_printf(&w, "\"overall_status\":");
    writer_json_escaped(&w, kira_doctor_status_str(report->overall_status));
    writer_printf(&w, ",\"summary\":{\"total\":%zu,\"healthy\":%zu,\"degraded\":%zu,"
                      "\"critical\":%zu,\"repairable\":%zu,\"repaired\":%zu,"
                      "\"duration_us\":%llu},",
                  report->check_count,
                  report->healthy_count,
                  report->degraded_count,
                  report->critical_count,
                  report->repairable_count,
                  report->repaired_count,
                  (unsigned long long)report->total_duration_us);
    writer_printf(&w, "\"checks\":[");

    for (size_t i = 0; i < report->check_count; ++i) {
        const kira_doctor_check_t *c = &report->checks[i];
        if (i > 0) {
            writer_printf(&w, ",");
        }
        writer_printf(&w, "{\"id\":");
        writer_json_escaped(&w, c->id);
        writer_printf(&w, ",\"name\":");
        writer_json_escaped(&w, c->name);
        writer_printf(&w, ",\"category\":");
        writer_json_escaped(&w, kira_doctor_category_str(c->category));
        writer_printf(&w, ",\"status\":");
        writer_json_escaped(&w, kira_doctor_status_str(c->status));
        if (c->has_metric) {
            writer_printf(&w, ",\"metric\":{\"value\":%llu,\"total\":%llu,"
                              "\"threshold\":%llu,\"percent\":%.2f,\"unit\":",
                          (unsigned long long)c->metric_value,
                          (unsigned long long)c->metric_total,
                          (unsigned long long)c->metric_threshold,
                          c->metric_pct);
            writer_json_escaped(&w, c->unit);
            writer_printf(&w, "}");
        }
        if (c->target_path[0] != '\0') {
            writer_printf(&w, ",\"target_path\":");
            writer_json_escaped(&w, c->target_path);
        }
        writer_printf(&w, ",\"message\":");
        writer_json_escaped(&w, c->message);
        if (c->remediation[0] != '\0') {
            writer_printf(&w, ",\"remediation\":");
            writer_json_escaped(&w, c->remediation);
        }
        writer_printf(&w, ",\"repairable\":%s,\"repaired\":%s,\"duration_us\":%llu}",
                      c->repairable ? "true" : "false",
                      c->repaired ? "true" : "false",
                      (unsigned long long)c->duration_us);
        if (w.overflow) {
            break;
        }
    }

    writer_printf(&w, "]}");

    if (w.overflow) {
        return KIRA_DOC_ERR_OVERFLOW;
    }
    if (out_len != NULL) {
        *out_len = w.len;
    }
    return KIRA_DOC_OK;
}

static bool path_has_ctrl_or_traversal(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return true;
    }
    for (const unsigned char *p = (const unsigned char *)path; *p != '\0'; ++p) {
        if (*p < 0x20U || *p == 0x7FU) {
            return true;
        }
    }
    if (strstr(path, "..") != NULL) {
        return true;
    }
    return false;
}

int kira_doctor_validate_heal_scope(const char *overlay_path) {
    if (path_has_ctrl_or_traversal(overlay_path)) {
        return KIRA_DOC_ERR_INVALID;
    }
    if (strncmp(overlay_path, "/etc", 4) != 0) {
        return KIRA_DOC_ERR_INVALID;
    }
    if (overlay_path[4] != '\0' && overlay_path[4] != '/') {
        return KIRA_DOC_ERR_INVALID;
    }
    return KIRA_DOC_OK;
}

int kira_doctor_plan_quarantine_etc(const char *etc_path, const char *qroot,
                                    uint64_t ts_sec, const kira_heal_state_t *st,
                                    char *out_dest, size_t out_cap) {
    if (out_dest == NULL || out_cap == 0) {
        return KIRA_DOC_ERR_INVALID;
    }
    out_dest[0] = '\0';

    if (kira_doctor_validate_heal_scope(etc_path) != KIRA_DOC_OK) {
        return KIRA_DOC_ERR_INVALID;
    }
    if (path_has_ctrl_or_traversal(qroot)) {
        return KIRA_DOC_ERR_INVALID;
    }
    static const char qprefix[] = "/var/quarantine";
    const size_t qprefix_len = sizeof(qprefix) - 1U;
    if (strncmp(qroot, qprefix, qprefix_len) != 0 ||
        (qroot[qprefix_len] != '\0' && qroot[qprefix_len] != '/')) {
        return KIRA_DOC_ERR_INVALID;
    }
    if (st == NULL || st->active_slot > 1U) {
        return KIRA_DOC_ERR_INVALID;
    }

    size_t qlen = strlen(qroot);
    while (qlen > qprefix_len && qroot[qlen - 1U] == '/') {
        qlen--;
    }
    if (qlen > 4096U) {
        return KIRA_DOC_ERR_INVALID;
    }

    int n = snprintf(out_dest, out_cap, "%.*s/gen-%llu-e%llu",
                     (int)qlen, qroot,
                     (unsigned long long)ts_sec,
                     (unsigned long long)st->epoch);
    if (n < 0 || (size_t)n >= out_cap) {
        out_dest[0] = '\0';
        return KIRA_DOC_ERR_OVERFLOW;
    }
    return KIRA_DOC_OK;
}
