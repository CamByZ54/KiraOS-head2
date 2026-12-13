#define _POSIX_C_SOURCE 200809L

#include "kira_proc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t get_host_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) {
        return 4096U;
    }
    return (size_t)ps;
}

static bool parse_u64_after_colon(const char *line, uint64_t *out_val) {
    const char *colon = strchr(line, ':');
    if (!colon) {
        return false;
    }
    const char *p = colon + 1;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (!isdigit((unsigned char)*p)) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(p, &end, 10);
    if (errno != 0 || end == p) {
        return false;
    }
    *out_val = (uint64_t)v;
    return true;
}

int kira_proc_read_meminfo(const char *path, kira_proc_meminfo_t *out) {
    if (!path || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[256];
    bool got_total = false;

    while (fgets(line, sizeof(line), fp) != NULL) {
        uint64_t val = 0;
        if (strncmp(line, "MemTotal:", 9) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->mem_total_kb = val;
                got_total = true;
            }
        } else if (strncmp(line, "MemFree:", 8) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->mem_free_kb = val;
            }
        } else if (strncmp(line, "MemAvailable:", 13) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->mem_available_kb = val;
                out->has_mem_available = true;
            }
        } else if (strncmp(line, "Buffers:", 8) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->buffers_kb = val;
            }
        } else if (strncmp(line, "Cached:", 7) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->cached_kb = val;
            }
        } else if (strncmp(line, "SwapTotal:", 10) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->swap_total_kb = val;
            }
        } else if (strncmp(line, "SwapFree:", 9) == 0) {
            if (parse_u64_after_colon(line, &val)) {
                out->swap_free_kb = val;
            }
        }
    }

    fclose(fp);

    if (!got_total) {
        return -1;
    }

    if (out->has_mem_available) {
        out->mem_used_kb = (out->mem_total_kb >= out->mem_available_kb)
                               ? (out->mem_total_kb - out->mem_available_kb)
                               : 0U;
    } else {
        uint64_t reclaimable = out->mem_free_kb + out->buffers_kb + out->cached_kb;
        out->mem_used_kb = (out->mem_total_kb >= reclaimable)
                               ? (out->mem_total_kb - reclaimable)
                               : 0U;
    }

    if (out->mem_total_kb > 0U) {
        out->mem_used_pct =
            ((double)out->mem_used_kb * 100.0) / (double)out->mem_total_kb;
    }

    return 0;
}

int kira_proc_read_loadavg(const char *path, kira_proc_loadavg_t *out) {
    if (!path || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[256];
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    double l1 = 0.0, l5 = 0.0, l15 = 0.0;
    unsigned int running = 0U, total = 0U;
    int last_pid = 0;

    int matched = sscanf(line, "%lf %lf %lf %u/%u %d",
                         &l1, &l5, &l15, &running, &total, &last_pid);
    if (matched < 5) {
        return -1;
    }

    out->load_1m = l1;
    out->load_5m = l5;
    out->load_15m = l15;
    out->running_tasks = (uint32_t)running;
    out->total_tasks = (uint32_t)total;
    out->last_pid = (matched >= 6) ? (int32_t)last_pid : 0;

    return 0;
}

static bool parse_cpu_line(const char *p, kira_proc_cpu_times_t *out) {
    memset(out, 0, sizeof(*out));
    unsigned long long v[10] = {0};
    int n = sscanf(p,
                   "%llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
                   &v[0], &v[1], &v[2], &v[3], &v[4],
                   &v[5], &v[6], &v[7], &v[8], &v[9]);
    if (n < 4) {
        return false;
    }
    out->user       = (uint64_t)v[0];
    out->nice       = (uint64_t)v[1];
    out->system     = (uint64_t)v[2];
    out->idle       = (uint64_t)v[3];
    out->iowait     = (n > 4) ? (uint64_t)v[4] : 0U;
    out->irq        = (n > 5) ? (uint64_t)v[5] : 0U;
    out->softirq    = (n > 6) ? (uint64_t)v[6] : 0U;
    out->steal      = (n > 7) ? (uint64_t)v[7] : 0U;
    out->guest      = (n > 8) ? (uint64_t)v[8] : 0U;
    out->guest_nice = (n > 9) ? (uint64_t)v[9] : 0U;
    return true;
}

int kira_proc_read_stat(const char *path, kira_proc_stat_t *out) {
    if (!path || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[4096];
    bool got_cpu = false;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "cpu ", 4) == 0 || strncmp(line, "cpu\t", 4) == 0) {
            if (parse_cpu_line(line + 4, &out->total)) {
                got_cpu = true;
            }
        } else if (strncmp(line, "cpu", 3) == 0 &&
                   isdigit((unsigned char)line[3])) {
            const char *p = line + 3;
            while (isdigit((unsigned char)*p)) {
                p++;
            }
            if ((*p == ' ' || *p == '\t') &&
                out->cpu_count < KIRA_PROC_MAX_CPUS) {
                if (parse_cpu_line(p, &out->cpus[out->cpu_count])) {
                    out->cpu_count++;
                }
            }
        } else if (strncmp(line, "ctxt ", 5) == 0) {
            unsigned long long v = 0;
            if (sscanf(line + 5, "%llu", &v) == 1) {
                out->ctxt_switches = (uint64_t)v;
            }
        } else if (strncmp(line, "btime ", 6) == 0) {
            unsigned long long v = 0;
            if (sscanf(line + 6, "%llu", &v) == 1) {
                out->boot_time_sec = (uint64_t)v;
            }
        } else if (strncmp(line, "processes ", 10) == 0) {
            unsigned long long v = 0;
            if (sscanf(line + 10, "%llu", &v) == 1) {
                out->processes_forked = (uint64_t)v;
            }
        } else if (strncmp(line, "procs_running ", 14) == 0) {
            unsigned long long v = 0;
            if (sscanf(line + 14, "%llu", &v) == 1) {
                out->procs_running = (uint64_t)v;
            }
        } else if (strncmp(line, "procs_blocked ", 14) == 0) {
            unsigned long long v = 0;
            if (sscanf(line + 14, "%llu", &v) == 1) {
                out->procs_blocked = (uint64_t)v;
            }
        }
    }

    fclose(fp);
    return got_cpu ? 0 : -1;
}

static bool parse_pid_dirname(const char *name, int32_t *out_pid) {
    if (!name || name[0] == '\0') {
        return false;
    }
    for (const char *p = name; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(name, &end, 10);
    if (errno != 0 || end == name || *end != '\0' || v <= 0 || v > INT32_MAX) {
        return false;
    }
    *out_pid = (int32_t)v;
    return true;
}

static bool read_proc_comm(const char *proc_root,
                           int32_t pid,
                           char *buf,
                           size_t buf_cap) {
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%d/comm", proc_root, (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    if (fgets(buf, (int)buf_cap, fp) == NULL) {
        fclose(fp);
        return false;
    }
    fclose(fp);

    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    return len > 0;
}

static bool read_proc_pid_stat(const char *proc_root,
                               int32_t pid,
                               size_t page_size,
                               kira_proc_entry_t *out) {
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%d/stat", proc_root, (int)pid);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return false;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }

    char line[2048];
    if (fgets(line, sizeof(line), fp) == NULL) {
        fclose(fp);
        return false;
    }
    fclose(fp);

    /* Find the first '(' and last ')' because comm may contain spaces or ')'. */
    const char *open_paren = strchr(line, '(');
    const char *close_paren = strrchr(line, ')');
    if (!open_paren || !close_paren || close_paren <= open_paren) {
        return false;
    }

    /* Fallback name from stat if /proc/<pid>/comm was not already populated. */
    if (out->name[0] == '\0') {
        size_t comm_len = (size_t)(close_paren - open_paren - 1);
        if (comm_len >= KIRA_PROC_NAME_LEN) {
            comm_len = KIRA_PROC_NAME_LEN - 1;
        }
        memcpy(out->name, open_paren + 1, comm_len);
        out->name[comm_len] = '\0';
    }

    const char *p = close_paren + 1;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0') {
        return false;
    }

    /* Field 3: state character */
    out->state = *p++;
    while (*p == ' ' || *p == '\t') {
        p++;
    }

    /* Parse fields 4..24 (21 whitespace-separated numeric fields):
     * idx 0:  ppid (field 4)
     * idx 10: utime (field 14)
     * idx 11: stime (field 15)
     * idx 16: num_threads (field 20)
     * idx 19: vsize (field 23)
     * idx 20: rss (field 24)
     */
    long long fields[21] = {0};
    for (int i = 0; i < 21; i++) {
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            return false;
        }
        char *end = NULL;
        errno = 0;
        long long val = strtoll(p, &end, 10);
        if (end == p) {
            return false;
        }
        /* Clamp unsigned large values gracefully if ERANGE occurs on non-RSS fields */
        if (errno == ERANGE) {
            errno = 0;
            unsigned long long uval = strtoull(p, &end, 10);
            val = (uval > (unsigned long long)LLONG_MAX) ? LLONG_MAX : (long long)uval;
        }
        fields[i] = val;
        p = end;
    }

    out->pid = pid;
    out->ppid = (fields[0] >= 0 && fields[0] <= INT32_MAX) ? (int32_t)fields[0] : 0;
    out->utime_ticks = (fields[10] > 0) ? (uint64_t)fields[10] : 0U;
    out->stime_ticks = (fields[11] > 0) ? (uint64_t)fields[11] : 0U;
    out->num_threads = (fields[16] >= 0 && fields[16] <= INT32_MAX)
                           ? (int32_t)fields[16]
                           : 0;
    out->vsize_bytes = (fields[19] > 0) ? (uint64_t)fields[19] : 0U;
    out->rss_pages = (fields[20] > 0) ? (uint64_t)fields[20] : 0U;
    out->rss_kb = (out->rss_pages * (uint64_t)page_size) / 1024U;

    return true;
}

int kira_proc_enum_procs(const char *proc_root,
                         kira_proc_entry_t *out_entries,
                         size_t max_entries,
                         size_t *out_count,
                         size_t *out_total_found) {
    if (!proc_root || (!out_entries && max_entries > 0) || !out_count) {
        return -1;
    }

    *out_count = 0;
    if (out_total_found) {
        *out_total_found = 0;
    }

    DIR *dir = opendir(proc_root);
    if (!dir) {
        return -1;
    }

    size_t page_size = get_host_page_size();
    size_t count = 0;
    size_t total = 0;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        int32_t pid = 0;
        if (!parse_pid_dirname(ent->d_name, &pid)) {
            continue;
        }

        kira_proc_entry_t entry;
        memset(&entry, 0, sizeof(entry));
        entry.pid = pid;

        /* Best-effort /proc/<pid>/comm; fall back to stat's (comm) if needed. */
        (void)read_proc_comm(proc_root, pid, entry.name, sizeof(entry.name));

        if (!read_proc_pid_stat(proc_root, pid, page_size, &entry)) {
            /* Process may have exited between readdir and fopen; skip cleanly. */
            continue;
        }

        total++;
        if (count < max_entries) {
            out_entries[count++] = entry;
        }
    }

    closedir(dir);

    *out_count = count;
    if (out_total_found) {
        *out_total_found = total;
    }
    return 0;
}

int kira_proc_collect_from(const char *proc_root, kira_proc_snapshot_t *out) {
    if (!proc_root || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    out->page_size_bytes = get_host_page_size();

    char path[256];
    int n = snprintf(path, sizeof(path), "%s/meminfo", proc_root);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    if (kira_proc_read_meminfo(path, &out->mem) != 0) {
        return -1;
    }

    n = snprintf(path, sizeof(path), "%s/loadavg", proc_root);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    if (kira_proc_read_loadavg(path, &out->load) != 0) {
        return -1;
    }

    n = snprintf(path, sizeof(path), "%s/stat", proc_root);
    if (n <= 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    if (kira_proc_read_stat(path, &out->stat) != 0) {
        return -1;
    }

    if (kira_proc_enum_procs(proc_root,
                             out->procs,
                             KIRA_PROC_MAX_PROCS,
                             &out->proc_count,
                             &out->proc_total_found) != 0) {
        return -1;
    }

    return 0;
}

int kira_proc_collect(kira_proc_snapshot_t *out) {
    return kira_proc_collect_from("/proc", out);
}

const kira_proc_entry_t *kira_proc_find_pid(const kira_proc_snapshot_t *snap,
                                            int32_t pid) {
    if (!snap || pid <= 0) {
        return NULL;
    }
    for (size_t i = 0; i < snap->proc_count; i++) {
        if (snap->procs[i].pid == pid) {
            return &snap->procs[i];
        }
    }
    return NULL;
}

static uint64_t cpu_total_ticks(const kira_proc_cpu_times_t *t) {
    return t->user + t->nice + t->system + t->idle +
           t->iowait + t->irq + t->softirq + t->steal;
}

static uint64_t cpu_idle_ticks(const kira_proc_cpu_times_t *t) {
    return t->idle + t->iowait;
}

double kira_proc_cpu_usage_pct(const kira_proc_cpu_times_t *prev,
                               const kira_proc_cpu_times_t *curr) {
    if (!prev || !curr) {
        return 0.0;
    }
    uint64_t prev_total = cpu_total_ticks(prev);
    uint64_t curr_total = cpu_total_ticks(curr);
    uint64_t prev_idle = cpu_idle_ticks(prev);
    uint64_t curr_idle = cpu_idle_ticks(curr);

    if (curr_total <= prev_total) {
        return 0.0;
    }
    uint64_t delta_total = curr_total - prev_total;
    uint64_t delta_idle = (curr_idle >= prev_idle) ? (curr_idle - prev_idle) : 0U;
    if (delta_idle >= delta_total) {
        return 0.0;
    }

    double pct = ((double)(delta_total - delta_idle) * 100.0) / (double)delta_total;
    if (pct < 0.0) {
        return 0.0;
    }
    if (pct > 100.0) {
        return 100.0;
    }
    return pct;
}

static int cmp_proc_rss_desc(const void *a, const void *b) {
    const kira_proc_entry_t *pa = (const kira_proc_entry_t *)a;
    const kira_proc_entry_t *pb = (const kira_proc_entry_t *)b;
    if (pa->rss_pages > pb->rss_pages) {
        return -1;
    }
    if (pa->rss_pages < pb->rss_pages) {
        return 1;
    }
    if (pa->pid < pb->pid) {
        return -1;
    }
    if (pa->pid > pb->pid) {
        return 1;
    }
    return 0;
}

void kira_proc_sort_by_rss(kira_proc_snapshot_t *snap) {
    if (!snap || snap->proc_count < 2) {
        return;
    }
    qsort(snap->procs, snap->proc_count, sizeof(snap->procs[0]), cmp_proc_rss_desc);
}

const char *kira_proc_state_name(char state) {
    switch (state) {
        case 'R': return "Running";
        case 'S': return "Sleeping";
        case 'D': return "Disk Sleep";
        case 'Z': return "Zombie";
        case 'T': return "Stopped";
        case 't': return "Tracing Stop";
        case 'I': return "Idle";
        case 'X': return "Dead";
        default:  return "Unknown";
    }
}

int kira_proc_format_summary(const kira_proc_snapshot_t *snap,
                             char *buf,
                             size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0) {
        return -1;
    }

    double mem_used_mib = (double)snap->mem.mem_used_kb / 1024.0;
    double mem_total_mib = (double)snap->mem.mem_total_kb / 1024.0;

    int n = snprintf(buf,
                     buf_cap,
                     "MEM %.1f/%.1f MiB (%.1f%%) | LOAD %.2f %.2f %.2f | CPUs %zu | PROCS %zu",
                     mem_used_mib,
                     mem_total_mib,
                     snap->mem.mem_used_pct,
                     snap->load.load_1m,
                     snap->load.load_5m,
                     snap->load.load_15m,
                     snap->stat.cpu_count,
                     snap->proc_total_found);
    if (n < 0) {
        return -1;
    }
    if ((size_t)n >= buf_cap) {
        return (int)(buf_cap - 1);
    }
    return n;
}
