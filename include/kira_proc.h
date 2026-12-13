#ifndef KIRA_PROC_H
#define KIRA_PROC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_PROC_MAX_CPUS  64
#define KIRA_PROC_MAX_PROCS 512
#define KIRA_PROC_NAME_LEN  64

typedef struct {
    uint64_t mem_total_kb;
    uint64_t mem_free_kb;
    uint64_t mem_available_kb;
    uint64_t buffers_kb;
    uint64_t cached_kb;
    uint64_t swap_total_kb;
    uint64_t swap_free_kb;
    uint64_t mem_used_kb;
    double   mem_used_pct;
    bool     has_mem_available;
} kira_proc_meminfo_t;

typedef struct {
    double   load_1m;
    double   load_5m;
    double   load_15m;
    uint32_t running_tasks;
    uint32_t total_tasks;
    int32_t  last_pid;
} kira_proc_loadavg_t;

typedef struct {
    uint64_t user;
    uint64_t nice;
    uint64_t system;
    uint64_t idle;
    uint64_t iowait;
    uint64_t irq;
    uint64_t softirq;
    uint64_t steal;
    uint64_t guest;
    uint64_t guest_nice;
} kira_proc_cpu_times_t;

typedef struct {
    kira_proc_cpu_times_t total;
    kira_proc_cpu_times_t cpus[KIRA_PROC_MAX_CPUS];
    size_t                cpu_count;
    uint64_t              ctxt_switches;
    uint64_t              boot_time_sec;
    uint64_t              processes_forked;
    uint64_t              procs_running;
    uint64_t              procs_blocked;
} kira_proc_stat_t;

typedef struct {
    int32_t  pid;
    int32_t  ppid;
    char     name[KIRA_PROC_NAME_LEN];
    char     state;
    int32_t  num_threads;
    uint64_t utime_ticks;
    uint64_t stime_ticks;
    uint64_t vsize_bytes;
    uint64_t rss_pages;
    uint64_t rss_kb;
} kira_proc_entry_t;

typedef struct {
    kira_proc_meminfo_t mem;
    kira_proc_loadavg_t load;
    kira_proc_stat_t    stat;
    kira_proc_entry_t   procs[KIRA_PROC_MAX_PROCS];
    size_t              proc_count;
    size_t              proc_total_found;
    size_t              page_size_bytes;
} kira_proc_snapshot_t;

/* Reads and parses /proc/meminfo (or a custom path).
 * Returns 0 on success, -1 on error. */
int kira_proc_read_meminfo(const char *path, kira_proc_meminfo_t *out);

/* Reads and parses /proc/loadavg (or a custom path).
 * Returns 0 on success, -1 on error. */
int kira_proc_read_loadavg(const char *path, kira_proc_loadavg_t *out);

/* Reads and parses /proc/stat (or a custom path).
 * Returns 0 on success, -1 on error. */
int kira_proc_read_stat(const char *path, kira_proc_stat_t *out);

/* Enumerates live PIDs from <proc_root>/<pid>/comm and <proc_root>/<pid>/stat
 * into the caller-provided bounded array.
 * Returns 0 on success, -1 on error. */
int kira_proc_enum_procs(const char *proc_root,
                         kira_proc_entry_t *out_entries,
                         size_t max_entries,
                         size_t *out_count,
                         size_t *out_total_found);

/* Collects a full live Linux process & system telemetry snapshot from /proc.
 * Returns 0 on success, -1 on error. */
int kira_proc_collect(kira_proc_snapshot_t *out);

/* Collects a full telemetry snapshot from a custom proc root directory.
 * Returns 0 on success, -1 on error. */
int kira_proc_collect_from(const char *proc_root, kira_proc_snapshot_t *out);

/* Looks up a process entry by PID in a snapshot, or returns NULL if absent. */
const kira_proc_entry_t *kira_proc_find_pid(const kira_proc_snapshot_t *snap,
                                            int32_t pid);

/* Computes aggregate CPU utilization percentage [0.0, 100.0] between two
 * kira_proc_cpu_times_t samples. Returns 0.0 if delta is zero or inputs NULL. */
double kira_proc_cpu_usage_pct(const kira_proc_cpu_times_t *prev,
                               const kira_proc_cpu_times_t *curr);

/* Sorts snapshot->procs in descending order of rss_pages (tie-break: pid asc). */
void kira_proc_sort_by_rss(kira_proc_snapshot_t *snap);

/* Returns a human-readable label for a Linux process state character. */
const char *kira_proc_state_name(char state);

/* Formats a compact single-line telemetry summary for the KiraOS status bar.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_proc_format_summary(const kira_proc_snapshot_t *snap,
                             char *buf,
                             size_t buf_cap);

#endif
