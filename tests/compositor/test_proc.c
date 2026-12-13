#define _POSIX_C_SOURCE 200809L

#include "kira_proc.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_fixture(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void test_live_host_telemetry(void) {
    kira_proc_snapshot_t snap;
    int rc = kira_proc_collect(&snap);
    assert(rc == 0);

    /* Verify /proc/meminfo live values */
    assert(snap.mem.mem_total_kb > 0U);
    assert(snap.mem.mem_used_kb <= snap.mem.mem_total_kb);
    assert(snap.mem.mem_used_pct >= 0.0 && snap.mem.mem_used_pct <= 100.0);

    /* Verify /proc/loadavg live values */
    assert(snap.load.load_1m >= 0.0);
    assert(snap.load.load_5m >= 0.0);
    assert(snap.load.load_15m >= 0.0);
    assert(snap.load.total_tasks > 0U);

    /* Verify /proc/stat live values */
    assert(snap.stat.cpu_count > 0U);
    assert(snap.stat.cpu_count <= KIRA_PROC_MAX_CPUS);
    assert((snap.stat.total.user + snap.stat.total.system + snap.stat.total.idle) > 0U);

    /* Verify live PID enumeration finds current test_proc process */
    assert(snap.proc_count > 0U);
    assert(snap.proc_count <= KIRA_PROC_MAX_PROCS);
    assert(snap.proc_total_found >= snap.proc_count);

    int32_t self_pid = (int32_t)getpid();
    const kira_proc_entry_t *self = kira_proc_find_pid(&snap, self_pid);
    assert(self != NULL);
    assert(self->pid == self_pid);
    assert(self->name[0] != '\0');
    assert(self->state == 'R' || self->state == 'S' || self->state == 'D');
    assert(self->rss_pages > 0U);
    assert(self->rss_kb > 0U);

    /* Verify sorting by RSS descending, then re-locate self PID */
    kira_proc_sort_by_rss(&snap);
    for (size_t i = 1; i < snap.proc_count; i++) {
        assert(snap.procs[i - 1].rss_pages >= snap.procs[i].rss_pages);
    }
    self = kira_proc_find_pid(&snap, self_pid);
    assert(self != NULL);
    assert(self->pid == self_pid);

    /* Verify formatted summary */
    char summary[256];
    int len = kira_proc_format_summary(&snap, summary, sizeof(summary));
    assert(len > 0);
    assert(strstr(summary, "MEM ") != NULL);
    assert(strstr(summary, "LOAD ") != NULL);
    assert(strstr(summary, "PROCS ") != NULL);

    printf("[PASS] Live host telemetry:\n");
    printf("       %s\n", summary);
    printf("       Self PID=%d name=\"%s\" state=%c (%s) rss=%llu pages (%llu KiB)\n",
           (int)self->pid,
           self->name,
           self->state,
           kira_proc_state_name(self->state),
           (unsigned long long)self->rss_pages,
           (unsigned long long)self->rss_kb);
}

static void test_cpu_usage_math(void) {
    kira_proc_cpu_times_t t0 = {
        .user = 1000, .nice = 0, .system = 500, .idle = 8500,
        .iowait = 0, .irq = 0, .softirq = 0, .steal = 0
    };
    kira_proc_cpu_times_t t1 = {
        .user = 1250, .nice = 0, .system = 550, .idle = 9200,
        .iowait = 0, .irq = 0, .softirq = 0, .steal = 0
    };
    /* Delta total = 1000, delta idle = 700, active = 300 -> 30.0% */
    double pct = kira_proc_cpu_usage_pct(&t0, &t1);
    assert(pct > 29.99 && pct < 30.01);

    /* Same sample -> 0.0% */
    assert(kira_proc_cpu_usage_pct(&t0, &t0) == 0.0);
    assert(kira_proc_cpu_usage_pct(NULL, &t1) == 0.0);

    printf("[PASS] CPU utilization delta math (30.0%% verified)\n");
}

static void test_tricky_comm_and_synthetic_proc(void) {
    const char *root = "/tmp/kira_proc_test_root";
    const char *pid_dir = "/tmp/kira_proc_test_root/4242";
    (void)mkdir(root, 0755);
    (void)mkdir(pid_dir, 0755);

    write_fixture("/tmp/kira_proc_test_root/meminfo",
                  "MemTotal:        4096000 kB\n"
                  "MemFree:         1000000 kB\n"
                  "MemAvailable:    2048000 kB\n"
                  "Buffers:          100000 kB\n"
                  "Cached:           900000 kB\n"
                  "SwapTotal:       1024000 kB\n"
                  "SwapFree:        1024000 kB\n");

    write_fixture("/tmp/kira_proc_test_root/loadavg",
                  "1.25 0.75 0.50 2/128 4242\n");

    write_fixture("/tmp/kira_proc_test_root/stat",
                  "cpu  100 10 50 840 0 0 0 0 0 0\n"
                  "cpu0 50 5 25 420 0 0 0 0 0 0\n"
                  "cpu1 50 5 25 420 0 0 0 0 0 0\n"
                  "ctxt 99999\n"
                  "btime 1700000000\n"
                  "processes 5000\n"
                  "procs_running 2\n"
                  "procs_blocked 0\n");

    /* Test process name with spaces and nested parentheses */
    write_fixture("/tmp/kira_proc_test_root/4242/comm",
                  "kira (worker 1)\n");
    write_fixture("/tmp/kira_proc_test_root/4242/stat",
                  "4242 (kira (worker 1)) S 1 4242 4242 0 -1 4194304 "
                  "10 0 0 0 120 35 0 0 20 0 4 0 12345 16777216 1024 18446744073709551615\n");

    kira_proc_snapshot_t snap;
    assert(kira_proc_collect_from(root, &snap) == 0);
    assert(snap.mem.mem_total_kb == 4096000U);
    assert(snap.mem.mem_used_kb == 2048000U);
    assert(snap.mem.mem_used_pct > 49.99 && snap.mem.mem_used_pct < 50.01);
    assert(snap.load.running_tasks == 2U);
    assert(snap.load.total_tasks == 128U);
    assert(snap.load.last_pid == 4242);
    assert(snap.stat.cpu_count == 2U);
    assert(snap.stat.ctxt_switches == 99999U);
    assert(snap.proc_count == 1U);

    const kira_proc_entry_t *p = kira_proc_find_pid(&snap, 4242);
    assert(p != NULL);
    assert(strcmp(p->name, "kira (worker 1)") == 0);
    assert(p->state == 'S');
    assert(p->ppid == 1);
    assert(p->num_threads == 4);
    assert(p->utime_ticks == 120U);
    assert(p->stime_ticks == 35U);
    assert(p->vsize_bytes == 16777216U);
    assert(p->rss_pages == 1024U);

    /* Clean up synthetic fixtures */
    (void)unlink("/tmp/kira_proc_test_root/4242/comm");
    (void)unlink("/tmp/kira_proc_test_root/4242/stat");
    (void)rmdir(pid_dir);
    (void)unlink("/tmp/kira_proc_test_root/meminfo");
    (void)unlink("/tmp/kira_proc_test_root/loadavg");
    (void)unlink("/tmp/kira_proc_test_root/stat");
    (void)rmdir(root);

    printf("[PASS] Synthetic /proc fixtures & tricky (comm) parsing\n");
}

int main(void) {
    test_live_host_telemetry();
    test_cpu_usage_math();
    test_tricky_comm_and_synthetic_proc();
    printf("ALL KIRA_PROC TESTS PASSED.\n");
    return 0;
}
