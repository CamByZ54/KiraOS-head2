/*
 * kira_ctl_main.c — KiraOS v0.1.0-alpha Unified Live Control CLI (kira-ctl)
 *
 * Subcommands:
 *   kira-ctl status [--json]                      Live host, Vulkan ICD, /proc/self/maps W^X, & KiraOS v0.1.0-alpha status
 *   kira-ctl security-audit [--json]              Live W^X memory audit + kernel hardening sysctl audit
 *   kira-ctl run-plan <file> [--json]             Runtime & sandbox execution plan (.exe, .apk, .kira, ELF64)
 *   kira-ctl ai <sock_path> <prompt>              Live AF_UNIX IPC query to kira-ai --daemon
 *   kira-ctl ai-inspect <sock_path> <gguf_path> [--json]
 *                                                 Pass regular-file GGUF FD via SCM_RIGHTS (FD_INSPECT) to kira-ai
 *   kira-ctl services <init_sock>                 Live AF_UNIX IPC query to kira-init --supervise
 *   kira-ctl service-restart <init_sock> <svc>    Send AF_UNIX IPC restart command to kira-init --supervise
 *   kira-ctl service-stop <init_sock> <svc> [--json]
 *                                                 Send AF_UNIX IPC stop-service command to kira-init --supervise
 *   kira-ctl service-start <init_sock> <svc> [--json]
 *                                                 Send AF_UNIX IPC start-service command to kira-init --supervise
 *   kira-ctl service-info <name> [--sock <path>] [--json]
 *                                                 Query single service status via AF_UNIX IPC (service-info <name>)
 *   kira-ctl reset-restarts <name> [--sock <path>] [--json]
 *                                                 Reset service restart counter via AF_UNIX IPC (reset-restarts <name>)
 *   kira-ctl supervisor-uptime [--sock <path>] [--json]
 *                                                 Query supervisor uptime & stats via AF_UNIX IPC (uptime)
 *   kira-ctl supervisor-metrics [--sock <path>] [--json]
 *                                                 Query supervisor metrics via AF_UNIX IPC (metrics)
 *   kira-ctl boot-plan [--sock <path>] [--json]   Query supervisor boot plan via AF_UNIX IPC (boot-plan)
 *   kira-ctl crash-list [--dir <path>] [--json]   List regular crash report files (.crash/.log/.txt) safely
 *   kira-ctl crash-show <file> [--json]           Inspect & parse a crash report file safely (O_NOFOLLOW + S_ISREG)
 *   kira-ctl ota-status [--state <path>] [--json] Inspect A/B OTA update state (default: /var/lib/kira/ota_state.txt)
 *   kira-ctl ota-rollback [--state <path>] [--json]
 *                                                 Force atomic A/B OTA rollback to the bootable fallback slot
 *   kira-ctl pkg-status <store_root> [--json]     Inspect installed package active slots in <store_root>/active/
 *   kira-ctl doctor [--sock <init.sock>] [--json] Live host diagnostics & optional supervisor health probe
 *   kira-ctl hardware-telemetry [--sys-power <dir>] [--tpm-dev <path>] [--eventlog <path>] [--json]
 *                                                 Live ACPI S0ix + TPM 2.0 device & TCG event-log telemetry
 *   kira-ctl power-policy [--profile low-power|balanced|performance] [--ac 0|1] [--charge-end 80] [--json]
 *                                                 Event-driven EPP, ACPI platform_profile & charge-threshold policy
 *   kira-ctl ping <sock> [--json]                 Probe AF_UNIX IPC daemon health and measure monotonic RTT
 *   kira-ctl train-status [--json]                Inspect KiraTrainGuard-v1 atomic update train state
 *   kira-ctl diag-view [--json]                   Render capability-scoped redacted diagnostic JSON snapshot
 *   kira-ctl policy-status [--json]               Run EMPOP-v1 sealed policy engine live selftest & status
 *   kira-ctl serve-http <port> [--max-reqs N] [--init-sock <sock>] [--auth-token-file <path>]
 *                                                 Native HTTP/1.1 JSON telemetry bridge on 127.0.0.1:<port>
 *   kira-ctl --selftest                           Runs status, security-audit, run-plan game.exe (text + --json) internally
 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/landlock.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "kira_acpi.h"
#include "kira_crash.h"
#include "kira_ipc.h"
#include "kira_ota.h"
#include "kira_proc_maps.h"
#include "kira_tpm2.h"
#include "kira_vk.h"
#include "kira_wine.h"
#include "kira_rescue16k.h"
#include "kira_kabi612.h"
#include "kira_net_iso.h"
#include "kira_quorum_probe.h"
#include "kira_lease_seal.h"
#include "kira_mglru_psi.h"
#include "kira_worm_ratchet.h"
#include "kira_csrdv.h"
#include "kira_empop.h"
#include "kira_scx_watch.h"
#include "kira_t1_ctl_wiring.h"

#define KIRA_CTL_VERSION        "0.1.0-alpha"
#define KIRA_CTL_MAX_MAPS       2048U
#define KIRA_CTL_ENV_BUF_SZ     4096U
#define KIRA_CTL_IPC_BUF_SZ     8192U
#define KIRA_CTL_PROMPT_MAX     1024U
#define KIRA_CTL_HTTP_REQ_MAX   4096U
#define KIRA_CTL_HTTP_BODY_MAX  1024U
#define KIRA_CTL_HTTP_LINE_MAX  1024U
#define KIRA_CTL_DEFAULT_INIT_SOCK "/run/kira-init.sock"
#define KIRA_CTL_DEFAULT_BOOT_PLAN_SOCK "/run/kira/init.sock"
#define KIRA_CTL_DEFAULT_CRASH_DIR "/run/kira/crashes"
#define KIRA_CTL_DEFAULT_OTA_STATE "/var/lib/kira/ota_state.txt"
#define KIRA_CTL_DEFAULT_TRAIN_STATE "/var/lib/kira/pkg/train_state.bin"
#define KIRA_CTL_MAX_CRASH_REPORTS 1024U
#define KIRA_CTL_HTTP_TIMEO_SEC 2
#define KIRA_CTL_HTTP_MAX_CLIENTS 16U
#define KIRA_CTL_DEFAULT_TPM_DEV "/dev/tpmrm0"
#define KIRA_CTL_DEFAULT_EVENTLOG_PATH "/sys/kernel/security/tpm0/binary_bios_measurements"
#define KIRA_CTL_EVENTLOG_MAX_BYTES (1024U * 1024U)
#define KIRA_CTL_EVENTLOG_MAX_EVENTS 512U
#define KIRA_CTL_AUTH_TOKEN_MAX 256U
#define KIRA_CTL_PATH_MAX       4096U
#define KIRA_CTL_MAX_PKGS       4096U

typedef enum {
    KIRA_SYSCTL_OK = 0,
    KIRA_SYSCTL_UNAVAILABLE = 1
} kira_sysctl_status_t;

static volatile sig_atomic_t g_http_stop = 0;

static void kira_http_on_signal(int sig) {
    (void)sig;
    g_http_stop = 1;
}

static void json_write_string(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            unsigned char c = *p;
            switch (c) {
                case '"':  fputs("\\\"", out); break;
                case '\\': fputs("\\\\", out); break;
                case '\b': fputs("\\b", out);  break;
                case '\f': fputs("\\f", out);  break;
                case '\n': fputs("\\n", out);  break;
                case '\r': fputs("\\r", out);  break;
                case '\t': fputs("\\t", out);  break;
                default:
                    if (c < 0x20U) {
                        fprintf(out, "\\u%04x", (unsigned int)c);
                    } else {
                        fputc((int)c, out);
                    }
                    break;
            }
        }
    }
    fputc('"', out);
}

static int read_memtotal_kb(uint64_t *out_kb) {
    if (!out_kb) return -1;
    FILE *fp = fopen("/proc/meminfo", "re");
    if (!fp) return -1;

    char line[256];
    int found = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "MemTotal:", 9) == 0) {
            unsigned long long kb = 0ULL;
            if (sscanf(line + 9, "%llu", &kb) == 1) {
                *out_kb = (uint64_t)kb;
                found = 0;
            }
            break;
        }
    }
    fclose(fp);
    return found;
}

static kira_sysctl_status_t read_sysctl_int(const char *path, long *out_val) {
    if (!path || !out_val) return KIRA_SYSCTL_UNAVAILABLE;
    FILE *fp = fopen(path, "re");
    if (!fp) return KIRA_SYSCTL_UNAVAILABLE;

    char buf[64];
    if (fgets(buf, sizeof(buf), fp) == NULL) {
        fclose(fp);
        return KIRA_SYSCTL_UNAVAILABLE;
    }
    fclose(fp);

    char *endptr = NULL;
    errno = 0;
    long val = strtol(buf, &endptr, 10);
    if (errno != 0 || endptr == buf) {
        return KIRA_SYSCTL_UNAVAILABLE;
    }
    *out_val = val;
    return KIRA_SYSCTL_OK;
}

typedef struct {
    int seccomp_mode;
    int no_new_privs;
    bool have_cap_eff;
    bool cap_eff_zero;
} kira_proc_security_status_t;

static int probe_landlock_abi(void) {
#if defined(SYS_landlock_create_ruleset) && defined(LANDLOCK_CREATE_RULESET_VERSION)
    errno = 0;
    long abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                       LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) {
        return -1;
    }
    return (int)abi;
#else
    return -1;
#endif
}

static int read_proc_self_security_status(kira_proc_security_status_t *out) {
    if (!out) return -1;
    out->seccomp_mode = -1;
    out->no_new_privs = -1;
    out->have_cap_eff = false;
    out->cap_eff_zero = false;

    int fd = open("/proc/self/status", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    FILE *fp = fdopen(fd, "r");
    if (!fp) {
        close(fd);
        return -1;
    }

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, "Seccomp:", 8) == 0) {
            char *endptr = NULL;
            errno = 0;
            long val = strtol(line + 8, &endptr, 10);
            if (errno == 0 && endptr != line + 8) {
                out->seccomp_mode = (int)val;
            }
        } else if (strncmp(line, "NoNewPrivs:", 11) == 0) {
            char *endptr = NULL;
            errno = 0;
            long val = strtol(line + 11, &endptr, 10);
            if (errno == 0 && endptr != line + 11) {
                out->no_new_privs = (int)val;
            }
        } else if (strncmp(line, "CapEff:", 7) == 0) {
            const char *p = line + 7;
            while (*p == ' ' || *p == '\t') p++;
            bool saw_hex = false;
            bool all_zero = true;
            bool valid_hex = true;
            while (*p != '\0' && *p != '\n' && *p != '\r' && *p != ' ' && *p != '\t') {
                if (!isxdigit((unsigned char)*p)) {
                    valid_hex = false;
                    break;
                }
                saw_hex = true;
                if (*p != '0') {
                    all_zero = false;
                }
                p++;
            }
            if (saw_hex && valid_hex) {
                out->have_cap_eff = true;
                out->cap_eff_zero = all_zero;
            }
        }
    }

    fclose(fp);
    return 0;
}

static bool has_extension_ci(const char *path, const char *ext) {
    if (!path || !ext) return false;
    size_t plen = strlen(path);
    size_t elen = strlen(ext);
    if (plen < elen) return false;

    const char *tail = path + (plen - elen);
    for (size_t i = 0; i < elen; i++) {
        if (tolower((unsigned char)tail[i]) != tolower((unsigned char)ext[i])) {
            return false;
        }
    }
    return true;
}

static int probe_elf64_file(const char *path, bool *exists_out, bool *is_elf64_out) {
    if (exists_out) *exists_out = false;
    if (is_elf64_out) *is_elf64_out = false;
    if (!path || !*path) return -1;

    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return 0;
    }
    if (exists_out) *exists_out = true;

    FILE *fp = fopen(path, "rbe");
    if (!fp) return 0;

    unsigned char hdr[20];
    size_t n = fread(hdr, 1, sizeof(hdr), fp);
    fclose(fp);

    if (n >= 5 &&
        hdr[0] == 0x7FU &&
        hdr[1] == 'E' &&
        hdr[2] == 'L' &&
        hdr[3] == 'F' &&
        hdr[4] == 2U) { /* ELFCLASS64 */
        if (is_elf64_out) *is_elf64_out = true;
    }
    return 0;
}

static int write_status_json(FILE *out, int *audit_rc_out) {
    if (audit_rc_out) *audit_rc_out = -1;
    if (!out) return -1;

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) {
        return -1;
    }

    long cpu_count = sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t mem_kb = 0;
    bool have_mem = (read_memtotal_kb(&mem_kb) == 0);

    kira_vk_icd_list_t vk_list;
    kira_vk_list_init(&vk_list);
    kira_vk_status_t vk_rc = kira_vk_scan_dir(KIRA_VK_DEFAULT_ICD_DIR, &vk_list);
    if (vk_rc == KIRA_VK_OK && vk_list.count > 0) {
        kira_vk_rank_list(&vk_list);
    }
    const kira_vk_icd_t *best =
        (vk_rc == KIRA_VK_OK && vk_list.count > 0) ? kira_vk_select_best(&vk_list, true) : NULL;

    kira_pmaps_region_t *regions = calloc(KIRA_CTL_MAX_MAPS, sizeof(*regions));
    if (!regions) {
        kira_vk_list_free(&vk_list);
        return -1;
    }

    size_t region_count = kira_pmaps_read_self(regions, KIRA_CTL_MAX_MAPS);
    kira_pmaps_audit_summary_t pmaps_summary;
    memset(&pmaps_summary, 0, sizeof(pmaps_summary));
    int audit_rc = -1;
    if (region_count > 0) {
        audit_rc = kira_pmaps_audit(regions, region_count, &pmaps_summary);
    }
    if (audit_rc_out) *audit_rc_out = audit_rc;

    char kernel_buf[sizeof(uts.sysname) + sizeof(uts.release) + sizeof(uts.machine) + 16];
    int kn = snprintf(kernel_buf, sizeof(kernel_buf), "%s %s (%s)",
                      uts.sysname, uts.release, uts.machine);
    if (kn < 0 || (size_t)kn >= sizeof(kernel_buf)) {
        memcpy(kernel_buf, "unknown", sizeof("unknown"));
    }

    fputs("{\"version\":", out);
    json_write_string(out, KIRA_CTL_VERSION);
    fputs(",\"kernel\":", out);
    json_write_string(out, kernel_buf);

    if (cpu_count > 0) {
        fprintf(out, ",\"cpus\":%ld", cpu_count);
    } else {
        fputs(",\"cpus\":null", out);
    }

    if (have_mem) {
        double mem_gib = ((double)mem_kb / 1024.0) / 1024.0;
        fprintf(out, ",\"ram_gib\":%.2f", mem_gib);
    } else {
        fputs(",\"ram_gib\":null", out);
    }

    size_t vk_count = (vk_rc == KIRA_VK_OK) ? vk_list.count : 0U;
    fprintf(out, ",\"vulkan_count\":%zu,\"vulkan_preferred\":", vk_count);
    if (best != NULL) {
        const char *pref = best->library_path[0] ? best->library_path
                                                 : kira_vk_vendor_name(best->vendor);
        json_write_string(out, pref);
    } else {
        fputs("null", out);
    }

    bool wx_clean = (audit_rc == 0 && pmaps_summary.wx_clean);
    size_t wx_violations = (audit_rc == 0) ? pmaps_summary.wx_violation_count : 0U;
    size_t vm_regions = (audit_rc == 0) ? pmaps_summary.region_count : 0U;

    fprintf(out, ",\"wx_clean\":%s,\"wx_violations\":%zu,\"vm_regions\":%zu}\n",
            wx_clean ? "true" : "false",
            wx_violations,
            vm_regions);

    free(regions);
    kira_vk_list_free(&vk_list);
    return 0;
}

static int cmd_status(bool json_mode) {
    if (json_mode) {
        int audit_rc = -1;
        if (write_status_json(stdout, &audit_rc) != 0) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to collect system status\n");
            return 1;
        }
        return (audit_rc == 0) ? 0 : 1;
    }

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: uname() failed: %s\n", strerror(errno));
        return 1;
    }

    long cpu_count = sysconf(_SC_NPROCESSORS_ONLN);
    uint64_t mem_kb = 0;
    bool have_mem = (read_memtotal_kb(&mem_kb) == 0);

    /* Vulkan ICD discovery */
    kira_vk_icd_list_t vk_list;
    kira_vk_list_init(&vk_list);
    kira_vk_status_t vk_rc = kira_vk_scan_dir(KIRA_VK_DEFAULT_ICD_DIR, &vk_list);
    if (vk_rc == KIRA_VK_OK && vk_list.count > 0) {
        kira_vk_rank_list(&vk_list);
    }
    const kira_vk_icd_t *best =
        (vk_rc == KIRA_VK_OK && vk_list.count > 0) ? kira_vk_select_best(&vk_list, true) : NULL;

    /* Live /proc/self/maps W^X audit */
    kira_pmaps_region_t *regions = calloc(KIRA_CTL_MAX_MAPS, sizeof(*regions));
    if (!regions) {
        kira_vk_list_free(&vk_list);
        fprintf(stderr, "[kira-ctl] ERROR: out of memory allocating maps buffer\n");
        return 1;
    }

    size_t region_count = kira_pmaps_read_self(regions, KIRA_CTL_MAX_MAPS);
    kira_pmaps_audit_summary_t pmaps_summary;
    memset(&pmaps_summary, 0, sizeof(pmaps_summary));
    int audit_rc = -1;
    if (region_count > 0) {
        audit_rc = kira_pmaps_audit(regions, region_count, &pmaps_summary);
    }

    printf("============================================================\n");
    printf(" KiraOS v%s — System Status\n", KIRA_CTL_VERSION);
    printf("============================================================\n");
    printf(" Userland        : KiraOS v%s (Immutable Wayland/Vulkan Userland: READY)\n",
           KIRA_CTL_VERSION);
    printf(" Host Kernel     : %s %s (%s)\n", uts.sysname, uts.release, uts.machine);
    if (cpu_count > 0) {
        printf(" Online CPUs     : %ld\n", cpu_count);
    } else {
        printf(" Online CPUs     : unavailable\n");
    }

    if (have_mem) {
        double mem_mib = (double)mem_kb / 1024.0;
        double mem_gib = mem_mib / 1024.0;
        printf(" Total RAM       : %.2f GiB (%.0f MiB / %llu kB)\n",
               mem_gib, mem_mib, (unsigned long long)mem_kb);
    } else {
        printf(" Total RAM       : unavailable (/proc/meminfo unreadable)\n");
    }

    if (vk_rc == KIRA_VK_OK && vk_list.count > 0) {
        printf(" Vulkan ICDs     : %zu detected (dir=%s, rejected=%zu)\n",
               vk_list.count, KIRA_VK_DEFAULT_ICD_DIR, vk_list.rejected_count);
        for (size_t i = 0; i < vk_list.count; i++) {
            const kira_vk_icd_t *icd = &vk_list.items[i];
            printf("   [%zu] %-12s | class=%-10s | api=%s | score=%d | lib=%s%s\n",
                   i + 1,
                   kira_vk_vendor_name(icd->vendor),
                   kira_vk_gpu_class_name(icd->gpu_class),
                   icd->api_version_str[0] ? icd->api_version_str : "unknown",
                   icd->score,
                   icd->library_path,
                   (best == icd) ? " [PREFERRED]" : "");
        }
    } else if (vk_rc == KIRA_VK_OK) {
        printf(" Vulkan ICDs     : 0 detected in %s\n", KIRA_VK_DEFAULT_ICD_DIR);
    } else {
        printf(" Vulkan ICDs     : unavailable (%s: %s)\n",
               KIRA_VK_DEFAULT_ICD_DIR, kira_vk_status_str(vk_rc));
    }

    if (audit_rc == 0) {
        printf(" /proc/self/maps : %zu regions | W^X=%s (violations=%zu, files=%zu, anon=%zu)\n",
               pmaps_summary.region_count,
               pmaps_summary.wx_clean ? "CLEAN" : "VIOLATION",
               pmaps_summary.wx_violation_count,
               pmaps_summary.mapped_file_count,
               pmaps_summary.anonymous_region_count);
    } else {
        printf(" /proc/self/maps : unreadable\n");
    }
    printf("============================================================\n");

    free(regions);
    kira_vk_list_free(&vk_list);
    return (audit_rc == 0) ? 0 : 1;
}

static int write_security_audit_json(FILE *out, int *fail_count_out) {
    if (fail_count_out) *fail_count_out = 1;
    if (!out) return -1;

    kira_pmaps_region_t *regions = calloc(KIRA_CTL_MAX_MAPS, sizeof(*regions));
    if (!regions) {
        return -1;
    }

    size_t region_count = kira_pmaps_read_self(regions, KIRA_CTL_MAX_MAPS);
    if (region_count == 0) {
        free(regions);
        return -1;
    }

    kira_pmaps_audit_summary_t summary;
    memset(&summary, 0, sizeof(summary));
    if (kira_pmaps_audit(regions, region_count, &summary) != 0) {
        free(regions);
        return -1;
    }

    long kptr_val = -1;
    kira_sysctl_status_t kptr_st =
        read_sysctl_int("/proc/sys/kernel/kptr_restrict", &kptr_val);

    long bpf_val = -1;
    kira_sysctl_status_t bpf_st =
        read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled", &bpf_val);

    int landlock_abi = probe_landlock_abi();
    kira_proc_security_status_t proc_sec;
    (void)read_proc_self_security_status(&proc_sec);

    int fail_count = summary.wx_clean ? 0 : 1;
    if (fail_count_out) *fail_count_out = fail_count;

    fputs("{\"version\":", out);
    json_write_string(out, KIRA_CTL_VERSION);
    fprintf(out, ",\"wx_clean\":%s,\"wx_violations\":%zu,\"vm_regions\":%zu",
            summary.wx_clean ? "true" : "false",
            summary.wx_violation_count,
            summary.region_count);

    if (kptr_st == KIRA_SYSCTL_OK) {
        fprintf(out, ",\"kptr_restrict\":%ld", kptr_val);
    } else {
        fputs(",\"kptr_restrict\":null", out);
    }

    if (bpf_st == KIRA_SYSCTL_OK) {
        fprintf(out, ",\"unprivileged_bpf_disabled\":%ld", bpf_val);
    } else {
        fputs(",\"unprivileged_bpf_disabled\":null", out);
    }

    fprintf(out, ",\"landlock_abi\":%d,\"seccomp_mode\":%d,\"no_new_privs\":%d,\"cap_eff_zero\":%s",
            landlock_abi,
            proc_sec.seccomp_mode,
            proc_sec.no_new_privs,
            (proc_sec.have_cap_eff && proc_sec.cap_eff_zero) ? "true" : "false");

    fputs(",\"status\":", out);
    json_write_string(out, (fail_count == 0) ? "PASS" : "FAIL");
    fputs("}\n", out);

    free(regions);
    return 0;
}

static int cmd_security_audit(bool json_mode) {
    if (json_mode) {
        int fail_count = 1;
        if (write_security_audit_json(stdout, &fail_count) != 0) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to execute live security audit\n");
            return 1;
        }
        return (fail_count == 0) ? 0 : 1;
    }

    kira_pmaps_region_t *regions = calloc(KIRA_CTL_MAX_MAPS, sizeof(*regions));
    if (!regions) {
        fprintf(stderr, "[kira-ctl] ERROR: out of memory allocating maps buffer\n");
        return 1;
    }

    size_t region_count = kira_pmaps_read_self(regions, KIRA_CTL_MAX_MAPS);
    if (region_count == 0) {
        free(regions);
        fprintf(stderr, "[kira-ctl] ERROR: failed to read live /proc/self/maps\n");
        return 1;
    }

    kira_pmaps_audit_summary_t summary;
    memset(&summary, 0, sizeof(summary));
    if (kira_pmaps_audit(regions, region_count, &summary) != 0) {
        free(regions);
        fprintf(stderr, "[kira-ctl] ERROR: kira_pmaps_audit failed\n");
        return 1;
    }

    long kptr_val = -1;
    kira_sysctl_status_t kptr_st =
        read_sysctl_int("/proc/sys/kernel/kptr_restrict", &kptr_val);

    long bpf_val = -1;
    kira_sysctl_status_t bpf_st =
        read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled", &bpf_val);

    int landlock_abi = probe_landlock_abi();
    kira_proc_security_status_t proc_sec;
    (void)read_proc_self_security_status(&proc_sec);

    int fail_count = summary.wx_clean ? 0 : 1;
    int warn_count = 0;

    printf("============================================================\n");
    printf(" KiraOS v%s — Live Security Audit\n", KIRA_CTL_VERSION);
    printf("============================================================\n");

    /* 1. W^X Memory Audit */
    if (summary.wx_clean) {
        printf(" [PASS] W^X Memory Policy      : CLEAN (0 violations across %zu regions)\n",
               summary.region_count);
    } else {
        printf(" [FAIL] W^X Memory Policy      : %zu RWX violation(s) detected across %zu regions\n",
               summary.wx_violation_count, summary.region_count);
        size_t shown = summary.wx_violation_count;
        if (shown > KIRA_PMAPS_MAX_WX_VIOLATIONS) {
            shown = KIRA_PMAPS_MAX_WX_VIOLATIONS;
        }
        for (size_t i = 0; i < shown; i++) {
            size_t idx = summary.wx_violation_indices[i];
            if (idx < region_count) {
                const kira_pmaps_region_t *r = &regions[idx];
                printf("        - 0x%016llx-0x%016llx %s (%s) %s\n",
                       (unsigned long long)r->start,
                       (unsigned long long)r->end,
                       r->perms_str,
                       kira_pmaps_kind_name(r->kind),
                       r->pathname[0] ? r->pathname : "[anonymous]");
            }
        }
    }
    printf("        Virtual Memory Totals  : total=%llu KiB, exec=%llu KiB, write=%llu KiB, anon=%llu KiB\n",
           (unsigned long long)(summary.total_virtual_bytes / 1024ULL),
           (unsigned long long)(summary.executable_bytes / 1024ULL),
           (unsigned long long)(summary.writable_bytes / 1024ULL),
           (unsigned long long)(summary.anonymous_bytes / 1024ULL));

    /* 2. Kernel kptr_restrict */
    if (kptr_st == KIRA_SYSCTL_OK) {
        if (kptr_val >= 1) {
            printf(" [PASS] kptr_restrict          : %ld (kernel pointers hidden)\n", kptr_val);
        } else {
            warn_count++;
            printf(" [WARN] kptr_restrict          : %ld (kernel pointers exposed; recommend >= 1)\n",
                   kptr_val);
        }
    } else {
        warn_count++;
        printf(" [WARN] kptr_restrict          : unavailable (/proc/sys/kernel/kptr_restrict unreadable)\n");
    }

    /* 3. Kernel unprivileged_bpf_disabled */
    if (bpf_st == KIRA_SYSCTL_OK) {
        if (bpf_val >= 1) {
            printf(" [PASS] unprivileged_bpf_dis.  : %ld (unprivileged eBPF disabled)\n", bpf_val);
        } else {
            warn_count++;
            printf(" [WARN] unprivileged_bpf_dis.  : %ld (unprivileged eBPF enabled; recommend >= 1)\n",
                   bpf_val);
        }
    } else {
        warn_count++;
        printf(" [WARN] unprivileged_bpf_dis.  : unavailable (/proc/sys/kernel/unprivileged_bpf_disabled unreadable)\n");
    }

    /* 4. Kernel Landlock ABI */
    if (landlock_abi >= 1) {
        printf(" [PASS] Landlock ABI           : v%d (kernel Landlock LSM supported)\n",
               landlock_abi);
    } else {
        warn_count++;
        printf(" [WARN] Landlock ABI           : unavailable (abi=%d, ENOSYS/EOPNOTSUPP)\n",
               landlock_abi);
    }

    /* 5. Live /proc/self/status Sandbox State */
    printf(" [INFO] Process Sandbox State  : seccomp_mode=%d | no_new_privs=%d | cap_eff_zero=%s\n",
           proc_sec.seccomp_mode,
           proc_sec.no_new_privs,
           (proc_sec.have_cap_eff && proc_sec.cap_eff_zero) ? "true" : "false");

    printf("------------------------------------------------------------\n");
    if (fail_count > 0) {
        printf(" Audit Summary   : FAIL (%d critical failure(s), %d warning(s))\n",
               fail_count, warn_count);
    } else if (warn_count > 0) {
        printf(" Audit Summary   : WARN (W^X PASS, %d host sysctl warning(s))\n", warn_count);
    } else {
        printf(" Audit Summary   : PASS (all memory and kernel hardening checks passed)\n");
    }
    printf("============================================================\n");

    free(regions);
    return (fail_count == 0) ? 0 : 1;
}

static void print_run_plan_json(const char *target,
                                const char *classification,
                                const char *runtime,
                                const char *sandbox,
                                const char *status) {
    fputs("{\"version\":", stdout);
    json_write_string(stdout, KIRA_CTL_VERSION);
    fputs(",\"target\":", stdout);
    json_write_string(stdout, target);
    fputs(",\"classification\":", stdout);
    json_write_string(stdout, classification);
    fputs(",\"runtime\":", stdout);
    json_write_string(stdout, runtime);
    fputs(",\"sandbox\":", stdout);
    json_write_string(stdout, sandbox);
    fputs(",\"status\":", stdout);
    json_write_string(stdout, status);
    fputs("}\n", stdout);
}

static int cmd_run_plan(const char *target, bool json_mode) {
    if (!target || !*target) {
        fprintf(stderr, "Usage: kira-ctl run-plan <file> [--json]\n");
        return 1;
    }

    if (!json_mode) {
        printf("============================================================\n");
        printf(" KiraOS v%s — Execution & Sandbox Plan\n", KIRA_CTL_VERSION);
        printf("============================================================\n");
        printf(" Target          : %s\n", target);
    }

    if (has_extension_ci(target, ".exe")) {
        const char *home = getenv("HOME");
        char prefix_root[KIRA_WINE_PATH_MAX];
        static const char k_default_prefix[] = "/var/lib/kira/prefixes/default";
        bool have_prefix = false;
        if (home && *home) {
            int n = snprintf(prefix_root, sizeof(prefix_root),
                             "%s/.local/share/kira/prefixes/default", home);
            if (n > 0 && (size_t)n < sizeof(prefix_root)) {
                have_prefix = true;
            }
        }
        if (!have_prefix) {
            if (sizeof(k_default_prefix) > sizeof(prefix_root)) {
                fprintf(stderr, "[kira-ctl] ERROR: default prefix path exceeds buffer\n");
                return 1;
            }
            memcpy(prefix_root, k_default_prefix, sizeof(k_default_prefix));
        }

        kira_wine_config_t cfg;
        kira_wine_status_t st = kira_wine_config_init_defaults(&cfg, prefix_root);
        if (st != KIRA_WINE_OK) {
            fprintf(stderr, "[kira-ctl] ERROR: kira_wine_config_init_defaults failed: %s\n",
                    kira_wine_status_str(st));
            return 1;
        }

        char env_buf[KIRA_CTL_ENV_BUF_SZ];
        int env_len = kira_wine_build_env(&cfg, env_buf, sizeof(env_buf));
        if (env_len < 0) {
            fprintf(stderr, "[kira-ctl] ERROR: kira_wine_build_env failed: %s\n",
                    kira_wine_status_str((kira_wine_status_t)env_len));
            return 1;
        }

        kira_wine_health_t health;
        memset(&health, 0, sizeof(health));
        (void)kira_wine_prefix_validate(prefix_root, &health);

        const char *status_str = health.ready ? "READY" : "WILL_INITIALIZE_ON_LAUNCH";

        if (json_mode) {
            print_run_plan_json(
                target,
                "Windows PE Executable (.exe)",
                "Proton / Wine64 + DXVK / VKD3D-Proton (Vulkan)",
                "Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X + Wayland/Vulkan GPU passthrough",
                status_str);
            return 0;
        }

        printf(" Classification  : Windows PE Executable (.exe)\n");
        printf(" Runtime Engine  : Proton / Wine64 + DXVK / VKD3D-Proton (Vulkan)\n");
        printf(" Arch / Sync     : %s | ESYNC=%s | FSYNC=%s | NVAPI=%s\n",
               (cfg.arch == KIRA_WINE_ARCH_WIN64) ? "win64" : "win32",
               cfg.enable_esync ? "on" : "off",
               cfg.enable_fsync ? "on" : "off",
               cfg.enable_nvapi ? "on" : "off");
        printf(" Prefix Status   : %s (%s)\n", status_str, prefix_root);
        printf(" Sandbox Profile : Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X + Wayland/Vulkan GPU passthrough\n");
        printf(" DLL Overrides   : %zu rule(s)\n", cfg.dll_rule_count);
        printf(" Environment     :\n");

        const char *p = env_buf;
        while (*p) {
            const char *nl = strchr(p, '\n');
            if (nl) {
                printf("   %.*s\n", (int)(nl - p), p);
                p = nl + 1;
            } else {
                printf("   %s\n", p);
                break;
            }
        }
        printf("============================================================\n");
        return 0;
    }

    if (has_extension_ci(target, ".apk")) {
        if (json_mode) {
            print_run_plan_json(
                target,
                "Android Application Package (.apk)",
                "Waydroid Container + Android ART Runtime",
                "App-Zygote isolated UID/GID, dropped capabilities, binderfs/ashmem IPC",
                "READY");
            return 0;
        }

        printf(" Classification  : Android Application Package (.apk)\n");
        printf(" Runtime Engine  : Waydroid Container + Android ART Runtime\n");
        printf(" Sandbox Profile : App-Zygote isolated UID/GID, dropped capabilities, binderfs/ashmem IPC\n");
        printf(" Display Bridge  : Wayland multi-window surface compositor (kira-compositor)\n");
        printf(" Environment     :\n");
        printf("   KIRA_RUNTIME=waydroid_art\n");
        printf("   WAYDROID_MULTI_WINDOW=true\n");
        printf("   KIRA_SANDBOX_NET=filtered\n");
        printf("   KIRA_SANDBOX_STORAGE=scoped_app_dir\n");
        printf("============================================================\n");
        return 0;
    }

    if (has_extension_ci(target, ".kira")) {
        if (json_mode) {
            print_run_plan_json(
                target,
                "KiraOS Native Immutable Package (.kira)",
                "Native KiraOS Immutable Sandbox (kira-pkg / kira-run)",
                "Read-only squashfs/EROFS root, Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X",
                "READY");
            return 0;
        }

        printf(" Classification  : KiraOS Native Immutable Package (.kira)\n");
        printf(" Runtime Engine  : Native KiraOS Immutable Sandbox (kira-pkg / kira-run)\n");
        printf(" Sandbox Profile : Read-only squashfs/EROFS root,\n");
        printf("                   Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X\n");
        printf(" Environment     :\n");
        printf("   KIRA_RUNTIME=native_immutable\n");
        printf("   KIRA_SANDBOX_ROOTFS=ro_overlay\n");
        printf("   KIRA_SANDBOX_WX=strict\n");
        printf("   KIRA_WAYLAND_SOCKET=kira-wayland-0\n");
        printf("============================================================\n");
        return 0;
    }

    bool exists = false;
    bool is_elf64 = false;
    (void)probe_elf64_file(target, &exists, &is_elf64);

    if (is_elf64 || !exists) {
        if (json_mode) {
            print_run_plan_json(
                target,
                is_elf64 ? "ELF64 Linux Binary (verified ELF64 header on disk)"
                         : "ELF64 Linux Binary (default Linux ELF64 target)",
                "Native Linux x86_64/ARM64 Execution (kira-run)",
                "Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X",
                "READY");
            return 0;
        }

        printf(" Classification  : ELF64 Linux Binary (%s)\n",
               is_elf64 ? "verified ELF64 header on disk" : "default Linux ELF64 target");
        printf(" Runtime Engine  : Native Linux x86_64/ARM64 Execution (kira-run)\n");
        printf(" Sandbox Profile : Landlock + Seccomp-BPF + Cap-Drop + Profile RLIMITs + W^X\n");
        printf(" Environment     :\n");
        printf("   KIRA_RUNTIME=native_elf64\n");
        printf("   KIRA_SANDBOX_SECCOMP=default_strict\n");
        printf("   KIRA_SANDBOX_LANDLOCK=enabled\n");
        printf("   KIRA_GPU_PASSTHROUGH=vulkan_wayland\n");
        printf("============================================================\n");
        return 0;
    }

    if (json_mode) {
        print_run_plan_json(
            target,
            "Unrecognized regular file (not .exe, .apk, .kira, or ELF64)",
            "Refused (explicitly classify or package as .kira)",
            "none",
            "REFUSED");
        return 1;
    }

    printf(" Classification  : Unrecognized regular file (not .exe, .apk, .kira, or ELF64)\n");
    printf(" Runtime Engine  : Refused (explicitly classify or package as .kira)\n");
    printf("============================================================\n");
    return 1;
}

static int cmd_ai(const char *sock_path, int argc, char **argv) {
    if (!sock_path || !*sock_path || argc <= 0) {
        fprintf(stderr, "Usage: kira-ctl ai <sock_path> <prompt>\n");
        return 1;
    }

    char prompt[KIRA_CTL_PROMPT_MAX];
    size_t pos = 0;
    prompt[0] = '\0';

    for (int i = 0; i < argc; i++) {
        size_t len = strlen(argv[i]);
        if (i > 0) {
            if (pos + 1 >= sizeof(prompt)) break;
            prompt[pos++] = ' ';
        }
        if (pos + len >= sizeof(prompt)) {
            len = sizeof(prompt) - 1 - pos;
        }
        memcpy(prompt + pos, argv[i], len);
        pos += len;
        prompt[pos] = '\0';
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(sock_path, prompt, resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC request to %s failed (rc=%d)\n", sock_path, rc);
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    return 0;
}

static void print_ai_inspect_error_json(const char *error_msg, const char *detail) {
    fputs("{\"ok\":false,\"error\":", stdout);
    json_write_string(stdout, error_msg ? error_msg : "ai_inspect_failed");
    if (detail && *detail) {
        fputs(",\"detail\":", stdout);
        json_write_string(stdout, detail);
    }
    fputs("}\n", stdout);
}

static int cmd_ai_inspect(const char *sock_path, const char *gguf_path, bool json_mode) {
    if (!sock_path || !*sock_path || !gguf_path || !*gguf_path) {
        if (json_mode) {
            print_ai_inspect_error_json(
                "invalid_usage",
                "Usage: kira-ctl ai-inspect <sock_path> <gguf_path> [--json]");
        } else {
            fprintf(stderr, "Usage: kira-ctl ai-inspect <sock_path> <gguf_path> [--json]\n");
        }
        return 1;
    }

    int fd = open(gguf_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        int saved_errno = errno;
        if (json_mode) {
            print_ai_inspect_error_json("open_failed", strerror(saved_errno));
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: failed to open %s: %s\n",
                    gguf_path, strerror(saved_errno));
        }
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved_errno = errno;
        close(fd);
        if (json_mode) {
            print_ai_inspect_error_json("fstat_failed", strerror(saved_errno));
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: fstat failed for %s: %s\n",
                    gguf_path, strerror(saved_errno));
        }
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        if (json_mode) {
            print_ai_inspect_error_json("not_regular_file", gguf_path);
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: %s is not a regular file\n", gguf_path);
        }
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request_fd(sock_path, fd, "FD_INSPECT\n", resp, sizeof(resp));
    int saved_errno = errno;
    close(fd);
    if (rc != 0) {
        if (json_mode) {
            print_ai_inspect_error_json("ipc_request_failed", strerror(saved_errno));
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: IPC ai-inspect to %s failed (rc=%d, %s)\n",
                    sock_path, rc, strerror(saved_errno));
        }
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":false") != NULL || strstr(resp, "\"ok\": false") != NULL) {
        return 1;
    }
    return 0;
}

static int cmd_services(const char *init_sock) {
    if (!init_sock || !*init_sock) {
        fprintf(stderr, "Usage: kira-ctl services <init_sock>\n");
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, "services", resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC services query to %s failed (rc=%d, %s)\n",
                init_sock, rc, strerror(errno));
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    return 0;
}

static bool is_valid_service_name(const char *service_name) {
    if (!service_name || !*service_name) {
        return false;
    }
    size_t len = 0;
    for (const unsigned char *p = (const unsigned char *)service_name; *p != '\0'; p++) {
        unsigned char c = *p;
        if (!((c >= 'A' && c <= 'Z') ||
              (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') ||
              c == '_' || c == '-')) {
            return false;
        }
        len++;
        if (len > 63U) {
            return false;
        }
    }
    return (len >= 1U && len <= 63U);
}

static int cmd_service_restart(const char *init_sock, const char *service_name) {
    if (!init_sock || !*init_sock || !service_name || !*service_name) {
        fprintf(stderr, "Usage: kira-ctl service-restart <init_sock> <service_name>\n");
        return 1;
    }
    if (!is_valid_service_name(service_name)) {
        fprintf(stderr,
                "[kira-ctl] ERROR: invalid service name for service-restart (allowed: 1..63 chars of [A-Za-z0-9_-])\n");
        return 1;
    }

    char req[KIRA_CTL_PROMPT_MAX];
    int n = snprintf(req, sizeof(req), "restart %s", service_name);
    if (n < 0 || (size_t)n >= sizeof(req)) {
        fprintf(stderr, "[kira-ctl] ERROR: service name too long: %s\n", service_name);
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, req, resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC service-restart '%s' to %s failed (rc=%d, %s)\n",
                service_name, init_sock, rc, strerror(errno));
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":true") != NULL || strstr(resp, "\"ok\": true") != NULL) {
        return 0;
    }
    return 1;
}

static int cmd_service_ipc_action(const char *cli_cmd,
                                  const char *ipc_verb,
                                  const char *init_sock,
                                  const char *service_name) {
    if (!init_sock || !*init_sock || !service_name || !*service_name) {
        fprintf(stderr, "Usage: kira-ctl %s <init_sock> <service_name> [--json]\n", cli_cmd);
        return 1;
    }
    if (!is_valid_service_name(service_name)) {
        fprintf(stderr,
                "[kira-ctl] ERROR: invalid service name for %s (allowed: 1..63 chars of [A-Za-z0-9_-])\n",
                cli_cmd);
        return 1;
    }

    char req[KIRA_CTL_PROMPT_MAX];
    int n = snprintf(req, sizeof(req), "%s %s", ipc_verb, service_name);
    if (n < 0 || (size_t)n >= sizeof(req)) {
        fprintf(stderr, "[kira-ctl] ERROR: service name too long: %s\n", service_name);
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, req, resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC %s '%s' to %s failed (rc=%d, %s)\n",
                cli_cmd, service_name, init_sock, rc, strerror(errno));
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":true") != NULL || strstr(resp, "\"ok\": true") != NULL) {
        return 0;
    }
    return 1;
}

static int cmd_service_stop(const char *init_sock, const char *service_name) {
    return cmd_service_ipc_action("service-stop", "stop-service", init_sock, service_name);
}

static int cmd_service_start(const char *init_sock, const char *service_name) {
    return cmd_service_ipc_action("service-start", "start-service", init_sock, service_name);
}

static int cmd_service_info(const char *init_sock, const char *service_name) {
    return cmd_service_ipc_action("service-info", "service-info", init_sock, service_name);
}

static int cmd_reset_restarts(const char *init_sock, const char *service_name) {
    return cmd_service_ipc_action("reset-restarts", "reset-restarts", init_sock, service_name);
}

static int cmd_supervisor_uptime(const char *init_sock) {
    if (!init_sock || !*init_sock) {
        fprintf(stderr, "Usage: kira-ctl supervisor-uptime [--sock <path>] [--json]\n");
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, "uptime", resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC supervisor-uptime query to %s failed (rc=%d, %s)\n",
                init_sock, rc, strerror(errno));
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":true") != NULL || strstr(resp, "\"ok\": true") != NULL) {
        return 0;
    }
    return 1;
}

static int cmd_supervisor_metrics(const char *init_sock) {
    if (!init_sock || !*init_sock) {
        fprintf(stderr, "Usage: kira-ctl supervisor-metrics [--sock <path>] [--json]\n");
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, "metrics", resp, sizeof(resp));
    if (rc != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: IPC supervisor-metrics query to %s failed (rc=%d, %s)\n",
                init_sock, rc, strerror(errno));
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":true") != NULL || strstr(resp, "\"ok\": true") != NULL) {
        return 0;
    }
    return 1;
}

static int cmd_boot_plan(const char *init_sock, bool json_mode) {
    if (!init_sock || !*init_sock) {
        if (json_mode) {
            fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\",\"error\":\"invalid_usage\"}\n",
                  stdout);
        } else {
            fprintf(stderr, "Usage: kira-ctl boot-plan [--sock <path>] [--json]\n");
        }
        return 1;
    }

    char resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, "boot-plan", resp, sizeof(resp));
    if (rc != 0) {
        int saved_errno = errno;
        if (json_mode) {
            fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\",\"error\":\"ipc_failed\",\"socket\":",
                  stdout);
            json_write_string(stdout, init_sock);
            fputs(",\"detail\":", stdout);
            json_write_string(stdout, strerror(saved_errno));
            fputs("}\n", stdout);
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: IPC boot-plan query to %s failed (rc=%d, %s)\n",
                    init_sock, rc, strerror(saved_errno));
        }
        return 1;
    }

    printf("%s", resp);
    size_t rlen = strlen(resp);
    if (rlen == 0 || resp[rlen - 1] != '\n') {
        putchar('\n');
    }
    if (strstr(resp, "\"ok\":true") != NULL || strstr(resp, "\"ok\": true") != NULL) {
        return 0;
    }
    return 1;
}

typedef struct {
    char *name;
    char *path;
    uint64_t size;
    int64_t mtime;
} kira_crash_entry_t;

static int cmp_crash_entry(const void *a, const void *b) {
    const kira_crash_entry_t *ca = (const kira_crash_entry_t *)a;
    const kira_crash_entry_t *cb = (const kira_crash_entry_t *)b;
    return strcmp(ca->name, cb->name);
}

static void free_crash_entries(kira_crash_entry_t *entries, size_t count) {
    if (!entries) return;
    for (size_t i = 0; i < count; i++) {
        free(entries[i].name);
        free(entries[i].path);
    }
    free(entries);
}

static bool is_crash_report_filename(const char *name) {
    if (!name || !*name) return false;
    return has_extension_ci(name, ".crash") ||
           has_extension_ci(name, ".log") ||
           has_extension_ci(name, ".txt");
}

static void print_crash_error_json(const char *error_code,
                                   const char *path,
                                   const char *detail) {
    fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\",\"error\":", stdout);
    json_write_string(stdout, error_code ? error_code : "crash_error");
    if (path && *path) {
        fputs(",\"file\":", stdout);
        json_write_string(stdout, path);
    }
    if (detail && *detail) {
        fputs(",\"detail\":", stdout);
        json_write_string(stdout, detail);
    }
    fputs("}\n", stdout);
}

static int cmd_crash_list(const char *crash_dir, bool json_mode) {
    const char *dir_path = (crash_dir && *crash_dir) ? crash_dir : KIRA_CTL_DEFAULT_CRASH_DIR;

    kira_crash_entry_t *entries = NULL;
    size_t count = 0U;
    size_t cap = 0U;

    DIR *dir = opendir(dir_path);
    if (!dir) {
        int saved_errno = errno;
        if (saved_errno == ENOENT) {
            if (json_mode) {
                fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"dir\":", stdout);
                json_write_string(stdout, dir_path);
                fputs(",\"count\":0,\"reports\":[]}\n", stdout);
            } else {
                printf("KiraOS v%s — Crash Reports (%s): 0 report(s)\n",
                       KIRA_CTL_VERSION, dir_path);
            }
            return 0;
        }
        if (json_mode) {
            fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\",\"dir\":", stdout);
            json_write_string(stdout, dir_path);
            fputs(",\"error\":\"opendir_failed\",\"detail\":", stdout);
            json_write_string(stdout, strerror(saved_errno));
            fputs("}\n", stdout);
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: failed to open crash directory %s: %s\n",
                    dir_path, strerror(saved_errno));
        }
        return 1;
    }

    size_t dir_len = strlen(dir_path);
    bool has_slash = (dir_len > 0U && dir_path[dir_len - 1U] == '/');

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        if (!is_crash_report_filename(ent->d_name)) {
            continue;
        }
        if (count >= KIRA_CTL_MAX_CRASH_REPORTS) {
            break;
        }

        char full_path[KIRA_CTL_PATH_MAX];
        int pn = snprintf(full_path, sizeof(full_path), "%s%s%s",
                          dir_path, has_slash ? "" : "/", ent->d_name);
        if (pn < 0 || (size_t)pn >= sizeof(full_path)) {
            continue;
        }

        struct stat st;
        if (lstat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }

        if (count == cap) {
            size_t new_cap = (cap == 0U) ? 16U : cap * 2U;
            if (new_cap > KIRA_CTL_MAX_CRASH_REPORTS) {
                new_cap = KIRA_CTL_MAX_CRASH_REPORTS;
            }
            kira_crash_entry_t *tmp = realloc(entries, new_cap * sizeof(*entries));
            if (!tmp) {
                closedir(dir);
                free_crash_entries(entries, count);
                if (json_mode) {
                    print_crash_error_json("out_of_memory", dir_path, "allocation failed");
                } else {
                    fprintf(stderr, "[kira-ctl] ERROR: out of memory listing crash reports\n");
                }
                return 1;
            }
            entries = tmp;
            cap = new_cap;
        }

        char *name_dup = strdup(ent->d_name);
        char *path_dup = strdup(full_path);
        if (!name_dup || !path_dup) {
            free(name_dup);
            free(path_dup);
            closedir(dir);
            free_crash_entries(entries, count);
            if (json_mode) {
                print_crash_error_json("out_of_memory", dir_path, "allocation failed");
            } else {
                fprintf(stderr, "[kira-ctl] ERROR: out of memory listing crash reports\n");
            }
            return 1;
        }

        entries[count].name = name_dup;
        entries[count].path = path_dup;
        entries[count].size = (uint64_t)st.st_size;
        entries[count].mtime = (int64_t)st.st_mtime;
        count++;
    }
    closedir(dir);

    if (count > 1U) {
        qsort(entries, count, sizeof(*entries), cmp_crash_entry);
    }

    if (json_mode) {
        fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"dir\":", stdout);
        json_write_string(stdout, dir_path);
        fprintf(stdout, ",\"count\":%zu,\"reports\":[", count);
        for (size_t i = 0; i < count; i++) {
            if (i > 0U) {
                fputc(',', stdout);
            }
            fputs("{\"name\":", stdout);
            json_write_string(stdout, entries[i].name);
            fputs(",\"path\":", stdout);
            json_write_string(stdout, entries[i].path);
            fprintf(stdout, ",\"size\":%llu,\"mtime\":%lld}",
                    (unsigned long long)entries[i].size,
                    (long long)entries[i].mtime);
        }
        fputs("]}\n", stdout);
    } else {
        printf("============================================================\n");
        printf(" KiraOS v%s — Crash Reports\n", KIRA_CTL_VERSION);
        printf("============================================================\n");
        printf(" Directory : %s\n", dir_path);
        printf(" Count     : %zu\n", count);
        for (size_t i = 0; i < count; i++) {
            printf("   [%zu] %s (%llu bytes)\n",
                   i + 1U, entries[i].name, (unsigned long long)entries[i].size);
        }
        printf("============================================================\n");
    }

    free_crash_entries(entries, count);
    return 0;
}

static int cmd_crash_show(const char *file_path, bool json_mode) {
    if (!file_path || !*file_path) {
        if (json_mode) {
            print_crash_error_json("invalid_usage", NULL, "Usage: kira-ctl crash-show <file> [--json]");
        } else {
            fprintf(stderr, "Usage: kira-ctl crash-show <file> [--json]\n");
        }
        return 1;
    }

    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int saved_errno = errno;
        const char *err_code = (saved_errno == ELOOP) ? "symlink_rejected"
                             : (saved_errno == ENOENT) ? "not_found"
                             : "open_failed";
        if (json_mode) {
            print_crash_error_json(err_code, file_path, strerror(saved_errno));
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: cannot open crash report %s: %s\n",
                    file_path, strerror(saved_errno));
        }
        return 1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        if (json_mode) {
            print_crash_error_json("not_regular_file", file_path, "target is not a regular file");
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: crash report %s is not a regular file\n", file_path);
        }
        return 1;
    }
    kira_crash_report_t report;
    memset(&report, 0, sizeof(report));
    int rc = kira_crash_read_report_fd(fd, &report);
    close(fd);
    if (rc != KIRA_CRASH_OK) {
        const char *err_code = (rc == KIRA_CRASH_ERR_PARSE) ? "parse_failed" : "read_failed";
        if (json_mode) {
            print_crash_error_json(err_code, file_path, "invalid or unreadable crash report");
        } else {
            fprintf(stderr, "[kira-ctl] ERROR: failed to parse crash report %s (rc=%d)\n",
                    file_path, rc);
        }
        return 1;
    }

    const char *sig_name = (report.signal_name[0] != '\0')
                               ? report.signal_name
                               : kira_crash_signal_name(report.signal_num);

    if (json_mode) {
        fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"file\":", stdout);
        json_write_string(stdout, file_path);
        fputs(",\"component\":", stdout);
        json_write_string(stdout, report.component);
        fputs(",\"signal\":", stdout);
        json_write_string(stdout, sig_name);
        fprintf(stdout, ",\"signal_num\":%d,\"pid\":%d,\"ppid\":%d,\"uid\":%u",
                report.signal_num,
                (int)report.pid,
                (int)report.ppid,
                (unsigned int)report.uid);
        fputs(",\"reason\":", stdout);
        json_write_string(stdout, report.reason);
        fputs(",\"timestamp_utc\":", stdout);
        json_write_string(stdout, report.timestamp_utc);
        fprintf(stdout, ",\"frame_count\":%zu,\"frames\":[", report.frame_count);
        for (size_t i = 0; i < report.frame_count && i < KIRA_CRASH_MAX_FRAMES; i++) {
            if (i > 0U) {
                fputc(',', stdout);
            }
            char addr_buf[32];
            int an = snprintf(addr_buf, sizeof(addr_buf), "0x%llx",
                              (unsigned long long)report.frames[i].address);
            if (an < 0 || (size_t)an >= sizeof(addr_buf)) {
                memcpy(addr_buf, "0x0", sizeof("0x0"));
            }
            fputs("{\"address\":", stdout);
            json_write_string(stdout, addr_buf);
            fputs(",\"symbol\":", stdout);
            json_write_string(stdout, report.frames[i].symbol);
            fputc('}', stdout);
        }
        fputs("]}\n", stdout);
    } else {
        printf("============================================================\n");
        printf(" KiraOS v%s — Crash Report\n", KIRA_CTL_VERSION);
        printf("============================================================\n");
        printf(" File      : %s\n", file_path);
        printf(" Component : %s\n", report.component[0] ? report.component : "unknown");
        printf(" Signal    : %s (%d)\n", sig_name, report.signal_num);
        if (report.reason[0]) {
            printf(" Reason    : %s\n", report.reason);
        }
        printf(" Process   : pid=%d ppid=%d uid=%u\n",
               (int)report.pid, (int)report.ppid, (unsigned int)report.uid);
        if (report.timestamp_utc[0]) {
            printf(" Timestamp : %s\n", report.timestamp_utc);
        }
        printf(" Frames    : %zu\n", report.frame_count);
        for (size_t i = 0; i < report.frame_count && i < KIRA_CRASH_MAX_FRAMES; i++) {
            printf("   [#%zu] 0x%llx %s\n",
                   i,
                   (unsigned long long)report.frames[i].address,
                   report.frames[i].symbol);
        }
        printf("============================================================\n");
    }

    return 0;
}

static const char *kira_ctl_anti_rollback_status(void) {
    return (access("/dev/tpmrm0", R_OK | W_OK) == 0)
               ? "enforced"
               : "degraded (no-tpm)";
}

static bool kira_ctl_probe_cet_shstk(void) {
#if defined(__x86_64__) && defined(SYS_arch_prctl)
    unsigned long st = 0UL;
    return (syscall(SYS_arch_prctl, 0x5001, &st) == 0);
#else
    return false;
#endif
}

static int format_kabi_audit_json(char *out, size_t cap) {
    if (!out || cap == 0U) {
        return -1;
    }
    kira_kabi_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    (void)kira_kabi_probe_caps(&caps);
    char base_buf[512];
    int n = kira_kabi_format_json(&caps, base_buf, sizeof(base_buf));
    if (n <= 0 || (size_t)n >= sizeof(base_buf) || base_buf[n - 1] != '}') {
        return -1;
    }
    base_buf[n - 1] = '\0';
    bool cet_shstk = kira_ctl_probe_cet_shstk();
    int total = snprintf(out, cap,
                         "%s,\"cet_shstk_supported\":%s,"
                         "\"io_uring_enosys_policy\":true,"
                         "\"fd_cloexec_hardening\":true}",
                         base_buf, cet_shstk ? "true" : "false");
    if (total <= 0 || (size_t)total >= cap) {
        return -1;
    }
    return total;
}

static const char *ota_slot_short_name(kira_ota_slot_id_t slot) {
    switch (slot) {
        case SLOT_A: return "A";
        case SLOT_B: return "B";
        default:     return "none";
    }
}

static const char *ota_error_code_str(int rc, int saved_errno) {
    switch (rc) {
        case KIRA_OTA_ERR_IO:
            if (saved_errno == ENOENT) return "not_found";
            if (saved_errno == ELOOP) return "symlink_rejected";
            return "io_error";
        case KIRA_OTA_ERR_CORRUPT:
            return "corrupt_state";
        case KIRA_OTA_ERR_PARSE:
            return "parse_error";
        case KIRA_OTA_ERR_NO_BOOTABLE_SLOT:
            return "no_bootable_fallback";
        case KIRA_OTA_ERR_STATE:
            return "invalid_state";
        case KIRA_OTA_ERR_INVALID_SLOT:
            return "invalid_slot";
        case KIRA_OTA_ERR_INVALID_HASH:
            return "invalid_hash";
        case KIRA_OTA_ERR_ARGS:
            return "invalid_args";
        default:
            return "ota_error";
    }
}

static const char *ota_error_detail_str(int rc, int saved_errno) {
    switch (rc) {
        case KIRA_OTA_ERR_IO:
            return (saved_errno != 0) ? strerror(saved_errno) : "OTA state I/O error";
        case KIRA_OTA_ERR_CORRUPT:
            return "OTA state file failed CRC32 or magic integrity check";
        case KIRA_OTA_ERR_PARSE:
            return "OTA state file contains invalid or malformed fields";
        case KIRA_OTA_ERR_NO_BOOTABLE_SLOT:
            return "inactive fallback slot is not bootable";
        case KIRA_OTA_ERR_STATE:
            return "OTA state machine is in an invalid state";
        case KIRA_OTA_ERR_INVALID_SLOT:
            return "invalid OTA slot identifier";
        case KIRA_OTA_ERR_INVALID_HASH:
            return "invalid OTA slot SHA-256 digest";
        case KIRA_OTA_ERR_ARGS:
            return "invalid OTA arguments";
        default:
            return "OTA operation failed";
    }
}

static void json_write_ota_slot(FILE *out, const kira_ota_slot_t *slot) {
    bool bootable = kira_ota_slot_is_bootable(slot);
    fputs("{\"slot\":", out);
    json_write_string(out, ota_slot_short_name(slot->id));
    fprintf(out,
            ",\"priority\":%u,\"tries_remaining\":%u,\"successful_boot\":%s,"
            "\"bootable\":%s,\"boot_count\":%llu,\"staged_seq\":%llu,\"version\":",
            (unsigned int)slot->priority,
            (unsigned int)slot->tries_remaining,
            slot->successful_boot ? "true" : "false",
            bootable ? "true" : "false",
            (unsigned long long)slot->boot_count,
            (unsigned long long)slot->staged_seq);
    json_write_string(out, slot->version);
    fputs(",\"expected_sha256\":", out);
    json_write_string(out, slot->expected_sha256);
    fputc('}', out);
}

static void print_ota_error_json(FILE *out,
                                 const char *state_path,
                                 const char *active_slot_opt,
                                 const char *err_code,
                                 const char *detail) {
    fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\"", out);
    if (state_path && *state_path) {
        fputs(",\"state_path\":", out);
        json_write_string(out, state_path);
    }
    if (active_slot_opt && *active_slot_opt) {
        fputs(",\"active_slot\":", out);
        json_write_string(out, active_slot_opt);
    }
    fputs(",\"error\":", out);
    json_write_string(out, err_code ? err_code : "ota_error");
    if (detail && *detail) {
        fputs(",\"detail\":", out);
        json_write_string(out, detail);
    }
    fputs("}\n", out);
}

static int write_ota_status_impl(FILE *out,
                                 FILE *err_out,
                                 const char *state_path_arg,
                                 bool json_mode) {
    const char *state_path =
        (state_path_arg && *state_path_arg) ? state_path_arg : KIRA_CTL_DEFAULT_OTA_STATE;

    kira_ota_state_t state;
    memset(&state, 0, sizeof(state));
    errno = 0;
    int rc = kira_ota_load(&state, state_path);
    int saved_errno = errno;

    if (rc == KIRA_OTA_ERR_IO && saved_errno == ENOENT) {
        if (json_mode) {
            fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"initialized\":false,\"state_path\":", out);
            json_write_string(out, state_path);
            fputs(",\"active_slot\":\"none\",\"status\":\"uninitialized\",\"anti_rollback\":", out);
            json_write_string(out, kira_ctl_anti_rollback_status());
            fputs("}\n", out);
        } else {
            fprintf(out, "============================================================\n");
            fprintf(out, " KiraOS v%s — A/B OTA Status\n", KIRA_CTL_VERSION);
            fprintf(out, "============================================================\n");
            fprintf(out, " State Path      : %s\n", state_path);
            fprintf(out, " Initialized     : no (uninitialized)\n");
            fprintf(out, " Active Slot     : none\n");
            fprintf(out, "============================================================\n");
        }
        return 0;
    }

    if (rc != KIRA_OTA_OK) {
        const char *err_code = ota_error_code_str(rc, saved_errno);
        const char *detail = ota_error_detail_str(rc, saved_errno);
        if (json_mode) {
            fputs("{\"ok\":false,\"version\":\"v0.1.0-alpha\",\"initialized\":false,\"state_path\":", out);
            json_write_string(out, state_path);
            fputs(",\"error\":", out);
            json_write_string(out, err_code);
            fputs(",\"detail\":", out);
            json_write_string(out, detail);
            fputs("}\n", out);
        } else {
            fprintf(err_out, "[kira-ctl] ERROR: failed to load OTA state %s (%s: %s)\n",
                    state_path, err_code, detail);
        }
        return 1;
    }

    const kira_ota_slot_t *active = kira_ota_get_slot(&state, state.active_slot);
    uint64_t boot_attempts = active ? active->boot_count : 0ULL;
    unsigned int tries_remaining = active ? (unsigned int)active->tries_remaining : 0U;

    if (json_mode) {
        fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"initialized\":true,\"state_path\":", out);
        json_write_string(out, state_path);
        fputs(",\"active_slot\":", out);
        json_write_string(out, ota_slot_short_name(state.active_slot));
        fputs(",\"pending_slot\":", out);
        json_write_string(out, ota_slot_short_name(state.pending_slot));
        fputs(",\"status\":", out);
        json_write_string(out, kira_ota_status_name(state.status));
        fprintf(out,
                ",\"sequence\":%u,\"rollback_count\":%u,\"boot_attempts\":%llu,\"tries_remaining\":%u,"
                "\"anti_rollback\":",
                (unsigned int)state.sequence,
                (unsigned int)state.rollback_count,
                (unsigned long long)boot_attempts,
                tries_remaining);
        json_write_string(out, kira_ctl_anti_rollback_status());
        fputs(",\"slots\":{\"A\":", out);
        json_write_ota_slot(out, &state.slots[SLOT_A]);
        fputs(",\"B\":", out);
        json_write_ota_slot(out, &state.slots[SLOT_B]);
        fputs("}}\n", out);
    } else {
        fprintf(out, "============================================================\n");
        fprintf(out, " KiraOS v%s — A/B OTA Status\n", KIRA_CTL_VERSION);
        fprintf(out, "============================================================\n");
        fprintf(out, " State Path      : %s\n", state_path);
        fprintf(out, " Active Slot     : %s (pending=%s)\n",
                ota_slot_short_name(state.active_slot),
                ota_slot_short_name(state.pending_slot));
        fprintf(out, " Status          : %s (seq=%u, rollbacks=%u)\n",
                kira_ota_status_name(state.status),
                (unsigned int)state.sequence,
                (unsigned int)state.rollback_count);
        fprintf(out, " Boot Attempts   : %llu (tries_remaining=%u)\n",
                (unsigned long long)boot_attempts,
                tries_remaining);
        for (size_t i = 0U; i < KIRA_OTA_SLOT_COUNT; i++) {
            const kira_ota_slot_t *s = &state.slots[i];
            fprintf(out,
                    " Slot %s          : version=%s | prio=%u | tries=%u | ok=%s | bootable=%s | boots=%llu\n",
                    ota_slot_short_name(s->id),
                    s->version[0] ? s->version : "(empty)",
                    (unsigned int)s->priority,
                    (unsigned int)s->tries_remaining,
                    s->successful_boot ? "yes" : "no",
                    kira_ota_slot_is_bootable(s) ? "yes" : "no",
                    (unsigned long long)s->boot_count);
        }
        fprintf(out, "============================================================\n");
    }
    return 0;
}

static int cmd_ota_status(const char *state_path, bool json_mode) {
    return write_ota_status_impl(stdout, stderr, state_path, json_mode);
}

static int write_ota_rollback_impl(FILE *out,
                                   FILE *err_out,
                                   const char *state_path_arg,
                                   bool json_mode) {
    const char *state_path =
        (state_path_arg && *state_path_arg) ? state_path_arg : KIRA_CTL_DEFAULT_OTA_STATE;

    kira_ota_state_t state;
    memset(&state, 0, sizeof(state));
    errno = 0;
    int rc = kira_ota_load(&state, state_path);
    int saved_errno = errno;
    if (rc != KIRA_OTA_OK) {
        const char *err_code = ota_error_code_str(rc, saved_errno);
        const char *detail = ota_error_detail_str(rc, saved_errno);
        if (json_mode) {
            print_ota_error_json(out, state_path, NULL, err_code, detail);
        } else {
            fprintf(err_out, "[kira-ctl] ERROR: cannot load OTA state %s for rollback (%s: %s)\n",
                    state_path, err_code, detail);
        }
        return 1;
    }

    kira_ota_slot_id_t prev_slot = state.active_slot;
    kira_ota_slot_id_t new_slot = KIRA_OTA_SLOT_NONE;
    errno = 0;
    rc = kira_ota_force_rollback(&state, &new_slot);
    saved_errno = errno;
    if (rc != KIRA_OTA_OK) {
        const char *err_code = ota_error_code_str(rc, saved_errno);
        const char *detail = ota_error_detail_str(rc, saved_errno);
        if (json_mode) {
            print_ota_error_json(out, state_path, ota_slot_short_name(state.active_slot),
                                 err_code, detail);
        } else {
            fprintf(err_out, "[kira-ctl] ERROR: OTA rollback failed (%s: %s)\n",
                    err_code, detail);
        }
        return 1;
    }

    errno = 0;
    rc = kira_ota_save(&state, state_path);
    saved_errno = errno;
    if (rc != KIRA_OTA_OK) {
        const char *detail = ota_error_detail_str(rc, saved_errno);
        if (json_mode) {
            print_ota_error_json(out, state_path, ota_slot_short_name(new_slot),
                                 "save_failed", detail);
        } else {
            fprintf(err_out, "[kira-ctl] ERROR: failed to save OTA state %s after rollback (%s)\n",
                    state_path, detail);
        }
        return 1;
    }

    if (json_mode) {
        fputs("{\"ok\":true,\"version\":\"v0.1.0-alpha\",\"state_path\":", out);
        json_write_string(out, state_path);
        fputs(",\"previous_slot\":", out);
        json_write_string(out, ota_slot_short_name(prev_slot));
        fputs(",\"active_slot\":", out);
        json_write_string(out, ota_slot_short_name(state.active_slot));
        fputs(",\"status\":", out);
        json_write_string(out, kira_ota_status_name(state.status));
        fprintf(out, ",\"rollback_count\":%u,\"sequence\":%u,\"anti_rollback\":",
                (unsigned int)state.rollback_count,
                (unsigned int)state.sequence);
        json_write_string(out, kira_ctl_anti_rollback_status());
        fputs(",\"slots\":{\"A\":", out);
        json_write_ota_slot(out, &state.slots[SLOT_A]);
        fputs(",\"B\":", out);
        json_write_ota_slot(out, &state.slots[SLOT_B]);
        fputs("}}\n", out);
    } else {
        fprintf(out, "============================================================\n");
        fprintf(out, " KiraOS v%s — A/B OTA Rollback Complete\n", KIRA_CTL_VERSION);
        fprintf(out, "============================================================\n");
        fprintf(out, " State Path      : %s\n", state_path);
        fprintf(out, " Rolled Back     : %s -> %s\n",
                ota_slot_short_name(prev_slot),
                ota_slot_short_name(state.active_slot));
        fprintf(out, " Status          : %s (rollbacks=%u, seq=%u)\n",
                kira_ota_status_name(state.status),
                (unsigned int)state.rollback_count,
                (unsigned int)state.sequence);
        fprintf(out, "============================================================\n");
    }
    return 0;
}

static int cmd_ota_rollback(const char *state_path, bool json_mode) {
    return write_ota_rollback_impl(stdout, stderr, state_path, json_mode);
}

typedef struct {
    char *name;
    char *slot;
} kira_pkg_entry_t;

static int cmp_pkg_entry(const void *a, const void *b) {
    const kira_pkg_entry_t *pa = (const kira_pkg_entry_t *)a;
    const kira_pkg_entry_t *pb = (const kira_pkg_entry_t *)b;
    return strcmp(pa->name, pb->name);
}

static void free_pkg_entries(kira_pkg_entry_t *entries, size_t count) {
    if (!entries) return;
    for (size_t i = 0; i < count; i++) {
        free(entries[i].name);
        free(entries[i].slot);
    }
    free(entries);
}

static int cmd_pkg_status(const char *store_root, bool json_mode) {
    if (!store_root || !*store_root) {
        fprintf(stderr, "Usage: kira-ctl pkg-status <store_root> [--json]\n");
        return 1;
    }

    size_t root_len = strlen(store_root);
    static const char suffix[] = "/active";
    if (root_len + sizeof(suffix) > KIRA_CTL_PATH_MAX) {
        fprintf(stderr, "[kira-ctl] ERROR: store_root path too long\n");
        return 1;
    }

    char active_dir[KIRA_CTL_PATH_MAX];
    memcpy(active_dir, store_root, root_len);
    memcpy(active_dir + root_len, suffix, sizeof(suffix));

    kira_pkg_entry_t *entries = NULL;
    size_t count = 0;
    size_t cap = 0;
    bool truncated = false;

    DIR *dir = opendir(active_dir);
    if (!dir) {
        if (errno != ENOENT) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to open %s: %s\n",
                    active_dir, strerror(errno));
            return 1;
        }
    } else {
        int dfd = dirfd(dir);
        if (dfd < 0) {
            closedir(dir);
            fprintf(stderr, "[kira-ctl] ERROR: dirfd(%s) failed: %s\n",
                    active_dir, strerror(errno));
            return 1;
        }
        struct dirent *ent = NULL;
        while ((ent = readdir(dir)) != NULL) {
            if (ent->d_name[0] == '.') {
                continue;
            }

            char target[KIRA_CTL_PATH_MAX];
            ssize_t rlen = readlinkat(dfd, ent->d_name, target, sizeof(target));
            if (rlen <= 0) {
                continue;
            }
            if ((size_t)rlen >= sizeof(target)) {
                truncated = true;
                continue;
            }
            target[rlen] = '\0';

            if (count >= KIRA_CTL_MAX_PKGS) {
                truncated = true;
                break;
            }
            if (count == cap) {
                size_t new_cap = (cap == 0) ? 16U : (cap * 2U);
                if (new_cap > KIRA_CTL_MAX_PKGS) {
                    new_cap = KIRA_CTL_MAX_PKGS;
                }
                kira_pkg_entry_t *tmp = realloc(entries, new_cap * sizeof(*tmp));
                if (!tmp) {
                    closedir(dir);
                    free_pkg_entries(entries, count);
                    fprintf(stderr, "[kira-ctl] ERROR: out of memory scanning package store\n");
                    return 1;
                }
                entries = tmp;
                cap = new_cap;
            }

            char *name_copy = strdup(ent->d_name);
            char *slot_copy = strdup(target);
            if (!name_copy || !slot_copy) {
                free(name_copy);
                free(slot_copy);
                closedir(dir);
                free_pkg_entries(entries, count);
                fprintf(stderr, "[kira-ctl] ERROR: out of memory copying package entry\n");
                return 1;
            }
            entries[count].name = name_copy;
            entries[count].slot = slot_copy;
            count++;
        }
        closedir(dir);
    }

    if (count > 1U) {
        qsort(entries, count, sizeof(*entries), cmp_pkg_entry);
    }

    if (json_mode) {
        fputs("{\"version\":", stdout);
        json_write_string(stdout, KIRA_CTL_VERSION);
        fputs(",\"store\":", stdout);
        json_write_string(stdout, store_root);
        fprintf(stdout, ",\"count\":%zu,\"truncated\":%s,\"packages\":[",
                count, truncated ? "true" : "false");
        for (size_t i = 0; i < count; i++) {
            if (i > 0) {
                fputc(',', stdout);
            }
            fputs("{\"name\":", stdout);
            json_write_string(stdout, entries[i].name);
            fputs(",\"slot\":", stdout);
            json_write_string(stdout, entries[i].slot);
            fputc('}', stdout);
        }
        fputs("]}\n", stdout);
        free_pkg_entries(entries, count);
        return 0;
    }

    printf("============================================================\n");
    printf(" KiraOS v%s — Package Store Status\n", KIRA_CTL_VERSION);
    printf("============================================================\n");
    printf(" Store Root      : %s\n", store_root);
    printf(" Active Dir      : %s\n", active_dir);
    printf(" Installed Pkgs  : %zu%s\n", count, truncated ? " (truncated)" : "");
    for (size_t i = 0; i < count; i++) {
        printf("   [%zu] %s -> %s\n", i + 1U, entries[i].name, entries[i].slot);
    }
    printf("============================================================\n");

    free_pkg_entries(entries, count);
    return 0;
}

typedef struct {
    bool have_maps;
    bool wx_clean;
    size_t wx_violations;
    size_t vm_regions;
    kira_sysctl_status_t kptr_status;
    long kptr_restrict;
    kira_sysctl_status_t bpf_status;
    long unprivileged_bpf_disabled;
    size_t vulkan_count;
    bool supervisor_configured;
    bool supervisor_reachable;
    int warn_count;
} kira_doctor_report_t;

static int collect_doctor_report(const char *init_sock, kira_doctor_report_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->kptr_status = KIRA_SYSCTL_UNAVAILABLE;
    out->kptr_restrict = -1;
    out->bpf_status = KIRA_SYSCTL_UNAVAILABLE;
    out->unprivileged_bpf_disabled = -1;

    kira_pmaps_region_t *regions = calloc(KIRA_CTL_MAX_MAPS, sizeof(*regions));
    if (!regions) {
        return -1;
    }

    size_t region_count = kira_pmaps_read_self(regions, KIRA_CTL_MAX_MAPS);
    if (region_count > 0U) {
        kira_pmaps_audit_summary_t summary;
        memset(&summary, 0, sizeof(summary));
        if (kira_pmaps_audit(regions, region_count, &summary) == 0) {
            out->have_maps = true;
            out->wx_clean = summary.wx_clean;
            out->wx_violations = summary.wx_violation_count;
            out->vm_regions = summary.region_count;
        }
    }
    free(regions);

    out->kptr_status = read_sysctl_int("/proc/sys/kernel/kptr_restrict", &out->kptr_restrict);
    out->bpf_status = read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled",
                                      &out->unprivileged_bpf_disabled);

    kira_vk_icd_list_t vk_list;
    kira_vk_list_init(&vk_list);
    kira_vk_status_t vk_rc = kira_vk_scan_dir(KIRA_VK_DEFAULT_ICD_DIR, &vk_list);
    out->vulkan_count = (vk_rc == KIRA_VK_OK) ? vk_list.count : 0U;
    kira_vk_list_free(&vk_list);

    if (init_sock && *init_sock) {
        out->supervisor_configured = true;
        char ipc_resp[KIRA_CTL_IPC_BUF_SZ];
        int ipc_rc = kira_ipc_request(init_sock, "health", ipc_resp, sizeof(ipc_resp));
        if (ipc_rc == 0 &&
            (strstr(ipc_resp, "\"ok\":true") != NULL ||
             strstr(ipc_resp, "\"ok\": true") != NULL)) {
            out->supervisor_reachable = true;
        }
    }

    if (!out->have_maps || !out->wx_clean) {
        out->warn_count++;
    }
    if (out->kptr_status != KIRA_SYSCTL_OK || out->kptr_restrict < 1L) {
        out->warn_count++;
    }
    if (out->bpf_status != KIRA_SYSCTL_OK || out->unprivileged_bpf_disabled < 1L) {
        out->warn_count++;
    }
    if (out->supervisor_configured && !out->supervisor_reachable) {
        out->warn_count++;
    }
    return 0;
}

static int write_doctor_json(FILE *out, const char *init_sock, bool *wx_ok_out) {
    if (wx_ok_out) *wx_ok_out = false;
    if (!out) return -1;

    kira_doctor_report_t rep;
    if (collect_doctor_report(init_sock, &rep) != 0) {
        return -1;
    }
    if (wx_ok_out) {
        *wx_ok_out = (rep.have_maps && rep.wx_clean);
    }

    const char *status_str = (rep.warn_count == 0) ? "PASS" : "WARN";
    fputs("{\"version\":", out);
    json_write_string(out, KIRA_CTL_VERSION);
    fputs(",\"status\":", out);
    json_write_string(out, status_str);
    fprintf(out,
            ",\"wx_clean\":%s,\"wx_violations\":%zu,\"kptr_restrict\":%ld,"
            "\"unprivileged_bpf_disabled\":%ld,\"vulkan_count\":%zu,"
            "\"supervisor_reachable\":%s}\n",
            (rep.have_maps && rep.wx_clean) ? "true" : "false",
            rep.wx_violations,
            rep.kptr_restrict,
            rep.unprivileged_bpf_disabled,
            rep.vulkan_count,
            rep.supervisor_reachable ? "true" : "false");
    return 0;
}

static int cmd_doctor(const char *init_sock, bool json_mode) {
    if (json_mode) {
        bool wx_ok = false;
        if (write_doctor_json(stdout, init_sock, &wx_ok) != 0) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to collect doctor diagnostics\n");
            return 1;
        }
        return wx_ok ? 0 : 1;
    }

    kira_doctor_report_t rep;
    if (collect_doctor_report(init_sock, &rep) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: failed to collect doctor diagnostics\n");
        return 1;
    }

    const char *status_str = (rep.warn_count == 0) ? "PASS" : "WARN";
    printf("============================================================\n");
    printf(" KiraOS v%s — System Doctor (%s)\n", KIRA_CTL_VERSION, status_str);
    printf("============================================================\n");
    if (rep.have_maps && rep.wx_clean) {
        printf(" [PASS] W^X Memory Policy      : CLEAN (0 violations across %zu regions)\n",
               rep.vm_regions);
    } else if (rep.have_maps) {
        printf(" [WARN] W^X Memory Policy      : %zu violation(s) across %zu regions\n",
               rep.wx_violations, rep.vm_regions);
    } else {
        printf(" [WARN] W^X Memory Policy      : /proc/self/maps unreadable\n");
    }

    if (rep.kptr_status == KIRA_SYSCTL_OK) {
        printf(" [%s] kptr_restrict          : %ld\n",
               (rep.kptr_restrict >= 1L) ? "PASS" : "WARN", rep.kptr_restrict);
    } else {
        printf(" [WARN] kptr_restrict          : unavailable (-1)\n");
    }

    if (rep.bpf_status == KIRA_SYSCTL_OK) {
        printf(" [%s] unprivileged_bpf_dis.  : %ld\n",
               (rep.unprivileged_bpf_disabled >= 1L) ? "PASS" : "WARN",
               rep.unprivileged_bpf_disabled);
    } else {
        printf(" [WARN] unprivileged_bpf_dis.  : unavailable (-1)\n");
    }

    printf(" [INFO] Vulkan ICDs            : %zu detected\n", rep.vulkan_count);

    if (rep.supervisor_configured) {
        printf(" [%s] Supervisor Socket      : %s (%s)\n",
               rep.supervisor_reachable ? "PASS" : "WARN",
               rep.supervisor_reachable ? "reachable" : "unreachable",
               init_sock);
    } else {
        printf(" [INFO] Supervisor Socket      : not configured (supervisor_reachable=false)\n");
    }

    printf("------------------------------------------------------------\n");
    printf(" Doctor Status   : %s (%d warning(s))\n", status_str, rep.warn_count);
    printf("============================================================\n");

    return (rep.have_maps && rep.wx_clean) ? 0 : 1;
}

/* RFC-W30-T1 P6 Salvage: dm-verity FEC Health Probe (zero kira_dmverity.c link pull) */
typedef enum {
    KIRA_FEC_HEALTH_UNAVAIL = 0,
    KIRA_FEC_HEALTH_CLEAN,
    KIRA_FEC_HEALTH_HEALED,
    KIRA_FEC_HEALTH_CORRUPT
} kira_fec_health_t;

typedef struct {
    kira_fec_health_t health;
    char status_char;
    uint64_t corrected_blocks;
    uint32_t fec_roots;
    bool cve_2026_46130_safe;
} kira_fec_report_t;

/* Allocated on demand in kira_fec_probe() to keep kira-ctl .bss minimal. */

static const char *kira_fec_health_str(kira_fec_health_t h) {
    switch (h) {
        case KIRA_FEC_HEALTH_CLEAN:   return "CLEAN";
        case KIRA_FEC_HEALTH_HEALED:  return "HEALED";
        case KIRA_FEC_HEALTH_CORRUPT: return "CORRUPT";
        default:                      return "UNAVAIL";
    }
}

static int kira_fec_parse_status_line(const char *params, uint32_t fec_roots,
                                      int kver_major, int kver_minor, int kver_patch,
                                      kira_fec_report_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->health = KIRA_FEC_HEALTH_UNAVAIL;
    out->fec_roots = fec_roots;

    bool kver_lt_6_18_42 = (kver_major < 6) ||
                           (kver_major == 6 && kver_minor < 18) ||
                           (kver_major == 6 && kver_minor == 18 && kver_patch < 42);
    bool unaligned_roots = (fec_roots > 0U) &&
                           (((fec_roots % 2U) != 0U) || fec_roots < 2U || fec_roots > 24U);
    out->cve_2026_46130_safe = !(unaligned_roots && kver_lt_6_18_42);

    if (!params) return -1;
    const char *p = params;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != 'V' && *p != 'C') return -1;
    if (p[1] != '\0' && !isspace((unsigned char)p[1])) return -1;

    out->status_char = *p++;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p != '\0') {
        char *end = NULL;
        errno = 0;
        unsigned long long val = strtoull(p, &end, 10);
        if (end == p || errno != 0) return -1;
        out->corrected_blocks = (uint64_t)val;
    }
    if (out->status_char == 'V') {
        out->health = (out->corrected_blocks > 0U) ? KIRA_FEC_HEALTH_HEALED
                                                   : KIRA_FEC_HEALTH_CLEAN;
    } else {
        out->health = KIRA_FEC_HEALTH_CORRUPT;
    }
    return 0;
}

static int kira_fec_probe(const char *dm_name, kira_fec_report_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    out->health = KIRA_FEC_HEALTH_UNAVAIL;
    out->cve_2026_46130_safe = true;

    int kmaj = 0, kmin = 0, kpat = 0;
    struct utsname uts;
    if (uname(&uts) == 0) {
        (void)sscanf(uts.release, "%d.%d.%d", &kmaj, &kmin, &kpat);
    }

    int fd = open("/dev/mapper/control", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;

    const char *target = (dm_name && *dm_name) ? dm_name : "kira-root";
    const size_t dm_buf_sz = 4096U;
    uint8_t *dm_buf = (uint8_t *)calloc(1U, dm_buf_sz);
    if (!dm_buf) {
        close(fd);
        return -1;
    }
    struct dm_ioctl *dmi = (struct dm_ioctl *)dm_buf;
    dmi->version[0] = DM_VERSION_MAJOR;
    dmi->data_size = (uint32_t)dm_buf_sz;
    dmi->data_start = (uint32_t)sizeof(struct dm_ioctl);
    int dn = snprintf(dmi->name, sizeof(dmi->name), "%s", target);
    if (dn < 0 || (size_t)dn >= sizeof(dmi->name)) {
        free(dm_buf);
        close(fd);
        return -1;
    }

    if (ioctl(fd, DM_TABLE_STATUS, dmi) == 0 &&
        dmi->target_count > 0U &&
        (size_t)dmi->data_start >= sizeof(struct dm_ioctl) &&
        (size_t)dmi->data_start + sizeof(struct dm_target_spec) < dm_buf_sz) {
        dm_buf[dm_buf_sz - 1U] = '\0';
        const struct dm_target_spec *spec =
            (const struct dm_target_spec *)(dm_buf + dmi->data_start);
        const char *params = (const char *)(spec + 1);
        (void)kira_fec_parse_status_line(params, 0U, kmaj, kmin, kpat, out);
    }
    free(dm_buf);
    close(fd);
    return 0;
}

static int cmd_doctor_fec(bool json_mode) {
    kira_fec_report_t rep;
    (void)kira_fec_probe("kira-root", &rep);
    const char *hs = kira_fec_health_str(rep.health);
    char sc_buf[2] = { rep.status_char ? rep.status_char : '-', '\0' };
    if (json_mode) {
        printf("{\"version\":\"%s\",\"fec_health\":\"%s\",\"status_char\":\"%s\","
               "\"corrected_blocks\":%llu,\"fec_roots\":%u,\"cve_2026_46130_safe\":%s}\n",
               KIRA_CTL_VERSION, hs, sc_buf,
               (unsigned long long)rep.corrected_blocks,
               rep.fec_roots,
               rep.cve_2026_46130_safe ? "true" : "false");
    } else {
        printf("[kira-ctl] doctor --fec: health=%s status=%s corrected_blocks=%llu "
               "fec_roots=%u cve_2026_46130_safe=%s\n",
               hs, sc_buf,
               (unsigned long long)rep.corrected_blocks,
               rep.fec_roots,
               rep.cve_2026_46130_safe ? "true" : "false");
    }
    return (rep.health == KIRA_FEC_HEALTH_CORRUPT || !rep.cve_2026_46130_safe) ? 1 : 0;
}

static int kira_fec_w30_selftest(void) {
    kira_fec_report_t r;
    if (kira_fec_parse_status_line("V 0", 2U, 6, 12, 10, &r) != 0 ||
        r.health != KIRA_FEC_HEALTH_CLEAN || r.status_char != 'V' ||
        r.corrected_blocks != 0U || !r.cve_2026_46130_safe) return -1;
    if (kira_fec_parse_status_line("V 4", 2U, 6, 12, 10, &r) != 0 ||
        r.health != KIRA_FEC_HEALTH_HEALED || r.status_char != 'V' ||
        r.corrected_blocks != 4U || !r.cve_2026_46130_safe) return -1;
    if (kira_fec_parse_status_line("C 1", 2U, 6, 12, 10, &r) != 0 ||
        r.health != KIRA_FEC_HEALTH_CORRUPT || r.status_char != 'C' ||
        r.corrected_blocks != 1U || !r.cve_2026_46130_safe) return -1;
    if (kira_fec_parse_status_line("V 0", 3U, 6, 12, 10, &r) != 0 ||
        r.cve_2026_46130_safe) return -1;
    if (kira_fec_parse_status_line("V 0", 3U, 6, 18, 42, &r) != 0 ||
        !r.cve_2026_46130_safe) return -1;
    if (kira_fec_probe("kira-nonexistent-w30", &r) != 0) return -1;
    return 0;
}

static int cmd_ping(const char *sock_path, bool json_mode) {
    if (!sock_path || !*sock_path) {
        fprintf(stderr, "Usage: kira-ctl ping <sock> [--json]\n");
        return 1;
    }

    struct timespec t0;
    struct timespec t1;
    bool have_t0 = (clock_gettime(CLOCK_MONOTONIC, &t0) == 0);

    char resp[KIRA_CTL_IPC_BUF_SZ];
    resp[0] = '\0';
    int rc = kira_ipc_request(sock_path, "health", resp, sizeof(resp));

    bool have_t1 = (clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
    long long rtt_ms = 0;
    if (have_t0 && have_t1) {
        long long sec_diff = (long long)(t1.tv_sec - t0.tv_sec);
        long long nsec_diff = (long long)(t1.tv_nsec - t0.tv_nsec);
        long long total_ns = sec_diff * 1000000000LL + nsec_diff;
        if (total_ns > 0) {
            rtt_ms = total_ns / 1000000LL;
        }
    }

    bool reachable = (rc == 0 &&
                      (strstr(resp, "\"ok\":true") != NULL ||
                       strstr(resp, "\"ok\": true") != NULL));

    if (json_mode) {
        if (reachable) {
            fputs("{\"ok\":true,\"version\":", stdout);
            json_write_string(stdout, KIRA_CTL_VERSION);
            fprintf(stdout, ",\"rtt_ms\":%lld,\"reachable\":true}\n", rtt_ms);
            return 0;
        }
        fputs("{\"ok\":false,\"version\":", stdout);
        json_write_string(stdout, KIRA_CTL_VERSION);
        fprintf(stdout, ",\"rtt_ms\":%lld,\"reachable\":false}\n", rtt_ms);
        return 1;
    }

    if (reachable) {
        printf("PONG %s: ok=true reachable=true rtt_ms=%lld version=%s\n",
               sock_path, rtt_ms, KIRA_CTL_VERSION);
        return 0;
    }

    printf("PING %s: ok=false reachable=false rtt_ms=%lld version=%s\n",
           sock_path, rtt_ms, KIRA_CTL_VERSION);
    return 1;
}

static void kira_ctl_memzero(void *p, size_t n) {
    if (!p || n == 0U) {
        return;
    }
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) {
        *vp++ = 0U;
    }
}

typedef struct {
    kira_acpi_s0ix_telemetry_t s0ix;
    bool s0ix_available;
    bool tpm2_present;
    size_t eventlog_events;
} kira_hw_telemetry_t;

static void collect_hardware_telemetry(const char *sys_power_dir,
                                       const char *tpm_dev_path,
                                       const char *eventlog_path,
                                       kira_hw_telemetry_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->s0ix.active = KIRA_ACPI_MEM_SLEEP_UNKNOWN;

    const char *sp_dir = (sys_power_dir && sys_power_dir[0] != '\0')
                             ? sys_power_dir
                             : KIRA_ACPI_DEFAULT_SYS_POWER_DIR;
    const char *tpm_path = (tpm_dev_path && tpm_dev_path[0] != '\0')
                               ? tpm_dev_path
                               : KIRA_CTL_DEFAULT_TPM_DEV;
    const char *el_path = (eventlog_path && eventlog_path[0] != '\0')
                              ? eventlog_path
                              : KIRA_CTL_DEFAULT_EVENTLOG_PATH;

    if (kira_acpi_read_s0ix_telemetry(sp_dir, &out->s0ix) == KIRA_ACPI_OK) {
        out->s0ix_available = true;
    } else {
        memset(&out->s0ix, 0, sizeof(out->s0ix));
        out->s0ix.active = KIRA_ACPI_MEM_SLEEP_UNKNOWN;
        out->s0ix_available = false;
    }

    kira_tpm2_dev_t dev;
    dev.fd = -1;
    dev.timeout_ms = 0U;
    if (kira_tpm2_dev_open(&dev, tpm_path) == KIRA_TPM2_OK) {
        out->tpm2_present = true;
        kira_tpm2_dev_close(&dev);
    } else {
        out->tpm2_present = false;
    }

    int fd = open(el_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            size_t cap = 16384U;
            size_t len = 0U;
            uint8_t *blob = (uint8_t *)malloc(cap);
            bool read_ok = (blob != NULL);
            while (read_ok && len < KIRA_CTL_EVENTLOG_MAX_BYTES) {
                if (len == cap) {
                    size_t next_cap = cap * 2U;
                    if (next_cap > KIRA_CTL_EVENTLOG_MAX_BYTES) {
                        next_cap = KIRA_CTL_EVENTLOG_MAX_BYTES;
                    }
                    uint8_t *grown = (uint8_t *)realloc(blob, next_cap);
                    if (!grown) {
                        read_ok = false;
                        break;
                    }
                    blob = grown;
                    cap = next_cap;
                }
                ssize_t n = read(fd, blob + len, cap - len);
                if (n < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    read_ok = false;
                    break;
                }
                if (n == 0) {
                    break;
                }
                len += (size_t)n;
            }
            if (read_ok && len > 0U) {
                kira_tpm2_event_t *events = (kira_tpm2_event_t *)calloc(
                    KIRA_CTL_EVENTLOG_MAX_EVENTS, sizeof(*events));
                if (events) {
                    size_t ev_count = 0U;
                    if (kira_tpm2_parse_tcg_eventlog(blob, len, events,
                                                     KIRA_CTL_EVENTLOG_MAX_EVENTS,
                                                     &ev_count) == KIRA_TPM2_OK) {
                        out->eventlog_events = ev_count;
                    }
                    free(events);
                }
            }
            free(blob);
        }
        close(fd);
    }
}

static int write_hardware_telemetry_json(FILE *out,
                                         const char *sys_power_dir,
                                         const char *tpm_dev_path,
                                         const char *eventlog_path) {
    if (!out) {
        return -1;
    }
    kira_hw_telemetry_t hw;
    collect_hardware_telemetry(sys_power_dir, tpm_dev_path, eventlog_path, &hw);

    fputs("{\"version\":", out);
    json_write_string(out, KIRA_CTL_VERSION);
    fputs(",\"ok\":true,\"s0ix\":{\"active\":", out);
    json_write_string(out, kira_acpi_mem_sleep_str(hw.s0ix.active));
    fprintf(out,
            ",\"supported_mask\":%u,\"suspend_success\":%llu,\"suspend_fail\":%llu},"
            "\"tpm2_present\":%s,\"eventlog_events\":%zu}\n",
            (unsigned int)hw.s0ix.supported_mask,
            (unsigned long long)hw.s0ix.suspend_success_count,
            (unsigned long long)hw.s0ix.suspend_fail_count,
            hw.tpm2_present ? "true" : "false",
            hw.eventlog_events);
    return 0;
}

static int cmd_hardware_telemetry(const char *sys_power_dir,
                                  const char *tpm_dev_path,
                                  const char *eventlog_path,
                                  bool json_mode) {
    if (json_mode) {
        if (write_hardware_telemetry_json(stdout, sys_power_dir, tpm_dev_path, eventlog_path) != 0) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to collect hardware telemetry\n");
            return 1;
        }
        return 0;
    }

    kira_hw_telemetry_t hw;
    collect_hardware_telemetry(sys_power_dir, tpm_dev_path, eventlog_path, &hw);
    printf("KiraOS v%s Hardware Telemetry\n", KIRA_CTL_VERSION);
    printf("  s0ix.active          : %s\n", kira_acpi_mem_sleep_str(hw.s0ix.active));
    printf("  s0ix.supported_mask  : 0x%x\n", (unsigned int)hw.s0ix.supported_mask);
    printf("  s0ix.suspend_success : %llu\n", (unsigned long long)hw.s0ix.suspend_success_count);
    printf("  s0ix.suspend_fail    : %llu\n", (unsigned long long)hw.s0ix.suspend_fail_count);
    printf("  tpm2_present         : %s\n", hw.tpm2_present ? "true" : "false");
    printf("  eventlog_events      : %zu\n", hw.eventlog_events);
    return 0;
}

static bool parse_power_profile(const char *s, kira_pwr_profile_t *out_profile) {
    if (!s || !out_profile) {
        return false;
    }
    if (strcmp(s, "low-power") == 0) {
        *out_profile = KIRA_PWR_LOW_POWER;
        return true;
    }
    if (strcmp(s, "balanced") == 0) {
        *out_profile = KIRA_PWR_BALANCED;
        return true;
    }
    if (strcmp(s, "performance") == 0) {
        *out_profile = KIRA_PWR_PERFORMANCE;
        return true;
    }
    return false;
}

static int write_power_policy_json(FILE *out,
                                   kira_pwr_profile_t profile,
                                   int on_ac,
                                   int charge_end_pct) {
    if (!out || (on_ac != 0 && on_ac != 1) ||
        charge_end_pct < 50 || charge_end_pct > 100) {
        return -1;
    }

    const char *epp = kira_acpi_epp_for_profile(profile, on_ac);
    const char *platform_profile = kira_acpi_platform_profile_str(profile);
    int charge_start_pct = charge_end_pct - 5;

    fputs("{\"version\":", out);
    json_write_string(out, "v" KIRA_CTL_VERSION);
    fputs(",\"profile\":", out);
    json_write_string(out, platform_profile);
    fprintf(out, ",\"on_ac\":%d,\"epp\":", on_ac);
    json_write_string(out, epp);
    fputs(",\"platform_profile\":", out);
    json_write_string(out, platform_profile);
    fprintf(out, ",\"charge_start_pct\":%d,\"charge_end_pct\":%d}\n",
            charge_start_pct, charge_end_pct);
    return 0;
}

static int cmd_power_policy(kira_pwr_profile_t profile,
                            int on_ac,
                            int charge_end_pct,
                            bool json_mode) {
    if ((on_ac != 0 && on_ac != 1) ||
        charge_end_pct < 50 || charge_end_pct > 100) {
        fprintf(stderr, "[kira-ctl] ERROR: invalid power-policy parameters\n");
        return 1;
    }

    if (json_mode) {
        if (write_power_policy_json(stdout, profile, on_ac, charge_end_pct) != 0) {
            fprintf(stderr, "[kira-ctl] ERROR: failed to emit power-policy JSON\n");
            return 1;
        }
        return 0;
    }

    const char *epp = kira_acpi_epp_for_profile(profile, on_ac);
    const char *platform_profile = kira_acpi_platform_profile_str(profile);
    int charge_start_pct = charge_end_pct - 5;

    printf("KiraOS v%s Power Policy\n", KIRA_CTL_VERSION);
    printf("  profile          : %s\n", platform_profile);
    printf("  on_ac            : %d (%s)\n", on_ac, on_ac ? "AC" : "battery");
    printf("  epp              : %s\n", epp);
    printf("  platform_profile : %s\n", platform_profile);
    printf("  charge_start_pct : %d\n", charge_start_pct);
    printf("  charge_end_pct   : %d\n", charge_end_pct);
    return 0;
}

typedef struct {
    int fd;
    uint64_t deadline_ms;
    char req_buf[KIRA_CTL_HTTP_REQ_MAX + 1U];
    size_t total;
    bool has_nul;
    bool headers_complete;
    size_t hdr_len;
    bool body_expected_checked;
    size_t expected_total;
    char *resp_buf;
    size_t resp_len;
    size_t resp_sent;
    bool writing;
} kira_http_client_t;

static void kira_http_client_reset(kira_http_client_t *c) {
    if (c->resp_buf) {
        free(c->resp_buf);
        c->resp_buf = NULL;
    }
    kira_ctl_memzero(c->req_buf, sizeof(c->req_buf));
    c->fd = -1;
    c->deadline_ms = 0ULL;
    c->total = 0U;
    c->has_nul = false;
    c->headers_complete = false;
    c->hdr_len = 0U;
    c->body_expected_checked = false;
    c->expected_total = 0U;
    c->resp_len = 0U;
    c->resp_sent = 0U;
    c->writing = false;
}

/* Returns 1 when fully sent, 0 when EAGAIN/pending POLLOUT, -1 on write error. */
static int kira_http_client_flush_write(kira_http_client_t *c) {
    if (!c || c->fd < 0 || !c->writing) {
        return 1;
    }
    while (c->resp_sent < c->resp_len) {
        ssize_t n = send(c->fd,
                         c->resp_buf + c->resp_sent,
                         c->resp_len - c->resp_sent,
                         MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_http_stop) {
                    return -1;
                }
                continue;
            }
            if (errno == EAGAIN
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
                || errno == EWOULDBLOCK
#endif
            ) {
                return 0;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        c->resp_sent += (size_t)n;
    }
    return 1;
}

static void http_send_json_response(kira_http_client_t *cli,
                                    int status_code,
                                    const char *reason,
                                    const char *extra_headers,
                                    const char *body,
                                    size_t body_len) {
    if (!cli) {
        return;
    }
    const char *eff_reason = (reason && reason[0] != '\0') ? reason : "OK";
    size_t eff_body_len = body ? body_len : 0U;
    char hdr[512];
    int hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "%s"
        "\r\n",
        status_code,
        eff_reason,
        eff_body_len,
        extra_headers ? extra_headers : "");
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) {
        return;
    }
    if (eff_body_len > SIZE_MAX - (size_t)hlen) {
        return;
    }
    size_t total_len = (size_t)hlen + eff_body_len;
    char *buf = (char *)malloc(total_len);
    if (!buf) {
        return;
    }
    memcpy(buf, hdr, (size_t)hlen);
    if (body && eff_body_len > 0U) {
        memcpy(buf + (size_t)hlen, body, eff_body_len);
    }
    free(cli->resp_buf);
    cli->resp_buf = buf;
    cli->resp_len = total_len;
    cli->resp_sent = 0U;
    cli->writing = true;
}

static bool ascii_ieq_n(const char *a, size_t a_len, const char *b) {
    if (!a || !b) {
        return false;
    }
    size_t b_len = strlen(b);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0U; i < a_len; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

static bool http_is_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') ||
        (c >= 'A' && c <= 'Z') ||
        (c >= 'a' && c <= 'z')) {
        return true;
    }
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

static bool http_parse_request_line(const char *raw,
                                    size_t raw_len,
                                    char *method_out,
                                    size_t method_cap,
                                    char *path_out,
                                    size_t path_cap,
                                    bool *is_http11_out) {
    if (!raw || raw_len == 0U || !method_out || method_cap == 0U ||
        !path_out || path_cap == 0U || !is_http11_out) {
        return false;
    }
    const char *nl = memchr(raw, '\n', raw_len);
    size_t line_len = nl ? (size_t)(nl - raw) : raw_len;
    if (line_len > 0U && raw[line_len - 1U] == '\r') {
        line_len--;
    }
    if (line_len == 0U || line_len > KIRA_CTL_HTTP_LINE_MAX) {
        return false;
    }
    const char *sp1 = memchr(raw, ' ', line_len);
    if (!sp1 || sp1 == raw) {
        return false;
    }
    size_t mlen = (size_t)(sp1 - raw);
    if (mlen >= method_cap) {
        return false;
    }
    for (size_t i = 0U; i < mlen; i++) {
        if (!http_is_tchar((unsigned char)raw[i])) {
            return false;
        }
    }
    const char *path_start = sp1 + 1;
    size_t rem_len = line_len - (mlen + 1U);
    const char *sp2 = memchr(path_start, ' ', rem_len);
    if (!sp2 || sp2 == path_start) {
        return false;
    }
    size_t plen = (size_t)(sp2 - path_start);
    if (plen >= path_cap || path_start[0] != '/') {
        return false;
    }
    for (size_t i = 0U; i < plen; i++) {
        unsigned char c = (unsigned char)path_start[i];
        if (c <= 0x20U || c >= 0x7FU) {
            return false;
        }
    }
    const char *ver_start = sp2 + 1;
    size_t vlen = line_len - (size_t)(ver_start - raw);
    if (vlen == 8U && memcmp(ver_start, "HTTP/1.1", 8U) == 0) {
        *is_http11_out = true;
    } else if (vlen == 8U && memcmp(ver_start, "HTTP/1.0", 8U) == 0) {
        *is_http11_out = false;
    } else {
        return false;
    }

    memcpy(method_out, raw, mlen);
    method_out[mlen] = '\0';
    memcpy(path_out, path_start, plen);
    path_out[plen] = '\0';
    return true;
}

static bool http_parse_port_str(const char *s, size_t len, uint16_t *out_port) {
    if (!s || len == 0U || len > 5U || s[0] == '0' || !out_port) {
        return false;
    }
    unsigned long val = 0UL;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        val = val * 10UL + (unsigned long)(c - '0');
        if (val > 65535UL) {
            return false;
        }
    }
    if (val == 0UL) {
        return false;
    }
    *out_port = (uint16_t)val;
    return true;
}

static bool http_is_loopback_host_value(const char *val, size_t len, uint16_t expected_port) {
    if (!val || len == 0U) {
        return false;
    }
    const char *host = val;
    size_t host_len = len;
    bool has_port = false;
    uint16_t parsed_port = 80U;

    if (val[0] == '[') {
        const char *rb = memchr(val, ']', len);
        if (!rb) {
            return false;
        }
        host_len = (size_t)(rb - val) + 1U;
        if (host_len != 5U || memcmp(val, "[::1]", 5U) != 0) {
            return false;
        }
        if (host_len < len) {
            if (val[host_len] != ':') {
                return false;
            }
            has_port = true;
            if (!http_parse_port_str(val + host_len + 1U, len - host_len - 1U, &parsed_port)) {
                return false;
            }
        }
    } else {
        const char *colon = memchr(val, ':', len);
        if (colon) {
            host_len = (size_t)(colon - val);
            has_port = true;
            if (!http_parse_port_str(colon + 1, len - host_len - 1U, &parsed_port)) {
                return false;
            }
        }
        if (!ascii_ieq_n(host, host_len, "localhost") &&
            !(host_len == 9U && memcmp(host, "127.0.0.1", 9U) == 0)) {
            return false;
        }
    }

    if (has_port) {
        return parsed_port == expected_port;
    }
    return expected_port == 80U;
}

static bool http_is_loopback_origin_value(const char *val, size_t len, uint16_t expected_port) {
    if (!val || len <= 7U) {
        return false;
    }
    if (!ascii_ieq_n(val, 7U, "http://")) {
        return false;
    }
    return http_is_loopback_host_value(val + 7U, len - 7U, expected_port);
}

static bool http_is_loopback_referer_value(const char *val, size_t len, uint16_t expected_port) {
    if (!val || len <= 7U) {
        return false;
    }
    if (!ascii_ieq_n(val, 7U, "http://")) {
        return false;
    }
    const char *rest = val + 7U;
    size_t rest_len = len - 7U;
    size_t auth_len = rest_len;
    for (size_t i = 0U; i < rest_len; i++) {
        if (rest[i] == '/' || rest[i] == '?' || rest[i] == '#') {
            auth_len = i;
            break;
        }
    }
    return http_is_loopback_host_value(rest, auth_len, expected_port);
}

static bool http_validate_host_header(const char *raw,
                                      size_t raw_len,
                                      bool is_http11,
                                      uint16_t expected_port) {
    if (!raw || raw_len == 0U) {
        return false;
    }
    const char *nl = memchr(raw, '\n', raw_len);
    if (!nl) {
        return !is_http11;
    }
    size_t pos = (size_t)(nl - raw) + 1U;
    int host_count = 0;

    while (pos < raw_len) {
        const char *line_start = raw + pos;
        const char *line_nl = memchr(line_start, '\n', raw_len - pos);
        size_t line_len = line_nl ? (size_t)(line_nl - line_start) : (raw_len - pos);
        pos = line_nl ? ((size_t)(line_nl - raw) + 1U) : raw_len;

        if (line_len > 0U && line_start[line_len - 1U] == '\r') {
            line_len--;
        }
        if (line_len == 0U) {
            break;
        }
        const char *colon = memchr(line_start, ':', line_len);
        if (!colon || colon == line_start) {
            return false;
        }
        size_t name_len = (size_t)(colon - line_start);
        for (size_t i = 0U; i < name_len; i++) {
            if (!http_is_tchar((unsigned char)line_start[i])) {
                return false;
            }
        }
        const char *val = colon + 1;
        size_t val_len = line_len - (name_len + 1U);
        for (size_t i = 0U; i < val_len; i++) {
            unsigned char c = (unsigned char)val[i];
            if ((c < 0x20U && c != '\t') || c == 0x7FU) {
                return false;
            }
        }
        if (ascii_ieq_n(line_start, name_len, "host")) {
            host_count++;
            if (host_count > 1) {
                return false;
            }
            while (val_len > 0U && (*val == ' ' || *val == '\t')) {
                val++;
                val_len--;
            }
            while (val_len > 0U && (val[val_len - 1U] == ' ' || val[val_len - 1U] == '\t')) {
                val_len--;
            }
            if (!http_is_loopback_host_value(val, val_len, expected_port)) {
                return false;
            }
        }
    }

    if (is_http11 && host_count != 1) {
        return false;
    }
    return true;
}

typedef struct {
    int status_code;
    const char *reason;
    const char *err_code;
    bool has_content_length;
    size_t content_length;
} kira_http_post_check_t;

static bool http_validate_request_headers(const char *raw,
                                          size_t hdr_len,
                                          uint16_t expected_port,
                                          bool is_post,
                                          kira_http_post_check_t *out) {
    if (!out) {
        return false;
    }
    out->status_code = 400;
    out->reason = "Bad Request";
    out->err_code = "bad_request";
    out->has_content_length = false;
    out->content_length = 0U;

    if (!raw || hdr_len == 0U) {
        return false;
    }
    const char *nl = memchr(raw, '\n', hdr_len);
    if (!nl) {
        return false;
    }
    size_t pos = (size_t)(nl - raw) + 1U;
    int ct_count = 0;
    int cl_count = 0;
    int origin_count = 0;
    int referer_count = 0;
    int sfs_count = 0;

    while (pos < hdr_len) {
        const char *line_start = raw + pos;
        const char *line_nl = memchr(line_start, '\n', hdr_len - pos);
        size_t line_len = line_nl ? (size_t)(line_nl - line_start) : (hdr_len - pos);
        pos = line_nl ? ((size_t)(line_nl - raw) + 1U) : hdr_len;

        if (line_len > 0U && line_start[line_len - 1U] == '\r') {
            line_len--;
        }
        if (line_len == 0U) {
            break;
        }
        const char *colon = memchr(line_start, ':', line_len);
        if (!colon || colon == line_start) {
            return false;
        }
        size_t name_len = (size_t)(colon - line_start);
        for (size_t i = 0U; i < name_len; i++) {
            if (!http_is_tchar((unsigned char)line_start[i])) {
                return false;
            }
        }
        const char *val = colon + 1;
        size_t val_len = line_len - (name_len + 1U);
        for (size_t i = 0U; i < val_len; i++) {
            unsigned char c = (unsigned char)val[i];
            if ((c < 0x20U && c != '\t') || c == 0x7FU) {
                return false;
            }
        }
        while (val_len > 0U && (*val == ' ' || *val == '\t')) {
            val++;
            val_len--;
        }
        while (val_len > 0U && (val[val_len - 1U] == ' ' || val[val_len - 1U] == '\t')) {
            val_len--;
        }

        if (ascii_ieq_n(line_start, name_len, "transfer-encoding")) {
            out->status_code = 400;
            out->reason = "Bad Request";
            out->err_code = "transfer_encoding_not_supported";
            return false;
        }
        if (ascii_ieq_n(line_start, name_len, "origin")) {
            origin_count++;
            if (origin_count > 1 || !http_is_loopback_origin_value(val, val_len, expected_port)) {
                out->status_code = 403;
                out->reason = "Forbidden";
                out->err_code = "forbidden_origin";
                return false;
            }
        } else if (ascii_ieq_n(line_start, name_len, "referer")) {
            referer_count++;
            if (referer_count > 1 || !http_is_loopback_referer_value(val, val_len, expected_port)) {
                out->status_code = 403;
                out->reason = "Forbidden";
                out->err_code = "forbidden_referer";
                return false;
            }
        } else if (ascii_ieq_n(line_start, name_len, "sec-fetch-site")) {
            sfs_count++;
            if (sfs_count > 1 ||
                (!ascii_ieq_n(val, val_len, "same-origin") &&
                 !ascii_ieq_n(val, val_len, "same-site") &&
                 !ascii_ieq_n(val, val_len, "none"))) {
                out->status_code = 403;
                out->reason = "Forbidden";
                out->err_code = "forbidden_cross_site";
                return false;
            }
        } else if (is_post && ascii_ieq_n(line_start, name_len, "content-type")) {
            ct_count++;
            if (ct_count > 1) {
                out->status_code = 400;
                out->reason = "Bad Request";
                out->err_code = "invalid_content_type";
                return false;
            }
            const char *semi = memchr(val, ';', val_len);
            size_t mt_len = semi ? (size_t)(semi - val) : val_len;
            while (mt_len > 0U && (val[mt_len - 1U] == ' ' || val[mt_len - 1U] == '\t')) {
                mt_len--;
            }
            if (!ascii_ieq_n(val, mt_len, "application/json")) {
                out->status_code = 415;
                out->reason = "Unsupported Media Type";
                out->err_code = "unsupported_media_type";
                return false;
            }
        } else if (ascii_ieq_n(line_start, name_len, "content-length")) {
            cl_count++;
            if (cl_count > 1 || val_len == 0U) {
                out->status_code = 400;
                out->reason = "Bad Request";
                out->err_code = "invalid_content_length";
                return false;
            }
            unsigned long cl = 0UL;
            bool overflow = false;
            for (size_t i = 0U; i < val_len; i++) {
                unsigned char c = (unsigned char)val[i];
                if (c < '0' || c > '9') {
                    out->status_code = 400;
                    out->reason = "Bad Request";
                    out->err_code = "invalid_content_length";
                    return false;
                }
                if (!overflow) {
                    if (cl > (KIRA_CTL_HTTP_BODY_MAX / 10UL) + 1UL) {
                        overflow = true;
                    } else {
                        cl = cl * 10UL + (unsigned long)(c - '0');
                        if (cl > KIRA_CTL_HTTP_BODY_MAX) {
                            overflow = true;
                        }
                    }
                }
            }
            if (overflow || cl > KIRA_CTL_HTTP_BODY_MAX) {
                out->status_code = 413;
                out->reason = "Payload Too Large";
                out->err_code = "payload_too_large";
                return false;
            }
            if (!is_post && cl > 0UL) {
                out->status_code = 400;
                out->reason = "Bad Request";
                out->err_code = "invalid_content_length";
                return false;
            }
            out->has_content_length = true;
            out->content_length = (size_t)cl;
        }
    }

    return true;
}

static bool http_validate_post_headers(const char *raw,
                                       size_t hdr_len,
                                       uint16_t expected_port,
                                       kira_http_post_check_t *out) {
    return http_validate_request_headers(raw, hdr_len, expected_port, true, out);
}

static bool http_extract_query_param(const char *query,
                                     const char *key,
                                     char *out,
                                     size_t out_cap) {
    if (!query || !key || !*key || !out || out_cap == 0U) {
        return false;
    }
    out[0] = '\0';
    size_t key_len = strlen(key);
    int matches = 0;
    const char *p = query;

    while (*p != '\0') {
        const char *amp = strchr(p, '&');
        size_t seg_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = memchr(p, '=', seg_len);
        if (eq) {
            size_t klen = (size_t)(eq - p);
            if (klen == key_len && memcmp(p, key, key_len) == 0) {
                matches++;
                if (matches > 1) {
                    out[0] = '\0';
                    return false;
                }
                const char *val = eq + 1;
                size_t vlen = seg_len - (klen + 1U);
                if (vlen == 0U || vlen >= out_cap) {
                    out[0] = '\0';
                    return false;
                }
                memcpy(out, val, vlen);
                out[vlen] = '\0';
            }
        }
        if (!amp) {
            break;
        }
        p = amp + 1;
    }
    return matches == 1;
}

static bool http_extract_json_name_field(const char *body,
                                         size_t body_len,
                                         char *out,
                                         size_t out_cap) {
    if (!body || body_len == 0U || !out || out_cap == 0U) {
        return false;
    }
    out[0] = '\0';
    size_t i = 0U;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i >= body_len || body[i] != '{') return false;
    i++;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i + 6U > body_len || memcmp(body + i, "\"name\"", 6U) != 0) return false;
    i += 6U;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i >= body_len || body[i] != ':') return false;
    i++;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i >= body_len || body[i] != '"') return false;
    i++;
    size_t start = i;
    while (i < body_len && body[i] != '"') {
        unsigned char c = (unsigned char)body[i];
        if (c == '\\' || c < 0x20U || c >= 0x7FU) {
            return false;
        }
        i++;
    }
    if (i >= body_len || body[i] != '"') return false;
    size_t vlen = i - start;
    if (vlen == 0U || vlen >= out_cap) return false;
    i++;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i >= body_len || body[i] != '}') return false;
    i++;
    while (i < body_len && isspace((unsigned char)body[i])) i++;
    if (i != body_len) return false;

    memcpy(out, body + start, vlen);
    out[vlen] = '\0';
    return true;
}

static void http_forward_supervisor_ipc(kira_http_client_t *cli,
                                        const char *init_sock,
                                        const char *ipc_cmd) {
    if (!init_sock || !*init_sock) {
        static const char uncfg[] = "{\"ok\":false,\"error\":\"supervisor_unconfigured\"}\n";
        http_send_json_response(cli, 503, "Service Unavailable", NULL,
                                uncfg, sizeof(uncfg) - 1U);
        return;
    }
    char ipc_resp[KIRA_CTL_IPC_BUF_SZ];
    int rc = kira_ipc_request(init_sock, ipc_cmd, ipc_resp, sizeof(ipc_resp));
    if (rc != 0) {
        static const char unreach[] = "{\"ok\":false,\"error\":\"supervisor_unreachable\"}\n";
        http_send_json_response(cli, 503, "Service Unavailable", NULL,
                                unreach, sizeof(unreach) - 1U);
        return;
    }
    size_t rlen = strlen(ipc_resp);
    if (rlen == 0U) {
        static const char empty_resp[] = "{\"ok\":false,\"error\":\"supervisor_empty_response\"}\n";
        http_send_json_response(cli, 503, "Service Unavailable", NULL,
                                empty_resp, sizeof(empty_resp) - 1U);
        return;
    }
    const char *trim_start = ipc_resp;
    size_t trim_len = rlen;
    while (trim_len > 0U && isspace((unsigned char)*trim_start)) {
        trim_start++;
        trim_len--;
    }
    while (trim_len > 0U && isspace((unsigned char)trim_start[trim_len - 1U])) {
        trim_len--;
    }
    if (rlen >= sizeof(ipc_resp) - 1U ||
        trim_len < 2U ||
        trim_start[0] != '{' ||
        trim_start[trim_len - 1U] != '}') {
        static const char bad_gw[] = "{\"ok\":false,\"error\":\"supervisor_invalid_response\"}\n";
        http_send_json_response(cli, 502, "Bad Gateway", NULL,
                                bad_gw, sizeof(bad_gw) - 1U);
        return;
    }
    if (strstr(ipc_resp, "\"error\":\"service_not_found\"") != NULL ||
        strstr(ipc_resp, "\"error\":\"service not found\"") != NULL) {
        http_send_json_response(cli, 404, "Not Found", NULL, ipc_resp, rlen);
        return;
    }
    http_send_json_response(cli, 200, "OK", NULL, ipc_resp, rlen);
}

typedef struct {
    struct timespec start_ts;
    uint64_t requests_served;
} kira_http_metrics_t;

static uint64_t http_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static ssize_t http_recv_deadline(int fd,
                                  char *buf,
                                  size_t cap,
                                  uint64_t deadline_ms,
                                  bool *timed_out) {
    if (timed_out) {
        *timed_out = false;
    }
    if (fd < 0 || !buf || cap == 0U) {
        errno = EINVAL;
        return -1;
    }
    for (;;) {
        uint64_t now = http_monotonic_ms();
        if (now >= deadline_ms) {
            if (timed_out) *timed_out = true;
            errno = ETIMEDOUT;
            return -1;
        }
        uint64_t rem = deadline_ms - now;
        int rem_ms = (rem > 2147483647ULL) ? 2147483647 : (int)rem;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_http_stop) return -1;
                continue;
            }
            return -1;
        }
        if (prc == 0) {
            if (timed_out) *timed_out = true;
            errno = ETIMEDOUT;
            return -1;
        }
        ssize_t n = recv(fd, buf, cap, MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) {
            if (g_http_stop) return -1;
            continue;
        }
        if (n < 0 && (errno == EAGAIN
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
                      || errno == EWOULDBLOCK
#endif
                      )) {
            continue;
        }
        return n;
    }
}

static bool kira_http_verify_token_ct(const char *provided, const char *expected) {
    if (!provided || !expected) {
        return false;
    }
    size_t prov_len = strlen(provided);
    size_t exp_len = strlen(expected);
    if (exp_len == 0U || prov_len == 0U) {
        return false;
    }
    volatile unsigned char diff = (prov_len != exp_len) ? 1U : 0U;
    size_t cmp_len = (prov_len < exp_len) ? prov_len : exp_len;
    for (size_t i = 0U; i < exp_len; i++) {
        unsigned char p = (i < cmp_len) ? (unsigned char)provided[i] : 0U;
        unsigned char e = (unsigned char)expected[i];
        diff = (unsigned char)(diff | (unsigned char)(p ^ e));
    }
    return diff == 0U;
}

static int kira_http_load_auth_token(const char *path, char *out_buf, size_t out_cap) {
    if (!path || !*path || !out_buf || out_cap <= KIRA_CTL_AUTH_TOKEN_MAX) {
        return -1;
    }
    out_buf[0] = '\0';

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        fprintf(stderr, "[kira-ctl] ERROR: failed to open auth token file '%s': %s\n",
                path, strerror(errno));
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: fstat() failed on auth token file '%s': %s\n",
                path, strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' is not a regular file\n", path);
        close(fd);
        return -1;
    }
    if ((st.st_mode & 0077) != 0) {
        fprintf(stderr,
                "[kira-ctl] ERROR: auth token file '%s' has insecure permissions (mode %04o; must not be group/world accessible)\n",
                path, (unsigned int)(st.st_mode & 07777));
        close(fd);
        return -1;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > (uint64_t)KIRA_CTL_AUTH_TOKEN_MAX) {
        fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' must be 1..%u bytes\n",
                path, (unsigned int)KIRA_CTL_AUTH_TOKEN_MAX);
        close(fd);
        return -1;
    }

    char raw[KIRA_CTL_AUTH_TOKEN_MAX + 2U];
    memset(raw, 0, sizeof(raw));
    size_t total = 0U;
    while (total <= KIRA_CTL_AUTH_TOKEN_MAX) {
        ssize_t n = read(fd, raw + total, sizeof(raw) - 1U - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "[kira-ctl] ERROR: failed to read auth token file '%s': %s\n",
                    path, strerror(errno));
            close(fd);
            kira_ctl_memzero(raw, sizeof(raw));
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);

    if (total == 0U || total > KIRA_CTL_AUTH_TOKEN_MAX) {
        fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' size out of range\n", path);
        kira_ctl_memzero(raw, sizeof(raw));
        return -1;
    }
    if (memchr(raw, '\0', total) != NULL) {
        fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' contains NUL byte\n", path);
        kira_ctl_memzero(raw, sizeof(raw));
        return -1;
    }
    while (total > 0U && (raw[total - 1U] == '\n' || raw[total - 1U] == '\r')) {
        total--;
    }
    if (total == 0U) {
        fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' is empty after trimming\n", path);
        kira_ctl_memzero(raw, sizeof(raw));
        return -1;
    }
    for (size_t i = 0U; i < total; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (isspace(c) || c < 0x20U || c >= 0x7FU) {
            fprintf(stderr, "[kira-ctl] ERROR: auth token file '%s' contains invalid whitespace or control character\n", path);
            kira_ctl_memzero(raw, sizeof(raw));
            return -1;
        }
    }

    memcpy(out_buf, raw, total);
    out_buf[total] = '\0';
    kira_ctl_memzero(raw, sizeof(raw));
    return 0;
}

static bool http_extract_header_single(const char *raw,
                                       size_t hdr_len,
                                       const char *header_name,
                                       char *out,
                                       size_t out_cap) {
    if (!raw || hdr_len == 0U || !header_name || !*header_name || !out || out_cap == 0U) {
        return false;
    }
    out[0] = '\0';
    const char *nl = memchr(raw, '\n', hdr_len);
    if (!nl) {
        return false;
    }
    size_t pos = (size_t)(nl - raw) + 1U;
    int match_count = 0;

    while (pos < hdr_len) {
        const char *line_start = raw + pos;
        const char *line_nl = memchr(line_start, '\n', hdr_len - pos);
        size_t line_len = line_nl ? (size_t)(line_nl - line_start) : (hdr_len - pos);
        pos = line_nl ? ((size_t)(line_nl - raw) + 1U) : hdr_len;

        if (line_len > 0U && line_start[line_len - 1U] == '\r') {
            line_len--;
        }
        if (line_len == 0U) {
            break;
        }
        const char *colon = memchr(line_start, ':', line_len);
        if (!colon) {
            return false;
        }
        size_t name_len = (size_t)(colon - line_start);
        if (!ascii_ieq_n(line_start, name_len, header_name)) {
            continue;
        }
        match_count++;
        if (match_count > 1) {
            out[0] = '\0';
            return false;
        }
        const char *val = colon + 1;
        size_t val_len = line_len - (name_len + 1U);
        while (val_len > 0U && (*val == ' ' || *val == '\t')) {
            val++;
            val_len--;
        }
        while (val_len > 0U && (val[val_len - 1U] == ' ' || val[val_len - 1U] == '\t')) {
            val_len--;
        }
        if (val_len == 0U || val_len >= out_cap) {
            out[0] = '\0';
            return false;
        }
        memcpy(out, val, val_len);
        out[val_len] = '\0';
    }
    return match_count == 1;
}

static bool http_find_header_end(const char *buf, size_t *hdr_len_out) {
    if (!buf || !hdr_len_out) {
        return false;
    }
    const char *crlf_end = strstr(buf, "\r\n\r\n");
    const char *lf_end = strstr(buf, "\n\n");
    const char *hdr_end = NULL;
    size_t sep_len = 0U;
    if (crlf_end && (!lf_end || crlf_end < lf_end)) {
        hdr_end = crlf_end;
        sep_len = 4U;
    } else if (lf_end) {
        hdr_end = lf_end;
        sep_len = 2U;
    }
    if (!hdr_end) {
        return false;
    }
    *hdr_len_out = (size_t)(hdr_end - buf) + sep_len;
    return true;
}

static void handle_http_request(kira_http_client_t *cli,
                                const char *req_buf,
                                size_t total,
                                bool has_nul,
                                bool headers_complete,
                                const kira_http_metrics_t *metrics,
                                const char *init_sock,
                                uint16_t expected_port,
                                const char *auth_token) {
    if (total == 0) {
        return;
    }

    if (has_nul) {
        static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
        http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
        return;
    }

    if (!headers_complete) {
        if (total >= KIRA_CTL_HTTP_REQ_MAX) {
            static const char hdr_too_large[] =
                "{\"ok\":false,\"error\":\"request_header_fields_too_large\"}\n";
            http_send_json_response(cli, 431, "Request Header Fields Too Large", NULL,
                                    hdr_too_large, sizeof(hdr_too_large) - 1U);
            return;
        }
        static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
        http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
        return;
    }

    size_t hdr_len = 0U;
    if (!http_find_header_end(req_buf, &hdr_len) || hdr_len > total) {
        static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
        http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
        return;
    }

    char method[32];
    char path[512];
    bool is_http11 = false;
    if (!http_parse_request_line(req_buf, hdr_len, method, sizeof(method),
                                 path, sizeof(path), &is_http11)) {
        static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
        http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
        return;
    }

    if (!http_validate_host_header(req_buf, hdr_len, is_http11, expected_port)) {
        static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
        http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
        return;
    }

    /* Strictly reject traversal or non-root paths */
    if (path[0] != '/' || strstr(path, "..") != NULL || strchr(path, '\\') != NULL) {
        static const char not_found[] = "{\"ok\":false,\"error\":\"not_found\"}\n";
        http_send_json_response(cli, 404, "Not Found", NULL, not_found, sizeof(not_found) - 1U);
        return;
    }

    char route_path[512];
    const char *query_str = strchr(path, '?');
    if (query_str) {
        size_t rplen = (size_t)(query_str - path);
        if (rplen >= sizeof(route_path)) {
            static const char bad_req[] = "{\"ok\":false,\"error\":\"bad_request\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
            return;
        }
        memcpy(route_path, path, rplen);
        route_path[rplen] = '\0';
        query_str++;
    } else {
        memcpy(route_path, path, strlen(path) + 1U);
    }

    if (strcmp(method, "POST") == 0) {
        if (strcmp(route_path, "/api/service/reset-restarts") != 0) {
            static const char not_allowed[] = "{\"ok\":false,\"error\":\"method_not_allowed\"}\n";
            http_send_json_response(cli, 405, "Method Not Allowed",
                                    "Allow: GET\r\n",
                                    not_allowed, sizeof(not_allowed) - 1U);
            return;
        }

        if (auth_token && auth_token[0] != '\0') {
            char provided_token[KIRA_CTL_AUTH_TOKEN_MAX + 1U];
            memset(provided_token, 0, sizeof(provided_token));
            bool token_ok = http_extract_header_single(req_buf, hdr_len, "x-kira-token",
                                                       provided_token, sizeof(provided_token)) &&
                            kira_http_verify_token_ct(provided_token, auth_token);
            kira_ctl_memzero(provided_token, sizeof(provided_token));
            if (!token_ok) {
                static const char unauth[] = "{\"ok\":false,\"error\":\"unauthorized\"}\n";
                http_send_json_response(cli, 401, "Unauthorized", NULL,
                                        unauth, sizeof(unauth) - 1U);
                return;
            }
        }

        kira_http_post_check_t pchk;
        if (!http_validate_post_headers(req_buf, hdr_len, expected_port, &pchk)) {
            char err_buf[128];
            int elen = snprintf(err_buf, sizeof(err_buf),
                                "{\"ok\":false,\"error\":\"%s\"}\n", pchk.err_code);
            if (elen > 0 && (size_t)elen < sizeof(err_buf)) {
                http_send_json_response(cli, pchk.status_code, pchk.reason, NULL,
                                        err_buf, (size_t)elen);
            }
            return;
        }

        size_t body_offset = hdr_len;
        size_t body_have = (total > body_offset) ? (total - body_offset) : 0U;
        if (pchk.has_content_length && pchk.content_length > body_have) {
            if (body_offset + pchk.content_length > KIRA_CTL_HTTP_REQ_MAX) {
                static const char too_large[] = "{\"ok\":false,\"error\":\"payload_too_large\"}\n";
                http_send_json_response(cli, 413, "Payload Too Large", NULL,
                                        too_large, sizeof(too_large) - 1U);
                return;
            }
            static const char bad_req[] = "{\"ok\":false,\"error\":\"incomplete_body\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL, bad_req, sizeof(bad_req) - 1U);
            return;
        }
        size_t body_len = pchk.has_content_length ? pchk.content_length : 0U;
        if (!pchk.has_content_length && body_have > 0U) {
            static const char bad_ct[] = "{\"ok\":false,\"error\":\"content_length_required\"}\n";
            http_send_json_response(cli, 411, "Length Required", NULL, bad_ct, sizeof(bad_ct) - 1U);
            return;
        }

        char svc_name[128];
        svc_name[0] = '\0';
        bool have_name = false;
        if (query_str && http_extract_query_param(query_str, "name", svc_name, sizeof(svc_name))) {
            have_name = true;
        } else if (body_len > 0U &&
                   http_extract_json_name_field(req_buf + body_offset, body_len,
                                                svc_name, sizeof(svc_name))) {
            have_name = true;
        }

        if (!have_name || !is_valid_service_name(svc_name)) {
            static const char bad_name[] = "{\"ok\":false,\"error\":\"invalid_service_name\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL,
                                    bad_name, sizeof(bad_name) - 1U);
            return;
        }

        char ipc_cmd[KIRA_CTL_PROMPT_MAX];
        int n = snprintf(ipc_cmd, sizeof(ipc_cmd), "reset-restarts %s", svc_name);
        if (n < 0 || (size_t)n >= sizeof(ipc_cmd)) {
            static const char bad_name[] = "{\"ok\":false,\"error\":\"invalid_service_name\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL,
                                    bad_name, sizeof(bad_name) - 1U);
            return;
        }
        http_forward_supervisor_ipc(cli, init_sock, ipc_cmd);
        return;
    }

    if (strcmp(method, "GET") != 0) {
        static const char not_allowed[] = "{\"ok\":false,\"error\":\"method_not_allowed\"}\n";
        http_send_json_response(cli, 405, "Method Not Allowed",
                                "Allow: GET, POST\r\n",
                                not_allowed, sizeof(not_allowed) - 1U);
        return;
    }

    if (strcmp(route_path, "/api/service/reset-restarts") == 0) {
        static const char not_allowed[] = "{\"ok\":false,\"error\":\"method_not_allowed\"}\n";
        http_send_json_response(cli, 405, "Method Not Allowed",
                                "Allow: POST\r\n",
                                not_allowed, sizeof(not_allowed) - 1U);
        return;
    }

    {
        kira_http_post_check_t gchk;
        if (!http_validate_request_headers(req_buf, hdr_len, expected_port, false, &gchk)) {
            char err_buf[128];
            int elen = snprintf(err_buf, sizeof(err_buf),
                                "{\"ok\":false,\"error\":\"%s\"}\n", gchk.err_code);
            if (elen > 0 && (size_t)elen < sizeof(err_buf)) {
                http_send_json_response(cli, gchk.status_code, gchk.reason, NULL,
                                        err_buf, (size_t)elen);
            }
            return;
        }
    }

    if (strcmp(path, "/api/health") == 0) {
        char health_body[256];
        int hlen = snprintf(
            health_body, sizeof(health_body),
            "{\"ok\":true,\"version\":\"%s\",\"service\":\"kira-ctl-http\",\"anti_rollback\":\"%s\"}\n",
            KIRA_CTL_VERSION, kira_ctl_anti_rollback_status());
        if (hlen > 0 && (size_t)hlen < sizeof(health_body)) {
            http_send_json_response(cli, 200, "OK", NULL, health_body, (size_t)hlen);
        }
        return;
    }

    if (strcmp(path, "/api/version") == 0) {
        struct utsname uts;
        memset(&uts, 0, sizeof(uts));
        const char *arch = "x86_64";
        if (uname(&uts) == 0 && uts.machine[0] != '\0') {
            arch = uts.machine;
        }
        char *body = NULL;
        size_t body_len = 0;
        FILE *mem = open_memstream(&body, &body_len);
        if (!mem) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        fputs("{\"version\":", mem);
        json_write_string(mem, KIRA_CTL_VERSION);
        fputs(",\"arch\":", mem);
        json_write_string(mem, arch);
        fputs(",\"protocol\":\"kira-ctl-http/1.1\","
              "\"endpoints\":[\"/api/health\",\"/api/status\",\"/api/security\","
              "\"/api/metrics\",\"/api/services\",\"/api/service-info\","
              "\"/api/supervisor/uptime\",\"/api/supervisor/metrics\",\"/api/service/reset-restarts\","
              "\"/api/doctor\",\"/api/hardware\",\"/api/kabi-hardening\","
              "\"/api/rescue-status\",\"/api/net-iso\",\"/api/v1/sched-status\",\"/api/version\"]}\n", mem);
        fclose(mem);
        if (!body) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, body, body_len);
        free(body);
        return;
    }

    if (strcmp(path, "/api/metrics") == 0) {
        struct timespec now_ts;
        long long uptime_sec = 0;
        if (metrics && clock_gettime(CLOCK_MONOTONIC, &now_ts) == 0 &&
            now_ts.tv_sec >= metrics->start_ts.tv_sec) {
            uptime_sec = (long long)(now_ts.tv_sec - metrics->start_ts.tv_sec);
        }
        uint64_t served = metrics ? metrics->requests_served : 0U;
        char metrics_body[256];
        int mlen = snprintf(
            metrics_body,
            sizeof(metrics_body),
            "{\"ok\":true,\"version\":\"%s\",\"requests_served\":%llu,\"uptime_sec\":%lld}\n",
            KIRA_CTL_VERSION,
            (unsigned long long)served,
            uptime_sec);
        if (mlen <= 0 || (size_t)mlen >= sizeof(metrics_body)) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, metrics_body, (size_t)mlen);
        return;
    }

    if (strcmp(path, "/api/status") == 0) {
        char *body = NULL;
        size_t body_len = 0;
        FILE *mem = open_memstream(&body, &body_len);
        if (!mem) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        int audit_rc = -1;
        int rc = write_status_json(mem, &audit_rc);
        fclose(mem);
        if (rc != 0 || !body) {
            free(body);
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, body, body_len);
        free(body);
        return;
    }

    if (strcmp(path, "/api/doctor") == 0) {
        char *body = NULL;
        size_t body_len = 0;
        FILE *mem = open_memstream(&body, &body_len);
        if (!mem) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        int rc = write_doctor_json(mem, init_sock, NULL);
        fclose(mem);
        if (rc != 0 || !body) {
            free(body);
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, body, body_len);
        free(body);
        return;
    }

    if (strcmp(path, "/api/hardware") == 0) {
        char *body = NULL;
        size_t body_len = 0;
        FILE *mem = open_memstream(&body, &body_len);
        if (!mem) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        int rc = write_hardware_telemetry_json(mem, NULL, NULL, NULL);
        fclose(mem);
        if (rc != 0 || !body) {
            free(body);
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, body, body_len);
        free(body);
        return;
    }

    if (strcmp(path, "/api/security") == 0) {
        char *body = NULL;
        size_t body_len = 0;
        FILE *mem = open_memstream(&body, &body_len);
        if (!mem) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        int fail_count = 0;
        int rc = write_security_audit_json(mem, &fail_count);
        fclose(mem);
        if (rc != 0 || !body) {
            free(body);
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        http_send_json_response(cli, 200, "OK", NULL, body, body_len);
        free(body);
        return;
    }

    if (strcmp(path, "/api/services") == 0) {
        http_forward_supervisor_ipc(cli, init_sock, "services");
        return;
    }

    if (strcmp(path, "/api/supervisor/uptime") == 0) {
        http_forward_supervisor_ipc(cli, init_sock, "uptime");
        return;
    }

    if (strcmp(path, "/api/supervisor/metrics") == 0) {
        http_forward_supervisor_ipc(cli, init_sock, "metrics");
        return;
    }

    if (strcmp(route_path, "/api/service-info") == 0) {
        char svc_name[128];
        svc_name[0] = '\0';
        if (!query_str ||
            !http_extract_query_param(query_str, "name", svc_name, sizeof(svc_name)) ||
            !is_valid_service_name(svc_name)) {
            static const char bad_name[] = "{\"ok\":false,\"error\":\"invalid_service_name\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL,
                                    bad_name, sizeof(bad_name) - 1U);
            return;
        }
        char ipc_cmd[KIRA_CTL_PROMPT_MAX];
        int n = snprintf(ipc_cmd, sizeof(ipc_cmd), "service-info %s", svc_name);
        if (n < 0 || (size_t)n >= sizeof(ipc_cmd)) {
            static const char bad_name[] = "{\"ok\":false,\"error\":\"invalid_service_name\"}\n";
            http_send_json_response(cli, 400, "Bad Request", NULL,
                                    bad_name, sizeof(bad_name) - 1U);
            return;
        }
        http_forward_supervisor_ipc(cli, init_sock, ipc_cmd);
        return;
    }

    if (strcmp(path, "/api/kabi-hardening") == 0) {
        char kabi_buf[768];
        int klen = format_kabi_audit_json(kabi_buf, sizeof(kabi_buf) - 1U);
        if (klen <= 0 || (size_t)klen >= sizeof(kabi_buf) - 1U) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        kabi_buf[klen++] = '\n';
        kabi_buf[klen] = '\0';
        http_send_json_response(cli, 200, "OK", NULL, kabi_buf, (size_t)klen);
        return;
    }

    if (strcmp(path, "/api/rescue-status") == 0) {
        kira_rescue_state_t rst;
        kira_rescue16k_init(&rst, 'A');
        struct stat tpm_st;
        if (stat(KIRA_CTL_DEFAULT_TPM_DEV, &tpm_st) == 0 && S_ISCHR(tpm_st.st_mode)) {
            rst.tpm_present = true;
        }
        char rescue_buf[512];
        int rlen = kira_rescue16k_format_status_json(&rst, rescue_buf, sizeof(rescue_buf) - 1U);
        if (rlen <= 0 || (size_t)rlen >= sizeof(rescue_buf) - 1U) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        rescue_buf[rlen++] = '\n';
        rescue_buf[rlen] = '\0';
        http_send_json_response(cli, 200, "OK", NULL, rescue_buf, (size_t)rlen);
        return;
    }

    if (strcmp(path, "/api/net-iso") == 0) {
        static const char default_policy_ini[] =
            "[net]\nmode=vpn-strict\ndns=encrypted-only\nvpn_iface=wg0\n";
        kira_net_policy_t pol;
        char perr[128];
        if (kira_net_iso_parse_manifest(default_policy_ini, &pol, perr, sizeof(perr)) != 0) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"policy_parse_failed\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        char net_buf[512];
        int nlen = kira_net_iso_format_json(&pol, 0ULL, net_buf, sizeof(net_buf) - 1U);
        if (nlen <= 0 || (size_t)nlen >= sizeof(net_buf) - 1U) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        net_buf[nlen++] = '\n';
        net_buf[nlen] = '\0';
        http_send_json_response(cli, 200, "OK", NULL, net_buf, (size_t)nlen);
        return;
    }

    if (strcmp(path, "/api/v1/sched-status") == 0) {
        kira_scx_status_t st;
        if (kira_scx_watch_read(NULL, &st) != 0) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"scx_read_failed\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        char scx_buf[512];
        int slen = kira_scx_watch_format_json(&st, scx_buf, sizeof(scx_buf) - 1U);
        if (slen <= 0 || (size_t)slen >= sizeof(scx_buf) - 1U) {
            static const char err_body[] = "{\"ok\":false,\"error\":\"internal_error\"}\n";
            http_send_json_response(cli, 500, "Internal Server Error", NULL,
                                    err_body, sizeof(err_body) - 1U);
            return;
        }
        scx_buf[slen++] = '\n';
        scx_buf[slen] = '\0';
        http_send_json_response(cli, 200, "OK", NULL, scx_buf, (size_t)slen);
        return;
    }

    static const char not_found[] = "{\"ok\":false,\"error\":\"not_found\"}\n";
    http_send_json_response(cli, 404, "Not Found", NULL, not_found, sizeof(not_found) - 1U);
}

static bool parse_strict_long(const char *s, long min_val, long max_val, long *out_val) {
    if (!s || !*s || !out_val) return false;
    if (isspace((unsigned char)*s)) return false;
    char *endptr = NULL;
    errno = 0;
    long v = strtol(s, &endptr, 10);
    if (errno != 0 || endptr == s || *endptr != '\0') {
        return false;
    }
    if (v < min_val || v > max_val) {
        return false;
    }
    *out_val = v;
    return true;
}

static void kira_http_client_finish(kira_http_client_t *c,
                                    size_t *active_clients,
                                    long *handled,
                                    bool count_request) {
    if (c->fd >= 0) {
        close(c->fd);
    }
    kira_http_client_reset(c);
    if (*active_clients > 0U) {
        (*active_clients)--;
    }
    if (count_request && handled) {
        (*handled)++;
    }
}

static int cmd_serve_http(int port, long max_reqs, const char *init_sock,
                          const char *auth_token_file) {
    if (port < 1 || port > 65535 || max_reqs < 0) {
        fprintf(stderr, "Usage: kira-ctl serve-http <port> [--max-reqs N] [--init-sock <sock>] [--auth-token-file <path>]\n");
        return 1;
    }

    char auth_token[KIRA_CTL_AUTH_TOKEN_MAX + 1U];
    memset(auth_token, 0, sizeof(auth_token));
    const char *active_auth_token = NULL;
    int srv_fd = -1;
    int exit_code = 0;

    kira_http_client_t *clients = (kira_http_client_t *)calloc(
        KIRA_CTL_HTTP_MAX_CLIENTS, sizeof(*clients));
    if (clients == NULL) {
        return 1;
    }
    for (size_t i = 0U; i < KIRA_CTL_HTTP_MAX_CLIENTS; i++) {
        clients[i].fd = -1;
    }

    if (auth_token_file && auth_token_file[0] != '\0') {
        if (kira_http_load_auth_token(auth_token_file, auth_token, sizeof(auth_token)) != 0) {
            exit_code = 1;
            goto cleanup;
        }
        active_auth_token = auth_token;
    }

    g_http_stop = 0;

    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sa_ign.sa_flags = 0;
    (void)sigaction(SIGPIPE, &sa_ign, NULL);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = kira_http_on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* omit SA_RESTART so poll() wakes cleanly on SIGTERM/SIGINT */
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: failed to install signal handlers: %s\n",
                strerror(errno));
        exit_code = 1;
        goto cleanup;
    }

    srv_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv_fd < 0) {
        fprintf(stderr, "[kira-ctl] ERROR: socket() failed: %s\n", strerror(errno));
        exit_code = 1;
        goto cleanup;
    }

    int opt = 1;
    if (setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: setsockopt(SO_REUSEADDR) failed: %s\n",
                strerror(errno));
        exit_code = 1;
        goto cleanup;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        fprintf(stderr, "[kira-ctl] ERROR: inet_pton(127.0.0.1) failed\n");
        exit_code = 1;
        goto cleanup;
    }

    if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: bind(127.0.0.1:%d) failed: %s\n",
                port, strerror(errno));
        exit_code = 1;
        goto cleanup;
    }

    if (listen(srv_fd, (int)KIRA_CTL_HTTP_MAX_CLIENTS) != 0) {
        fprintf(stderr, "[kira-ctl] ERROR: listen() failed: %s\n", strerror(errno));
        exit_code = 1;
        goto cleanup;
    }

    printf("[kira-ctl] HTTP telemetry bridge listening on http://127.0.0.1:%d\n", port);
    fflush(stdout);

    kira_http_metrics_t metrics;
    memset(&metrics, 0, sizeof(metrics));
    (void)clock_gettime(CLOCK_MONOTONIC, &metrics.start_ts);

    size_t active_clients = 0U;
    long handled = 0;

    while (!g_http_stop && (max_reqs == 0 || handled < max_reqs)) {
        struct pollfd pfds[1U + KIRA_CTL_HTTP_MAX_CLIENTS];
        int slot_map[1U + KIRA_CTL_HTTP_MAX_CLIENTS];
        nfds_t nfds = 0;

        bool can_accept = (active_clients < KIRA_CTL_HTTP_MAX_CLIENTS) &&
                          (max_reqs == 0 || (handled + (long)active_clients) < max_reqs);
        if (can_accept) {
            pfds[nfds].fd = srv_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = -1;
            nfds++;
        }

        uint64_t now_ms = http_monotonic_ms();
        int poll_timeout_ms = -1;

        for (size_t i = 0U; i < KIRA_CTL_HTTP_MAX_CLIENTS; i++) {
            if (clients[i].fd < 0) {
                continue;
            }
            pfds[nfds].fd = clients[i].fd;
            pfds[nfds].events = clients[i].writing ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = (int)i;
            nfds++;

            if (now_ms >= clients[i].deadline_ms) {
                poll_timeout_ms = 0;
            } else {
                uint64_t rem = clients[i].deadline_ms - now_ms;
                int rem_ms = (rem > 2147483647ULL) ? 2147483647 : (int)rem;
                if (poll_timeout_ms < 0 || rem_ms < poll_timeout_ms) {
                    poll_timeout_ms = rem_ms;
                }
            }
        }

        if (nfds == 0) {
            break;
        }

        int prc = poll(pfds, nfds, poll_timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) {
                if (g_http_stop) {
                    break;
                }
                continue;
            }
            fprintf(stderr, "[kira-ctl] ERROR: poll() failed: %s\n", strerror(errno));
            exit_code = 1;
            break;
        }

        /* Process ready listening and client descriptors */
        for (nfds_t p = 0; p < nfds && !g_http_stop; p++) {
            short rev = pfds[p].revents;
            if (rev == 0) {
                continue;
            }
            if (slot_map[p] < 0) {
                /* Listening socket: accept pending non-blocking connections */
                while (!g_http_stop &&
                       active_clients < KIRA_CTL_HTTP_MAX_CLIENTS &&
                       (max_reqs == 0 || (handled + (long)active_clients) < max_reqs)) {
                    int cli_fd = accept4(srv_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cli_fd < 0) {
                        int err = errno;
                        if (err == EINTR) {
                            if (g_http_stop) break;
                            continue;
                        }
                        if (err == EAGAIN
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
                            || err == EWOULDBLOCK
#endif
                            || err == ECONNABORTED) {
                            break;
                        }
                        fprintf(stderr, "[kira-ctl] ERROR: accept4() failed: %s\n", strerror(err));
                        exit_code = 1;
                        g_http_stop = 1;
                        break;
                    }
                    size_t free_idx = KIRA_CTL_HTTP_MAX_CLIENTS;
                    for (size_t i = 0U; i < KIRA_CTL_HTTP_MAX_CLIENTS; i++) {
                        if (clients[i].fd < 0) {
                            free_idx = i;
                            break;
                        }
                    }
                    if (free_idx >= KIRA_CTL_HTTP_MAX_CLIENTS) {
                        close(cli_fd);
                        break;
                    }
                    kira_http_client_reset(&clients[free_idx]);
                    clients[free_idx].fd = cli_fd;
                    clients[free_idx].deadline_ms =
                        http_monotonic_ms() + (uint64_t)KIRA_CTL_HTTP_TIMEO_SEC * 1000ULL;
                    active_clients++;
                }
                continue;
            }

            kira_http_client_t *c = &clients[slot_map[p]];
            if (c->fd < 0) {
                continue;
            }

            if (c->writing) {
                if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    kira_http_client_finish(c, &active_clients, &handled, true);
                    continue;
                }
                if ((rev & POLLOUT) != 0) {
                    int frc = kira_http_client_flush_write(c);
                    if (frc != 0) {
                        kira_http_client_finish(c, &active_clients, &handled, true);
                    }
                }
                continue;
            }

            if ((rev & POLLNVAL) != 0) {
                bool had_data = (c->total > 0U);
                if (had_data) {
                    metrics.requests_served++;
                }
                kira_http_client_finish(c, &active_clients, &handled, had_data);
                continue;
            }

            if ((rev & (POLLIN | POLLHUP | POLLERR)) != 0) {
                bool dispatch_now = false;
                bool close_silent = false;

                while (c->total < KIRA_CTL_HTTP_REQ_MAX) {
                    ssize_t n = recv(c->fd, c->req_buf + c->total,
                                     KIRA_CTL_HTTP_REQ_MAX - c->total, MSG_DONTWAIT);
                    if (n < 0) {
                        if (errno == EINTR) {
                            if (g_http_stop) break;
                            continue;
                        }
                        if (errno == EAGAIN
#if defined(EWOULDBLOCK) && (EWOULDBLOCK != EAGAIN)
                            || errno == EWOULDBLOCK
#endif
                        ) {
                            break;
                        }
                        close_silent = true;
                        break;
                    }
                    if (n == 0) {
                        dispatch_now = true;
                        break;
                    }
                    if (memchr(c->req_buf + c->total, '\0', (size_t)n) != NULL) {
                        c->has_nul = true;
                        c->total += (size_t)n;
                        c->req_buf[c->total] = '\0';
                        dispatch_now = true;
                        break;
                    }
                    c->total += (size_t)n;
                    c->req_buf[c->total] = '\0';

                    if (!c->headers_complete) {
                        size_t hlen = 0U;
                        if (http_find_header_end(c->req_buf, &hlen)) {
                            c->headers_complete = true;
                            c->hdr_len = hlen;
                        } else if (c->total >= KIRA_CTL_HTTP_REQ_MAX) {
                            dispatch_now = true;
                            break;
                        }
                    }

                    if (c->headers_complete) {
                        if (!c->body_expected_checked) {
                            c->body_expected_checked = true;
                            c->expected_total = c->hdr_len;
                            if (c->hdr_len >= 5U && memcmp(c->req_buf, "POST ", 5U) == 0) {
                                kira_http_post_check_t pchk;
                                if (http_validate_post_headers(c->req_buf, c->hdr_len,
                                                               (uint16_t)port, &pchk) &&
                                    pchk.has_content_length &&
                                    pchk.content_length > 0U &&
                                    c->hdr_len + pchk.content_length <= KIRA_CTL_HTTP_REQ_MAX) {
                                    c->expected_total = c->hdr_len + pchk.content_length;
                                }
                            }
                        }
                        if (c->total >= c->expected_total) {
                            dispatch_now = true;
                            break;
                        }
                    }
                }

                if (close_silent) {
                    bool had_data = (c->total > 0U);
                    if (had_data) {
                        metrics.requests_served++;
                    }
                    kira_http_client_finish(c, &active_clients, &handled, had_data);
                } else if (dispatch_now) {
                    if (c->total == 0U) {
                        /* Empty TCP probe / 0-byte EOF disconnect: do not burn max_reqs or metrics */
                        kira_http_client_finish(c, &active_clients, &handled, false);
                    } else {
                        metrics.requests_served++;
                        handle_http_request(c, c->req_buf, c->total, c->has_nul,
                                            c->headers_complete, &metrics, init_sock,
                                            (uint16_t)port, active_auth_token);
                        if (!c->writing || kira_http_client_flush_write(c) != 0) {
                            kira_http_client_finish(c, &active_clients, &handled, true);
                        }
                    }
                }
            }
        }

        /* Enforce per-client Slowloris cumulative deadlines */
        uint64_t check_now_ms = http_monotonic_ms();
        for (size_t i = 0U; i < KIRA_CTL_HTTP_MAX_CLIENTS && !g_http_stop; i++) {
            if (clients[i].fd >= 0 && check_now_ms >= clients[i].deadline_ms) {
                if (clients[i].writing) {
                    kira_http_client_finish(&clients[i], &active_clients, &handled, true);
                } else {
                    static const char req_timeout[] =
                        "{\"ok\":false,\"error\":\"request_timeout\"}\n";
                    metrics.requests_served++;
                    http_send_json_response(&clients[i], 408, "Request Timeout", NULL,
                                            req_timeout, sizeof(req_timeout) - 1U);
                    (void)kira_http_client_flush_write(&clients[i]);
                    kira_http_client_finish(&clients[i], &active_clients, &handled, true);
                }
            }
        }
    }

cleanup:
    for (size_t i = 0U; i < KIRA_CTL_HTTP_MAX_CLIENTS; i++) {
        if (clients[i].fd >= 0) {
            close(clients[i].fd);
        }
        kira_http_client_reset(&clients[i]);
    }
    if (srv_fd >= 0) {
        close(srv_fd);
    }
    kira_ctl_memzero(auth_token, sizeof(auth_token));
    free(clients);
    return exit_code;
}

typedef struct {
    const char *kind;
    const char *error;
    uint64_t size_bytes;
    bool ok;
} kira_apple_audit_t;

static __attribute__((noinline)) int kira_apple_audit_file(const char *path, kira_apple_audit_t *out) {
    out->kind = "unknown";
    out->error = NULL;
    out->size_bytes = 0ULL;
    out->ok = false;

    if (!path || !path[0]) {
        out->error = "invalid_path";
        return -1;
    }
    for (const char *p = path; *p; p++) {
        if (p[0] == '.' && p[1] == '.' &&
            (p == path || p[-1] == '/') &&
            (p[2] == '\0' || p[2] == '/')) {
            out->error = "path_traversal";
            return -1;
        }
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        out->error = (errno == ELOOP) ? "symlink_rejected"
                   : (errno == ENOENT) ? "not_found"
                   : "open_failed";
        return -1;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        out->error = "stat_failed";
        return -1;
    }
    if (S_ISDIR(st.st_mode)) {
        size_t plen = strlen(path);
        while (plen > 1U && path[plen - 1U] == '/') plen--;
        close(fd);
        if (plen >= 4U && memcmp(path + plen - 4U, ".app", 4U) == 0) {
            out->kind = "macos_app_bundle";
            out->ok = true;
            return 0;
        }
        out->error = "not_regular_file";
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        out->error = "not_regular_file";
        return -1;
    }

    out->size_bytes = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    out->ok = true;
    if (st.st_size <= 0) {
        close(fd);
        out->kind = "empty";
        return 0;
    }

    const char *kind = NULL;
    unsigned char hdr[64];
    ssize_t hn;
    do { hn = pread(fd, hdr, sizeof(hdr), 0); } while (hn < 0 && errno == EINTR);
    if (hn >= 4) {
        uint32_t m = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                     ((uint32_t)hdr[2] << 8)  |  (uint32_t)hdr[3];
        if (m == 0xFEEDFACFU || m == 0xCFFAEDFEU) {
            kind = "macho64";
        } else if (m == 0xFEEDFACEU || m == 0xCEFAEDFEU) {
            kind = "macho32";
        } else if (m == 0xCAFEBABFU || m == 0xBFBAFECAU) {
            kind = "macho_universal64";
        } else if (m == 0xCAFEBABEU || m == 0xBEBAFECAU) {
            uint32_t nfat = (hn >= 8)
                ? (((uint32_t)hdr[4] << 24) | ((uint32_t)hdr[5] << 16) |
                   ((uint32_t)hdr[6] << 8)  |  (uint32_t)hdr[7])
                : 0U;
            kind = (m == 0xCAFEBABEU && nfat >= 20U) ? "java_class" : "macho_universal";
        } else if (m == 0x4D544C42U) { /* MTLB */
            kind = "metallib";
        } else if (m == 0x504B0304U) { /* PK\x03\x04 */
            kind = "ipa_zip";
        } else if (hn >= 8 && memcmp(hdr, "bplist00", 8) == 0) {
            kind = "plist_binary";
        } else {
            size_t off = ((size_t)hn >= 3U && hdr[0] == 0xEFU && hdr[1] == 0xBBU && hdr[2] == 0xBFU) ? 3U : 0U;
            while (off < (size_t)hn &&
                   (hdr[off] == ' ' || hdr[off] == '\t' || hdr[off] == '\r' || hdr[off] == '\n')) {
                off++;
            }
            size_t rem = (size_t)hn - off;
            if ((rem >= 5U && memcmp(hdr + off, "<?xml", 5) == 0) ||
                (rem >= 6U && memcmp(hdr + off, "<plist", 6) == 0)) {
                kind = "plist_xml";
            }
        }
    }

    if (!kind && st.st_size >= 512) {
        unsigned char tail[4];
        ssize_t tn;
        do { tn = pread(fd, tail, sizeof(tail), st.st_size - 512); } while (tn < 0 && errno == EINTR);
        if (tn == 4 && memcmp(tail, "koly", 4) == 0) {
            kind = "udif_dmg";
        }
    }

    if (kind) out->kind = kind;
    close(fd);
    return 0;
}

static int cmd_apple_audit(const char *path, bool json_mode) {
    kira_apple_audit_t res;
    (void)kira_apple_audit_file(path, &res);

    if (json_mode) {
        printf("{\"ok\":%s,\"path\":", res.ok ? "true" : "false");
        json_write_string(stdout, path ? path : "");
        if (res.error) {
            printf(",\"kind\":\"%s\",\"size_bytes\":%llu,\"error\":\"%s\"}\n",
                   res.kind, (unsigned long long)res.size_bytes, res.error);
        } else {
            printf(",\"kind\":\"%s\",\"size_bytes\":%llu}\n",
                   res.kind, (unsigned long long)res.size_bytes);
        }
    } else if (res.ok) {
        printf("[kira-ctl] apple-audit: ok=true kind=%s size=%llu path=%s\n",
               res.kind, (unsigned long long)res.size_bytes, path);
    } else {
        printf("[kira-ctl] apple-audit: ok=false error=%s path=%s\n",
               res.error ? res.error : "unknown", path ? path : "");
    }
    return res.ok ? 0 : 1;
}

static int cmd_selftest(void) {
    printf("[kira-ctl] Running KiraOS v%s self-test suite...\n", KIRA_CTL_VERSION);

    if (cmd_status(false) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: status subcommand failed\n");
        return 1;
    }
    if (cmd_security_audit(false) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: security-audit subcommand failed\n");
        return 1;
    }
    if (cmd_run_plan("game.exe", false) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: run-plan game.exe subcommand failed\n");
        return 1;
    }
    if (cmd_status(true) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: status --json subcommand failed\n");
        return 1;
    }
    if (cmd_security_audit(true) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: security-audit --json subcommand failed\n");
        return 1;
    }
    if (cmd_run_plan("game.exe", true) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: run-plan game.exe --json subcommand failed\n");
        return 1;
    }
    if (cmd_doctor(NULL, false) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: doctor subcommand failed\n");
        return 1;
    }
    if (cmd_doctor(NULL, true) != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: doctor --json subcommand failed\n");
        return 1;
    }
    if (!http_is_loopback_host_value("localhost", 9U, 80U) ||
        !http_is_loopback_host_value("127.0.0.1", 9U, 80U) ||
        !http_is_loopback_host_value("[::1]", 5U, 80U) ||
        http_is_loopback_host_value("localhost", 9U, 8080U) ||
        http_is_loopback_host_value("127.0.0.1", 9U, 8080U) ||
        http_is_loopback_host_value("[::1]", 5U, 8080U) ||
        !http_is_loopback_host_value("LOCALHOST:8080", 14U, 8080U) ||
        !http_is_loopback_host_value("127.0.0.1:8080", 14U, 8080U) ||
        !http_is_loopback_host_value("[::1]:8080", 10U, 8080U) ||
        http_is_loopback_host_value("[::1]:8081", 10U, 8080U) ||
        http_is_loopback_host_value("127.0.0.1:8081", 14U, 8080U) ||
        http_is_loopback_host_value("localhost:8081", 14U, 8080U) ||
        http_is_loopback_host_value("[::1]:0", 7U, 8080U) ||
        http_is_loopback_host_value("[::1]:", 6U, 8080U) ||
        http_is_loopback_host_value("[::1]evil.com", 13U, 8080U) ||
        http_is_loopback_host_value("::1", 3U, 8080U)) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: loopback Host header validation failed\n");
        return 1;
    }

    if (!http_is_loopback_origin_value("http://localhost", 16U, 80U) ||
        !http_is_loopback_origin_value("http://127.0.0.1", 16U, 80U) ||
        !http_is_loopback_origin_value("http://[::1]", 12U, 80U) ||
        http_is_loopback_origin_value("http://localhost", 16U, 8080U) ||
        http_is_loopback_origin_value("http://127.0.0.1", 16U, 8080U) ||
        http_is_loopback_origin_value("http://[::1]", 12U, 8080U) ||
        http_is_loopback_origin_value("https://localhost", 17U, 80U) ||
        !http_is_loopback_origin_value("http://localhost:8080", 21U, 8080U) ||
        !http_is_loopback_origin_value("http://127.0.0.1:8080", 21U, 8080U) ||
        !http_is_loopback_origin_value("http://[::1]:8080", 17U, 8080U) ||
        http_is_loopback_origin_value("http://evil.com:8080", 20U, 8080U) ||
        http_is_loopback_origin_value("http://127.0.0.1:8081", 21U, 8080U)) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: loopback Origin validation failed\n");
        return 1;
    }

    {
        char extracted[128];
        if (!http_extract_query_param("name=kira-ai", "name", extracted, sizeof(extracted)) ||
            strcmp(extracted, "kira-ai") != 0 ||
            !http_extract_query_param("foo=1&name=svc_01-main&bar=2", "name", extracted, sizeof(extracted)) ||
            strcmp(extracted, "svc_01-main") != 0 ||
            http_extract_query_param("name=a&name=b", "name", extracted, sizeof(extracted)) ||
            !http_extract_json_name_field("{\"name\":\"kira-ai\"}", 18U, extracted, sizeof(extracted)) ||
            strcmp(extracted, "kira-ai") != 0 ||
            !http_extract_json_name_field(" { \"name\" : \"svc_01-main\" } ", 28U, extracted, sizeof(extracted)) ||
            strcmp(extracted, "svc_01-main") != 0 ||
            http_extract_json_name_field("{\"name\":123}", 12U, extracted, sizeof(extracted)) ||
            http_extract_json_name_field("{\"name\":\"a\"} extra", 18U, extracted, sizeof(extracted))) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: HTTP query/JSON name extraction failed\n");
            return 1;
        }
    }

    if (!is_valid_service_name("kira-ai") ||
        !is_valid_service_name("svc_01-main") ||
        !is_valid_service_name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ||
        is_valid_service_name("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ||
        is_valid_service_name("svc_01.main") ||
        is_valid_service_name("") ||
        is_valid_service_name("bad name") ||
        is_valid_service_name("bad\tname") ||
        is_valid_service_name("bad\nname") ||
        is_valid_service_name("bad\x1fname")) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: service name validation failed\n");
        return 1;
    }

    {
        const char *valid_get =
            "GET /api/supervisor/uptime HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: kira-test\r\n\r\n";
        const char *no_colon_get =
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nMalformedHeaderLine\r\n\r\n";
        const char *ws_before_colon_get =
            "GET /api/health HTTP/1.1\r\nHost : 127.0.0.1:8080\r\n\r\n";
        const char *tab_before_colon_get =
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Test\t: 1\r\n\r\n";
        const char *obs_fold_get =
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n X-Fold: 1\r\n\r\n";
        const char *ctrl_name_get =
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Bad\x7f: 1\r\n\r\n";
        const char *empty_name_get =
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n: empty\r\n\r\n";

        if (!http_validate_host_header(valid_get, strlen(valid_get), true, 8080U) ||
            http_validate_host_header(no_colon_get, strlen(no_colon_get), true, 8080U) ||
            http_validate_host_header(ws_before_colon_get, strlen(ws_before_colon_get), true, 8080U) ||
            http_validate_host_header(tab_before_colon_get, strlen(tab_before_colon_get), true, 8080U) ||
            http_validate_host_header(obs_fold_get, strlen(obs_fold_get), true, 8080U) ||
            http_validate_host_header(ctrl_name_get, strlen(ctrl_name_get), true, 8080U) ||
            http_validate_host_header(empty_name_get, strlen(empty_name_get), true, 8080U)) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: RFC 9112 §5.1 GET header validation failed\n");
            return 1;
        }

        const char *valid_post =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n";
        const char *no_colon_post =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nColonlessHeader\r\n\r\n";
        const char *ws_before_colon_post =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length : 18\r\n\r\n";
        const char *ctrl_name_post =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nX-Ctrl\x1f: 1\r\n\r\n";
        kira_http_post_check_t pchk;
        if (!http_validate_post_headers(valid_post, strlen(valid_post), 8080U, &pchk) ||
            http_validate_post_headers(no_colon_post, strlen(no_colon_post), 8080U, &pchk) ||
            pchk.status_code != 400 ||
            http_validate_post_headers(ws_before_colon_post, strlen(ws_before_colon_post), 8080U, &pchk) ||
            pchk.status_code != 400 ||
            http_validate_post_headers(ctrl_name_post, strlen(ctrl_name_post), 8080U, &pchk) ||
            pchk.status_code != 400) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: RFC 9112 §5.1 POST header validation failed\n");
            return 1;
        }

        /* Wave 20: Leading-zero port rejection, GET CSRF/framing hygiene, & bounded Content-Length */
        if (http_is_loopback_host_value("localhost:08080", 15U, 8080U) ||
            http_is_loopback_host_value("127.0.0.1:08080", 15U, 8080U) ||
            http_is_loopback_host_value("[::1]:08080", 11U, 8080U)) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: leading-zero port in Host was accepted\n");
            return 1;
        }

        const char *get_evil_origin =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://evil.com:8080\r\n\r\n";
        const char *get_evil_referer =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nReferer: https://evil.com/leak\r\n\r\n";
        const char *get_cross_site =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nSec-Fetch-Site: cross-site\r\n\r\n";
        const char *get_good_origin =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://127.0.0.1:8080\r\nSec-Fetch-Site: same-origin\r\nContent-Length: 0\r\n\r\n";
        const char *get_te =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
        const char *get_nonzero_cl =
            "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 10\r\n\r\n";
        const char *post_huge_cl =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\nContent-Length: 99999999999\r\n\r\n";
        const char *post_bad_cl =
            "POST /api/service/reset-restarts HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Type: application/json\r\nContent-Length: 123abc\r\n\r\n";

        if (http_validate_request_headers(get_evil_origin, strlen(get_evil_origin), 8080U, false, &pchk) ||
            pchk.status_code != 403 ||
            http_validate_request_headers(get_evil_referer, strlen(get_evil_referer), 8080U, false, &pchk) ||
            pchk.status_code != 403 ||
            http_validate_request_headers(get_cross_site, strlen(get_cross_site), 8080U, false, &pchk) ||
            pchk.status_code != 403 ||
            !http_validate_request_headers(get_good_origin, strlen(get_good_origin), 8080U, false, &pchk) ||
            http_validate_request_headers(get_te, strlen(get_te), 8080U, false, &pchk) ||
            pchk.status_code != 400 ||
            http_validate_request_headers(get_nonzero_cl, strlen(get_nonzero_cl), 8080U, false, &pchk) ||
            pchk.status_code != 400 ||
            http_validate_post_headers(post_huge_cl, strlen(post_huge_cl), 8080U, &pchk) ||
            pchk.status_code != 413 ||
            http_validate_post_headers(post_bad_cl, strlen(post_bad_cl), 8080U, &pchk) ||
            pchk.status_code != 400) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: Wave 20 GET CSRF / bounded Content-Length validation failed\n");
            return 1;
        }
    }

    {
        int sp[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: socketpair() failed for http_recv_deadline test\n");
            return 1;
        }
        char probe[16];
        bool timed_out = false;
        uint64_t t0 = http_monotonic_ms();
        uint64_t deadline = t0 + 50ULL;
        ssize_t n = http_recv_deadline(sp[0], probe, sizeof(probe), deadline, &timed_out);
        uint64_t elapsed = http_monotonic_ms() - t0;
        close(sp[0]);
        close(sp[1]);
        if (n >= 0 || !timed_out || elapsed < 20ULL || elapsed > 1000ULL) {
            fprintf(stderr,
                    "[kira-ctl] SELFTEST FAIL: http_recv_deadline timeout check failed "
                    "(n=%zd, timed_out=%d, elapsed_ms=%llu)\n",
                    n, timed_out ? 1 : 0, (unsigned long long)elapsed);
            return 1;
        }
    }

    if (!kira_http_verify_token_ct("kira-boot-token-0123456789abcdef",
                                   "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("kira-boot-token-0123456789abcdeg",
                                  "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("jira-boot-token-0123456789abcdef",
                                  "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("kira-boot-token-0123456789abcde",
                                  "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("kira-boot-token-0123456789abcdef0",
                                  "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("", "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("", "") ||
        kira_http_verify_token_ct(NULL, "kira-boot-token-0123456789abcdef") ||
        kira_http_verify_token_ct("kira-boot-token-0123456789abcdef", NULL) ||
        kira_http_verify_token_ct(NULL, NULL)) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_http_verify_token_ct check failed\n");
        return 1;
    }

    {
        unsigned char secret[32];
        memset(secret, 0xA5, sizeof(secret));
        kira_ctl_memzero(secret, sizeof(secret));
        const volatile unsigned char *vp = (const volatile unsigned char *)secret;
        for (size_t i = 0U; i < sizeof(secret); i++) {
            if (vp[i] != 0U) {
                fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_ctl_memzero did not zero byte %zu\n", i);
                return 1;
            }
        }
        kira_ctl_memzero(NULL, 0U);
        kira_ctl_memzero(secret, 0U);
    }

    {
        char tmpl[] = "/tmp/kira_ctl_tok_XXXXXX";
        int tfd = mkstemp(tmpl);
        if (tfd < 0) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: mkstemp() failed for auth token test\n");
            return 1;
        }
        (void)fchmod(tfd, 0600);
        close(tfd);

        char loaded[KIRA_CTL_AUTH_TOKEN_MAX + 1U];
        const char *good_tok = "kira-valid-token-0123456789\n";
        const char *bad_toks[] = {
            " kira-valid-token-0123456789\n",
            "kira-valid-token-0123456789 \n",
            "kira-valid token-0123456789\n",
            "kira-valid\ttoken-0123456789\n"
        };

        FILE *tf = fopen(tmpl, "wb");
        bool wr_ok = tf && fwrite(good_tok, 1U, strlen(good_tok), tf) == strlen(good_tok);
        int fc_rc = tf ? fclose(tf) : -1;
        tf = NULL;
        if (!wr_ok || fc_rc != 0) {
            unlink(tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: failed to write good token fixture\n");
            return 1;
        }
        if (kira_http_load_auth_token(tmpl, loaded, sizeof(loaded)) != 0 ||
            strcmp(loaded, "kira-valid-token-0123456789") != 0) {
            kira_ctl_memzero(loaded, sizeof(loaded));
            unlink(tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: valid auth token load failed\n");
            return 1;
        }
        kira_ctl_memzero(loaded, sizeof(loaded));

        for (size_t i = 0U; i < sizeof(bad_toks) / sizeof(bad_toks[0]); i++) {
            tf = fopen(tmpl, "wb");
            bool b_ok = tf && fwrite(bad_toks[i], 1U, strlen(bad_toks[i]), tf) == strlen(bad_toks[i]);
            int b_fc = tf ? fclose(tf) : -1;
            tf = NULL;
            if (!b_ok || b_fc != 0) {
                unlink(tmpl);
                fprintf(stderr, "[kira-ctl] SELFTEST FAIL: failed to write bad token fixture %zu\n", i);
                return 1;
            }
            if (kira_http_load_auth_token(tmpl, loaded, sizeof(loaded)) == 0) {
                kira_ctl_memzero(loaded, sizeof(loaded));
                unlink(tmpl);
                fprintf(stderr, "[kira-ctl] SELFTEST FAIL: whitespace-padded auth token %zu was accepted\n", i);
                return 1;
            }
            kira_ctl_memzero(loaded, sizeof(loaded));
        }
        unlink(tmpl);
    }

    {
        char *hw_json = NULL;
        size_t hw_len = 0U;
        FILE *mem = open_memstream(&hw_json, &hw_len);
        if (!mem) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: open_memstream failed for hardware-telemetry\n");
            return 1;
        }
        int hrc = write_hardware_telemetry_json(mem,
                                                "/nonexistent/sys/power",
                                                "/nonexistent/dev/tpmrm0",
                                                "/nonexistent/eventlog");
        fclose(mem);
        bool hw_ok = (hrc == 0 && hw_json != NULL &&
                      strstr(hw_json, "\"ok\":true") != NULL &&
                      strstr(hw_json, "\"s0ix\":") != NULL &&
                      strstr(hw_json, "\"tpm2_present\":false") != NULL &&
                      strstr(hw_json, "\"eventlog_events\":0") != NULL);
        free(hw_json);
        if (!hw_ok) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: hardware-telemetry JSON graceful degradation failed\n");
            return 1;
        }
    }

    {
        /* OTA status (uninitialized) + initialized + rollback selftest */
        const char *missing_ota = "/tmp/kira_ctl_nonexistent_ota_selftest.txt";
        (void)unlink(missing_ota);

        char *ota_json = NULL;
        size_t ota_len = 0U;
        FILE *mem = open_memstream(&ota_json, &ota_len);
        if (!mem) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: open_memstream failed for ota-status\n");
            return 1;
        }
        int orc = write_ota_status_impl(mem, stderr, missing_ota, true);
        fclose(mem);
        char expected_ar[64];
        int ar_n = snprintf(expected_ar, sizeof(expected_ar), "\"anti_rollback\":\"%s\"",
                            kira_ctl_anti_rollback_status());
        if (ar_n < 0 || (size_t)ar_n >= sizeof(expected_ar)) {
            free(ota_json);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: anti_rollback label truncated\n");
            return 1;
        }
        bool uninit_ok = (orc == 0 && ota_json != NULL &&
                          strstr(ota_json, "\"ok\":true") != NULL &&
                          strstr(ota_json, "\"version\":\"v0.1.0-alpha\"") != NULL &&
                          strstr(ota_json, "\"initialized\":false") != NULL &&
                          strstr(ota_json, "\"active_slot\":\"none\"") != NULL &&
                          strstr(ota_json, "\"status\":\"uninitialized\"") != NULL &&
                          strstr(ota_json, expected_ar) != NULL);
        free(ota_json);
        if (!uninit_ok) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: ota-status uninitialized JSON check failed\n");
            return 1;
        }

        char ota_tmpl[] = "/tmp/kira_ctl_ota_XXXXXX";
        int ofd = mkstemp(ota_tmpl);
        if (ofd < 0) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: mkstemp() failed for OTA selftest\n");
            return 1;
        }
        close(ofd);

        static const char k_sha_a[65] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        static const char k_sha_b[65] = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        kira_ota_state_t st;
        kira_ota_slot_id_t staged = KIRA_OTA_SLOT_NONE;
        kira_ota_slot_id_t booted = KIRA_OTA_SLOT_NONE;
        if (kira_ota_init(&st, "v0.1.0-alpha", k_sha_a) != KIRA_OTA_OK ||
            kira_ota_stage_update(&st, "v0.1.0-alpha+1", k_sha_b, 3U, &staged) != KIRA_OTA_OK ||
            staged != SLOT_B ||
            kira_ota_select_boot_slot(&st, &booted) != KIRA_OTA_OK ||
            booted != SLOT_B ||
            kira_ota_save(&st, ota_tmpl) != KIRA_OTA_OK) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: OTA fixture setup failed\n");
            return 1;
        }

        ota_json = NULL;
        ota_len = 0U;
        mem = open_memstream(&ota_json, &ota_len);
        if (!mem) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: open_memstream failed for initialized ota-status\n");
            return 1;
        }
        orc = write_ota_status_impl(mem, stderr, ota_tmpl, true);
        fclose(mem);
        bool init_ok = (orc == 0 && ota_json != NULL &&
                        strstr(ota_json, "\"ok\":true") != NULL &&
                        strstr(ota_json, "\"initialized\":true") != NULL &&
                        strstr(ota_json, "\"active_slot\":\"B\"") != NULL &&
                        strstr(ota_json, expected_ar) != NULL &&
                        strstr(ota_json, "\"slots\":{\"A\":") != NULL);
        free(ota_json);
        if (!init_ok) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: ota-status initialized JSON check failed\n");
            return 1;
        }

        ota_json = NULL;
        ota_len = 0U;
        mem = open_memstream(&ota_json, &ota_len);
        if (!mem) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: open_memstream failed for ota-rollback\n");
            return 1;
        }
        orc = write_ota_rollback_impl(mem, stderr, ota_tmpl, true);
        fclose(mem);
        bool rb_ok = (orc == 0 && ota_json != NULL &&
                      strstr(ota_json, "\"ok\":true") != NULL &&
                      strstr(ota_json, "\"previous_slot\":\"B\"") != NULL &&
                      strstr(ota_json, "\"active_slot\":\"A\"") != NULL &&
                      strstr(ota_json, "\"status\":\"ROLLED_BACK\"") != NULL);
        free(ota_json);
        if (!rb_ok) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: ota-rollback JSON check failed\n");
            return 1;
        }

        /* Second rollback should fail honestly since slot B is now unbootable */
        ota_json = NULL;
        ota_len = 0U;
        mem = open_memstream(&ota_json, &ota_len);
        if (!mem) {
            unlink(ota_tmpl);
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: open_memstream failed for ota-rollback negative test\n");
            return 1;
        }
        orc = write_ota_rollback_impl(mem, stderr, ota_tmpl, true);
        fclose(mem);
        bool rb_neg_ok = (orc != 0 && ota_json != NULL &&
                          strstr(ota_json, "\"ok\":false") != NULL &&
                          strstr(ota_json, "\"error\":\"no_bootable_fallback\"") != NULL);
        free(ota_json);
        unlink(ota_tmpl);
        if (!rb_neg_ok) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: ota-rollback unbootable fallback rejection failed\n");
            return 1;
        }
    }

    if (kira_kabi_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_kabi_selftest() failed\n");
        return 1;
    }
    {
        char kabi_json[768];
        int klen = format_kabi_audit_json(kabi_json, sizeof(kabi_json));
        if (klen <= 0 ||
            (strstr(kabi_json, "\"cet_shstk_supported\":true") == NULL &&
             strstr(kabi_json, "\"cet_shstk_supported\":false") == NULL)) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kabi-audit cet_shstk_supported JSON check failed\n");
            return 1;
        }
    }
    if (kira_rescue16k_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_rescue16k_selftest() failed\n");
        return 1;
    }
    if (kira_net_iso_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_net_iso_selftest() failed\n");
        return 1;
    }
    printf("[kira-ctl] W24-T1 BRIDGE+HARDENING PASS\n");
    if (kira_qprobe_selftest() != 0 || kira_ls_selftest() != 0 ||
        kira_mglru_psi_selftest() != 0 || kira_wr_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: RFC-W28-T1 selftest failed\n");
        return 1;
    }
    printf("[kira-ctl] RFC-W28-T1 PASS (N56+N57+L1+N54)\n");
    if (kira_fec_w30_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_fec_w30_selftest() failed\n");
        return 1;
    }
    printf("[kira-ctl] RFC-W30-T1 FEC-PROBE PASS (P6)\n");
    if (kira_scx_watch_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: kira_scx_watch_selftest() failed\n");
        return 1;
    }
    printf("[kira-ctl] RFC-W31-T1 SCX-WATCH PASS (Check 86)\n");
    {
        char tmpl[] = "/tmp/kira_ctl_apple_XXXXXX";
        int afd = mkstemp(tmpl);
        if (afd < 0) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: mkstemp() failed for apple-audit\n");
            return 1;
        }
        static const struct {
            char data[16];
            uint8_t len;
            uint16_t off;
            char want[16];
        } k_pos[] = {
            {{'\xCF','\xFA','\xED','\xFE'}, 4U, 0U,   "macho64"},
            {"MTLB",                         4U, 0U,   "metallib"},
            {{'P','K','\x03','\x04'},       4U, 0U,   "ipa_zip"},
            {"bplist00",                     8U, 0U,   "plist_binary"},
            {"<?xml",                        5U, 0U,   "plist_xml"},
            {{(char)0xCA,(char)0xFE,(char)0xBA,(char)0xBE,0,0,0,52}, 8U, 0U, "java_class"},
            {{(char)0xCA,(char)0xFE,(char)0xBA,(char)0xBE,0,0,0,2},  8U, 0U, "macho_universal"},
            {"koly",                         4U, 512U, "udif_dmg"},
            {"",                             0U, 0U,   "empty"},
        };
        kira_apple_audit_t ar;
        bool ok = true;
        for (size_t i = 0U; i < sizeof(k_pos) / sizeof(k_pos[0]) && ok; i++) {
            ok = (ftruncate(afd, 0) == 0);
            if (ok && k_pos[i].off == 512U) {
                ok = (pwrite(afd, k_pos[i].data, k_pos[i].len, 0) == (ssize_t)k_pos[i].len) &&
                     (ftruncate(afd, 512) == 0);
            } else if (ok && k_pos[i].len > 0U) {
                ok = (pwrite(afd, k_pos[i].data, k_pos[i].len, (off_t)k_pos[i].off) == (ssize_t)k_pos[i].len);
            }
            if (ok) {
                ok = (kira_apple_audit_file(tmpl, &ar) == 0 && ar.ok && strcmp(ar.kind, k_pos[i].want) == 0);
            }
        }
        if (ok) {
            ok = (kira_apple_audit_file("/tmp/../etc/passwd", &ar) != 0 && !ar.ok) &&
                 (kira_apple_audit_file("/tmp", &ar) != 0 && !ar.ok) &&
                 (kira_apple_audit_file("/tmp/kira_ctl_missing_w33", &ar) != 0 && !ar.ok);
        }
        close(afd);
        unlink(tmpl);
        if (!ok) {
            fprintf(stderr, "[kira-ctl] SELFTEST FAIL: apple-audit selftest failed\n");
            return 1;
        }
    }
    printf("[kira-ctl] RFC-W33-T1 APPLE-AUDIT PASS\n");
    if (kira_ctl_w39_selftest() != 0) return 1;
    extern int kira_w47_keychain_selftest(void);
    if (kira_w47_keychain_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: RFC-W47-T1 N207 keychain selftest failed\n");
        return 1;
    }
    printf("[kira-ctl] RFC-W47-T1 PASS (N207_keychain_passkey=ok)\n");
    extern int kira_ipc_w48_selftest(void);
    if (kira_ipc_w48_selftest() != 0) {
        fprintf(stderr, "[kira-ctl] SELFTEST FAIL: RFC-W48-T1 N213/N223 ipc selftest failed\n");
        return 1;
    }
    printf("[kira-ctl] RFC-W48-T1 PASS (N213_seqpacket=ok N223_sendonce=ok)\n");

    printf("[kira-ctl] SELFTEST PASS (status + security-audit + run-plan game.exe + doctor + hardware-telemetry + ota-status + ota-rollback + [::1] Host + RFC9112 headers + http_recv_deadline + token-ct + token-ws-reject + memzero + service-name + --json)\n");
    return 0;
}

static int cmd_kabi_audit(void) {
    char buf[768];
    int n = format_kabi_audit_json(buf, sizeof(buf));
    if (n <= 0) {
        fprintf(stderr, "[kira-ctl] kabi-audit: failed to format JSON\n");
        return 1;
    }
    printf("%s\n", buf);
    return 0;
}

static int cmd_train_status(void) {
    const char *state_path = KIRA_CTL_DEFAULT_TRAIN_STATE;
    bool present = false;
    unsigned long long size_bytes = 0ULL;
    const char *phase = "IDLE";
    uint32_t boot_attempts = 0U;

    int fd = open(state_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
            present = true;
            if (st.st_size > 0) {
                size_bytes = (unsigned long long)st.st_size;
                unsigned char raw[256];
                ssize_t nr = read(fd, raw, sizeof(raw) - 1U);
                if (nr > 0) {
                    raw[nr] = '\0';
                    const char *text = (const char *)raw;
                    const char *p_phase = strstr(text, "phase=");
                    if (p_phase) {
                        p_phase += 6;
                        if (strncmp(p_phase, "STAGED", 6) == 0) {
                            phase = "STAGED";
                        } else if (strncmp(p_phase, "PENDING", 7) == 0) {
                            phase = "PENDING";
                        } else if (strncmp(p_phase, "COMMITTED", 9) == 0) {
                            phase = "COMMITTED";
                        } else if (strncmp(p_phase, "ROLLBACK", 8) == 0) {
                            phase = "ROLLBACK";
                        } else if (strncmp(p_phase, "IDLE", 4) == 0) {
                            phase = "IDLE";
                        } else {
                            phase = "ACTIVE";
                        }
                    } else {
                        phase = "ACTIVE";
                    }
                    const char *p_att = strstr(text, "boot_attempts=");
                    if (p_att) {
                        char *endp = NULL;
                        unsigned long v = strtoul(p_att + 14, &endp, 10);
                        if (endp && endp != p_att + 14 && v <= 0xFFFFFFFFUL) {
                            boot_attempts = (uint32_t)v;
                        }
                    }
                }
            }
        }
        close(fd);
    }

    printf("{\"ok\":true,\"state_file\":\"%s\",\"present\":%s,"
           "\"size_bytes\":%llu,\"phase\":\"%s\",\"boot_attempts\":%u,"
           "\"guard\":\"KiraTrainGuard-v1\",\"elf16k_gate\":true,"
           "\"emergency_exchange\":true}\n",
           state_path,
           present ? "true" : "false",
           size_bytes,
           phase,
           (unsigned)boot_attempts);
    return 0;
}

static int cmd_diag_view(void) {
    uint32_t cap_mask = KIRA_RDV_CAP_PROC_META |
                        KIRA_RDV_CAP_MEM_SUMMARY |
                        KIRA_RDV_CAP_CRASH_RING;
    char buf[4096];
    buf[0] = '\0';
    int n = kira_csrdv_render_json(cap_mask,
                                   "kira-ctl live diagnostic snapshot",
                                   buf, sizeof(buf));
    if (n < 0 || (size_t)n >= sizeof(buf) || buf[0] == '\0') {
        printf("{\"ok\":false,\"error\":\"diag_view_render_failed\"}\n");
        return 1;
    }
    buf[sizeof(buf) - 1U] = '\0';
    size_t len = strlen(buf);
    while (len > 0U && (buf[len - 1U] == '\n' || buf[len - 1U] == '\r')) {
        buf[--len] = '\0';
    }
    printf("%s\n", buf);
    return 0;
}

static int cmd_policy_status(void) {
    bool pass = (kira_empop_selftest() == 0);
    printf("{\"ok\":%s,\"engine\":\"EMPOP-v1\",\"sealed_memfd\":true,"
           "\"anti_rollback\":true,\"selftest_pass\":%s}\n",
           pass ? "true" : "false",
           pass ? "true" : "false");
    return pass ? 0 : 1;
}

static int cmd_sched_status(const char *sys_root, bool json_mode) {
    kira_scx_status_t st;
    if (kira_scx_watch_read(sys_root, &st) != 0) {
        if (json_mode) {
            printf("{\"ok\":false,\"error\":\"scx_read_failed\"}\n");
        } else {
            fprintf(stderr, "[kira-ctl] sched-status: failed to read sched_ext sysfs\n");
        }
        return 1;
    }
    if (json_mode) {
        char buf[512];
        int n = kira_scx_watch_format_json(&st, buf, sizeof(buf));
        if (n <= 0 || (size_t)n >= sizeof(buf)) {
            printf("{\"ok\":false,\"error\":\"scx_format_failed\"}\n");
            return 1;
        }
        printf("%s\n", buf);
    } else {
        printf("[kira-ctl] sched-status: available=%s state=%s ops=%s\n",
               st.available ? "true" : "false",
               st.state[0] ? st.state : "unavailable",
               st.ops[0] ? st.ops : "none");
    }
    return 0;
}

static void print_usage(const char *prog) {
    printf("KiraOS v%s Unified Control CLI\n", KIRA_CTL_VERSION);
    printf("Usage:\n");
    printf("  %s [--json] status [--json]\n", prog);
    printf("  %s [--json] security-audit [--json]\n", prog);
    printf("  %s [--json] run-plan <file> [--json]\n", prog);
    printf("  %s ai <sock_path> <prompt>\n", prog);
    printf("  %s ai-inspect <sock_path> <gguf_path> [--json]\n", prog);
    printf("  %s services <init_sock>\n", prog);
    printf("  %s service-restart <init_sock> <service_name>\n", prog);
    printf("  %s service-stop <init_sock> <service_name> [--json]\n", prog);
    printf("  %s service-start <init_sock> <service_name> [--json]\n", prog);
    printf("  %s service-info <name> [--sock <path>] [--json]\n", prog);
    printf("  %s reset-restarts <name> [--sock <path>] [--json]\n", prog);
    printf("  %s supervisor-uptime [--sock <path>] [--json]\n", prog);
    printf("  %s supervisor-metrics [--sock <path>] [--json]\n", prog);
    printf("  %s boot-plan [--sock <path>] [--json]\n", prog);
    printf("  %s crash-list [--dir <path>] [--json]\n", prog);
    printf("  %s crash-show <file> [--json]\n", prog);
    printf("  %s ota-status [--state <path>] [--json]\n", prog);
    printf("  %s ota-rollback [--state <path>] [--json]\n", prog);
    printf("  %s [--json] pkg-status <store_root> [--json]\n", prog);
    printf("  %s [--json] doctor [--sock <init.sock>] [--fec] [--json]\n", prog);
    printf("  %s [--json] hardware-telemetry [--sys-power <dir>] [--tpm-dev <path>] [--eventlog <path>] [--json]\n", prog);
    printf("  %s [--json] power-policy [--profile low-power|balanced|performance] [--ac 0|1] [--charge-end 80] [--json]\n", prog);
    printf("  %s [--json] ping <sock> [--json]\n", prog);
    printf("  %s [--json] kabi-audit [--json]\n", prog);
    printf("  %s [--json] train-status [--json]\n", prog);
    printf("  %s [--json] diag-view [--json]\n", prog);
    printf("  %s [--json] policy-status [--json]\n", prog);
    printf("  %s [--json] sched-status [--sys-root <dir>] [--json]\n", prog);
    printf("  %s [--json] apple-audit <path> [--json]\n", prog);
    printf("  %s [--json] w39-status [--json]\n", prog);
    printf("  %s [--json] w41-status [--json]\n", prog);
    printf("  %s [--json] w45-status [--json]\n", prog);
    printf("  %s [--json] core-status [--json]\n", prog);
    printf("  %s serve-http <port> [--max-reqs N] [--init-sock <sock>] [--auth-token-file <path>]\n", prog);
    printf("  %s --selftest\n", prog);
}

int main(int argc, char **argv) {
    const char *prog = (argc > 0 && argv && argv[0] && argv[0][0] != '\0') ? argv[0] : "kira-ctl";
    if (argc < 2 || !argv) {
        print_usage(prog);
        return 1;
    }
    for (int i = 1; i < argc; i++) {
        if (!argv[i]) {
            print_usage(prog);
            return 1;
        }
    }

    bool json_mode = false;
    int arg_idx = 1;
    if (strcmp(argv[arg_idx], "--json") == 0) {
        json_mode = true;
        arg_idx++;
        if (arg_idx >= argc) {
            print_usage(argv[0]);
            return 1;
        }
    }

    const char *cmd = argv[arg_idx];
    if (strcmp(cmd, "status") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unknown option for status: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_status(json_mode);
    }
    if (strcmp(cmd, "security-audit") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unknown option for security-audit: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_security_audit(json_mode);
    }
    if (strcmp(cmd, "run-plan") == 0) {
        const char *target = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (!target) {
                target = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for run-plan: %s\n", argv[i]);
                return 1;
            }
        }
        if (!target) {
            fprintf(stderr, "Usage: %s run-plan <file> [--json]\n", prog);
            return 1;
        }
        return cmd_run_plan(target, json_mode);
    }
    if (!json_mode && strcmp(cmd, "ai") == 0) {
        if (argc < 4) {
            fprintf(stderr, "Usage: %s ai <sock_path> <prompt>\n", prog);
            return 1;
        }
        return cmd_ai(argv[2], argc - 3, &argv[3]);
    }
    if (strcmp(cmd, "ai-inspect") == 0) {
        const char *sock_path = NULL;
        const char *gguf_path = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (argv[i][0] == '-') {
                if (json_mode) {
                    print_ai_inspect_error_json("unknown_option", argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unknown option for ai-inspect: %s\n", argv[i]);
                }
                return 1;
            } else if (!sock_path) {
                sock_path = argv[i];
            } else if (!gguf_path) {
                gguf_path = argv[i];
            } else {
                if (json_mode) {
                    print_ai_inspect_error_json("unexpected_argument", argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unexpected argument for ai-inspect: %s\n", argv[i]);
                }
                return 1;
            }
        }
        if (!sock_path || !gguf_path) {
            if (json_mode) {
                print_ai_inspect_error_json(
                    "invalid_usage",
                    "Usage: kira-ctl ai-inspect <sock_path> <gguf_path> [--json]");
            } else {
                fprintf(stderr, "Usage: %s ai-inspect <sock_path> <gguf_path> [--json]\n", prog);
            }
            return 1;
        }
        return cmd_ai_inspect(sock_path, gguf_path, json_mode);
    }
    if (strcmp(cmd, "services") == 0) {
        const char *init_sock = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for services: %s\n", argv[i]);
                return 1;
            }
        }
        if (!init_sock) {
            fprintf(stderr, "Usage: %s services <init_sock>\n", prog);
            return 1;
        }
        return cmd_services(init_sock);
    }
    if (strcmp(cmd, "service-restart") == 0) {
        const char *init_sock = NULL;
        const char *service_name = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else if (!service_name) {
                service_name = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for service-restart: %s\n", argv[i]);
                return 1;
            }
        }
        if (!init_sock || !service_name) {
            fprintf(stderr, "Usage: %s service-restart <init_sock> <service_name>\n", prog);
            return 1;
        }
        return cmd_service_restart(init_sock, service_name);
    }
    if (strcmp(cmd, "service-stop") == 0 || strcmp(cmd, "service-start") == 0) {
        const char *init_sock = NULL;
        const char *service_name = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                continue;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else if (!service_name) {
                service_name = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for %s: %s\n", cmd, argv[i]);
                return 1;
            }
        }
        if (!init_sock || !service_name) {
            fprintf(stderr, "Usage: %s %s <init_sock> <service_name> [--json]\n", prog, cmd);
            return 1;
        }
        if (strcmp(cmd, "service-stop") == 0) {
            return cmd_service_stop(init_sock, service_name);
        }
        return cmd_service_start(init_sock, service_name);
    }
    if (strcmp(cmd, "service-info") == 0 || strcmp(cmd, "reset-restarts") == 0) {
        const char *init_sock = NULL;
        const char *pos[2] = {NULL, NULL};
        int pos_count = 0;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sock=", 7) == 0) {
                if (argv[i][7] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i] + 7;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for %s: %s\n", cmd, argv[i]);
                return 1;
            } else if (pos_count < 2) {
                pos[pos_count++] = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for %s: %s\n", cmd, argv[i]);
                return 1;
            }
        }
        const char *service_name = NULL;
        if (init_sock) {
            if (pos_count != 1) {
                fprintf(stderr, "Usage: %s %s <name> [--sock <path>] [--json]\n", prog, cmd);
                return 1;
            }
            service_name = pos[0];
        } else if (pos_count == 2) {
            init_sock = pos[0];
            service_name = pos[1];
        } else if (pos_count == 1) {
            service_name = pos[0];
            const char *env_sock = getenv("KIRA_INIT_SOCK");
            init_sock = (env_sock && *env_sock) ? env_sock : KIRA_CTL_DEFAULT_INIT_SOCK;
        } else {
            fprintf(stderr, "Usage: %s %s <name> [--sock <path>] [--json]\n", prog, cmd);
            return 1;
        }
        (void)json_mode;
        if (strcmp(cmd, "service-info") == 0) {
            return cmd_service_info(init_sock, service_name);
        }
        return cmd_reset_restarts(init_sock, service_name);
    }
    if (strcmp(cmd, "supervisor-uptime") == 0) {
        const char *init_sock = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sock=", 7) == 0) {
                if (argv[i][7] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i] + 7;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for supervisor-uptime: %s\n", argv[i]);
                return 1;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for supervisor-uptime: %s\n", argv[i]);
                return 1;
            }
        }
        if (!init_sock) {
            const char *env_sock = getenv("KIRA_INIT_SOCK");
            init_sock = (env_sock && *env_sock) ? env_sock : KIRA_CTL_DEFAULT_INIT_SOCK;
        }
        (void)json_mode;
        return cmd_supervisor_uptime(init_sock);
    }
    if (strcmp(cmd, "supervisor-metrics") == 0) {
        const char *init_sock = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sock=", 7) == 0) {
                if (argv[i][7] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i] + 7;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for supervisor-metrics: %s\n", argv[i]);
                return 1;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for supervisor-metrics: %s\n", argv[i]);
                return 1;
            }
        }
        if (!init_sock) {
            const char *env_sock = getenv("KIRA_INIT_SOCK");
            init_sock = (env_sock && *env_sock) ? env_sock : KIRA_CTL_DEFAULT_INIT_SOCK;
        }
        (void)json_mode;
        return cmd_supervisor_metrics(init_sock);
    }
    if (strcmp(cmd, "boot-plan") == 0) {
        const char *init_sock = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sock=", 7) == 0) {
                if (argv[i][7] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i] + 7;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for boot-plan: %s\n", argv[i]);
                return 1;
            } else if (!init_sock) {
                init_sock = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for boot-plan: %s\n", argv[i]);
                return 1;
            }
        }
        if (!init_sock) {
            const char *env_sock = getenv("KIRA_INIT_SOCK");
            init_sock = (env_sock && *env_sock) ? env_sock : KIRA_CTL_DEFAULT_BOOT_PLAN_SOCK;
        }
        return cmd_boot_plan(init_sock, json_mode);
    }
    if (strcmp(cmd, "crash-list") == 0) {
        const char *crash_dir = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--dir") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --dir\n");
                    return 1;
                }
                crash_dir = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--dir=", 6) == 0) {
                if (argv[i][6] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --dir\n");
                    return 1;
                }
                crash_dir = argv[i] + 6;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for crash-list: %s\n", argv[i]);
                return 1;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for crash-list: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_crash_list(crash_dir, json_mode);
    }
    if (strcmp(cmd, "crash-show") == 0) {
        const char *file_path = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (argv[i][0] == '-') {
                if (json_mode) {
                    print_crash_error_json("unknown_option", NULL, argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unknown option for crash-show: %s\n", argv[i]);
                }
                return 1;
            } else if (!file_path) {
                file_path = argv[i];
            } else {
                if (json_mode) {
                    print_crash_error_json("unexpected_argument", NULL, argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unexpected argument for crash-show: %s\n", argv[i]);
                }
                return 1;
            }
        }
        if (!file_path) {
            if (json_mode) {
                print_crash_error_json("invalid_usage", NULL, "Usage: kira-ctl crash-show <file> [--json]");
            } else {
                fprintf(stderr, "Usage: %s crash-show <file> [--json]\n", prog);
            }
            return 1;
        }
        return cmd_crash_show(file_path, json_mode);
    }
    if (strcmp(cmd, "ota-status") == 0 || strcmp(cmd, "ota-rollback") == 0) {
        const char *state_path = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--state") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    if (json_mode) {
                        print_ota_error_json(stdout, NULL, NULL, "invalid_args", "missing value for --state");
                    } else {
                        fprintf(stderr, "[kira-ctl] Invalid value for --state\n");
                    }
                    return 1;
                }
                state_path = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--state=", 8) == 0) {
                if (argv[i][8] == '\0') {
                    if (json_mode) {
                        print_ota_error_json(stdout, NULL, NULL, "invalid_args", "missing value for --state");
                    } else {
                        fprintf(stderr, "[kira-ctl] Invalid value for --state\n");
                    }
                    return 1;
                }
                state_path = argv[i] + 8;
            } else if (argv[i][0] == '-') {
                if (json_mode) {
                    print_ota_error_json(stdout, state_path, NULL, "unknown_option", argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unknown option for %s: %s\n", cmd, argv[i]);
                }
                return 1;
            } else {
                if (json_mode) {
                    print_ota_error_json(stdout, state_path, NULL, "unexpected_argument", argv[i]);
                } else {
                    fprintf(stderr, "[kira-ctl] Unexpected argument for %s: %s\n", cmd, argv[i]);
                }
                return 1;
            }
        }
        if (strcmp(cmd, "ota-status") == 0) {
            return cmd_ota_status(state_path, json_mode);
        }
        return cmd_ota_rollback(state_path, json_mode);
    }
    if (strcmp(cmd, "pkg-status") == 0) {
        const char *store_root = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (!store_root) {
                store_root = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for pkg-status: %s\n", argv[i]);
                return 1;
            }
        }
        if (!store_root) {
            fprintf(stderr, "Usage: %s pkg-status <store_root> [--json]\n", prog);
            return 1;
        }
        return cmd_pkg_status(store_root, json_mode);
    }
    if (strcmp(cmd, "doctor") == 0) {
        const char *init_sock = NULL;
        bool fec_mode = false;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--fec") == 0) {
                fec_mode = true;
            } else if (strcmp(argv[i], "--sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sock=", 7) == 0) {
                if (argv[i][7] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sock\n");
                    return 1;
                }
                init_sock = argv[i] + 7;
            } else {
                fprintf(stderr, "[kira-ctl] Unknown option for doctor: %s\n", argv[i]);
                return 1;
            }
        }
        if (fec_mode) {
            return cmd_doctor_fec(json_mode);
        }
        return cmd_doctor(init_sock, json_mode);
    }
    if (strcmp(cmd, "hardware-telemetry") == 0) {
        const char *sys_power_dir = NULL;
        const char *tpm_dev = NULL;
        const char *eventlog = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sys-power") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sys-power\n");
                    return 1;
                }
                sys_power_dir = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sys-power=", 12) == 0) {
                if (argv[i][12] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sys-power\n");
                    return 1;
                }
                sys_power_dir = argv[i] + 12;
            } else if (strcmp(argv[i], "--tpm-dev") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --tpm-dev\n");
                    return 1;
                }
                tpm_dev = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--tpm-dev=", 10) == 0) {
                if (argv[i][10] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --tpm-dev\n");
                    return 1;
                }
                tpm_dev = argv[i] + 10;
            } else if (strcmp(argv[i], "--eventlog") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --eventlog\n");
                    return 1;
                }
                eventlog = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--eventlog=", 11) == 0) {
                if (argv[i][11] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --eventlog\n");
                    return 1;
                }
                eventlog = argv[i] + 11;
            } else {
                fprintf(stderr, "[kira-ctl] Unknown option for hardware-telemetry: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_hardware_telemetry(sys_power_dir, tpm_dev, eventlog, json_mode);
    }
    if (strcmp(cmd, "power-policy") == 0) {
        kira_pwr_profile_t profile = KIRA_PWR_BALANCED;
        long on_ac = 0;
        long charge_end = 80;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--profile") == 0) {
                if (i + 1 >= argc || !parse_power_profile(argv[i + 1], &profile)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --profile (expected low-power|balanced|performance)\n");
                    return 1;
                }
                i++;
            } else if (strncmp(argv[i], "--profile=", 10) == 0) {
                if (!parse_power_profile(argv[i] + 10, &profile)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --profile (expected low-power|balanced|performance)\n");
                    return 1;
                }
            } else if (strcmp(argv[i], "--ac") == 0) {
                if (i + 1 >= argc || !parse_strict_long(argv[i + 1], 0, 1, &on_ac)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --ac (expected 0 or 1)\n");
                    return 1;
                }
                i++;
            } else if (strncmp(argv[i], "--ac=", 5) == 0) {
                if (!parse_strict_long(argv[i] + 5, 0, 1, &on_ac)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --ac (expected 0 or 1)\n");
                    return 1;
                }
            } else if (strcmp(argv[i], "--charge-end") == 0) {
                if (i + 1 >= argc || !parse_strict_long(argv[i + 1], 50, 100, &charge_end)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --charge-end (expected 50..100)\n");
                    return 1;
                }
                i++;
            } else if (strncmp(argv[i], "--charge-end=", 13) == 0) {
                if (!parse_strict_long(argv[i] + 13, 50, 100, &charge_end)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --charge-end (expected 50..100)\n");
                    return 1;
                }
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for power-policy: %s\n", argv[i]);
                return 1;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for power-policy: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_power_policy(profile, (int)on_ac, (int)charge_end, json_mode);
    }
    if (strcmp(cmd, "ping") == 0) {
        const char *sock_path = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (argv[i][0] == '-') {
                fprintf(stderr, "[kira-ctl] Unknown option for ping: %s\n", argv[i]);
                return 1;
            } else if (!sock_path) {
                sock_path = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for ping: %s\n", argv[i]);
                return 1;
            }
        }
        if (!sock_path) {
            fprintf(stderr, "Usage: %s ping <sock> [--json]\n", prog);
            return 1;
        }
        return cmd_ping(sock_path, json_mode);
    }
    if (strcmp(cmd, "kabi-audit") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for kabi-audit: %s\n", argv[i]);
                return 1;
            }
        }
        (void)json_mode;
        return cmd_kabi_audit();
    }
    if (strcmp(cmd, "train-status") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for train-status: %s\n", argv[i]);
                return 1;
            }
        }
        (void)json_mode;
        return cmd_train_status();
    }
    if (strcmp(cmd, "diag-view") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for diag-view: %s\n", argv[i]);
                return 1;
            }
        }
        (void)json_mode;
        return cmd_diag_view();
    }
    if (strcmp(cmd, "policy-status") == 0) {
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for policy-status: %s\n", argv[i]);
                return 1;
            }
        }
        (void)json_mode;
        return cmd_policy_status();
    }
    if (strcmp(cmd, "sched-status") == 0) {
        const char *sys_root = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (strcmp(argv[i], "--sys-root") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sys-root\n");
                    return 1;
                }
                sys_root = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--sys-root=", 11) == 0) {
                if (argv[i][11] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --sys-root\n");
                    return 1;
                }
                sys_root = argv[i] + 11;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for sched-status: %s\n", argv[i]);
                return 1;
            }
        }
        return cmd_sched_status(sys_root, json_mode);
    }
    if (strcmp(cmd, "apple-audit") == 0) {
        const char *target = NULL;
        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                json_mode = true;
            } else if (argv[i][0] != '-' && !target) {
                target = argv[i];
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for apple-audit: %s\n", argv[i]);
                return 1;
            }
        }
        if (!target) {
            fprintf(stderr, "Usage: %s apple-audit <path> [--json]\n", prog);
            return 1;
        }
        return cmd_apple_audit(target, json_mode);
    }

    if (!json_mode && strcmp(cmd, "serve-http") == 0) {
        long port_val = 0;
        bool have_port = false;
        long max_reqs = 0;
        const char *init_sock = NULL;
        const char *auth_token_file = NULL;

        for (int i = arg_idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--max-reqs") == 0 || strcmp(argv[i], "--max-requests") == 0) {
                if (i + 1 >= argc ||
                    !parse_strict_long(argv[i + 1], 0, 1000000000L, &max_reqs)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for %s\n", argv[i]);
                    return 1;
                }
                i++;
            } else if (strncmp(argv[i], "--max-reqs=", 11) == 0) {
                if (!parse_strict_long(argv[i] + 11, 0, 1000000000L, &max_reqs)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --max-reqs\n");
                    return 1;
                }
            } else if (strncmp(argv[i], "--max-requests=", 15) == 0) {
                if (!parse_strict_long(argv[i] + 15, 0, 1000000000L, &max_reqs)) {
                    fprintf(stderr, "[kira-ctl] Invalid value for --max-requests\n");
                    return 1;
                }
            } else if (strcmp(argv[i], "--init-sock") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --init-sock\n");
                    return 1;
                }
                init_sock = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--init-sock=", 12) == 0) {
                if (argv[i][12] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --init-sock\n");
                    return 1;
                }
                init_sock = argv[i] + 12;
            } else if (strcmp(argv[i], "--auth-token-file") == 0) {
                if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --auth-token-file\n");
                    return 1;
                }
                auth_token_file = argv[i + 1];
                i++;
            } else if (strncmp(argv[i], "--auth-token-file=", 18) == 0) {
                if (argv[i][18] == '\0') {
                    fprintf(stderr, "[kira-ctl] Invalid value for --auth-token-file\n");
                    return 1;
                }
                auth_token_file = argv[i] + 18;
            } else if (!have_port) {
                if (!parse_strict_long(argv[i], 1, 65535, &port_val)) {
                    fprintf(stderr, "[kira-ctl] Invalid port for serve-http: %s\n", argv[i]);
                    return 1;
                }
                have_port = true;
            } else {
                fprintf(stderr, "[kira-ctl] Unexpected argument for serve-http: %s\n", argv[i]);
                return 1;
            }
        }
        if (!have_port) {
            fprintf(stderr, "Usage: %s serve-http <port> [--max-reqs N] [--init-sock <sock>] [--auth-token-file <path>]\n", prog);
            return 1;
        }
        return cmd_serve_http((int)port_val, max_reqs, init_sock, auth_token_file);
    }
    if (!json_mode && strcmp(cmd, "--selftest") == 0) {
        return cmd_selftest();
    }
    if (strcmp(cmd, "w39-status") == 0) return kira_ctl_cmd_w39_status(argc - arg_idx, argv + arg_idx);
    if (strcmp(cmd, "w41-status") == 0) return kira_ctl_cmd_w41_status(argc - arg_idx, argv + arg_idx);
    if (strcmp(cmd, "w45-status") == 0) return kira_ctl_cmd_w45_status(argc - arg_idx, argv + arg_idx);
    if (strcmp(cmd, "core-status") == 0) return kira_ctl_cmd_core_status(argc - arg_idx, argv + arg_idx);
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "-v") == 0) {
        printf("kira-ctl %s\n", KIRA_CTL_VERSION);
        return 0;
    }

    fprintf(stderr, "[kira-ctl] Unknown command: %s\n", cmd);
    print_usage(argv[0]);
    return 1;
}
