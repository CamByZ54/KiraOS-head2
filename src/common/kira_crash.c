#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_crash.h"

#include <ctype.h>
#include <errno.h>
#include <execinfo.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

/*
 * KiraOS v0.1.0-alpha Crash Report & Stack Trace Diagnostics Collector
 * Implementation: pure C11 + POSIX + glibc <execinfo.h>, zero external libs.
 */

static atomic_uint_fast64_t g_tmp_seq = 0;

/* Signal handler state */
static const int g_crash_signals[] = {
    SIGSEGV,
    SIGABRT,
    SIGFPE,
    SIGBUS,
    SIGILL
};

#define KIRA_CRASH_NUM_HANDLED_SIGNALS \
    (sizeof(g_crash_signals) / sizeof(g_crash_signals[0]))

static struct sigaction g_prev_actions[KIRA_CRASH_NUM_HANDLED_SIGNALS];
static unsigned char g_crash_altstack[32768];
static stack_t g_prev_altstack;
static int g_altstack_installed = 0;
static kira_crash_config_t g_handler_config;
static volatile sig_atomic_t g_handlers_active = 0;
static _Atomic int g_in_crash_handler = 0;
static char g_cached_sysname[KIRA_CRASH_STR_MAX] = "Linux";
static char g_cached_release[KIRA_CRASH_STR_MAX] = "unknown";
static char g_cached_machine[KIRA_CRASH_STR_MAX] = "unknown";

static void safe_str_copy(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Strip CR/LF so single-line report fields cannot inject fake headers */
static void sanitize_single_line(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0U;
    for (size_t i = 0U; src[i] != '\0' && j + 1U < dst_size; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n') {
            dst[j++] = ' ';
        } else if (c >= 0x20U && c != 0x7FU) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

const char *kira_crash_signal_name(int sig) {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV";
        case SIGABRT: return "SIGABRT";
        case SIGFPE:  return "SIGFPE";
        case SIGBUS:  return "SIGBUS";
        case SIGILL:  return "SIGILL";
#ifdef SIGTRAP
        case SIGTRAP: return "SIGTRAP";
#endif
#ifdef SIGSYS
        case SIGSYS:  return "SIGSYS";
#endif
        case SIGTERM: return "SIGTERM";
        case SIGINT:  return "SIGINT";
        default:      return "UNKNOWN";
    }
}

const char *kira_crash_signal_desc(int sig) {
    switch (sig) {
        case SIGSEGV: return "Segmentation fault (invalid memory reference)";
        case SIGABRT: return "Aborted (abnormal process termination)";
        case SIGFPE:  return "Floating-point exception (arithmetic error)";
        case SIGBUS:  return "Bus error (bad memory access or alignment)";
        case SIGILL:  return "Illegal instruction";
#ifdef SIGTRAP
        case SIGTRAP: return "Trace/breakpoint trap";
#endif
#ifdef SIGSYS
        case SIGSYS:  return "Bad system call";
#endif
        case SIGTERM: return "Terminated";
        case SIGINT:  return "Interrupted";
        default:      return "Unknown signal";
    }
}

bool kira_crash_signal_is_fatal(int sig) {
    switch (sig) {
        case SIGSEGV:
        case SIGABRT:
        case SIGFPE:
        case SIGBUS:
        case SIGILL:
            return true;
        default:
            return false;
    }
}

int kira_crash_signal_from_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return -1;
    }
    if (strcmp(name, "SIGSEGV") == 0) return SIGSEGV;
    if (strcmp(name, "SIGABRT") == 0) return SIGABRT;
    if (strcmp(name, "SIGFPE")  == 0) return SIGFPE;
    if (strcmp(name, "SIGBUS")  == 0) return SIGBUS;
    if (strcmp(name, "SIGILL")  == 0) return SIGILL;
#ifdef SIGTRAP
    if (strcmp(name, "SIGTRAP") == 0) return SIGTRAP;
#endif
#ifdef SIGSYS
    if (strcmp(name, "SIGSYS")  == 0) return SIGSYS;
#endif
    if (strcmp(name, "SIGTERM") == 0) return SIGTERM;
    if (strcmp(name, "SIGINT")  == 0) return SIGINT;
    return -1;
}

int kira_crash_format_utc(int64_t epoch_sec, char *out_buf, size_t out_size) {
    if (out_buf == NULL || out_size < 21U) {
        return KIRA_CRASH_ERR_ARGS;
    }
    time_t t = (time_t)epoch_sec;
    struct tm tm_utc;
    if (gmtime_r(&t, &tm_utc) == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }
    int n = snprintf(out_buf, out_size, "%04d-%02d-%02dT%02d:%02d:%02dZ",
                     tm_utc.tm_year + 1900,
                     tm_utc.tm_mon + 1,
                     tm_utc.tm_mday,
                     tm_utc.tm_hour,
                     tm_utc.tm_min,
                     tm_utc.tm_sec);
    if (n < 0 || (size_t)n >= out_size) {
        return KIRA_CRASH_ERR_BUF_SMALL;
    }
    return KIRA_CRASH_OK;
}

int kira_crash_capture_stack(kira_crash_frame_t *out_frames,
                             size_t max_frames,
                             size_t skip_frames,
                             size_t *out_count) {
    if (out_frames == NULL || max_frames == 0U || out_count == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }

    *out_count = 0U;

    size_t want = max_frames;
    if (want > KIRA_CRASH_MAX_FRAMES) {
        want = KIRA_CRASH_MAX_FRAMES;
    }

    /* Request extra frames to account for skip_frames + this function itself */
    size_t total_skip = skip_frames + 1U;
    size_t cap = want + total_skip;
    if (cap > KIRA_CRASH_MAX_FRAMES + 16U) {
        cap = KIRA_CRASH_MAX_FRAMES + 16U;
    }

    void *raw_ptrs[KIRA_CRASH_MAX_FRAMES + 16U];
    int captured = backtrace(raw_ptrs, (int)cap);
    if (captured <= 0) {
        return KIRA_CRASH_OK;
    }

    size_t n_captured = (size_t)captured;
    if (total_skip >= n_captured) {
        return KIRA_CRASH_OK;
    }

    char **syms = backtrace_symbols(raw_ptrs, captured);
    size_t count = 0U;
    for (size_t i = total_skip; i < n_captured && count < want; ++i) {
        out_frames[count].address = (uintptr_t)raw_ptrs[i];
        if (syms != NULL && syms[i] != NULL && syms[i][0] != '\0') {
            sanitize_single_line(out_frames[count].symbol,
                                 sizeof(out_frames[count].symbol),
                                 syms[i]);
        } else {
            snprintf(out_frames[count].symbol,
                     sizeof(out_frames[count].symbol),
                     "[0x%" PRIxPTR "]",
                     out_frames[count].address);
        }
        count++;
    }

    if (syms != NULL) {
        free(syms);
    }

    *out_count = count;
    return KIRA_CRASH_OK;
}

static void read_default_component(char *dst, size_t dst_size) {
    int fd = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[KIRA_CRASH_STR_MAX];
        ssize_t n = read(fd, buf, sizeof(buf) - 1U);
        close(fd);
        if (n > 0) {
            buf[(size_t)n] = '\0';
            while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
                buf[--n] = '\0';
            }
            if (n > 0) {
                sanitize_single_line(dst, dst_size, buf);
                return;
            }
        }
    }
    safe_str_copy(dst, dst_size, "kira-process");
}

int kira_crash_collect(kira_crash_report_t *out_report,
                       int sig,
                       uintptr_t fault_addr,
                       const char *component,
                       const char *reason,
                       size_t skip_frames) {
    if (out_report == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }

    memset(out_report, 0, sizeof(*out_report));

    out_report->format_version = KIRA_CRASH_REPORT_FORMAT;
    safe_str_copy(out_report->os_version, sizeof(out_report->os_version),
                  KIRA_CRASH_OS_VERSION);

    if (component != NULL && component[0] != '\0') {
        sanitize_single_line(out_report->component,
                             sizeof(out_report->component),
                             component);
    } else {
        read_default_component(out_report->component,
                               sizeof(out_report->component));
    }

    out_report->signal_num = sig;
    safe_str_copy(out_report->signal_name, sizeof(out_report->signal_name),
                  kira_crash_signal_name(sig));
    safe_str_copy(out_report->signal_desc, sizeof(out_report->signal_desc),
                  kira_crash_signal_desc(sig));
    out_report->fault_addr = fault_addr;

    if (reason != NULL && reason[0] != '\0') {
        sanitize_single_line(out_report->reason, sizeof(out_report->reason), reason);
    } else {
        safe_str_copy(out_report->reason, sizeof(out_report->reason),
                      out_report->signal_desc);
    }

    out_report->pid  = (int32_t)getpid();
    out_report->ppid = (int32_t)getppid();
    out_report->uid  = (uint32_t)getuid();

    struct utsname uts;
    if (uname(&uts) == 0) {
        sanitize_single_line(out_report->sysname, sizeof(out_report->sysname),
                             uts.sysname);
        sanitize_single_line(out_report->kernel_release,
                             sizeof(out_report->kernel_release),
                             uts.release);
        sanitize_single_line(out_report->machine, sizeof(out_report->machine),
                             uts.machine);
    } else {
        safe_str_copy(out_report->sysname, sizeof(out_report->sysname), "unknown");
        safe_str_copy(out_report->kernel_release,
                      sizeof(out_report->kernel_release), "unknown");
        safe_str_copy(out_report->machine, sizeof(out_report->machine), "unknown");
    }

    time_t now = time(NULL);
    out_report->timestamp_epoch = (int64_t)now;
    (void)kira_crash_format_utc(out_report->timestamp_epoch,
                                out_report->timestamp_utc,
                                sizeof(out_report->timestamp_utc));

    size_t count = 0U;
    int rc = kira_crash_capture_stack(out_report->frames,
                                      KIRA_CRASH_MAX_FRAMES,
                                      skip_frames + 1U,
                                      &count);
    if (rc != KIRA_CRASH_OK) {
        return rc;
    }
    out_report->frame_count = count;
    return KIRA_CRASH_OK;
}

static int append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

#include <stdarg.h>

static int append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
    if (*pos >= cap) {
        return KIRA_CRASH_ERR_BUF_SMALL;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return KIRA_CRASH_ERR_IO;
    }
    if ((size_t)n >= cap - *pos) {
        return KIRA_CRASH_ERR_BUF_SMALL;
    }
    *pos += (size_t)n;
    return KIRA_CRASH_OK;
}

int kira_crash_format_report(const kira_crash_report_t *report,
                             char *out_buf,
                             size_t out_size,
                             size_t *out_written) {
    if (report == NULL || out_buf == NULL || out_size == 0U) {
        return KIRA_CRASH_ERR_ARGS;
    }

    size_t pos = 0U;
    int rc = KIRA_CRASH_OK;

    rc = append_fmt(out_buf, out_size, &pos,
                    "KIRA_CRASH_REPORT_V%" PRIu32 "\n"
                    "os_version=%s\n"
                    "component=%s\n"
                    "reason=%s\n"
                    "signal_num=%d\n"
                    "signal_name=%s\n"
                    "signal_desc=%s\n"
                    "fault_addr=0x%" PRIxPTR "\n"
                    "pid=%" PRId32 "\n"
                    "ppid=%" PRId32 "\n"
                    "uid=%" PRIu32 "\n"
                    "sysname=%s\n"
                    "kernel_release=%s\n"
                    "machine=%s\n"
                    "timestamp_epoch=%" PRId64 "\n"
                    "timestamp_utc=%s\n"
                    "frame_count=%zu\n",
                    report->format_version,
                    report->os_version,
                    report->component,
                    report->reason,
                    report->signal_num,
                    report->signal_name,
                    report->signal_desc,
                    report->fault_addr,
                    report->pid,
                    report->ppid,
                    report->uid,
                    report->sysname,
                    report->kernel_release,
                    report->machine,
                    report->timestamp_epoch,
                    report->timestamp_utc,
                    report->frame_count);
    if (rc != KIRA_CRASH_OK) {
        return rc;
    }

    size_t limit = report->frame_count;
    if (limit > KIRA_CRASH_MAX_FRAMES) {
        limit = KIRA_CRASH_MAX_FRAMES;
    }

    for (size_t i = 0U; i < limit; ++i) {
        rc = append_fmt(out_buf, out_size, &pos,
                        "frame[%zu]=0x%" PRIxPTR " %s\n",
                        i,
                        report->frames[i].address,
                        report->frames[i].symbol);
        if (rc != KIRA_CRASH_OK) {
            return rc;
        }
    }

    rc = append_fmt(out_buf, out_size, &pos, "END_KIRA_CRASH_REPORT\n");
    if (rc != KIRA_CRASH_OK) {
        return rc;
    }

    if (out_written != NULL) {
        *out_written = pos;
    }
    return KIRA_CRASH_OK;
}

static bool parse_u64(const char *s, int base, uint64_t *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, base);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool parse_i64(const char *s, int base, int64_t *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long long val = strtoll(s, &end, base);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    *out = (int64_t)val;
    return true;
}

int kira_crash_parse_report(const char *text,
                            size_t text_len,
                            kira_crash_report_t *out_report) {
    if (text == NULL || text_len == 0U || out_report == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }

    memset(out_report, 0, sizeof(*out_report));

    bool saw_header = false;
    bool saw_footer = false;
    size_t declared_frames = 0U;
    size_t parsed_frames = 0U;

    size_t pos = 0U;
    while (pos < text_len) {
        size_t line_start = pos;
        while (pos < text_len && text[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (pos < text_len && text[pos] == '\n') {
            pos++;
        }
        if (line_len > 0U && text[line_start + line_len - 1U] == '\r') {
            line_len--;
        }
        if (line_len == 0U) {
            continue;
        }

        char line[512];
        if (line_len >= sizeof(line)) {
            line_len = sizeof(line) - 1U;
        }
        memcpy(line, text + line_start, line_len);
        line[line_len] = '\0';

        if (!saw_header) {
            const char *prefix = "KIRA_CRASH_REPORT_V";
            size_t plen = strlen(prefix);
            if (strncmp(line, prefix, plen) != 0) {
                return KIRA_CRASH_ERR_PARSE;
            }
            uint64_t ver = 0U;
            if (!parse_u64(line + plen, 10, &ver) || ver == 0U) {
                return KIRA_CRASH_ERR_PARSE;
            }
            out_report->format_version = (uint32_t)ver;
            saw_header = true;
            continue;
        }

        if (strcmp(line, "END_KIRA_CRASH_REPORT") == 0) {
            saw_footer = true;
            break;
        }

        char *eq = strchr(line, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        const char *key = line;
        const char *val = eq + 1;

        if (strcmp(key, "os_version") == 0) {
            safe_str_copy(out_report->os_version, sizeof(out_report->os_version), val);
        } else if (strcmp(key, "component") == 0) {
            safe_str_copy(out_report->component, sizeof(out_report->component), val);
        } else if (strcmp(key, "reason") == 0) {
            safe_str_copy(out_report->reason, sizeof(out_report->reason), val);
        } else if (strcmp(key, "signal_num") == 0) {
            int64_t v = 0;
            if (!parse_i64(val, 10, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->signal_num = (int)v;
        } else if (strcmp(key, "signal_name") == 0) {
            safe_str_copy(out_report->signal_name, sizeof(out_report->signal_name), val);
        } else if (strcmp(key, "signal_desc") == 0) {
            safe_str_copy(out_report->signal_desc, sizeof(out_report->signal_desc), val);
        } else if (strcmp(key, "fault_addr") == 0) {
            uint64_t v = 0U;
            if (!parse_u64(val, 16, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->fault_addr = (uintptr_t)v;
        } else if (strcmp(key, "pid") == 0) {
            int64_t v = 0;
            if (!parse_i64(val, 10, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->pid = (int32_t)v;
        } else if (strcmp(key, "ppid") == 0) {
            int64_t v = 0;
            if (!parse_i64(val, 10, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->ppid = (int32_t)v;
        } else if (strcmp(key, "uid") == 0) {
            uint64_t v = 0U;
            if (!parse_u64(val, 10, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->uid = (uint32_t)v;
        } else if (strcmp(key, "sysname") == 0) {
            safe_str_copy(out_report->sysname, sizeof(out_report->sysname), val);
        } else if (strcmp(key, "kernel_release") == 0) {
            safe_str_copy(out_report->kernel_release,
                          sizeof(out_report->kernel_release), val);
        } else if (strcmp(key, "machine") == 0) {
            safe_str_copy(out_report->machine, sizeof(out_report->machine), val);
        } else if (strcmp(key, "timestamp_epoch") == 0) {
            int64_t v = 0;
            if (!parse_i64(val, 10, &v)) return KIRA_CRASH_ERR_PARSE;
            out_report->timestamp_epoch = v;
        } else if (strcmp(key, "timestamp_utc") == 0) {
            safe_str_copy(out_report->timestamp_utc,
                          sizeof(out_report->timestamp_utc), val);
        } else if (strcmp(key, "frame_count") == 0) {
            uint64_t v = 0U;
            if (!parse_u64(val, 10, &v) || v > KIRA_CRASH_MAX_FRAMES) {
                return KIRA_CRASH_ERR_PARSE;
            }
            declared_frames = (size_t)v;
        } else if (strncmp(key, "frame[", 6U) == 0) {
            const char *rb = strchr(key + 6U, ']');
            if (rb == NULL || rb[1] != '\0') {
                return KIRA_CRASH_ERR_PARSE;
            }
            char idx_buf[16];
            size_t idx_len = (size_t)(rb - (key + 6U));
            if (idx_len == 0U || idx_len >= sizeof(idx_buf)) {
                return KIRA_CRASH_ERR_PARSE;
            }
            memcpy(idx_buf, key + 6U, idx_len);
            idx_buf[idx_len] = '\0';

            uint64_t idx = 0U;
            if (!parse_u64(idx_buf, 10, &idx) || idx >= KIRA_CRASH_MAX_FRAMES) {
                return KIRA_CRASH_ERR_PARSE;
            }

            /* Parse "<hex_addr> <symbol>" */
            const char *sp = strchr(val, ' ');
            char addr_buf[32];
            const char *sym_str = "";
            if (sp != NULL) {
                size_t alen = (size_t)(sp - val);
                if (alen == 0U || alen >= sizeof(addr_buf)) {
                    return KIRA_CRASH_ERR_PARSE;
                }
                memcpy(addr_buf, val, alen);
                addr_buf[alen] = '\0';
                sym_str = sp + 1;
            } else {
                safe_str_copy(addr_buf, sizeof(addr_buf), val);
            }

            uint64_t addr_val = 0U;
            if (!parse_u64(addr_buf, 16, &addr_val)) {
                return KIRA_CRASH_ERR_PARSE;
            }
            out_report->frames[idx].address = (uintptr_t)addr_val;
            safe_str_copy(out_report->frames[idx].symbol,
                          sizeof(out_report->frames[idx].symbol),
                          sym_str);
            if ((size_t)idx + 1U > parsed_frames) {
                parsed_frames = (size_t)idx + 1U;
            }
        }
    }

    if (!saw_header || !saw_footer) {
        return KIRA_CRASH_ERR_PARSE;
    }

    out_report->frame_count = (declared_frames >= parsed_frames)
                                  ? declared_frames
                                  : parsed_frames;
    return KIRA_CRASH_OK;
}

static int write_all_fd(int fd, const char *data, size_t len) {
    size_t written = 0U;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_CRASH_ERR_IO;
        }
        if (n == 0) {
            return KIRA_CRASH_ERR_IO;
        }
        written += (size_t)n;
    }
    return KIRA_CRASH_OK;
}

static void fsync_parent_dir(const char *path) {
    const char *slash = strrchr(path, '/');
    char dir_buf[KIRA_CRASH_PATH_MAX];
    if (slash == NULL) {
        safe_str_copy(dir_buf, sizeof(dir_buf), ".");
    } else if (slash == path) {
        safe_str_copy(dir_buf, sizeof(dir_buf), "/");
    } else {
        size_t len = (size_t)(slash - path);
        if (len >= sizeof(dir_buf)) {
            return;
        }
        memcpy(dir_buf, path, len);
        dir_buf[len] = '\0';
    }

    int dfd = open(dir_buf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
}

int kira_crash_write_report_atomic(const kira_crash_report_t *report,
                                   const char *dest_path) {
    if (report == NULL || dest_path == NULL || dest_path[0] == '\0') {
        return KIRA_CRASH_ERR_ARGS;
    }

    char *buf = (char *)malloc(KIRA_CRASH_REPORT_BUF_MAX);
    if (buf == NULL) {
        return KIRA_CRASH_ERR_IO;
    }

    size_t written = 0U;
    int rc = kira_crash_format_report(report, buf, KIRA_CRASH_REPORT_BUF_MAX, &written);
    if (rc != KIRA_CRASH_OK) {
        free(buf);
        return rc;
    }

    char tmp_path[KIRA_CRASH_PATH_MAX + 64U];
    uint64_t seq = atomic_fetch_add(&g_tmp_seq, 1U);
    int pn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%" PRIu64,
                      dest_path, (long)getpid(), seq);
    if (pn < 0 || (size_t)pn >= sizeof(tmp_path)) {
        free(buf);
        return KIRA_CRASH_ERR_BUF_SMALL;
    }

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_EXCL,
                  0600);
    if (fd < 0) {
        free(buf);
        return KIRA_CRASH_ERR_IO;
    }

    rc = write_all_fd(fd, buf, written);
    free(buf);

    if (rc == KIRA_CRASH_OK) {
        if (fsync(fd) != 0) {
            rc = KIRA_CRASH_ERR_IO;
        }
    }

    if (close(fd) != 0 && rc == KIRA_CRASH_OK) {
        rc = KIRA_CRASH_ERR_IO;
    }

    if (rc != KIRA_CRASH_OK) {
        (void)unlink(tmp_path);
        return rc;
    }

    if (rename(tmp_path, dest_path) != 0) {
        (void)unlink(tmp_path);
        return KIRA_CRASH_ERR_IO;
    }

    fsync_parent_dir(dest_path);
    return KIRA_CRASH_OK;
}

int kira_crash_write_report_dir(const kira_crash_report_t *report,
                                const char *dir_path,
                                char *out_path,
                                size_t out_path_size) {
    if (report == NULL || dir_path == NULL || dir_path[0] == '\0') {
        return KIRA_CRASH_ERR_ARGS;
    }

    size_t dlen = strlen(dir_path);
    bool has_slash = (dlen > 0U && dir_path[dlen - 1U] == '/');
    const char *sig_name = (report->signal_name[0] != '\0')
                               ? report->signal_name
                               : kira_crash_signal_name(report->signal_num);

    char full_path[KIRA_CRASH_PATH_MAX];
    int n = snprintf(full_path, sizeof(full_path),
                     "%s%skira-crash-%" PRId64 "-pid%" PRId32 "-%s.log",
                     dir_path,
                     has_slash ? "" : "/",
                     report->timestamp_epoch,
                     report->pid,
                     sig_name);
    if (n < 0 || (size_t)n >= sizeof(full_path)) {
        return KIRA_CRASH_ERR_BUF_SMALL;
    }

    int rc = kira_crash_write_report_atomic(report, full_path);
    if (rc != KIRA_CRASH_OK) {
        return rc;
    }

    if (out_path != NULL && out_path_size > 0U) {
        if ((size_t)n >= out_path_size) {
            return KIRA_CRASH_ERR_BUF_SMALL;
        }
        memcpy(out_path, full_path, (size_t)n + 1U);
    }
    return KIRA_CRASH_OK;
}

int kira_crash_read_report_fd(int fd,
                              kira_crash_report_t *out_report) {
    if (fd < 0 || out_report == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }

    char *buf = (char *)malloc(KIRA_CRASH_REPORT_BUF_MAX);
    if (buf == NULL) {
        return KIRA_CRASH_ERR_IO;
    }

    size_t total = 0U;
    while (total + 1U < KIRA_CRASH_REPORT_BUF_MAX) {
        ssize_t n = read(fd, buf + total, KIRA_CRASH_REPORT_BUF_MAX - 1U - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            return KIRA_CRASH_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    buf[total] = '\0';
    int rc = kira_crash_parse_report(buf, total, out_report);
    free(buf);
    return rc;
}

int kira_crash_read_report_file(const char *path,
                                kira_crash_report_t *out_report) {
    if (path == NULL || path[0] == '\0' || out_report == NULL) {
        return KIRA_CRASH_ERR_ARGS;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return KIRA_CRASH_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_CRASH_ERR_IO;
    }
    int rc = kira_crash_read_report_fd(fd, out_report);
    close(fd);
    return rc;
}

/* Async-signal-safe helpers for the POSIX crash signal handler */
static void async_write_str(int fd, const char *s) {
    if (s == NULL) {
        return;
    }
    size_t len = 0U;
    while (s[len] != '\0') {
        len++;
    }
    (void)write_all_fd(fd, s, len);
}

static void async_write_i64(int fd, int64_t val) {
    char buf[32];
    size_t idx = sizeof(buf);
    bool neg = (val < 0);
    uint64_t mag = neg ? (uint64_t)(-(val + 1)) + 1ULL : (uint64_t)val;
    do {
        buf[--idx] = (char)('0' + (mag % 10ULL));
        mag /= 10ULL;
    } while (mag != 0ULL && idx > 1U);
    if (neg && idx > 0U) {
        buf[--idx] = '-';
    }
    (void)write_all_fd(fd, buf + idx, sizeof(buf) - idx);
}

static void async_write_hex(int fd, uintptr_t val) {
    static const char hex[] = "0123456789abcdef";
    char buf[24];
    size_t idx = sizeof(buf);
    do {
        buf[--idx] = hex[val & 0xFU];
        val >>= 4U;
    } while (val != 0U && idx > 2U);
    buf[--idx] = 'x';
    buf[--idx] = '0';
    (void)write_all_fd(fd, buf + idx, sizeof(buf) - idx);
}

static size_t async_append_str(char *dst, size_t cap, size_t pos, const char *src) {
    if (src == NULL) {
        return pos;
    }
    for (size_t i = 0U; src[i] != '\0' && pos + 1U < cap; ++i) {
        dst[pos++] = src[i];
    }
    dst[pos] = '\0';
    return pos;
}

static size_t async_append_u64(char *dst, size_t cap, size_t pos, uint64_t val) {
    char tmp[24];
    size_t idx = sizeof(tmp);
    do {
        tmp[--idx] = (char)('0' + (val % 10ULL));
        val /= 10ULL;
    } while (val != 0ULL && idx > 0U);
    while (idx < sizeof(tmp) && pos + 1U < cap) {
        dst[pos++] = tmp[idx++];
    }
    dst[pos] = '\0';
    return pos;
}

static void kira_crash_signal_handler(int sig, siginfo_t *info, void *ucontext) {
    (void)ucontext;

    if (atomic_exchange_explicit(&g_in_crash_handler, 1, memory_order_acq_rel) != 0) {
        _exit(128 + (sig & 0x7f));
    }

    pid_t pid = getpid();
    const char *sig_name = kira_crash_signal_name(sig);
    uintptr_t fault_addr = (info != NULL) ? (uintptr_t)info->si_addr : 0U;

    char tmp_path[KIRA_CRASH_PATH_MAX + 64U];
    char final_path[KIRA_CRASH_PATH_MAX + 64U];
    int fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        uint64_t seq = atomic_fetch_add_explicit(&g_tmp_seq, 1U,
                                                 memory_order_relaxed);
        size_t p = 0U;
        p = async_append_str(final_path, sizeof(final_path), p,
                             g_handler_config.output_dir);
        if (p > 0U && final_path[p - 1U] != '/') {
            p = async_append_str(final_path, sizeof(final_path), p, "/");
        }
        p = async_append_str(final_path, sizeof(final_path), p, "kira-crash-pid");
        p = async_append_u64(final_path, sizeof(final_path), p, (uint64_t)pid);
        p = async_append_str(final_path, sizeof(final_path), p, "-");
        p = async_append_u64(final_path, sizeof(final_path), p, seq);
        p = async_append_str(final_path, sizeof(final_path), p, "-");
        p = async_append_str(final_path, sizeof(final_path), p, sig_name);
        (void)async_append_str(final_path, sizeof(final_path), p, ".log");

        size_t tp = 0U;
        tp = async_append_str(tmp_path, sizeof(tmp_path), tp, final_path);
        tp = async_append_str(tmp_path, sizeof(tmp_path), tp, ".tmp.");
        tp = async_append_u64(tmp_path, sizeof(tmp_path), tp, (uint64_t)pid);
        tp = async_append_str(tmp_path, sizeof(tmp_path), tp, ".");
        (void)async_append_u64(tmp_path, sizeof(tmp_path), tp, seq);

        fd = open(tmp_path,
                  O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  0600);
        if (fd >= 0 || errno != EEXIST) {
            break;
        }
    }

    if (fd >= 0) {
        async_write_str(fd, "KIRA_CRASH_REPORT_V1\n");
        async_write_str(fd, "os_version=" KIRA_CRASH_OS_VERSION "\n");
        async_write_str(fd, "component=");
        async_write_str(fd, g_handler_config.component);
        async_write_str(fd, "\nsignal_num=");
        async_write_i64(fd, (int64_t)sig);
        async_write_str(fd, "\nsignal_name=");
        async_write_str(fd, sig_name);
        async_write_str(fd, "\nsignal_desc=");
        async_write_str(fd, kira_crash_signal_desc(sig));
        async_write_str(fd, "\nfault_addr=");
        async_write_hex(fd, fault_addr);
        async_write_str(fd, "\npid=");
        async_write_i64(fd, (int64_t)pid);
        async_write_str(fd, "\nsysname=");
        async_write_str(fd, g_cached_sysname);
        async_write_str(fd, "\nkernel_release=");
        async_write_str(fd, g_cached_release);
        async_write_str(fd, "\nmachine=");
        async_write_str(fd, g_cached_machine);

        void *frames[KIRA_CRASH_MAX_FRAMES];
        int n = backtrace(frames, (int)KIRA_CRASH_MAX_FRAMES);
        if (n < 0) {
            n = 0;
        }
        if ((size_t)n > KIRA_CRASH_MAX_FRAMES) {
            n = (int)KIRA_CRASH_MAX_FRAMES;
        }

        async_write_str(fd, "\nframe_count=");
        async_write_i64(fd, (int64_t)n);
        async_write_str(fd, "\n");
        for (int i = 0; i < n; ++i) {
            async_write_str(fd, "frame[");
            async_write_i64(fd, (int64_t)i);
            async_write_str(fd, "]=");
            async_write_hex(fd, (uintptr_t)frames[i]);
            async_write_str(fd, "\n");
        }
        async_write_str(fd, "END_KIRA_CRASH_REPORT\n");
        (void)fsync(fd);
        (void)close(fd);
        (void)rename(tmp_path, final_path);
    }

    /* Restore default action, unblock signal, and re-raise to preserve exit status */
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    (void)sigaction(sig, &dfl, NULL);
    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, sig);
    (void)sigprocmask(SIG_UNBLOCK, &unblock, NULL);
    (void)raise(sig);
    _exit(128 + sig);
}

int kira_crash_install_handlers(const kira_crash_config_t *config) {
    if (config == NULL || config->output_dir[0] == '\0') {
        return KIRA_CRASH_ERR_ARGS;
    }

    if (g_handlers_active) {
        (void)kira_crash_uninstall_handlers();
    }

    memset(&g_handler_config, 0, sizeof(g_handler_config));
    safe_str_copy(g_handler_config.output_dir,
                  sizeof(g_handler_config.output_dir),
                  config->output_dir);
    if (config->component[0] != '\0') {
        sanitize_single_line(g_handler_config.component,
                             sizeof(g_handler_config.component),
                             config->component);
    } else {
        read_default_component(g_handler_config.component,
                               sizeof(g_handler_config.component));
    }
    g_handler_config.skip_frames = config->skip_frames;

    struct utsname uts;
    if (uname(&uts) == 0) {
        sanitize_single_line(g_cached_sysname, sizeof(g_cached_sysname), uts.sysname);
        sanitize_single_line(g_cached_release, sizeof(g_cached_release), uts.release);
        sanitize_single_line(g_cached_machine, sizeof(g_cached_machine), uts.machine);
    }

    /* Pre-warm backtrace() so libgcc_s.so.1 is already loaded before a crash */
    void *warmup_frames[4];
    (void)backtrace(warmup_frames, 4);

    /* Register dedicated alternate signal stack for stack-overflow safety */
    stack_t ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_crash_altstack;
    ss.ss_size = sizeof(g_crash_altstack);
    ss.ss_flags = 0;
    if (sigaltstack(&ss, &g_prev_altstack) != 0) {
        return KIRA_CRASH_ERR_SIGNAL;
    }
    g_altstack_installed = 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = kira_crash_signal_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);

    for (size_t i = 0U; i < KIRA_CRASH_NUM_HANDLED_SIGNALS; ++i) {
        if (sigaction(g_crash_signals[i], &sa, &g_prev_actions[i]) != 0) {
            for (size_t j = 0U; j < i; ++j) {
                (void)sigaction(g_crash_signals[j], &g_prev_actions[j], NULL);
            }
            if (g_altstack_installed) {
                (void)sigaltstack(&g_prev_altstack, NULL);
                g_altstack_installed = 0;
            }
            return KIRA_CRASH_ERR_SIGNAL;
        }
    }

    atomic_store_explicit(&g_in_crash_handler, 0, memory_order_release);
    g_handlers_active = 1;
    return KIRA_CRASH_OK;
}

int kira_crash_uninstall_handlers(void) {
    if (!g_handlers_active) {
        return KIRA_CRASH_OK;
    }

    int rc = KIRA_CRASH_OK;
    for (size_t i = 0U; i < KIRA_CRASH_NUM_HANDLED_SIGNALS; ++i) {
        if (sigaction(g_crash_signals[i], &g_prev_actions[i], NULL) != 0) {
            rc = KIRA_CRASH_ERR_SIGNAL;
        }
    }

    if (g_altstack_installed) {
        (void)sigaltstack(&g_prev_altstack, NULL);
        g_altstack_installed = 0;
    }

    g_handlers_active = 0;
    atomic_store_explicit(&g_in_crash_handler, 0, memory_order_release);
    return rc;
}

bool kira_crash_handlers_installed(void) {
    return g_handlers_active != 0;
}

static bool key_contains_ci(const char *key, size_t key_len, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0U || nlen > key_len) {
        return false;
    }
    for (size_t i = 0U; i + nlen <= key_len; ++i) {
        bool match = true;
        for (size_t j = 0U; j < nlen; ++j) {
            unsigned char kc = (unsigned char)key[i + j];
            unsigned char nc = (unsigned char)needle[j];
            if (toupper(kc) != toupper(nc)) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

static bool env_key_is_sensitive(const char *key, size_t key_len) {
    static const char *const k_sensitive_keywords[] = {
        "TOKEN",
        "SECRET",
        "KEY",
        "PASS",
        "AUTH",
        "COOKIE"
    };
    for (size_t i = 0U;
         i < sizeof(k_sensitive_keywords) / sizeof(k_sensitive_keywords[0]);
         ++i) {
        if (key_contains_ci(key, key_len, k_sensitive_keywords[i])) {
            return true;
        }
    }
    return false;
}

int kira_crash_redact_env_line(const char *env_line,
                               char *out,
                               size_t out_cap) {
    if (env_line == NULL || out == NULL || out_cap == 0U) {
        return KIRA_CRASH_ERR_ARGS;
    }

    const char *eq = strchr(env_line, '=');
    if (eq != NULL) {
        size_t key_len = (size_t)(eq - env_line);
        if (env_key_is_sensitive(env_line, key_len)) {
            static const char k_redacted[] = "[REDACTED]";
            const size_t rlen = sizeof(k_redacted) - 1U;
            if (key_len >= out_cap || out_cap - key_len < 1U + rlen + 1U) {
                out[0] = '\0';
                return KIRA_CRASH_ERR_BUF_SMALL;
            }
            memcpy(out, env_line, key_len);
            out[key_len] = '=';
            memcpy(out + key_len + 1U, k_redacted, rlen + 1U);
            return KIRA_CRASH_OK;
        }
    }

    size_t len = strlen(env_line);
    if (len + 1U > out_cap) {
        out[0] = '\0';
        return KIRA_CRASH_ERR_BUF_SMALL;
    }
    memcpy(out, env_line, len + 1U);
    return KIRA_CRASH_OK;
}

/*
 * KiraFlightRec (RFC-W23-T1 N18) — 256 KiB Typed-ID Lock-Free Crash Ring
 */
_Static_assert(sizeof(kira_frec_slot_t) == 32U,
               "kira_frec_slot_t must be exactly 32 bytes");
_Static_assert((KIRA_FREC_SLOTS & (KIRA_FREC_SLOTS - 1U)) == 0U,
               "KIRA_FREC_SLOTS must be a power of two");
_Static_assert(sizeof(kira_frec_slot_t) * KIRA_FREC_SLOTS == 262144U,
               "KiraFlightRec slot array must be exactly 256 KiB");

void kira_frec_init(kira_frec_ring_t *r) {
    if (r == NULL) {
        return;
    }
    memset(r, 0, sizeof(*r));
}

int kira_frec_emit(kira_frec_ring_t *r,
                   uint16_t event_id,
                   uint16_t subsys_id,
                   uint64_t ts_ns,
                   uint64_t arg0,
                   uint64_t arg1) {
    if (r == NULL || event_id == 0U || subsys_id == 0U) {
        return KIRA_CRASH_ERR_ARGS;
    }

    uint32_t idx = __atomic_fetch_add(&r->write_idx, 1U, __ATOMIC_ACQ_REL);
    uint32_t seq = idx + 1U;
    uint32_t slot_idx = idx & (KIRA_FREC_SLOTS - 1U);

    kira_frec_slot_t *slot = &r->slots[slot_idx];
    slot->event_id = event_id;
    slot->subsys_id = subsys_id;
    slot->ts_ns = ts_ns;
    slot->arg0 = arg0;
    slot->arg1 = arg1;
    __atomic_store_n(&slot->seq, seq, __ATOMIC_RELEASE);

    if (idx >= KIRA_FREC_SLOTS) {
        (void)__atomic_fetch_add(&r->dropped, 1U, __ATOMIC_RELAXED);
    }
    return KIRA_CRASH_OK;
}

void kira_frec_wipe(kira_frec_ring_t *r) {
    if (r == NULL) {
        return;
    }
    volatile unsigned char *p = (volatile unsigned char *)r;
    for (size_t i = 0U; i < sizeof(*r); ++i) {
        p[i] = 0U;
    }
}
