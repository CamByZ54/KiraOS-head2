#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_gaming.h"
#include "kira_hugepage.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_futex_waitv
#define SYS_futex_waitv 449
#endif

#define KIRA_GAMING_WAITV_L3_MAX    128U
#define KIRA_GAMING_TEMP_MIN_MC     (-50000)
#define KIRA_GAMING_TEMP_MAX_MC     200000
#define KIRA_GAMING_TEMP_CUTOFF_MC  92000

/*
 * Contract: str_copy
 *   requires:   dst != NULL and dst_cap > 0.
 *   ensures:    copies src into dst with NUL termination; returns false on truncation.
 *   terminates: bounded by strlen(src).
 *   effects:    writes dst[0..dst_cap).
 */
static bool str_copy(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) {
        return false;
    }
    if (!src) {
        dst[0] = '\0';
        return true;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        memcpy(dst, src, dst_cap - 1);
        dst[dst_cap - 1] = '\0';
        return false;
    }
    memcpy(dst, src, len + 1);
    return true;
}

/*
 * Contract: path_join
 *   requires:   out != NULL, out_cap > 0, a != NULL, b != NULL.
 *   ensures:    joins a and b with '/' separator into out without overflow.
 *   terminates: bounded by strlen(a) + strlen(b).
 *   effects:    writes out[0..out_cap).
 */
static bool path_join(char *out, size_t out_cap, const char *a, const char *b) {
    if (!out || out_cap == 0 || !a || !b) {
        return false;
    }
    size_t la = strlen(a);
    size_t lb = strlen(b);
    bool need_slash = (la > 0 && a[la - 1] != '/');
    size_t sep = need_slash ? 1u : 0u;
    if (la >= out_cap || sep >= out_cap - la || lb >= out_cap - la - sep) {
        return false;
    }
    memcpy(out, a, la);
    size_t pos = la;
    if (need_slash) {
        out[pos++] = '/';
    }
    memcpy(out + pos, b, lb);
    out[pos + lb] = '\0';
    return true;
}

/*
 * Contract: str_ends_with_ci
 *   requires:   str != NULL and suffix != NULL.
 *   ensures:    returns true iff str ends with ASCII case-insensitive suffix.
 *   terminates: bounded by strlen(str) + strlen(suffix).
 *   effects:    none (pure).
 */
static bool str_ends_with_ci(const char *str, const char *suffix) {
    if (!str || !suffix) {
        return false;
    }
    size_t ls = strlen(str);
    size_t lf = strlen(suffix);
    if (lf > ls) {
        return false;
    }
    const char *p = str + (ls - lf);
    for (size_t i = 0; i < lf; ++i) {
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)suffix[i])) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: str_contains_ci
 *   requires:   haystack != NULL and needle != NULL.
 *   ensures:    returns true iff needle occurs ASCII case-insensitively in haystack.
 *   terminates: bounded by strlen(haystack) * strlen(needle).
 *   effects:    none (pure).
 */
static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nl = strlen(needle);
    for (const char *h = haystack; *h != '\0'; ++h) {
        size_t i = 0;
        while (i < nl && h[i] != '\0' &&
               tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nl) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: has_ascii_control_char
 *   requires:   none.
 *   ensures:    returns true iff s contains any byte < 0x20 or 0x7F.
 *   terminates: bounded by strlen(s).
 *   effects:    none (pure).
 */
static bool has_ascii_control_char(const char *s) {
    if (!s) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: has_shell_metachar
 *   requires:   none.
 *   ensures:    returns true iff s contains ';', '|', '&', '$', or '`'.
 *   terminates: bounded by strlen(s).
 *   effects:    none (pure).
 */
static bool has_shell_metachar(const char *s) {
    if (!s) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        unsigned char c = *p;
        if (c == ';' || c == '|' || c == '&' || c == '$' || c == '`') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: path_has_dotdot_segment
 *   requires:   none.
 *   ensures:    returns true iff path contains a '..' directory segment.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool path_has_dotdot_segment(const char *path) {
    if (!path) {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            ++p;
        }
        if ((size_t)(p - seg_start) == 2u &&
            seg_start[0] == '.' && seg_start[1] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: path_has_dot_segment
 *   requires:   none.
 *   ensures:    returns true iff path contains a '.' directory segment.
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool path_has_dot_segment(const char *path) {
    if (!path) {
        return false;
    }
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/' || *p == '\\') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/' && *p != '\\') {
            ++p;
        }
        if ((size_t)(p - seg_start) == 1u && seg_start[0] == '.') {
            return true;
        }
    }
    return false;
}

/*
 * Contract: path_has_dir_segment_prefix
 *   requires:   path != NULL, seg1 != NULL.
 *   ensures:    returns true iff normalized leading segments match seg1(/seg2).
 *   terminates: bounded by strlen(path).
 *   effects:    none (pure).
 */
static bool path_has_dir_segment_prefix(const char *path,
                                        const char *seg1,
                                        const char *seg2) {
    const char *p = path;
    for (;;) {
        while (*p == '/') {
            ++p;
        }
        if (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) {
            p += 1;
            continue;
        }
        break;
    }
    size_t len1 = strlen(seg1);
    if (strncmp(p, seg1, len1) != 0 || (p[len1] != '\0' && p[len1] != '/')) {
        return false;
    }
    if (!seg2) {
        return true;
    }
    p += len1;
    if (*p != '/') {
        return false;
    }
    for (;;) {
        while (*p == '/') {
            ++p;
        }
        if (p[0] == '.' && (p[1] == '/' || p[1] == '\0')) {
            p += 1;
            continue;
        }
        break;
    }
    size_t len2 = strlen(seg2);
    return strncmp(p, seg2, len2) == 0 && (p[len2] == '\0' || p[len2] == '/');
}

/*
 * Contract: read_fd_small
 *   requires:   fd >= 0, buf != NULL, buf_cap >= 2.
 *   ensures:    reads regular file fd up to buf_cap - 1 bytes and NUL-terminates buf.
 *   terminates: bounded by buf_cap - 1 bytes.
 *   effects:    reads fd and mutates buf[0..buf_cap).
 */
static bool read_fd_small(int fd, char *buf, size_t buf_cap) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    size_t total = 0;
    while (total + 1u < buf_cap) {
        ssize_t n = read(fd, buf + total, buf_cap - 1u - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';
    return total > 0;
}

/*
 * Contract: read_small_file
 *   requires:   path != NULL, buf != NULL, buf_cap >= 2.
 *   ensures:    opens regular file with O_NOFOLLOW and reads up to buf_cap - 1 bytes.
 *   terminates: bounded by buf_cap - 1 bytes.
 *   effects:    reads filesystem and mutates buf[0..buf_cap).
 */
static bool read_small_file(const char *path, char *buf, size_t buf_cap) {
    if (!path || !buf || buf_cap < 2) {
        return false;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    bool ok = read_fd_small(fd, buf, buf_cap);
    close(fd);
    return ok;
}

/*
 * Contract: read_small_file_at
 *   requires:   dir_fd >= 0, name != NULL, buf != NULL, buf_cap >= 2.
 *   ensures:    opens regular file via openat(O_NOFOLLOW) and reads up to buf_cap - 1 bytes.
 *   terminates: bounded by buf_cap - 1 bytes.
 *   effects:    reads filesystem and mutates buf[0..buf_cap).
 */
static bool read_small_file_at(int dir_fd, const char *name, char *buf, size_t buf_cap) {
    if (dir_fd < 0 || !name || name[0] == '\0' || !buf || buf_cap < 2) {
        return false;
    }
    int fd = openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return false;
    }
    bool ok = read_fd_small(fd, buf, buf_cap);
    close(fd);
    return ok;
}

/*
 * Contract: read_hex_u32_file
 *   requires:   path != NULL, out_val != NULL.
 *   ensures:    parses unsigned 32-bit integer from sysfs file into *out_val.
 *   terminates: bounded by 64 bytes.
 *   effects:    reads sysfs file and writes *out_val on success.
 */
static bool read_hex_u32_file(const char *path, uint32_t *out_val) {
    if (!out_val) {
        return false;
    }
    char buf[64];
    if (!read_small_file(path, buf, sizeof(buf))) {
        return false;
    }
    const char *p = buf;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0' || *p == '-' || *p == '+') {
        return false;
    }
    errno = 0;
    char *endptr = NULL;
    unsigned long val = strtoul(p, &endptr, 0);
    if (errno != 0 || endptr == p || val > (unsigned long)UINT32_MAX) {
        return false;
    }
    while (*endptr != '\0') {
        if (!isspace((unsigned char)*endptr)) {
            return false;
        }
        ++endptr;
    }
    *out_val = (uint32_t)val;
    return true;
}

/*
 * Contract: read_pci_driver_name
 *   requires:   dev_dir != NULL, out_driver != NULL, cap > 0.
 *   ensures:    extracts driver basename from dev_dir/driver symlink into out_driver.
 *   terminates: O(1) readlink bounded by KIRA_GAMING_PATH_MAX.
 *   effects:    reads symlink and writes out_driver[0..cap).
 */
static void read_pci_driver_name(const char *dev_dir, char *out_driver, size_t cap) {
    if (!dev_dir || !out_driver || cap == 0) {
        return;
    }
    char link_path[KIRA_GAMING_PATH_MAX];
    char target[KIRA_GAMING_PATH_MAX];

    out_driver[0] = '\0';
    if (!path_join(link_path, sizeof(link_path), dev_dir, "driver")) {
        return;
    }
    ssize_t n = readlink(link_path, target, sizeof(target) - 1);
    if (n <= 0) {
        return;
    }
    target[n] = '\0';
    const char *slash = strrchr(target, '/');
    const char *base = slash ? (slash + 1) : target;
    str_copy(out_driver, cap, base);
}

/*
 * Contract: json_extract_string
 *   requires:   json != NULL, key != NULL, out != NULL, out_cap > 0.
 *   ensures:    extracts string value for key from JSON text without overflow.
 *   terminates: bounded by strlen(json).
 *   effects:    writes out[0..out_cap).
 */
static bool json_extract_string(const char *json, const char *key,
                                char *out, size_t out_cap) {
    if (!json || !key || !out || out_cap == 0) {
        return false;
    }
    char pattern[96];
    size_t kl = strlen(key);
    if (kl + 3 >= sizeof(pattern)) {
        return false;
    }
    pattern[0] = '"';
    memcpy(pattern + 1, key, kl);
    pattern[1 + kl] = '"';
    pattern[2 + kl] = '\0';

    const char *p = json;
    while ((p = strstr(p, pattern)) != NULL) {
        p += kl + 2;
        while (*p && isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p != ':') {
            continue;
        }
        ++p;
        while (*p && isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p != '"') {
            continue;
        }
        ++p;
        size_t wi = 0;
        while (*p && *p != '"') {
            if (*p == '\\' && p[1] != '\0') {
                ++p;
            }
            if (wi + 1 >= out_cap) {
                out[0] = '\0';
                return false;
            }
            out[wi++] = *p;
            ++p;
        }
        if (*p == '"') {
            out[wi] = '\0';
            return true;
        }
        out[0] = '\0';
        return false;
    }
    return false;
}

/*
 * Contract: parse_vulkan_api_version
 *   requires:   ver != NULL, out_major != NULL, out_minor != NULL.
 *   ensures:    parses "<major>.<minor>[...]" into *out_major and *out_minor.
 *   terminates: bounded by strlen(ver).
 *   effects:    writes *out_major and *out_minor on success.
 */
static bool parse_vulkan_api_version(const char *ver,
                                     uint32_t *out_major,
                                     uint32_t *out_minor) {
    if (!ver || ver[0] == '\0' || !out_major || !out_minor) {
        return false;
    }
    if (!isdigit((unsigned char)ver[0])) {
        return false;
    }
    errno = 0;
    char *end1 = NULL;
    unsigned long maj = strtoul(ver, &end1, 10);
    if (errno != 0 || end1 == ver || *end1 != '.' || maj > 999UL) {
        return false;
    }
    const char *minor_str = end1 + 1;
    if (!isdigit((unsigned char)minor_str[0])) {
        return false;
    }
    errno = 0;
    char *end2 = NULL;
    unsigned long min = strtoul(minor_str, &end2, 10);
    if (errno != 0 || end2 == minor_str || min > 999UL) {
        return false;
    }
    if (*end2 != '\0' && *end2 != '.') {
        return false;
    }
    *out_major = (uint32_t)maj;
    *out_minor = (uint32_t)min;
    return true;
}

/*
 * Contract: icd_supports_vulkan_1_2
 *   requires:   icd != NULL.
 *   ensures:    returns true iff icd is hardware and api_version >= 1.2.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool icd_supports_vulkan_1_2(const kira_vulkan_icd_t *icd) {
    if (!icd || icd->is_software) {
        return false;
    }
    uint32_t maj = 0;
    uint32_t min = 0;
    if (!parse_vulkan_api_version(icd->api_version, &maj, &min)) {
        return false;
    }
    return (maj > 1U) || (maj == 1U && min >= 2U);
}

/* Pre-Gen8 Intel GPUs (Ironlake/Sandy Bridge/Ivy Bridge/Bay Trail/Haswell,
 * including Pentium G3240 Haswell GT1 0x0402) use Mesa's crocus OpenGL driver
 * instead of iris and lack full Vulkan 1.2+/DXVK 2.x hardware support. */
/*
 * Contract: is_legacy_intel_gpu
 *   requires:   gpu != NULL.
 *   ensures:    returns true iff gpu is pre-Gen8 Intel (Ironlake..Haswell).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool is_legacy_intel_gpu(const kira_gpu_info_t *gpu) {
    if (!gpu || gpu->vendor != KIRA_GPU_VENDOR_INTEL || gpu->device_id == 0u) {
        return false;
    }
    uint16_t id = gpu->device_id;
    uint16_t hi8 = (uint16_t)(id & 0xFF00u);
    uint16_t hi12 = (uint16_t)(id & 0xFFF0u);

    if (id == 0x0042u || id == 0x0046u) {
        return true; /* Ironlake */
    }
    if (hi8 == 0x0100u && id <= 0x016Au) {
        return true; /* Sandy Bridge / Ivy Bridge */
    }
    if (hi12 == 0x0F30u) {
        return true; /* Valleyview / Bay Trail */
    }
    if (hi8 == 0x0400u || hi8 == 0x0A00u || hi8 == 0x0C00u || hi8 == 0x0D00u) {
        return true; /* Haswell (e.g. Intel HD Graphics / Pentium G3240 0x0402) */
    }
    return false;
}

/*
 * Contract: is_executable_file
 *   requires:   path != NULL.
 *   ensures:    returns true iff path is a regular executable file.
 *   terminates: O(1) stat/access syscalls.
 *   effects:    reads filesystem metadata.
 */
static bool is_executable_file(const char *path) {
    struct stat st;
    if (!path || path[0] == '\0') {
        return false;
    }
    if (stat(path, &st) != 0) {
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        return false;
    }
    return access(path, X_OK) == 0;
}

/*
 * Contract: find_binary_in_search_path
 *   requires:   search_path != NULL, bin_name != NULL, out_path != NULL, out_cap > 0.
 *   ensures:    locates first executable bin_name in colon-separated search_path.
 *   terminates: bounded by strlen(search_path).
 *   effects:    reads filesystem and writes out_path[0..out_cap) on success.
 */
static bool find_binary_in_search_path(const char *search_path,
                                       const char *bin_name,
                                       char *out_path,
                                       size_t out_cap) {
    if (!search_path || !bin_name || !out_path || out_cap == 0) {
        return false;
    }
    const char *p = search_path;
    while (*p != '\0') {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        if (dlen > 0 && dlen < KIRA_GAMING_PATH_MAX) {
            char dir[KIRA_GAMING_PATH_MAX];
            char candidate[KIRA_GAMING_PATH_MAX];
            memcpy(dir, p, dlen);
            dir[dlen] = '\0';
            if (!path_has_dotdot_segment(dir) &&
                !has_ascii_control_char(dir) &&
                path_join(candidate, sizeof(candidate), dir, bin_name) &&
                is_executable_file(candidate) &&
                str_copy(out_path, out_cap, candidate)) {
                return true;
            }
        }
        if (!colon) {
            break;
        }
        p = colon + 1;
    }
    return false;
}

/*
 * Contract: infer_icd_vendor
 *   requires:   none.
 *   ensures:    infers GPU vendor from ICD filename or library_path.
 *   terminates: bounded by filename/lib_path lengths.
 *   effects:    none (pure).
 */
static kira_gpu_vendor_t infer_icd_vendor(const char *filename, const char *lib_path) {
    if (str_contains_ci(filename, "nvidia") || str_contains_ci(lib_path, "nvidia") ||
        str_contains_ci(filename, "nvk") || str_contains_ci(lib_path, "nouveau")) {
        return KIRA_GPU_VENDOR_NVIDIA;
    }
    if (str_contains_ci(filename, "radeon") || str_contains_ci(filename, "amd") ||
        str_contains_ci(lib_path, "radeon") || str_contains_ci(lib_path, "amdvlk")) {
        return KIRA_GPU_VENDOR_AMD;
    }
    if (str_contains_ci(filename, "intel") || str_contains_ci(lib_path, "intel")) {
        return KIRA_GPU_VENDOR_INTEL;
    }
    if (str_contains_ci(filename, "virtio") || str_contains_ci(filename, "venus") ||
        str_contains_ci(lib_path, "virtio")) {
        return KIRA_GPU_VENDOR_VIRTIO;
    }
    return KIRA_GPU_VENDOR_UNKNOWN;
}

/*
 * Contract: is_software_icd
 *   requires:   none.
 *   ensures:    returns true iff ICD is Lavapipe or SwiftShader.
 *   terminates: bounded by filename/lib_path lengths.
 *   effects:    none (pure).
 */
static bool is_software_icd(const char *filename, const char *lib_path) {
    return str_contains_ci(filename, "lvp") ||
           str_contains_ci(filename, "lavapipe") ||
           str_contains_ci(filename, "swiftshader") ||
           str_contains_ci(lib_path, "lvp") ||
           str_contains_ci(lib_path, "lavapipe") ||
           str_contains_ci(lib_path, "swiftshader");
}

/*
 * Contract: compare_gpus
 *   requires:   a != NULL and b != NULL.
 *   ensures:    orders kira_gpu_info_t entries deterministically by BDF string.
 *   terminates: bounded by BDF length.
 *   effects:    none (pure).
 */
static int compare_gpus(const void *a, const void *b) {
    const kira_gpu_info_t *ga = (const kira_gpu_info_t *)a;
    const kira_gpu_info_t *gb = (const kira_gpu_info_t *)b;
    return strcmp(ga->bdf, gb->bdf);
}

/*
 * Contract: compare_icds
 *   requires:   a != NULL and b != NULL.
 *   ensures:    orders kira_vulkan_icd_t entries deterministically by filename.
 *   terminates: bounded by filename length.
 *   effects:    none (pure).
 */
static int compare_icds(const void *a, const void *b) {
    const kira_vulkan_icd_t *ia = (const kira_vulkan_icd_t *)a;
    const kira_vulkan_icd_t *ib = (const kira_vulkan_icd_t *)b;
    return strcmp(ia->filename, ib->filename);
}

/*
 * Contract: plan_push_arg
 *   requires:   plan != NULL, arg != NULL, plan->argc < KIRA_GAMING_MAX_ARGV.
 *   ensures:    appends arg to plan->argv without truncation.
 *   terminates: bounded by strlen(arg).
 *   effects:    mutates *plan on success.
 */
static bool plan_push_arg(kira_launch_plan_t *plan, const char *arg) {
    if (!plan || !arg || plan->argc >= KIRA_GAMING_MAX_ARGV) {
        return false;
    }
    if (!str_copy(plan->argv[plan->argc], sizeof(plan->argv[0]), arg)) {
        return false;
    }
    plan->argc++;
    return true;
}

/*
 * Contract: plan_push_env
 *   requires:   plan != NULL, key != NULL, val != NULL, plan->env_count < KIRA_GAMING_MAX_ENV.
 *   ensures:    appends "key=val" rejecting control chars and '=' in key.
 *   terminates: bounded by strlen(key) + strlen(val).
 *   effects:    mutates *plan on success.
 */
static bool plan_push_env(kira_launch_plan_t *plan, const char *key, const char *val) {
    if (!plan || !key || !val || plan->env_count >= KIRA_GAMING_MAX_ENV) {
        return false;
    }
    if (has_ascii_control_char(key) || has_ascii_control_char(val) ||
        strchr(key, '=') != NULL) {
        return false;
    }
    const size_t cap = sizeof(plan->env[0]);
    size_t kl = strlen(key);
    size_t vl = strlen(val);
    if (kl == 0 || kl >= cap || vl >= cap - kl - 1u) {
        return false;
    }
    char *dst = plan->env[plan->env_count];
    memcpy(dst, key, kl);
    dst[kl] = '=';
    memcpy(dst + kl + 1u, val, vl + 1u);
    plan->env_count++;
    return true;
}

/*
 * Contract: kira_gpu_vendor_from_id
 *   requires:   none.
 *   ensures:    maps PCI vendor ID to kira_gpu_vendor_t enum (or KIRA_GPU_VENDOR_OTHER/UNKNOWN).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_gpu_vendor_t kira_gpu_vendor_from_id(uint16_t vendor_id) {
    switch (vendor_id) {
        case KIRA_PCI_VENDOR_NVIDIA: return KIRA_GPU_VENDOR_NVIDIA;
        case KIRA_PCI_VENDOR_AMD:    return KIRA_GPU_VENDOR_AMD;
        case KIRA_PCI_VENDOR_INTEL:  return KIRA_GPU_VENDOR_INTEL;
        case KIRA_PCI_VENDOR_VIRTIO: return KIRA_GPU_VENDOR_VIRTIO;
        case KIRA_PCI_VENDOR_QEMU:   return KIRA_GPU_VENDOR_QEMU;
        default:                     return KIRA_GPU_VENDOR_UNKNOWN;
    }
}

/*
 * Contract: kira_gpu_vendor_name
 *   requires:   none.
 *   ensures:    returns non-NULL static vendor name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_gpu_vendor_name(kira_gpu_vendor_t vendor) {
    switch (vendor) {
        case KIRA_GPU_VENDOR_NVIDIA: return "NVIDIA";
        case KIRA_GPU_VENDOR_AMD:    return "AMD";
        case KIRA_GPU_VENDOR_INTEL:  return "Intel";
        case KIRA_GPU_VENDOR_VIRTIO: return "VirtIO";
        case KIRA_GPU_VENDOR_QEMU:   return "QEMU";
        default:                     return "Unknown";
    }
}

/*
 * Contract: kira_game_runner_name
 *   requires:   none.
 *   ensures:    returns non-NULL static runner name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_game_runner_name(kira_game_runner_t runner) {
    switch (runner) {
        case KIRA_RUNNER_PROTON: return "Proton";
        case KIRA_RUNNER_WINE:   return "Wine";
        default:                 return "None";
    }
}

/*
 * Contract: kira_gaming_scan_gpus
 *   requires:   out_gpus != NULL and max_gpus > 0.
 *   ensures:    rejects '..' traversal and control bytes in pci_sysfs_dir, scans PCI sysfs display devices, bounds reads, and sorts deterministically by BDF.
 *   terminates: bounded by directory entries and max_gpus.
 *   effects:    reads sysfs files and writes out_gpus[0..count).
 */
size_t kira_gaming_scan_gpus(const char *pci_sysfs_dir,
                             kira_gpu_info_t *out_gpus,
                             size_t max_gpus) {
    if (!out_gpus || max_gpus == 0) {
        return 0;
    }
    const char *root = (pci_sysfs_dir && pci_sysfs_dir[0] != '\0')
                           ? pci_sysfs_dir
                           : KIRA_DEFAULT_PCI_SYSFS_DIR;
    if (path_has_dotdot_segment(root) || has_ascii_control_char(root)) {
        return 0;
    }

    DIR *dir = opendir(root);
    if (!dir) {
        return 0;
    }

    size_t count = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL && count < max_gpus) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char dev_dir[KIRA_GAMING_PATH_MAX];
        char class_path[KIRA_GAMING_PATH_MAX];
        char vendor_path[KIRA_GAMING_PATH_MAX];
        char device_path[KIRA_GAMING_PATH_MAX];

        if (!path_join(dev_dir, sizeof(dev_dir), root, ent->d_name)) {
            continue;
        }
        if (!path_join(class_path, sizeof(class_path), dev_dir, "class")) {
            continue;
        }

        uint32_t class_code = 0;
        if (!read_hex_u32_file(class_path, &class_code)) {
            continue;
        }

        uint32_t base_sub = (class_code > 0xFFFFu)
                                ? ((class_code >> 8) & 0xFFFFu)
                                : (class_code & 0xFFFFu);
        if (base_sub != KIRA_PCI_CLASS_VGA && base_sub != KIRA_PCI_CLASS_3D) {
            continue;
        }

        uint32_t vendor_val = 0;
        uint32_t device_val = 0;
        if (!path_join(vendor_path, sizeof(vendor_path), dev_dir, "vendor") ||
            !read_hex_u32_file(vendor_path, &vendor_val)) {
            continue;
        }
        if (path_join(device_path, sizeof(device_path), dev_dir, "device")) {
            (void)read_hex_u32_file(device_path, &device_val);
        }

        kira_gpu_info_t *gpu = &out_gpus[count];
        memset(gpu, 0, sizeof(*gpu));
        str_copy(gpu->bdf, sizeof(gpu->bdf), ent->d_name);
        gpu->vendor_id = (uint16_t)(vendor_val & 0xFFFFu);
        gpu->device_id = (uint16_t)(device_val & 0xFFFFu);
        gpu->class_code = class_code;
        gpu->vendor = kira_gpu_vendor_from_id(gpu->vendor_id);
        gpu->is_3d_controller = (base_sub == KIRA_PCI_CLASS_3D);
        gpu->is_virtual = (gpu->vendor == KIRA_GPU_VENDOR_VIRTIO ||
                           gpu->vendor == KIRA_GPU_VENDOR_QEMU);
        read_pci_driver_name(dev_dir, gpu->driver, sizeof(gpu->driver));
        count++;
    }

    closedir(dir);

    if (count > 1) {
        qsort(out_gpus, count, sizeof(out_gpus[0]), compare_gpus);
    }
    return count;
}

/*
 * Contract: kira_gaming_scan_vulkan_icds
 *   requires:   out_icds != NULL and max_icds > 0.
 *   ensures:    rejects '..' traversal and control bytes in vulkan_icd_dir and library_path, reads regular .json ICD files via openat(O_NOFOLLOW),
 *               and sorts deterministically by filename.
 *   terminates: bounded by directory entries and max_icds.
 *   effects:    reads ICD JSON files and writes out_icds[0..count).
 */
size_t kira_gaming_scan_vulkan_icds(const char *vulkan_icd_dir,
                                    kira_vulkan_icd_t *out_icds,
                                    size_t max_icds) {
    if (!out_icds || max_icds == 0) {
        return 0;
    }
    const char *root = (vulkan_icd_dir && vulkan_icd_dir[0] != '\0')
                           ? vulkan_icd_dir
                           : KIRA_DEFAULT_VULKAN_ICD_DIR;
    if (path_has_dotdot_segment(root) || has_ascii_control_char(root)) {
        return 0;
    }

    DIR *dir = opendir(root);
    if (!dir) {
        return 0;
    }
    int dfd = dirfd(dir);
    if (dfd < 0) {
        closedir(dir);
        return 0;
    }

    size_t count = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL && count < max_icds) {
        if (ent->d_name[0] == '.' || !str_ends_with_ci(ent->d_name, ".json")) {
            continue;
        }
        char full_path[KIRA_GAMING_PATH_MAX];
        if (!path_join(full_path, sizeof(full_path), root, ent->d_name)) {
            continue;
        }
        if (has_ascii_control_char(full_path)) {
            continue;
        }

        char json_buf[4096];
        if (!read_small_file_at(dfd, ent->d_name, json_buf, sizeof(json_buf))) {
            continue;
        }

        char lib_path[KIRA_GAMING_PATH_MAX];
        lib_path[0] = '\0';
        if (!json_extract_string(json_buf, "library_path", lib_path, sizeof(lib_path)) ||
            lib_path[0] == '\0' || has_ascii_control_char(lib_path) ||
            path_has_dotdot_segment(lib_path)) {
            continue;
        }

        kira_vulkan_icd_t *icd = &out_icds[count];
        memset(icd, 0, sizeof(*icd));
        if (!str_copy(icd->filename, sizeof(icd->filename), ent->d_name) ||
            !str_copy(icd->icd_path, sizeof(icd->icd_path), full_path) ||
            !str_copy(icd->library_path, sizeof(icd->library_path), lib_path)) {
            memset(icd, 0, sizeof(*icd));
            continue;
        }
        if (json_extract_string(json_buf, "api_version",
                                icd->api_version, sizeof(icd->api_version)) &&
            has_ascii_control_char(icd->api_version)) {
            icd->api_version[0] = '\0';
        }
        icd->is_software = is_software_icd(icd->filename, icd->library_path);
        icd->vendor_hint = infer_icd_vendor(icd->filename, icd->library_path);
        count++;
    }

    closedir(dir);

    if (count > 1) {
        qsort(out_icds, count, sizeof(out_icds[0]), compare_icds);
    }
    return count;
}

/*
 * Contract: kira_gaming_scan_tools
 *   requires:   out != NULL (no-op if NULL); bin_search_path optional.
 *   ensures:    probes known gaming helper binaries without shell execution and populates *out.
 *   terminates: bounded by PATH entry count and fixed tool list.
 *   effects:    reads filesystem via access(); mutates *out.
 */
void kira_gaming_scan_tools(const char *bin_search_path,
                            kira_gaming_tools_t *out_tools) {
    if (!out_tools) {
        return;
    }
    memset(out_tools, 0, sizeof(*out_tools));

    const char *path_env = bin_search_path ? bin_search_path : getenv("PATH");
    if (!path_env || path_env[0] == '\0') {
        return;
    }

    out_tools->has_proton = find_binary_in_search_path(
        path_env, "proton", out_tools->proton_path, sizeof(out_tools->proton_path));

    out_tools->has_wine = find_binary_in_search_path(
        path_env, "wine", out_tools->wine_path, sizeof(out_tools->wine_path));
    if (!out_tools->has_wine) {
        out_tools->has_wine = find_binary_in_search_path(
            path_env, "wine64", out_tools->wine_path, sizeof(out_tools->wine_path));
    }

    out_tools->has_gamemode = find_binary_in_search_path(
        path_env, "gamemoderun", out_tools->gamemode_path, sizeof(out_tools->gamemode_path));
}

/*
 * Contract: gpu_priority_score
 *   requires:   gpu != NULL.
 *   ensures:    returns deterministic integer priority score (discrete > iGPU > virtual).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int gpu_priority_score(const kira_gpu_info_t *gpu) {
    int score = 0;
    switch (gpu->vendor) {
        case KIRA_GPU_VENDOR_NVIDIA: score = 100; break;
        case KIRA_GPU_VENDOR_AMD:    score = 95;  break;
        case KIRA_GPU_VENDOR_INTEL:  score = 70;  break;
        case KIRA_GPU_VENDOR_VIRTIO: score = 40;  break;
        case KIRA_GPU_VENDOR_QEMU:   score = 30;  break;
        default:                     score = 10;  break;
    }
    if (gpu->is_3d_controller) {
        score += 5;
    }
    return score;
}

/*
 * Contract: kira_gaming_pick_primary_gpu
 *   requires:   gpus != NULL when count > 0.
 *   ensures:    returns index in [0, count) of best GPU (discrete preferred) or -1 if none.
 *   terminates: bounded by min(count, KIRA_GAMING_MAX_GPUS).
 *   effects:    none (pure).
 */
int kira_gaming_pick_primary_gpu(const kira_gpu_info_t *gpus, size_t count) {
    if (!gpus || count == 0) {
        return -1;
    }
    size_t limit = (count > (size_t)INT_MAX) ? (size_t)INT_MAX : count;
    int best_idx = 0;
    int best_score = gpu_priority_score(&gpus[0]);
    for (size_t i = 1; i < limit; ++i) {
        int s = gpu_priority_score(&gpus[i]);
        if (s > best_score) {
            best_score = s;
            best_idx = (int)i;
        }
    }
    return best_idx;
}

/*
 * Contract: kira_gaming_pick_vulkan_icd
 *   requires:   env != NULL (returns -1 if NULL).
 *   ensures:    returns index in [0, env->icd_count) matching primary GPU vendor or -1.
 *   terminates: bounded by min(env->icd_count, KIRA_GAMING_MAX_ICDS).
 *   effects:    none (pure).
 */
int kira_gaming_pick_vulkan_icd(const kira_gaming_env_t *env) {
    if (!env || env->icd_count == 0 || env->icd_count > KIRA_GAMING_MAX_ICDS) {
        return -1;
    }

    kira_gpu_vendor_t target_vendor = KIRA_GPU_VENDOR_UNKNOWN;
    if (env->gpu_count <= KIRA_GAMING_MAX_GPUS &&
        env->primary_gpu_index >= 0 &&
        (size_t)env->primary_gpu_index < env->gpu_count) {
        target_vendor = env->gpus[env->primary_gpu_index].vendor;
    }

    /* 1a. Prefer Vulkan 1.2+ hardware ICD matching the primary GPU vendor */
    if (target_vendor != KIRA_GPU_VENDOR_UNKNOWN) {
        for (size_t i = 0; i < env->icd_count; ++i) {
            if (env->icds[i].vendor_hint == target_vendor &&
                icd_supports_vulkan_1_2(&env->icds[i])) {
                return (int)i;
            }
        }
        /* 1b. Fall back to any hardware ICD matching the primary GPU vendor */
        for (size_t i = 0; i < env->icd_count; ++i) {
            if (!env->icds[i].is_software && env->icds[i].vendor_hint == target_vendor) {
                return (int)i;
            }
        }
    }

    /* 2a. Fall back to any Vulkan 1.2+ hardware ICD */
    for (size_t i = 0; i < env->icd_count; ++i) {
        if (icd_supports_vulkan_1_2(&env->icds[i])) {
            return (int)i;
        }
    }

    /* 2b. Fall back to any hardware ICD */
    for (size_t i = 0; i < env->icd_count; ++i) {
        if (!env->icds[i].is_software) {
            return (int)i;
        }
    }

    /* 3. Fall back to software ICD (e.g. Lavapipe) */
    return 0;
}

/*
 * Contract: kira_gaming_detect
 *   requires:   out_env != NULL.
 *   ensures:    populates GPU, Vulkan ICD, and runner tool discovery into *out_env.
 *   terminates: bounded by KIRA_GAMING_MAX_GPUS and KIRA_GAMING_MAX_ICDS.
 *   effects:    reads sysfs/ICD/PATH entries and writes *out_env.
 */
int kira_gaming_detect(const kira_gaming_probe_cfg_t *cfg,
                       kira_gaming_env_t *out_env) {
    if (!out_env) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    memset(out_env, 0, sizeof(*out_env));
    out_env->primary_gpu_index = -1;

    const char *pci_dir = cfg ? cfg->pci_sysfs_dir : NULL;
    const char *icd_dir = cfg ? cfg->vulkan_icd_dir : NULL;
    const char *bin_path = cfg ? cfg->bin_search_path : NULL;

    out_env->gpu_count = kira_gaming_scan_gpus(pci_dir, out_env->gpus, KIRA_GAMING_MAX_GPUS);
    out_env->primary_gpu_index = kira_gaming_pick_primary_gpu(out_env->gpus, out_env->gpu_count);

    out_env->icd_count = kira_gaming_scan_vulkan_icds(icd_dir, out_env->icds, KIRA_GAMING_MAX_ICDS);
    out_env->has_vulkan = (out_env->icd_count > 0);
    for (size_t i = 0; i < out_env->icd_count; ++i) {
        if (!out_env->icds[i].is_software) {
            out_env->has_hw_vulkan = true;
            break;
        }
    }

    kira_gaming_scan_tools(bin_path, &out_env->tools);
    return KIRA_GAMING_OK;
}

/*
 * Contract: kira_gaming_build_launch_plan
 *   requires:   env != NULL, req != NULL, out_plan != NULL, valid counts and .exe path.
 *   ensures:    validates paths/args against control bytes and '..' traversal before
 *               assembling bounded argv and env arrays.
 *   terminates: bounded by KIRA_GAMING_MAX_ARGV and KIRA_GAMING_MAX_ENV.
 *   effects:    writes *out_plan only.
 */
int kira_gaming_build_launch_plan(const kira_gaming_env_t *env,
                                  const kira_game_launch_req_t *req,
                                  kira_launch_plan_t *out_plan) {
    if (!env || !req || !out_plan || !req->exe_path || req->exe_path[0] == '\0') {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (env->gpu_count > KIRA_GAMING_MAX_GPUS ||
        env->icd_count > KIRA_GAMING_MAX_ICDS) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    const size_t max_game_args = sizeof(req->game_args) / sizeof(req->game_args[0]);
    if (req->game_arg_count > max_game_args) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (req->exe_path[0] == '-' ||
        has_ascii_control_char(req->exe_path) || path_has_dotdot_segment(req->exe_path)) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (req->compat_data_dir &&
        (has_ascii_control_char(req->compat_data_dir) ||
         path_has_dotdot_segment(req->compat_data_dir))) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < req->game_arg_count; ++i) {
        if (req->game_args[i] && has_ascii_control_char(req->game_args[i])) {
            return KIRA_GAMING_ERR_INVALID_ARG;
        }
    }
    if (!str_ends_with_ci(req->exe_path, ".exe")) {
        return KIRA_GAMING_ERR_NOT_EXE;
    }

    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->gpu_index = (env->primary_gpu_index >= 0 &&
                           (size_t)env->primary_gpu_index < env->gpu_count)
                              ? env->primary_gpu_index
                              : -1;
    out_plan->icd_index = kira_gaming_pick_vulkan_icd(env);

    /* Choose Proton or Wine runner */
    bool has_valid_proton = (env->tools.has_proton && env->tools.proton_path[0] != '\0');
    bool has_valid_wine = (env->tools.has_wine && env->tools.wine_path[0] != '\0');
    if (req->prefer_proton && has_valid_proton) {
        out_plan->runner = KIRA_RUNNER_PROTON;
    } else if (has_valid_wine) {
        out_plan->runner = KIRA_RUNNER_WINE;
    } else if (has_valid_proton) {
        out_plan->runner = KIRA_RUNNER_PROTON;
    } else {
        return KIRA_GAMING_ERR_NO_RUNNER;
    }

    const kira_gpu_info_t *primary_gpu = (out_plan->gpu_index >= 0)
                                             ? &env->gpus[out_plan->gpu_index]
                                             : NULL;
    bool legacy_intel = (primary_gpu != NULL && is_legacy_intel_gpu(primary_gpu));
    bool has_vk12_icd = (out_plan->icd_index >= 0 &&
                         (size_t)out_plan->icd_index < env->icd_count &&
                         icd_supports_vulkan_1_2(&env->icds[out_plan->icd_index]));

    out_plan->uses_gamemode = (req->use_gamemode &&
                               env->tools.has_gamemode &&
                               env->tools.gamemode_path[0] != '\0');
    out_plan->uses_vulkan = (req->enable_dxvk && has_vk12_icd && !legacy_intel);
    out_plan->uses_wined3d_fallback = !out_plan->uses_vulkan;

    /* Validate caller-supplied runner & wrapper paths before assembling argv */
    if (out_plan->uses_gamemode) {
        if (has_ascii_control_char(env->tools.gamemode_path) ||
            path_has_dotdot_segment(env->tools.gamemode_path)) {
            return KIRA_GAMING_ERR_INVALID_ARG;
        }
        if (!plan_push_arg(out_plan, env->tools.gamemode_path)) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }
    if (out_plan->runner == KIRA_RUNNER_PROTON) {
        if (has_ascii_control_char(env->tools.proton_path) ||
            path_has_dotdot_segment(env->tools.proton_path)) {
            return KIRA_GAMING_ERR_INVALID_ARG;
        }
        if (!plan_push_arg(out_plan, env->tools.proton_path) ||
            !plan_push_arg(out_plan, "run") ||
            !plan_push_arg(out_plan, req->exe_path)) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    } else {
        if (has_ascii_control_char(env->tools.wine_path) ||
            path_has_dotdot_segment(env->tools.wine_path)) {
            return KIRA_GAMING_ERR_INVALID_ARG;
        }
        if (!plan_push_arg(out_plan, env->tools.wine_path) ||
            !plan_push_arg(out_plan, req->exe_path)) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }

    for (size_t i = 0; i < req->game_arg_count; ++i) {
        if (req->game_args[i] && req->game_args[i][0] != '\0') {
            if (!plan_push_arg(out_plan, req->game_args[i])) {
                return KIRA_GAMING_ERR_BUFFER_FULL;
            }
        }
    }

    /* Assemble environment variables */
    const char *compat_dir = (req->compat_data_dir && req->compat_data_dir[0] != '\0')
                                 ? req->compat_data_dir
                                 : "/var/lib/kira/compatdata/default";
    if (out_plan->runner == KIRA_RUNNER_PROTON) {
        if (!plan_push_env(out_plan, "STEAM_COMPAT_DATA_PATH", compat_dir) ||
            !plan_push_env(out_plan, "STEAM_COMPAT_CLIENT_INSTALL_PATH", "/var/lib/kira/steam")) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    } else {
        if (!plan_push_env(out_plan, "WINEPREFIX", compat_dir)) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }

    if (out_plan->icd_index >= 0 && (size_t)out_plan->icd_index < env->icd_count &&
        env->icds[out_plan->icd_index].icd_path[0] != '\0') {
        if (path_has_dotdot_segment(env->icds[out_plan->icd_index].icd_path)) {
            return KIRA_GAMING_ERR_INVALID_ARG;
        }
        if (!plan_push_env(out_plan, "VK_ICD_FILENAMES",
                           env->icds[out_plan->icd_index].icd_path)) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }

    if (out_plan->uses_wined3d_fallback) {
        if (out_plan->runner == KIRA_RUNNER_PROTON) {
            if (!plan_push_env(out_plan, "PROTON_USE_WINED3D", "1")) {
                return KIRA_GAMING_ERR_BUFFER_FULL;
            }
        } else {
            if (!plan_push_env(out_plan, "WINEDLLOVERRIDES", "d3d9,d3d10core,d3d11,dxgi=b") ||
                !plan_push_env(out_plan, "WINE_D3D_CONFIG", "renderer=gl")) {
                return KIRA_GAMING_ERR_BUFFER_FULL;
            }
        }
    }

    if (req->enable_esync) {
        if (!plan_push_env(out_plan, "WINEESYNC", "1")) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }
    if (req->enable_fsync) {
        if (!plan_push_env(out_plan, "WINEFSYNC", "1")) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
    }

    /* GPU vendor-specific optimizations */
    if (primary_gpu != NULL) {
        switch (primary_gpu->vendor) {
            case KIRA_GPU_VENDOR_NVIDIA:
                if (!plan_push_env(out_plan, "__NV_PRIME_RENDER_OFFLOAD", "1") ||
                    !plan_push_env(out_plan, "__GLX_VENDOR_LIBRARY_NAME", "nvidia")) {
                    return KIRA_GAMING_ERR_BUFFER_FULL;
                }
                if (out_plan->runner == KIRA_RUNNER_PROTON && out_plan->uses_vulkan) {
                    if (!plan_push_env(out_plan, "PROTON_ENABLE_NVAPI", "1")) {
                        return KIRA_GAMING_ERR_BUFFER_FULL;
                    }
                }
                break;
            case KIRA_GPU_VENDOR_AMD:
                if (out_plan->uses_vulkan) {
                    if (!plan_push_env(out_plan, "RADV_PERFTEST", "gpl")) {
                        return KIRA_GAMING_ERR_BUFFER_FULL;
                    }
                }
                break;
            case KIRA_GPU_VENDOR_INTEL:
                if (!plan_push_env(out_plan, "MESA_LOADER_DRIVER_OVERRIDE",
                                   legacy_intel ? "crocus" : "iris")) {
                    return KIRA_GAMING_ERR_BUFFER_FULL;
                }
                break;
            case KIRA_GPU_VENDOR_VIRTIO:
            case KIRA_GPU_VENDOR_QEMU:
            case KIRA_GPU_VENDOR_UNKNOWN:
            default:
                break;
        }
    }

    return KIRA_GAMING_OK;
}

/*
 * Contract: kira_gaming_format_report
 *   requires:   env != NULL && buf != NULL && buf_cap > 0.
 *   ensures:    writes NUL-terminated summary into buf[0..buf_cap) without truncation overflow.
 *   terminates: bounded by gpu_count and icd_count.
 *   effects:    mutates buf[0..buf_cap).
 */
int kira_gaming_format_report(const kira_gaming_env_t *env,
                              char *buf,
                              size_t buf_cap) {
    if (!env || !buf || buf_cap == 0 ||
        env->gpu_count > KIRA_GAMING_MAX_GPUS ||
        env->icd_count > KIRA_GAMING_MAX_ICDS) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }

    size_t pos = 0;
    int n = snprintf(buf + pos, buf_cap - pos,
                     "KiraOS Gaming Runtime Report\n"
                     "GPUs: %zu (primary=%d)\n",
                     env->gpu_count, env->primary_gpu_index);
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    pos += (size_t)n;

    for (size_t i = 0; i < env->gpu_count; ++i) {
        const kira_gpu_info_t *g = &env->gpus[i];
        n = snprintf(buf + pos, buf_cap - pos,
                     "  [%zu] %s vendor=%s (0x%04x:0x%04x) class=0x%06x type=%s driver=%s\n",
                     i, g->bdf, kira_gpu_vendor_name(g->vendor),
                     (unsigned int)g->vendor_id, (unsigned int)g->device_id,
                     (unsigned int)g->class_code,
                     g->is_3d_controller ? "3D" : "VGA",
                     g->driver[0] ? g->driver : "none");
        if (n < 0 || (size_t)n >= buf_cap - pos) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, buf_cap - pos,
                 "Vulkan ICDs: %zu (hw=%s)\n",
                 env->icd_count, env->has_hw_vulkan ? "yes" : "no");
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    pos += (size_t)n;

    for (size_t i = 0; i < env->icd_count; ++i) {
        const kira_vulkan_icd_t *icd = &env->icds[i];
        n = snprintf(buf + pos, buf_cap - pos,
                     "  [%zu] %s api=%s vendor=%s sw=%s lib=%s\n",
                     i, icd->filename,
                     icd->api_version[0] ? icd->api_version : "unknown",
                     kira_gpu_vendor_name(icd->vendor_hint),
                     icd->is_software ? "yes" : "no",
                     icd->library_path);
        if (n < 0 || (size_t)n >= buf_cap - pos) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, buf_cap - pos,
                 "Tools: proton=%s wine=%s gamemoderun=%s\n",
                 env->tools.has_proton ? env->tools.proton_path : "missing",
                 env->tools.has_wine ? env->tools.wine_path : "missing",
                 env->tools.has_gamemode ? env->tools.gamemode_path : "missing");
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    return KIRA_GAMING_OK;
}

/*
 * Contract: kira_gaming_format_plan
 *   requires:   plan != NULL && buf != NULL && buf_cap > 0.
 *   ensures:    writes NUL-terminated launch plan summary into buf[0..buf_cap).
 *   terminates: bounded by env_count and argv_count.
 *   effects:    mutates buf[0..buf_cap).
 */
int kira_gaming_format_plan(const kira_launch_plan_t *plan,
                            char *buf,
                            size_t buf_cap) {
    if (!plan || !buf || buf_cap == 0 ||
        plan->env_count > KIRA_GAMING_MAX_ENV ||
        plan->argc > KIRA_GAMING_MAX_ARGV) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }

    size_t pos = 0;
    int n = snprintf(buf + pos, buf_cap - pos,
                     "Runner: %s | GameMode: %s | Vulkan/DXVK: %s\nEnv:\n",
                     kira_game_runner_name(plan->runner),
                     plan->uses_gamemode ? "on" : "off",
                     plan->uses_vulkan ? "on" : "wined3d-fallback");
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    pos += (size_t)n;

    for (size_t i = 0; i < plan->env_count; ++i) {
        n = snprintf(buf + pos, buf_cap - pos, "  %s\n", plan->env[i]);
        if (n < 0 || (size_t)n >= buf_cap - pos) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, buf_cap - pos, "Cmd:");
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    pos += (size_t)n;

    for (size_t i = 0; i < plan->argc; ++i) {
        n = snprintf(buf + pos, buf_cap - pos, " %s", plan->argv[i]);
        if (n < 0 || (size_t)n >= buf_cap - pos) {
            return KIRA_GAMING_ERR_BUFFER_FULL;
        }
        pos += (size_t)n;
    }

    n = snprintf(buf + pos, buf_cap - pos, "\n");
    if (n < 0 || (size_t)n >= buf_cap - pos) {
        return KIRA_GAMING_ERR_BUFFER_FULL;
    }
    return KIRA_GAMING_OK;
}

/*
 * Contract: kira_gaming_select_sync_backend
 *   requires:   none.
 *   ensures:    selects highest-priority available sync backend (NTSYNC -> FSYNC -> ESYNC -> NONE).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_sync_backend_t kira_gaming_select_sync_backend(int has_dev_ntsync,
                                                    int has_futex_waitv) {
    if (has_dev_ntsync) {
        return KIRA_SYNC_NTSYNC;
    }
    if (has_futex_waitv) {
        return KIRA_SYNC_FSYNC;
    }
    return KIRA_SYNC_ESYNC;
}

/*
 * Contract: kira_gaming_sync_backend_name
 *   requires:   none.
 *   ensures:    returns non-NULL static backend name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_gaming_sync_backend_name(kira_sync_backend_t b) {
    switch (b) {
        case KIRA_SYNC_NTSYNC: return "ntsync";
        case KIRA_SYNC_FSYNC:  return "fsync";
        case KIRA_SYNC_ESYNC:  return "esync";
        default:               return "unknown";
    }
}

/*
 * Contract: kira_gaming_validate_cache_path
 *   requires:   path != NULL.
 *   ensures:    returns 0 iff path is non-empty, <= 255 bytes, and free of '..' traversal,
 *               control characters, and shell metacharacters; -1 otherwise.
 *   terminates: bounded by 256 bytes.
 *   effects:    none (pure).
 */
int kira_gaming_validate_cache_path(const char *path) {
    if (!path || path[0] == '\0') {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (strnlen(path, KIRA_GAMING_PATH_MAX) >= KIRA_GAMING_PATH_MAX) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (strstr(path, "..") != NULL) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    if (has_ascii_control_char(path) || has_shell_metachar(path)) {
        return KIRA_GAMING_ERR_INVALID_ARG;
    }
    return KIRA_GAMING_OK;
}

/*
 * Contract: kira_gaming_validate_shader_cache_path
 *   requires:   path != NULL.
 *   ensures:    accepts only absolute non-symlink paths without control/metachars,
 *               '.' / '..' segments, or /tmp, /var/tmp, /dev/shm prefixes.
 *   terminates: bounded by strlen(path).
 *   effects:    calls lstat(path) only.
 */
int kira_gaming_validate_shader_cache_path(const char *path) {
    if (!path || path[0] != '/') {
        return -EINVAL;
    }
    if (has_ascii_control_char(path) || has_shell_metachar(path)) {
        return -EINVAL;
    }

    if (path_has_dir_segment_prefix(path, "tmp", NULL) ||
        path_has_dir_segment_prefix(path, "var", "tmp")) {
        return -EINVAL;
    }

    if (path_has_dotdot_segment(path) || path_has_dot_segment(path)) {
        return -EINVAL;
    }

    struct stat st;
    if (lstat(path, &st) == 0) {
        if (S_ISLNK(st.st_mode)) {
            return -ELOOP;
        }
    } else if (errno == ELOOP) {
        return -ELOOP;
    }

    if (path_has_dir_segment_prefix(path, "dev", "shm")) {
        return -EINVAL;
    }

    return 0;
}

/*
 * Contract: kira_gaming_w29_selftest
 *   requires:   none.
 *   ensures:    verifies shader-cache path traversal and unsafe-prefix rejection (0 = pass).
 *   terminates: bounded by 14 fixed test cases.
 *   effects:    calls lstat() on test paths.
 */
int kira_gaming_w29_selftest(void) {
    if (kira_gaming_validate_shader_cache_path(NULL) != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("cache/shaders") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("./mesa_shader_cache") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/home/kira/.cache/../etc") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/home/kira/..") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/..") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/tmp") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/tmp/shader_cache") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/var/tmp") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/var/tmp/dxvk_cache") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/var//tmp/dxvk_cache") != -EINVAL) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/home/kira/.cache/mesa_shader_cache") != 0) {
        return -1;
    }
    if (kira_gaming_validate_shader_cache_path("/var/cache/kira/shaders/1001") != 0) {
        return -1;
    }
    return 0;
}

/*
 * Contract: kira_gaming_probe_futex_waitv
 *   requires:   none.
 *   ensures:    returns 1 if SYS_futex_waitv is supported by host kernel, 0 otherwise.
 *   terminates: O(1).
 *   effects:    issues one zero-count probe syscall; no user state mutation.
 */
int kira_gaming_probe_futex_waitv(void) {
    errno = 0;
    long rc = syscall(SYS_futex_waitv, NULL, 0U, 0U, NULL, 0);
    return (rc == -1 && errno == EINVAL) ? 1 : 0;
}

/*
 * Contract: kira_gaming_futex_waitv_bounded
 *   requires:   v != NULL, 1 <= nr <= KIRA_FUTEX_WAITV_MAX, 1 <= max_ms <= KIRA_FUTEX_WAITV_MAX_MS,
 *               and v[i].reserved == 0 for all i < nr.
 *   ensures:    invokes SYS_futex_waitv with a bounded CLOCK_MONOTONIC deadline.
 *   terminates: bounded by max_ms timeout.
 *   effects:    reads monotonic clock and invokes SYS_futex_waitv.
 */
int kira_gaming_futex_waitv_bounded(const kira_futex_waitv_t *v,
                                    uint32_t nr,
                                    uint32_t max_ms) {
    if (!v || nr == 0U || nr > KIRA_FUTEX_WAITV_MAX ||
        max_ms == 0U || max_ms > KIRA_FUTEX_WAITV_MAX_MS) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < nr; ++i) {
        if (v[i].reserved != 0U) {
            return -EINVAL;
        }
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -errno;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
        return -EOVERFLOW;
    }
    ts.tv_sec += (time_t)(max_ms / 1000U);
    ts.tv_nsec += (long)((max_ms % 1000U) * 1000000UL);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    errno = 0;
    long rc = syscall(SYS_futex_waitv, v, nr, 0U, &ts, CLOCK_MONOTONIC);
    if (rc < 0) {
        return (errno != 0) ? -errno : -EIO;
    }
    return (int)rc;
}

/*
 * Contract: kira_gaming_w30_selftest
 *   requires:   none.
 *   ensures:    verifies bounded futex_waitv argument validation and probe (0 = pass).
 *   terminates: bounded by 1 ms timeout.
 *   effects:    invokes SYS_futex_waitv when supported.
 */
int kira_gaming_w30_selftest(void) {
    uint32_t futex_word = 0U;
    kira_futex_waitv_t w = { 1ULL, (uint64_t)(uintptr_t)&futex_word, 2U | 128U, 0U };
    if (kira_gaming_futex_waitv_bounded(NULL, 1U, 1U) != -EINVAL) return -1;
    if (kira_gaming_futex_waitv_bounded(&w, 0U, 1U) != -EINVAL) return -1;
    if (kira_gaming_futex_waitv_bounded(&w, 17U, 1U) != -EINVAL) return -1;
    if (kira_gaming_futex_waitv_bounded(&w, 1U, 0U) != -EINVAL) return -1;
    if (kira_gaming_futex_waitv_bounded(&w, 1U, 5001U) != -EINVAL) return -1;
    if (kira_gaming_probe_futex_waitv() == 1) {
        int rc = kira_gaming_futex_waitv_bounded(&w, 1U, 1U);
        if (rc != -EAGAIN && rc != -ETIMEDOUT) return -1;
    }
    return 0;
}

/*
 * Contract: kira_gaming_probe_ntsync
 *   requires:   none.
 *   ensures:    returns 1 iff /dev/ntsync is accessible as a character device, 0 otherwise.
 *   terminates: O(1) open/fstat/close.
 *   effects:    read-only device probe.
 */
int kira_gaming_probe_ntsync(void) {
    int fd = open("/dev/ntsync", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return 0;
    }
    struct stat st;
    int ok = (fstat(fd, &st) == 0 && S_ISCHR(st.st_mode)) ? 1 : 0;
    close(fd);
    return ok;
}

/*
 * Contract: kira_gaming_score_sync_health_i8
 *   requires:   none.
 *   ensures:    computes 0-float INT8 Q7 sync/thermal health score in [0, 127]
 *               (0 = optimal, >= 64 = throttle, 127 = fail-closed critical/invalid).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int8_t kira_gaming_score_sync_health_i8(kira_sync_backend_t backend,
                                        int32_t temp_mc,
                                        uint32_t waiter_count,
                                        bool on_battery) {
    if (temp_mc < KIRA_GAMING_TEMP_MIN_MC || temp_mc > KIRA_GAMING_TEMP_MAX_MC ||
        temp_mc >= KIRA_GAMING_TEMP_CUTOFF_MC || waiter_count > KIRA_GAMING_WAITV_L3_MAX) {
        return (int8_t)127;
    }

    int32_t score = 0;
    switch (backend) {
        case KIRA_SYNC_NTSYNC: score = 0;  break;
        case KIRA_SYNC_FSYNC:  score = 12; break;
        case KIRA_SYNC_ESYNC:  score = 28; break;
        default:               return (int8_t)127;
    }

    if (temp_mc >= 75000) {
        score += ((temp_mc - 75000) * 48) / 17000;
    }
    score += (int32_t)((waiter_count * 24U) / KIRA_GAMING_WAITV_L3_MAX);
    if (on_battery) {
        score += 12;
    }

    if (score < 0) {
        return (int8_t)0;
    }
    if (score > 127) {
        return (int8_t)127;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_gaming_backoff_us_i8
 *   requires:   none.
 *   ensures:    returns 0-float bounded spin/wait backoff in [10, 4000] microseconds.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
uint32_t kira_gaming_backoff_us_i8(int8_t health_q7, uint32_t attempt) {
    uint32_t clamped_q7 = (health_q7 <= 0) ? 0U : (uint32_t)health_q7;
    uint32_t shift = (attempt > 6U) ? 6U : attempt;
    uint32_t base_us = 10U << shift;
    uint32_t scaled_us = base_us + ((base_us * clamped_q7) >> 6);
    return (scaled_us > 4000U) ? 4000U : scaled_us;
}

/*
 * Contract: kira_gaming_wait_many_l3
 *   requires:   v != NULL, 1 <= nr <= KIRA_GAMING_WAITV_L3_MAX (128),
 *               1 <= max_ms <= KIRA_FUTEX_WAITV_MAX_MS, v[i].reserved == 0.
 *   ensures:    stages <= 16 waiters on stack and 17..128 waiters in a 2 MiB
 *               HugePage-backed arena (no 4 MiB cap) before invoking SYS_futex_waitv.
 *   terminates: bounded by max_ms timeout.
 *   effects:    may allocate/free HugePage arena; reads CLOCK_MONOTONIC; invokes SYS_futex_waitv.
 */
int kira_gaming_wait_many_l3(const kira_futex_waitv_t *v,
                             uint32_t nr,
                             uint32_t max_ms) {
    if (!v || nr == 0U || nr > KIRA_GAMING_WAITV_L3_MAX ||
        max_ms == 0U || max_ms > KIRA_FUTEX_WAITV_MAX_MS) {
        return -EINVAL;
    }
    for (uint32_t i = 0U; i < nr; ++i) {
        if (v[i].reserved != 0U) {
            return -EINVAL;
        }
    }

    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return -errno;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L) {
        return -EOVERFLOW;
    }
    ts.tv_sec += (time_t)(max_ms / 1000U);
    ts.tv_nsec += (long)((max_ms % 1000U) * 1000000UL);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }

    if (nr <= KIRA_FUTEX_WAITV_MAX) {
        kira_futex_waitv_t local_v[KIRA_FUTEX_WAITV_MAX];
        memcpy(local_v, v, (size_t)nr * sizeof(kira_futex_waitv_t));
        errno = 0;
        long rc = syscall(SYS_futex_waitv, local_v, nr, 0U, &ts, CLOCK_MONOTONIC);
        if (rc < 0) {
            return (errno != 0) ? -errno : -EIO;
        }
        return (int)rc;
    }

    size_t bytes = (size_t)nr * sizeof(kira_futex_waitv_t);
    kira_huge_buf_t arena = { 0 };
    if (!kira_huge_alloc_tier(bytes, KIRA_HUGE_TIER_2M, false, &arena) ||
        !kira_huge_truss_buf_valid(&arena, bytes)) {
        kira_huge_free(&arena);
        return -ENOMEM;
    }
    memcpy(arena.ptr, v, bytes);

    errno = 0;
    long rc = syscall(SYS_futex_waitv, arena.ptr, nr, 0U, &ts, CLOCK_MONOTONIC);
    int saved_err = errno;
    kira_huge_free(&arena);
    if (rc < 0) {
        return (saved_err != 0) ? -saved_err : -EIO;
    }
    return (int)rc;
}

/*
 * Contract: kira_gaming_l3_selftest
 *   requires:   none.
 *   ensures:    verifies 0-float INT8 sync/thermal guard, backoff, and 128-waiter
 *               HugePage-backed wait_many bounds (0 = pass).
 *   terminates: bounded by 1 ms timeout.
 *   effects:    invokes SYS_futex_waitv when supported.
 */
int kira_gaming_l3_selftest(void) {
    if (kira_gaming_score_sync_health_i8(KIRA_SYNC_NTSYNC, 60000, 1U, false) != 0) {
        return -1;
    }
    if (kira_gaming_score_sync_health_i8(KIRA_SYNC_NTSYNC, 92000, 1U, false) != 127) {
        return -2;
    }
    if (kira_gaming_score_sync_health_i8(KIRA_SYNC_ESYNC, 85000, 64U, true) < 64) {
        return -3;
    }
    if (kira_gaming_backoff_us_i8(0, 0U) != 10U ||
        kira_gaming_backoff_us_i8(127, 10U) != 1910U) {
        return -4;
    }

    uint32_t futex_words[128];
    kira_futex_waitv_t waiters[128];
    for (uint32_t i = 0U; i < 128U; ++i) {
        futex_words[i] = 0U;
        waiters[i].val = 1ULL;
        waiters[i].uaddr = (uint64_t)(uintptr_t)&futex_words[i];
        waiters[i].flags = 2U | 128U;
        waiters[i].reserved = 0U;
    }
    if (kira_gaming_wait_many_l3(waiters, 129U, 1U) != -EINVAL) {
        return -5;
    }
    if (kira_gaming_probe_futex_waitv() == 1) {
        int rc = kira_gaming_wait_many_l3(waiters, 128U, 1U);
        if (rc != -EAGAIN && rc != -ETIMEDOUT) {
            return -6;
        }
    }
    return 0;
}
