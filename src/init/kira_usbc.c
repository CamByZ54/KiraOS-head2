#define _POSIX_C_SOURCE 200809L

#include "kira_usbc.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* -------------------------------------------------------------------------
 * Internal string & file utilities
 * ------------------------------------------------------------------------- */

static bool is_dir_path(const char *path) {
    struct stat st;
    if (path == NULL || path[0] == '\0') {
        return false;
    }
    if (stat(path, &st) != 0) {
        return false;
    }
    return S_ISDIR(st.st_mode);
}

static int read_sysfs_line(const char *path, char *buf, size_t buf_size) {
    int fd;
    struct stat st;
    size_t n = 0U;

    if (path == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }
    buf[0] = '\0';

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    while (n < buf_size - 1U) {
        ssize_t r = read(fd, buf + n, (buf_size - 1U) - n);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            buf[0] = '\0';
            return -1;
        }
        if (r == 0) {
            break;
        }
        n += (size_t)r;
    }
    close(fd);
    buf[n] = '\0';

    /* Trim trailing whitespace and newlines */
    while (n > 0U && isspace((unsigned char)buf[n - 1U])) {
        buf[--n] = '\0';
    }

    /* Trim leading whitespace */
    if (buf[0] != '\0') {
        size_t start = 0U;
        while (buf[start] != '\0' && isspace((unsigned char)buf[start])) {
            start++;
        }
        if (start > 0U) {
            memmove(buf, buf + start, strlen(buf + start) + 1U);
        }
    }

    return 0;
}

static int read_sysfs_u32(const char *path, uint32_t *out_val) {
    char buf[64];
    char *endptr = NULL;
    unsigned long val;

    if (out_val == NULL) {
        return -1;
    }
    if (read_sysfs_line(path, buf, sizeof(buf)) != 0 || buf[0] == '\0' || buf[0] == '-') {
        return -1;
    }

    errno = 0;
    val = strtoul(buf, &endptr, 0);
    if (errno != 0 || endptr == buf) {
        return -1;
    }
    /* Allow trailing unit text like "mV" or "mA" or whitespace */
    if (*endptr != '\0' && !isspace((unsigned char)*endptr) &&
        !isalpha((unsigned char)*endptr)) {
        return -1;
    }
    if (val > UINT32_MAX) {
        return -1;
    }
    *out_val = (uint32_t)val;
    return 0;
}

static int read_sysfs_hex_u32(const char *path, uint32_t *out_val) {
    char buf[64];
    char *endptr = NULL;
    unsigned long val;

    if (out_val == NULL) {
        return -1;
    }
    if (read_sysfs_line(path, buf, sizeof(buf)) != 0 || buf[0] == '\0' || buf[0] == '-') {
        return -1;
    }

    errno = 0;
    val = strtoul(buf, &endptr, 16);
    if (errno != 0 || endptr == buf || *endptr != '\0' || val > UINT32_MAX) {
        return -1;
    }
    *out_val = (uint32_t)val;
    return 0;
}

static bool parse_bool_text(const char *text, bool *out_val) {
    if (text == NULL || out_val == NULL) {
        return false;
    }
    if (strcmp(text, "1") == 0 || strcmp(text, "yes") == 0 ||
        strcmp(text, "YES") == 0 || strcmp(text, "true") == 0 ||
        strcmp(text, "TRUE") == 0) {
        *out_val = true;
        return true;
    }
    if (strcmp(text, "0") == 0 || strcmp(text, "no") == 0 ||
        strcmp(text, "NO") == 0 || strcmp(text, "false") == 0 ||
        strcmp(text, "FALSE") == 0) {
        *out_val = false;
        return true;
    }
    return false;
}

/*
 * Extract the active token from a Linux sysfs attribute.
 * If brackets are present (e.g., "source [sink]" or "[host] device"),
 * extracts the token inside [...]. Otherwise copies the first token.
 */
static int extract_active_token(const char *text, char *out, size_t out_size) {
    const char *lb;
    const char *rb;
    size_t len;

    if (text == NULL || out == NULL || out_size < 2U) {
        return -1;
    }
    out[0] = '\0';

    lb = strchr(text, '[');
    if (lb != NULL) {
        rb = strchr(lb + 1, ']');
        if (rb != NULL && rb > lb + 1) {
            len = (size_t)(rb - (lb + 1));
            if (len >= out_size) {
                len = out_size - 1U;
            }
            memcpy(out, lb + 1, len);
            out[len] = '\0';
            return 0;
        }
    }

    /* No brackets: skip leading whitespace and take first token */
    while (*text != '\0' && isspace((unsigned char)*text)) {
        text++;
    }
    if (*text == '\0') {
        return -1;
    }
    len = 0U;
    while (text[len] != '\0' && !isspace((unsigned char)text[len]) &&
           len + 1U < out_size) {
        out[len] = text[len];
        len++;
    }
    out[len] = '\0';
    return (len > 0U) ? 0 : -1;
}

static bool parse_port_dir_name(const char *name, uint32_t *out_index) {
    const char *p;
    unsigned long idx;
    char *endptr = NULL;

    if (name == NULL || out_index == NULL) {
        return false;
    }
    if (strncmp(name, "port", 4U) != 0) {
        return false;
    }
    p = name + 4U;
    if (*p == '\0' || !isdigit((unsigned char)*p)) {
        return false;
    }
    for (const char *q = p; *q != '\0'; q++) {
        if (!isdigit((unsigned char)*q)) {
            return false;
        }
    }

    errno = 0;
    idx = strtoul(p, &endptr, 10);
    if (errno != 0 || endptr == NULL || *endptr != '\0' || idx > UINT32_MAX) {
        return false;
    }
    *out_index = (uint32_t)idx;
    return true;
}

static int compare_ports_by_index(const void *a, const void *b) {
    const kira_usbc_port_t *pa = (const kira_usbc_port_t *)a;
    const kira_usbc_port_t *pb = (const kira_usbc_port_t *)b;
    if (pa->port_index < pb->port_index) {
        return -1;
    }
    if (pa->port_index > pb->port_index) {
        return 1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Pure wattage & PD tier calculation helpers
 * ------------------------------------------------------------------------- */

uint32_t kira_usbc_calc_wattage_w(uint32_t voltage_mv, uint32_t current_ma) {
    uint64_t uw = (uint64_t)voltage_mv * (uint64_t)current_ma;
    uint64_t w  = uw / 1000000ULL;
    return (w > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)w;
}

uint32_t kira_usbc_calc_wattage_mw(uint32_t voltage_mv, uint32_t current_ma) {
    uint64_t uw = (uint64_t)voltage_mv * (uint64_t)current_ma;
    uint64_t mw = uw / 1000ULL;
    return (mw > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)mw;
}

double kira_usbc_calc_watts(uint32_t voltage_mv, uint32_t current_ma) {
    uint64_t uw = (uint64_t)voltage_mv * (uint64_t)current_ma;
    return (double)uw / 1000000.0;
}

kira_usbc_pd_tier_t kira_usbc_classify_power_tier(uint32_t power_w) {
    if (power_w == 0U) {
        return KIRA_USBC_PD_TIER_NONE;
    }
    if (power_w <= 15U) {
        return KIRA_USBC_PD_TIER_LEGACY;
    }
    if (power_w <= 45U) {
        return KIRA_USBC_PD_TIER_STANDARD;
    }
    if (power_w <= 65U) {
        return KIRA_USBC_PD_TIER_FAST;
    }
    if (power_w <= 100U) {
        return KIRA_USBC_PD_TIER_HIGH;
    }
    return KIRA_USBC_PD_TIER_EPR;
}

/* -------------------------------------------------------------------------
 * Sysfs attribute parsers
 * ------------------------------------------------------------------------- */

kira_usbc_power_role_t kira_usbc_parse_power_role(const char *text) {
    char tok[32];
    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return KIRA_USBC_POWER_ROLE_UNKNOWN;
    }
    if (strcmp(tok, "source") == 0) {
        return KIRA_USBC_POWER_ROLE_SOURCE;
    }
    if (strcmp(tok, "sink") == 0) {
        return KIRA_USBC_POWER_ROLE_SINK;
    }
    return KIRA_USBC_POWER_ROLE_UNKNOWN;
}

kira_usbc_data_role_t kira_usbc_parse_data_role(const char *text) {
    char tok[32];
    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return KIRA_USBC_DATA_ROLE_UNKNOWN;
    }
    if (strcmp(tok, "host") == 0) {
        return KIRA_USBC_DATA_ROLE_HOST;
    }
    if (strcmp(tok, "device") == 0) {
        return KIRA_USBC_DATA_ROLE_DEVICE;
    }
    return KIRA_USBC_DATA_ROLE_UNKNOWN;
}

kira_usbc_orientation_t kira_usbc_parse_orientation(const char *text) {
    char tok[32];
    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return KIRA_USBC_ORIENTATION_UNKNOWN;
    }
    if (strcmp(tok, "normal") == 0) {
        return KIRA_USBC_ORIENTATION_NORMAL;
    }
    if (strcmp(tok, "reverse") == 0) {
        return KIRA_USBC_ORIENTATION_REVERSE;
    }
    return KIRA_USBC_ORIENTATION_UNKNOWN;
}

kira_usbc_op_mode_t kira_usbc_parse_op_mode(const char *text) {
    char tok[32];
    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return KIRA_USBC_OP_MODE_UNKNOWN;
    }
    if (strcmp(tok, "default") == 0) {
        return KIRA_USBC_OP_MODE_DEFAULT;
    }
    if (strcmp(tok, "1.5A") == 0) {
        return KIRA_USBC_OP_MODE_1_5A;
    }
    if (strcmp(tok, "3.0A") == 0) {
        return KIRA_USBC_OP_MODE_3_0A;
    }
    if (strcmp(tok, "usb_power_delivery") == 0) {
        return KIRA_USBC_OP_MODE_USB_PD;
    }
    return KIRA_USBC_OP_MODE_UNKNOWN;
}

int kira_usbc_parse_pd_revision(const char *text, kira_usbc_pd_rev_t *out_rev) {
    char tok[KIRA_USBC_REV_STR_MAX];
    const char *dot;
    unsigned long maj = 0UL;
    unsigned long min = 0UL;
    char *endptr = NULL;

    if (out_rev == NULL) {
        return -1;
    }
    memset(out_rev, 0, sizeof(*out_rev));

    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return -1;
    }

    dot = strchr(tok, '.');
    if (dot == NULL || dot == tok || dot[1] == '\0') {
        return -1;
    }

    errno = 0;
    maj = strtoul(tok, &endptr, 10);
    if (errno != 0 || endptr != dot || maj > 255UL) {
        return -1;
    }

    errno = 0;
    min = strtoul(dot + 1, &endptr, 10);
    if (errno != 0 || *endptr != '\0' || min > 255UL) {
        return -1;
    }

    out_rev->major = (uint8_t)maj;
    out_rev->minor = (uint8_t)min;
    out_rev->valid = true;
    snprintf(out_rev->raw, sizeof(out_rev->raw), "%u.%u",
             (unsigned)out_rev->major, (unsigned)out_rev->minor);
    return 0;
}

kira_usbc_dp_pin_t kira_usbc_parse_dp_pin_assignment(const char *text) {
    char tok[32];
    if (extract_active_token(text, tok, sizeof(tok)) != 0) {
        return KIRA_USBC_DP_PIN_NONE;
    }
    if (strcmp(tok, "C") == 0 || strcmp(tok, "c") == 0) {
        return KIRA_USBC_DP_PIN_C;
    }
    if (strcmp(tok, "D") == 0 || strcmp(tok, "d") == 0) {
        return KIRA_USBC_DP_PIN_D;
    }
    if (strcmp(tok, "E") == 0 || strcmp(tok, "e") == 0) {
        return KIRA_USBC_DP_PIN_E;
    }
    if (strcmp(tok, "F") == 0 || strcmp(tok, "f") == 0) {
        return KIRA_USBC_DP_PIN_F;
    }
    return KIRA_USBC_DP_PIN_NONE;
}

/* -------------------------------------------------------------------------
 * Internal sysfs scanners for Power Contract & DP Alt-Mode
 * ------------------------------------------------------------------------- */

static void populate_power_contract(kira_usbc_power_contract_t *power,
                                    uint32_t voltage_mv,
                                    uint32_t current_ma) {
    power->voltage_mv  = voltage_mv;
    power->current_ma  = current_ma;
    power->power_mw    = kira_usbc_calc_wattage_mw(voltage_mv, current_ma);
    power->power_w     = kira_usbc_calc_wattage_w(voltage_mv, current_ma);
    power->power_watts = kira_usbc_calc_watts(voltage_mv, current_ma);
    power->tier        = kira_usbc_classify_power_tier(power->power_w);
    power->valid       = true;
}

static bool try_read_mv_ma_in_dir(const char *dir_path,
                                  uint32_t *out_mv,
                                  uint32_t *out_ma) {
    char vpath[KIRA_USBC_PATH_MAX];
    char ipath[KIRA_USBC_PATH_MAX];
    int nv;
    int ni;

    nv = snprintf(vpath, sizeof(vpath), "%s/voltage_mv", dir_path);
    ni = snprintf(ipath, sizeof(ipath), "%s/current_ma", dir_path);
    if (nv < 0 || (size_t)nv >= sizeof(vpath) ||
        ni < 0 || (size_t)ni >= sizeof(ipath)) {
        return false;
    }
    if (read_sysfs_u32(vpath, out_mv) == 0 && read_sysfs_u32(ipath, out_ma) == 0) {
        return true;
    }
    return false;
}

static bool try_read_power_supply_dir(const char *port_dir,
                                      uint32_t *out_mv,
                                      uint32_t *out_ma) {
    char psy_root[KIRA_USBC_PATH_MAX];
    DIR *dp;
    struct dirent *de;
    int n;

    n = snprintf(psy_root, sizeof(psy_root), "%s/power_supply", port_dir);
    if (n < 0 || (size_t)n >= sizeof(psy_root)) {
        return false;
    }

    dp = opendir(psy_root);
    if (dp == NULL) {
        return false;
    }

    while ((de = readdir(dp)) != NULL) {
        char vpath[KIRA_USBC_PATH_MAX];
        char ipath[KIRA_USBC_PATH_MAX];
        uint32_t uv = 0U;
        uint32_t ua = 0U;
        int nv;
        int ni;

        if (de->d_name[0] == '.') {
            continue;
        }
        nv = snprintf(vpath, sizeof(vpath), "%s/%s/voltage_now", psy_root, de->d_name);
        ni = snprintf(ipath, sizeof(ipath), "%s/%s/current_now", psy_root, de->d_name);
        if (nv < 0 || (size_t)nv >= sizeof(vpath) ||
            ni < 0 || (size_t)ni >= sizeof(ipath)) {
            continue;
        }
        if (read_sysfs_u32(vpath, &uv) == 0 && read_sysfs_u32(ipath, &ua) == 0) {
            *out_mv = uv / 1000U;
            *out_ma = ua / 1000U;
            closedir(dp);
            return true;
        }
    }

    closedir(dp);
    return false;
}

static void scan_power_contract(const char *port_dir,
                                const char *partner_dir,
                                kira_usbc_power_contract_t *out_power) {
    uint32_t mv = 0U;
    uint32_t ma = 0U;

    memset(out_power, 0, sizeof(*out_power));

    /* Priority 1: direct voltage_mv / current_ma on partner */
    if (partner_dir != NULL && partner_dir[0] != '\0' &&
        try_read_mv_ma_in_dir(partner_dir, &mv, &ma)) {
        populate_power_contract(out_power, mv, ma);
        return;
    }

    /* Priority 2: direct voltage_mv / current_ma on port */
    if (try_read_mv_ma_in_dir(port_dir, &mv, &ma)) {
        populate_power_contract(out_power, mv, ma);
        return;
    }

    /* Priority 3: Linux power_supply/voltage_now & current_now (uV/uA) */
    if (try_read_power_supply_dir(port_dir, &mv, &ma)) {
        populate_power_contract(out_power, mv, ma);
        return;
    }
}

static void scan_dp_altmode_in_dir(const char *parent_dir,
                                   const char *prefix,
                                   kira_usbc_dp_altmode_t *out_dp) {
    DIR *dp;
    struct dirent *de;
    size_t prefix_len;

    if (parent_dir == NULL || parent_dir[0] == '\0' || out_dp == NULL) {
        return;
    }

    dp = opendir(parent_dir);
    if (dp == NULL) {
        return;
    }

    prefix_len = strlen(prefix);
    while ((de = readdir(dp)) != NULL) {
        char alt_dir[KIRA_USBC_PATH_MAX];
        char attr_path[KIRA_USBC_PATH_MAX];
        char buf[128];
        uint32_t svid = 0U;
        uint32_t mode_val = 0U;
        uint32_t vdo_val = 0U;
        int n;

        if (de->d_name[0] == '.') {
            continue;
        }
        /* Match alt-mode subdirectories like "port0-partner.0" or "port0.0" */
        if (strncmp(de->d_name, prefix, prefix_len) != 0 ||
            de->d_name[prefix_len] != '.') {
            continue;
        }

        n = snprintf(alt_dir, sizeof(alt_dir), "%s/%s", parent_dir, de->d_name);
        if (n < 0 || (size_t)n >= sizeof(alt_dir) || !is_dir_path(alt_dir)) {
            continue;
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/svid", alt_dir);
        if (n < 0 || (size_t)n >= sizeof(attr_path)) {
            continue;
        }
        if (read_sysfs_hex_u32(attr_path, &svid) != 0 ||
            svid != KIRA_USBC_SVID_DISPLAYPORT) {
            continue;
        }

        out_dp->present = true;
        out_dp->svid    = (uint16_t)svid;

        n = snprintf(attr_path, sizeof(attr_path), "%s/active", alt_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
            bool active = false;
            if (parse_bool_text(buf, &active)) {
                out_dp->active = active;
            }
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/mode", alt_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_u32(attr_path, &mode_val) == 0 && mode_val <= 255U) {
            out_dp->mode_index = (uint8_t)mode_val;
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/vdo", alt_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_hex_u32(attr_path, &vdo_val) == 0) {
            out_dp->vdo = vdo_val;
        }

        /* DisplayPort-specific sysfs attributes under displayport/ */
        n = snprintf(attr_path, sizeof(attr_path), "%s/displayport/pin_assignment", alt_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
            out_dp->pin_assignment = kira_usbc_parse_dp_pin_assignment(buf);
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/displayport/hpd", alt_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
            bool hpd = false;
            if (parse_bool_text(buf, &hpd)) {
                out_dp->hpd_high = hpd;
            }
        }

        /* Derive lane count & USB 3.x concurrency from active pin assignment */
        if (out_dp->active) {
            switch (out_dp->pin_assignment) {
                case KIRA_USBC_DP_PIN_C:
                case KIRA_USBC_DP_PIN_E:
                    out_dp->dp_lanes        = 4U;
                    out_dp->usb3_concurrent = false;
                    break;
                case KIRA_USBC_DP_PIN_D:
                case KIRA_USBC_DP_PIN_F:
                    out_dp->dp_lanes        = 2U;
                    out_dp->usb3_concurrent = true;
                    break;
                default:
                    out_dp->dp_lanes        = 0U;
                    out_dp->usb3_concurrent = false;
                    break;
            }
        }

        closedir(dp);
        return;
    }

    closedir(dp);
}

/* -------------------------------------------------------------------------
 * Public Sysfs Scanning API
 * ------------------------------------------------------------------------- */

int kira_usbc_scan_port(const char *sysfs_root,
                        uint32_t port_index,
                        kira_usbc_port_t *out_port) {
    const char *root;
    char port_dir[KIRA_USBC_PATH_MAX];
    char partner_dir[KIRA_USBC_PATH_MAX];
    char attr_path[KIRA_USBC_PATH_MAX];
    char partner_name[KIRA_USBC_NAME_MAX + 16U];
    char buf[128];
    int n;

    if (out_port == NULL) {
        return -1;
    }
    memset(out_port, 0, sizeof(*out_port));

    root = (sysfs_root != NULL && sysfs_root[0] != '\0')
               ? sysfs_root
               : KIRA_USBC_DEFAULT_SYSFS_ROOT;

    n = snprintf(port_dir, sizeof(port_dir), "%s/port%u", root, (unsigned)port_index);
    if (n < 0 || (size_t)n >= sizeof(port_dir) || !is_dir_path(port_dir)) {
        return -1;
    }

    out_port->port_index = port_index;
    snprintf(out_port->name, sizeof(out_port->name), "port%u", (unsigned)port_index);

    /* power_role */
    n = snprintf(attr_path, sizeof(attr_path), "%s/power_role", port_dir);
    if (n > 0 && (size_t)n < sizeof(attr_path) &&
        read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
        out_port->power_role = kira_usbc_parse_power_role(buf);
    }

    /* data_role */
    n = snprintf(attr_path, sizeof(attr_path), "%s/data_role", port_dir);
    if (n > 0 && (size_t)n < sizeof(attr_path) &&
        read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
        out_port->data_role = kira_usbc_parse_data_role(buf);
    }

    /* orientation */
    n = snprintf(attr_path, sizeof(attr_path), "%s/orientation", port_dir);
    if (n > 0 && (size_t)n < sizeof(attr_path) &&
        read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
        out_port->orientation = kira_usbc_parse_orientation(buf);
    }

    /* power_operation_mode */
    n = snprintf(attr_path, sizeof(attr_path), "%s/power_operation_mode", port_dir);
    if (n > 0 && (size_t)n < sizeof(attr_path) &&
        read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
        out_port->op_mode = kira_usbc_parse_op_mode(buf);
    }

    /* usb_power_delivery_revision */
    n = snprintf(attr_path, sizeof(attr_path), "%s/usb_power_delivery_revision", port_dir);
    if (n > 0 && (size_t)n < sizeof(attr_path) &&
        read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
        (void)kira_usbc_parse_pd_revision(buf, &out_port->pd_revision);
    }

    /* Partner detection: check both <root>/portN/portN-partner and <root>/portN-partner */
    partner_dir[0] = '\0';
    snprintf(partner_name, sizeof(partner_name), "port%u-partner", (unsigned)port_index);

    n = snprintf(attr_path, sizeof(attr_path), "%s/%s", port_dir, partner_name);
    if (n > 0 && (size_t)n < sizeof(attr_path) && is_dir_path(attr_path)) {
        snprintf(partner_dir, sizeof(partner_dir), "%s", attr_path);
    } else {
        n = snprintf(attr_path, sizeof(attr_path), "%s/%s", root, partner_name);
        if (n > 0 && (size_t)n < sizeof(attr_path) && is_dir_path(attr_path)) {
            snprintf(partner_dir, sizeof(partner_dir), "%s", attr_path);
        }
    }

    if (partner_dir[0] != '\0') {
        uint32_t hex_val = 0U;
        out_port->partner.present = true;

        n = snprintf(attr_path, sizeof(attr_path), "%s/supports_usb_power_delivery", partner_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
            bool sup = false;
            if (parse_bool_text(buf, &sup)) {
                out_port->partner.supports_pd = sup;
            }
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/usb_power_delivery_revision", partner_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_line(attr_path, buf, sizeof(buf)) == 0) {
            (void)kira_usbc_parse_pd_revision(buf, &out_port->partner.pd_revision);
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/identity/id_header", partner_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_hex_u32(attr_path, &hex_val) == 0) {
            out_port->partner.vendor_id = (uint16_t)(hex_val & 0xFFFFU);
        }

        n = snprintf(attr_path, sizeof(attr_path), "%s/identity/product", partner_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            read_sysfs_hex_u32(attr_path, &hex_val) == 0) {
            out_port->partner.product_id = (uint16_t)((hex_val >> 16) & 0xFFFFU);
        }

        /* Scan DP Alt-Mode under partner directory */
        scan_dp_altmode_in_dir(partner_dir, partner_name, &out_port->dp_altmode);
    }

    /* Fallback: also check DP Alt-Mode under port directory if not found on partner */
    if (!out_port->dp_altmode.present) {
        scan_dp_altmode_in_dir(port_dir, out_port->name, &out_port->dp_altmode);
    }

    /* Scan negotiated power contract (voltage_mv / current_ma / power_supply) */
    scan_power_contract(port_dir, partner_dir, &out_port->power);

    return 0;
}

int kira_usbc_scan_ports(const char *sysfs_root,
                         kira_usbc_snapshot_t *out_snapshot) {
    const char *root;
    DIR *dp;
    struct dirent *de;

    if (out_snapshot == NULL) {
        return -1;
    }
    memset(out_snapshot, 0, sizeof(*out_snapshot));

    root = (sysfs_root != NULL && sysfs_root[0] != '\0')
               ? sysfs_root
               : KIRA_USBC_DEFAULT_SYSFS_ROOT;

    dp = opendir(root);
    if (dp == NULL) {
        return -1;
    }

    while ((de = readdir(dp)) != NULL) {
        uint32_t port_idx = 0U;
        if (!parse_port_dir_name(de->d_name, &port_idx)) {
            continue;
        }
        if (out_snapshot->count >= KIRA_USBC_MAX_PORTS) {
            break;
        }
        if (kira_usbc_scan_port(root, port_idx,
                                &out_snapshot->ports[out_snapshot->count]) == 0) {
            out_snapshot->count++;
        }
    }

    closedir(dp);

    if (out_snapshot->count > 1U) {
        qsort(out_snapshot->ports, out_snapshot->count,
              sizeof(out_snapshot->ports[0]), compare_ports_by_index);
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Stateful Monitor & Hotplug Event Diffing
 * ------------------------------------------------------------------------- */

static void push_event(kira_usbc_event_t *events,
                       size_t max_events,
                       size_t *count,
                       uint32_t port_index,
                       kira_usbc_event_type_t type,
                       uint32_t prev_w,
                       uint32_t new_w) {
    if (events == NULL || count == NULL || *count >= max_events) {
        return;
    }
    events[*count].port_index   = port_index;
    events[*count].type         = type;
    events[*count].prev_power_w = prev_w;
    events[*count].new_power_w  = new_w;
    (*count)++;
}

static const kira_usbc_port_t *find_port_in_snapshot(const kira_usbc_snapshot_t *snap,
                                                     uint32_t port_index) {
    for (size_t i = 0U; i < snap->count; i++) {
        if (snap->ports[i].port_index == port_index) {
            return &snap->ports[i];
        }
    }
    return NULL;
}

int kira_usbc_monitor_init(kira_usbc_monitor_t *mon, const char *sysfs_root) {
    const char *root;
    int n;

    if (mon == NULL) {
        return -1;
    }
    memset(mon, 0, sizeof(*mon));

    root = (sysfs_root != NULL && sysfs_root[0] != '\0')
               ? sysfs_root
               : KIRA_USBC_DEFAULT_SYSFS_ROOT;

    n = snprintf(mon->sysfs_root, sizeof(mon->sysfs_root), "%s", root);
    if (n < 0 || (size_t)n >= sizeof(mon->sysfs_root)) {
        return -1;
    }
    return 0;
}

int kira_usbc_monitor_poll(kira_usbc_monitor_t *mon,
                           kira_usbc_snapshot_t *out_snapshot,
                           kira_usbc_event_t *out_events,
                           size_t max_events,
                           size_t *out_event_count) {
    kira_usbc_snapshot_t cur;
    size_t ev_count = 0U;

    if (mon == NULL) {
        return -1;
    }
    if (out_event_count != NULL) {
        *out_event_count = 0U;
    }

    if (kira_usbc_scan_ports(mon->sysfs_root, &cur) != 0) {
        return -1;
    }

    if (mon->has_snapshot && out_events != NULL && max_events > 0U) {
        for (size_t i = 0U; i < cur.count; i++) {
            const kira_usbc_port_t *now  = &cur.ports[i];
            const kira_usbc_port_t *prev = find_port_in_snapshot(&mon->last_snapshot,
                                                                 now->port_index);
            if (prev == NULL) {
                continue;
            }

            if (!prev->partner.present && now->partner.present) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_PARTNER_CONNECTED,
                           prev->power.power_w, now->power.power_w);
            } else if (prev->partner.present && !now->partner.present) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_PARTNER_DISCONNECTED,
                           prev->power.power_w, now->power.power_w);
            }

            if (prev->power_role != now->power_role) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_POWER_ROLE_CHANGED,
                           prev->power.power_w, now->power.power_w);
            }

            if (prev->data_role != now->data_role) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_DATA_ROLE_CHANGED,
                           prev->power.power_w, now->power.power_w);
            }

            if (prev->power.power_w != now->power.power_w ||
                prev->power.valid != now->power.valid) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_POWER_CHANGED,
                           prev->power.power_w, now->power.power_w);
            }

            if (!prev->dp_altmode.active && now->dp_altmode.active) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_DP_ALTMODE_ENTERED,
                           prev->power.power_w, now->power.power_w);
            } else if (prev->dp_altmode.active && !now->dp_altmode.active) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_DP_ALTMODE_EXITED,
                           prev->power.power_w, now->power.power_w);
            }

            if (prev->dp_altmode.hpd_high != now->dp_altmode.hpd_high) {
                push_event(out_events, max_events, &ev_count, now->port_index,
                           KIRA_USBC_EVENT_DP_HPD_CHANGED,
                           prev->power.power_w, now->power.power_w);
            }
        }
    }

    mon->last_snapshot = cur;
    mon->has_snapshot  = true;
    mon->poll_count++;

    if (out_snapshot != NULL) {
        *out_snapshot = cur;
    }
    if (out_event_count != NULL) {
        *out_event_count = ev_count;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Formatting helpers
 * ------------------------------------------------------------------------- */

const char *kira_usbc_power_role_name(kira_usbc_power_role_t role) {
    switch (role) {
        case KIRA_USBC_POWER_ROLE_SOURCE: return "source";
        case KIRA_USBC_POWER_ROLE_SINK:   return "sink";
        default:                          return "unknown";
    }
}

const char *kira_usbc_data_role_name(kira_usbc_data_role_t role) {
    switch (role) {
        case KIRA_USBC_DATA_ROLE_HOST:   return "host";
        case KIRA_USBC_DATA_ROLE_DEVICE: return "device";
        default:                         return "unknown";
    }
}

const char *kira_usbc_orientation_name(kira_usbc_orientation_t orient) {
    switch (orient) {
        case KIRA_USBC_ORIENTATION_NORMAL:  return "normal";
        case KIRA_USBC_ORIENTATION_REVERSE: return "reverse";
        default:                            return "unknown";
    }
}

const char *kira_usbc_op_mode_name(kira_usbc_op_mode_t mode) {
    switch (mode) {
        case KIRA_USBC_OP_MODE_DEFAULT: return "default";
        case KIRA_USBC_OP_MODE_1_5A:    return "1.5A";
        case KIRA_USBC_OP_MODE_3_0A:    return "3.0A";
        case KIRA_USBC_OP_MODE_USB_PD:  return "usb_power_delivery";
        default:                        return "unknown";
    }
}

const char *kira_usbc_pd_tier_name(kira_usbc_pd_tier_t tier) {
    switch (tier) {
        case KIRA_USBC_PD_TIER_LEGACY:   return "legacy";
        case KIRA_USBC_PD_TIER_STANDARD: return "standard";
        case KIRA_USBC_PD_TIER_FAST:     return "fast";
        case KIRA_USBC_PD_TIER_HIGH:     return "high";
        case KIRA_USBC_PD_TIER_EPR:      return "epr";
        default:                         return "none";
    }
}

const char *kira_usbc_dp_pin_name(kira_usbc_dp_pin_t pin) {
    switch (pin) {
        case KIRA_USBC_DP_PIN_C: return "C";
        case KIRA_USBC_DP_PIN_D: return "D";
        case KIRA_USBC_DP_PIN_E: return "E";
        case KIRA_USBC_DP_PIN_F: return "F";
        default:                 return "none";
    }
}

const char *kira_usbc_event_type_name(kira_usbc_event_type_t type) {
    switch (type) {
        case KIRA_USBC_EVENT_PARTNER_CONNECTED:    return "partner_connected";
        case KIRA_USBC_EVENT_PARTNER_DISCONNECTED: return "partner_disconnected";
        case KIRA_USBC_EVENT_POWER_ROLE_CHANGED:   return "power_role_changed";
        case KIRA_USBC_EVENT_DATA_ROLE_CHANGED:    return "data_role_changed";
        case KIRA_USBC_EVENT_POWER_CHANGED:        return "power_changed";
        case KIRA_USBC_EVENT_DP_ALTMODE_ENTERED:   return "dp_altmode_entered";
        case KIRA_USBC_EVENT_DP_ALTMODE_EXITED:    return "dp_altmode_exited";
        case KIRA_USBC_EVENT_DP_HPD_CHANGED:       return "dp_hpd_changed";
        default:                                   return "none";
    }
}

int kira_usbc_format_port_summary(const kira_usbc_port_t *port,
                                  char *buf,
                                  size_t buf_size) {
    int n;

    if (port == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }

    n = snprintf(buf, buf_size,
                 "%s: power=%s data=%s pd=%s partner=%s %uW (%umV/%umA) dp=%s(pin=%s,%ulanes,hpd=%u)",
                 port->name,
                 kira_usbc_power_role_name(port->power_role),
                 kira_usbc_data_role_name(port->data_role),
                 port->pd_revision.valid ? port->pd_revision.raw : "n/a",
                 port->partner.present ? "connected" : "none",
                 (unsigned)port->power.power_w,
                 (unsigned)port->power.voltage_mv,
                 (unsigned)port->power.current_ma,
                 port->dp_altmode.active ? "active" : "off",
                 kira_usbc_dp_pin_name(port->dp_altmode.pin_assignment),
                 (unsigned)port->dp_altmode.dp_lanes,
                 port->dp_altmode.hpd_high ? 1U : 0U);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}
