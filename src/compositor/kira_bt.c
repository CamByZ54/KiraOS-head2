#define _POSIX_C_SOURCE 200809L

#include "kira_bt.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_BT_JOIN_PATH_LEN 1024

static void kira_bt_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void kira_bt_trim(char *s) {
    if (!s) {
        return;
    }
    size_t start = 0;
    while (s[start] != '\0' && isspace((unsigned char)s[start])) {
        start++;
    }
    if (start > 0) {
        size_t rem = strlen(s + start);
        memmove(s, s + start, rem + 1);
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
}

static bool kira_bt_str_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool kira_bt_parse_prefixed_index(const char *name,
                                         const char *prefix,
                                         int32_t *out_idx) {
    if (!name || !prefix || !out_idx) {
        return false;
    }
    size_t plen = strlen(prefix);
    if (strncmp(name, prefix, plen) != 0) {
        return false;
    }
    const char *digits = name + plen;
    if (*digits == '\0') {
        return false;
    }
    for (const char *p = digits; *p != '\0'; p++) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(digits, &end, 10);
    if (errno != 0 || end == digits || *end != '\0' || val < 0 || val > INT32_MAX) {
        return false;
    }
    *out_idx = (int32_t)val;
    return true;
}

static bool kira_bt_read_sysfs_str(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        buf[0] = '\0';
        return false;
    }
    if (!fgets(buf, (int)cap, fp)) {
        fclose(fp);
        buf[0] = '\0';
        return false;
    }
    fclose(fp);
    kira_bt_trim(buf);
    return buf[0] != '\0';
}

static bool kira_bt_read_sysfs_i32(const char *path, int32_t *out_val) {
    char buf[64];
    if (!out_val || !kira_bt_read_sysfs_str(path, buf, sizeof(buf))) {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long val = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' || val < INT32_MIN || val > INT32_MAX) {
        return false;
    }
    *out_val = (int32_t)val;
    return true;
}

static void kira_bt_normalize_mac(char *mac) {
    if (!mac) {
        return;
    }
    for (char *p = mac; *p != '\0'; p++) {
        *p = (char)toupper((unsigned char)*p);
    }
}

static int kira_bt_cmp_controller(const void *a, const void *b) {
    const kira_bt_controller_t *ca = (const kira_bt_controller_t *)a;
    const kira_bt_controller_t *cb = (const kira_bt_controller_t *)b;
    if (ca->index < cb->index) {
        return -1;
    }
    if (ca->index > cb->index) {
        return 1;
    }
    return strcmp(ca->hci_name, cb->hci_name);
}

static int kira_bt_cmp_rfkill(const void *a, const void *b) {
    const kira_bt_rfkill_t *ra = (const kira_bt_rfkill_t *)a;
    const kira_bt_rfkill_t *rb = (const kira_bt_rfkill_t *)b;
    if (ra->index < rb->index) {
        return -1;
    }
    if (ra->index > rb->index) {
        return 1;
    }
    return strcmp(ra->dev_name, rb->dev_name);
}

static bool kira_bt_read_rfkill_node(const char *node_dir,
                                     const char *dev_name,
                                     int32_t index,
                                     kira_bt_rfkill_t *out) {
    char path[KIRA_BT_JOIN_PATH_LEN];
    char type_buf[KIRA_BT_TYPE_LEN];

    int n = snprintf(path, sizeof(path), "%s/type", node_dir);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return false;
    }
    if (!kira_bt_read_sysfs_str(path, type_buf, sizeof(type_buf))) {
        return false;
    }
    if (!kira_bt_str_ieq(type_buf, "bluetooth")) {
        return false;
    }

    memset(out, 0, sizeof(*out));
    out->index = index;
    kira_bt_copy_str(out->dev_name, sizeof(out->dev_name), dev_name);
    kira_bt_copy_str(out->type, sizeof(out->type), type_buf);

    n = snprintf(path, sizeof(path), "%s/name", node_dir);
    if (n > 0 && (size_t)n < sizeof(path)) {
        if (!kira_bt_read_sysfs_str(path, out->name, sizeof(out->name))) {
            kira_bt_copy_str(out->name, sizeof(out->name), dev_name);
        }
    }

    int32_t soft_val = 0;
    int32_t hard_val = 0;
    bool has_soft = false;
    bool has_hard = false;

    n = snprintf(path, sizeof(path), "%s/soft", node_dir);
    if (n > 0 && (size_t)n < sizeof(path)) {
        has_soft = kira_bt_read_sysfs_i32(path, &soft_val);
    }
    n = snprintf(path, sizeof(path), "%s/hard", node_dir);
    if (n > 0 && (size_t)n < sizeof(path)) {
        has_hard = kira_bt_read_sysfs_i32(path, &hard_val);
    }

    if (has_soft || has_hard) {
        out->soft_blocked = (soft_val != 0);
        out->hard_blocked = (hard_val != 0);
    } else {
        /* Fallback to legacy combined Linux rfkill "state" file:
         * 0 = soft-blocked, 1 = unblocked, 2 = hard-blocked. */
        int32_t state_val = 1;
        n = snprintf(path, sizeof(path), "%s/state", node_dir);
        if (n > 0 && (size_t)n < sizeof(path) &&
            kira_bt_read_sysfs_i32(path, &state_val)) {
            out->soft_blocked = (state_val == 0);
            out->hard_blocked = (state_val == 2);
        }
    }

    return true;
}

static void kira_bt_scan_rfkill(kira_bt_snapshot_t *snap) {
    char rfkill_dir[KIRA_BT_JOIN_PATH_LEN];
    int n = snprintf(rfkill_dir, sizeof(rfkill_dir), "%s/class/rfkill", snap->sysfs_root);
    if (n < 0 || (size_t)n >= sizeof(rfkill_dir)) {
        return;
    }

    DIR *dir = opendir(rfkill_dir);
    if (!dir) {
        snap->rfkill_sysfs_present = false;
        return;
    }
    snap->rfkill_sysfs_present = true;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (snap->rfkill_count >= KIRA_BT_MAX_RFKILL) {
            break;
        }
        int32_t idx = -1;
        if (!kira_bt_parse_prefixed_index(ent->d_name, "rfkill", &idx)) {
            continue;
        }
        char node_dir[KIRA_BT_JOIN_PATH_LEN];
        n = snprintf(node_dir, sizeof(node_dir), "%s/%s", rfkill_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(node_dir)) {
            continue;
        }

        kira_bt_rfkill_t rf;
        if (kira_bt_read_rfkill_node(node_dir, ent->d_name, idx, &rf)) {
            snap->rfkills[snap->rfkill_count++] = rf;
        }
    }
    closedir(dir);

    if (snap->rfkill_count > 1) {
        qsort(snap->rfkills, snap->rfkill_count, sizeof(snap->rfkills[0]), kira_bt_cmp_rfkill);
    }
}

static void kira_bt_probe_nested_rfkill(const char *hci_dir, kira_bt_controller_t *ctrl) {
    DIR *dir = opendir(hci_dir);
    if (!dir) {
        return;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        int32_t idx = -1;
        if (!kira_bt_parse_prefixed_index(ent->d_name, "rfkill", &idx)) {
            continue;
        }
        char node_dir[KIRA_BT_JOIN_PATH_LEN];
        int n = snprintf(node_dir, sizeof(node_dir), "%s/%s", hci_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(node_dir)) {
            continue;
        }
        kira_bt_rfkill_t rf;
        if (kira_bt_read_rfkill_node(node_dir, ent->d_name, idx, &rf)) {
            ctrl->rfkill_matched = true;
            if (rf.soft_blocked) {
                ctrl->soft_blocked = true;
            }
            if (rf.hard_blocked) {
                ctrl->hard_blocked = true;
            }
        }
    }
    closedir(dir);
}

static void kira_bt_scan_controllers(kira_bt_snapshot_t *snap) {
    char bt_dir[KIRA_BT_JOIN_PATH_LEN];
    int n = snprintf(bt_dir, sizeof(bt_dir), "%s/class/bluetooth", snap->sysfs_root);
    if (n < 0 || (size_t)n >= sizeof(bt_dir)) {
        return;
    }

    DIR *dir = opendir(bt_dir);
    if (!dir) {
        snap->bluetooth_sysfs_present = false;
        return;
    }
    snap->bluetooth_sysfs_present = true;

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (snap->controller_count >= KIRA_BT_MAX_CONTROLLERS) {
            break;
        }
        /* Match strictly "hci<digits>" so ACL/SCO link nodes like "hci0:11" are skipped. */
        int32_t idx = -1;
        if (!kira_bt_parse_prefixed_index(ent->d_name, "hci", &idx)) {
            continue;
        }

        char hci_dir[KIRA_BT_JOIN_PATH_LEN];
        n = snprintf(hci_dir, sizeof(hci_dir), "%s/%s", bt_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(hci_dir)) {
            continue;
        }

        kira_bt_controller_t *ctrl = &snap->controllers[snap->controller_count];
        memset(ctrl, 0, sizeof(*ctrl));
        ctrl->index = idx;
        kira_bt_copy_str(ctrl->hci_name, sizeof(ctrl->hci_name), ent->d_name);

        char attr_path[KIRA_BT_JOIN_PATH_LEN];

        /* MAC address */
        n = snprintf(attr_path, sizeof(attr_path), "%s/address", hci_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path) &&
            kira_bt_read_sysfs_str(attr_path, ctrl->address, sizeof(ctrl->address))) {
            kira_bt_normalize_mac(ctrl->address);
            ctrl->has_address = true;
        } else {
            kira_bt_copy_str(ctrl->address, sizeof(ctrl->address), "00:00:00:00:00:00");
            ctrl->has_address = false;
        }

        /* Friendly name: prefer hciN/name, then hciN/device/product, then hciN */
        bool got_name = false;
        n = snprintf(attr_path, sizeof(attr_path), "%s/name", hci_dir);
        if (n > 0 && (size_t)n < sizeof(attr_path)) {
            got_name = kira_bt_read_sysfs_str(attr_path, ctrl->name, sizeof(ctrl->name));
        }
        if (!got_name) {
            n = snprintf(attr_path, sizeof(attr_path), "%s/device/product", hci_dir);
            if (n > 0 && (size_t)n < sizeof(attr_path)) {
                got_name = kira_bt_read_sysfs_str(attr_path, ctrl->name, sizeof(ctrl->name));
            }
        }
        if (!got_name) {
            kira_bt_copy_str(ctrl->name, sizeof(ctrl->name), ctrl->hci_name);
        }

        /* Controller type */
        n = snprintf(attr_path, sizeof(attr_path), "%s/type", hci_dir);
        if (n <= 0 || (size_t)n >= sizeof(attr_path) ||
            !kira_bt_read_sysfs_str(attr_path, ctrl->type, sizeof(ctrl->type))) {
            kira_bt_copy_str(ctrl->type, sizeof(ctrl->type), "BR/EDR");
        }

        /* Transport bus */
        n = snprintf(attr_path, sizeof(attr_path), "%s/bus", hci_dir);
        if (n <= 0 || (size_t)n >= sizeof(attr_path) ||
            !kira_bt_read_sysfs_str(attr_path, ctrl->bus, sizeof(ctrl->bus))) {
            kira_bt_copy_str(ctrl->bus, sizeof(ctrl->bus), "UNKNOWN");
        }

        /* Check optional nested rfkill* node inside hciN directory */
        kira_bt_probe_nested_rfkill(hci_dir, ctrl);

        snap->controller_count++;
    }
    closedir(dir);

    if (snap->controller_count > 1) {
        qsort(snap->controllers,
              snap->controller_count,
              sizeof(snap->controllers[0]),
              kira_bt_cmp_controller);
    }
}

static bool kira_bt_rfkill_is_controller_specific(const kira_bt_snapshot_t *snap,
                                                const kira_bt_rfkill_t *rf) {
    for (size_t i = 0; i < snap->controller_count; i++) {
        if (strcmp(snap->controllers[i].hci_name, rf->name) == 0) {
            return true;
        }
    }
    return false;
}

static void kira_bt_correlate_state(kira_bt_snapshot_t *snap) {
    /* First, correlate platform-wide (non-hci-specific) BT rfkill switches */
    bool platform_soft = false;
    bool platform_hard = false;
    bool has_platform_rfkill = false;

    for (size_t r = 0; r < snap->rfkill_count; r++) {
        const kira_bt_rfkill_t *rf = &snap->rfkills[r];
        if (rf->soft_blocked) {
            snap->any_soft_blocked = true;
        }
        if (rf->hard_blocked) {
            snap->any_hard_blocked = true;
        }
        if (!kira_bt_rfkill_is_controller_specific(snap, rf)) {
            has_platform_rfkill = true;
            if (rf->soft_blocked) {
                platform_soft = true;
            }
            if (rf->hard_blocked) {
                platform_hard = true;
            }
        }
    }

    snap->active_count = 0;
    snap->primary_index = -1;

    for (size_t i = 0; i < snap->controller_count; i++) {
        kira_bt_controller_t *ctrl = &snap->controllers[i];

        /* Match controller-specific rfkill entries (e.g. rfkill name == "hci0") */
        for (size_t r = 0; r < snap->rfkill_count; r++) {
            const kira_bt_rfkill_t *rf = &snap->rfkills[r];
            if (strcmp(ctrl->hci_name, rf->name) == 0) {
                ctrl->rfkill_matched = true;
                if (rf->soft_blocked) {
                    ctrl->soft_blocked = true;
                }
                if (rf->hard_blocked) {
                    ctrl->hard_blocked = true;
                }
            }
        }

        /* Apply platform-wide Bluetooth rfkill blocks if present */
        if (has_platform_rfkill) {
            ctrl->rfkill_matched = true;
            if (platform_soft) {
                ctrl->soft_blocked = true;
            }
            if (platform_hard) {
                ctrl->hard_blocked = true;
            }
        }

        if (ctrl->soft_blocked) {
            snap->any_soft_blocked = true;
        }
        if (ctrl->hard_blocked) {
            snap->any_hard_blocked = true;
        }

        ctrl->powered = (!ctrl->soft_blocked && !ctrl->hard_blocked);
        if (ctrl->powered) {
            snap->active_count++;
            if (snap->primary_index < 0) {
                snap->primary_index = (int)i;
            }
        }
    }

    /* If controllers exist but all are blocked, pick controller 0 as primary */
    if (snap->primary_index < 0 && snap->controller_count > 0) {
        snap->primary_index = 0;
    }

    /* Determine overall state and VM fallback flag */
    if (snap->controller_count == 0 && snap->rfkill_count == 0) {
        snap->fallback_mode = true;
        snap->state = KIRA_BT_STATE_UNAVAILABLE;
    } else if (snap->active_count > 0) {
        snap->fallback_mode = false;
        snap->state = KIRA_BT_STATE_READY;
    } else if (snap->any_hard_blocked) {
        snap->fallback_mode = false;
        snap->state = KIRA_BT_STATE_HARD_BLOCKED;
    } else if (snap->any_soft_blocked) {
        snap->fallback_mode = false;
        snap->state = KIRA_BT_STATE_SOFT_BLOCKED;
    } else {
        /* BT rfkill exists and is unblocked, but no hci controller enumerated */
        snap->fallback_mode = true;
        snap->state = KIRA_BT_STATE_UNAVAILABLE;
    }
}

int kira_bt_probe_from(const char *sysfs_root, kira_bt_snapshot_t *out) {
    if (!out) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->primary_index = -1;

    const char *root = (sysfs_root && sysfs_root[0] != '\0') ? sysfs_root : "/sys";
    kira_bt_copy_str(out->sysfs_root, sizeof(out->sysfs_root), root);

    /* Strip trailing slash unless root is "/" */
    size_t rlen = strlen(out->sysfs_root);
    while (rlen > 1 && out->sysfs_root[rlen - 1] == '/') {
        out->sysfs_root[--rlen] = '\0';
    }

    kira_bt_scan_rfkill(out);
    kira_bt_scan_controllers(out);
    kira_bt_correlate_state(out);

    return 0;
}

int kira_bt_probe(kira_bt_snapshot_t *out) {
    return kira_bt_probe_from("/sys", out);
}

const kira_bt_controller_t *kira_bt_primary(const kira_bt_snapshot_t *snap) {
    if (!snap || snap->primary_index < 0 ||
        (size_t)snap->primary_index >= snap->controller_count) {
        return NULL;
    }
    return &snap->controllers[snap->primary_index];
}

const char *kira_bt_state_name(kira_bt_state_t state) {
    switch (state) {
        case KIRA_BT_STATE_UNAVAILABLE:
            return "Unavailable";
        case KIRA_BT_STATE_READY:
            return "Ready";
        case KIRA_BT_STATE_SOFT_BLOCKED:
            return "Soft-Blocked";
        case KIRA_BT_STATE_HARD_BLOCKED:
            return "Hard-Blocked";
        default:
            return "Unknown";
    }
}

int kira_bt_format_status(const kira_bt_snapshot_t *snap,
                          char *buf,
                          size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0) {
        return -1;
    }

    const kira_bt_controller_t *primary = kira_bt_primary(snap);
    int n = 0;

    switch (snap->state) {
        case KIRA_BT_STATE_READY:
            if (primary) {
                if (snap->controller_count == 1) {
                    if (primary->has_address) {
                        n = snprintf(buf, buf_cap, "Bluetooth: Ready (%s, %s)",
                                     primary->name, primary->address);
                    } else {
                        n = snprintf(buf, buf_cap, "Bluetooth: Ready (%s)",
                                     primary->name);
                    }
                } else {
                    n = snprintf(buf, buf_cap, "Bluetooth: Ready (%zu/%zu active, %s %s)",
                                 snap->active_count,
                                 snap->controller_count,
                                 primary->hci_name,
                                 primary->address);
                }
            } else {
                n = snprintf(buf, buf_cap, "Bluetooth: Ready");
            }
            break;

        case KIRA_BT_STATE_SOFT_BLOCKED:
            if (primary) {
                n = snprintf(buf, buf_cap, "Bluetooth: Soft-Blocked (%s, %zu adapter%s)",
                             primary->hci_name,
                             snap->controller_count,
                             snap->controller_count == 1 ? "" : "s");
            } else {
                n = snprintf(buf, buf_cap, "Bluetooth: Soft-Blocked (RFKill)");
            }
            break;

        case KIRA_BT_STATE_HARD_BLOCKED:
            if (primary) {
                n = snprintf(buf, buf_cap, "Bluetooth: Hard-Blocked (%s, Hardware Switch)",
                             primary->hci_name);
            } else {
                n = snprintf(buf, buf_cap, "Bluetooth: Hard-Blocked (Hardware Switch)");
            }
            break;

        case KIRA_BT_STATE_UNAVAILABLE:
        default:
            n = snprintf(buf, buf_cap, "Bluetooth: Unavailable (No Adapter)");
            break;
    }

    if (n < 0) {
        return -1;
    }
    if ((size_t)n >= buf_cap) {
        return (int)(buf_cap - 1);
    }
    return n;
}
