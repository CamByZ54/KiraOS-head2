#include "kira_net.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KIRA_ARPHRD_LOOPBACK 772u

static void copy_trimmed(char *dst, size_t dst_cap, const char *src) {
    if (dst_cap == 0) {
        return;
    }
    while (*src != '\0' && isspace((unsigned char)*src)) {
        src++;
    }
    size_t len = strlen(src);
    while (len > 0 && isspace((unsigned char)src[len - 1])) {
        len--;
    }
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    if (len > 0) {
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
}

static bool read_single_line(const char *path, char *buf, size_t buf_cap) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    bool ok = (fgets(buf, (int)buf_cap, fp) != NULL);
    fclose(fp);
    if (!ok) {
        return false;
    }
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
                       isspace((unsigned char)buf[len - 1]))) {
        buf[--len] = '\0';
    }
    return true;
}

static bool starts_with(const char *s, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(s, prefix, plen) == 0;
}

static bool sysfs_is_wifi(const char *sys_net_dir, const char *ifname) {
    if (!sys_net_dir || !ifname) {
        return false;
    }
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s/uevent", sys_net_dir, ifname);
    if (n > 0 && (size_t)n < sizeof(path)) {
        FILE *fp = fopen(path, "r");
        if (fp) {
            char line[128];
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strncmp(line, "DEVTYPE=wlan", 12) == 0) {
                    fclose(fp);
                    return true;
                }
            }
            fclose(fp);
        }
    }
    n = snprintf(path, sizeof(path), "%s/%s/phy80211/name", sys_net_dir, ifname);
    if (n > 0 && (size_t)n < sizeof(path)) {
        FILE *fp = fopen(path, "r");
        if (fp) {
            fclose(fp);
            return true;
        }
    }
    return false;
}

static void inspect_sysfs_iface(const char *sys_net_dir, kira_net_iface_t *iface) {
    char path[256];
    char buf[64];

    copy_trimmed(iface->operstate, sizeof(iface->operstate), "unknown");

    bool loopback_by_type = false;
    bool flags_up = false;
    bool have_flags = false;

    if (sys_net_dir && sys_net_dir[0] != '\0') {
        int n = snprintf(path, sizeof(path), "%s/%s/operstate", sys_net_dir, iface->name);
        if (n > 0 && (size_t)n < sizeof(path) && read_single_line(path, buf, sizeof(buf))) {
            copy_trimmed(iface->operstate, sizeof(iface->operstate), buf);
        }

        n = snprintf(path, sizeof(path), "%s/%s/type", sys_net_dir, iface->name);
        if (n > 0 && (size_t)n < sizeof(path) && read_single_line(path, buf, sizeof(buf))) {
            unsigned long arptype = strtoul(buf, NULL, 10);
            if (arptype == KIRA_ARPHRD_LOOPBACK) {
                loopback_by_type = true;
            }
        }

        n = snprintf(path, sizeof(path), "%s/%s/flags", sys_net_dir, iface->name);
        if (n > 0 && (size_t)n < sizeof(path) && read_single_line(path, buf, sizeof(buf))) {
            unsigned long flags = strtoul(buf, NULL, 0);
            have_flags = true;
            flags_up = ((flags & 0x1ul) != 0);
        }
    }

    iface->is_loopback = loopback_by_type || (strcmp(iface->name, "lo") == 0);
    iface->is_wifi = (!iface->is_loopback) &&
                     (sysfs_is_wifi(sys_net_dir, iface->name) ||
                      starts_with(iface->name, "wl") ||
                      starts_with(iface->name, "wlan"));

    if (strcmp(iface->operstate, "up") == 0) {
        iface->is_up = true;
    } else if (iface->is_loopback && strcmp(iface->operstate, "unknown") == 0) {
        iface->is_up = have_flags ? flags_up : true;
    } else if (strcmp(iface->operstate, "unknown") == 0 && have_flags) {
        iface->is_up = flags_up;
    } else {
        iface->is_up = false;
    }

    if (iface->is_loopback) {
        iface->kind = KIRA_NET_KIND_LOOPBACK;
    } else if (iface->is_wifi) {
        iface->kind = KIRA_NET_KIND_WIFI;
    } else if (starts_with(iface->name, "eth") ||
               starts_with(iface->name, "en") ||
               starts_with(iface->name, "usb")) {
        iface->kind = KIRA_NET_KIND_ETHERNET;
    } else if (starts_with(iface->name, "docker") ||
               starts_with(iface->name, "br") ||
               starts_with(iface->name, "veth") ||
               starts_with(iface->name, "virbr") ||
               starts_with(iface->name, "tun") ||
               starts_with(iface->name, "tap") ||
               starts_with(iface->name, "wg")) {
        iface->kind = KIRA_NET_KIND_VIRTUAL;
    } else {
        iface->kind = KIRA_NET_KIND_UNKNOWN;
    }
}

static void parse_proc_wireless(const char *proc_wireless_path, kira_net_snapshot_t *snap) {
    if (!proc_wireless_path || proc_wireless_path[0] == '\0') {
        return;
    }
    FILE *fp = fopen(proc_wireless_path, "r");
    if (!fp) {
        return;
    }

    char line[512];
    int line_no = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        line_no++;
        if (line_no <= 2) {
            continue;
        }
        char *colon = strchr(line, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';
        char ifname[KIRA_NET_IFNAME_LEN];
        copy_trimmed(ifname, sizeof(ifname), line);

        unsigned int status = 0;
        double quality = 0.0;
        double level = 0.0;
        double noise = 0.0;
        if (sscanf(colon + 1, " %x %lf %lf %lf", &status, &quality, &level, &noise) < 3) {
            continue;
        }

        for (size_t i = 0; i < snap->count; i++) {
            if (strcmp(snap->ifaces[i].name, ifname) == 0) {
                snap->ifaces[i].is_wifi = true;
                if (!snap->ifaces[i].is_loopback) {
                    snap->ifaces[i].kind = KIRA_NET_KIND_WIFI;
                }
                snap->ifaces[i].wifi_has_signal = true;
                snap->ifaces[i].wifi_link_quality = (int32_t)quality;
                snap->ifaces[i].wifi_signal_dbm = (int32_t)level;
                snap->ifaces[i].wifi_noise_dbm = (int32_t)noise;
                break;
            }
        }
    }
    fclose(fp);
}

static int iface_priority(const kira_net_iface_t *iface) {
    if (!iface->is_loopback && iface->is_up) {
        if (iface->is_wifi) {
            return 50;
        }
        if (iface->kind == KIRA_NET_KIND_ETHERNET) {
            return 45;
        }
        return 40;
    }
    if (!iface->is_loopback) {
        return 20;
    }
    if (iface->is_up) {
        return 10;
    }
    return 5;
}

int kira_net_collect_from(const char *proc_net_dev_path,
                          const char *sys_net_dir,
                          const char *proc_wireless_path,
                          kira_net_snapshot_t *out) {
    if (!proc_net_dev_path || !out) {
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->primary_index = -1;

    FILE *fp = fopen(proc_net_dev_path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    int line_no = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        line_no++;
        if (line_no <= 2) {
            continue;
        }
        if (out->count >= KIRA_NET_MAX_IFACES) {
            break;
        }

        char *colon = strchr(line, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';

        kira_net_iface_t *iface = &out->ifaces[out->count];
        memset(iface, 0, sizeof(*iface));
        copy_trimmed(iface->name, sizeof(iface->name), line);
        if (iface->name[0] == '\0') {
            continue;
        }

        uint64_t rx_bytes = 0, rx_pkts = 0, rx_errs = 0, rx_drop = 0;
        uint64_t rx_fifo = 0, rx_frame = 0, rx_comp = 0, rx_mcast = 0;
        uint64_t tx_bytes = 0, tx_pkts = 0, tx_errs = 0, tx_drop = 0;
        uint64_t tx_fifo = 0, tx_colls = 0, tx_carrier = 0, tx_comp = 0;

        int parsed = sscanf(colon + 1,
                            " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                            " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                            " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64
                            " %" SCNu64 " %" SCNu64 " %" SCNu64 " %" SCNu64,
                            &rx_bytes, &rx_pkts, &rx_errs, &rx_drop,
                            &rx_fifo, &rx_frame, &rx_comp, &rx_mcast,
                            &tx_bytes, &tx_pkts, &tx_errs, &tx_drop,
                            &tx_fifo, &tx_colls, &tx_carrier, &tx_comp);
        if (parsed < 12) {
            continue;
        }

        iface->rx_bytes = rx_bytes;
        iface->rx_packets = rx_pkts;
        iface->rx_errs = rx_errs;
        iface->rx_drop = rx_drop;
        iface->tx_bytes = tx_bytes;
        iface->tx_packets = tx_pkts;
        iface->tx_errs = tx_errs;
        iface->tx_drop = tx_drop;

        inspect_sysfs_iface(sys_net_dir, iface);
        out->count++;
    }
    fclose(fp);

    parse_proc_wireless(proc_wireless_path, out);

    int best_score = -1;
    for (size_t i = 0; i < out->count; i++) {
        const kira_net_iface_t *iface = &out->ifaces[i];
        out->total_rx_bytes += iface->rx_bytes;
        out->total_tx_bytes += iface->tx_bytes;

        if (iface->is_up) {
            out->active_count++;
        }
        if (!iface->is_loopback) {
            out->non_loopback_count++;
            out->ext_rx_bytes += iface->rx_bytes;
            out->ext_tx_bytes += iface->tx_bytes;
            if (iface->is_up) {
                out->non_loopback_up_count++;
            }
        }
        if (iface->is_wifi) {
            out->wifi_count++;
        }

        int score = iface_priority(iface);
        if (score > best_score) {
            best_score = score;
            out->primary_index = (int)i;
        }
    }

    return 0;
}

int kira_net_collect(kira_net_snapshot_t *out) {
    return kira_net_collect_from("/proc/net/dev",
                                 "/sys/class/net",
                                 "/proc/net/wireless",
                                 out);
}

const kira_net_iface_t *kira_net_primary(const kira_net_snapshot_t *snap) {
    if (!snap || snap->primary_index < 0 ||
        (size_t)snap->primary_index >= snap->count) {
        return NULL;
    }
    return &snap->ifaces[snap->primary_index];
}

const char *kira_net_kind_name(kira_net_kind_t kind) {
    switch (kind) {
        case KIRA_NET_KIND_LOOPBACK: return "LOCAL";
        case KIRA_NET_KIND_ETHERNET: return "ETH";
        case KIRA_NET_KIND_WIFI:     return "Wi-Fi";
        case KIRA_NET_KIND_VIRTUAL:  return "VIRT";
        case KIRA_NET_KIND_UNKNOWN:
        default:                     return "NET";
    }
}

int kira_net_format_bytes(uint64_t bytes, char *buf, size_t buf_cap) {
    if (!buf || buf_cap == 0) {
        return -1;
    }
    static const char *units[] = { "B", "KB", "MB", "GB", "TB" };
    double val = (double)bytes;
    size_t idx = 0;
    while (val >= 1024.0 && idx < 4) {
        val /= 1024.0;
        idx++;
    }
    int written = 0;
    if (idx == 0) {
        written = snprintf(buf, buf_cap, "%" PRIu64 " B", bytes);
    } else {
        written = snprintf(buf, buf_cap, "%.1f %s", val, units[idx]);
    }
    if (written < 0) {
        buf[0] = '\0';
        return -1;
    }
    if ((size_t)written >= buf_cap) {
        return (int)(buf_cap - 1);
    }
    return written;
}

int kira_net_format_summary(const kira_net_snapshot_t *snap,
                            char *buf,
                            size_t buf_cap) {
    if (!snap || !buf || buf_cap == 0) {
        return -1;
    }
    const kira_net_iface_t *primary = kira_net_primary(snap);
    if (!primary) {
        int n = snprintf(buf, buf_cap, "NET OFFLINE | 0 ifaces");
        if (n < 0) {
            buf[0] = '\0';
            return -1;
        }
        return ((size_t)n >= buf_cap) ? (int)(buf_cap - 1) : n;
    }

    char rx_str[32];
    char tx_str[32];
    kira_net_format_bytes(primary->rx_bytes, rx_str, sizeof(rx_str));
    kira_net_format_bytes(primary->tx_bytes, tx_str, sizeof(tx_str));

    const char *state_tag = primary->is_up ? "UP" : "DOWN";
    const char *plural = (snap->count == 1) ? "iface" : "ifaces";
    int n = 0;

    if (primary->is_wifi && primary->wifi_has_signal) {
        n = snprintf(buf, buf_cap,
                     "%s %s %s (%d dBm) | RX %s TX %s | %zu %s",
                     kira_net_kind_name(primary->kind),
                     primary->name,
                     state_tag,
                     (int)primary->wifi_signal_dbm,
                     rx_str,
                     tx_str,
                     snap->count,
                     plural);
    } else if (primary->is_loopback) {
        n = snprintf(buf, buf_cap,
                     "%s %s %s (loopback) | RX %s TX %s | %zu %s",
                     kira_net_kind_name(primary->kind),
                     primary->name,
                     state_tag,
                     rx_str,
                     tx_str,
                     snap->count,
                     plural);
    } else {
        n = snprintf(buf, buf_cap,
                     "%s %s %s | RX %s TX %s | %zu %s",
                     kira_net_kind_name(primary->kind),
                     primary->name,
                     state_tag,
                     rx_str,
                     tx_str,
                     snap->count,
                     plural);
    }

    if (n < 0) {
        buf[0] = '\0';
        return -1;
    }
    return ((size_t)n >= buf_cap) ? (int)(buf_cap - 1) : n;
}
