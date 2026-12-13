#ifndef KIRA_NET_H
#define KIRA_NET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_NET_MAX_IFACES 32
#define KIRA_NET_IFNAME_LEN 32
#define KIRA_NET_STATE_LEN  24

typedef enum {
    KIRA_NET_KIND_UNKNOWN = 0,
    KIRA_NET_KIND_LOOPBACK,
    KIRA_NET_KIND_ETHERNET,
    KIRA_NET_KIND_WIFI,
    KIRA_NET_KIND_VIRTUAL
} kira_net_kind_t;

typedef struct {
    char            name[KIRA_NET_IFNAME_LEN];
    char            operstate[KIRA_NET_STATE_LEN];
    kira_net_kind_t kind;
    bool            is_loopback;
    bool            is_wifi;
    bool            is_up;
    uint64_t        rx_bytes;
    uint64_t        rx_packets;
    uint64_t        rx_errs;
    uint64_t        rx_drop;
    uint64_t        tx_bytes;
    uint64_t        tx_packets;
    uint64_t        tx_errs;
    uint64_t        tx_drop;
    bool            wifi_has_signal;
    int32_t         wifi_link_quality;
    int32_t         wifi_signal_dbm;
    int32_t         wifi_noise_dbm;
} kira_net_iface_t;

typedef struct {
    kira_net_iface_t ifaces[KIRA_NET_MAX_IFACES];
    size_t           count;
    size_t           active_count;
    size_t           non_loopback_count;
    size_t           non_loopback_up_count;
    size_t           wifi_count;
    int              primary_index;
    uint64_t         total_rx_bytes;
    uint64_t         total_tx_bytes;
    uint64_t         ext_rx_bytes;
    uint64_t         ext_tx_bytes;
} kira_net_snapshot_t;

/* Collects live Linux network & Wi-Fi telemetry from /proc/net/dev,
 * /sys/class/net/<iface>/operstate, and /proc/net/wireless.
 * Returns 0 on success, -1 on error. */
int kira_net_collect(kira_net_snapshot_t *out);

/* Collects network & Wi-Fi telemetry from custom paths (useful for testing).
 * sys_net_dir and proc_wireless_path may be NULL to skip sysfs/wireless lookups.
 * Returns 0 on success, -1 on error. */
int kira_net_collect_from(const char *proc_net_dev_path,
                          const char *sys_net_dir,
                          const char *proc_wireless_path,
                          kira_net_snapshot_t *out);

/* Returns the primary interface in a snapshot, or NULL if none exist. */
const kira_net_iface_t *kira_net_primary(const kira_net_snapshot_t *snap);

/* Returns a short human-readable label for a kira_net_kind_t value. */
const char *kira_net_kind_name(kira_net_kind_t kind);

/* Formats a byte counter into a human-readable string (e.g. "34.7 KB").
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_net_format_bytes(uint64_t bytes, char *buf, size_t buf_cap);

/* Formats a clean single-line status summary for the KiraOS Control Center.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_net_format_summary(const kira_net_snapshot_t *snap,
                            char *buf,
                            size_t buf_cap);

#endif
