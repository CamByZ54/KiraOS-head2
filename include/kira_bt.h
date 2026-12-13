#ifndef KIRA_BT_H
#define KIRA_BT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_BT_MAX_CONTROLLERS 16
#define KIRA_BT_MAX_RFKILL      32
#define KIRA_BT_HCI_NAME_LEN    32
#define KIRA_BT_NAME_LEN        64
#define KIRA_BT_ADDR_LEN        24
#define KIRA_BT_TYPE_LEN        32
#define KIRA_BT_PATH_LEN        256

typedef enum {
    KIRA_BT_STATE_UNAVAILABLE = 0,
    KIRA_BT_STATE_READY,
    KIRA_BT_STATE_SOFT_BLOCKED,
    KIRA_BT_STATE_HARD_BLOCKED
} kira_bt_state_t;

typedef struct {
    int32_t index;                        /* Numeric rfkill index (e.g. 0 for rfkill0) */
    char    dev_name[KIRA_BT_HCI_NAME_LEN]; /* Sysfs node name (e.g. "rfkill0") */
    char    name[KIRA_BT_NAME_LEN];       /* Switch name (e.g. "hci0", "tpacpi_bluetooth_sw") */
    char    type[KIRA_BT_TYPE_LEN];       /* Switch type (e.g. "bluetooth") */
    bool    soft_blocked;                 /* True if software-blocked */
    bool    hard_blocked;                 /* True if hardware-blocked */
} kira_bt_rfkill_t;

typedef struct {
    int32_t index;                        /* Numeric HCI index (e.g. 0 for hci0) */
    char    hci_name[KIRA_BT_HCI_NAME_LEN]; /* e.g. "hci0" */
    char    name[KIRA_BT_NAME_LEN];       /* Friendly name / product name or hci_name fallback */
    char    address[KIRA_BT_ADDR_LEN];    /* MAC address (e.g. "AA:BB:CC:DD:EE:FF") */
    char    type[KIRA_BT_TYPE_LEN];       /* Controller type (e.g. "BR/EDR", "LE", "AMP") */
    char    bus[KIRA_BT_TYPE_LEN];        /* Transport bus (e.g. "USB", "PCI", "UART", "VIRTUAL") */
    bool    has_address;                  /* True if address was read from sysfs */
    bool    rfkill_matched;               /* True if correlated with an RFKill switch */
    bool    soft_blocked;                 /* Effective soft-block state */
    bool    hard_blocked;                 /* Effective hard-block state */
    bool    powered;                      /* True if controller is unblocked (ready) */
} kira_bt_controller_t;

typedef struct {
    char                 sysfs_root[KIRA_BT_PATH_LEN];
    bool                 bluetooth_sysfs_present;
    bool                 rfkill_sysfs_present;
    bool                 fallback_mode;   /* True when no BT controllers or BT rfkill exist (e.g. VM) */
    kira_bt_state_t      state;
    kira_bt_controller_t controllers[KIRA_BT_MAX_CONTROLLERS];
    size_t               controller_count;
    size_t               active_count;    /* Controllers neither soft- nor hard-blocked */
    int                  primary_index;   /* Index into controllers[], or -1 if none */
    kira_bt_rfkill_t     rfkills[KIRA_BT_MAX_RFKILL];
    size_t               rfkill_count;    /* Number of Bluetooth RFKill switches detected */
    bool                 any_soft_blocked;
    bool                 any_hard_blocked;
} kira_bt_snapshot_t;

/* Probes live Linux Bluetooth / BlueZ controllers and RFKill switches under "/sys".
 * Returns 0 on success (including graceful VM fallback), -1 on invalid arguments. */
int kira_bt_probe(kira_bt_snapshot_t *out);

/* Probes Bluetooth / BlueZ controllers and RFKill switches under a configurable sysfs root
 * (e.g. "<root>/class/bluetooth/hci*" and "<root>/class/rfkill/rfkill*").
 * If sysfs_root is NULL or empty, defaults to "/sys".
 * Returns 0 on success (including graceful VM fallback), -1 on invalid arguments. */
int kira_bt_probe_from(const char *sysfs_root, kira_bt_snapshot_t *out);

/* Returns the primary Bluetooth controller in a snapshot, or NULL if none exist. */
const kira_bt_controller_t *kira_bt_primary(const kira_bt_snapshot_t *snap);

/* Returns a short human-readable label for a kira_bt_state_t value. */
const char *kira_bt_state_name(kira_bt_state_t state);

/* Formats a clean single-line Bluetooth status string for the KiraOS Control Center.
 * Returns number of characters written (excluding NUL), or -1 on error. */
int kira_bt_format_status(const kira_bt_snapshot_t *snap,
                          char *buf,
                          size_t buf_cap);

#endif /* KIRA_BT_H */
