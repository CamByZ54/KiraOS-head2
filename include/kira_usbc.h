#ifndef KIRA_USBC_H
#define KIRA_USBC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Default Linux sysfs Type-C class root */
#define KIRA_USBC_DEFAULT_SYSFS_ROOT "/sys/class/typec"

/* Capacity and string limits */
#define KIRA_USBC_MAX_PORTS          16U
#define KIRA_USBC_MAX_EVENTS         32U
#define KIRA_USBC_NAME_MAX           32U
#define KIRA_USBC_REV_STR_MAX        16U
#define KIRA_USBC_PATH_MAX           512U

/* Well-known USB-C Alternate Mode SVIDs */
#define KIRA_USBC_SVID_DISPLAYPORT   0xFF01U
#define KIRA_USBC_SVID_THUNDERBOLT   0x8087U

typedef enum {
    KIRA_USBC_POWER_ROLE_UNKNOWN = 0,
    KIRA_USBC_POWER_ROLE_SOURCE  = 1,
    KIRA_USBC_POWER_ROLE_SINK    = 2
} kira_usbc_power_role_t;

typedef enum {
    KIRA_USBC_DATA_ROLE_UNKNOWN = 0,
    KIRA_USBC_DATA_ROLE_HOST    = 1,
    KIRA_USBC_DATA_ROLE_DEVICE  = 2
} kira_usbc_data_role_t;

typedef enum {
    KIRA_USBC_ORIENTATION_UNKNOWN = 0,
    KIRA_USBC_ORIENTATION_NORMAL  = 1,
    KIRA_USBC_ORIENTATION_REVERSE = 2
} kira_usbc_orientation_t;

typedef enum {
    KIRA_USBC_OP_MODE_UNKNOWN = 0,
    KIRA_USBC_OP_MODE_DEFAULT = 1,
    KIRA_USBC_OP_MODE_1_5A    = 2,
    KIRA_USBC_OP_MODE_3_0A    = 3,
    KIRA_USBC_OP_MODE_USB_PD  = 4
} kira_usbc_op_mode_t;

typedef enum {
    KIRA_USBC_PD_TIER_NONE     = 0, /* 0 W */
    KIRA_USBC_PD_TIER_LEGACY   = 1, /* <= 15 W */
    KIRA_USBC_PD_TIER_STANDARD = 2, /* <= 45 W */
    KIRA_USBC_PD_TIER_FAST     = 3, /* <= 65 W */
    KIRA_USBC_PD_TIER_HIGH     = 4, /* <= 100 W (SPR max) */
    KIRA_USBC_PD_TIER_EPR      = 5  /* > 100 W (Extended Power Range, up to 240 W) */
} kira_usbc_pd_tier_t;

typedef enum {
    KIRA_USBC_DP_PIN_NONE = 0,
    KIRA_USBC_DP_PIN_C    = 1, /* 4-lane DisplayPort */
    KIRA_USBC_DP_PIN_D    = 2, /* 2-lane DisplayPort + USB 3.x */
    KIRA_USBC_DP_PIN_E    = 3, /* 4-lane DisplayPort (adapter) */
    KIRA_USBC_DP_PIN_F    = 4  /* 2-lane DisplayPort + USB 3.x (adapter) */
} kira_usbc_dp_pin_t;

typedef struct {
    uint8_t major;
    uint8_t minor;
    bool    valid;
    char    raw[KIRA_USBC_REV_STR_MAX];
} kira_usbc_pd_rev_t;

typedef struct {
    bool               present;          /* DisplayPort Alt-Mode (SVID 0xFF01) discovered */
    bool               active;           /* Alt-Mode currently active */
    bool               hpd_high;         /* Hot Plug Detect asserted */
    uint16_t           svid;             /* 0xFF01 for DisplayPort */
    uint8_t            mode_index;       /* Alt-Mode index */
    uint32_t           vdo;              /* Raw 32-bit VDO if present */
    kira_usbc_dp_pin_t pin_assignment;   /* Active DP pin assignment (C/D/E/F) */
    uint8_t            dp_lanes;         /* 4 for C/E, 2 for D/F, 0 if inactive/unknown */
    bool               usb3_concurrent;  /* True when 2-lane DP shares cable with USB 3.x */
} kira_usbc_dp_altmode_t;

typedef struct {
    bool               present;          /* portN-partner directory exists */
    bool               supports_pd;      /* partner supports USB Power Delivery */
    kira_usbc_pd_rev_t pd_revision;      /* partner USB-PD revision */
    uint16_t           vendor_id;        /* parsed from identity/id_header if available */
    uint16_t           product_id;       /* parsed from identity/product if available */
} kira_usbc_partner_t;

typedef struct {
    uint32_t           voltage_mv;       /* Negotiated voltage in millivolts */
    uint32_t           current_ma;       /* Negotiated current in milliamperes */
    uint32_t           power_mw;         /* voltage_mv * current_ma / 1000 */
    uint32_t           power_w;          /* voltage_mv * current_ma / 1000000 */
    double             power_watts;      /* Exact floating-point wattage */
    kira_usbc_pd_tier_t tier;            /* Power tier classification */
    bool               valid;            /* True if voltage & current were read */
} kira_usbc_power_contract_t;

typedef struct {
    uint32_t                   port_index;
    char                       name[KIRA_USBC_NAME_MAX]; /* e.g. "port0" */
    kira_usbc_power_role_t     power_role;
    kira_usbc_data_role_t      data_role;
    kira_usbc_orientation_t    orientation;
    kira_usbc_op_mode_t        op_mode;
    kira_usbc_pd_rev_t         pd_revision;
    kira_usbc_partner_t        partner;
    kira_usbc_power_contract_t power;
    kira_usbc_dp_altmode_t     dp_altmode;
} kira_usbc_port_t;

typedef struct {
    size_t           count;
    kira_usbc_port_t ports[KIRA_USBC_MAX_PORTS];
} kira_usbc_snapshot_t;

typedef enum {
    KIRA_USBC_EVENT_NONE                = 0,
    KIRA_USBC_EVENT_PARTNER_CONNECTED   = 1,
    KIRA_USBC_EVENT_PARTNER_DISCONNECTED = 2,
    KIRA_USBC_EVENT_POWER_ROLE_CHANGED  = 3,
    KIRA_USBC_EVENT_DATA_ROLE_CHANGED   = 4,
    KIRA_USBC_EVENT_POWER_CHANGED       = 5,
    KIRA_USBC_EVENT_DP_ALTMODE_ENTERED  = 6,
    KIRA_USBC_EVENT_DP_ALTMODE_EXITED   = 7,
    KIRA_USBC_EVENT_DP_HPD_CHANGED      = 8
} kira_usbc_event_type_t;

typedef struct {
    uint32_t               port_index;
    kira_usbc_event_type_t type;
    uint32_t               prev_power_w;
    uint32_t               new_power_w;
} kira_usbc_event_t;

typedef struct {
    char                 sysfs_root[KIRA_USBC_PATH_MAX];
    kira_usbc_snapshot_t last_snapshot;
    bool                 has_snapshot;
    uint32_t             poll_count;
} kira_usbc_monitor_t;

/* Pure wattage & PD tier calculation helpers */
uint32_t            kira_usbc_calc_wattage_w(uint32_t voltage_mv, uint32_t current_ma);
uint32_t            kira_usbc_calc_wattage_mw(uint32_t voltage_mv, uint32_t current_ma);
double              kira_usbc_calc_watts(uint32_t voltage_mv, uint32_t current_ma);
kira_usbc_pd_tier_t kira_usbc_classify_power_tier(uint32_t power_w);

/* Sysfs value parsers (usable independently for deterministic testing) */
kira_usbc_power_role_t  kira_usbc_parse_power_role(const char *text);
kira_usbc_data_role_t   kira_usbc_parse_data_role(const char *text);
kira_usbc_orientation_t kira_usbc_parse_orientation(const char *text);
kira_usbc_op_mode_t     kira_usbc_parse_op_mode(const char *text);
int                     kira_usbc_parse_pd_revision(const char *text,
                                                    kira_usbc_pd_rev_t *out_rev);
kira_usbc_dp_pin_t      kira_usbc_parse_dp_pin_assignment(const char *text);

/* Sysfs scanning API (pass NULL for default "/sys/class/typec") */
int kira_usbc_scan_port(const char *sysfs_root,
                        uint32_t port_index,
                        kira_usbc_port_t *out_port);
int kira_usbc_scan_ports(const char *sysfs_root,
                         kira_usbc_snapshot_t *out_snapshot);

/* Stateful monitor & hotplug event diffing */
int kira_usbc_monitor_init(kira_usbc_monitor_t *mon, const char *sysfs_root);
int kira_usbc_monitor_poll(kira_usbc_monitor_t *mon,
                           kira_usbc_snapshot_t *out_snapshot,
                           kira_usbc_event_t *out_events,
                           size_t max_events,
                           size_t *out_event_count);

/* Human-readable string & summary formatters */
const char *kira_usbc_power_role_name(kira_usbc_power_role_t role);
const char *kira_usbc_data_role_name(kira_usbc_data_role_t role);
const char *kira_usbc_orientation_name(kira_usbc_orientation_t orient);
const char *kira_usbc_op_mode_name(kira_usbc_op_mode_t mode);
const char *kira_usbc_pd_tier_name(kira_usbc_pd_tier_t tier);
const char *kira_usbc_dp_pin_name(kira_usbc_dp_pin_t pin);
const char *kira_usbc_event_type_name(kira_usbc_event_type_t type);
int         kira_usbc_format_port_summary(const kira_usbc_port_t *port,
                                          char *buf,
                                          size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_USBC_H */
