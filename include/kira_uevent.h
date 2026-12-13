#ifndef KIRA_UEVENT_H
#define KIRA_UEVENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.5.0 Zero-Systemd Linux kobject_uevent Hotplug Parser & Dispatcher
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses Linux netlink NETLINK_KOBJECT_UEVENT NUL-separated key=value payloads
 * (with or without the leading "<action>@<devpath>\0" kernel header line),
 * extracting ACTION, SUBSYSTEM, DEVPATH, DEVNAME, DEVTYPE, SEQNUM, and
 * arbitrary auxiliary properties, then routing events through a zero-allocation
 * subsystem callback dispatcher.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Buffer and capacity limits */
#define KIRA_UEVENT_MAX_ACTION_LEN   32U
#define KIRA_UEVENT_MAX_SUBSYS_LEN   64U
#define KIRA_UEVENT_MAX_PATH_LEN    256U
#define KIRA_UEVENT_MAX_NAME_LEN    128U
#define KIRA_UEVENT_MAX_TYPE_LEN     64U
#define KIRA_UEVENT_MAX_KEY_LEN      64U
#define KIRA_UEVENT_MAX_VAL_LEN     256U
#define KIRA_UEVENT_MAX_PROPS        32U
#define KIRA_UEVENT_MAX_HANDLERS     32U
#define KIRA_UEVENT_MAX_MSG_LEN   65536U

/* Status / error codes */
#define KIRA_UEVENT_OK                0
#define KIRA_UEVENT_ERR_ARGS         -1
#define KIRA_UEVENT_ERR_FORMAT       -2
#define KIRA_UEVENT_ERR_OVERFLOW     -3
#define KIRA_UEVENT_ERR_NOT_FOUND    -4

/* Linux kobject_uevent ACTION values */
typedef enum {
    KIRA_UEVENT_ACTION_UNKNOWN = 0,
    KIRA_UEVENT_ACTION_ADD,
    KIRA_UEVENT_ACTION_REMOVE,
    KIRA_UEVENT_ACTION_CHANGE,
    KIRA_UEVENT_ACTION_BIND,
    KIRA_UEVENT_ACTION_UNBIND,
    KIRA_UEVENT_ACTION_MOVE,
    KIRA_UEVENT_ACTION_ONLINE,
    KIRA_UEVENT_ACTION_OFFLINE
} kira_uevent_action_t;

/* Action bitmask helpers for filtered dispatcher subscriptions */
#define KIRA_UEVENT_ACTION_BIT(act) (1U << (unsigned int)(act))
#define KIRA_UEVENT_ACTION_MASK_ALL 0xFFFFFFFFU

/* Linux kobject_uevent SUBSYSTEM categories */
typedef enum {
    KIRA_UEVENT_SUBSYS_UNKNOWN = 0,
    KIRA_UEVENT_SUBSYS_USB,
    KIRA_UEVENT_SUBSYS_DRM,
    KIRA_UEVENT_SUBSYS_INPUT,
    KIRA_UEVENT_SUBSYS_BLOCK,
    KIRA_UEVENT_SUBSYS_NET,
    KIRA_UEVENT_SUBSYS_OTHER,
    KIRA_UEVENT_SUBSYS_ANY /* Wildcard for dispatcher subscriptions */
} kira_uevent_subsystem_t;

/* USB4 / Thunderbolt Lock-Screen DMA Guard policy decision (C14) */
typedef enum {
    KIRA_USB4_DENY = 0,
    KIRA_USB4_ALLOW_IOMMU,
    KIRA_USB4_PROMPT_USER,
    KIRA_USB4_DEGRADED_WARN
} kira_usb4_action_t;

/* Policy evaluation context for USB4 / Thunderbolt DMA guard (C14) */
typedef struct {
    bool session_locked;
    bool iommu_dma_protection;
    bool enrolled;
    bool in_boot_acl;
} kira_usb4_policy_ctx_t;

/* Parsed USB INTERFACE=<class>/<subclass>/<protocol> descriptor (N80) */
typedef struct {
    uint8_t iface_class;
    uint8_t iface_subclass;
    uint8_t iface_protocol;
} kira_usb_iface_t;

/* Generic key=value property preserved from the uevent environment */
typedef struct {
    char key[KIRA_UEVENT_MAX_KEY_LEN];
    char value[KIRA_UEVENT_MAX_VAL_LEN];
} kira_uevent_prop_t;

/* Parsed Linux kobject_uevent message */
typedef struct {
    kira_uevent_action_t    action;
    char                    action_raw[KIRA_UEVENT_MAX_ACTION_LEN];

    kira_uevent_subsystem_t subsystem;
    char                    subsystem_raw[KIRA_UEVENT_MAX_SUBSYS_LEN];

    char                    devpath[KIRA_UEVENT_MAX_PATH_LEN];
    char                    devname[KIRA_UEVENT_MAX_NAME_LEN];
    char                    devtype[KIRA_UEVENT_MAX_TYPE_LEN];

    uint64_t                seqnum;
    bool                    has_seqnum;
    bool                    has_header;

    uint32_t                major;
    uint32_t                minor;
    bool                    has_major;
    bool                    has_minor;

    kira_uevent_prop_t      props[KIRA_UEVENT_MAX_PROPS];
    size_t                  prop_count;
    bool                    truncated;
} kira_uevent_t;

/* Callback invoked when a matching uevent is dispatched */
typedef void (*kira_uevent_callback_t)(const kira_uevent_t *event,
                                       void *user_data);

/* Registered callback slot */
typedef struct {
    int                     id;
    bool                    active;
    kira_uevent_subsystem_t subsystem;
    uint32_t                action_mask;
    char                    devtype_filter[KIRA_UEVENT_MAX_TYPE_LEN];
    kira_uevent_callback_t  callback;
    void                   *user_data;
} kira_uevent_handler_t;

/* Dispatcher runtime telemetry */
typedef struct {
    uint64_t total_ingested;
    uint64_t total_dispatched;
    uint64_t total_callbacks_fired;
    uint64_t total_parse_errors;
    uint64_t total_unmatched;
    uint64_t last_seqnum;
    bool     has_last_seqnum;
    uint64_t out_of_order_seqnums;
} kira_uevent_stats_t;

/* Zero-allocation subsystem callback dispatcher */
typedef struct {
    kira_uevent_handler_t handlers[KIRA_UEVENT_MAX_HANDLERS];
    size_t                active_count;
    int                   next_id;
    kira_uevent_stats_t   stats;
} kira_uevent_dispatcher_t;

/*
 * Parse a raw Linux netlink kobject_uevent NUL-separated payload into `out`.
 *
 * Accepts both:
 *   - Full kernel netlink messages starting with "<action>@<devpath>\0"
 *     followed by "KEY=VALUE\0" pairs.
 *   - Headerless "KEY=VALUE\0" uevent payloads.
 *
 * Requires valid ACTION, SUBSYSTEM, and DEVPATH fields to succeed.
 * Returns KIRA_UEVENT_OK (0) on success, KIRA_UEVENT_ERR_ARGS on invalid args,
 * KIRA_UEVENT_ERR_OVERFLOW if len exceeds KIRA_UEVENT_MAX_MSG_LEN, or
 * KIRA_UEVENT_ERR_FORMAT if the payload is malformed or missing required fields.
 */
int kira_uevent_parse(const char *buf, size_t len, kira_uevent_t *out);

/*
 * Verify that a NETLINK_KOBJECT_UEVENT message originated from the Linux
 * kernel (nl_pid == 0) rather than an unprivileged userspace sender.
 */
bool kira_uevent_is_kernel_origin(uint32_t nl_pid);

/*
 * Extract the PCI BDF (e.g. "0000:00:02.0") from a kernel-originated DRM
 * GPU wedge uevent (RFC-W29-T2).
 *
 * Security invariants:
 *   - Rejects NULL arguments.
 *   - Enforces kernel netlink origin (nl_pid == 0U).
 *   - Enforces DRM PCI display class allowlist ((pci_class & 0xFFFF00U) == 0x030000U).
 *   - Requires KIRA_UEVENT_SUBSYS_DRM and a non-empty WEDGED property.
 *   - Extracts PCI BDF from PCI_SLOT_NAME (preferred) or devpath, validated to
 *     [0-9a-fA-F:.], NUL-terminated into out_bdf[16].
 */
bool kira_uevent_extract_drm_wedge_bdf(const kira_uevent_t *ev,
                                       uint32_t nl_pid,
                                       uint32_t pci_class,
                                       char out_bdf[16]);

/*
 * Evaluate USB4 / Thunderbolt Lock-Screen DMA Guard policy (C14) for a parsed
 * uevent. Inspects SUBSYSTEM=thunderbolt events with ACTION=add or ACTION=change:
 *   - While session_locked: denies any new device unless in_boot_acl.
 *   - When unlocked with iommu_dma_protection && (enrolled || in_boot_acl):
 *     returns KIRA_USB4_ALLOW_IOMMU.
 *   - If !iommu_dma_protection (advisory IOMMU): returns KIRA_USB4_DEGRADED_WARN.
 *   - Unknown unlocked devices with IOMMU enabled: returns KIRA_USB4_PROMPT_USER.
 *   - Non-thunderbolt events or non-add/change actions (e.g. remove/unbind or
 *     mounted block storage) are never denied/torn down (KIRA_USB4_ALLOW_IOMMU).
 *   - NULL arguments fail closed with KIRA_USB4_DENY.
 */
kira_usb4_action_t kira_uevent_eval_usb4(const kira_uevent_t *ev,
                                         const kira_usb4_policy_ctx_t *ctx);

/*
 * Parse the USB INTERFACE="<class>/<subclass>/<protocol>" property from `ev`
 * into `out` as strict decimal integers in [0, 255] (N80).
 */
bool kira_uevent_parse_usb_interface(const kira_uevent_t *ev, kira_usb_iface_t *out);

/*
 * Look up an auxiliary key=value property by exact key name (e.g. "DRIVER",
 * "PRODUCT", "IFINDEX", "MODALIAS"). Returns NULL if not present.
 */
const char *kira_uevent_get_prop(const kira_uevent_t *event, const char *key);

/*
 * Convert between action enums and canonical uppercase/lowercase strings.
 */
kira_uevent_action_t kira_uevent_action_from_str(const char *str);
const char *kira_uevent_action_to_str(kira_uevent_action_t action);

/*
 * Convert between subsystem enums and canonical lowercase strings.
 */
kira_uevent_subsystem_t kira_uevent_subsystem_from_str(const char *str);
const char *kira_uevent_subsystem_to_str(kira_uevent_subsystem_t subsystem);

/*
 * Format a concise single-line human-readable summary of a parsed uevent
 * into `out_buf` (always NUL-terminated if `out_size > 0`).
 * Sanitizes control characters (including CR/LF) to prevent log forging.
 * Returns the number of characters written (excluding NUL), or negative on error.
 */
int kira_uevent_format_summary(const kira_uevent_t *event,
                               char *out_buf,
                               size_t out_size);

/*
 * Initialize a subsystem callback dispatcher.
 */
int kira_uevent_dispatcher_init(kira_uevent_dispatcher_t *disp);

/*
 * Register a callback for a specific subsystem (or KIRA_UEVENT_SUBSYS_ANY).
 * Returns a positive handler ID on success, or a negative error code.
 */
int kira_uevent_dispatcher_register(kira_uevent_dispatcher_t *disp,
                                    kira_uevent_subsystem_t subsystem,
                                    kira_uevent_callback_t callback,
                                    void *user_data);

/*
 * Register a callback with subsystem, action bitmask, and optional DEVTYPE filter.
 * Pass KIRA_UEVENT_ACTION_MASK_ALL for all actions, and NULL or "" for any devtype.
 * Returns a positive handler ID on success, or a negative error code.
 */
int kira_uevent_dispatcher_register_filtered(kira_uevent_dispatcher_t *disp,
                                             kira_uevent_subsystem_t subsystem,
                                             uint32_t action_mask,
                                             const char *devtype_filter,
                                             kira_uevent_callback_t callback,
                                             void *user_data);

/*
 * Unregister a previously registered callback by its handler ID.
 * Returns KIRA_UEVENT_OK on success, or KIRA_UEVENT_ERR_NOT_FOUND / ERR_ARGS.
 */
int kira_uevent_dispatcher_unregister(kira_uevent_dispatcher_t *disp,
                                      int handler_id);

/*
 * Dispatch an already-parsed uevent to all matching registered callbacks.
 * Returns the number of callbacks invoked (>= 0), or a negative error code.
 */
int kira_uevent_dispatcher_dispatch(kira_uevent_dispatcher_t *disp,
                                    const kira_uevent_t *event);

/*
 * Convenience pipeline: parse a raw netlink payload and immediately dispatch it.
 * If `out_event` is non-NULL, the parsed event is copied into it on success.
 * Returns the number of callbacks invoked (>= 0) on success, or a negative
 * error code (KIRA_UEVENT_ERR_ARGS / KIRA_UEVENT_ERR_FORMAT) on failure.
 */
int kira_uevent_dispatcher_ingest(kira_uevent_dispatcher_t *disp,
                                  const char *buf,
                                  size_t len,
                                  kira_uevent_t *out_event);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_UEVENT_H */
