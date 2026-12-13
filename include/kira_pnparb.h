#ifndef KIRA_PNPARB_H
#define KIRA_PNPARB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_quorum_probe.h"

/*
 * N80 Kira-PnPArb — USB/USB4 Pre-Bind Quarantine & BadUSB Class-Morph Arbiter
 * Pure C11, zero heap allocation, <= 4,176 B static/struct footprint.
 */

#define KIRA_PNPARB_MAX_SLOTS       32U
#define KIRA_PNPARB_TOPO_MAX        76U
#define KIRA_PNPARB_VETO_DEFAULT     8U
#define KIRA_PNPARB_VETO_CAP       255U

/* USB Interface Class Bitmask Helpers (bInterfaceClass 0x00..0x1E -> bit N; >=0x1F -> bit 31) */
#define KIRA_USB_CLASS_BIT(cls) \
    (((uint32_t)(cls) < 31U) ? (1U << (uint32_t)(cls)) : (1U << 31U))

#define KIRA_USB_CLASS_AUDIO        KIRA_USB_CLASS_BIT(0x01U)
#define KIRA_USB_CLASS_CDC          KIRA_USB_CLASS_BIT(0x02U)
#define KIRA_USB_CLASS_HID          KIRA_USB_CLASS_BIT(0x03U)
#define KIRA_USB_CLASS_MASS_STORAGE KIRA_USB_CLASS_BIT(0x08U)
#define KIRA_USB_CLASS_HUB          KIRA_USB_CLASS_BIT(0x09U)
#define KIRA_USB_CLASS_VIDEO        KIRA_USB_CLASS_BIT(0x0EU)
#define KIRA_USB_CLASS_WIRELESS     KIRA_USB_CLASS_BIT(0xE0U)
#define KIRA_USB_CLASS_VENDOR       KIRA_USB_CLASS_BIT(0xFFU)

/* Slot flags */
#define KIRA_PNPARB_FLAG_SUBTREE_QUAR      (1U << 0)
#define KIRA_PNPARB_FLAG_MOUNTARK_NOTIFIED (1U << 1)

typedef enum {
    KIRA_PNPARB_SLOT_FREE        = 0,
    KIRA_PNPARB_SLOT_PREBIND     = 1,
    KIRA_PNPARB_SLOT_AUTHORIZED  = 2,
    KIRA_PNPARB_SLOT_QUARANTINED = 3,
    KIRA_PNPARB_SLOT_KILLED      = 4
} kira_pnparb_slot_state_t;

typedef enum {
    KIRA_PNPARB_ALLOW              = 0,
    KIRA_PNPARB_PREBIND_QUARANTINE = 1,
    KIRA_PNPARB_IGNORE_NON_USB     = 2,
    KIRA_PNPARB_QUARANTINED        = 3,
    KIRA_PNPARB_KILL_BADUSB        = 4,
    KIRA_PNPARB_ERR_INVALID        = -1,
    KIRA_PNPARB_ERR_FULL           = -2
} kira_pnparb_verdict_t;

typedef struct {
    uint64_t topo_hash;
    uint64_t dev_id;
    uint64_t first_seen_ns;
    uint64_t last_seen_ns;
    uint32_t sealed_class_mask;
    uint32_t observed_class_mask;
    uint16_t vid;
    uint16_t pid;
    uint16_t veto_count;
    uint8_t  state;
    uint8_t  sealed;
    uint8_t  flags;
    uint8_t  pad[3];
    char     topo_path[KIRA_PNPARB_TOPO_MAX];
} kira_pnparb_slot_t;

_Static_assert(sizeof(kira_pnparb_slot_t) == 128U, "kira_pnparb_slot_t == 128B");

typedef struct {
    kira_pnparb_slot_t slots[KIRA_PNPARB_MAX_SLOTS];
    uint64_t total_events;
    uint64_t badusb_kills;
    uint64_t subtree_quarantines;
    uint64_t non_usb_ignored;
    uint32_t allowed_class_mask;
    uint32_t veto_bound;
    uint32_t active_slots;
    uint32_t quarantined_slots;
    uint8_t  authorized_default;
    uint8_t  strict_prebind;
    uint8_t  pad[6];
} kira_pnparb_t;

_Static_assert(sizeof(kira_pnparb_t) <= 4176, "Kira-PnPArb BSS cap");

/* Initialize arbiter with pre-bind quarantine (authorized_default = 0). */
void kira_pnparb_init(kira_pnparb_t *arb);

/* Returns true iff subsystem is strictly USB or USB4 (rejects PCI/PCIe/internal buses). */
bool kira_pnparb_is_usb_subsystem(const char *subsystem);

/* Parse kernel uevent INTERFACE="class/subclass/protocol" into a class bitmask (0 on invalid). */
uint32_t kira_pnparb_parse_interface_mask(const char *iface_str);

/*
 * Evaluate a USB/USB4 device enumeration or re-enumeration event.
 * - Rejects non-USB/USB4 subsystems with KIRA_PNPARB_IGNORE_NON_USB.
 * - Seals immutable sealed_class_mask on first enumeration.
 * - Triggers KIRA_PNPARB_KILL_BADUSB + subtree quarantine + MountArk bridge on class morph.
 */
kira_pnparb_verdict_t kira_pnparb_on_enum(kira_pnparb_t *arb,
                                          kira_mountark_table_t *mountark,
                                          const char *subsystem,
                                          const char *topo_path,
                                          uint64_t dev_id,
                                          uint16_t vid,
                                          uint16_t pid,
                                          uint32_t class_mask,
                                          uint64_t now_ns);

/* Explicitly authorize a PREBIND slot (denied if QUARANTINED or KILLED). */
int kira_pnparb_approve_slot(kira_pnparb_t *arb, const char *topo_path);

/* Lookup a slot by topology path (returns NULL if not present). */
const kira_pnparb_slot_t *kira_pnparb_find_slot(const kira_pnparb_t *arb,
                                                const char *topo_path);

/*
 * Safe sysfs `authorized` writer anchored at sys_usb_dirfd.
 * Uses SYS_openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) with clean fallback to
 * component-walked openat(..., O_NOFOLLOW | O_CLOEXEC) on ENOSYS.
 * Explicitly rejects leading '/' and '..' path components.
 */
int kira_pnparb_write_authorized_at(int sys_usb_dirfd,
                                    const char *rel_dev_path,
                                    bool authorize);

/* Enforce pre-bind quarantine (`authorized_default = 0`) on a USB/USB4 host controller node. */
int kira_pnparb_enforce_host_default_at(int sys_usb_dirfd,
                                        const char *rel_host_path);

/* Self-test suite; returns 0 on PASS, negative error code on FAIL. */
int kira_pnparb_selftest(void);

#endif /* KIRA_PNPARB_H */
