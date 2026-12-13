#define _GNU_SOURCE

#include "kira_pnparb.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/*
 * N80 Kira-PnPArb — USB/USB4 Pre-Bind Quarantine & BadUSB Class-Morph Arbiter
 * Pure C11, zero heap allocation, zero static mutable BSS.
 */

#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif
#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH     0x08ULL
#endif

struct kira_open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

static uint64_t fnv1a_64(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    while (*s != '\0') {
        h ^= (uint64_t)(unsigned char)(*s);
        h *= 1099511628211ULL;
        s++;
    }
    return h;
}

static bool valid_rel_path(const char *p) {
    if (!p || p[0] == '\0' || p[0] == '/') {
        return false;
    }
    size_t len = 0U;
    for (const char *c = p; *c != '\0'; c++) {
        unsigned char uc = (unsigned char)*c;
        if (uc <= 0x20U || uc >= 0x7FU || uc == '\\') {
            return false;
        }
        if (*c == '.' && *(c + 1) == '.') {
            bool at_start = (c == p || *(c - 1) == '/');
            bool at_end = (*(c + 2) == '\0' || *(c + 2) == '/');
            if (at_start && at_end) {
                return false;
            }
        }
        len++;
        if (len >= 220U) {
            return false;
        }
    }
    if (p[len - 1U] == '/') {
        return false;
    }
    return true;
}

static bool topo_is_descendant(const char *ancestor, const char *candidate) {
    if (!ancestor || !candidate || ancestor[0] == '\0') {
        return false;
    }
    size_t alen = strlen(ancestor);
    if (strncmp(candidate, ancestor, alen) != 0) {
        return false;
    }
    char sep = candidate[alen];
    return (sep == '.' || sep == '/' || sep == ':');
}

static void bump_veto(kira_pnparb_slot_t *slot, uint32_t bound) {
    uint32_t cap = (bound == 0U || bound > KIRA_PNPARB_VETO_CAP)
                       ? KIRA_PNPARB_VETO_CAP
                       : bound;
    if ((uint32_t)slot->veto_count < cap) {
        slot->veto_count++;
    }
}

static void notify_mountark(kira_mountark_table_t *mountark,
                            kira_pnparb_slot_t *slot,
                            uint64_t dev_id,
                            uint64_t now_ns) {
    if (mountark != NULL) {
        uint64_t target_dev = (dev_id != 0U) ? dev_id : slot->dev_id;
        (void)kira_mark_quarantine_dev(mountark, target_dev, now_ns);
        slot->flags |= KIRA_PNPARB_FLAG_MOUNTARK_NOTIFIED;
    }
}

static void quarantine_subtree(kira_pnparb_t *arb,
                               kira_mountark_table_t *mountark,
                               const char *root_topo,
                               uint64_t now_ns) {
    for (uint32_t i = 0U; i < KIRA_PNPARB_MAX_SLOTS; i++) {
        kira_pnparb_slot_t *s = &arb->slots[i];
        if (s->state == KIRA_PNPARB_SLOT_FREE) {
            continue;
        }
        if (!topo_is_descendant(root_topo, s->topo_path)) {
            continue;
        }
        if (s->state != KIRA_PNPARB_SLOT_QUARANTINED &&
            s->state != KIRA_PNPARB_SLOT_KILLED) {
            s->state = KIRA_PNPARB_SLOT_QUARANTINED;
            arb->quarantined_slots++;
            arb->subtree_quarantines++;
        }
        s->flags |= KIRA_PNPARB_FLAG_SUBTREE_QUAR;
        bump_veto(s, arb->veto_bound);
        notify_mountark(mountark, s, s->dev_id, now_ns);
    }
}

void kira_pnparb_init(kira_pnparb_t *arb) {
    if (!arb) {
        return;
    }
    memset(arb, 0, sizeof(*arb));
    arb->authorized_default = 0U;
    arb->strict_prebind = 1U;
    arb->veto_bound = KIRA_PNPARB_VETO_DEFAULT;
}

bool kira_pnparb_is_usb_subsystem(const char *subsystem) {
    if (!subsystem || subsystem[0] == '\0') {
        return false;
    }
    return (strcmp(subsystem, "usb") == 0 ||
            strcmp(subsystem, "usb4") == 0 ||
            strcmp(subsystem, "usb_device") == 0 ||
            strcmp(subsystem, "usb_interface") == 0);
}

uint32_t kira_pnparb_parse_interface_mask(const char *iface_str) {
    if (!iface_str || iface_str[0] < '0' || iface_str[0] > '9') {
        return 0U;
    }
    uint32_t cls = 0U;
    const char *p = iface_str;
    while (*p >= '0' && *p <= '9') {
        cls = cls * 10U + (uint32_t)(*p - '0');
        if (cls > 255U) {
            return 0U;
        }
        p++;
    }
    if (*p != '/' && *p != '\0') {
        return 0U;
    }
    return KIRA_USB_CLASS_BIT(cls);
}

const kira_pnparb_slot_t *kira_pnparb_find_slot(const kira_pnparb_t *arb,
                                                const char *topo_path) {
    if (!arb || !topo_path || topo_path[0] == '\0') {
        return NULL;
    }
    uint64_t h = fnv1a_64(topo_path);
    for (uint32_t i = 0U; i < KIRA_PNPARB_MAX_SLOTS; i++) {
        const kira_pnparb_slot_t *s = &arb->slots[i];
        if (s->state != KIRA_PNPARB_SLOT_FREE &&
            s->topo_hash == h &&
            strcmp(s->topo_path, topo_path) == 0) {
            return s;
        }
    }
    return NULL;
}

kira_pnparb_verdict_t kira_pnparb_on_enum(kira_pnparb_t *arb,
                                          kira_mountark_table_t *mountark,
                                          const char *subsystem,
                                          const char *topo_path,
                                          uint64_t dev_id,
                                          uint16_t vid,
                                          uint16_t pid,
                                          uint32_t class_mask,
                                          uint64_t now_ns) {
    if (!arb || !topo_path || topo_path[0] == '\0') {
        return KIRA_PNPARB_ERR_INVALID;
    }
    if (!kira_pnparb_is_usb_subsystem(subsystem)) {
        arb->non_usb_ignored++;
        return KIRA_PNPARB_IGNORE_NON_USB;
    }

    size_t tlen = strlen(topo_path);
    if (tlen >= KIRA_PNPARB_TOPO_MAX || !valid_rel_path(topo_path)) {
        return KIRA_PNPARB_ERR_INVALID;
    }

    arb->total_events++;
    uint64_t h = fnv1a_64(topo_path);
    kira_pnparb_slot_t *slot = NULL;
    kira_pnparb_slot_t *free_slot = NULL;
    bool ancestor_quarantined = false;

    for (uint32_t i = 0U; i < KIRA_PNPARB_MAX_SLOTS; i++) {
        kira_pnparb_slot_t *s = &arb->slots[i];
        if (s->state == KIRA_PNPARB_SLOT_FREE) {
            if (!free_slot) {
                free_slot = s;
            }
            continue;
        }
        if (s->topo_hash == h && strcmp(s->topo_path, topo_path) == 0) {
            slot = s;
        } else if ((s->state == KIRA_PNPARB_SLOT_QUARANTINED ||
                    s->state == KIRA_PNPARB_SLOT_KILLED) &&
                   topo_is_descendant(s->topo_path, topo_path)) {
            ancestor_quarantined = true;
        }
    }

    if (!slot) {
        if (!free_slot) {
            return KIRA_PNPARB_ERR_FULL;
        }
        slot = free_slot;
        memset(slot, 0, sizeof(*slot));
        slot->topo_hash = h;
        slot->dev_id = dev_id;
        slot->first_seen_ns = now_ns;
        slot->last_seen_ns = now_ns;
        slot->sealed_class_mask = class_mask;
        slot->observed_class_mask = class_mask;
        slot->vid = vid;
        slot->pid = pid;
        slot->sealed = 1U;
        memcpy(slot->topo_path, topo_path, tlen + 1U);
        arb->active_slots++;

        if (ancestor_quarantined) {
            slot->state = KIRA_PNPARB_SLOT_QUARANTINED;
            slot->flags |= KIRA_PNPARB_FLAG_SUBTREE_QUAR;
            bump_veto(slot, arb->veto_bound);
            arb->quarantined_slots++;
            arb->subtree_quarantines++;
            notify_mountark(mountark, slot, dev_id, now_ns);
            return KIRA_PNPARB_QUARANTINED;
        }

        if (arb->authorized_default == 0U || arb->strict_prebind != 0U) {
            slot->state = KIRA_PNPARB_SLOT_PREBIND;
            return KIRA_PNPARB_PREBIND_QUARANTINE;
        }
        if (arb->allowed_class_mask != 0U &&
            (class_mask & ~arb->allowed_class_mask) == 0U) {
            slot->state = KIRA_PNPARB_SLOT_AUTHORIZED;
            return KIRA_PNPARB_ALLOW;
        }
        slot->state = KIRA_PNPARB_SLOT_PREBIND;
        return KIRA_PNPARB_PREBIND_QUARANTINE;
    }

    /* Existing sealed slot re-enumeration */
    slot->last_seen_ns = now_ns;
    if (dev_id != 0U) {
        slot->dev_id = dev_id;
    }
    slot->observed_class_mask = class_mask;

    /* BadUSB class-morph check against immutable sealed_class_mask */
    if ((class_mask & ~slot->sealed_class_mask) != 0U) {
        if (slot->state != KIRA_PNPARB_SLOT_QUARANTINED &&
            slot->state != KIRA_PNPARB_SLOT_KILLED) {
            arb->quarantined_slots++;
        }
        slot->state = KIRA_PNPARB_SLOT_KILLED;
        bump_veto(slot, arb->veto_bound);
        arb->badusb_kills++;
        notify_mountark(mountark, slot, dev_id, now_ns);
        quarantine_subtree(arb, mountark, slot->topo_path, now_ns);
        return KIRA_PNPARB_KILL_BADUSB;
    }

    if (slot->state == KIRA_PNPARB_SLOT_KILLED) {
        bump_veto(slot, arb->veto_bound);
        notify_mountark(mountark, slot, dev_id, now_ns);
        return KIRA_PNPARB_KILL_BADUSB;
    }
    if (slot->state == KIRA_PNPARB_SLOT_QUARANTINED || ancestor_quarantined) {
        if (slot->state != KIRA_PNPARB_SLOT_QUARANTINED) {
            slot->state = KIRA_PNPARB_SLOT_QUARANTINED;
            arb->quarantined_slots++;
        }
        bump_veto(slot, arb->veto_bound);
        notify_mountark(mountark, slot, dev_id, now_ns);
        return KIRA_PNPARB_QUARANTINED;
    }
    if (slot->state == KIRA_PNPARB_SLOT_AUTHORIZED) {
        return KIRA_PNPARB_ALLOW;
    }
    return KIRA_PNPARB_PREBIND_QUARANTINE;
}

int kira_pnparb_approve_slot(kira_pnparb_t *arb, const char *topo_path) {
    if (!arb || !topo_path || topo_path[0] == '\0') {
        return -EINVAL;
    }
    uint64_t h = fnv1a_64(topo_path);
    for (uint32_t i = 0U; i < KIRA_PNPARB_MAX_SLOTS; i++) {
        kira_pnparb_slot_t *s = &arb->slots[i];
        if (s->state == KIRA_PNPARB_SLOT_FREE) {
            continue;
        }
        if (s->topo_hash == h && strcmp(s->topo_path, topo_path) == 0) {
            if (s->state == KIRA_PNPARB_SLOT_QUARANTINED ||
                s->state == KIRA_PNPARB_SLOT_KILLED) {
                return -EPERM;
            }
            s->state = KIRA_PNPARB_SLOT_AUTHORIZED;
            return 0;
        }
    }
    return -ENOENT;
}

static int open_beneath_fallback(int dirfd, const char *rel_path) {
    int cur = dirfd;
    bool own_cur = false;
    const char *p = rel_path;

    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        char comp[128];
        if (!slash) {
            int fd = openat(cur, p, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
            int saved = errno;
            if (own_cur) {
                close(cur);
            }
            return (fd >= 0) ? fd : -saved;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0U || clen >= sizeof(comp)) {
            if (own_cur) {
                close(cur);
            }
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next = openat(cur, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int saved = errno;
        if (own_cur) {
            close(cur);
        }
        if (next < 0) {
            return -saved;
        }
        cur = next;
        own_cur = true;
        p = slash + 1;
    }
    if (own_cur) {
        close(cur);
    }
    return -EINVAL;
}

static int write_sysfs_attr_at(int sys_usb_dirfd,
                               const char *rel_dev_path,
                               const char *attr_name,
                               const char *val,
                               size_t val_len) {
    if (sys_usb_dirfd < 0 || !valid_rel_path(rel_dev_path) || !attr_name) {
        return -EINVAL;
    }

    char full_rel[256];
    size_t dlen = strlen(rel_dev_path);
    size_t alen = strlen(attr_name);
    if (dlen + 1U + alen + 1U > sizeof(full_rel)) {
        return -ENAMETOOLONG;
    }
    memcpy(full_rel, rel_dev_path, dlen);
    full_rel[dlen] = '/';
    memcpy(full_rel + dlen + 1U, attr_name, alen + 1U);

    int fd = -1;
#ifdef SYS_openat2
    struct kira_open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(O_WRONLY | O_CLOEXEC);
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS;

    long r = syscall(SYS_openat2, sys_usb_dirfd, full_rel, &how, sizeof(how));
    if (r >= 0) {
        fd = (int)r;
    } else if (errno == ENOSYS) {
        fd = open_beneath_fallback(sys_usb_dirfd, full_rel);
        if (fd < 0) {
            return fd;
        }
    } else {
        return -errno;
    }
#else
    fd = open_beneath_fallback(sys_usb_dirfd, full_rel);
    if (fd < 0) {
        return fd;
    }
#endif

    ssize_t w = write(fd, val, val_len);
    int saved = errno;
    close(fd);
    if (w < 0) {
        return -saved;
    }
    return ((size_t)w == val_len) ? 0 : -EIO;
}

int kira_pnparb_write_authorized_at(int sys_usb_dirfd,
                                    const char *rel_dev_path,
                                    bool authorize) {
    const char *v = authorize ? "1\n" : "0\n";
    return write_sysfs_attr_at(sys_usb_dirfd, rel_dev_path, "authorized", v, 2U);
}

int kira_pnparb_enforce_host_default_at(int sys_usb_dirfd,
                                        const char *rel_host_path) {
    return write_sysfs_attr_at(sys_usb_dirfd, rel_host_path,
                               "authorized_default", "0\n", 2U);
}

int kira_pnparb_selftest(void) {
    kira_pnparb_t arb;
    kira_pnparb_init(&arb);

    if (arb.authorized_default != 0U || arb.strict_prebind != 1U) {
        return -1;
    }

    /* 1. Non-USB/PCIe buses must be ignored cleanly */
    if (kira_pnparb_on_enum(&arb, NULL, "pci", "0000:00:1f.0",
                            10U, 0x8086U, 0x1234U, KIRA_USB_CLASS_HID, 100ULL)
        != KIRA_PNPARB_IGNORE_NON_USB) {
        return -2;
    }
    if (kira_pnparb_on_enum(&arb, NULL, "pcie", "0000:01:00.0",
                            11U, 0x10DEU, 0x2000U, KIRA_USB_CLASS_VENDOR, 110ULL)
        != KIRA_PNPARB_IGNORE_NON_USB) {
        return -3;
    }
    if (arb.active_slots != 0U || arb.non_usb_ignored != 2U) {
        return -4;
    }

    /* 2. INTERFACE= parser */
    if (kira_pnparb_parse_interface_mask("3/1/1") != KIRA_USB_CLASS_HID ||
        kira_pnparb_parse_interface_mask("8/6/80") != KIRA_USB_CLASS_MASS_STORAGE ||
        kira_pnparb_parse_interface_mask("bad") != 0U) {
        return -5;
    }

    /* 3. First enumeration seals class mask and holds in pre-bind quarantine */
    if (kira_pnparb_on_enum(&arb, NULL, "usb", "1-2",
                            1001U, 0x0781U, 0x5581U,
                            KIRA_USB_CLASS_MASS_STORAGE, 200ULL)
        != KIRA_PNPARB_PREBIND_QUARANTINE) {
        return -6;
    }
    if (kira_pnparb_approve_slot(&arb, "1-2") != 0) {
        return -7;
    }
    if (kira_pnparb_on_enum(&arb, NULL, "usb", "1-2",
                            1001U, 0x0781U, 0x5581U,
                            KIRA_USB_CLASS_MASS_STORAGE, 250ULL)
        != KIRA_PNPARB_ALLOW) {
        return -8;
    }

    /* 4. Child device on same subtree */
    if (kira_pnparb_on_enum(&arb, NULL, "usb4", "1-2.1",
                            1002U, 0x0781U, 0x5582U,
                            KIRA_USB_CLASS_HUB, 260ULL)
        != KIRA_PNPARB_PREBIND_QUARANTINE) {
        return -9;
    }

    /* 5. BadUSB morph: storage -> HID triggers kill-switch + subtree quarantine */
    if (kira_pnparb_on_enum(&arb, NULL, "usb", "1-2",
                            1001U, 0x0781U, 0x5581U,
                            KIRA_USB_CLASS_MASS_STORAGE | KIRA_USB_CLASS_HID,
                            300ULL)
        != KIRA_PNPARB_KILL_BADUSB) {
        return -10;
    }
    const kira_pnparb_slot_t *parent = kira_pnparb_find_slot(&arb, "1-2");
    const kira_pnparb_slot_t *child = kira_pnparb_find_slot(&arb, "1-2.1");
    if (!parent || !child ||
        parent->state != KIRA_PNPARB_SLOT_KILLED ||
        parent->sealed_class_mask != KIRA_USB_CLASS_MASS_STORAGE ||
        child->state != KIRA_PNPARB_SLOT_QUARANTINED ||
        arb.badusb_kills != 1U) {
        return -11;
    }

    /* 6. Bounded veto counter saturates cleanly */
    for (uint32_t i = 0U; i < 32U; i++) {
        (void)kira_pnparb_on_enum(&arb, NULL, "usb", "1-2",
                                  1001U, 0x0781U, 0x5581U,
                                  KIRA_USB_CLASS_HID, 400ULL + i);
    }
    if (parent->veto_count != arb.veto_bound) {
        return -12;
    }

    /* 7. Safe sysfs path traversal rejection */
    if (kira_pnparb_write_authorized_at(0, "../pci/0000", true) != -EINVAL ||
        kira_pnparb_write_authorized_at(0, "/sys/bus/usb/1-2", true) != -EINVAL ||
        kira_pnparb_write_authorized_at(0, "1-2/../1-3", false) != -EINVAL ||
        kira_pnparb_write_authorized_at(-1, "1-2", false) != -EINVAL) {
        return -13;
    }

    return 0;
}
