#include "kira_uevent.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/*
 * KiraOS v1.5.0 Zero-Systemd Linux kobject_uevent Hotplug Parser & Dispatcher
 * Pure C11, 100% self-contained, zero external libraries.
 */

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool streq_ci(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower(*a) != ascii_tolower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

/* Safe bounded copy from a non-NUL-terminated slice; returns true if truncated. */
static bool copy_slice(char *dst, size_t dst_size, const char *src, size_t src_len) {
    if (!dst || dst_size == 0U) {
        return true;
    }
    if (!src || src_len == 0U) {
        dst[0] = '\0';
        return false;
    }
    size_t max_copy = dst_size - 1U;
    bool truncated = false;
    size_t n = src_len;
    if (n > max_copy) {
        n = max_copy;
        truncated = true;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
    return truncated;
}

static bool has_control_chars(const char *s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char uc = (unsigned char)s[i];
        if (uc < 0x20U || uc == 0x7FU) {
            return true;
        }
    }
    return false;
}

static bool has_dotdot_component(const char *s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (s[i] == '.' && i + 1U < len && s[i + 1U] == '.') {
            bool at_start = (i == 0U || s[i - 1U] == '/');
            bool at_end = (i + 2U == len || s[i + 2U] == '/');
            if (at_start && at_end) {
                return true;
            }
        }
    }
    return false;
}

/* Validate KEY in KEY=VALUE: non-empty, restricted to [A-Za-z0-9_.-]. */
static bool validate_key(const char *s, size_t len) {
    if (!s || len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        char c = s[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-' || c == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

/* SUBSYSTEM must be non-empty printable ASCII without whitespace or '='. */
static bool validate_subsystem(const char *s, size_t len) {
    if (!s || len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char uc = (unsigned char)s[i];
        if (uc <= 0x20U || uc >= 0x7FU || uc == '=') {
            return false;
        }
    }
    return true;
}

/* DEVPATH must start with '/', contain no '..' component, no '=', and no control chars. */
static bool validate_devpath(const char *s, size_t len) {
    if (!s || len == 0U || s[0] != '/') {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_component(s, len) ||
        memchr(s, '=', len) != NULL) {
        return false;
    }
    return true;
}

/* DEVNAME must not start with '/', contain no '..' component, no '=', and no control chars. */
static bool validate_devname(const char *s, size_t len) {
    if (len == 0U) {
        return true;
    }
    if (!s || s[0] == '/') {
        return false;
    }
    if (has_control_chars(s, len) || has_dotdot_component(s, len) ||
        memchr(s, '=', len) != NULL) {
        return false;
    }
    return true;
}

/* Parse unsigned base-10 integer with overflow check. */
static bool parse_u64_strict(const char *s, size_t len, uint64_t *out) {
    if (!s || len == 0U || !out) {
        return false;
    }
    uint64_t val = 0U;
    for (size_t i = 0U; i < len; i++) {
        char c = s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
    }
    *out = val;
    return true;
}

static bool parse_u32_strict(const char *s, size_t len, uint32_t *out) {
    uint64_t tmp = 0U;
    if (!parse_u64_strict(s, len, &tmp) || tmp > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)tmp;
    return true;
}

static bool key_equals(const char *key, size_t key_len, const char *lit) {
    size_t lit_len = strlen(lit);
    return (key_len == lit_len && memcmp(key, lit, lit_len) == 0);
}

bool kira_uevent_is_kernel_origin(uint32_t nl_pid) {
    return nl_pid == 0U;
}

static bool is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static bool is_bdf_char(char c) {
    return is_hex_char(c) || c == ':' || c == '.';
}

/* Strict Linux PCI BDF format: DDDD:BB:DD.F (12 chars, all [0-9a-fA-F:.]). */
static bool is_strict_pci_bdf(const char *s, size_t len) {
    if (!s || len != 12U) {
        return false;
    }
    return is_hex_char(s[0]) && is_hex_char(s[1]) &&
           is_hex_char(s[2]) && is_hex_char(s[3]) &&
           s[4] == ':' &&
           is_hex_char(s[5]) && is_hex_char(s[6]) &&
           s[7] == ':' &&
           is_hex_char(s[8]) && is_hex_char(s[9]) &&
           s[10] == '.' &&
           is_hex_char(s[11]);
}

/* Validate PCI BDF string: 1..15 chars in [0-9a-fA-F:.] with ':' and '.'. */
static bool validate_pci_bdf(const char *s, size_t len) {
    if (!s || len == 0U || len >= 16U) {
        return false;
    }
    bool has_colon = false;
    bool has_dot = false;
    for (size_t i = 0U; i < len; i++) {
        char c = s[i];
        if (!is_bdf_char(c)) {
            return false;
        }
        if (c == ':') {
            has_colon = true;
        } else if (c == '.') {
            has_dot = true;
            if (i + 1U < len && s[i + 1U] == '.') {
                return false;
            }
        }
    }
    if (!has_colon || !has_dot) {
        return false;
    }
    if (!is_hex_char(s[0]) || !is_hex_char(s[len - 1U])) {
        return false;
    }
    return true;
}

bool kira_uevent_extract_drm_wedge_bdf(const kira_uevent_t *ev,
                                       uint32_t nl_pid,
                                       uint32_t pci_class,
                                       char out_bdf[16]) {
    if (!ev || !out_bdf) {
        return false;
    }
    out_bdf[0] = '\0';

    /* Enforce kernel netlink origin (reject forged userspace netlink). */
    if (!kira_uevent_is_kernel_origin(nl_pid)) {
        return false;
    }

    /* Enforce DRM PCI display class allowlist (0x0300xx). */
    if ((pci_class & 0xFFFF00U) != 0x030000U) {
        return false;
    }

    /* Require DRM subsystem and non-empty WEDGED property. */
    if (ev->subsystem != KIRA_UEVENT_SUBSYS_DRM) {
        return false;
    }
    const char *wedged = kira_uevent_get_prop(ev, "WEDGED");
    if (!wedged || wedged[0] == '\0') {
        return false;
    }

    /* Prefer explicit PCI_SLOT_NAME property if present (fail-closed if invalid). */
    const char *slot = kira_uevent_get_prop(ev, "PCI_SLOT_NAME");
    if (slot != NULL) {
        size_t slot_len = strlen(slot);
        if (!validate_pci_bdf(slot, slot_len)) {
            return false;
        }
        memcpy(out_bdf, slot, slot_len);
        out_bdf[slot_len] = '\0';
        return true;
    }

    /* Fallback: extract last strict PCI BDF path component from devpath. */
    const char *best = NULL;
    size_t best_len = 0U;
    const char *p = ev->devpath;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg);
        if (is_strict_pci_bdf(seg, seg_len)) {
            best = seg;
            best_len = seg_len;
        }
    }

    if (!best || !validate_pci_bdf(best, best_len)) {
        return false;
    }

    memcpy(out_bdf, best, best_len);
    out_bdf[best_len] = '\0';
    return true;
}

kira_usb4_action_t kira_uevent_eval_usb4(const kira_uevent_t *ev,
                                         const kira_usb4_policy_ctx_t *ctx) {
    if (!ev || !ctx) {
        return KIRA_USB4_DENY;
    }

    /* Only enforce USB4/Thunderbolt DMA guard on thunderbolt add/change events.
     * Never deny or tear down non-thunderbolt devices (e.g., mounted block storage)
     * or device removal/unbind transitions. */
    if (!streq_ci(ev->subsystem_raw, "thunderbolt")) {
        return KIRA_USB4_ALLOW_IOMMU;
    }
    if (ev->action != KIRA_UEVENT_ACTION_ADD &&
        ev->action != KIRA_UEVENT_ACTION_CHANGE) {
        return KIRA_USB4_ALLOW_IOMMU;
    }

    /* While locked, block any new PCIe tunnel unless pre-authorized in boot ACL. */
    if (ctx->session_locked) {
        if (!ctx->in_boot_acl) {
            return KIRA_USB4_DENY;
        }
        return ctx->iommu_dma_protection ? KIRA_USB4_ALLOW_IOMMU
                                         : KIRA_USB4_DEGRADED_WARN;
    }

    /* Advisory IOMMU: warn when hardware DMA protection is unavailable. */
    if (!ctx->iommu_dma_protection) {
        return KIRA_USB4_DEGRADED_WARN;
    }

    /* Unlocked with IOMMU protection: allow enrolled or boot-ACL devices; prompt otherwise. */
    if (ctx->enrolled || ctx->in_boot_acl) {
        return KIRA_USB4_ALLOW_IOMMU;
    }

    return KIRA_USB4_PROMPT_USER;
}

bool kira_uevent_parse_usb_interface(const kira_uevent_t *ev, kira_usb_iface_t *out) {
    if (!ev || !out) {
        return false;
    }
    const char *iface = kira_uevent_get_prop(ev, "INTERFACE");
    if (!iface || iface[0] == '\0') {
        return false;
    }

    const char *slash1 = strchr(iface, '/');
    if (!slash1) {
        return false;
    }
    const char *slash2 = strchr(slash1 + 1, '/');
    if (!slash2) {
        return false;
    }

    uint64_t parts[3] = {0U, 0U, 0U};
    if (!parse_u64_strict(iface, (size_t)(slash1 - iface), &parts[0]) ||
        !parse_u64_strict(slash1 + 1, (size_t)(slash2 - (slash1 + 1)), &parts[1]) ||
        !parse_u64_strict(slash2 + 1, strlen(slash2 + 1), &parts[2])) {
        return false;
    }
    if (parts[0] > 255U || parts[1] > 255U || parts[2] > 255U) {
        return false;
    }

    out->iface_class = (uint8_t)parts[0];
    out->iface_subclass = (uint8_t)parts[1];
    out->iface_protocol = (uint8_t)parts[2];
    return true;
}

kira_uevent_action_t kira_uevent_action_from_str(const char *str) {
    if (!str || str[0] == '\0') {
        return KIRA_UEVENT_ACTION_UNKNOWN;
    }
    if (streq_ci(str, "add"))     return KIRA_UEVENT_ACTION_ADD;
    if (streq_ci(str, "remove"))  return KIRA_UEVENT_ACTION_REMOVE;
    if (streq_ci(str, "change"))  return KIRA_UEVENT_ACTION_CHANGE;
    if (streq_ci(str, "bind"))    return KIRA_UEVENT_ACTION_BIND;
    if (streq_ci(str, "unbind"))  return KIRA_UEVENT_ACTION_UNBIND;
    if (streq_ci(str, "move"))    return KIRA_UEVENT_ACTION_MOVE;
    if (streq_ci(str, "online"))  return KIRA_UEVENT_ACTION_ONLINE;
    if (streq_ci(str, "offline")) return KIRA_UEVENT_ACTION_OFFLINE;
    return KIRA_UEVENT_ACTION_UNKNOWN;
}

const char *kira_uevent_action_to_str(kira_uevent_action_t action) {
    switch (action) {
        case KIRA_UEVENT_ACTION_ADD:     return "ADD";
        case KIRA_UEVENT_ACTION_REMOVE:  return "REMOVE";
        case KIRA_UEVENT_ACTION_CHANGE:  return "CHANGE";
        case KIRA_UEVENT_ACTION_BIND:    return "BIND";
        case KIRA_UEVENT_ACTION_UNBIND:  return "UNBIND";
        case KIRA_UEVENT_ACTION_MOVE:    return "MOVE";
        case KIRA_UEVENT_ACTION_ONLINE:  return "ONLINE";
        case KIRA_UEVENT_ACTION_OFFLINE: return "OFFLINE";
        case KIRA_UEVENT_ACTION_UNKNOWN:
        default:                         return "UNKNOWN";
    }
}

kira_uevent_subsystem_t kira_uevent_subsystem_from_str(const char *str) {
    if (!str || str[0] == '\0') {
        return KIRA_UEVENT_SUBSYS_UNKNOWN;
    }
    if (streq_ci(str, "usb"))   return KIRA_UEVENT_SUBSYS_USB;
    if (streq_ci(str, "drm"))   return KIRA_UEVENT_SUBSYS_DRM;
    if (streq_ci(str, "input")) return KIRA_UEVENT_SUBSYS_INPUT;
    if (streq_ci(str, "block")) return KIRA_UEVENT_SUBSYS_BLOCK;
    if (streq_ci(str, "net"))   return KIRA_UEVENT_SUBSYS_NET;
    return KIRA_UEVENT_SUBSYS_OTHER;
}

const char *kira_uevent_subsystem_to_str(kira_uevent_subsystem_t subsystem) {
    switch (subsystem) {
        case KIRA_UEVENT_SUBSYS_USB:     return "usb";
        case KIRA_UEVENT_SUBSYS_DRM:     return "drm";
        case KIRA_UEVENT_SUBSYS_INPUT:   return "input";
        case KIRA_UEVENT_SUBSYS_BLOCK:   return "block";
        case KIRA_UEVENT_SUBSYS_NET:     return "net";
        case KIRA_UEVENT_SUBSYS_OTHER:   return "other";
        case KIRA_UEVENT_SUBSYS_ANY:     return "*";
        case KIRA_UEVENT_SUBSYS_UNKNOWN:
        default:                         return "unknown";
    }
}

int kira_uevent_parse(const char *buf, size_t len, kira_uevent_t *out) {
    if (!buf || len == 0U || !out) {
        return KIRA_UEVENT_ERR_ARGS;
    }
    if (len > KIRA_UEVENT_MAX_MSG_LEN) {
        return KIRA_UEVENT_ERR_OVERFLOW;
    }

    memset(out, 0, sizeof(*out));

    /* Reject binary libudev monitor packets ("libudev\0" header). */
    if (len >= 8U && memcmp(buf, "libudev", 8U) == 0) {
        return KIRA_UEVENT_ERR_FORMAT;
    }

    size_t pos = 0U;
    size_t token_index = 0U;
    bool has_action = false;
    bool has_subsystem = false;
    bool has_devpath = false;

    while (pos < len) {
        /* Find end of current NUL-delimited token (bounded by len). */
        const char *tok_start = buf + pos;
        size_t rem = len - pos;
        const char *nul = (const char *)memchr(tok_start, '\0', rem);
        size_t tok_len = nul ? (size_t)(nul - tok_start) : rem;

        /* Advance past token and its NUL delimiter (if present). */
        pos += tok_len;
        if (nul) {
            pos += 1U;
        }

        /* Skip empty NUL padding tokens (e.g., trailing NULs). */
        if (tok_len == 0U) {
            continue;
        }

        const char *eq = (const char *)memchr(tok_start, '=', tok_len);

        /* Handle optional leading kernel header line: "<action>@<devpath>" */
        if (token_index == 0U && eq == NULL) {
            const char *at = (const char *)memchr(tok_start, '@', tok_len);
            if (!at || at == tok_start || (size_t)(at - tok_start) + 1U >= tok_len) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            size_t hdr_act_len = (size_t)(at - tok_start);
            const char *hdr_path = at + 1;
            size_t hdr_path_len = tok_len - hdr_act_len - 1U;

            if (has_control_chars(tok_start, hdr_act_len) ||
                !validate_devpath(hdr_path, hdr_path_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }

            if (copy_slice(out->action_raw, sizeof(out->action_raw),
                           tok_start, hdr_act_len)) {
                out->truncated = true;
            }
            out->action = kira_uevent_action_from_str(out->action_raw);
            if (out->action == KIRA_UEVENT_ACTION_UNKNOWN) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            has_action = true;

            if (copy_slice(out->devpath, sizeof(out->devpath),
                           hdr_path, hdr_path_len)) {
                out->truncated = true;
            }
            if (out->devpath[0] != '\0') {
                has_devpath = true;
            }

            out->has_header = true;
            token_index++;
            continue;
        }

        /* All subsequent tokens (and token 0 if headerless) must be KEY=VALUE. */
        if (!eq || eq == tok_start) {
            return KIRA_UEVENT_ERR_FORMAT;
        }

        size_t key_len = (size_t)(eq - tok_start);
        const char *val_start = eq + 1;
        size_t val_len = tok_len - key_len - 1U;

        if (!validate_key(tok_start, key_len)) {
            return KIRA_UEVENT_ERR_FORMAT;
        }

        if (key_equals(tok_start, key_len, "ACTION")) {
            if (val_len == 0U || has_control_chars(val_start, val_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (copy_slice(out->action_raw, sizeof(out->action_raw), val_start, val_len)) {
                out->truncated = true;
            }
            out->action = kira_uevent_action_from_str(out->action_raw);
            if (out->action == KIRA_UEVENT_ACTION_UNKNOWN) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            has_action = true;
        } else if (key_equals(tok_start, key_len, "SUBSYSTEM")) {
            if (!validate_subsystem(val_start, val_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (copy_slice(out->subsystem_raw, sizeof(out->subsystem_raw), val_start, val_len)) {
                out->truncated = true;
            }
            out->subsystem = kira_uevent_subsystem_from_str(out->subsystem_raw);
            has_subsystem = (out->subsystem != KIRA_UEVENT_SUBSYS_UNKNOWN);
        } else if (key_equals(tok_start, key_len, "DEVPATH")) {
            if (!validate_devpath(val_start, val_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (copy_slice(out->devpath, sizeof(out->devpath), val_start, val_len)) {
                out->truncated = true;
            }
            has_devpath = (out->devpath[0] != '\0');
        } else if (key_equals(tok_start, key_len, "DEVNAME")) {
            if (!validate_devname(val_start, val_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (copy_slice(out->devname, sizeof(out->devname), val_start, val_len)) {
                out->truncated = true;
            }
        } else if (key_equals(tok_start, key_len, "DEVTYPE")) {
            if (has_control_chars(val_start, val_len) ||
                memchr(val_start, '=', val_len) != NULL) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (copy_slice(out->devtype, sizeof(out->devtype), val_start, val_len)) {
                out->truncated = true;
            }
        } else if (key_equals(tok_start, key_len, "SEQNUM")) {
            uint64_t seq = 0U;
            if (!parse_u64_strict(val_start, val_len, &seq)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            out->seqnum = seq;
            out->has_seqnum = true;
        } else {
            if (has_control_chars(val_start, val_len)) {
                return KIRA_UEVENT_ERR_FORMAT;
            }
            if (key_equals(tok_start, key_len, "MAJOR")) {
                uint32_t maj = 0U;
                if (!parse_u32_strict(val_start, val_len, &maj)) {
                    return KIRA_UEVENT_ERR_FORMAT;
                }
                out->major = maj;
                out->has_major = true;
            } else if (key_equals(tok_start, key_len, "MINOR")) {
                uint32_t min = 0U;
                if (!parse_u32_strict(val_start, val_len, &min)) {
                    return KIRA_UEVENT_ERR_FORMAT;
                }
                out->minor = min;
                out->has_minor = true;
            }

            /* Store auxiliary properties with last-write-wins semantics */
            char key_buf[KIRA_UEVENT_MAX_KEY_LEN];
            bool key_trunc = copy_slice(key_buf, sizeof(key_buf), tok_start, key_len);
            size_t existing_idx = out->prop_count;
            for (size_t i = 0U; i < out->prop_count; i++) {
                if (strcmp(out->props[i].key, key_buf) == 0) {
                    existing_idx = i;
                    break;
                }
            }

            if (existing_idx < out->prop_count) {
                kira_uevent_prop_t *p = &out->props[existing_idx];
                if (key_trunc) {
                    out->truncated = true;
                }
                if (copy_slice(p->value, sizeof(p->value), val_start, val_len)) {
                    out->truncated = true;
                }
            } else if (out->prop_count < KIRA_UEVENT_MAX_PROPS) {
                kira_uevent_prop_t *p = &out->props[out->prop_count];
                if (key_trunc) {
                    out->truncated = true;
                }
                memcpy(p->key, key_buf, sizeof(p->key));
                if (copy_slice(p->value, sizeof(p->value), val_start, val_len)) {
                    out->truncated = true;
                }
                out->prop_count++;
            } else {
                out->truncated = true;
            }
        }

        token_index++;
    }

    if (!has_action || !has_subsystem || !has_devpath) {
        return KIRA_UEVENT_ERR_FORMAT;
    }

    return KIRA_UEVENT_OK;
}

const char *kira_uevent_get_prop(const kira_uevent_t *event, const char *key) {
    if (!event || !key || key[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0U; i < event->prop_count; i++) {
        if (strcmp(event->props[i].key, key) == 0) {
            return event->props[i].value;
        }
    }
    return NULL;
}

int kira_uevent_format_summary(const kira_uevent_t *event,
                               char *out_buf,
                               size_t out_size) {
    if (!event || !out_buf || out_size == 0U) {
        return KIRA_UEVENT_ERR_ARGS;
    }

    const char *subsys = (event->subsystem_raw[0] != '\0')
                             ? event->subsystem_raw
                             : kira_uevent_subsystem_to_str(event->subsystem);
    const char *devname = (event->devname[0] != '\0') ? event->devname : "-";
    const char *devtype = (event->devtype[0] != '\0') ? event->devtype : "-";

    int written = snprintf(out_buf, out_size,
                           "[#%llu] %s %s dev=%s type=%s path=%s",
                           (unsigned long long)event->seqnum,
                           kira_uevent_action_to_str(event->action),
                           subsys,
                           devname,
                           devtype,
                           event->devpath);
    if (written < 0) {
        out_buf[0] = '\0';
        return KIRA_UEVENT_ERR_FORMAT;
    }

    size_t out_len = ((size_t)written >= out_size) ? (out_size - 1U) : (size_t)written;
    for (size_t i = 0U; i < out_len; i++) {
        unsigned char uc = (unsigned char)out_buf[i];
        if (uc == '\n' || uc == '\r' || uc < 0x20U || uc == 0x7FU) {
            out_buf[i] = ' ';
        }
    }
    return (int)out_len;
}

int kira_uevent_dispatcher_init(kira_uevent_dispatcher_t *disp) {
    if (!disp) {
        return KIRA_UEVENT_ERR_ARGS;
    }
    memset(disp, 0, sizeof(*disp));
    disp->next_id = 1;
    return KIRA_UEVENT_OK;
}

int kira_uevent_dispatcher_register_filtered(kira_uevent_dispatcher_t *disp,
                                             kira_uevent_subsystem_t subsystem,
                                             uint32_t action_mask,
                                             const char *devtype_filter,
                                             kira_uevent_callback_t callback,
                                             void *user_data) {
    if (!disp || !callback || action_mask == 0U) {
        return KIRA_UEVENT_ERR_ARGS;
    }
    if (subsystem == KIRA_UEVENT_SUBSYS_UNKNOWN) {
        return KIRA_UEVENT_ERR_ARGS;
    }

    for (size_t i = 0U; i < KIRA_UEVENT_MAX_HANDLERS; i++) {
        if (!disp->handlers[i].active) {
            kira_uevent_handler_t *h = &disp->handlers[i];
            memset(h, 0, sizeof(*h));
            h->id = disp->next_id++;
            if (disp->next_id <= 0) {
                disp->next_id = 1;
            }
            h->active = true;
            h->subsystem = subsystem;
            h->action_mask = action_mask;
            if (devtype_filter && devtype_filter[0] != '\0') {
                copy_slice(h->devtype_filter, sizeof(h->devtype_filter),
                           devtype_filter, strlen(devtype_filter));
            }
            h->callback = callback;
            h->user_data = user_data;
            disp->active_count++;
            return h->id;
        }
    }

    return KIRA_UEVENT_ERR_OVERFLOW;
}

int kira_uevent_dispatcher_register(kira_uevent_dispatcher_t *disp,
                                    kira_uevent_subsystem_t subsystem,
                                    kira_uevent_callback_t callback,
                                    void *user_data) {
    return kira_uevent_dispatcher_register_filtered(disp,
                                                    subsystem,
                                                    KIRA_UEVENT_ACTION_MASK_ALL,
                                                    NULL,
                                                    callback,
                                                    user_data);
}

int kira_uevent_dispatcher_unregister(kira_uevent_dispatcher_t *disp,
                                      int handler_id) {
    if (!disp || handler_id <= 0) {
        return KIRA_UEVENT_ERR_ARGS;
    }
    for (size_t i = 0U; i < KIRA_UEVENT_MAX_HANDLERS; i++) {
        if (disp->handlers[i].active && disp->handlers[i].id == handler_id) {
            memset(&disp->handlers[i], 0, sizeof(disp->handlers[i]));
            if (disp->active_count > 0U) {
                disp->active_count--;
            }
            return KIRA_UEVENT_OK;
        }
    }
    return KIRA_UEVENT_ERR_NOT_FOUND;
}

int kira_uevent_dispatcher_dispatch(kira_uevent_dispatcher_t *disp,
                                    const kira_uevent_t *event) {
    if (!disp || !event) {
        return KIRA_UEVENT_ERR_ARGS;
    }

    disp->stats.total_dispatched++;
    if (event->has_seqnum) {
        if (disp->stats.has_last_seqnum && event->seqnum <= disp->stats.last_seqnum) {
            disp->stats.out_of_order_seqnums++;
        }
        if (!disp->stats.has_last_seqnum || event->seqnum > disp->stats.last_seqnum) {
            disp->stats.last_seqnum = event->seqnum;
            disp->stats.has_last_seqnum = true;
        }
    }

    uint32_t act_bit = KIRA_UEVENT_ACTION_BIT(event->action);
    int fired = 0;

    for (size_t i = 0U; i < KIRA_UEVENT_MAX_HANDLERS; i++) {
        const kira_uevent_handler_t *h = &disp->handlers[i];
        if (!h->active || !h->callback) {
            continue;
        }
        if (h->subsystem != KIRA_UEVENT_SUBSYS_ANY && h->subsystem != event->subsystem) {
            continue;
        }
        if ((h->action_mask & act_bit) == 0U) {
            continue;
        }
        if (h->devtype_filter[0] != '\0' &&
            strcmp(h->devtype_filter, event->devtype) != 0) {
            continue;
        }

        h->callback(event, h->user_data);
        fired++;
    }

    disp->stats.total_callbacks_fired += (uint64_t)fired;
    if (fired == 0) {
        disp->stats.total_unmatched++;
    }

    return fired;
}

int kira_uevent_dispatcher_ingest(kira_uevent_dispatcher_t *disp,
                                  const char *buf,
                                  size_t len,
                                  kira_uevent_t *out_event) {
    if (!disp || !buf || len == 0U) {
        return KIRA_UEVENT_ERR_ARGS;
    }

    disp->stats.total_ingested++;

    kira_uevent_t parsed;
    int rc = kira_uevent_parse(buf, len, &parsed);
    if (rc != KIRA_UEVENT_OK) {
        disp->stats.total_parse_errors++;
        return rc;
    }

    if (out_event) {
        *out_event = parsed;
    }

    return kira_uevent_dispatcher_dispatch(disp, &parsed);
}
