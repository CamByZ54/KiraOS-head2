#define _GNU_SOURCE

#include "kira_depfence.h"
#include "kira_pnparb.h"
#include "kira_quorum_probe.h"
#include "kira_scx_watch.h"
#include "kira_seccomp_audit.h"
#include "kira_uevent.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

/* Compile-time BSS / struct size caps mandated by RFC-W31-T1 */
_Static_assert(sizeof(kira_depfence_t) <= 1336U,
               "N81 Kira-DepFence struct must stay <= 1336 B");
_Static_assert(sizeof(kira_pnparb_slot_t) == 128U,
               "N80 kira_pnparb_slot_t must be 128 B");
_Static_assert(sizeof(kira_pnparb_t) <= 4176U,
               "N80 Kira-PnPArb struct must stay <= 4176 B");
_Static_assert(sizeof(kira_sa_slot_t) == 80U,
               "Q6 kira_sa_slot_t must be 80 B");
_Static_assert(sizeof(kira_sa_t) <= 3136U,
               "Q6 Kira-SeccompAudit struct must stay <= 3136 B");

/* =========================================================================
 * Helper utilities
 * ========================================================================= */
static int write_text_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(content);
    ssize_t wr = write(fd, content, len);
    int saved = errno;
    close(fd);
    if (wr < 0 || (size_t)wr != len) {
        return (wr < 0) ? -saved : -EIO;
    }
    return 0;
}

static int read_text_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    ssize_t rd = read(fd, buf, cap - 1U);
    int saved = errno;
    close(fd);
    if (rd < 0) {
        return -saved;
    }
    buf[rd] = '\0';
    return (int)rd;
}

/* =========================================================================
 * 1. N81 Kira-DepFence (DAG quorum, 500 ms shield, LEGACY_SPAWN, OTA gate)
 * ========================================================================= */
static void test_n81_depfence(void) {
    CHECK(sizeof(kira_depfence_t) <= 1336U,
          "N81 sizeof(kira_depfence_t) <= 1336");

    kira_depfence_t df;
    kira_depfence_init(&df, 1000ULL, 300ULL);
    CHECK(df.shield_window_ms == KIRA_DF_UPSTREAM_SHIELD_MS,
          "N81 init sets 500 ms upstream shield window");
    CHECK(df.soak_sec == 300ULL,
          "N81 init sets 300 s soak timer");
    CHECK(df.quorum_active == 0U && df.service_count == 0U,
          "N81 init starts with empty DAG and inactive quorum");

    /* Register critical DAG + legacy daemon + non-critical auxiliary */
    int s_bus = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL, 0U, 3U);
    int s_net = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL, (1U << s_bus), 2U);
    int s_ui  = kira_depfence_register(&df, KIRA_DF_FLAG_CRITICAL,
                                       (1U << s_bus) | (1U << s_net), 2U);
    int s_leg = kira_depfence_register(&df,
                                       KIRA_DF_FLAG_CRITICAL | KIRA_DF_FLAG_LEGACY_SPAWN,
                                       0U, 2U);
    int s_aux = kira_depfence_register(&df, 0U, (1U << s_bus), 2U);

    CHECK(s_bus == 0 && s_net == 1 && s_ui == 2 && s_leg == 3 && s_aux == 4,
          "N81 sequential registration IDs 0..4");
    CHECK(kira_depfence_validate_acyclic(&df) == 0,
          "N81 DAG validates acyclic");

    /* Self-dependency must be rejected */
    CHECK(kira_depfence_register(&df, 0U, (1U << 5), 2U) == -1,
          "N81 rejects self-dependency on registration");

    /* Upstream dependency gating before s_bus is READY */
    CHECK(!kira_depfence_deps_ready(&df, (uint8_t)s_net),
          "N81 s_net deps not ready before s_bus ready");
    CHECK(kira_depfence_on_spawn(&df, (uint8_t)s_net, 1005ULL) == 0U,
          "N81 spawning s_net before upstream ready returns epoch 0");
    CHECK(df.services[s_net].state == KIRA_DF_PARKED_UPSTREAM,
          "N81 unready downstream transitions to PARKED_UPSTREAM");

    /* Critic P0: KIRA_DF_FLAG_LEGACY_SPAWN becomes READY immediately on spawn */
    uint32_t ep_leg = kira_depfence_on_spawn(&df, (uint8_t)s_leg, 1010ULL);
    CHECK(ep_leg != 0U && df.services[s_leg].state == KIRA_DF_READY,
          "N81 KIRA_DF_FLAG_LEGACY_SPAWN marks daemon READY on spawn");

    /* Spawn s_bus -> BOOTING, reject stale epoch, accept valid epoch */
    uint32_t ep_bus = kira_depfence_on_spawn(&df, (uint8_t)s_bus, 1020ULL);
    CHECK(ep_bus != 0U && df.services[s_bus].state == KIRA_DF_BOOTING,
          "N81 normal daemon enters BOOTING on spawn");
    CHECK(kira_depfence_on_ready(&df, (uint8_t)s_bus, ep_bus + 1U, 1025ULL) != 0,
          "N81 rejects stale/mismatched readiness epoch");
    CHECK(kira_depfence_on_ready(&df, (uint8_t)s_bus, ep_bus, 1030ULL) == 0,
          "N81 accepts matching readiness epoch for s_bus");
    CHECK(kira_depfence_deps_ready(&df, (uint8_t)s_net),
          "N81 s_net deps become ready once s_bus is READY");

    /* Bring s_net, s_ui, s_aux to READY -> triggers critical DAG quorum */
    uint32_t ep_net = kira_depfence_on_spawn(&df, (uint8_t)s_net, 1040ULL);
    CHECK(ep_net != 0U &&
          kira_depfence_on_ready(&df, (uint8_t)s_net, ep_net, 1050ULL) == 0,
          "N81 s_net reaches READY");
    CHECK(df.quorum_active == 0U,
          "N81 quorum remains inactive until all critical services are READY");

    uint32_t ep_ui = kira_depfence_on_spawn(&df, (uint8_t)s_ui, 1060ULL);
    CHECK(ep_ui != 0U &&
          kira_depfence_on_ready(&df, (uint8_t)s_ui, ep_ui, 1070ULL) == 0,
          "N81 s_ui reaches READY");
    uint32_t ep_aux = kira_depfence_on_spawn(&df, (uint8_t)s_aux, 1070ULL);
    CHECK(ep_aux != 0U &&
          kira_depfence_on_ready(&df, (uint8_t)s_aux, ep_aux, 1075ULL) == 0,
          "N81 non-critical s_aux reaches READY");

    CHECK(df.quorum_active == 1U && df.quorum_since_ms == 1070ULL,
          "N81 quorum activates at timestamp last critical service became READY");

    /* OTA commit gate obeys soak timer */
    CHECK(!kira_depfence_can_commit_ota(&df, 1070ULL + 299999ULL, 300ULL),
          "N81 OTA commit blocked 1 ms before 300 s soak");
    CHECK(kira_depfence_can_commit_ota(&df, 1070ULL + 300000ULL, 300ULL),
          "N81 OTA commit allowed once 300 s soak is satisfied");
    CHECK(kira_depfence_can_commit_ota(&df, 1070ULL + 300000ULL, 0ULL),
          "N81 OTA commit uses default df.soak_sec when soak_sec==0");

    /* 500 ms upstream-blame shield: upstream s_bus faults at t=5000 */
    CHECK(kira_depfence_on_fault(&df, (uint8_t)s_bus, 5000ULL) == 0,
          "N81 root upstream fault is unshielded (rc==0)");
    CHECK(df.services[s_bus].state == KIRA_DF_FAULTED &&
          df.services[s_bus].restart_count == 1U,
          "N81 upstream s_bus enters FAULTED and increments restart_count");
    CHECK(df.quorum_active == 0U,
          "N81 critical upstream fault immediately drops quorum");

    /* Direct downstream s_net faults at +300 ms -> shielded, zero budget burn */
    CHECK(kira_depfence_on_fault(&df, (uint8_t)s_net, 5300ULL) == 1,
          "N81 downstream fault within 500 ms is shielded (rc==1)");
    CHECK(df.services[s_net].state == KIRA_DF_PARKED_UPSTREAM &&
          df.services[s_net].restart_count == 0U &&
          df.services[s_net].blame_cascades == 1U,
          "N81 shielded s_net is PARKED_UPSTREAM without burning restart budget");

    /* Transitive downstream s_ui faults at exact +500 ms boundary -> shielded */
    CHECK(kira_depfence_on_fault(&df, (uint8_t)s_ui, 5500ULL) == 1,
          "N81 transitive downstream fault at exact 500 ms boundary is shielded");
    CHECK(df.services[s_ui].state == KIRA_DF_PARKED_UPSTREAM &&
          df.services[s_ui].restart_count == 0U &&
          df.total_shielded_faults == 2U,
          "N81 transitive s_ui preserves restart budget and increments total_shielded_faults");

    /* Downstream s_aux faults at +501 ms (outside shield window) -> own fault */
    CHECK(kira_depfence_on_fault(&df, (uint8_t)s_aux, 5501ULL) == 0,
          "N81 downstream fault at 501 ms is NOT shielded");
    CHECK(df.services[s_aux].state == KIRA_DF_FAULTED &&
          df.services[s_aux].restart_count == 1U,
          "N81 unshielded s_aux enters FAULTED and burns restart budget");
    CHECK(!kira_depfence_can_commit_ota(&df, 5501ULL + 500000ULL, 300ULL),
          "N81 OTA commit remains blocked while quorum is broken");

    /* Cycle detection */
    kira_depfence_t cyc;
    kira_depfence_init(&cyc, 0ULL, 300ULL);
    (void)kira_depfence_register(&cyc, 0U, (1U << 1), 2U);
    (void)kira_depfence_register(&cyc, 0U, (1U << 0), 2U);
    CHECK(kira_depfence_validate_acyclic(&cyc) != 0,
          "N81 detects dependency cycle");

    CHECK(kira_depfence_selftest() == 0,
          "N81 kira_depfence_selftest() == 0");
}

/* =========================================================================
 * 2. N80 Kira-PnPArb + kira_uevent_parse_usb_interface
 * ========================================================================= */
static void test_n80_pnparb(void) {
    CHECK(sizeof(kira_pnparb_t) <= 4176U,
          "N80 sizeof(kira_pnparb_t) <= 4176");
    CHECK(sizeof(kira_pnparb_slot_t) == 128U,
          "N80 sizeof(kira_pnparb_slot_t) == 128");

    /* 2a. kira_uevent_parse_usb_interface valid & invalid payloads */
    const char ue_hid[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-2/1-2:1.0\0"
        "DEVTYPE=usb_interface\0INTERFACE=3/1/1\0";
    kira_uevent_t ev;
    kira_usb_iface_t iface;
    CHECK(kira_uevent_parse(ue_hid, sizeof(ue_hid), &ev) == KIRA_UEVENT_OK,
          "N80 uevent parse succeeds for USB HID interface");
    CHECK(kira_uevent_parse_usb_interface(&ev, &iface) &&
          iface.iface_class == 3U && iface.iface_subclass == 1U &&
          iface.iface_protocol == 1U,
          "N80 kira_uevent_parse_usb_interface parses 3/1/1");

    const char ue_ms[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-3/1-3:1.0\0"
        "INTERFACE=8/6/80\0";
    CHECK(kira_uevent_parse(ue_ms, sizeof(ue_ms), &ev) == KIRA_UEVENT_OK &&
          kira_uevent_parse_usb_interface(&ev, &iface) &&
          iface.iface_class == 8U && iface.iface_subclass == 6U &&
          iface.iface_protocol == 80U,
          "N80 kira_uevent_parse_usb_interface parses 8/6/80");

    const char ue_max[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-4/1-4:1.0\0"
        "INTERFACE=255/0/255\0";
    CHECK(kira_uevent_parse(ue_max, sizeof(ue_max), &ev) == KIRA_UEVENT_OK &&
          kira_uevent_parse_usb_interface(&ev, &iface) &&
          iface.iface_class == 255U && iface.iface_subclass == 0U &&
          iface.iface_protocol == 255U,
          "N80 kira_uevent_parse_usb_interface parses boundary 255/0/255");

    const char ue_ovf[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-5\0"
        "INTERFACE=256/0/0\0";
    CHECK(kira_uevent_parse(ue_ovf, sizeof(ue_ovf), &ev) == KIRA_UEVENT_OK &&
          !kira_uevent_parse_usb_interface(&ev, &iface),
          "N80 kira_uevent_parse_usb_interface rejects >255 overflow");

    const char ue_short[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-6\0"
        "INTERFACE=3/1\0";
    CHECK(kira_uevent_parse(ue_short, sizeof(ue_short), &ev) == KIRA_UEVENT_OK &&
          !kira_uevent_parse_usb_interface(&ev, &iface),
          "N80 kira_uevent_parse_usb_interface rejects truncated 2-part INTERFACE=");

    const char ue_alpha[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-7\0"
        "INTERFACE=0x03/1/1\0";
    CHECK(kira_uevent_parse(ue_alpha, sizeof(ue_alpha), &ev) == KIRA_UEVENT_OK &&
          !kira_uevent_parse_usb_interface(&ev, &iface),
          "N80 kira_uevent_parse_usb_interface rejects non-decimal hex INTERFACE=");

    const char ue_missing[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/pci0/usb1/1-8\0";
    CHECK(kira_uevent_parse(ue_missing, sizeof(ue_missing), &ev) == KIRA_UEVENT_OK &&
          !kira_uevent_parse_usb_interface(&ev, &iface),
          "N80 kira_uevent_parse_usb_interface returns false when INTERFACE= absent");
    CHECK(!kira_uevent_parse_usb_interface(NULL, &iface) &&
          !kira_uevent_parse_usb_interface(&ev, NULL),
          "N80 kira_uevent_parse_usb_interface rejects NULL args");

    CHECK(kira_pnparb_parse_interface_mask("3/1/1") == KIRA_USB_CLASS_HID &&
          kira_pnparb_parse_interface_mask("8/6/80") == KIRA_USB_CLASS_MASS_STORAGE &&
          kira_pnparb_parse_interface_mask("255/0/0") == KIRA_USB_CLASS_VENDOR &&
          kira_pnparb_parse_interface_mask("256/0/0") == 0U &&
          kira_pnparb_parse_interface_mask("bad") == 0U,
          "N80 kira_pnparb_parse_interface_mask maps valid classes and rejects invalid");

    /* 2b. Scope isolation, pre-bind quarantine, BadUSB morph + MountArk bridge */
    kira_pnparb_t arb;
    kira_pnparb_init(&arb);
    CHECK(arb.authorized_default == 0U && arb.strict_prebind == 1U,
          "N80 init enforces authorized_default=0 pre-bind quarantine");

    CHECK(kira_pnparb_is_usb_subsystem("usb") &&
          kira_pnparb_is_usb_subsystem("usb4") &&
          !kira_pnparb_is_usb_subsystem("pci") &&
          !kira_pnparb_is_usb_subsystem("pcie") &&
          !kira_pnparb_is_usb_subsystem("nvme") &&
          !kira_pnparb_is_usb_subsystem(NULL),
          "N80 subsystem filter scopes strictly to USB/USB4");

    /* Seed active MountArk lease for dev_id=4201 to verify quarantine bridge */
    kira_mountark_table_t mt;
    kira_mark_table_init(&mt, -1, -1);
    mt.slots[0].state = KIRA_MARK_ACTIVE;
    mt.slots[0].dev_id = 4201ULL;
    mt.active_count = 1U;

    CHECK(kira_pnparb_on_enum(&arb, &mt, "pci", "0000:00:14.0",
                              10U, 0x8086U, 0x9999U, KIRA_USB_CLASS_HID, 100ULL)
          == KIRA_PNPARB_IGNORE_NON_USB,
          "N80 ignores PCI subsystem without allocating slot");
    CHECK(kira_pnparb_on_enum(&arb, &mt, "pcie", "0000:02:00.0",
                              11U, 0x10DEU, 0x2200U, KIRA_USB_CLASS_VENDOR, 110ULL)
          == KIRA_PNPARB_IGNORE_NON_USB,
          "N80 ignores PCIe subsystem without allocating slot");
    CHECK(arb.active_slots == 0U && arb.non_usb_ignored == 2U,
          "N80 non-USB events do not touch slot table");

    /* First enum on USB & USB4 -> PREBIND_QUARANTINE */
    CHECK(kira_pnparb_on_enum(&arb, &mt, "usb", "1-2",
                              4201U, 0x0781U, 0x5581U,
                              KIRA_USB_CLASS_MASS_STORAGE, 200ULL)
          == KIRA_PNPARB_PREBIND_QUARANTINE,
          "N80 first USB enumeration holds device in pre-bind quarantine");
    CHECK(kira_pnparb_approve_slot(&arb, "1-2") == 0,
          "N80 explicit approval transitions PREBIND slot to AUTHORIZED");
    CHECK(kira_pnparb_on_enum(&arb, &mt, "usb", "1-2",
                              4201U, 0x0781U, 0x5581U,
                              KIRA_USB_CLASS_MASS_STORAGE, 220ULL)
          == KIRA_PNPARB_ALLOW,
          "N80 matching re-enumeration on approved slot returns ALLOW");

    CHECK(kira_pnparb_on_enum(&arb, &mt, "usb4", "1-2.1",
                              4202U, 0x0781U, 0x5582U,
                              KIRA_USB_CLASS_HUB, 240ULL)
          == KIRA_PNPARB_PREBIND_QUARANTINE,
          "N80 USB4 child device enters pre-bind quarantine");

    /* BadUSB class morph: Mass Storage -> Mass Storage + HID triggers kill + MountArk */
    CHECK(kira_pnparb_on_enum(&arb, &mt, "usb", "1-2",
                              4201U, 0x0781U, 0x5581U,
                              KIRA_USB_CLASS_MASS_STORAGE | KIRA_USB_CLASS_HID,
                              300ULL)
          == KIRA_PNPARB_KILL_BADUSB,
          "N80 BadUSB class morph triggers KILL_BADUSB kill-switch");

    const kira_pnparb_slot_t *parent = kira_pnparb_find_slot(&arb, "1-2");
    const kira_pnparb_slot_t *child = kira_pnparb_find_slot(&arb, "1-2.1");
    CHECK(parent != NULL && parent->state == KIRA_PNPARB_SLOT_KILLED,
          "N80 morphed parent slot transitions to KILLED");
    CHECK(parent != NULL &&
          parent->sealed_class_mask == KIRA_USB_CLASS_MASS_STORAGE,
          "N80 sealed_class_mask remains immutable after BadUSB morph");
    CHECK(parent != NULL &&
          (parent->flags & KIRA_PNPARB_FLAG_MOUNTARK_NOTIFIED) != 0U,
          "N80 sets MOUNTARK_NOTIFIED flag on BadUSB kill");
    CHECK(child != NULL &&
          child->state == KIRA_PNPARB_SLOT_QUARANTINED &&
          (child->flags & KIRA_PNPARB_FLAG_SUBTREE_QUAR) != 0U,
          "N80 quarantines USB4 descendant subtree on parent BadUSB morph");
    CHECK(mt.slots[0].state == KIRA_MARK_QUARANTINED &&
          mt.quar_count == 1U && mt.active_count == 0U,
          "N80 bridges BadUSB quarantine into MountArk via kira_mark_quarantine_dev");
    CHECK(kira_pnparb_approve_slot(&arb, "1-2") == -EPERM &&
          kira_pnparb_approve_slot(&arb, "1-2.1") == -EPERM,
          "N80 refuses approval of KILLED or QUARANTINED slots with -EPERM");

    /* 2c. Safe sysfs writes, path traversal refusal, and symlink refusal */
    char tmpdir[] = "/tmp/kira_pnparb_test_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL, "N80 mkdtemp for mock sysfs succeeds");
    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "N80 open mock sysfs dirfd succeeds");

    if (dirfd >= 0) {
        char p_usb1[256], p_dev[256], p_authdef[256], p_auth[256], p_sym[256];
        snprintf(p_usb1, sizeof(p_usb1), "%s/usb1", tmpdir);
        snprintf(p_dev, sizeof(p_dev), "%s/1-2", tmpdir);
        snprintf(p_authdef, sizeof(p_authdef), "%s/usb1/authorized_default", tmpdir);
        snprintf(p_auth, sizeof(p_auth), "%s/1-2/authorized", tmpdir);
        snprintf(p_sym, sizeof(p_sym), "%s/sym_dev", tmpdir);

        CHECK(mkdir(p_usb1, 0700) == 0 && mkdir(p_dev, 0700) == 0,
              "N80 create mock usb1 and 1-2 directories");
        CHECK(write_text_file(p_authdef, "1\n") == 0 &&
              write_text_file(p_auth, "1\n") == 0,
              "N80 seed mock authorized_default and authorized files");
        CHECK(symlink("1-2", p_sym) == 0,
              "N80 create symlink sym_dev -> 1-2 for symlink refusal test");

        CHECK(kira_pnparb_enforce_host_default_at(dirfd, "usb1") == 0,
              "N80 enforce_host_default_at writes authorized_default=0");
        char vbuf[16];
        CHECK(read_text_file(p_authdef, vbuf, sizeof(vbuf)) > 0 &&
              strcmp(vbuf, "0\n") == 0,
              "N80 mock host authorized_default contains 0\\n");

        CHECK(kira_pnparb_write_authorized_at(dirfd, "1-2", false) == 0,
              "N80 write_authorized_at(false) writes 0\\n to 1-2/authorized");
        CHECK(read_text_file(p_auth, vbuf, sizeof(vbuf)) > 0 &&
              strcmp(vbuf, "0\n") == 0,
              "N80 mock device authorized contains 0\\n");

        /* Path traversal & absolute path refusal */
        CHECK(kira_pnparb_write_authorized_at(dirfd, "../escape", true) == -EINVAL &&
              kira_pnparb_write_authorized_at(dirfd, "1-2/../1-2", true) == -EINVAL &&
              kira_pnparb_write_authorized_at(dirfd, "/sys/bus/usb/1-2", true) == -EINVAL,
              "N80 refuses .. traversal and absolute paths with -EINVAL");

        /* Symlink traversal refusal (RESOLVE_NO_SYMLINKS / O_NOFOLLOW -> -ELOOP) */
        int sym_rc = kira_pnparb_write_authorized_at(dirfd, "sym_dev", true);
        CHECK(sym_rc == -ELOOP || sym_rc == -ENOTDIR || sym_rc < 0,
              "N80 refuses symlinked device directory traversal");
        CHECK(read_text_file(p_auth, vbuf, sizeof(vbuf)) > 0 &&
              strcmp(vbuf, "0\n") == 0,
              "N80 symlink refusal leaves target authorized file untouched");

        /* Cleanup mock sysfs */
        (void)unlink(p_sym);
        (void)unlink(p_auth);
        (void)unlink(p_authdef);
        (void)rmdir(p_dev);
        (void)rmdir(p_usb1);
        close(dirfd);
        (void)rmdir(tmpdir);
    }

    CHECK(kira_pnparb_selftest() == 0,
          "N80 kira_pnparb_selftest() == 0");
}

/* =========================================================================
 * 3. Q6 Kira-SeccompAudit (kmsg parse, -EPIPE, SIGSYS, force-log, syscall=%d)
 * ========================================================================= */
typedef struct {
    uint32_t calls;
    uint32_t force_calls;
    bool     saw_raw_syscall;
    bool     saw_quarantined;
    char     last_line[KIRA_SA_LOG_LINE_LEN];
} w31_sa_log_capture_t;

static void w31_sa_log_cb(const char *line,
                          const kira_sa_event_t *ev,
                          kira_sa_state_t state,
                          bool force_logged,
                          void *ctx) {
    (void)ev;
    w31_sa_log_capture_t *cap = (w31_sa_log_capture_t *)ctx;
    cap->calls++;
    if (force_logged) {
        cap->force_calls++;
    }
    if (strstr(line, "syscall=130") != NULL) {
        cap->saw_raw_syscall = true;
    }
    if (state == KIRA_SA_STATE_QUARANTINED && strstr(line, "state=QUARANTINED") != NULL) {
        cap->saw_quarantined = true;
    }
    snprintf(cap->last_line, sizeof(cap->last_line), "%s", line);
}

static const char *w31_pid_resolver(pid_t pid, void *ctx) {
    (void)ctx;
    return (pid == 4321) ? "kira-resolved-svc" : NULL;
}

static void test_q6_seccomp_audit(void) {
    CHECK(sizeof(kira_sa_t) <= 3136U,
          "Q6 sizeof(kira_sa_t) <= 3136");
    CHECK(sizeof(kira_sa_slot_t) == 80U,
          "Q6 sizeof(kira_sa_slot_t) == 80");

    kira_sa_t sa;
    kira_sa_init(&sa, 60000U, 2U, 5U, 1000U);
    w31_sa_log_capture_t cap;
    memset(&cap, 0, sizeof(cap));
    kira_sa_set_log_cb(&sa, w31_sa_log_cb, &cap);

    /* 3a. AUDIT_SECCOMP kmsg parsing & comm sanitization */
    const char *kmsg_ok =
        "6,123,456789,-;audit: type=1326 audit(1700000000.123:42): "
        "auid=4294967295 uid=1000 gid=1000 pid=4321 comm=\"worker\x07\x01\" "
        "sig=31 arch=c000003e syscall=130 compat=0 code=0x7ffc0000";
    kira_sa_event_t ev;
    CHECK(kira_sa_parse_kmsg_line(kmsg_ok, strlen(kmsg_ok), &ev) == 0,
          "Q6 parses valid AUDIT_SECCOMP type=1326 kmsg line");
    CHECK(ev.pid == 4321 && ev.uid == 1000U && ev.syscall_nr == 130 &&
          ev.sig == 31 && ev.arch == 0xc000003eU && ev.code == 0x7ffc0000U,
          "Q6 extracts pid, uid, syscall, sig, arch, and code accurately");
    CHECK(strcmp(ev.comm, "worker??") == 0,
          "Q6 sanitizes control characters in comm field");

    const char *kmsg_other = "6,124,456800,-;usb 1-1: new high-speed device";
    CHECK(kira_sa_parse_kmsg_line(kmsg_other, strlen(kmsg_other), &ev) == -ENOENT,
          "Q6 fast-path ignores non-seccomp kmsg lines with -ENOENT");

    const char *kmsg_bad = "audit: type=1326 pid=99999999999999 uid=0 syscall=130 sig=31";
    CHECK(kira_sa_parse_kmsg_line(kmsg_bad, strlen(kmsg_bad), &ev) == -EINVAL,
          "Q6 rejects overflowing pid with -EINVAL");
    CHECK(kira_sa_parse_kmsg_line(NULL, 10U, &ev) == -EINVAL &&
          kira_sa_parse_kmsg_line(kmsg_ok, 0U, &ev) == -EINVAL,
          "Q6 rejects NULL or zero-length kmsg lines");

    /* 3b. Sliding window + rate limit + Critic P0 force-log on breaker trip */
    for (uint32_t i = 0U; i < 5U; ++i) {
        kira_sa_event_t e = ev;
        int rc = kira_sa_record_event(&sa, "svc-alpha", &e, 10000ULL + (uint64_t)i * 50ULL);
        if (i < 4U) {
            CHECK(rc == 0 && !e.force_logged,
                  "Q6 non-tripping event returns 0 without force_logged");
        } else {
            CHECK(rc == 1 && e.force_logged,
                  "Q6 5th event trips quarantine breaker with force_logged=true");
        }
    }
    CHECK(kira_sa_is_quarantined(&sa, "svc-alpha") &&
          kira_sa_get_state(&sa, "svc-alpha") == KIRA_SA_STATE_QUARANTINED,
          "Q6 svc-alpha transitions to QUARANTINED");
    CHECK(sa.total_logs_emitted == 2U && sa.total_logs_suppressed == 3U &&
          sa.total_force_logs == 1U,
          "Q6 emits 1st log, suppresses 2nd-4th under rate limit, force-logs 5th breaker trip");
    CHECK(cap.calls == 2U && cap.force_calls == 1U &&
          cap.saw_raw_syscall && cap.saw_quarantined,
          "Q6 log callback receives raw syscall=130 and force-logged QUARANTINED event");
    CHECK(strstr(sa.last_log_line, "syscall=130") != NULL &&
          strstr(sa.last_log_line, "force=1") != NULL,
          "Q6 last_log_line emits raw numeric syscall=%d and force=1");

    CHECK(kira_sa_clear_quarantine(&sa, "svc-alpha") == 0 &&
          !kira_sa_is_quarantined(&sa, "svc-alpha"),
          "Q6 clear_quarantine resets service back to OK");

    /* 3c. SIGSYS waitpid hook */
    int normal_exit = (0 << 8);
    CHECK(kira_sa_on_waitpid_status(&sa, "svc-sigsys", 700, normal_exit, 20000ULL) == 0 &&
          sa.total_sigsys_events == 0U,
          "Q6 waitpid hook ignores normal exit status");
    CHECK(kira_sa_on_waitpid_status(&sa, "svc-sigsys", 701, SIGTERM, 20010ULL) == 0 &&
          sa.total_sigsys_events == 0U,
          "Q6 waitpid hook ignores non-SIGSYS signals");

    int last_sigsys_rc = 0;
    for (uint32_t i = 0U; i < 5U; ++i) {
        last_sigsys_rc = kira_sa_on_waitpid_status(&sa, "svc-sigsys",
                                                   710 + (pid_t)i, SIGSYS,
                                                   20100ULL + (uint64_t)i * 20ULL);
    }
    CHECK(last_sigsys_rc == 1 &&
          kira_sa_is_quarantined(&sa, "svc-sigsys") &&
          sa.total_sigsys_events == 5U,
          "Q6 SIGSYS waitpid hook records violations and trips quarantine breaker");

    /* 3d. Non-blocking kmsg fd poll with resolver + EAGAIN drain */
    int pfd[2];
    CHECK(pipe(pfd) == 0, "Q6 pipe creation succeeds for kmsg poll test");
    int fl = fcntl(pfd[0], F_GETFL, 0);
    CHECK(fl >= 0 && fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK) == 0,
          "Q6 set O_NONBLOCK on mock kmsg pipe");
    CHECK(kira_sa_poll_kmsg_fd(&sa, pfd[0], 30000ULL, w31_pid_resolver, NULL, 8U) == 0,
          "Q6 empty non-blocking pipe returns 0 cleanly (EAGAIN)");
    ssize_t wr = write(pfd[1], kmsg_ok, strlen(kmsg_ok));
    CHECK(wr == (ssize_t)strlen(kmsg_ok), "Q6 write mock AUDIT_SECCOMP record to pipe");
    int polled = kira_sa_poll_kmsg_fd(&sa, pfd[0], 30010ULL, w31_pid_resolver, NULL, 8U);
    close(pfd[0]);
    close(pfd[1]);
    CHECK(polled == 1 && sa.total_kmsg_events == 1U,
          "Q6 poll_kmsg_fd ingests 1 AUDIT_SECCOMP record via resolver");
    CHECK(kira_sa_poll_kmsg_fd(&sa, -1, 30020ULL, NULL, NULL, 8U) == -EINVAL,
          "Q6 poll_kmsg_fd rejects invalid negative fd with -EINVAL");

    /* 3e. Built-in selftest (directly exercises -EPIPE ring-wrap recovery helper) */
    CHECK(kira_sa_selftest() == 0,
          "Q6 kira_sa_selftest() == 0 (incl. -EPIPE ring-wrap recovery)");
}

/* =========================================================================
 * 4. Q1 Kira-SCXWatch (mock /tmp/kira_scx_test_* enabled/disabled/missing)
 * ========================================================================= */
static void test_q1_scx_watch(void) {
    kira_scx_status_t st;
    char json[256];

    /* 4a. Missing sys_root -> available=false, state="unavailable", ops="none" */
    CHECK(kira_scx_watch_read("/tmp/kira_scx_test_nonexistent_w31", &st) == 0,
          "Q1 missing sys_root returns 0 gracefully");
    CHECK(!st.available &&
          strcmp(st.state, "unavailable") == 0 &&
          strcmp(st.ops, "none") == 0,
          "Q1 missing sys_root reports unavailable/none");
    CHECK(kira_scx_watch_format_json(&st, json, sizeof(json)) > 0 &&
          strstr(json, "\"sched_ext\":\"unavailable\"") != NULL &&
          strstr(json, "\"available\":false") != NULL &&
          strstr(json, "\"state\":\"unavailable\"") != NULL &&
          strstr(json, "\"ops\":\"none\"") != NULL,
          "Q1 formats valid JSON for missing sched_ext");

    /* 4b. Mock /tmp/kira_scx_test_* directory: enabled, disabled, sanitization */
    char dir[] = "/tmp/kira_scx_test_XXXXXX";
    CHECK(mkdtemp(dir) != NULL, "Q1 mkdtemp /tmp/kira_scx_test_* succeeds");

    char p_kern[256], p_scx[256], p_root[256], p_state[256], p_ops[256];
    snprintf(p_kern, sizeof(p_kern), "%s/kernel", dir);
    snprintf(p_scx, sizeof(p_scx), "%s/kernel/sched_ext", dir);
    snprintf(p_root, sizeof(p_root), "%s/kernel/sched_ext/root", dir);
    snprintf(p_state, sizeof(p_state), "%s/kernel/sched_ext/state", dir);
    snprintf(p_ops, sizeof(p_ops), "%s/kernel/sched_ext/root/ops", dir);

    CHECK(mkdir(p_kern, 0700) == 0 &&
          mkdir(p_scx, 0700) == 0 &&
          mkdir(p_root, 0700) == 0,
          "Q1 create mock kernel/sched_ext/root hierarchy");

    /* Enabled with scx_lavd */
    CHECK(write_text_file(p_state, "enabled\n") == 0 &&
          write_text_file(p_ops, "scx_lavd\n") == 0,
          "Q1 write enabled + scx_lavd mock files");
    CHECK(kira_scx_watch_read(dir, &st) == 0 &&
          st.available &&
          strcmp(st.state, "enabled") == 0 &&
          strcmp(st.ops, "scx_lavd") == 0,
          "Q1 reads enabled state and scx_lavd ops");
    CHECK(kira_scx_watch_format_json(&st, json, sizeof(json)) > 0 &&
          strstr(json, "\"sched_ext\":\"enabled\"") != NULL &&
          strstr(json, "\"available\":true") != NULL &&
          strstr(json, "\"ops\":\"scx_lavd\"") != NULL,
          "Q1 formats valid JSON for enabled sched_ext");

    /* Disabled with no ops file */
    CHECK(write_text_file(p_state, "disabled\r\n") == 0 &&
          unlink(p_ops) == 0,
          "Q1 switch mock sysfs to disabled without ops file");
    CHECK(kira_scx_watch_read(dir, &st) == 0 &&
          st.available &&
          strcmp(st.state, "disabled") == 0 &&
          strcmp(st.ops, "none") == 0,
          "Q1 reads disabled state and falls back to ops=none");
    CHECK(kira_scx_watch_format_json(&st, json, sizeof(json)) > 0 &&
          strstr(json, "\"sched_ext\":\"disabled\"") != NULL &&
          strstr(json, "\"ops\":\"none\"") != NULL,
          "Q1 formats valid JSON for disabled sched_ext");

    /* JSON-injection / control character sanitization */
    CHECK(write_text_file(p_state, "enabled\n") == 0 &&
          write_text_file(p_ops, "scx_rusty\"\\bad\x01\n") == 0,
          "Q1 write ops token with quotes, backslash, and control byte");
    CHECK(kira_scx_watch_read(dir, &st) == 0 &&
          strcmp(st.ops, "scx_rusty__bad_") == 0,
          "Q1 sanitizes unsafe characters in ops token");
    CHECK(kira_scx_watch_format_json(&st, json, sizeof(json)) > 0 &&
          strstr(json, "\"ops\":\"scx_rusty__bad_\"") != NULL,
          "Q1 JSON output contains sanitized ops token");

    /* Argument validation */
    CHECK(kira_scx_watch_read(dir, NULL) == -1 &&
          kira_scx_watch_format_json(&st, json, 8U) == -1 &&
          kira_scx_watch_format_json(NULL, json, sizeof(json)) == -1,
          "Q1 rejects NULL arguments and undersized JSON buffer");

    /* Cleanup temp directory and verify removal */
    (void)unlink(p_ops);
    (void)unlink(p_state);
    (void)rmdir(p_root);
    (void)rmdir(p_scx);
    (void)rmdir(p_kern);
    (void)rmdir(dir);
    struct stat sb;
    CHECK(stat(dir, &sb) != 0 && errno == ENOENT,
          "Q1 mock /tmp/kira_scx_test_* directory cleaned up completely");

    CHECK(kira_scx_watch_selftest() == 0,
          "Q1 kira_scx_watch_selftest() == 0");
}

int main(void) {
    test_n81_depfence();
    test_n80_pnparb();
    test_q6_seccomp_audit();
    test_q1_scx_watch();

    printf("test_w31_t1: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
