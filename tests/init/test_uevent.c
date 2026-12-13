#include "kira_uevent.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * KiraOS v1.5.0 Zero-Systemd kobject_uevent Parser & Dispatcher Test Suite
 */

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond) do {                                                \
    if (!(cond)) {                                                            \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
        return 1;                                                             \
    }                                                                         \
} while (0)

#define ASSERT_EQ_INT(actual, expected) do {                                  \
    int _a = (actual);                                                        \
    int _e = (expected);                                                      \
    if (_a != _e) {                                                           \
        fprintf(stderr, "  [FAIL] %s:%d: %s == %d (expected %d)\n",           \
                __FILE__, __LINE__, #actual, _a, _e);                         \
        return 1;                                                             \
    }                                                                         \
} while (0)

#define ASSERT_EQ_U64(actual, expected) do {                                  \
    uint64_t _a = (actual);                                                   \
    uint64_t _e = (expected);                                                 \
    if (_a != _e) {                                                           \
        fprintf(stderr, "  [FAIL] %s:%d: %s == %llu (expected %llu)\n",       \
                __FILE__, __LINE__, #actual,                                  \
                (unsigned long long)_a, (unsigned long long)_e);              \
        return 1;                                                             \
    }                                                                         \
} while (0)

#define ASSERT_EQ_STR(actual, expected) do {                                  \
    const char *_a = (actual);                                                \
    const char *_e = (expected);                                              \
    if (!_a || !_e || strcmp(_a, _e) != 0) {                                  \
        fprintf(stderr, "  [FAIL] %s:%d: %s == \"%s\" (expected \"%s\")\n",   \
                __FILE__, __LINE__, #actual,                                  \
                _a ? _a : "(null)", _e ? _e : "(null)");                      \
        return 1;                                                             \
    }                                                                         \
} while (0)

#define RUN_TEST(fn) do {                                                     \
    g_tests_run++;                                                            \
    if (fn() == 0) {                                                          \
        g_tests_passed++;                                                     \
        printf("  [PASS] %s\n", #fn);                                         \
    } else {                                                                  \
        fprintf(stderr, "  [FAIL] %s\n", #fn);                                \
    }                                                                         \
} while (0)

/* Helper: build a NUL-separated kobject_uevent payload from a NULL-terminated array of strings */
static size_t build_uevent(char *dst, size_t dst_cap, const char *const *tokens) {
    size_t pos = 0U;
    for (size_t i = 0U; tokens[i] != NULL; i++) {
        size_t n = strlen(tokens[i]) + 1U;
        if (pos + n > dst_cap) {
            return 0U;
        }
        memcpy(dst + pos, tokens[i], n);
        pos += n;
    }
    return pos;
}

/* Test 1: Full kernel USB ADD uevent with header line & extra properties */
static int test_parse_usb_add(void) {
    const char *tokens[] = {
        "add@/devices/pci0000:00/0000:00:14.0/usb1/1-2",
        "ACTION=add",
        "DEVPATH=/devices/pci0000:00/0000:00:14.0/usb1/1-2",
        "SUBSYSTEM=usb",
        "MAJOR=189",
        "MINOR=1",
        "DEVNAME=bus/usb/001/002",
        "DEVTYPE=usb_device",
        "DRIVER=usb",
        "PRODUCT=18d1/4ee7/440",
        "SEQNUM=4192",
        NULL
    };
    char buf[1024];
    size_t len = build_uevent(buf, sizeof(buf), tokens);
    ASSERT_TRUE(len > 0U);

    kira_uevent_t ev;
    ASSERT_EQ_INT(kira_uevent_parse(buf, len, &ev), KIRA_UEVENT_OK);
    ASSERT_TRUE(ev.has_header);
    ASSERT_EQ_INT((int)ev.action, (int)KIRA_UEVENT_ACTION_ADD);
    ASSERT_EQ_STR(kira_uevent_action_to_str(ev.action), "ADD");
    ASSERT_EQ_INT((int)ev.subsystem, (int)KIRA_UEVENT_SUBSYS_USB);
    ASSERT_EQ_STR(kira_uevent_subsystem_to_str(ev.subsystem), "usb");
    ASSERT_EQ_STR(ev.devpath, "/devices/pci0000:00/0000:00:14.0/usb1/1-2");
    ASSERT_EQ_STR(ev.devname, "bus/usb/001/002");
    ASSERT_EQ_STR(ev.devtype, "usb_device");
    ASSERT_TRUE(ev.has_seqnum);
    ASSERT_EQ_U64(ev.seqnum, 4192U);
    ASSERT_TRUE(ev.has_major && ev.major == 189U);
    ASSERT_TRUE(ev.has_minor && ev.minor == 1U);
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "DRIVER"), "usb");
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "PRODUCT"), "18d1/4ee7/440");
    ASSERT_TRUE(kira_uevent_get_prop(&ev, "NONEXISTENT") == NULL);
    ASSERT_TRUE(!ev.truncated);

    char summary[256];
    int slen = kira_uevent_format_summary(&ev, summary, sizeof(summary));
    ASSERT_TRUE(slen > 0);
    ASSERT_TRUE(strstr(summary, "[#4192] ADD usb") != NULL);
    return 0;
}

/* Test 2: All 5 core actions (ADD/REMOVE/CHANGE/BIND/UNBIND) & 5 subsystems */
static int test_all_actions_and_subsystems(void) {
    struct {
        const char             *hdr;
        const char             *act_kv;
        const char             *sub_kv;
        const char             *path_kv;
        const char             *name_kv;
        const char             *type_kv;
        const char             *seq_kv;
        kira_uevent_action_t    exp_act;
        kira_uevent_subsystem_t exp_sub;
        uint64_t                exp_seq;
    } cases[] = {
        {
            "change@/devices/pci0000:00/0000:00:02.0/drm/card0",
            "ACTION=change", "SUBSYSTEM=drm",
            "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0",
            "DEVNAME=dri/card0", "DEVTYPE=drm_minor", "SEQNUM=5001",
            KIRA_UEVENT_ACTION_CHANGE, KIRA_UEVENT_SUBSYS_DRM, 5001U
        },
        {
            "remove@/devices/platform/i8042/serio1/input/input5/event5",
            "ACTION=remove", "SUBSYSTEM=input",
            "DEVPATH=/devices/platform/i8042/serio1/input/input5/event5",
            "DEVNAME=input/event5", "DEVTYPE=evdev", "SEQNUM=5002",
            KIRA_UEVENT_ACTION_REMOVE, KIRA_UEVENT_SUBSYS_INPUT, 5002U
        },
        {
            "bind@/devices/pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1/nvme0n1p1",
            "ACTION=bind", "SUBSYSTEM=block",
            "DEVPATH=/devices/pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1/nvme0n1p1",
            "DEVNAME=nvme0n1p1", "DEVTYPE=partition", "SEQNUM=5003",
            KIRA_UEVENT_ACTION_BIND, KIRA_UEVENT_SUBSYS_BLOCK, 5003U
        },
        {
            "unbind@/devices/pci0000:00/0000:00:1f.6/net/eth0",
            "ACTION=unbind", "SUBSYSTEM=net",
            "DEVPATH=/devices/pci0000:00/0000:00:1f.6/net/eth0",
            "DEVNAME=eth0", "DEVTYPE=wlan", "SEQNUM=5004",
            KIRA_UEVENT_ACTION_UNBIND, KIRA_UEVENT_SUBSYS_NET, 5004U
        },
        {
            "add@/devices/virtual/power_supply/BAT0",
            "ACTION=ADD", "SUBSYSTEM=power_supply",
            "DEVPATH=/devices/virtual/power_supply/BAT0",
            "DEVNAME=BAT0", "DEVTYPE=power_supply", "SEQNUM=5005",
            KIRA_UEVENT_ACTION_ADD, KIRA_UEVENT_SUBSYS_OTHER, 5005U
        }
    };

    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const char *tokens[] = {
            cases[i].hdr,
            cases[i].act_kv,
            cases[i].sub_kv,
            cases[i].path_kv,
            cases[i].name_kv,
            cases[i].type_kv,
            cases[i].seq_kv,
            NULL
        };
        char buf[1024];
        size_t len = build_uevent(buf, sizeof(buf), tokens);
        kira_uevent_t ev;
        ASSERT_EQ_INT(kira_uevent_parse(buf, len, &ev), KIRA_UEVENT_OK);
        ASSERT_EQ_INT((int)ev.action, (int)cases[i].exp_act);
        ASSERT_EQ_INT((int)ev.subsystem, (int)cases[i].exp_sub);
        ASSERT_EQ_U64(ev.seqnum, cases[i].exp_seq);
    }

    return 0;
}

/* Test 3: Headerless payload and non-NUL-terminated final token */
static int test_parse_headerless_and_unterminated(void) {
    const char payload[] =
        "ACTION=add\0SUBSYSTEM=net\0DEVPATH=/devices/virtual/net/lo\0"
        "DEVNAME=lo\0SEQNUM=99"; /* note: we will exclude trailing NUL */
    size_t len_no_nul = sizeof(payload) - 1U;

    kira_uevent_t ev;
    ASSERT_EQ_INT(kira_uevent_parse(payload, len_no_nul, &ev), KIRA_UEVENT_OK);
    ASSERT_TRUE(!ev.has_header);
    ASSERT_EQ_INT((int)ev.action, (int)KIRA_UEVENT_ACTION_ADD);
    ASSERT_EQ_INT((int)ev.subsystem, (int)KIRA_UEVENT_SUBSYS_NET);
    ASSERT_EQ_STR(ev.devpath, "/devices/virtual/net/lo");
    ASSERT_EQ_STR(ev.devname, "lo");
    ASSERT_EQ_U64(ev.seqnum, 99U);
    return 0;
}

/* Test 4: Malformed inputs, missing required fields, bad SEQNUM, libudev magic */
static int test_parse_error_handling(void) {
    kira_uevent_t ev;

    /* NULL / zero-length args */
    ASSERT_EQ_INT(kira_uevent_parse(NULL, 10U, &ev), KIRA_UEVENT_ERR_ARGS);
    ASSERT_EQ_INT(kira_uevent_parse("ACTION=add", 0U, &ev), KIRA_UEVENT_ERR_ARGS);
    ASSERT_EQ_INT(kira_uevent_parse("ACTION=add", 10U, NULL), KIRA_UEVENT_ERR_ARGS);

    /* libudev binary monitor header should be rejected cleanly */
    const char libudev_pkt[] = "libudev\0\xfe\xed\xca\xfe";
    ASSERT_EQ_INT(kira_uevent_parse(libudev_pkt, sizeof(libudev_pkt), &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Missing SUBSYSTEM */
    const char no_sub[] = "ACTION=add\0DEVPATH=/devices/a\0SEQNUM=1\0";
    ASSERT_EQ_INT(kira_uevent_parse(no_sub, sizeof(no_sub) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Missing DEVPATH */
    const char no_path[] = "ACTION=add\0SUBSYSTEM=usb\0SEQNUM=1\0";
    ASSERT_EQ_INT(kira_uevent_parse(no_path, sizeof(no_path) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Non-numeric SEQNUM */
    const char bad_seq[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0SEQNUM=12abc\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_seq, sizeof(bad_seq) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Overflow SEQNUM (> UINT64_MAX) */
    const char ovf_seq[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0SEQNUM=99999999999999999999999\0";
    ASSERT_EQ_INT(kira_uevent_parse(ovf_seq, sizeof(ovf_seq) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Malformed header without '@' or '=' */
    const char bad_hdr[] = "garbage_header\0ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/d\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_hdr, sizeof(bad_hdr) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    return 0;
}

/* Test 5: Safe truncation of overlong DEVPATH and >32 auxiliary properties */
static int test_truncation_safety(void) {
    char buf[4096];
    size_t pos = 0U;

    const char *prefix = "ACTION=add\0SUBSYSTEM=block\0DEVPATH=";
    memcpy(buf + pos, prefix, 35U);
    pos += 35U;

    /* 320-byte DEVPATH (> KIRA_UEVENT_MAX_PATH_LEN) */
    buf[pos++] = '/';
    memset(buf + pos, 'a', 319U);
    pos += 319U;
    buf[pos++] = '\0';

    /* Add 36 auxiliary keys (> KIRA_UEVENT_MAX_PROPS = 32) */
    for (int i = 0; i < 36; i++) {
        int n = snprintf(buf + pos, sizeof(buf) - pos, "EXTRA_%02d=val_%02d", i, i);
        ASSERT_TRUE(n > 0);
        pos += (size_t)n + 1U;
    }

    kira_uevent_t ev;
    ASSERT_EQ_INT(kira_uevent_parse(buf, pos, &ev), KIRA_UEVENT_OK);
    ASSERT_TRUE(ev.truncated);
    ASSERT_EQ_INT((int)strlen(ev.devpath), (int)(KIRA_UEVENT_MAX_PATH_LEN - 1U));
    ASSERT_EQ_INT((int)ev.prop_count, (int)KIRA_UEVENT_MAX_PROPS);
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "EXTRA_00"), "val_00");
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "EXTRA_31"), "val_31");
    ASSERT_TRUE(kira_uevent_get_prop(&ev, "EXTRA_32") == NULL);
    return 0;
}

/* Callback test fixture */
typedef struct {
    int                     call_count;
    kira_uevent_action_t    last_action;
    kira_uevent_subsystem_t last_subsys;
    uint64_t                last_seqnum;
    char                    last_devname[KIRA_UEVENT_MAX_NAME_LEN];
} cb_probe_t;

static void probe_callback(const kira_uevent_t *event, void *user_data) {
    cb_probe_t *p = (cb_probe_t *)user_data;
    p->call_count++;
    p->last_action = event->action;
    p->last_subsys = event->subsystem;
    p->last_seqnum = event->seqnum;
    memcpy(p->last_devname, event->devname, sizeof(p->last_devname));
}

/* Test 6: Subsystem callback dispatcher routing, filtering, unregister, & stats */
static int test_dispatcher_routing_and_filters(void) {
    kira_uevent_dispatcher_t disp;
    ASSERT_EQ_INT(kira_uevent_dispatcher_init(&disp), KIRA_UEVENT_OK);

    cb_probe_t usb_probe = {0};
    cb_probe_t drm_change_probe = {0};
    cb_probe_t block_part_probe = {0};
    cb_probe_t any_probe = {0};

    int id_usb = kira_uevent_dispatcher_register(
        &disp, KIRA_UEVENT_SUBSYS_USB, probe_callback, &usb_probe);
    int id_drm = kira_uevent_dispatcher_register_filtered(
        &disp, KIRA_UEVENT_SUBSYS_DRM,
        KIRA_UEVENT_ACTION_BIT(KIRA_UEVENT_ACTION_CHANGE),
        NULL, probe_callback, &drm_change_probe);
    int id_blk = kira_uevent_dispatcher_register_filtered(
        &disp, KIRA_UEVENT_SUBSYS_BLOCK,
        KIRA_UEVENT_ACTION_BIT(KIRA_UEVENT_ACTION_ADD) |
        KIRA_UEVENT_ACTION_BIT(KIRA_UEVENT_ACTION_REMOVE),
        "partition", probe_callback, &block_part_probe);
    int id_any = kira_uevent_dispatcher_register(
        &disp, KIRA_UEVENT_SUBSYS_ANY, probe_callback, &any_probe);

    ASSERT_TRUE(id_usb > 0 && id_drm > 0 && id_blk > 0 && id_any > 0);
    ASSERT_EQ_INT((int)disp.active_count, 4);

    /* 1. USB ADD -> hits usb_probe + any_probe (2 callbacks) */
    const char usb_msg[] =
        "add@/devices/usb1/1-1\0ACTION=add\0SUBSYSTEM=usb\0"
        "DEVPATH=/devices/usb1/1-1\0DEVNAME=bus/usb/001/003\0"
        "DEVTYPE=usb_device\0SEQNUM=100\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, usb_msg, sizeof(usb_msg) - 1U, NULL), 2);
    ASSERT_EQ_INT(usb_probe.call_count, 1);
    ASSERT_EQ_STR(usb_probe.last_devname, "bus/usb/001/003");
    ASSERT_EQ_INT(any_probe.call_count, 1);

    /* 2. DRM ADD -> filtered out of drm_change_probe, hits only any_probe (1) */
    const char drm_add[] =
        "ACTION=add\0SUBSYSTEM=drm\0DEVPATH=/devices/drm/card0\0"
        "DEVNAME=dri/card0\0SEQNUM=101\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, drm_add, sizeof(drm_add) - 1U, NULL), 1);
    ASSERT_EQ_INT(drm_change_probe.call_count, 0);

    /* 3. DRM CHANGE -> hits drm_change_probe + any_probe (2) */
    const char drm_chg[] =
        "ACTION=change\0SUBSYSTEM=drm\0DEVPATH=/devices/drm/card0\0"
        "DEVNAME=dri/card0\0HOTPLUG=1\0SEQNUM=102\0";
    kira_uevent_t captured;
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, drm_chg, sizeof(drm_chg) - 1U, &captured), 2);
    ASSERT_EQ_INT(drm_change_probe.call_count, 1);
    ASSERT_EQ_STR(kira_uevent_get_prop(&captured, "HOTPLUG"), "1");

    /* 4. BLOCK ADD disk -> filtered out of block_part_probe (devtype != partition) */
    const char blk_disk[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0"
        "DEVNAME=sda\0DEVTYPE=disk\0SEQNUM=103\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, blk_disk, sizeof(blk_disk) - 1U, NULL), 1);
    ASSERT_EQ_INT(block_part_probe.call_count, 0);

    /* 5. BLOCK ADD partition -> hits block_part_probe + any_probe (2) */
    const char blk_part[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda/sda1\0"
        "DEVNAME=sda1\0DEVTYPE=partition\0SEQNUM=104\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, blk_part, sizeof(blk_part) - 1U, NULL), 2);
    ASSERT_EQ_INT(block_part_probe.call_count, 1);
    ASSERT_EQ_STR(block_part_probe.last_devname, "sda1");

    /* 6. Out-of-order SEQNUM (95 <= 104) tracked in telemetry */
    const char ooo_net[] =
        "ACTION=add\0SUBSYSTEM=net\0DEVPATH=/devices/net/wlan0\0"
        "DEVNAME=wlan0\0SEQNUM=95\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, ooo_net, sizeof(ooo_net) - 1U, NULL), 1);
    ASSERT_EQ_U64(disp.stats.out_of_order_seqnums, 1U);
    ASSERT_EQ_U64(disp.stats.last_seqnum, 104U);

    /* 7. Unregister wildcard and send unmatched input event -> 0 callbacks, unmatched++ */
    ASSERT_EQ_INT(kira_uevent_dispatcher_unregister(&disp, id_any), KIRA_UEVENT_OK);
    ASSERT_EQ_INT(kira_uevent_dispatcher_unregister(&disp, id_any), KIRA_UEVENT_ERR_NOT_FOUND);
    ASSERT_EQ_INT((int)disp.active_count, 3);

    const char input_msg[] =
        "ACTION=add\0SUBSYSTEM=input\0DEVPATH=/devices/input/event0\0"
        "DEVNAME=input/event0\0SEQNUM=105\0";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, input_msg, sizeof(input_msg) - 1U, NULL), 0);
    ASSERT_EQ_U64(disp.stats.total_unmatched, 1U);

    /* 8. Malformed ingest increments parse error counter */
    const char bad_msg[] = "BROKEN_PAYLOAD";
    ASSERT_EQ_INT(kira_uevent_dispatcher_ingest(&disp, bad_msg, sizeof(bad_msg) - 1U, NULL),
                  KIRA_UEVENT_ERR_FORMAT);
    ASSERT_EQ_U64(disp.stats.total_parse_errors, 1U);
    ASSERT_EQ_U64(disp.stats.total_ingested, 8U);
    ASSERT_EQ_U64(disp.stats.total_dispatched, 7U);

    return 0;
}

/* Test 7: Dispatcher capacity limit (KIRA_UEVENT_MAX_HANDLERS) */
static int test_dispatcher_capacity(void) {
    kira_uevent_dispatcher_t disp;
    ASSERT_EQ_INT(kira_uevent_dispatcher_init(&disp), KIRA_UEVENT_OK);

    cb_probe_t probe = {0};
    int ids[KIRA_UEVENT_MAX_HANDLERS];
    for (size_t i = 0U; i < KIRA_UEVENT_MAX_HANDLERS; i++) {
        ids[i] = kira_uevent_dispatcher_register(
            &disp, KIRA_UEVENT_SUBSYS_USB, probe_callback, &probe);
        ASSERT_TRUE(ids[i] > 0);
    }

    /* Next registration must fail with OVERFLOW */
    ASSERT_EQ_INT(kira_uevent_dispatcher_register(
                      &disp, KIRA_UEVENT_SUBSYS_USB, probe_callback, &probe),
                  KIRA_UEVENT_ERR_OVERFLOW);

    /* Freeing one slot allows registering again */
    ASSERT_EQ_INT(kira_uevent_dispatcher_unregister(&disp, ids[0]), KIRA_UEVENT_OK);
    ASSERT_TRUE(kira_uevent_dispatcher_register(
                    &disp, KIRA_UEVENT_SUBSYS_NET, probe_callback, &probe) > 0);

    return 0;
}

/* Test 8: RFC-W15-T4-B Adversarial hardening regressions */
static int test_adversarial_hardening(void) {
    kira_uevent_t ev;

    /* 1. DEVPATH=/../../etc must be rejected (both KV and kernel header) */
    const char trav_devpath[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/../../etc\0";
    ASSERT_EQ_INT(kira_uevent_parse(trav_devpath, sizeof(trav_devpath) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char trav_hdr[] =
        "add@/../../etc\0ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/ok\0";
    ASSERT_EQ_INT(kira_uevent_parse(trav_hdr, sizeof(trav_hdr) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* DEVPATH without leading '/' rejected */
    const char rel_devpath[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=devices/usb1\0";
    ASSERT_EQ_INT(kira_uevent_parse(rel_devpath, sizeof(rel_devpath) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* DEVPATH with control chars (< 0x20 or 0x7F) rejected */
    const char ctrl_devpath[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/usb\nfake\0";
    ASSERT_EQ_INT(kira_uevent_parse(ctrl_devpath, sizeof(ctrl_devpath) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char del_devpath[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/usb\x7f" "1\0";
    ASSERT_EQ_INT(kira_uevent_parse(del_devpath, sizeof(del_devpath) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* 2. DEVNAME: no leading '/', no '..', no control chars */
    const char abs_devname[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0DEVNAME=/dev/sda\0";
    ASSERT_EQ_INT(kira_uevent_parse(abs_devname, sizeof(abs_devname) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char trav_devname[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0DEVNAME=../../pwn\0";
    ASSERT_EQ_INT(kira_uevent_parse(trav_devname, sizeof(trav_devname) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char ctrl_devname[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0DEVNAME=sda\r\n\0";
    ASSERT_EQ_INT(kira_uevent_parse(ctrl_devname, sizeof(ctrl_devname) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* 3. Malformed MAJOR / MINOR rejected cleanly */
    const char bad_major[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0MAJOR=8abc\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_major, sizeof(bad_major) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char bad_minor[] =
        "ACTION=add\0SUBSYSTEM=block\0DEVPATH=/devices/block/sda\0MINOR=9999999999999\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_minor, sizeof(bad_minor) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* 4. Duplicate props[] unified to last-write-wins */
    const char dup_props[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/usb1\0"
        "DRIVER=old_drv\0PRODUCT=1111\0DRIVER=new_drv\0";
    ASSERT_EQ_INT(kira_uevent_parse(dup_props, sizeof(dup_props) - 1U, &ev),
                  KIRA_UEVENT_OK);
    ASSERT_EQ_INT((int)ev.prop_count, 2);
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "DRIVER"), "new_drv");
    ASSERT_EQ_STR(kira_uevent_get_prop(&ev, "PRODUCT"), "1111");

    /* 5. kira_uevent_format_summary() sanitizes CR/LF and control chars */
    memset(&ev, 0, sizeof(ev));
    ev.action = KIRA_UEVENT_ACTION_ADD;
    ev.subsystem = KIRA_UEVENT_SUBSYS_USB;
    ev.seqnum = 77U;
    strcpy(ev.subsystem_raw, "usb\nFORGED");
    strcpy(ev.devname, "dev\r\ninject");
    strcpy(ev.devtype, "type\x1b[31m");
    strcpy(ev.devpath, "/devices/usb\x7f");
    char summary[256];
    int slen = kira_uevent_format_summary(&ev, summary, sizeof(summary));
    ASSERT_TRUE(slen > 0);
    ASSERT_TRUE(strchr(summary, '\n') == NULL);
    ASSERT_TRUE(strchr(summary, '\r') == NULL);
    ASSERT_TRUE(strchr(summary, '\x1b') == NULL);
    ASSERT_TRUE(strchr(summary, '\x7f') == NULL);

    /* 6. kira_uevent_is_kernel_origin() */
    ASSERT_TRUE(kira_uevent_is_kernel_origin(0U));
    ASSERT_TRUE(!kira_uevent_is_kernel_origin(1U));
    ASSERT_TRUE(!kira_uevent_is_kernel_origin(31337U));

    return 0;
}

/* Test 9: C14 USB4/Thunderbolt Lock-Screen DMA Guard policy evaluation */
static int test_usb4_dma_guard_policy(void) {
    const char tb_add_msg[] =
        "add@/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1\0"
        "ACTION=add\0SUBSYSTEM=thunderbolt\0"
        "DEVPATH=/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1\0"
        "DEVTYPE=thunderbolt_device\0SEQNUM=7001\0";
    kira_uevent_t tb_add;
    ASSERT_EQ_INT(kira_uevent_parse(tb_add_msg, sizeof(tb_add_msg) - 1U, &tb_add),
                  KIRA_UEVENT_OK);
    ASSERT_EQ_STR(tb_add.subsystem_raw, "thunderbolt");

    const char tb_chg_msg[] =
        "ACTION=change\0SUBSYSTEM=thunderbolt\0"
        "DEVPATH=/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1\0"
        "SEQNUM=7002\0";
    kira_uevent_t tb_chg;
    ASSERT_EQ_INT(kira_uevent_parse(tb_chg_msg, sizeof(tb_chg_msg) - 1U, &tb_chg),
                  KIRA_UEVENT_OK);

    const char tb_rem_msg[] =
        "ACTION=remove\0SUBSYSTEM=thunderbolt\0"
        "DEVPATH=/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1\0"
        "SEQNUM=7003\0";
    kira_uevent_t tb_rem;
    ASSERT_EQ_INT(kira_uevent_parse(tb_rem_msg, sizeof(tb_rem_msg) - 1U, &tb_rem),
                  KIRA_UEVENT_OK);

    const char blk_add_msg[] =
        "ACTION=add\0SUBSYSTEM=block\0"
        "DEVPATH=/devices/pci0000:00/nvme0/nvme0n1\0"
        "DEVNAME=nvme0n1\0DEVTYPE=disk\0SEQNUM=7004\0";
    kira_uevent_t blk_add;
    ASSERT_EQ_INT(kira_uevent_parse(blk_add_msg, sizeof(blk_add_msg) - 1U, &blk_add),
                  KIRA_UEVENT_OK);

    /* NULL args fail closed */
    kira_usb4_policy_ctx_t ctx = {
        .session_locked = false,
        .iommu_dma_protection = true,
        .enrolled = true,
        .in_boot_acl = false
    };
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(NULL, &ctx), (int)KIRA_USB4_DENY);
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, NULL), (int)KIRA_USB4_DENY);

    /* 1. Locked + NOT in boot ACL -> DENY (even if enrolled & IOMMU enabled) */
    ctx.session_locked = true;
    ctx.iommu_dma_protection = true;
    ctx.enrolled = true;
    ctx.in_boot_acl = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_DENY);
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_chg, &ctx), (int)KIRA_USB4_DENY);

    /* 2. Locked + in boot ACL + IOMMU -> ALLOW_IOMMU (preserve boot/mounted devices) */
    ctx.in_boot_acl = true;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_ALLOW_IOMMU);

    /* 3. Locked + in boot ACL + NO IOMMU -> DEGRADED_WARN (advisory IOMMU) */
    ctx.iommu_dma_protection = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_DEGRADED_WARN);

    /* 4. Unlocked + IOMMU + enrolled -> ALLOW_IOMMU */
    ctx.session_locked = false;
    ctx.iommu_dma_protection = true;
    ctx.enrolled = true;
    ctx.in_boot_acl = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_ALLOW_IOMMU);
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_chg, &ctx), (int)KIRA_USB4_ALLOW_IOMMU);

    /* 5. Unlocked + NO IOMMU -> DEGRADED_WARN (both enrolled and unknown) */
    ctx.iommu_dma_protection = false;
    ctx.enrolled = true;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_DEGRADED_WARN);
    ctx.enrolled = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_DEGRADED_WARN);

    /* 6. Unlocked + IOMMU + unknown device (not enrolled, not in boot ACL) -> PROMPT_USER */
    ctx.iommu_dma_protection = true;
    ctx.enrolled = false;
    ctx.in_boot_acl = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_add, &ctx), (int)KIRA_USB4_PROMPT_USER);
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_chg, &ctx), (int)KIRA_USB4_PROMPT_USER);

    /* 7. Non-thunderbolt (mounted block storage) & thunderbolt remove never denied */
    ctx.session_locked = true;
    ctx.iommu_dma_protection = true;
    ctx.enrolled = false;
    ctx.in_boot_acl = false;
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&blk_add, &ctx), (int)KIRA_USB4_ALLOW_IOMMU);
    ASSERT_EQ_INT((int)kira_uevent_eval_usb4(&tb_rem, &ctx), (int)KIRA_USB4_ALLOW_IOMMU);

    return 0;
}

/* Test 10: Hardened buffer parsing against missing NULs & malformed KEY=VAL frames */
static int test_hardened_frame_parsing(void) {
    kira_uevent_t ev;

    /* Missing NUL between SUBSYSTEM and DEVPATH (concatenated KEY=VAL) */
    const char no_nul_sub[] =
        "ACTION=add\0SUBSYSTEM=thunderboltDEVPATH=/devices/tb0\0";
    ASSERT_EQ_INT(kira_uevent_parse(no_nul_sub, sizeof(no_nul_sub) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Missing NUL between DEVPATH and SEQNUM */
    const char no_nul_path[] =
        "ACTION=add\0SUBSYSTEM=thunderbolt\0DEVPATH=/devices/tb0SEQNUM=42\0";
    ASSERT_EQ_INT(kira_uevent_parse(no_nul_path, sizeof(no_nul_path) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Newline-separated instead of NUL-separated frames */
    const char lf_delim[] =
        "ACTION=add\nSUBSYSTEM=thunderbolt\nDEVPATH=/devices/tb0";
    ASSERT_EQ_INT(kira_uevent_parse(lf_delim, sizeof(lf_delim) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Malformed KEY containing spaces or control chars */
    const char bad_key_space[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0BAD KEY=1\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_key_space, sizeof(bad_key_space) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char bad_key_ctrl[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0KEY\x01=1\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_key_ctrl, sizeof(bad_key_ctrl) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Empty KEY ("=val") and missing '=' frame */
    const char empty_key[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0=orphan\0";
    ASSERT_EQ_INT(kira_uevent_parse(empty_key, sizeof(empty_key) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    const char no_eq_mid[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0MALFORMED_FRAME\0";
    ASSERT_EQ_INT(kira_uevent_parse(no_eq_mid, sizeof(no_eq_mid) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Unknown header action rejected even if ACTION=add follows */
    const char bad_hdr_act[] =
        "bogus@/devices/u\0ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0";
    ASSERT_EQ_INT(kira_uevent_parse(bad_hdr_act, sizeof(bad_hdr_act) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Control char in auxiliary property value rejected */
    const char ctrl_val[] =
        "ACTION=add\0SUBSYSTEM=usb\0DEVPATH=/devices/u\0DRIVER=usb\ninject\0";
    ASSERT_EQ_INT(kira_uevent_parse(ctrl_val, sizeof(ctrl_val) - 1U, &ev),
                  KIRA_UEVENT_ERR_FORMAT);

    /* Oversized message rejected with OVERFLOW */
    ASSERT_EQ_INT(kira_uevent_parse("ACTION=add", KIRA_UEVENT_MAX_MSG_LEN + 1U, &ev),
                  KIRA_UEVENT_ERR_OVERFLOW);

    return 0;
}

/* Test 11: RFC-W29-T2 DRM GPU wedge BDF extraction & security guards */
static int test_drm_wedge_bdf_extraction(void) {
    char bdf[16];

    /* 1. Valid kernel DRM wedge event with explicit PCI_SLOT_NAME */
    const char drm_wedge_slot_msg[] =
        "change@/devices/pci0000:00/0000:00:02.0/drm/card0\0"
        "ACTION=change\0SUBSYSTEM=drm\0"
        "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0\0"
        "DEVNAME=dri/card0\0PCI_SLOT_NAME=0000:00:02.0\0"
        "WEDGED=rebind\0SEQNUM=8001\0";
    kira_uevent_t ev_slot;
    ASSERT_EQ_INT(kira_uevent_parse(drm_wedge_slot_msg,
                                    sizeof(drm_wedge_slot_msg) - 1U, &ev_slot),
                  KIRA_UEVENT_OK);

    memset(bdf, 'X', sizeof(bdf));
    ASSERT_TRUE(kira_uevent_extract_drm_wedge_bdf(&ev_slot, 0U, 0x030000U, bdf));
    ASSERT_EQ_STR(bdf, "0000:00:02.0");

    /* 2. Valid kernel DRM wedge event falling back to devpath (behind PCIe bridge) */
    const char drm_wedge_path_msg[] =
        "change@/devices/pci0000:00/0000:00:01.0/0000:01:00.0/drm/card1\0"
        "ACTION=change\0SUBSYSTEM=drm\0"
        "DEVPATH=/devices/pci0000:00/0000:00:01.0/0000:01:00.0/drm/card1\0"
        "WEDGED=bus-reset\0SEQNUM=8002\0";
    kira_uevent_t ev_path;
    ASSERT_EQ_INT(kira_uevent_parse(drm_wedge_path_msg,
                                    sizeof(drm_wedge_path_msg) - 1U, &ev_path),
                  KIRA_UEVENT_OK);

    memset(bdf, 'X', sizeof(bdf));
    ASSERT_TRUE(kira_uevent_extract_drm_wedge_bdf(&ev_path, 0U, 0x030000U, bdf));
    ASSERT_EQ_STR(bdf, "0000:01:00.0");

    /* 3. NULL argument rejection */
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(NULL, 0U, 0x030000U, bdf));
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 0U, 0x030000U, NULL));

    /* 4. Forged userspace netlink sender (nl_pid != 0) rejected */
    memset(bdf, 'X', sizeof(bdf));
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 1U, 0x030000U, bdf));
    ASSERT_EQ_STR(bdf, "");
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 4242U, 0x030000U, bdf));

    /* 5. Non-DRM PCI class (NVMe 0x010802, network 0x020000, USB 0x0C0330) rejected */
    memset(bdf, 'X', sizeof(bdf));
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 0U, 0x010802U, bdf));
    ASSERT_EQ_STR(bdf, "");
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 0U, 0x020000U, bdf));
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_slot, 0U, 0x0C0330U, bdf));

    /* 6. Non-DRM subsystem rejected even with WEDGED= and 0x030000 */
    const char non_drm_msg[] =
        "ACTION=change\0SUBSYSTEM=block\0"
        "DEVPATH=/devices/pci0000:00/0000:00:02.0/nvme0\0"
        "PCI_SLOT_NAME=0000:00:02.0\0WEDGED=rebind\0";
    kira_uevent_t ev_non_drm;
    ASSERT_EQ_INT(kira_uevent_parse(non_drm_msg, sizeof(non_drm_msg) - 1U, &ev_non_drm),
                  KIRA_UEVENT_OK);
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_non_drm, 0U, 0x030000U, bdf));

    /* 7. Missing or empty WEDGED property rejected */
    const char no_wedge_msg[] =
        "ACTION=change\0SUBSYSTEM=drm\0"
        "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0\0"
        "HOTPLUG=1\0";
    kira_uevent_t ev_no_wedge;
    ASSERT_EQ_INT(kira_uevent_parse(no_wedge_msg, sizeof(no_wedge_msg) - 1U, &ev_no_wedge),
                  KIRA_UEVENT_OK);
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_no_wedge, 0U, 0x030000U, bdf));

    const char empty_wedge_msg[] =
        "ACTION=change\0SUBSYSTEM=drm\0"
        "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0\0"
        "WEDGED=\0";
    kira_uevent_t ev_empty_wedge;
    ASSERT_EQ_INT(kira_uevent_parse(empty_wedge_msg, sizeof(empty_wedge_msg) - 1U, &ev_empty_wedge),
                  KIRA_UEVENT_OK);
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_empty_wedge, 0U, 0x030000U, bdf));

    /* 8. Malformed PCI_SLOT_NAME containing non-[0-9a-fA-F:.] chars rejected */
    const char bad_bdf_msg[] =
        "ACTION=change\0SUBSYSTEM=drm\0"
        "DEVPATH=/devices/pci0000:00/0000:00:02.0/drm/card0\0"
        "PCI_SLOT_NAME=0000:00:02.0;pwn\0WEDGED=rebind\0";
    kira_uevent_t ev_bad_bdf;
    ASSERT_EQ_INT(kira_uevent_parse(bad_bdf_msg, sizeof(bad_bdf_msg) - 1U, &ev_bad_bdf),
                  KIRA_UEVENT_OK);
    ASSERT_TRUE(!kira_uevent_extract_drm_wedge_bdf(&ev_bad_bdf, 0U, 0x030000U, bdf));

    return 0;
}

int main(void) {
    printf("=== KiraOS v1.5.0 kobject_uevent Hotplug Parser Test Suite ===\n");

    RUN_TEST(test_parse_usb_add);
    RUN_TEST(test_all_actions_and_subsystems);
    RUN_TEST(test_parse_headerless_and_unterminated);
    RUN_TEST(test_parse_error_handling);
    RUN_TEST(test_truncation_safety);
    RUN_TEST(test_dispatcher_routing_and_filters);
    RUN_TEST(test_dispatcher_capacity);
    RUN_TEST(test_adversarial_hardening);
    RUN_TEST(test_usb4_dma_guard_policy);
    RUN_TEST(test_hardened_frame_parsing);
    RUN_TEST(test_drm_wedge_bdf_extraction);

    printf("=== Result: %d/%d tests passed ===\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
