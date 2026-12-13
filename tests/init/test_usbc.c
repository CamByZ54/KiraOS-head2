#define _POSIX_C_SOURCE 200809L

#include "kira_usbc.h"

#include <dirent.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define RUN_TEST(fn)                              \
    do {                                          \
        g_tests_run++;                            \
        if ((fn)() == 0) {                        \
            g_tests_passed++;                     \
            printf("  [PASS] %s\n", #fn);         \
        } else {                                  \
            printf("  [FAIL] %s\n", #fn);         \
        }                                         \
    } while (0)

/* -------------------------------------------------------------------------
 * Mock sysfs helpers for deterministic unit tests
 * ------------------------------------------------------------------------- */

static int make_dir_recursive(const char *path) {
    char tmp[512];
    size_t len;

    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) {
        return -1;
    }
    len = strlen(tmp);
    if (len > 1U && tmp[len - 1U] == '/') {
        tmp[len - 1U] = '\0';
    }
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
    return 0;
}

static int write_text_file(const char *dir, const char *relpath, const char *content) {
    char full[512];
    char parent[512];
    char *slash;
    FILE *fp;

    if (snprintf(full, sizeof(full), "%s/%s", dir, relpath) >= (int)sizeof(full)) {
        return -1;
    }
    snprintf(parent, sizeof(parent), "%s", full);
    slash = strrchr(parent, '/');
    if (slash != NULL) {
        *slash = '\0';
        (void)make_dir_recursive(parent);
    }

    fp = fopen(full, "w");
    if (fp == NULL) {
        return -1;
    }
    fputs(content, fp);
    fclose(fp);
    return 0;
}

static void remove_tree(const char *path) {
    DIR *dp = opendir(path);
    if (dp != NULL) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            char child[512];
            struct stat st;
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) {
                continue;
            }
            if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
                remove_tree(child);
            } else {
                (void)unlink(child);
            }
        }
        closedir(dp);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

/* -------------------------------------------------------------------------
 * Unit Tests
 * ------------------------------------------------------------------------- */

static int test_wattage_and_pd_tier_calculations(void) {
    /* 5V * 3A = 15W */
    TEST_ASSERT(kira_usbc_calc_wattage_w(5000U, 3000U) == 15U, "5V 3A -> 15W");
    TEST_ASSERT(kira_usbc_calc_wattage_mw(5000U, 3000U) == 15000U, "5V 3A -> 15000mW");
    TEST_ASSERT(kira_usbc_classify_power_tier(15U) == KIRA_USBC_PD_TIER_LEGACY, "15W -> legacy");

    /* 20V * 3.25A = 65W */
    TEST_ASSERT(kira_usbc_calc_wattage_w(20000U, 3250U) == 65U, "20V 3.25A -> 65W");
    TEST_ASSERT(kira_usbc_classify_power_tier(65U) == KIRA_USBC_PD_TIER_FAST, "65W -> fast");

    /* 20V * 5A = 100W (SPR max) */
    TEST_ASSERT(kira_usbc_calc_wattage_w(20000U, 5000U) == 100U, "20V 5A -> 100W");
    TEST_ASSERT(kira_usbc_classify_power_tier(100U) == KIRA_USBC_PD_TIER_HIGH, "100W -> high");

    /* 48V * 5A = 240W (USB-PD 3.1 EPR max) - verifies 64-bit intermediate math */
    TEST_ASSERT(kira_usbc_calc_wattage_w(48000U, 5000U) == 240U, "48V 5A -> 240W");
    TEST_ASSERT(kira_usbc_calc_wattage_mw(48000U, 5000U) == 240000U, "48V 5A -> 240000mW");
    TEST_ASSERT(kira_usbc_classify_power_tier(240U) == KIRA_USBC_PD_TIER_EPR, "240W -> epr");

    /* 9V * 2.22A = 19.98W */
    double w = kira_usbc_calc_watts(9000U, 2220U);
    TEST_ASSERT(w > 19.97 && w < 19.99, "9V 2.22A -> ~19.98W");
    TEST_ASSERT(kira_usbc_calc_wattage_w(0U, 0U) == 0U, "0V 0A -> 0W");
    TEST_ASSERT(kira_usbc_classify_power_tier(0U) == KIRA_USBC_PD_TIER_NONE, "0W -> none");

    return 0;
}

static int test_sysfs_attribute_parsers(void) {
    kira_usbc_pd_rev_t rev;

    /* Power roles (both bracketed Linux format and plain) */
    TEST_ASSERT(kira_usbc_parse_power_role("[source] sink") == KIRA_USBC_POWER_ROLE_SOURCE,
                "bracketed source");
    TEST_ASSERT(kira_usbc_parse_power_role("source [sink]") == KIRA_USBC_POWER_ROLE_SINK,
                "bracketed sink");
    TEST_ASSERT(kira_usbc_parse_power_role("source") == KIRA_USBC_POWER_ROLE_SOURCE,
                "plain source");
    TEST_ASSERT(kira_usbc_parse_power_role("sink\n") == KIRA_USBC_POWER_ROLE_SINK,
                "plain sink");
    TEST_ASSERT(kira_usbc_parse_power_role("invalid") == KIRA_USBC_POWER_ROLE_UNKNOWN,
                "invalid power role");

    /* Data roles */
    TEST_ASSERT(kira_usbc_parse_data_role("[host] device") == KIRA_USBC_DATA_ROLE_HOST,
                "bracketed host");
    TEST_ASSERT(kira_usbc_parse_data_role("host [device]") == KIRA_USBC_DATA_ROLE_DEVICE,
                "bracketed device");
    TEST_ASSERT(kira_usbc_parse_data_role("host") == KIRA_USBC_DATA_ROLE_HOST,
                "plain host");
    TEST_ASSERT(kira_usbc_parse_data_role("device") == KIRA_USBC_DATA_ROLE_DEVICE,
                "plain device");

    /* USB-PD revision */
    TEST_ASSERT(kira_usbc_parse_pd_revision("3.1", &rev) == 0, "parse 3.1");
    TEST_ASSERT(rev.valid && rev.major == 3U && rev.minor == 1U, "3.1 major/minor");
    TEST_ASSERT(strcmp(rev.raw, "3.1") == 0, "3.1 raw string");

    TEST_ASSERT(kira_usbc_parse_pd_revision("2.0\n", &rev) == 0, "parse 2.0");
    TEST_ASSERT(rev.valid && rev.major == 2U && rev.minor == 0U, "2.0 major/minor");

    TEST_ASSERT(kira_usbc_parse_pd_revision("badrev", &rev) != 0, "reject bad PD rev");
    TEST_ASSERT(!rev.valid, "invalid rev flag false");

    /* DP pin assignments */
    TEST_ASSERT(kira_usbc_parse_dp_pin_assignment("C [D] E") == KIRA_USBC_DP_PIN_D,
                "bracketed pin D");
    TEST_ASSERT(kira_usbc_parse_dp_pin_assignment("[C] D") == KIRA_USBC_DP_PIN_C,
                "bracketed pin C");
    TEST_ASSERT(kira_usbc_parse_dp_pin_assignment("E") == KIRA_USBC_DP_PIN_E,
                "plain pin E");

    return 0;
}

static int test_scan_multi_port_mock_sysfs(void) {
    char root_tpl[] = "/tmp/kira_usbc_test_XXXXXX";
    char *root = mkdtemp(root_tpl);
    kira_usbc_snapshot_t snap;
    char summary[256];

    TEST_ASSERT(root != NULL, "mkdtemp mock sysfs root");

    /* port0: 100W PD 3.0 sink + partner + active DP Alt-Mode Pin D (2-lane + USB3) */
    TEST_ASSERT(write_text_file(root, "port0/power_role", "source [sink]\n") == 0, "p0 power_role");
    TEST_ASSERT(write_text_file(root, "port0/data_role", "[host] device\n") == 0, "p0 data_role");
    TEST_ASSERT(write_text_file(root, "port0/orientation", "normal\n") == 0, "p0 orient");
    TEST_ASSERT(write_text_file(root, "port0/power_operation_mode", "usb_power_delivery\n") == 0, "p0 op_mode");
    TEST_ASSERT(write_text_file(root, "port0/usb_power_delivery_revision", "3.0\n") == 0, "p0 pd_rev");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/supports_usb_power_delivery", "yes\n") == 0, "p0 partner pd");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/usb_power_delivery_revision", "3.0\n") == 0, "p0 partner rev");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/voltage_mv", "20000\n") == 0, "p0 voltage_mv");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/current_ma", "5000\n") == 0, "p0 current_ma");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/identity/id_header", "0x6c0018d1\n") == 0, "p0 vid");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/identity/product", "0x50400001\n") == 0, "p0 pid");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/svid", "ff01\n") == 0, "p0 dp svid");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/active", "yes\n") == 0, "p0 dp active");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/mode", "1\n") == 0, "p0 dp mode");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/vdo", "0x001c0046\n") == 0, "p0 dp vdo");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/displayport/pin_assignment", "C [D] E\n") == 0, "p0 dp pin");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/displayport/hpd", "1\n") == 0, "p0 dp hpd");

    /* port2: 240W PD 3.1 EPR source using Linux power_supply uV/uA layout, no partner */
    TEST_ASSERT(write_text_file(root, "port2/power_role", "[source] sink\n") == 0, "p2 power_role");
    TEST_ASSERT(write_text_file(root, "port2/data_role", "host [device]\n") == 0, "p2 data_role");
    TEST_ASSERT(write_text_file(root, "port2/orientation", "reverse\n") == 0, "p2 orient");
    TEST_ASSERT(write_text_file(root, "port2/usb_power_delivery_revision", "3.1\n") == 0, "p2 pd_rev");
    TEST_ASSERT(write_text_file(root, "port2/power_supply/ucsi-source-psy-0/voltage_now", "48000000\n") == 0, "p2 uV");
    TEST_ASSERT(write_text_file(root, "port2/power_supply/ucsi-source-psy-0/current_now", "5000000\n") == 0, "p2 uA");

    /* port1: empty idle port (verifies numeric sort order: port0, port1, port2) */
    TEST_ASSERT(write_text_file(root, "port1/power_role", "sink\n") == 0, "p1 power_role");
    TEST_ASSERT(write_text_file(root, "port1/data_role", "device\n") == 0, "p1 data_role");
    TEST_ASSERT(write_text_file(root, "port1/usb_power_delivery_revision", "2.0\n") == 0, "p1 pd_rev");

    /* Sibling symlink-style non-port entries should be ignored as top-level ports */
    TEST_ASSERT(write_text_file(root, "port1-partner/supports_usb_power_delivery", "no\n") == 0, "p1 sibling partner");

    TEST_ASSERT(kira_usbc_scan_ports(root, &snap) == 0, "scan_ports succeeds");
    TEST_ASSERT(snap.count == 3U, "discovered exactly 3 ports");
    TEST_ASSERT(snap.ports[0].port_index == 0U &&
                snap.ports[1].port_index == 1U &&
                snap.ports[2].port_index == 2U,
                "ports sorted deterministically by numeric index");

    /* Verify port0 */
    const kira_usbc_port_t *p0 = &snap.ports[0];
    TEST_ASSERT(p0->power_role == KIRA_USBC_POWER_ROLE_SINK, "p0 sink");
    TEST_ASSERT(p0->data_role == KIRA_USBC_DATA_ROLE_HOST, "p0 host");
    TEST_ASSERT(p0->orientation == KIRA_USBC_ORIENTATION_NORMAL, "p0 normal");
    TEST_ASSERT(p0->op_mode == KIRA_USBC_OP_MODE_USB_PD, "p0 usb_pd");
    TEST_ASSERT(p0->pd_revision.valid && p0->pd_revision.major == 3U && p0->pd_revision.minor == 0U, "p0 PD 3.0");
    TEST_ASSERT(p0->partner.present && p0->partner.supports_pd, "p0 partner present + PD");
    TEST_ASSERT(p0->partner.vendor_id == 0x18D1U, "p0 partner VID 0x18D1");
    TEST_ASSERT(p0->partner.product_id == 0x5040U, "p0 partner PID 0x5040");
    TEST_ASSERT(p0->power.valid && p0->power.voltage_mv == 20000U && p0->power.current_ma == 5000U, "p0 20V/5A");
    TEST_ASSERT(p0->power.power_w == 100U && p0->power.tier == KIRA_USBC_PD_TIER_HIGH, "p0 100W HIGH");
    TEST_ASSERT(p0->dp_altmode.present && p0->dp_altmode.active && p0->dp_altmode.hpd_high, "p0 DP active + HPD");
    TEST_ASSERT(p0->dp_altmode.pin_assignment == KIRA_USBC_DP_PIN_D, "p0 DP pin D");
    TEST_ASSERT(p0->dp_altmode.dp_lanes == 2U && p0->dp_altmode.usb3_concurrent, "p0 2-lane + USB3");

    /* Verify port1 (sibling partner detected!) */
    const kira_usbc_port_t *p1 = &snap.ports[1];
    TEST_ASSERT(p1->partner.present && !p1->partner.supports_pd, "p1 sibling partner detected, no PD");

    /* Verify port2 (power_supply uV/uA -> 240W EPR) */
    const kira_usbc_port_t *p2 = &snap.ports[2];
    TEST_ASSERT(p2->power_role == KIRA_USBC_POWER_ROLE_SOURCE, "p2 source");
    TEST_ASSERT(p2->data_role == KIRA_USBC_DATA_ROLE_DEVICE, "p2 device");
    TEST_ASSERT(p2->pd_revision.major == 3U && p2->pd_revision.minor == 1U, "p2 PD 3.1");
    TEST_ASSERT(!p2->partner.present, "p2 no partner");
    TEST_ASSERT(p2->power.valid && p2->power.power_w == 240U && p2->power.tier == KIRA_USBC_PD_TIER_EPR, "p2 240W EPR");

    /* Verify summary formatting */
    TEST_ASSERT(kira_usbc_format_port_summary(p0, summary, sizeof(summary)) > 0, "format summary");
    TEST_ASSERT(strstr(summary, "port0:") != NULL && strstr(summary, "100W") != NULL &&
                strstr(summary, "dp=active(pin=D,2lanes,hpd=1)") != NULL,
                "summary contains expected fields");

    remove_tree(root);
    return 0;
}

static int test_monitor_hotplug_and_dp_events(void) {
    char root_tpl[] = "/tmp/kira_usbc_mon_XXXXXX";
    char *root = mkdtemp(root_tpl);
    kira_usbc_monitor_t mon;
    kira_usbc_snapshot_t snap;
    kira_usbc_event_t events[KIRA_USBC_MAX_EVENTS];
    size_t ev_count = 0U;

    TEST_ASSERT(root != NULL, "mkdtemp monitor root");

    /* Initial state: port0 unplugged */
    TEST_ASSERT(write_text_file(root, "port0/power_role", "source [sink]\n") == 0, "init power_role");
    TEST_ASSERT(write_text_file(root, "port0/data_role", "host [device]\n") == 0, "init data_role");
    TEST_ASSERT(write_text_file(root, "port0/usb_power_delivery_revision", "3.0\n") == 0, "init pd_rev");

    TEST_ASSERT(kira_usbc_monitor_init(&mon, root) == 0, "monitor init");
    TEST_ASSERT(kira_usbc_monitor_poll(&mon, &snap, events, KIRA_USBC_MAX_EVENTS, &ev_count) == 0,
                "first poll");
    TEST_ASSERT(ev_count == 0U, "no events on baseline poll");
    TEST_ASSERT(mon.poll_count == 1U, "poll_count == 1");

    /* Plug in a 65W PD dock with 4-lane DP Alt-Mode (Pin C) + role swap to host */
    TEST_ASSERT(write_text_file(root, "port0/data_role", "[host] device\n") == 0, "swap to host");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/supports_usb_power_delivery", "yes\n") == 0, "partner connect");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/voltage_mv", "20000\n") == 0, "65W V");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/current_ma", "3250\n") == 0, "65W I");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/svid", "ff01\n") == 0, "dp svid");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/active", "yes\n") == 0, "dp active");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/displayport/pin_assignment", "[C] D\n") == 0, "dp pin C");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/displayport/hpd", "1\n") == 0, "dp hpd high");

    TEST_ASSERT(kira_usbc_monitor_poll(&mon, &snap, events, KIRA_USBC_MAX_EVENTS, &ev_count) == 0,
                "second poll after dock connect");
    TEST_ASSERT(snap.ports[0].power.power_w == 65U, "65W negotiated");
    TEST_ASSERT(snap.ports[0].dp_altmode.dp_lanes == 4U && !snap.ports[0].dp_altmode.usb3_concurrent,
                "Pin C -> 4-lane DP, no USB3");

    bool saw_connect = false;
    bool saw_data    = false;
    bool saw_power   = false;
    bool saw_dp_in   = false;
    bool saw_hpd     = false;
    for (size_t i = 0U; i < ev_count; i++) {
        if (events[i].type == KIRA_USBC_EVENT_PARTNER_CONNECTED)  saw_connect = true;
        if (events[i].type == KIRA_USBC_EVENT_DATA_ROLE_CHANGED)  saw_data    = true;
        if (events[i].type == KIRA_USBC_EVENT_POWER_CHANGED)      saw_power   = true;
        if (events[i].type == KIRA_USBC_EVENT_DP_ALTMODE_ENTERED) saw_dp_in   = true;
        if (events[i].type == KIRA_USBC_EVENT_DP_HPD_CHANGED)     saw_hpd     = true;
    }
    TEST_ASSERT(saw_connect && saw_data && saw_power && saw_dp_in && saw_hpd,
                "all expected hotplug, role, power, DP, and HPD events emitted");

    /* Unplug partner -> verify disconnect & DP exit events */
    char partner_path[512];
    snprintf(partner_path, sizeof(partner_path), "%s/port0/port0-partner", root);
    remove_tree(partner_path);

    TEST_ASSERT(kira_usbc_monitor_poll(&mon, &snap, events, KIRA_USBC_MAX_EVENTS, &ev_count) == 0,
                "third poll after unplug");
    bool saw_disconnect = false;
    bool saw_dp_out     = false;
    for (size_t i = 0U; i < ev_count; i++) {
        if (events[i].type == KIRA_USBC_EVENT_PARTNER_DISCONNECTED) saw_disconnect = true;
        if (events[i].type == KIRA_USBC_EVENT_DP_ALTMODE_EXITED)    saw_dp_out     = true;
    }
    TEST_ASSERT(saw_disconnect && saw_dp_out, "disconnect and DP exit events emitted");

    remove_tree(root);
    return 0;
}

static int test_error_handling_and_null_guards(void) {
    kira_usbc_snapshot_t snap;
    kira_usbc_port_t port;
    kira_usbc_monitor_t mon;

    TEST_ASSERT(kira_usbc_scan_ports(NULL, NULL) != 0, "NULL snapshot rejected");
    TEST_ASSERT(kira_usbc_scan_ports("/nonexistent/kiraos/typec/path", &snap) != 0,
                "nonexistent sysfs root returns error");
    TEST_ASSERT(kira_usbc_scan_port("/nonexistent/kiraos/typec/path", 0U, &port) != 0,
                "nonexistent port returns error");
    TEST_ASSERT(kira_usbc_monitor_init(NULL, NULL) != 0, "NULL monitor rejected");
    TEST_ASSERT(kira_usbc_monitor_poll(NULL, &snap, NULL, 0U, NULL) != 0, "NULL monitor poll rejected");
    TEST_ASSERT(kira_usbc_monitor_init(&mon, "/nonexistent/kiraos/typec/path") == 0, "init with path ok");
    TEST_ASSERT(kira_usbc_monitor_poll(&mon, &snap, NULL, 0U, NULL) != 0, "poll nonexistent fails");
    TEST_ASSERT(kira_usbc_format_port_summary(NULL, NULL, 0U) != 0, "NULL summary rejected");

    return 0;
}

static int test_rfc_w19_hardening(void) {
    /* 1. Wattage saturation at UINT32_MAX */
    TEST_ASSERT(kira_usbc_calc_wattage_mw(UINT32_MAX, UINT32_MAX) == UINT32_MAX,
                "calc_wattage_mw saturates at UINT32_MAX");
    TEST_ASSERT(kira_usbc_calc_wattage_w(UINT32_MAX, UINT32_MAX) == UINT32_MAX,
                "calc_wattage_w saturates at UINT32_MAX");
    TEST_ASSERT(kira_usbc_calc_wattage_mw(1000000U, 5000000U) == UINT32_MAX,
                "5e12 uW / 1000 saturates mw at UINT32_MAX");
    TEST_ASSERT(kira_usbc_calc_wattage_w(100000000U, 50000000U) == UINT32_MAX,
                "5e15 uW / 1e6 saturates w at UINT32_MAX");

    /* 2. Mock sysfs hardening: O_NOFOLLOW, S_ISREG, negative u32, hex trailing garbage */
    char root_tpl[] = "/tmp/kira_usbc_hard_XXXXXX";
    char *root = mkdtemp(root_tpl);
    char target_path[512];
    char link_path[512];
    char dir_attr_path[512];
    kira_usbc_port_t port;

    TEST_ASSERT(root != NULL, "mkdtemp hardening root");
    TEST_ASSERT(write_text_file(root, "secret_target", "source\n") == 0, "write symlink target");
    TEST_ASSERT(write_text_file(root, "port0/orientation", "normal\n") == 0, "write regular attr");

    /* Symlink attribute must be rejected by O_NOFOLLOW */
    snprintf(target_path, sizeof(target_path), "%s/secret_target", root);
    snprintf(link_path, sizeof(link_path), "%s/port0/power_role", root);
    TEST_ASSERT(symlink(target_path, link_path) == 0, "create symlink for power_role");

    /* Directory masquerading as sysfs attribute must be rejected by S_ISREG */
    snprintf(dir_attr_path, sizeof(dir_attr_path), "%s/port0/data_role", root);
    TEST_ASSERT(mkdir(dir_attr_path, 0755) == 0, "create dir for data_role");

    /* Negative u32 strings must be rejected */
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/voltage_mv", "-20000\n") == 0, "neg voltage");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/current_ma", "5000\n") == 0, "pos current");

    /* Trailing garbage and negative values in hex attributes must be rejected */
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/identity/id_header", "0x6c0018d1xyz\n") == 0,
                "hex trailing garbage id_header");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/identity/product", "0x50400001 extra\n") == 0,
                "hex trailing token product");
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/port0-partner.0/svid", "ff01junk\n") == 0,
                "hex trailing garbage svid");

    TEST_ASSERT(kira_usbc_scan_port(root, 0U, &port) == 0, "scan_port succeeds on hardened fixture");
    TEST_ASSERT(port.orientation == KIRA_USBC_ORIENTATION_NORMAL, "regular file still read");
    TEST_ASSERT(port.power_role == KIRA_USBC_POWER_ROLE_UNKNOWN, "symlink power_role rejected");
    TEST_ASSERT(port.data_role == KIRA_USBC_DATA_ROLE_UNKNOWN, "directory data_role rejected");
    TEST_ASSERT(!port.power.valid, "negative voltage_mv rejected");
    TEST_ASSERT(port.partner.vendor_id == 0U, "trailing garbage in id_header rejected");
    TEST_ASSERT(port.partner.product_id == 0U, "trailing token in product rejected");
    TEST_ASSERT(!port.dp_altmode.present, "trailing garbage in svid rejected");

    /* Also verify negative hex string is rejected */
    TEST_ASSERT(write_text_file(root, "port0/port0-partner/identity/id_header", "-1\n") == 0,
                "negative hex id_header");
    TEST_ASSERT(kira_usbc_scan_port(root, 0U, &port) == 0, "rescan port0");
    TEST_ASSERT(port.partner.vendor_id == 0U, "negative hex id_header rejected");

    remove_tree(root);
    return 0;
}

int main(void) {
    printf("=== KiraOS USB-C PD & DP Alt-Mode Monitor Tests ===\n");
    RUN_TEST(test_wattage_and_pd_tier_calculations);
    RUN_TEST(test_sysfs_attribute_parsers);
    RUN_TEST(test_scan_multi_port_mock_sysfs);
    RUN_TEST(test_monitor_hotplug_and_dp_events);
    RUN_TEST(test_error_handling_and_null_guards);
    RUN_TEST(test_rfc_w19_hardening);

    printf("Results: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
