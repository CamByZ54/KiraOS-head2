#define _POSIX_C_SOURCE 200809L

#include "kira_bt.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void ensure_dir(const char *path) {
    char tmp[512];
    size_t len = strlen(path);
    assert(len < sizeof(tmp));
    memcpy(tmp, path, len + 1);

    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                perror("mkdir");
                assert(0);
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        perror("mkdir");
        assert(0);
    }
}

static void write_file_str(const char *dir, const char *filename, const char *content) {
    ensure_dir(dir);
    char path[768];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, filename);
    assert(n > 0 && (size_t)n < sizeof(path));
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

static void rm_tree(const char *path) {
    char cmd[768];
    int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    assert(n > 0 && (size_t)n < sizeof(cmd));
    int rc = system(cmd);
    (void)rc;
}

static void test_live_host_probe(void) {
    kira_bt_snapshot_t snap;
    int rc = kira_bt_probe(&snap);
    assert(rc == 0);
    assert(strcmp(snap.sysfs_root, "/sys") == 0);

    char status[160];
    int len = kira_bt_format_status(&snap, status, sizeof(status));
    assert(len > 0);
    assert(strstr(status, "Bluetooth:") != NULL);

    printf("  [live] controllers=%zu active=%zu rfkill=%zu fallback=%d state=%s\n",
           snap.controller_count,
           snap.active_count,
           snap.rfkill_count,
           snap.fallback_mode ? 1 : 0,
           kira_bt_state_name(snap.state));
    printf("  [live] Control Center: %s\n", status);
}

static void test_vm_fallback_missing_sysfs(void) {
    kira_bt_snapshot_t snap;
    int rc = kira_bt_probe_from("/tmp/kira_bt_nonexistent_sysfs_root_99999", &snap);
    assert(rc == 0);
    assert(!snap.bluetooth_sysfs_present);
    assert(!snap.rfkill_sysfs_present);
    assert(snap.fallback_mode);
    assert(snap.controller_count == 0);
    assert(snap.active_count == 0);
    assert(snap.rfkill_count == 0);
    assert(snap.primary_index == -1);
    assert(kira_bt_primary(&snap) == NULL);
    assert(snap.state == KIRA_BT_STATE_UNAVAILABLE);

    char status[128];
    int len = kira_bt_format_status(&snap, status, sizeof(status));
    assert(len > 0);
    assert(strcmp(status, "Bluetooth: Unavailable (No Adapter)") == 0);
    printf("  [fallback] Control Center: %s\n", status);
}

static void test_synthetic_single_ready_controller_and_link_filtering(void) {
    char root[256];
    snprintf(root, sizeof(root), "/tmp/kira_bt_test_ready_%ld", (long)getpid());
    rm_tree(root);

    char dir[512];
    /* Valid controller hci0 */
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci0", root);
    write_file_str(dir, "address", "aa:bb:cc:11:22:33\n");
    write_file_str(dir, "name", "Intel AX211 Bluetooth\n");
    write_file_str(dir, "type", "BR/EDR\n");
    write_file_str(dir, "bus", "USB\n");

    /* Active ACL connection link node hci0:11 (must be ignored as a controller) */
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci0:11", root);
    write_file_str(dir, "type", "ACL\n");

    /* Matching unblocked Bluetooth rfkill0 */
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill0", root);
    write_file_str(dir, "type", "bluetooth\n");
    write_file_str(dir, "name", "hci0\n");
    write_file_str(dir, "soft", "0\n");
    write_file_str(dir, "hard", "0\n");

    /* Unrelated Wi-Fi rfkill1 (blocked, must NOT affect Bluetooth) */
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill1", root);
    write_file_str(dir, "type", "wlan\n");
    write_file_str(dir, "name", "phy0\n");
    write_file_str(dir, "soft", "1\n");
    write_file_str(dir, "hard", "1\n");

    kira_bt_snapshot_t snap;
    int rc = kira_bt_probe_from(root, &snap);
    rm_tree(root);

    assert(rc == 0);
    assert(snap.bluetooth_sysfs_present);
    assert(snap.rfkill_sysfs_present);
    assert(!snap.fallback_mode);
    assert(snap.controller_count == 1);
    assert(snap.active_count == 1);
    assert(snap.rfkill_count == 1);
    assert(!snap.any_soft_blocked);
    assert(!snap.any_hard_blocked);
    assert(snap.state == KIRA_BT_STATE_READY);

    const kira_bt_controller_t *primary = kira_bt_primary(&snap);
    assert(primary != NULL);
    assert(primary->index == 0);
    assert(strcmp(primary->hci_name, "hci0") == 0);
    assert(strcmp(primary->name, "Intel AX211 Bluetooth") == 0);
    assert(strcmp(primary->address, "AA:BB:CC:11:22:33") == 0);
    assert(strcmp(primary->type, "BR/EDR") == 0);
    assert(strcmp(primary->bus, "USB") == 0);
    assert(primary->has_address);
    assert(primary->rfkill_matched);
    assert(!primary->soft_blocked);
    assert(!primary->hard_blocked);
    assert(primary->powered);

    char status[160];
    int len = kira_bt_format_status(&snap, status, sizeof(status));
    assert(len > 0);
    assert(strcmp(status, "Bluetooth: Ready (Intel AX211 Bluetooth, AA:BB:CC:11:22:33)") == 0);
    printf("  [ready] Control Center: %s\n", status);
}

static void test_synthetic_soft_and_hard_blocked(void) {
    char root[256];
    snprintf(root, sizeof(root), "/tmp/kira_bt_test_blocked_%ld", (long)getpid());
    rm_tree(root);

    char dir[512];
    /* Controller hci0 with device/product fallback name */
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci0", root);
    write_file_str(dir, "address", "10:20:30:40:50:60\n");
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci0/device", root);
    write_file_str(dir, "product", "Qualcomm FastConnect 7800\n");

    /* Soft-blocked rfkill0 */
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill0", root);
    write_file_str(dir, "type", "bluetooth\n");
    write_file_str(dir, "name", "hci0\n");
    write_file_str(dir, "soft", "1\n");
    write_file_str(dir, "hard", "0\n");

    kira_bt_snapshot_t snap;
    assert(kira_bt_probe_from(root, &snap) == 0);
    assert(snap.controller_count == 1);
    assert(snap.active_count == 0);
    assert(snap.any_soft_blocked);
    assert(!snap.any_hard_blocked);
    assert(snap.state == KIRA_BT_STATE_SOFT_BLOCKED);
    assert(strcmp(snap.controllers[0].name, "Qualcomm FastConnect 7800") == 0);
    assert(snap.controllers[0].soft_blocked);
    assert(!snap.controllers[0].hard_blocked);
    assert(!snap.controllers[0].powered);

    char status[160];
    assert(kira_bt_format_status(&snap, status, sizeof(status)) > 0);
    assert(strstr(status, "Soft-Blocked") != NULL);
    assert(strstr(status, "hci0") != NULL);
    printf("  [soft-blocked] Control Center: %s\n", status);

    /* Now flip platform hardware switch to hard-blocked using legacy state=2 */
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill2", root);
    write_file_str(dir, "type", "bluetooth\n");
    write_file_str(dir, "name", "tpacpi_bluetooth_sw\n");
    write_file_str(dir, "state", "2\n");

    assert(kira_bt_probe_from(root, &snap) == 0);
    rm_tree(root);

    assert(snap.controller_count == 1);
    assert(snap.rfkill_count == 2);
    assert(snap.any_soft_blocked);
    assert(snap.any_hard_blocked);
    assert(snap.controllers[0].hard_blocked);
    assert(snap.state == KIRA_BT_STATE_HARD_BLOCKED);

    assert(kira_bt_format_status(&snap, status, sizeof(status)) > 0);
    assert(strstr(status, "Hard-Blocked") != NULL);
    printf("  [hard-blocked] Control Center: %s\n", status);
}

static void test_synthetic_multi_controller_primary_selection(void) {
    char root[256];
    snprintf(root, sizeof(root), "/tmp/kira_bt_test_multi_%ld", (long)getpid());
    rm_tree(root);

    char dir[512];
    /* hci0: soft-blocked */
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci0", root);
    write_file_str(dir, "address", "00:11:22:33:44:55\n");
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill0", root);
    write_file_str(dir, "type", "bluetooth\n");
    write_file_str(dir, "name", "hci0\n");
    write_file_str(dir, "soft", "1\n");
    write_file_str(dir, "hard", "0\n");

    /* hci1: active / unblocked */
    snprintf(dir, sizeof(dir), "%s/class/bluetooth/hci1", root);
    write_file_str(dir, "address", "de:ad:be:ef:00:01\n");
    write_file_str(dir, "name", "USB BT 5.4 Dongle\n");
    snprintf(dir, sizeof(dir), "%s/class/rfkill/rfkill1", root);
    write_file_str(dir, "type", "bluetooth\n");
    write_file_str(dir, "name", "hci1\n");
    write_file_str(dir, "soft", "0\n");
    write_file_str(dir, "hard", "0\n");

    kira_bt_snapshot_t snap;
    assert(kira_bt_probe_from(root, &snap) == 0);
    rm_tree(root);

    assert(snap.controller_count == 2);
    assert(snap.active_count == 1);
    assert(snap.state == KIRA_BT_STATE_READY);
    assert(snap.controllers[0].index == 0);
    assert(snap.controllers[1].index == 1);

    /* Primary should automatically select the active controller (hci1) */
    const kira_bt_controller_t *primary = kira_bt_primary(&snap);
    assert(primary != NULL);
    assert(strcmp(primary->hci_name, "hci1") == 0);
    assert(strcmp(primary->address, "DE:AD:BE:EF:00:01") == 0);
    assert(primary->powered);

    char status[160];
    assert(kira_bt_format_status(&snap, status, sizeof(status)) > 0);
    assert(strstr(status, "1/2 active") != NULL);
    assert(strstr(status, "hci1 DE:AD:BE:EF:00:01") != NULL);
    printf("  [multi] Control Center: %s\n", status);
}

static void test_edge_cases_and_null_guards(void) {
    assert(kira_bt_probe(NULL) == -1);
    assert(kira_bt_probe_from("/sys", NULL) == -1);
    assert(kira_bt_primary(NULL) == NULL);

    kira_bt_snapshot_t snap;
    assert(kira_bt_probe_from(NULL, &snap) == 0);
    assert(strcmp(snap.sysfs_root, "/sys") == 0);

    char small[12];
    assert(kira_bt_format_status(NULL, small, sizeof(small)) == -1);
    assert(kira_bt_format_status(&snap, NULL, sizeof(small)) == -1);
    assert(kira_bt_format_status(&snap, small, 0) == -1);

    int truncated_len = kira_bt_format_status(&snap, small, sizeof(small));
    assert(truncated_len == (int)(sizeof(small) - 1));
    assert(small[sizeof(small) - 1] == '\0');

    assert(strcmp(kira_bt_state_name(KIRA_BT_STATE_UNAVAILABLE), "Unavailable") == 0);
    assert(strcmp(kira_bt_state_name(KIRA_BT_STATE_READY), "Ready") == 0);
    assert(strcmp(kira_bt_state_name(KIRA_BT_STATE_SOFT_BLOCKED), "Soft-Blocked") == 0);
    assert(strcmp(kira_bt_state_name(KIRA_BT_STATE_HARD_BLOCKED), "Hard-Blocked") == 0);
}

int main(void) {
    printf("Running KiraOS v0.6.0 Bluetooth / BlueZ & RFKill Scanner tests...\n");
    test_live_host_probe();
    test_vm_fallback_missing_sysfs();
    test_synthetic_single_ready_controller_and_link_filtering();
    test_synthetic_soft_and_hard_blocked();
    test_synthetic_multi_controller_primary_selection();
    test_edge_cases_and_null_guards();
    printf("ALL KIRA_BT TESTS PASSED.\n");
    return 0;
}
