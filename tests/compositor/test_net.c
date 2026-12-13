#include "kira_net.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void test_live_host_telemetry(void) {
    kira_net_snapshot_t snap;
    int rc = kira_net_collect(&snap);
    assert(rc == 0);
    assert(snap.count >= 1);

    bool found_lo = false;
    for (size_t i = 0; i < snap.count; i++) {
        const kira_net_iface_t *iface = &snap.ifaces[i];
        assert(iface->name[0] != '\0');
        assert(iface->operstate[0] != '\0');
        if (strcmp(iface->name, "lo") == 0) {
            found_lo = true;
            assert(iface->is_loopback);
            assert(!iface->is_wifi);
            assert(iface->kind == KIRA_NET_KIND_LOOPBACK);
        }
        printf("  [live] %-8s kind=%-5s state=%-7s up=%d lo=%d wifi=%d "
               "rx=%" PRIu64 " tx=%" PRIu64 "\n",
               iface->name,
               kira_net_kind_name(iface->kind),
               iface->operstate,
               iface->is_up ? 1 : 0,
               iface->is_loopback ? 1 : 0,
               iface->is_wifi ? 1 : 0,
               iface->rx_bytes,
               iface->tx_bytes);
    }
    assert(found_lo);

    const kira_net_iface_t *primary = kira_net_primary(&snap);
    assert(primary != NULL);

    char summary[160];
    int len = kira_net_format_summary(&snap, summary, sizeof(summary));
    assert(len > 0);
    assert(strstr(summary, primary->name) != NULL);
    printf("  [live] Control Center summary: %s\n", summary);
}

static void test_synthetic_multi_iface_and_wifi(void) {
    const char *dev_path = "/tmp/kira_net_test_dev.txt";
    const char *wifi_path = "/tmp/kira_net_test_wireless.txt";

    FILE *fp = fopen(dev_path, "w");
    assert(fp != NULL);
    fputs("Inter-|   Receive                                                |  Transmit\n", fp);
    fputs(" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n", fp);
    fputs("    lo:    4096      40    0    0    0     0          0         0     4096      40    0    0    0     0       0          0\n", fp);
    fputs("  eth0: 1048576     900    1    0    0     0          0         0   524288     450    0    0    0     0       0          0\n", fp);
    fputs(" wlan0: 5242880    4200    0    2    0     0          0         0  2097152    1800    0    0    0     0       0          0\n", fp);
    fclose(fp);

    fp = fopen(wifi_path, "w");
    assert(fp != NULL);
    fputs("Inter-| sta-|   Quality        |   Discarded packets               | Missed | WE\n", fp);
    fputs(" face | tus | link level noise |  nwid  crypt   frag  retry   misc | beacon | 22\n", fp);
    fputs(" wlan0: 0000   62.  -48.  -95.        0      0      0      0      0        0\n", fp);
    fclose(fp);

    kira_net_snapshot_t snap;
    int rc = kira_net_collect_from(dev_path, NULL, wifi_path, &snap);
    remove(dev_path);
    remove(wifi_path);

    assert(rc == 0);
    assert(snap.count == 3);
    assert(snap.non_loopback_count == 2);
    assert(snap.wifi_count == 1);
    assert(snap.ext_rx_bytes == 1048576u + 5242880u);
    assert(snap.ext_tx_bytes == 524288u + 2097152u);
    assert(snap.total_rx_bytes == 4096u + 1048576u + 5242880u);

    assert(strcmp(snap.ifaces[0].name, "lo") == 0);
    assert(snap.ifaces[0].is_loopback);
    assert(snap.ifaces[1].kind == KIRA_NET_KIND_ETHERNET);
    assert(!snap.ifaces[1].is_loopback);
    assert(snap.ifaces[2].is_wifi);
    assert(snap.ifaces[2].wifi_has_signal);
    assert(snap.ifaces[2].wifi_link_quality == 62);
    assert(snap.ifaces[2].wifi_signal_dbm == -48);
    assert(snap.ifaces[2].wifi_noise_dbm == -95);

    /* Simulate wlan0 active UP to verify Wi-Fi Control Center formatting. */
    snap.ifaces[2].is_up = true;
    snap.primary_index = 2;
    char summary[160];
    int len = kira_net_format_summary(&snap, summary, sizeof(summary));
    assert(len > 0);
    assert(strstr(summary, "Wi-Fi wlan0 UP (-48 dBm)") != NULL);
    assert(strstr(summary, "RX 5.0 MB TX 2.0 MB") != NULL);
    printf("  [wifi] Control Center summary: %s\n", summary);
}

static void test_formatting_and_edge_cases(void) {
    char buf[32];
    assert(kira_net_format_bytes(0, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "0 B") == 0);

    assert(kira_net_format_bytes(1536, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "1.5 KB") == 0);

    assert(kira_net_format_bytes(1048576ULL * 2ULL, buf, sizeof(buf)) > 0);
    assert(strcmp(buf, "2.0 MB") == 0);

    assert(kira_net_collect(NULL) == -1);
    assert(kira_net_collect_from("/nonexistent/proc/net/dev", NULL, NULL, NULL) == -1);

    kira_net_snapshot_t empty;
    memset(&empty, 0, sizeof(empty));
    empty.primary_index = -1;
    assert(kira_net_primary(&empty) == NULL);
    assert(kira_net_format_summary(&empty, buf, sizeof(buf)) > 0);
    assert(strstr(buf, "OFFLINE") != NULL);
}

int main(void) {
    printf("Running KiraOS v0.5.0 Network & Wi-Fi Telemetry tests...\n");
    test_live_host_telemetry();
    test_synthetic_multi_iface_and_wifi();
    test_formatting_and_edge_cases();
    printf("ALL KIRA_NET TESTS PASSED.\n");
    return 0;
}
