#define _POSIX_C_SOURCE 200809L

#include "kira_sockmon.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int write_fixture(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    size_t len = strlen(content);
    size_t written = fwrite(content, 1, len, fp);
    fclose(fp);
    return (written == len) ? 0 : -1;
}

static void test_ipv4_and_endpoint_decoding(void) {
    char ip[KIRA_SOCKMON_IP_LEN];

    /* 0100007F -> 127.0.0.1 */
    assert(kira_sockmon_decode_ipv4(0x0100007Fu, ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "127.0.0.1") == 0);

    /* 00000000 -> 0.0.0.0 */
    assert(kira_sockmon_decode_ipv4(0x00000000u, ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "0.0.0.0") == 0);

    /* 0101A8C0 -> 192.168.1.1 */
    assert(kira_sockmon_decode_ipv4(0x0101A8C0u, ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "192.168.1.1") == 0);

    /* 08080808 -> 8.8.8.8 */
    assert(kira_sockmon_decode_ipv4(0x08080808u, ip, sizeof(ip)) == 0);
    assert(strcmp(ip, "8.8.8.8") == 0);

    /* Buffer too small */
    assert(kira_sockmon_decode_ipv4(0x0100007Fu, ip, 8) == -1);
    assert(kira_sockmon_decode_ipv4(0x0100007Fu, NULL, sizeof(ip)) == -1);

    /* Endpoint parsing: 0100007F:1F90 -> 127.0.0.1:8080 */
    uint32_t raw = 0;
    uint16_t port = 0;
    assert(kira_sockmon_parse_endpoint("0100007F:1F90", &raw, ip, sizeof(ip), &port) == 0);
    assert(raw == 0x0100007Fu);
    assert(strcmp(ip, "127.0.0.1") == 0);
    assert(port == 8080);

    /* Lowercase hex & HTTPS port 01bb -> 443 */
    assert(kira_sockmon_parse_endpoint("0a00020f:01bb", &raw, ip, sizeof(ip), &port) == 0);
    assert(strcmp(ip, "15.2.0.10") == 0);
    assert(port == 443);

    /* Malformed endpoints */
    assert(kira_sockmon_parse_endpoint("0100007F", &raw, ip, sizeof(ip), &port) == -1);
    assert(kira_sockmon_parse_endpoint("ZZZZZZZZ:0050", &raw, ip, sizeof(ip), &port) == -1);
    assert(kira_sockmon_parse_endpoint("0100007F:10000", &raw, ip, sizeof(ip), &port) == -1);
    assert(kira_sockmon_parse_endpoint("0100007:0050", &raw, ip, sizeof(ip), &port) == -1);
}

static void test_state_and_proto_mapping(void) {
    assert(strcmp(kira_sockmon_state_name(0x01), "ESTABLISHED") == 0);
    assert(strcmp(kira_sockmon_state_name(0x02), "SYN_SENT") == 0);
    assert(strcmp(kira_sockmon_state_name(0x03), "SYN_RECV") == 0);
    assert(strcmp(kira_sockmon_state_name(0x04), "FIN_WAIT1") == 0);
    assert(strcmp(kira_sockmon_state_name(0x05), "FIN_WAIT2") == 0);
    assert(strcmp(kira_sockmon_state_name(0x06), "TIME_WAIT") == 0);
    assert(strcmp(kira_sockmon_state_name(0x07), "CLOSE") == 0);
    assert(strcmp(kira_sockmon_state_name(0x08), "CLOSE_WAIT") == 0);
    assert(strcmp(kira_sockmon_state_name(0x09), "LAST_ACK") == 0);
    assert(strcmp(kira_sockmon_state_name(0x0A), "LISTEN") == 0);
    assert(strcmp(kira_sockmon_state_name(0x0B), "CLOSING") == 0);
    assert(strcmp(kira_sockmon_state_name(0x0C), "NEW_SYN_RECV") == 0);
    assert(strcmp(kira_sockmon_state_name(0x00), "UNKNOWN") == 0);
    assert(strcmp(kira_sockmon_state_name(0xFF), "UNKNOWN") == 0);

    assert(strcmp(kira_sockmon_proto_name(KIRA_SOCK_PROTO_TCP), "TCP") == 0);
    assert(strcmp(kira_sockmon_proto_name(KIRA_SOCK_PROTO_UDP), "UDP") == 0);
    assert(strcmp(kira_sockmon_proto_name(KIRA_SOCK_PROTO_ALL), "UNKNOWN") == 0);
}

static void test_fixture_parsing_counts_and_table(void) {
    const char *tcp_path = "/tmp/kira_test_proc_net_tcp";
    const char *udp_path = "/tmp/kira_test_proc_net_udp";

    const char *tcp_data =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10001 1 0000000000000000 100 0 0 10 0\n"
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10002 1 0000000000000000 100 0 0 10 0\n"
        "   2: 0101A8C0:C350 08080808:01BB 01 00000010:00000020 00:00000000 00000000  1000        0 10003 1 0000000000000000 20 4 0 10 -1\n"
        "   3: 0101A8C0:C351 01010101:0050 06 00000000:00000000 03:0000003C 00000000     0        0     0 2 0000000000000000\n"
        "   malformed line that should be skipped cleanly\n";

    const char *udp_data =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "  42: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 20001 2 0000000000000000 0\n"
        "  99: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 20002 2 0000000000000000 0\n"
        " 105: 0101A8C0:9C40 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 20003 2 0000000000000000 0\n";

    assert(write_fixture(tcp_path, tcp_data) == 0);
    assert(write_fixture(udp_path, udp_data) == 0);

    kira_sockmon_snapshot_t *snap = calloc(1, sizeof(*snap));
    assert(snap != NULL);
    assert(kira_sockmon_collect_from(tcp_path, udp_path, snap) == 0);

    assert(snap->count == 7);
    assert(snap->total_found == 7);
    assert(snap->tcp_count == 4);
    assert(snap->udp_count == 3);
    assert(snap->tcp_listen_count == 2);
    assert(snap->udp_listen_count == 2);
    assert(snap->tcp_established_count == 1);
    assert(snap->tcp_time_wait_count == 1);

    assert(kira_sockmon_count_listening(snap, KIRA_SOCK_PROTO_TCP) == 2);
    assert(kira_sockmon_count_listening(snap, KIRA_SOCK_PROTO_UDP) == 2);
    assert(kira_sockmon_count_listening(snap, KIRA_SOCK_PROTO_ALL) == 4);
    assert(kira_sockmon_count_state(snap, KIRA_SOCK_PROTO_TCP, KIRA_SOCK_STATE_ESTABLISHED) == 1);
    assert(kira_sockmon_count_state(snap, KIRA_SOCK_PROTO_ALL, KIRA_SOCK_STATE_ESTABLISHED) == 2);
    assert(kira_sockmon_count_state(snap, KIRA_SOCK_PROTO_TCP, KIRA_SOCK_STATE_TIME_WAIT) == 1);

    /* Verify port lookup & decoded fields */
    const kira_sock_entry_t *http = kira_sockmon_find_port(snap, KIRA_SOCK_PROTO_TCP, 80);
    assert(http != NULL);
    assert(strcmp(http->local_ip, "0.0.0.0") == 0);
    assert(http->state == KIRA_SOCK_STATE_LISTEN);
    assert(http->inode == 10001);
    assert(kira_sockmon_is_listening(http));

    const kira_sock_entry_t *estab = kira_sockmon_find_port(snap, KIRA_SOCK_PROTO_TCP, 50000);
    assert(estab != NULL);
    assert(strcmp(estab->local_ip, "192.168.1.1") == 0);
    assert(strcmp(estab->remote_ip, "8.8.8.8") == 0);
    assert(estab->remote_port == 443);
    assert(estab->tx_queue == 0x10u);
    assert(estab->rx_queue == 0x20u);
    assert(estab->uid == 1000u);
    assert(!kira_sockmon_is_listening(estab));

    const kira_sock_entry_t *dns = kira_sockmon_find_port(snap, KIRA_SOCK_PROTO_UDP, 53);
    assert(dns != NULL);
    assert(strcmp(dns->local_ip, "127.0.0.1") == 0);
    assert(dns->slot == 42);
    assert(kira_sockmon_is_listening(dns));

    /* Deterministic sort */
    kira_sockmon_sort(snap);
    assert(snap->sockets[0].proto == KIRA_SOCK_PROTO_TCP);
    assert(snap->sockets[0].state == KIRA_SOCK_STATE_LISTEN);
    assert(snap->sockets[0].local_port == 80);
    assert(snap->sockets[1].local_port == 8080);

    /* Table formatting */
    char table[4096];
    int n = kira_sockmon_format_table(snap, table, sizeof(table));
    assert(n > 0);
    assert(strstr(table, "PROTO") != NULL);
    assert(strstr(table, "0.0.0.0:80") != NULL);
    assert(strstr(table, "127.0.0.1:8080") != NULL);
    assert(strstr(table, "192.168.1.1:50000") != NULL);
    assert(strstr(table, "8.8.8.8:443") != NULL);
    assert(strstr(table, "LISTEN") != NULL);
    assert(strstr(table, "ESTABLISHED") != NULL);
    assert(strstr(table, "TIME_WAIT") != NULL);
    assert(strstr(table, "127.0.0.1:53") != NULL);
    assert(strstr(table, "Listening: 4 (TCP 2, UDP 2)") != NULL);

    /* Filtered table (listening TCP only) */
    char listen_table[2048];
    int ln = kira_sockmon_format_table_filtered(snap, KIRA_SOCK_PROTO_TCP, true,
                                                listen_table, sizeof(listen_table));
    assert(ln > 0);
    assert(strstr(listen_table, "127.0.0.1:8080") != NULL);
    assert(strstr(listen_table, "TIME_WAIT") == NULL);
    assert(strstr(listen_table, "127.0.0.1:53") == NULL);

    /* Single-path collection and error handling */
    kira_sockmon_snapshot_t *tcp_only = calloc(1, sizeof(*tcp_only));
    assert(tcp_only != NULL);
    assert(kira_sockmon_collect_from(tcp_path, NULL, tcp_only) == 0);
    assert(tcp_only->tcp_count == 4 && tcp_only->udp_count == 0);

    assert(kira_sockmon_collect_from(NULL, NULL, tcp_only) == -1);
    assert(kira_sockmon_collect_from("/nonexistent/kira_proc_tcp", NULL, tcp_only) == -1);

    free(tcp_only);
    free(snap);
    remove(tcp_path);
    remove(udp_path);
}

static void test_live_proc_collection(void) {
    kira_sockmon_snapshot_t *live = calloc(1, sizeof(*live));
    assert(live != NULL);
    assert(kira_sockmon_collect(live) == 0);

    char summary[256];
    assert(kira_sockmon_format_summary(live, summary, sizeof(summary)) > 0);

    kira_sockmon_sort(live);

    char *table = malloc(32768U);
    assert(table != NULL);
    int n = kira_sockmon_format_table(live, table, 32768U);
    assert(n > 0);
    assert(strstr(table, "PROTO") != NULL);

    printf("[LIVE] %s\n", summary);
    free(table);
    free(live);
}

static void test_adversarial_hardening(void) {
    /* Overflow-safe inode (UINT64_MAX ok, UINT64_MAX+1 rejected) and UID overflow */
    kira_sock_entry_t e;
    const char *max_inode_line =
        "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18446744073709551615\n";
    assert(kira_sockmon_parse_line(max_inode_line, KIRA_SOCK_PROTO_TCP, &e) == 0);
    assert(e.inode == UINT64_MAX);

    const char *ovf_inode_line =
        "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 18446744073709551616\n";
    assert(kira_sockmon_parse_line(ovf_inode_line, KIRA_SOCK_PROTO_TCP, &e) == -1);

    const char *neg_inode_line =
        "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 -1\n";
    assert(kira_sockmon_parse_line(neg_inode_line, KIRA_SOCK_PROTO_TCP, &e) == -1);

    const char *ovf_uid_line =
        "   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 4294967296        0 10001\n";
    assert(kira_sockmon_parse_line(ovf_uid_line, KIRA_SOCK_PROTO_TCP, &e) == -1);

    /* Overlong token (>= 64 chars) rejected rather than silently truncated */
    char long_tok_line[256];
    memset(long_tok_line, '0', 70);
    snprintf(long_tok_line + 70, sizeof(long_tok_line) - 70,
             ": 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 10001\n");
    assert(kira_sockmon_parse_line(long_tok_line, KIRA_SOCK_PROTO_TCP, &e) == -1);

    /* Bounded line parsing skips >1024-byte lines and still parses following valid line */
    const char *bounded_path = "./build/kira_sockmon_bounded_test.txt";
    const char *symlink_path = "./build/kira_sockmon_symlink_test.txt";
    unlink(bounded_path);
    unlink(symlink_path);

    FILE *fp = fopen(bounded_path, "wb");
    assert(fp != NULL);
    /* Write an overlong line (>1200 bytes) starting like a valid socket line */
    fputs("   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 99999 ", fp);
    for (int i = 0; i < 1200; i++) {
        fputc('A', fp);
    }
    fputc('\n', fp);
    fputs("   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 55555\n", fp);
    fclose(fp);

    kira_sockmon_snapshot_t *snap = calloc(1, sizeof(*snap));
    assert(snap != NULL);
    assert(kira_sockmon_collect_from(bounded_path, NULL, snap) == 0);
    assert(snap->count == 1);
    assert(snap->sockets[0].local_port == 8080);
    assert(snap->sockets[0].inode == 55555);

    /* O_NOFOLLOW rejects symlinked proc/fixture paths */
    assert(symlink(bounded_path, symlink_path) == 0);
    assert(kira_sockmon_collect_from(symlink_path, NULL, snap) == -1);

    free(snap);
    unlink(symlink_path);
    unlink(bounded_path);
}

int main(void) {
    test_ipv4_and_endpoint_decoding();
    test_state_and_proto_mapping();
    test_fixture_parsing_counts_and_table();
    test_live_proc_collection();
    test_adversarial_hardening();

    printf("test_sockmon: ALL PASSED\n");
    return 0;
}
