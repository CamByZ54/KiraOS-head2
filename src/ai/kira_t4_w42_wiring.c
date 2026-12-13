#include "kira_t4_w42_wiring.h"

#include <stddef.h>
#include <stdio.h>

extern int kira_w42_capgate_selftest(void);
extern int kira_w42_stream_ux_selftest(void);
extern int kira_w42_graph_bm25_selftest(void);
extern int kira_w42_bitpack158_selftest(void);

int kira_ai_w42_selftest(void) {
    int rc_capgate = kira_w42_capgate_selftest();
    int rc_stream_ux = kira_w42_stream_ux_selftest();
    int rc_graph_bm25 = kira_w42_graph_bm25_selftest();
    int rc_bitpack158 = kira_w42_bitpack158_selftest();

    if (rc_capgate == 0 && rc_stream_ux == 0 &&
        rc_graph_bm25 == 0 && rc_bitpack158 == 0) {
        (void)printf("[kira-ai] W42-T4 WIRING PASS "
                     "(capgate=ok stream_ux=ok graph_bm25=ok bitpack158=ok)\n");
        return 0;
    }

    (void)printf("[kira-ai] W42-T4 WIRING FAIL "
                 "(capgate=%s stream_ux=%s graph_bm25=%s bitpack158=%s)\n",
                 rc_capgate == 0 ? "ok" : "fail",
                 rc_stream_ux == 0 ? "ok" : "fail",
                 rc_graph_bm25 == 0 ? "ok" : "fail",
                 rc_bitpack158 == 0 ? "ok" : "fail");

    return (rc_capgate != 0 ? 1 : 0) |
           (rc_stream_ux != 0 ? 2 : 0) |
           (rc_graph_bm25 != 0 ? 4 : 0) |
           (rc_bitpack158 != 0 ? 8 : 0);
}

int kira_ai_w42_status_json(char *buf, size_t cap) {
    if (buf == NULL || cap == 0U) {
        return -1;
    }

    int capgate_ok = (kira_w42_capgate_selftest() == 0);
    int stream_ux_ok = (kira_w42_stream_ux_selftest() == 0);
    int graph_bm25_ok = (kira_w42_graph_bm25_selftest() == 0);
    int bitpack158_ok = (kira_w42_bitpack158_selftest() == 0);
    int all_ok = (capgate_ok && stream_ux_ok && graph_bm25_ok && bitpack158_ok);

    int written = snprintf(
        buf,
        cap,
        "{\"wave\":42,\"team\":4,\"capgate\":%s,\"stream_ux\":%s,"
        "\"graph_bm25\":%s,\"bitpack158\":%s,\"all_ok\":%s}",
        capgate_ok ? "true" : "false",
        stream_ux_ok ? "true" : "false",
        graph_bm25_ok ? "true" : "false",
        bitpack158_ok ? "true" : "false",
        all_ok ? "true" : "false");

    if (written < 0 || (size_t)written >= cap) {
        return -1;
    }

    return 0;
}
