#include <stdio.h>

extern int kira_w42_capgate_selftest(void);
extern int kira_w42_stream_ux_selftest(void);
extern int kira_w42_graph_bm25_selftest(void);
extern int kira_w42_bitpack158_selftest(void);

int main(void) {
    int rc = kira_w42_capgate_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[FAIL] test_w42_t4_ai_stack: kira_w42_capgate_selftest returned %d\n",
                rc);
        return 1;
    }

    rc = kira_w42_stream_ux_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[FAIL] test_w42_t4_ai_stack: kira_w42_stream_ux_selftest returned %d\n",
                rc);
        return 2;
    }

    rc = kira_w42_graph_bm25_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[FAIL] test_w42_t4_ai_stack: kira_w42_graph_bm25_selftest returned %d\n",
                rc);
        return 3;
    }

    rc = kira_w42_bitpack158_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[FAIL] test_w42_t4_ai_stack: kira_w42_bitpack158_selftest returned %d\n",
                rc);
        return 4;
    }

    puts("[PASS] test_w42_t4_ai_stack: V4 CapGate + V6 StreamUX + V5 GraphBM25 + V1 BitPack158");
    return 0;
}
