/*
 * KiraOS v0.1.0-alpha — Wave 41 Team 1 Unified Live Bridge E2E Unit Test
 *
 * Exercises kira_w41_t1_init_run_all(), kira_w41_t1_ctl_run_all(), and
 * kira_w41_t1_ctl_format_json() including exact JSON schema and buffer
 * bounds-check validation.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */
#include "kira_w41_t1_bridge.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *expected_json =
        "{\"wave\":41,\"team\":1,\"darling_mach\":true,"
        "\"net_policy_fd\":true,\"trust_chain\":true,\"all_ok\":true}";
    char json_buf[256];
    char small_buf[16];
    int rc = 0;
    int len = 0;

    rc = kira_w41_t1_init_run_all();
    if (rc != 0) {
        fprintf(stderr,
                "FAIL: kira_w41_t1_init_run_all returned %d (expected 0)\n",
                rc);
        return 1;
    }

    rc = kira_w41_t1_ctl_run_all();
    if (rc != 0) {
        fprintf(stderr,
                "FAIL: kira_w41_t1_ctl_run_all returned %d (expected 0)\n",
                rc);
        return 2;
    }

    memset(json_buf, 0, sizeof(json_buf));
    len = kira_w41_t1_ctl_format_json(json_buf, sizeof(json_buf));
    if (len <= 0 || (size_t)len >= sizeof(json_buf)) {
        fprintf(stderr,
                "FAIL: kira_w41_t1_ctl_format_json returned %d\n",
                len);
        return 3;
    }

    if ((size_t)len != strlen(json_buf)) {
        fprintf(stderr,
                "FAIL: JSON length mismatch (reported=%d actual=%zu)\n",
                len,
                strlen(json_buf));
        return 4;
    }

    if (strcmp(json_buf, expected_json) != 0) {
        fprintf(stderr,
                "FAIL: JSON mismatch\n  got:      %s\n  expected: %s\n",
                json_buf,
                expected_json);
        return 5;
    }

    if (kira_w41_t1_ctl_format_json(NULL, sizeof(json_buf)) >= 0) {
        fprintf(stderr, "FAIL: NULL buffer was not rejected\n");
        return 6;
    }

    if (kira_w41_t1_ctl_format_json(small_buf, 0U) >= 0) {
        fprintf(stderr, "FAIL: zero capacity was not rejected\n");
        return 7;
    }

    memset(small_buf, 'X', sizeof(small_buf));
    if (kira_w41_t1_ctl_format_json(small_buf, sizeof(small_buf)) >= 0 ||
        small_buf[0] != '\0') {
        fprintf(stderr, "FAIL: undersized buffer truncation was not rejected\n");
        return 8;
    }

    printf("PASS: test_kira_w41_t1_e2e (%s)\n", json_buf);
    return 0;
}
