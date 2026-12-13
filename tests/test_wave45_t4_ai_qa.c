/*
 * KiraOS Wave 45 Team 4 — Pure ISO C11 Adversarial QA Test Suite
 *
 * Self-contained verification of the 4 Wave 45 Team 4 AI modules and unified
 * bridge using strictly the agreed public C11 entrypoints:
 *   - kira_w45_mla_selftest
 *   - kira_w45_mxfp4_selftest
 *   - kira_w45_camel_selftest
 *   - kira_w45_apple_mcp_selftest
 *   - kira_w45_t4_run_selftest
 *   - kira_w45_t4_status_json
 */

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "kira_w45_mla_cache.h"
#include "kira_w45_mxfp4_kernels.h"
#include "kira_w45_camel_taint.h"
#include "kira_w45_apple_ai_mcp.h"
#include "kira_w45_t4_bridge.h"

static void qa_check(int cond, const char *label, int *pass, int *fail) {
    if (cond) {
        (*pass)++;
        printf("[PASS] %s\n", label);
    } else {
        (*fail)++;
        printf("[FAIL] %s\n", label);
    }
}

static int verify_json_structural_integrity(const char *json, size_t len) {
    size_t i;
    int brace_depth = 0;
    size_t open_braces = 0;
    size_t close_braces = 0;
    size_t quote_count = 0;

    if (json == NULL || len < 2U) {
        return 0;
    }
    if (json[0] != '{' || json[len - 1U] != '}') {
        return 0;
    }

    for (i = 0U; i < len; ++i) {
        char c = json[i];
        if (c == '{') {
            brace_depth++;
            open_braces++;
        } else if (c == '}') {
            brace_depth--;
            close_braces++;
            if (brace_depth < 0) {
                return 0;
            }
        } else if (c == '"') {
            quote_count++;
        }
    }

    return (brace_depth == 0) &&
           (open_braces >= 1U) &&
           (open_braces == close_braces) &&
           ((quote_count % 2U) == 0U);
}

int main(void) {
    int pass = 0;
    int fail = 0;
    int iter;
    int all_repeat_ok = 1;

    /* 1. Individual module selftests and unified bridge selftest */
    qa_check(kira_w45_mla_selftest() == 0,
             "kira_w45_mla_selftest() == 0", &pass, &fail);
    qa_check(kira_w45_mxfp4_selftest() == 0,
             "kira_w45_mxfp4_selftest() == 0", &pass, &fail);
    qa_check(kira_w45_camel_selftest() == 0,
             "kira_w45_camel_selftest() == 0", &pass, &fail);
    qa_check(kira_w45_apple_mcp_selftest() == 0,
             "kira_w45_apple_mcp_selftest() == 0", &pass, &fail);
    qa_check(kira_w45_t4_run_selftest() == 0,
             "kira_w45_t4_run_selftest() == 0", &pass, &fail);

    /* 2. Idempotency under repeated invocations */
    for (iter = 0; iter < 3; ++iter) {
        if (kira_w45_mla_selftest() != 0 ||
            kira_w45_mxfp4_selftest() != 0 ||
            kira_w45_camel_selftest() != 0 ||
            kira_w45_apple_mcp_selftest() != 0 ||
            kira_w45_t4_run_selftest() != 0) {
            all_repeat_ok = 0;
            break;
        }
    }
    qa_check(all_repeat_ok,
             "repeated 3x selftest idempotency across all 5 entrypoints",
             &pass, &fail);

    /* 3. Adversarial NULL and undersized buffer checks on status_json */
    {
        char small[8];
        unsigned char guarded[24];
        size_t i;
        int canary_intact = 1;

        memset(small, 0, sizeof(small));
        memset(guarded, 0xA5, sizeof(guarded));

        qa_check(kira_w45_t4_status_json(NULL, 128U) != 0,
                 "status_json(NULL, 128) != 0", &pass, &fail);
        qa_check(kira_w45_t4_status_json(NULL, 0U) != 0,
                 "status_json(NULL, 0) != 0", &pass, &fail);
        qa_check(kira_w45_t4_status_json(small, 0U) != 0,
                 "status_json(small, 0) != 0", &pass, &fail);
        qa_check(kira_w45_t4_status_json(small, 1U) != 0,
                 "status_json(small, 1) != 0", &pass, &fail);
        qa_check(kira_w45_t4_status_json(small, sizeof(small)) != 0,
                 "status_json(small, 8) != 0", &pass, &fail);

        qa_check(kira_w45_t4_status_json((char *)guarded, 8U) != 0,
                 "status_json(guarded, 8) != 0", &pass, &fail);
        for (i = 8U; i < sizeof(guarded); ++i) {
            if (guarded[i] != 0xA5U) {
                canary_intact = 0;
                break;
            }
        }
        qa_check(canary_intact,
                 "status_json(guarded, 8) preserves tail canary bytes [8..23]",
                 &pass, &fail);
    }

    /* 4. Valid status JSON payload contract, fields, and determinism */
    {
        char json_buf[1024];
        char json_buf2[1024];
        char tight_buf[1024];
        int rc1;
        int rc2;
        size_t len = 0U;
        int has_nul;

        memset(json_buf, 0x5A, sizeof(json_buf));
        memset(json_buf2, 0, sizeof(json_buf2));
        memset(tight_buf, 0, sizeof(tight_buf));

        rc1 = kira_w45_t4_status_json(json_buf, sizeof(json_buf));
        qa_check(rc1 == 0,
                 "status_json(json_buf, 1024) == 0", &pass, &fail);

        has_nul = (memchr(json_buf, '\0', sizeof(json_buf)) != NULL);
        qa_check(has_nul,
                 "status_json output is NUL-terminated within capacity",
                 &pass, &fail);

        if (rc1 == 0 && has_nul) {
            len = strlen(json_buf);
            qa_check(verify_json_structural_integrity(json_buf, len),
                     "status_json has balanced braces and quotes",
                     &pass, &fail);
            qa_check(strstr(json_buf, "\"wave\":45") != NULL,
                     "status_json contains \"wave\":45", &pass, &fail);
            qa_check(strstr(json_buf, "\"team\":4") != NULL,
                     "status_json contains \"team\":4", &pass, &fail);
            qa_check(strstr(json_buf, "\"mla_cache\":true") != NULL,
                     "status_json contains \"mla_cache\":true", &pass, &fail);
            qa_check(strstr(json_buf, "\"mxfp4_kernels\":true") != NULL,
                     "status_json contains \"mxfp4_kernels\":true", &pass, &fail);
            qa_check(strstr(json_buf, "\"camel_taint\":true") != NULL,
                     "status_json contains \"camel_taint\":true", &pass, &fail);
            qa_check(strstr(json_buf, "\"apple_ai_mcp\":true") != NULL,
                     "status_json contains \"apple_ai_mcp\":true", &pass, &fail);
            qa_check(strstr(json_buf, "\"all_ok\":true") != NULL,
                     "status_json contains \"all_ok\":true", &pass, &fail);

            if (len > 0U && len < sizeof(tight_buf)) {
                qa_check(kira_w45_t4_status_json(tight_buf, len) != 0,
                         "status_json rejects exact-length buffer missing NUL room",
                         &pass, &fail);
            }

            rc2 = kira_w45_t4_status_json(json_buf2, sizeof(json_buf2));
            qa_check(rc2 == 0 && strcmp(json_buf, json_buf2) == 0,
                     "status_json output is deterministic across consecutive calls",
                     &pass, &fail);
        } else {
            qa_check(0, "status_json payload checks skipped due to failed call",
                     &pass, &fail);
        }
    }

    printf("Wave 45 Team 4 AI QA Summary: PASS=%d FAIL=%d\n", pass, fail);
    return (fail == 0) ? 0 : 1;
}
