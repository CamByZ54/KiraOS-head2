#include "kira_w45_t4_bridge.h"

#include "kira_w45_apple_ai_mcp.h"
#include "kira_w45_camel_taint.h"
#include "kira_w45_mla_cache.h"
#include "kira_w45_mxfp4_kernels.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

int kira_w45_t4_run_selftest(void) {
    const int r_mla = kira_w45_mla_selftest();
    const int r_mxfp4 = kira_w45_mxfp4_selftest();
    const int r_camel = kira_w45_camel_selftest();
    const int r_apple = kira_w45_apple_mcp_selftest();

    return (r_mla == 0 && r_mxfp4 == 0 && r_camel == 0 && r_apple == 0) ? 0 : -1;
}

int kira_w45_t4_status_json(char *buf, size_t cap) {
    if (buf == NULL || cap == 0U) {
        return -1;
    }

    const bool mla_ok = (kira_w45_mla_selftest() == 0);
    const bool mxfp4_ok = (kira_w45_mxfp4_selftest() == 0);
    const bool camel_ok = (kira_w45_camel_selftest() == 0);
    const bool apple_ok = (kira_w45_apple_mcp_selftest() == 0);
    const bool all_ok = mla_ok && mxfp4_ok && camel_ok && apple_ok;

    const int written = snprintf(
        buf,
        cap,
        "{\"wave\":45,\"team\":4,\"modules\":4,"
        "\"mla_cache\":%s,\"mxfp4_kernels\":%s,"
        "\"camel_taint\":%s,\"apple_ai_mcp\":%s,\"all_ok\":%s}",
        mla_ok ? "true" : "false",
        mxfp4_ok ? "true" : "false",
        camel_ok ? "true" : "false",
        apple_ok ? "true" : "false",
        all_ok ? "true" : "false");

    if (written < 0 || (size_t)written >= cap) {
        buf[0] = '\0';
        return -1;
    }

    return 0;
}
