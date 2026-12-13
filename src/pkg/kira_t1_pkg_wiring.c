/*
 * KiraOS v0.1.0-alpha — Team 1 kira-pkg Wave 37 + Wave 39 Wiring Bridge
 *
 * Bridges Wave 37 (kira_hive_wal) and Wave 39 (kira_prov_gate) into
 * build/kira-pkg so all modules are live-tested and retained across
 * -Wl,--gc-sections.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations, GCC 15 clean.
 */
#include "kira_t1_daemon_wiring.h"
#include "kira_hive_wal.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Wave 39 Team 1 selftest declared extern to avoid header coupling races. */
extern int kira_prov_gate_selftest(void);
extern int kira_trust_chain_selftest(void);

static int kira_pkg_verify_hive_wal_bridge(void) {
    const char *app_id = "org.kiraos.pkg.wiring";
    const char *other_app = "org.kiraos.pkg.untrusted";
    const char *key = "w39.prov_gate";
    const char *val = "enforced";
    const size_t val_len = strlen(val);

    if (kira_hive_domain_hash(app_id) == 0ULL) {
        return -1;
    }
    if (kira_hive_crc32c(val, val_len) == 0U) {
        return -2;
    }

    kira_hive_t hive;
    if (kira_hive_init(&hive, app_id) != KIRA_HIVE_OK) {
        return -3;
    }
    if (kira_hive_begin_tx(&hive) != KIRA_HIVE_OK) {
        return -4;
    }
    if (kira_hive_put_kv(&hive, app_id, key, KIRA_HIVE_VAL_STRING,
                         val, val_len) != KIRA_HIVE_OK) {
        (void)kira_hive_rollback_tx(&hive);
        return -5;
    }
    if (kira_hive_commit_tx(&hive) != KIRA_HIVE_OK) {
        return -6;
    }

    kira_hive_val_type_t out_type = KIRA_HIVE_VAL_NONE;
    char out_buf[KIRA_HIVE_MAX_VAL_LEN];
    size_t out_len = 0U;
    if (kira_hive_get_kv(&hive, app_id, key, &out_type,
                         out_buf, sizeof(out_buf), &out_len) != KIRA_HIVE_OK) {
        return -7;
    }
    if (out_type != KIRA_HIVE_VAL_STRING ||
        out_len != val_len ||
        memcmp(out_buf, val, val_len) != 0) {
        return -8;
    }

    if (kira_hive_get_kv(&hive, other_app, key, &out_type,
                         out_buf, sizeof(out_buf), &out_len) != KIRA_HIVE_ERR_DOMAIN_DENY) {
        return -9;
    }
    return 0;
}

int kira_pkg_w39_selftest(void) {
    int rc = kira_hive_wal_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-pkg] SELFTEST FAIL: kira_hive_wal_selftest failed (rc=%d)\n",
                rc);
        return -1;
    }

    rc = kira_pkg_verify_hive_wal_bridge();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-pkg] SELFTEST FAIL: kira_hive_wal runtime bridge failed (rc=%d)\n",
                rc);
        return -2;
    }

    rc = kira_prov_gate_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-pkg] SELFTEST FAIL: kira_prov_gate_selftest failed (rc=%d)\n",
                rc);
        return -3;
    }

    rc = kira_trust_chain_selftest();
    if (rc != 0) {
        fprintf(stderr,
                "[kira-pkg] SELFTEST FAIL: kira_trust_chain_selftest failed (rc=%d)\n",
                rc);
        return -4;
    }

    printf("[kira-pkg] W37+W39+W41-T1 WIRING PASS "
           "(kira_hive_wal=ok kira_prov_gate=ok kira_trust_chain=ok)\n");
    return 0;
}
