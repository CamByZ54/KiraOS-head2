#define _POSIX_C_SOURCE 200809L

#include "kira_zram.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

static double abs_d(double x) {
    return x < 0.0 ? -x : x;
}

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_U64(actual, expected, msg) do { \
    uint64_t _a = (actual); \
    uint64_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %llu, expected %llu)\n", \
                __FILE__, __LINE__, (msg), \
                (unsigned long long)_a, (unsigned long long)_e); \
    } \
} while (0)

#define EXPECT_NEAR(actual, expected, tol, msg) do { \
    double _a = (actual); \
    double _e = (expected); \
    if (abs_d(_a - _e) <= (tol)) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %.6f, expected %.6f +/- %.6f)\n", \
                __FILE__, __LINE__, (msg), _a, _e, (tol)); \
    } \
} while (0)

#define EXPECT_STR_EQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got \"%s\", expected \"%s\")\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

/* Helper to write a text file for deterministic filesystem fixture tests. */
static bool write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return false;
    }
    size_t len = strlen(content);
    bool ok = (fwrite(content, 1, len, fp) == len);
    if (fclose(fp) != 0) {
        ok = false;
    }
    return ok;
}

/* --------------------------------------------------------------------------
 * 1. Config Defaults & String Helpers
 * -------------------------------------------------------------------------- */

static void test_defaults_and_strings(void) {
    kira_zram_config_t cfg;
    kira_zram_config_default(&cfg);

    EXPECT_STR_EQ(cfg.proc_swaps_path, "/proc/swaps", "default swaps path");
    EXPECT_STR_EQ(cfg.sys_block_dir, "/sys/block", "default sysfs block dir");
    EXPECT_NEAR(cfg.moderate_swap_pct, 50.0, 1e-6, "default moderate swap threshold");
    EXPECT_NEAR(cfg.critical_swap_pct, 80.0, 1e-6, "default critical swap threshold");
    EXPECT_NEAR(cfg.moderate_zram_mem_pct, 70.0, 1e-6, "default moderate zram mem threshold");
    EXPECT_NEAR(cfg.critical_zram_mem_pct, 90.0, 1e-6, "default critical zram mem threshold");

    EXPECT_STR_EQ(kira_zram_pressure_str(KIRA_MEM_PRESSURE_OK), "OK", "pressure OK string");
    EXPECT_STR_EQ(kira_zram_pressure_str(KIRA_MEM_PRESSURE_MODERATE), "MODERATE", "pressure MODERATE string");
    EXPECT_STR_EQ(kira_zram_pressure_str(KIRA_MEM_PRESSURE_CRITICAL), "CRITICAL", "pressure CRITICAL string");
    EXPECT_STR_EQ(kira_zram_swap_type_str(KIRA_SWAP_TYPE_PARTITION), "partition", "swap type partition");
    EXPECT_STR_EQ(kira_zram_swap_type_str(KIRA_SWAP_TYPE_FILE), "file", "swap type file");
    EXPECT_STR_EQ(kira_zram_swap_type_str(KIRA_SWAP_TYPE_UNKNOWN), "unknown", "swap type unknown");
    EXPECT_STR_EQ(kira_zram_err_str(KIRA_ZRAM_OK), "OK", "err OK string");
    EXPECT_STR_EQ(kira_zram_err_str(KIRA_ZRAM_ERR_PARSE), "parse error", "err parse string");
}

/* --------------------------------------------------------------------------
 * 2. /proc/swaps Buffer Parsing
 * -------------------------------------------------------------------------- */

static void test_parse_swaps_buf(void) {
    const char *sample =
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        "/dev/zram0                              partition\t4194300\t\t1048575\t\t100\n"
        "/swapfile                               file\t\t2097152\t\t524288\t\t-2\r\n"
        "   \n"
        "/dev/nvme0n1p3                          partition\t1048576\t\t0\t\t-3\n";

    kira_swap_entry_t entries[8];
    size_t count = 0;

    kira_zram_err_t err = kira_zram_parse_swaps_buf(sample, entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "parse valid /proc/swaps");
    EXPECT_EQ_U64(count, 3, "parsed 3 swap entries");

    EXPECT_STR_EQ(entries[0].filename, "/dev/zram0", "entry 0 filename");
    EXPECT_EQ_INT(entries[0].type, KIRA_SWAP_TYPE_PARTITION, "entry 0 type");
    EXPECT_EQ_U64(entries[0].size_kb, 4194300, "entry 0 size_kb");
    EXPECT_EQ_U64(entries[0].used_kb, 1048575, "entry 0 used_kb");
    EXPECT_EQ_INT(entries[0].priority, 100, "entry 0 priority");
    EXPECT_TRUE(entries[0].is_zram, "entry 0 detected as zram");
    EXPECT_NEAR(entries[0].utilization_pct, 25.0, 1e-4, "entry 0 utilization 25%");

    EXPECT_STR_EQ(entries[1].filename, "/swapfile", "entry 1 filename");
    EXPECT_EQ_INT(entries[1].type, KIRA_SWAP_TYPE_FILE, "entry 1 type");
    EXPECT_EQ_INT(entries[1].priority, -2, "entry 1 negative priority");
    EXPECT_TRUE(!entries[1].is_zram, "entry 1 not zram");
    EXPECT_NEAR(entries[1].utilization_pct, 25.0, 1e-4, "entry 1 utilization 25%");

    EXPECT_STR_EQ(entries[2].filename, "/dev/nvme0n1p3", "entry 2 filename");
    EXPECT_EQ_U64(entries[2].used_kb, 0, "entry 2 unused");
    EXPECT_NEAR(entries[2].utilization_pct, 0.0, 1e-6, "entry 2 utilization 0%");

    /* Header-only /proc/swaps */
    const char *empty_swaps = "Filename\tType\tSize\tUsed\tPriority\n";
    err = kira_zram_parse_swaps_buf(empty_swaps, entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "header-only /proc/swaps succeeds");
    EXPECT_EQ_U64(count, 0, "header-only yields 0 entries");

    /* Zero size and used > size clamping */
    const char *edge_swaps =
        "/dev/zram1 partition 0 0 10\n"
        "/dev/zram2 partition 1000 1500 5\n";
    err = kira_zram_parse_swaps_buf(edge_swaps, entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "edge swaps parse ok");
    EXPECT_EQ_U64(count, 2, "edge swaps count");
    EXPECT_NEAR(entries[0].utilization_pct, 0.0, 1e-6, "zero-size swap utilization is 0%");
    EXPECT_NEAR(entries[1].utilization_pct, 100.0, 1e-6, "used > size clamped to 100%");

    /* Overflow check */
    err = kira_zram_parse_swaps_buf(sample, entries, 2, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_OVERFLOW, "overflow when max_entries too small");

    /* Malformed lines */
    err = kira_zram_parse_swaps_buf("/dev/zram0 partition 1024\n", entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_PARSE, "too few columns fails parse");

    err = kira_zram_parse_swaps_buf("/dev/zram0 partition notanumber 0 100\n", entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_PARSE, "non-numeric size fails parse");

    err = kira_zram_parse_swaps_buf(NULL, entries, 8, &count);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_INVALID, "NULL buffer returns ERR_INVALID");
}

/* --------------------------------------------------------------------------
 * 3. mm_stat & comp_algorithm Parsing
 * -------------------------------------------------------------------------- */

static void test_parse_mm_stat_and_algo(void) {
    kira_zram_device_t dev;
    memset(&dev, 0, sizeof(dev));

    /* 9-column Linux 5.15+ mm_stat: orig=100MB, compr=25MB, mem_used=27MB, limit=100MB */
    const char *mm9 = "104857600 26214400 28311552 104857600 31457280 512 128 64 12\n";
    kira_zram_err_t err = kira_zram_parse_mm_stat_buf(mm9, &dev);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "parse 9-column mm_stat");
    EXPECT_EQ_U64(dev.orig_data_size, 104857600, "orig_data_size");
    EXPECT_EQ_U64(dev.compr_data_size, 26214400, "compr_data_size");
    EXPECT_EQ_U64(dev.mem_used_total, 28311552, "mem_used_total");
    EXPECT_EQ_U64(dev.mem_limit, 104857600, "mem_limit");
    EXPECT_EQ_U64(dev.mem_used_max, 31457280, "mem_used_max");
    EXPECT_EQ_U64(dev.same_pages, 512, "same_pages");
    EXPECT_EQ_U64(dev.pages_compacted, 128, "pages_compacted");
    EXPECT_EQ_U64(dev.huge_pages, 64, "huge_pages");
    EXPECT_EQ_U64(dev.huge_pages_since, 12, "huge_pages_since");

    EXPECT_NEAR(dev.compression_ratio, 4.0, 1e-6, "compression ratio = 4.0x");
    EXPECT_NEAR(dev.mem_efficiency_ratio, 104857600.0 / 28311552.0, 1e-6, "mem efficiency ratio");
    EXPECT_NEAR(dev.space_savings_pct, 75.0, 1e-6, "space savings 75%");
    EXPECT_NEAR(dev.mem_limit_utilization_pct, 27.0, 1e-6, "mem_limit utilization 27%");
    EXPECT_EQ_U64(dev.memory_saved_bytes, 104857600 - 28311552, "memory_saved_bytes");

    /* 7-column legacy mm_stat */
    memset(&dev, 0, sizeof(dev));
    const char *mm7 = "40960000 10240000 12000000 0 15000000 10 2\n";
    err = kira_zram_parse_mm_stat_buf(mm7, &dev);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "parse 7-column legacy mm_stat");
    EXPECT_NEAR(dev.compression_ratio, 4.0, 1e-6, "7-col compression ratio = 4.0x");
    EXPECT_EQ_U64(dev.huge_pages, 0, "7-col huge_pages defaults to 0");
    EXPECT_EQ_U64(dev.huge_pages_since, 0, "7-col huge_pages_since defaults to 0");
    EXPECT_NEAR(dev.mem_limit_utilization_pct, 0.0, 1e-6, "unlimited mem_limit -> 0%");

    /* All-zero idle ZRAM device (divide-by-zero safety) */
    memset(&dev, 0, sizeof(dev));
    err = kira_zram_parse_mm_stat_buf("0 0 0 0 0 0 0 0 0\n", &dev);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "parse all-zero mm_stat");
    EXPECT_NEAR(dev.compression_ratio, 0.0, 1e-6, "zero compr_data_size -> ratio 0.0");
    EXPECT_NEAR(dev.mem_efficiency_ratio, 0.0, 1e-6, "zero mem_used -> eff 0.0");
    EXPECT_NEAR(dev.space_savings_pct, 0.0, 1e-6, "zero orig_data -> savings 0.0");

    /* Malformed mm_stat */
    err = kira_zram_parse_mm_stat_buf("100 50 60 0 60 1\n", &dev);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_PARSE, "6 columns rejected");

    err = kira_zram_parse_mm_stat_buf("100 -50 60 0 60 1 2\n", &dev);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_PARSE, "negative mm_stat token rejected");

    /* comp_algorithm parsing */
    char algo[32];
    EXPECT_TRUE(kira_zram_parse_comp_algorithm("lzo lzo-rle [zstd] lz4 lz4hc\n", algo, sizeof(algo)),
                "parse bracketed comp_algorithm");
    EXPECT_STR_EQ(algo, "zstd", "extracted active algo zstd");

    EXPECT_TRUE(kira_zram_parse_comp_algorithm("  lz4 \n", algo, sizeof(algo)),
                "parse bare comp_algorithm");
    EXPECT_STR_EQ(algo, "lz4", "extracted bare algo lz4");

    EXPECT_TRUE(!kira_zram_parse_comp_algorithm("   \n", algo, sizeof(algo)),
                "empty comp_algorithm returns false");
}

/* --------------------------------------------------------------------------
 * 4. End-to-End Configurable Filesystem Fixtures & Pressure Levels
 * -------------------------------------------------------------------------- */

static void test_filesystem_fixtures_and_pressure(void) {
    char root_tmpl[] = "/tmp/kira_zram_test_XXXXXX";
    char *root = mkdtemp(root_tmpl);
    EXPECT_TRUE(root != NULL, "create temp test directory");
    if (root == NULL) {
        return;
    }

    char swaps_path[256];
    char sysblock_dir[256];
    char zram0_dir[384];
    char zram2_dir[384];
    char zram10_dir[384];
    char sda_dir[384];
    char zram_ctrl_dir[384];
    char path_buf[512];

    snprintf(swaps_path, sizeof(swaps_path), "%s/swaps", root);
    snprintf(sysblock_dir, sizeof(sysblock_dir), "%s/sys_block", root);
    snprintf(zram0_dir, sizeof(zram0_dir), "%s/zram0", sysblock_dir);
    snprintf(zram2_dir, sizeof(zram2_dir), "%s/zram2", sysblock_dir);
    snprintf(zram10_dir, sizeof(zram10_dir), "%s/zram10", sysblock_dir);
    snprintf(sda_dir, sizeof(sda_dir), "%s/sda", sysblock_dir);
    snprintf(zram_ctrl_dir, sizeof(zram_ctrl_dir), "%s/zram_control", sysblock_dir);

    EXPECT_EQ_INT(mkdir(sysblock_dir, 0700), 0, "mkdir sys_block");
    EXPECT_EQ_INT(mkdir(zram0_dir, 0700), 0, "mkdir zram0");
    EXPECT_EQ_INT(mkdir(zram2_dir, 0700), 0, "mkdir zram2");
    EXPECT_EQ_INT(mkdir(zram10_dir, 0700), 0, "mkdir zram10");
    EXPECT_EQ_INT(mkdir(sda_dir, 0700), 0, "mkdir sda (non-zram)");
    EXPECT_EQ_INT(mkdir(zram_ctrl_dir, 0700), 0, "mkdir zram_control (non-numeric)");

    /* Scenario A: OK pressure (25% swap used, 3.0x aggregate ZRAM ratio) */
    EXPECT_TRUE(write_text_file(
        swaps_path,
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/zram0\tpartition\t2000000\t500000\t100\n"
        "/dev/zram2\tpartition\t2000000\t500000\t100\n"),
        "write OK swaps fixture");

    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram0_dir);
    EXPECT_TRUE(write_text_file(path_buf, "600000000 200000000 220000000 1000000000 250000000 100 5 2 0\n"),
                "write zram0 mm_stat");
    snprintf(path_buf, sizeof(path_buf), "%s/disksize", zram0_dir);
    EXPECT_TRUE(write_text_file(path_buf, "2147483648\n"), "write zram0 disksize");
    snprintf(path_buf, sizeof(path_buf), "%s/comp_algorithm", zram0_dir);
    EXPECT_TRUE(write_text_file(path_buf, "lzo [zstd] lz4\n"), "write zram0 comp_algorithm");

    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram2_dir);
    EXPECT_TRUE(write_text_file(path_buf, "300000000 100000000 110000000 1000000000 120000000 50 1 0 0\n"),
                "write zram2 mm_stat");

    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram10_dir);
    EXPECT_TRUE(write_text_file(path_buf, "0 0 0 0 0 0 0\n"), "write zram10 idle mm_stat");

    kira_zram_config_t cfg;
    kira_zram_config_default(&cfg);
    cfg.proc_swaps_path = swaps_path;
    cfg.sys_block_dir   = sysblock_dir;

    kira_zram_snapshot_t snap;
    kira_zram_err_t err = kira_zram_collect(&cfg, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect OK snapshot");
    EXPECT_EQ_U64(snap.swap_count, 2, "2 swaps collected");
    EXPECT_EQ_U64(snap.device_count, 3, "3 zram devices collected (sda & zram_control ignored)");

    /* Verify deterministic numeric sorting: zram0, zram2, zram10 */
    EXPECT_STR_EQ(snap.devices[0].name, "zram0", "device[0] is zram0");
    EXPECT_STR_EQ(snap.devices[1].name, "zram2", "device[1] is zram2");
    EXPECT_STR_EQ(snap.devices[2].name, "zram10", "device[2] is zram10");
    EXPECT_EQ_U64(snap.devices[0].disksize, 2147483648ULL, "zram0 disksize parsed");
    EXPECT_STR_EQ(snap.devices[0].comp_algorithm, "zstd", "zram0 active algo parsed");

    EXPECT_EQ_U64(snap.total_swap_kb, 4000000, "total swap KiB");
    EXPECT_EQ_U64(snap.used_swap_kb, 1000000, "used swap KiB");
    EXPECT_EQ_U64(snap.free_swap_kb, 3000000, "free swap KiB");
    EXPECT_NEAR(snap.total_swap_utilization_pct, 25.0, 1e-6, "total swap utilization 25%");
    EXPECT_NEAR(snap.aggregate_compression_ratio, 3.0, 1e-6, "aggregate compression ratio 3.0x");
    EXPECT_EQ_U64(snap.total_memory_saved_bytes, 570000000ULL, "aggregate memory saved bytes");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_OK, "pressure is OK");

    char summary[256];
    int slen = kira_zram_format_summary(&snap, summary, sizeof(summary));
    EXPECT_TRUE(slen > 0 && strstr(summary, "Pressure=OK") != NULL, "summary contains Pressure=OK");
    EXPECT_TRUE(strstr(summary, "ratio=3.00x") != NULL, "summary contains ratio=3.00x");

    /* Scenario B: MODERATE pressure via swap utilization (60% >= 50%) */
    EXPECT_TRUE(write_text_file(
        swaps_path,
        "Filename Type Size Used Priority\n"
        "/dev/zram0 partition 2000000 1200000 100\n"),
        "write MODERATE swaps fixture");
    err = kira_zram_collect(&cfg, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect MODERATE swap snapshot");
    EXPECT_NEAR(snap.total_swap_utilization_pct, 60.0, 1e-6, "swap utilization 60%");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_MODERATE, "pressure is MODERATE");

    /* Scenario C: CRITICAL pressure via swap utilization (85% >= 80%) */
    EXPECT_TRUE(write_text_file(
        swaps_path,
        "Filename Type Size Used Priority\n"
        "/dev/zram0 partition 2000000 1700000 100\n"),
        "write CRITICAL swaps fixture");
    err = kira_zram_collect(&cfg, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect CRITICAL swap snapshot");
    EXPECT_NEAR(snap.total_swap_utilization_pct, 85.0, 1e-6, "swap utilization 85%");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_CRITICAL, "pressure is CRITICAL");

    /* Scenario D: ZRAM mem_limit triggers MODERATE (75%) and CRITICAL (95%) even with low swap usage */
    EXPECT_TRUE(write_text_file(
        swaps_path,
        "Filename Type Size Used Priority\n"
        "/dev/zram0 partition 2000000 200000 100\n"),
        "write low-swap fixture");
    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram0_dir);
    EXPECT_TRUE(write_text_file(path_buf, "1500000000 700000000 750000000 1000000000 800000000 10 0 0 0\n"),
                "write 75% mem_limit zram0 mm_stat");
    err = kira_zram_collect(&cfg, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect zram mem_limit MODERATE");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_MODERATE, "zram mem_limit 75% -> MODERATE");

    EXPECT_TRUE(write_text_file(path_buf, "1900000000 900000000 950000000 1000000000 960000000 10 0 0 0\n"),
                "write 95% mem_limit zram0 mm_stat");
    err = kira_zram_collect(&cfg, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect zram mem_limit CRITICAL");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_CRITICAL, "zram mem_limit 95% -> CRITICAL");

    /* Scenario E: Custom thresholds & invalid config validation */
    kira_zram_config_t custom = cfg;
    custom.moderate_zram_mem_pct = 96.0;
    custom.critical_zram_mem_pct = 99.0;
    err = kira_zram_collect(&custom, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_OK, "collect with custom relaxed thresholds");
    EXPECT_EQ_INT(snap.pressure, KIRA_MEM_PRESSURE_OK, "custom thresholds downgrade 95% to OK");

    custom.moderate_swap_pct = 90.0;
    custom.critical_swap_pct = 50.0; /* invalid: critical < moderate */
    err = kira_zram_collect(&custom, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_INVALID, "invalid threshold ordering rejected");

    /* Scenario F: Missing paths return ERR_NOT_FOUND */
    kira_zram_config_t missing = cfg;
    missing.proc_swaps_path = "/tmp/kira_zram_nonexistent_swaps_file";
    err = kira_zram_collect(&missing, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_NOT_FOUND, "missing swaps file returns NOT_FOUND");

    missing = cfg;
    missing.sys_block_dir = "/tmp/kira_zram_nonexistent_sysblock_dir";
    err = kira_zram_collect(&missing, &snap);
    EXPECT_EQ_INT(err, KIRA_ZRAM_ERR_NOT_FOUND, "missing sys_block_dir returns NOT_FOUND");

    /* Clean up all temporary files and directories */
    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram0_dir);
    (void)unlink(path_buf);
    snprintf(path_buf, sizeof(path_buf), "%s/disksize", zram0_dir);
    (void)unlink(path_buf);
    snprintf(path_buf, sizeof(path_buf), "%s/comp_algorithm", zram0_dir);
    (void)unlink(path_buf);
    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram2_dir);
    (void)unlink(path_buf);
    snprintf(path_buf, sizeof(path_buf), "%s/mm_stat", zram10_dir);
    (void)unlink(path_buf);
    (void)unlink(swaps_path);
    (void)rmdir(zram0_dir);
    (void)rmdir(zram2_dir);
    (void)rmdir(zram10_dir);
    (void)rmdir(sda_dir);
    (void)rmdir(zram_ctrl_dir);
    (void)rmdir(sysblock_dir);
    (void)rmdir(root);
}

/* --------------------------------------------------------------------------
 * 5. RFC-W11 Extended Memory Pressure & ZRAM Compression-Collapse Telemetry
 * -------------------------------------------------------------------------- */

static void test_parse_psi_mem(void) {
    double some10 = -1.0;
    double full10 = -1.0;

    const char *psi_sample =
        "some avg10=12.34 avg60=5.67 avg300=1.23 total=9876543\n"
        "full avg10=4.56 avg60=2.34 avg300=0.78 total=123456\n";
    EXPECT_EQ_INT(kira_zram_parse_psi_mem(psi_sample, &some10, &full10), 0,
                  "parse synthetic PSI memory text");
    EXPECT_NEAR(some10, 12.34, 1e-6, "psi some avg10 = 12.34");
    EXPECT_NEAR(full10, 4.56, 1e-6, "psi full avg10 = 4.56");

    const char *psi_zero_crlf =
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\r\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\r\n";
    EXPECT_EQ_INT(kira_zram_parse_psi_mem(psi_zero_crlf, &some10, &full10), 0,
                  "parse zero CRLF PSI memory text");
    EXPECT_NEAR(some10, 0.0, 1e-6, "psi zero some avg10");
    EXPECT_NEAR(full10, 0.0, 1e-6, "psi zero full avg10");

    EXPECT_EQ_INT(kira_zram_parse_psi_mem(NULL, &some10, &full10), -1,
                  "NULL PSI buffer returns -1");
    EXPECT_EQ_INT(kira_zram_parse_psi_mem("garbage line\n", &some10, &full10), -1,
                  "malformed PSI buffer returns -1");
    EXPECT_EQ_INT(kira_zram_parse_psi_mem("some avg10=-1.5 avg60=0.00\n", &some10, &full10), -1,
                  "negative PSI avg10 rejected");
}

static void test_compression_collapse_and_collect_ext(void) {
    char root_tmpl[] = "/tmp/kira_zram_ext_XXXXXX";
    char *root = mkdtemp(root_tmpl);
    EXPECT_TRUE(root != NULL, "create temp ext test directory");
    if (root == NULL) {
        return;
    }

    char swaps_path[256];
    char sysblock_dir[256];
    char zram0_dir[384];
    char mm_path[512];

    snprintf(swaps_path, sizeof(swaps_path), "%s/swaps", root);
    snprintf(sysblock_dir, sizeof(sysblock_dir), "%s/sys_block", root);
    snprintf(zram0_dir, sizeof(zram0_dir), "%s/zram0", sysblock_dir);
    snprintf(mm_path, sizeof(mm_path), "%s/mm_stat", zram0_dir);

    EXPECT_EQ_INT(mkdir(sysblock_dir, 0700), 0, "mkdir ext sys_block");
    EXPECT_EQ_INT(mkdir(zram0_dir, 0700), 0, "mkdir ext zram0");
    EXPECT_TRUE(write_text_file(
        swaps_path,
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/zram0\tpartition\t2000000\t200000\t100\n"),
        "write ext swaps fixture");

    kira_zram_config_t cfg;
    kira_zram_config_default(&cfg);
    cfg.proc_swaps_path = swaps_path;
    cfg.sys_block_dir   = sysblock_dir;

    kira_zram_snapshot_t snap;
    kira_mem_pressure_ext_t ext;

    /* Case 1: Healthy ZRAM (huge_pages_pct = 5%, eff = 2.5x) -> no collapse */
    /* orig = 4096000 (1000 pages), compr = 1500000, mem_used = 1638400 (eff=2.5), huge_pages = 50 (5%) */
    EXPECT_TRUE(write_text_file(mm_path, "4096000 1500000 1638400 0 2000000 10 0 50 0\n"),
                "write healthy zram0 mm_stat");
    EXPECT_EQ_INT(kira_zram_collect_ext(&cfg, &snap, &ext), KIRA_ZRAM_OK,
                  "collect_ext healthy fixture");
    EXPECT_NEAR(ext.huge_pages_pct, 5.0, 1e-4, "healthy huge_pages_pct = 5.0%");
    EXPECT_TRUE(!ext.compression_collapse, "healthy ZRAM does not trigger compression_collapse");

    /* Case 2: huge_pages_pct > 25.0 triggers compression_collapse */
    /* orig = 4096000 (1000 pages), mem_used = 2048000 (eff=2.0), huge_pages = 300 (30%) */
    EXPECT_TRUE(write_text_file(mm_path, "4096000 1800000 2048000 0 2200000 5 0 300 10\n"),
                "write high huge_pages zram0 mm_stat");
    EXPECT_EQ_INT(kira_zram_collect_ext(&cfg, &snap, &ext), KIRA_ZRAM_OK,
                  "collect_ext high huge_pages fixture");
    EXPECT_NEAR(ext.huge_pages_pct, 30.0, 1e-4, "high huge_pages_pct = 30.0%");
    EXPECT_TRUE(ext.compression_collapse, "huge_pages_pct > 25% triggers compression_collapse");

    /* Case 3: low efficiency (0 < eff < 1.3) triggers compression_collapse even with 0 huge_pages */
    /* orig = 4096000, mem_used = 3600000 (eff = 1.1378), huge_pages = 0 */
    EXPECT_TRUE(write_text_file(mm_path, "4096000 3400000 3600000 0 3800000 0 0 0 0\n"),
                "write low-efficiency zram0 mm_stat");
    EXPECT_EQ_INT(kira_zram_collect_ext(&cfg, &snap, &ext), KIRA_ZRAM_OK,
                  "collect_ext low-efficiency fixture");
    EXPECT_NEAR(ext.huge_pages_pct, 0.0, 1e-6, "low-eff huge_pages_pct = 0.0%");
    EXPECT_TRUE(ext.compression_collapse, "eff < 1.3 triggers compression_collapse");

    /* Case 4: Fail-soft when sys_block_dir is absent */
    kira_zram_config_t missing = cfg;
    missing.sys_block_dir = "/tmp/kira_zram_ext_nonexistent_sysblock";
    EXPECT_EQ_INT(kira_zram_collect_ext(&missing, &snap, &ext), KIRA_ZRAM_OK,
                  "collect_ext fail-softs cleanly when sys_block_dir absent");
    EXPECT_NEAR(ext.huge_pages_pct, 0.0, 1e-6, "absent sys_block -> huge_pages_pct 0.0");
    EXPECT_TRUE(!ext.compression_collapse, "absent sys_block -> no compression_collapse");

    /* Case 5: Live system kira_zram_collect_ext() */
    EXPECT_EQ_INT(kira_zram_collect_ext(NULL, &snap, &ext), KIRA_ZRAM_OK,
                  "live kira_zram_collect_ext succeeds");
    EXPECT_TRUE(ext.commit_limit_kb > 0, "live /proc/meminfo CommitLimit > 0");
    EXPECT_TRUE(ext.committed_as_kb > 0, "live /proc/meminfo Committed_AS > 0");
    if (ext.psi_available) {
        EXPECT_TRUE(ext.psi_some_avg10 >= 0.0 && ext.psi_full_avg10 >= 0.0,
                    "live PSI avg10 values are non-negative");
    }

    /* Case 6: Invalid argument check */
    EXPECT_EQ_INT(kira_zram_collect_ext(NULL, &snap, NULL), KIRA_ZRAM_ERR_INVALID,
                  "NULL out_ext returns ERR_INVALID");

    (void)unlink(mm_path);
    (void)unlink(swaps_path);
    (void)rmdir(zram0_dir);
    (void)rmdir(sysblock_dir);
    (void)rmdir(root);
}

static void test_format_ext_kv(void) {
    kira_zram_snapshot_t snap;
    kira_mem_pressure_ext_t ext;
    memset(&snap, 0, sizeof(snap));
    memset(&ext, 0, sizeof(ext));

    snap.device_count = 2;
    snap.pressure = KIRA_MEM_PRESSURE_MODERATE;
    snap.aggregate_mem_efficiency_ratio = 2.45;

    ext.psi_available = true;
    ext.psi_some_avg10 = 12.34;
    ext.psi_full_avg10 = 4.56;
    ext.huge_pages_pct = 8.50;
    ext.compression_collapse = false;

    char buf[256];
    int n = kira_zram_format_ext_kv(&snap, &ext, buf, sizeof(buf));
    EXPECT_TRUE(n > 0 && (size_t)n < sizeof(buf), "format_ext_kv returns positive length");
    EXPECT_TRUE(strstr(buf, "psi_some10=12.34") != NULL, "kv contains psi_some10=12.34");
    EXPECT_TRUE(strstr(buf, "psi_full10=4.56") != NULL, "kv contains psi_full10=4.56");
    EXPECT_TRUE(strstr(buf, "zram_devs=2") != NULL, "kv contains zram_devs=2");
    EXPECT_TRUE(strstr(buf, "zram_pressure=MODERATE") != NULL, "kv contains zram_pressure=MODERATE");
    EXPECT_TRUE(strstr(buf, "zram_eff=2.45") != NULL, "kv contains zram_eff=2.45");
    EXPECT_TRUE(strstr(buf, "huge_pages_pct=8.50") != NULL, "kv contains huge_pages_pct=8.50");
    EXPECT_TRUE(strstr(buf, "compression_collapse=0") != NULL, "kv contains compression_collapse=0");

    /* PSI unavailable + compression_collapse=1 */
    snap.device_count = 1;
    snap.pressure = KIRA_MEM_PRESSURE_CRITICAL;
    snap.aggregate_mem_efficiency_ratio = 1.10;
    ext.psi_available = false;
    ext.huge_pages_pct = 31.25;
    ext.compression_collapse = true;

    n = kira_zram_format_ext_kv(&snap, &ext, buf, sizeof(buf));
    EXPECT_TRUE(n > 0, "format_ext_kv collapse returns positive length");
    EXPECT_TRUE(strstr(buf, "psi_some10=n/a") != NULL, "kv contains psi_some10=n/a");
    EXPECT_TRUE(strstr(buf, "psi_full10=n/a") != NULL, "kv contains psi_full10=n/a");
    EXPECT_TRUE(strstr(buf, "zram_pressure=CRITICAL") != NULL, "kv contains zram_pressure=CRITICAL");
    EXPECT_TRUE(strstr(buf, "compression_collapse=1") != NULL, "kv contains compression_collapse=1");

    /* Invalid arguments */
    EXPECT_EQ_INT(kira_zram_format_ext_kv(NULL, &ext, buf, sizeof(buf)), -1, "NULL snap returns -1");
    EXPECT_EQ_INT(kira_zram_format_ext_kv(&snap, NULL, buf, sizeof(buf)), -1, "NULL ext returns -1");
    EXPECT_EQ_INT(kira_zram_format_ext_kv(&snap, &ext, NULL, sizeof(buf)), -1, "NULL buf returns -1");
    EXPECT_EQ_INT(kira_zram_format_ext_kv(&snap, &ext, buf, 0), -1, "zero cap returns -1");
}

static void test_vmstat_large_streaming(void) {
    char root_tmpl[] = "/tmp/kira_zram_vmstat_XXXXXX";
    char *root = mkdtemp(root_tmpl);
    EXPECT_TRUE(root != NULL, "create temp vmstat test directory");
    if (root == NULL) {
        return;
    }

    char vmstat_path[384];
    snprintf(vmstat_path, sizeof(vmstat_path), "%s/vmstat", root);

    FILE *fp = fopen(vmstat_path, "w");
    EXPECT_TRUE(fp != NULL, "open synthetic large vmstat file for writing");
    if (fp != NULL) {
        /* Write >40 KB of synthetic vmstat lines before pgmajfault */
        for (int i = 0; i < 1600; ++i) {
            fprintf(fp, "nr_synthetic_vmstat_counter_%04d %d\n", i, i * 17);
        }
        fprintf(fp, "pgmajfault 987654321\n");
        fprintf(fp, "pgsteal_kswapd 42\n");
        fclose(fp);
    }

    struct stat st;
    EXPECT_EQ_INT(stat(vmstat_path, &st), 0, "stat synthetic vmstat file");
    EXPECT_TRUE(st.st_size > 32768, "synthetic vmstat file exceeds 32 KB");

    uint64_t pgmajfault = 0;
    EXPECT_TRUE(kira_zram_parse_proc_u64_file(vmstat_path, "pgmajfault", &pgmajfault),
                "stream-parse pgmajfault past 32 KB boundary");
    EXPECT_EQ_U64(pgmajfault, 987654321ULL, "parsed pgmajfault exact value past 32 KB");

    uint64_t missing_val = 0;
    EXPECT_TRUE(!kira_zram_parse_proc_u64_file(vmstat_path, "nonexistent_key", &missing_val),
                "missing key returns false");
    EXPECT_TRUE(!kira_zram_parse_proc_u64_file("/tmp/kira_zram_no_such_vmstat", "pgmajfault", &missing_val),
                "nonexistent vmstat file returns false");

    (void)unlink(vmstat_path);
    (void)rmdir(root);
}

/* --------------------------------------------------------------------------
 * 6. Wave 12 N16 KiraMemBudget & Sysfs Name Validation
 * -------------------------------------------------------------------------- */

static void test_compute_mem_budget(void) {
    const uint64_t mib = 1024ULL * 1024ULL;
    const uint64_t gib = 1024ULL * mib;
    kira_zram_budget_t b;

    /* Reject NULL out and RAM < 512 MiB */
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(4ULL * gib, NULL), -1,
                  "NULL out rejected with -1");
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(0, &b), -1,
                  "0 bytes RAM rejected with -1");
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(512ULL * mib - 1ULL, &b), -1,
                  "512 MiB - 1 rejected with -1");
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(256ULL * mib, &b), -1,
                  "256 MiB RAM rejected with -1");

    /* Exact lower boundary: 512 MiB -> 256 MiB zram */
    memset(&b, 0xAA, sizeof(b));
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(512ULL * mib, &b), 0,
                  "512 MiB RAM accepted");
    EXPECT_EQ_U64(b.total_ram_bytes, 512ULL * mib, "512 MiB total_ram_bytes");
    EXPECT_EQ_U64(b.zram_disksize_bytes, 256ULL * mib, "512 MiB -> 256 MiB zram");
    EXPECT_EQ_U64(b.mglru_min_ttl_ms, 1000ULL, "mglru_min_ttl_ms = 1000");
    EXPECT_EQ_INT((int)b.swappiness, 60, "swappiness = 60");
    EXPECT_TRUE(b.swappiness <= 100, "swappiness <= 100");
    EXPECT_STR_EQ(b.comp_algo, "zstd", "comp_algo = zstd");

    /* Typical desktop: 8 GiB -> 4 GiB zram */
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(8ULL * gib, &b), 0,
                  "8 GiB RAM accepted");
    EXPECT_EQ_U64(b.total_ram_bytes, 8ULL * gib, "8 GiB total_ram_bytes");
    EXPECT_EQ_U64(b.zram_disksize_bytes, 4ULL * gib, "8 GiB -> 4 GiB zram");
    EXPECT_EQ_U64(b.mglru_min_ttl_ms, 1000ULL, "8 GiB mglru_min_ttl_ms = 1000");
    EXPECT_EQ_INT((int)b.swappiness, 60, "8 GiB swappiness = 60");
    EXPECT_STR_EQ(b.comp_algo, "zstd", "8 GiB comp_algo = zstd");

    /* Exact upper boundary: 16 GiB -> 8 GiB zram */
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(16ULL * gib, &b), 0,
                  "16 GiB RAM accepted");
    EXPECT_EQ_U64(b.zram_disksize_bytes, 8ULL * gib, "16 GiB -> 8 GiB zram");

    /* Above upper clamp: 64 GiB -> clamped to 8 GiB */
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(64ULL * gib, &b), 0,
                  "64 GiB RAM accepted");
    EXPECT_EQ_U64(b.total_ram_bytes, 64ULL * gib, "64 GiB total_ram_bytes");
    EXPECT_EQ_U64(b.zram_disksize_bytes, 8ULL * gib, "64 GiB clamped to 8 GiB zram");

    /* Extreme UINT64_MAX -> no overflow, clamped to 8 GiB */
    EXPECT_EQ_INT(kira_zram_compute_mem_budget(UINT64_MAX, &b), 0,
                  "UINT64_MAX RAM accepted without overflow");
    EXPECT_EQ_U64(b.zram_disksize_bytes, 8ULL * gib, "UINT64_MAX clamped to 8 GiB zram");
}

static void test_validate_sysfs_name(void) {
    /* Valid names: zram[0-9]{1,2} */
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0"), 0, "zram0 valid");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram9"), 0, "zram9 valid");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram10"), 0, "zram10 valid");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram99"), 0, "zram99 valid");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram00"), 0, "zram00 valid");

    /* Invalid names: NULL, empty, prefix/length, path traversal, control chars */
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name(NULL), -1, "NULL rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name(""), -1, "empty string rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram"), -1, "missing digit rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram100"), -1, "3 digits rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0a"), -1, "trailing alpha rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("ZRAM0"), -1, "uppercase rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("sda0"), -1, "non-zram prefix rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("/dev/zram0"), -1, "leading slash path rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0/"), -1, "trailing slash rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0/mm_stat"), -1, "subpath rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("../zram0"), -1, "dot-dot prefix rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram.."), -1, "dot-dot suffix rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name(".."), -1, "bare dot-dot rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0\n"), -1, "newline control char rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0\x01"), -1, "SOH control char rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram0 "), -1, "trailing space rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name(" zram0"), -1, "leading space rejected");
    EXPECT_EQ_INT(kira_zram_validate_sysfs_name("zram-1"), -1, "negative index rejected");
}

/* --------------------------------------------------------------------------
 * 7. RFC-W23-T1 N22 KiraCryptSwap Part 1 — RAM-Only Zstd & /proc/swaps Auditor
 * -------------------------------------------------------------------------- */

static void test_enforce_ram_only_policy(void) {
    /* Only writeback_enabled == 0 and exact "zstd" is permitted */
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "zstd"), 0,
                  "RAM-only zstd policy passes");

    /* Writeback enabled (non-zero) must fail closed (blocks CVE-2026-89718) */
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(1, "zstd"), -1,
                  "writeback_enabled=1 rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(-1, "zstd"), -1,
                  "writeback_enabled=-1 rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(42, "zstd"), -1,
                  "writeback_enabled=42 rejected");

    /* Non-zstd, malformed, or NULL algorithms must fail closed */
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, NULL), -1,
                  "NULL comp_algo rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, ""), -1,
                  "empty comp_algo rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "lzo"), -1,
                  "lzo comp_algo rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "lz4"), -1,
                  "lz4 comp_algo rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "lzo-rle"), -1,
                  "lzo-rle comp_algo rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "ZSTD"), -1,
                  "uppercase ZSTD rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "[zstd]"), -1,
                  "bracketed [zstd] rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "zstd "), -1,
                  "trailing space zstd rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(0, "zstd\n"), -1,
                  "trailing newline zstd rejected");
    EXPECT_EQ_INT(kira_zram_enforce_ram_only_policy(1, "lz4"), -1,
                  "writeback=1 and lz4 rejected");
}

static void test_swap_audit_swaps_text(void) {
    /* Valid: header-only (no active swaps) and empty */
    EXPECT_EQ_INT(kira_swap_audit_swaps_text("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"), 0,
                  "header-only /proc/swaps passes");
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(""), 0,
                  "empty /proc/swaps passes");

    /* Valid: zram0 only */
    const char *zram_only =
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
        "/dev/zram0                              partition\t4194300\t\t1048575\t\t100\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(zram_only), 0,
                  "zram0-only /proc/swaps passes");

    /* Valid: zram + dm-crypt + /dev/mapper/crypt* with CRLF and blank lines */
    const char *all_encrypted =
        "Filename\tType\tSize\tUsed\tPriority\r\n"
        "/dev/zram0\tpartition\t4194300\t0\t100\r\n"
        "   \n"
        "/dev/dm-0\tpartition\t2097152\t512\t50\n"
        "/dev/mapper/cryptswap\tpartition\t2097152\t0\t10\n"
        "/dev/mapper/crypt\tpartition\t1048576\t0\t5";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(all_encrypted), 0,
                  "all allowed encrypted/zram swap devices pass");

    /* Fail-closed: NULL input */
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(NULL), -1,
                  "NULL swaps text fails closed");

    /* Fail-closed: plaintext /dev/sda2 */
    const char *plain_sd =
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/zram0\tpartition\t4194300\t0\t100\n"
        "/dev/sda2\tpartition\t8388608\t0\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(plain_sd), -1,
                  "plaintext /dev/sda2 fails closed");

    /* Fail-closed: plaintext /dev/nvme0n1p3 */
    const char *plain_nvme =
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/nvme0n1p3\tpartition\t4194304\t1024\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(plain_nvme), -1,
                  "plaintext /dev/nvme0n1p3 fails closed");

    /* Fail-closed: plaintext /swapfile */
    const char *plain_file =
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/zram0\tpartition\t4194300\t0\t100\n"
        "/swapfile\tfile\t2097152\t524288\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(plain_file), -1,
                  "plaintext /swapfile fails closed");

    /* Fail-closed: non-crypt /dev/mapper/ device */
    const char *mapper_plain =
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/mapper/vg0-swap\tpartition\t2097152\t0\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(mapper_plain), -1,
                  "unencrypted /dev/mapper/vg0-swap fails closed");

    /* Fail-closed: path traversal smuggling */
    const char *traversal =
        "Filename\tType\tSize\tUsed\tPriority\n"
        "/dev/zram0/../sda2\tpartition\t2097152\t0\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(traversal), -1,
                  "path traversal /dev/zram0/../sda2 fails closed");

    /* Fail-closed: fake Filename prefix */
    const char *fake_header =
        "Filename_swap\tfile\t2097152\t0\t-2\n";
    EXPECT_EQ_INT(kira_swap_audit_swaps_text(fake_header), -1,
                  "Filename_swap not skipped as header and fails closed");
}

int main(void) {
    test_defaults_and_strings();
    test_parse_swaps_buf();
    test_parse_mm_stat_and_algo();
    test_filesystem_fixtures_and_pressure();
    test_parse_psi_mem();
    test_compression_collapse_and_collect_ext();
    test_format_ext_kv();
    test_vmstat_large_streaming();
    test_compute_mem_budget();
    test_validate_sysfs_name();
    test_enforce_ram_only_policy();
    test_swap_audit_swaps_text();

    printf("test_zram: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
