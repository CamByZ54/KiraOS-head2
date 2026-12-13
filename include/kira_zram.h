#ifndef KIRA_ZRAM_H
#define KIRA_ZRAM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_ZRAM_VERSION          "1.7.0"
#define KIRA_ZRAM_DEFAULT_SWAPS    "/proc/swaps"
#define KIRA_ZRAM_DEFAULT_SYSBLOCK "/sys/block"

#define KIRA_ZRAM_MAX_SWAPS        32
#define KIRA_ZRAM_MAX_DEVICES      16
#define KIRA_ZRAM_PATH_MAX         256
#define KIRA_ZRAM_NAME_MAX         32
#define KIRA_ZRAM_ALGO_MAX         32
#define KIRA_ZRAM_REASON_MAX       128

/* Default memory-pressure thresholds (percentage 0.0 - 100.0). */
#define KIRA_ZRAM_DEFAULT_MODERATE_SWAP_PCT     50.0
#define KIRA_ZRAM_DEFAULT_CRITICAL_SWAP_PCT     80.0
#define KIRA_ZRAM_DEFAULT_MODERATE_MEM_PCT      70.0
#define KIRA_ZRAM_DEFAULT_CRITICAL_MEM_PCT      90.0

/* --------------------------------------------------------------------------
 * Status Codes & Enumerations
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_ZRAM_OK            =  0,
    KIRA_ZRAM_ERR_INVALID   = -1,
    KIRA_ZRAM_ERR_IO        = -2,
    KIRA_ZRAM_ERR_PARSE     = -3,
    KIRA_ZRAM_ERR_NOT_FOUND = -4,
    KIRA_ZRAM_ERR_OVERFLOW  = -5
} kira_zram_err_t;

typedef enum {
    KIRA_SWAP_TYPE_UNKNOWN   = 0,
    KIRA_SWAP_TYPE_PARTITION = 1,
    KIRA_SWAP_TYPE_FILE      = 2
} kira_swap_type_t;

typedef enum {
    KIRA_MEM_PRESSURE_OK       = 0,
    KIRA_MEM_PRESSURE_MODERATE = 1,
    KIRA_MEM_PRESSURE_CRITICAL = 2
} kira_mem_pressure_t;

/* --------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------- */

/* Single swap entry parsed from /proc/swaps. */
typedef struct {
    char             filename[KIRA_ZRAM_PATH_MAX];
    kira_swap_type_t type;
    uint64_t         size_kb;
    uint64_t         used_kb;
    int32_t          priority;
    bool             is_zram;
    double           utilization_pct;
} kira_swap_entry_t;

/* Parsed /sys/block/zram<N>/mm_stat and optional sysfs metadata. */
typedef struct {
    char     name[KIRA_ZRAM_NAME_MAX];      /* e.g. "zram0" */
    uint32_t index;                         /* numeric suffix, e.g. 0 */
    uint64_t orig_data_size;                /* uncompressed bytes */
    uint64_t compr_data_size;               /* compressed bytes */
    uint64_t mem_used_total;                /* total RAM allocated in bytes */
    uint64_t mem_limit;                     /* configured max RAM in bytes (0 = unlimited) */
    uint64_t mem_used_max;                  /* peak RAM allocated in bytes */
    uint64_t same_pages;                    /* identical-element pages */
    uint64_t pages_compacted;               /* pages freed via compaction */
    uint64_t huge_pages;                    /* incompressible pages (Linux 4.18+) */
    uint64_t huge_pages_since;              /* huge pages since reset (Linux 5.15+) */
    uint64_t disksize;                      /* optional /sys/block/zramN/disksize */
    char     comp_algorithm[KIRA_ZRAM_ALGO_MAX]; /* optional active [algo] */

    /* Derived metrics */
    double   compression_ratio;             /* orig_data_size / compr_data_size */
    double   mem_efficiency_ratio;          /* orig_data_size / mem_used_total */
    double   space_savings_pct;             /* (1 - compr/orig) * 100 */
    double   mem_limit_utilization_pct;     /* mem_used_total / mem_limit * 100 (0 if unlimited) */
    uint64_t memory_saved_bytes;            /* max(0, orig_data_size - mem_used_total) */
} kira_zram_device_t;

/* Monitor configuration (paths and pressure thresholds). */
typedef struct {
    const char *proc_swaps_path;            /* NULL -> "/proc/swaps" */
    const char *sys_block_dir;              /* NULL -> "/sys/block" */
    double      moderate_swap_pct;          /* >= triggers MODERATE */
    double      critical_swap_pct;          /* >= triggers CRITICAL */
    double      moderate_zram_mem_pct;      /* >= zram mem_limit % triggers MODERATE */
    double      critical_zram_mem_pct;      /* >= zram mem_limit % triggers CRITICAL */
} kira_zram_config_t;

/* Complete ZRAM + Swap telemetry snapshot. */
typedef struct {
    kira_swap_entry_t   swaps[KIRA_ZRAM_MAX_SWAPS];
    size_t              swap_count;

    kira_zram_device_t  devices[KIRA_ZRAM_MAX_DEVICES];
    size_t              device_count;

    /* Aggregate swap metrics */
    uint64_t            total_swap_kb;
    uint64_t            used_swap_kb;
    uint64_t            free_swap_kb;
    double              total_swap_utilization_pct;

    /* Aggregate ZRAM metrics */
    uint64_t            total_orig_data_bytes;
    uint64_t            total_compr_data_bytes;
    uint64_t            total_mem_used_bytes;
    uint64_t            total_mem_limit_bytes;
    uint64_t            total_memory_saved_bytes;
    double              aggregate_compression_ratio;
    double              aggregate_mem_efficiency_ratio;

    /* Evaluated memory pressure */
    kira_mem_pressure_t pressure;
    char                pressure_reason[KIRA_ZRAM_REASON_MAX];
} kira_zram_snapshot_t;

/* --------------------------------------------------------------------------
 * Configuration & String Helpers
 * -------------------------------------------------------------------------- */

void kira_zram_config_default(kira_zram_config_t *cfg);
const char *kira_zram_pressure_str(kira_mem_pressure_t level);
const char *kira_zram_swap_type_str(kira_swap_type_t type);
const char *kira_zram_err_str(kira_zram_err_t err);

/* --------------------------------------------------------------------------
 * Parsing APIs (Buffer & File)
 * -------------------------------------------------------------------------- */

/* Parse /proc/swaps content from an in-memory NUL-terminated buffer. */
kira_zram_err_t kira_zram_parse_swaps_buf(const char *buf,
                                          kira_swap_entry_t *out_entries,
                                          size_t max_entries,
                                          size_t *out_count);

/* Parse /proc/swaps from a file path. */
kira_zram_err_t kira_zram_parse_swaps_file(const char *path,
                                           kira_swap_entry_t *out_entries,
                                           size_t max_entries,
                                           size_t *out_count);

/* Parse /sys/block/zramN/mm_stat content from an in-memory buffer. */
kira_zram_err_t kira_zram_parse_mm_stat_buf(const char *buf,
                                            kira_zram_device_t *out_dev);

/* Parse /sys/block/zramN/mm_stat from a file path. */
kira_zram_err_t kira_zram_parse_mm_stat_file(const char *path,
                                             kira_zram_device_t *out_dev);

/* Parse active compression algorithm from comp_algorithm sysfs text (e.g. "lzo [zstd] lz4"). */
bool kira_zram_parse_comp_algorithm(const char *buf,
                                    char *out_algo,
                                    size_t out_size);

/* Scan sys_block_dir (e.g. "/sys/block") for zram[0-9]+ devices sorted by index. */
kira_zram_err_t kira_zram_scan_devices(const char *sys_block_dir,
                                       kira_zram_device_t *out_devices,
                                       size_t max_devices,
                                       size_t *out_count);

/* --------------------------------------------------------------------------
 * Analytics, Pressure Evaluation & Full Snapshot
 * -------------------------------------------------------------------------- */

/* Recompute derived metrics for a single ZRAM device. */
void kira_zram_compute_device_metrics(kira_zram_device_t *dev);

/* Evaluate pressure level and aggregate metrics on a populated snapshot. */
kira_zram_err_t kira_zram_evaluate(kira_zram_snapshot_t *snap,
                                   const kira_zram_config_t *cfg);

/* Collect full snapshot from configured paths and evaluate memory pressure. */
kira_zram_err_t kira_zram_collect(const kira_zram_config_t *cfg,
                                  kira_zram_snapshot_t *out_snap);

/* Format a concise human-readable telemetry summary into buf. Returns bytes written (excluding NUL) or -1 on error. */
int kira_zram_format_summary(const kira_zram_snapshot_t *snap,
                             char *buf,
                             size_t buf_size);

/* --------------------------------------------------------------------------
 * RFC-W11 Extended Memory Pressure & ZRAM Compression-Collapse Telemetry
 * -------------------------------------------------------------------------- */

typedef struct {
    bool     psi_available;
    double   psi_some_avg10;
    double   psi_full_avg10;
    uint64_t committed_as_kb;
    uint64_t commit_limit_kb;
    uint64_t pgmajfault;
    double   huge_pages_pct;
    bool     compression_collapse;
} kira_mem_pressure_ext_t;

int kira_zram_parse_psi_mem(const char *buf, double *some_avg10, double *full_avg10);
bool kira_zram_parse_proc_u64_file(const char *path, const char *key, uint64_t *out_val);
kira_zram_err_t kira_zram_collect_ext(const kira_zram_config_t *cfg,
                                      kira_zram_snapshot_t *out_snap,
                                      kira_mem_pressure_ext_t *out_ext);
int kira_zram_format_ext_kv(const kira_zram_snapshot_t *snap,
                            const kira_mem_pressure_ext_t *ext,
                            char *buf,
                            size_t cap);

/* --------------------------------------------------------------------------
 * Wave 12 N16 KiraMemBudget — zram0 Zstd + MGLRU Anti-Thrash Policy
 * -------------------------------------------------------------------------- */

#define KIRA_ZRAM_BUDGET_MIN_RAM_BYTES   (512ULL * 1024ULL * 1024ULL)
#define KIRA_ZRAM_BUDGET_MIN_DISK_BYTES  (256ULL * 1024ULL * 1024ULL)
#define KIRA_ZRAM_BUDGET_MAX_DISK_BYTES  (8ULL * 1024ULL * 1024ULL * 1024ULL)
#define KIRA_ZRAM_BUDGET_MGLRU_MIN_TTL   1000U
#define KIRA_ZRAM_BUDGET_SWAPPINESS      60U
#define KIRA_ZRAM_BUDGET_SWAPPINESS_MAX  100U
#define KIRA_ZRAM_BUDGET_COMP_ALGO       "zstd"

typedef struct {
    uint64_t total_ram_bytes;
    uint64_t zram_disksize_bytes;
    uint32_t mglru_min_ttl_ms;
    uint8_t  swappiness;
    char     comp_algo[16];
} kira_zram_budget_t;

/* Compute deterministic KiraMemBudget for zram0 Zstd + MGLRU anti-thrash policy.
 * Returns 0 on success, or -1 if out is NULL or total_ram_bytes < 512 MiB. */
int kira_zram_compute_mem_budget(uint64_t total_ram_bytes, kira_zram_budget_t *out);

/* Strictly validate a sysfs zram device name matching ^zram[0-9]{1,2}$.
 * Returns 0 if valid, or -1 if invalid. */
int kira_zram_validate_sysfs_name(const char *dev_name);

/* --------------------------------------------------------------------------
 * RFC-W23-T1 N22 KiraCryptSwap Part 1 — RAM-Only Zstd & /proc/swaps Auditor
 * -------------------------------------------------------------------------- */

/* Enforce RAM-only Zstd zram policy (blocks writeback races such as CVE-2026-89718).
 * Returns 0 ONLY if writeback_enabled == 0 and comp_algo is exactly "zstd", else -1. */
int kira_zram_enforce_ram_only_policy(int writeback_enabled, const char *comp_algo);

/* Fail-closed auditor for /proc/swaps-formatted text.
 * Parses line-by-line (skipping the "Filename" header) and returns 0 iff every
 * active swap device starts with "/dev/zram", "/dev/dm-", or "/dev/mapper/crypt";
 * returns -1 on NULL input, path traversal, or any plaintext swap device. */
int kira_swap_audit_swaps_text(const char *proc_swaps_text);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ZRAM_H */
