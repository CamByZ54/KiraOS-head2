#ifndef KIRA_CGROUP_IO_H
#define KIRA_CGROUP_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes returned by kira_cgio_* functions */
#define KIRA_CGIO_OK            0
#define KIRA_CGIO_ERR_INVALID  -1
#define KIRA_CGIO_ERR_PARSE    -2
#define KIRA_CGIO_ERR_RANGE    -3
#define KIRA_CGIO_ERR_NOSPC    -4
#define KIRA_CGIO_ERR_IO       -5
#define KIRA_CGIO_ERR_NOTFOUND -6

/* cgroup v2 io.max / io.weight limits and defaults */
#define KIRA_CGIO_MAX_UNLIMITED      UINT64_MAX
#define KIRA_CGIO_DELAY_BLOCKED      UINT64_MAX
#define KIRA_CGIO_WEIGHT_MIN         1U
#define KIRA_CGIO_WEIGHT_DEFAULT     100U
#define KIRA_CGIO_WEIGHT_MAX         10000U
#define KIRA_CGIO_MAX_RULES          32U
#define KIRA_CGIO_DEFAULT_BURST_MS   1000U
#define KIRA_CGIO_NVME_MAJOR_DEFAULT 259U

/* Linux block device major:minor pair (e.g. 259:0 for NVMe) */
typedef struct {
    uint32_t major;
    uint32_t minor;
} kira_cgio_dev_t;

/* Parsed representation of a single cgroup v2 io.max rule line */
typedef struct {
    kira_cgio_dev_t dev;
    uint64_t        rbps;   /* Read bytes/sec or KIRA_CGIO_MAX_UNLIMITED */
    uint64_t        wbps;   /* Write bytes/sec or KIRA_CGIO_MAX_UNLIMITED */
    uint64_t        riops;  /* Read IOPS or KIRA_CGIO_MAX_UNLIMITED */
    uint64_t        wiops;  /* Write IOPS or KIRA_CGIO_MAX_UNLIMITED */
} kira_cgio_io_max_rule_t;

/* Multi-device io.max table */
typedef struct {
    kira_cgio_io_max_rule_t rules[KIRA_CGIO_MAX_RULES];
    size_t                  count;
} kira_cgio_io_max_table_t;

/* Single cgroup v2 io.weight entry ("default <w>" or "<MAJ>:<MIN> <w>") */
typedef struct {
    bool            is_default;
    kira_cgio_dev_t dev;
    uint32_t        weight; /* Always clamped to [1, 10000] */
} kira_cgio_io_weight_entry_t;

/* Multi-line cgroup v2 io.weight table */
typedef struct {
    bool                        has_default;
    uint32_t                    default_weight;
    kira_cgio_io_weight_entry_t overrides[KIRA_CGIO_MAX_RULES];
    size_t                      override_count;
} kira_cgio_io_weight_table_t;

/* Single token-bucket channel using millitoken integer accounting */
typedef struct {
    uint64_t rate_per_sec;   /* Tokens/sec, or KIRA_CGIO_MAX_UNLIMITED */
    uint64_t capacity_milli; /* Max burst capacity in millitokens (tokens * 1000) */
    uint64_t tokens_milli;   /* Available balance in millitokens */
    uint64_t last_ms;        /* Last refill timestamp in milliseconds */
} kira_cgio_channel_t;

/* Telemetry counters for a dual token-bucket throttler */
typedef struct {
    uint64_t allowed_ops;
    uint64_t throttled_ops;
    uint64_t allowed_read_bytes;
    uint64_t allowed_write_bytes;
    uint64_t total_delay_ms;
    uint64_t max_delay_ms;
} kira_cgio_bucket_stats_t;

/* Dual (bandwidth + IOPS, read + write) token-bucket NVMe throttler */
typedef struct {
    kira_cgio_io_max_rule_t  rule;
    uint64_t                 burst_ms;
    kira_cgio_channel_t      read_bps;
    kira_cgio_channel_t      write_bps;
    kira_cgio_channel_t      read_iops;
    kira_cgio_channel_t      write_iops;
    kira_cgio_bucket_stats_t stats;
} kira_cgio_bucket_t;

/* KiraOS workload classes for NVMe I/O prioritization */
typedef enum {
    KIRA_CGIO_CLASS_AAA_GAME    = 0,
    KIRA_CGIO_CLASS_INTERACTIVE = 1,
    KIRA_CGIO_CLASS_SYSTEM      = 2,
    KIRA_CGIO_CLASS_BACKGROUND  = 3,
    KIRA_CGIO_CLASS_COUNT       = 4
} kira_cgio_class_t;

/* KiraOS NVMe I/O policy operating modes */
typedef enum {
    KIRA_CGIO_MODE_BALANCED      = 0,
    KIRA_CGIO_MODE_AAA_GAMING    = 1,
    KIRA_CGIO_MODE_BATTERY_SAVER = 2
} kira_cgio_mode_t;

/* Per-class policy state combining io.max, io.weight, and live bucket */
typedef struct {
    kira_cgio_io_max_rule_t rule;
    uint32_t                weight;
    kira_cgio_bucket_t      bucket;
} kira_cgio_class_policy_t;

/* NVMe Bandwidth & IOPS Throttler Policy Engine */
typedef struct {
    kira_cgio_dev_t          nvme_dev;
    kira_cgio_mode_t         mode;
    uint64_t                 burst_ms;
    kira_cgio_class_policy_t classes[KIRA_CGIO_CLASS_COUNT];
} kira_cgio_policy_engine_t;

/* Clamps a raw weight value into the Linux cgroup v2 range [1, 10000]. */
uint32_t kira_cgio_clamp_weight(int64_t raw_weight);

/* Initializes an io.max rule for dev with all four limits set to unlimited. */
void kira_cgio_rule_init_unlimited(kira_cgio_io_max_rule_t *rule,
                                   uint32_t major,
                                   uint32_t minor);

/* Parses a single cgroup v2 io.max line:
 *   "259:0 rbps=104857600 wbps=52428800 riops=4000 wiops=max"
 * Omitted keys default to KIRA_CGIO_MAX_UNLIMITED.
 */
int kira_cgio_parse_io_max_line(const char *line, kira_cgio_io_max_rule_t *out_rule);

/* Formats a single cgroup v2 io.max line into out_buf (NUL-terminated).
 * Returns number of bytes written (excluding NUL), or negative KIRA_CGIO_ERR_*.
 */
int kira_cgio_format_io_max_line(const kira_cgio_io_max_rule_t *rule,
                                 char *out_buf,
                                 size_t out_size);

/* Parses a multi-line io.max text buffer into a table. */
int kira_cgio_parse_io_max_table(const char *text, kira_cgio_io_max_table_t *out_table);

/* Formats a multi-line io.max table into out_buf (NUL-terminated). */
int kira_cgio_format_io_max_table(const kira_cgio_io_max_table_t *table,
                                  char *out_buf,
                                  size_t out_size);

/* Parses a single cgroup v2 io.weight line:
 *   "default 100" or "259:0 500"
 * Numeric weights are clamped into [1, 10000].
 */
int kira_cgio_parse_io_weight_line(const char *line,
                                   kira_cgio_io_weight_entry_t *out_entry);

/* Formats a single cgroup v2 io.weight line into out_buf (NUL-terminated). */
int kira_cgio_format_io_weight_line(const kira_cgio_io_weight_entry_t *entry,
                                    char *out_buf,
                                    size_t out_size);

/* Parses a multi-line io.weight text buffer into a table. */
int kira_cgio_parse_io_weight_table(const char *text,
                                    kira_cgio_io_weight_table_t *out_table);

/* Formats a multi-line io.weight table into out_buf (NUL-terminated). */
int kira_cgio_format_io_weight_table(const kira_cgio_io_weight_table_t *table,
                                     char *out_buf,
                                     size_t out_size);

/* Resolves effective io.weight for a given device from a weight table. */
uint32_t kira_cgio_weight_table_resolve(const kira_cgio_io_weight_table_t *table,
                                        uint32_t major,
                                        uint32_t minor);

/* Initializes a dual token-bucket throttler from an io.max rule.
 * burst_ms == 0 selects KIRA_CGIO_DEFAULT_BURST_MS (1000 ms).
 */
int kira_cgio_bucket_init(kira_cgio_bucket_t *bucket,
                          const kira_cgio_io_max_rule_t *rule,
                          uint64_t burst_ms,
                          uint64_t now_ms);

/* Reconfigures limits on an existing bucket without discarding stats. */
int kira_cgio_bucket_reconfigure(kira_cgio_bucket_t *bucket,
                                 const kira_cgio_io_max_rule_t *rule,
                                 uint64_t burst_ms,
                                 uint64_t now_ms);

/* Refills all token channels to full burst capacity at now_ms. */
void kira_cgio_bucket_reset(kira_cgio_bucket_t *bucket, uint64_t now_ms);

/* Attempts to consume bandwidth (bytes) and 1 IOPS token at now_ms.
 * Returns:
 *   0                       -> I/O allowed immediately (tokens deducted)
 *   delay_ms (> 0)          -> I/O throttled; caller must wait delay_ms ms
 *   KIRA_CGIO_DELAY_BLOCKED -> Limit is 0 (permanently blocked) or invalid bucket
 */
uint64_t kira_cgio_bucket_consume(kira_cgio_bucket_t *bucket,
                                  uint64_t now_ms,
                                  uint64_t bytes,
                                  bool is_write);

/* Copies current telemetry counters from bucket. */
int kira_cgio_bucket_get_stats(const kira_cgio_bucket_t *bucket,
                               kira_cgio_bucket_stats_t *out_stats);

/* Initializes the KiraOS NVMe Policy Engine for a target NVMe device. */
int kira_cgio_policy_init(kira_cgio_policy_engine_t *engine,
                          uint32_t nvme_major,
                          uint32_t nvme_minor,
                          kira_cgio_mode_t mode,
                          uint64_t now_ms);

/* Switches the engine operating mode (e.g. BALANCED <-> AAA_GAMING). */
int kira_cgio_policy_set_mode(kira_cgio_policy_engine_t *engine,
                              kira_cgio_mode_t mode,
                              uint64_t now_ms);

/* Overrides the io.max rule and io.weight for a specific workload class. */
int kira_cgio_policy_set_class_rule(kira_cgio_policy_engine_t *engine,
                                    kira_cgio_class_t cls,
                                    const kira_cgio_io_max_rule_t *rule,
                                    int64_t raw_weight,
                                    uint64_t now_ms);

/* Evaluates an I/O request against the workload class's dual token bucket. */
uint64_t kira_cgio_policy_consume(kira_cgio_policy_engine_t *engine,
                                  kira_cgio_class_t cls,
                                  uint64_t now_ms,
                                  uint64_t bytes,
                                  bool is_write);

/* Renders the cgroup v2 io.max string for a workload class. */
int kira_cgio_policy_render_io_max(const kira_cgio_policy_engine_t *engine,
                                   kira_cgio_class_t cls,
                                   char *out_buf,
                                   size_t out_size);

/* Renders the cgroup v2 io.weight string for a workload class. */
int kira_cgio_policy_render_io_weight(const kira_cgio_policy_engine_t *engine,
                                      kira_cgio_class_t cls,
                                      char *out_buf,
                                      size_t out_size);

/* Writes io.max and io.weight files into a cgroup directory path. */
int kira_cgio_policy_apply_cgroup_dir(const kira_cgio_policy_engine_t *engine,
                                      kira_cgio_class_t cls,
                                      const char *cgroup_dir);

/* Reads and parses io.max from a file path on disk. */
int kira_cgio_read_io_max_file(const char *path, kira_cgio_io_max_table_t *out_table);

/* Reads and parses io.weight from a file path on disk. */
int kira_cgio_read_io_weight_file(const char *path,
                                  kira_cgio_io_weight_table_t *out_table);

/* Human-readable names for workload classes and policy modes. */
const char *kira_cgio_class_name(kira_cgio_class_t cls);
const char *kira_cgio_mode_name(kira_cgio_mode_t mode);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CGROUP_IO_H */
