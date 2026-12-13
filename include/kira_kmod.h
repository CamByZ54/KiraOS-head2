#ifndef KIRA_KMOD_H
#define KIRA_KMOD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_KMOD_OK             0
#define KIRA_KMOD_ERR_INVALID   -1
#define KIRA_KMOD_ERR_IO        -2
#define KIRA_KMOD_ERR_SYNTAX    -3
#define KIRA_KMOD_ERR_OVERFLOW  -4
#define KIRA_KMOD_ERR_NOT_FOUND -5

/* Default Linux kernel modules pseudo-file path */
#define KIRA_KMOD_DEFAULT_PATH  "/proc/modules"

/* Fixed capacity limits (stack/static-friendly, zero external dependencies) */
#define KIRA_KMOD_NAME_MAX       64
#define KIRA_KMOD_HOLDERS_MAX   256
#define KIRA_KMOD_TAINT_MAX      16
#define KIRA_KMOD_MAX_MODULES   512

/* Module taint flag bitmask */
#define KIRA_KMOD_TAINT_NONE        0U
#define KIRA_KMOD_TAINT_PROPRIETARY (1U << 0) /* P */
#define KIRA_KMOD_TAINT_FORCED      (1U << 1) /* F */
#define KIRA_KMOD_TAINT_STAGING     (1U << 2) /* C */
#define KIRA_KMOD_TAINT_OUT_OF_TREE (1U << 3) /* O */
#define KIRA_KMOD_TAINT_UNSIGNED    (1U << 4) /* E */
#define KIRA_KMOD_TAINT_LIVEPATCH   (1U << 5) /* K */

/* Module lifecycle state as reported by /proc/modules */
typedef enum {
    KIRA_KMOD_STATE_UNKNOWN   = 0,
    KIRA_KMOD_STATE_LIVE      = 1,
    KIRA_KMOD_STATE_LOADING   = 2,
    KIRA_KMOD_STATE_UNLOADING = 3
} kira_kmod_state_t;

/* Hardware driver classification */
typedef enum {
    KIRA_KMOD_CLASS_OTHER   = 0,
    KIRA_KMOD_CLASS_GPU     = 1,
    KIRA_KMOD_CLASS_STORAGE = 2,
    KIRA_KMOD_CLASS_WIFI    = 3
} kira_kmod_class_t;

/* Single parsed /proc/modules entry */
typedef struct {
    char              name[KIRA_KMOD_NAME_MAX];
    uint64_t          size_bytes;
    int32_t           refcount;       /* -1 if '-' (CONFIG_MODULE_UNLOAD=n) */
    uint32_t          holder_count;
    char              holders[KIRA_KMOD_HOLDERS_MAX];
    kira_kmod_state_t state;
    uint64_t          load_addr;
    char              taint[KIRA_KMOD_TAINT_MAX];
    uint32_t          taint_flags;
    kira_kmod_class_t driver_class;
    uint32_t          line_number;
} kira_kmod_entry_t;

/* Aggregated inventory statistics */
typedef struct {
    size_t   total_modules;
    uint64_t total_memory_bytes;
    size_t   live_count;
    size_t   loading_count;
    size_t   unloading_count;
    size_t   gpu_count;
    size_t   storage_count;
    size_t   wifi_count;
    size_t   other_count;
    size_t   tainted_count;
    uint64_t gpu_memory_bytes;
    uint64_t storage_memory_bytes;
    uint64_t wifi_memory_bytes;
} kira_kmod_stats_t;

/* Complete kernel module inventory */
typedef struct {
    kira_kmod_entry_t entries[KIRA_KMOD_MAX_MODULES];
    size_t            count;
    size_t            skipped_malformed;
    bool              truncated;
    kira_kmod_stats_t stats;
} kira_kmod_inventory_t;

/* Initialize/reset an inventory structure */
void kira_kmod_init(kira_kmod_inventory_t *inv);

/* Classify a module name into GPU, Storage, Wi-Fi, or Other */
kira_kmod_class_t kira_kmod_classify(const char *module_name);

/* Human-readable string helpers */
const char *kira_kmod_state_str(kira_kmod_state_t state);
const char *kira_kmod_class_str(kira_kmod_class_t cls);

/* Parse a single /proc/modules line into an entry */
int kira_kmod_parse_line(const char *line, uint32_t line_number,
                         kira_kmod_entry_t *out);

/* Parse an in-memory /proc/modules text buffer */
int kira_kmod_parse_buffer(const char *buf, size_t len,
                           kira_kmod_inventory_t *inv);

/* Load and parse /proc/modules (or a custom file path if non-NULL) */
int kira_kmod_load_file(const char *path, kira_kmod_inventory_t *inv);

/* Look up a module by name (treats '-' and '_' as equivalent per Linux kmod) */
const kira_kmod_entry_t *kira_kmod_find(const kira_kmod_inventory_t *inv,
                                        const char *name);

/* Filter inventory entries by driver class; returns number written to out_ptrs */
size_t kira_kmod_filter_by_class(const kira_kmod_inventory_t *inv,
                                 kira_kmod_class_t cls,
                                 const kira_kmod_entry_t **out_ptrs,
                                 size_t max_out);

/* Filter inventory entries by lifecycle state; returns number written to out_ptrs */
size_t kira_kmod_filter_by_state(const kira_kmod_inventory_t *inv,
                                 kira_kmod_state_t state,
                                 const kira_kmod_entry_t **out_ptrs,
                                 size_t max_out);

/* Sort inventory entries in-place by memory footprint descending (tie-break by name) */
int kira_kmod_sort_by_memory_desc(kira_kmod_inventory_t *inv);

/* Format a human-readable inventory summary into buf; returns bytes written or <0 on error */
int kira_kmod_format_summary(const kira_kmod_inventory_t *inv,
                             char *buf, size_t buf_size);

/* ============================================================================
 * Kira-DriverKit: Userspace Driver Lifecycle & Hardware-Class Binding Controller
 * ============================================================================ */

/* DriverKit return codes */
#define KIRA_DK_OK                 0
#define KIRA_DK_ERR_INVALID       -1
#define KIRA_DK_ERR_FULL          -2
#define KIRA_DK_ERR_NOT_FOUND     -3
#define KIRA_DK_ERR_DUPLICATE     -4
#define KIRA_DK_ERR_UNSIGNED      -5
#define KIRA_DK_ERR_REVOKED       -6
#define KIRA_DK_ERR_FORBIDDEN_PRIV -7
#define KIRA_DK_ERR_BAD_STATE     -8
#define KIRA_DK_ERR_QUARANTINED   -9
#define KIRA_DK_ERR_OVERFLOW     -10

/* DriverKit fixed capacity limits (caller-owned, zero heap, zero static .bss) */
#define KIRA_DK_NAME_MAX                 64
#define KIRA_DK_SIGNER_MAX               64
#define KIRA_DK_HASH_LEN                 32
#define KIRA_DK_SIG_LEN                  64
#define KIRA_DK_MAX_DRIVERS              64
#define KIRA_DK_MAX_REVOKED              32
#define KIRA_DK_MAX_TOFU_PINS            16
#define KIRA_DK_DEFAULT_RESTART_BUDGET    3U
#define KIRA_DK_DEFAULT_WATCHDOG_MS   45000ULL

/* Deterministic HWID/CID match ranking (lower value = higher precedence) */
#define KIRA_DK_RANK_EXACT_SUBSYS    0x0001U
#define KIRA_DK_RANK_EXACT_VENDEV    0x0010U
#define KIRA_DK_RANK_VENDOR_CLASS    0x0100U
#define KIRA_DK_RANK_CLASS_GENERIC   0x1000U
#define KIRA_DK_RANK_NO_MATCH        0xFFFFFFFFU

/* Registry-wide policy flags */
#define KIRA_DK_POLICY_STRICT_DEFAULT     0U
#define KIRA_DK_POLICY_ALLOW_KERNEL_TIER  (1U << 0)
#define KIRA_DK_POLICY_ALLOW_TOFU_FW      (1U << 1)

/* Driver privilege capability flags */
#define KIRA_DK_PRIV_NONE            0U
#define KIRA_DK_PRIV_DEVICE_FD       (1U << 0)
#define KIRA_DK_PRIV_MMIO_BAR        (1U << 1)
#define KIRA_DK_PRIV_IOMMU_DMA       (1U << 2)
#define KIRA_DK_PRIV_IRQ_EVENTFD     (1U << 3)
#define KIRA_DK_PRIV_FW_LOAD         (1U << 4)

/* Forbidden host privileges (fail-closed rejected for userspace drivers) */
#define KIRA_DK_PRIV_RAW_IOPORT      (1U << 16)
#define KIRA_DK_PRIV_KERNEL_MEM      (1U << 17)
#define KIRA_DK_PRIV_HOST_FS_ROOT    (1U << 18)
#define KIRA_DK_PRIV_HOST_NET_RAW    (1U << 19)
#define KIRA_DK_PRIV_BYPASS_IOMMU    (1U << 20)
#define KIRA_DK_PRIV_FORBIDDEN_MASK  (KIRA_DK_PRIV_RAW_IOPORT   | \
                                      KIRA_DK_PRIV_KERNEL_MEM   | \
                                      KIRA_DK_PRIV_HOST_FS_ROOT | \
                                      KIRA_DK_PRIV_HOST_NET_RAW | \
                                      KIRA_DK_PRIV_BYPASS_IOMMU)

/* Hardware bus type */
typedef enum {
    KIRA_DK_BUS_NONE    = 0,
    KIRA_DK_BUS_PCI     = 1,
    KIRA_DK_BUS_USB     = 2,
    KIRA_DK_BUS_VIRTUAL = 3
} kira_dk_bus_t;

/* Hardware device class */
typedef enum {
    KIRA_DK_CLASS_OTHER   = 0,
    KIRA_DK_CLASS_GPU     = 1,
    KIRA_DK_CLASS_STORAGE = 2,
    KIRA_DK_CLASS_WIFI    = 3,
    KIRA_DK_CLASS_NIC     = 4,
    KIRA_DK_CLASS_AUDIO   = 5,
    KIRA_DK_CLASS_USB_HID = 6
} kira_dk_hw_class_t;

/* Sandbox isolation tier */
typedef enum {
    KIRA_DK_SANDBOX_STRICT_USERSPACE  = 1,
    KIRA_DK_SANDBOX_MEDIATED_DMA      = 2,
    KIRA_DK_SANDBOX_KERNEL_PRIVILEGED = 3
} kira_dk_sandbox_tier_t;

/* Deterministic driver lifecycle state */
typedef enum {
    KIRA_DK_STATE_UNBOUND     = 0,
    KIRA_DK_STATE_MATCHED     = 1,
    KIRA_DK_STATE_PROBING     = 2,
    KIRA_DK_STATE_RUNNING     = 3,
    KIRA_DK_STATE_FAULTED     = 4,
    KIRA_DK_STATE_QUARANTINED = 5
} kira_dk_state_t;

/* GPU driver tier profile */
typedef enum {
    KIRA_DK_GPU_TIER_UNKNOWN      = 0,
    KIRA_DK_GPU_TIER1_MODERN      = 1,
    KIRA_DK_GPU_TIER2_LEGACY      = 2
} kira_dk_gpu_tier_t;

/* Hardware device identity or match rule (0 fields act as wildcards in rules) */
typedef struct {
    kira_dk_bus_t      bus;
    uint16_t           vendor_id;
    uint16_t           device_id;
    uint16_t           subvendor_id;
    uint16_t           subdevice_id;
    uint32_t           class_code;
    kira_dk_hw_class_t hw_class;
} kira_dk_device_id_t;

/* Signed driver package manifest */
typedef struct {
    char                   name[KIRA_DK_NAME_MAX];
    char                   signer[KIRA_DK_SIGNER_MAX];
    uint32_t               version_major;
    uint32_t               version_minor;
    uint32_t               generation;         /* A/B generation slot/epoch */
    kira_dk_device_id_t    match_rule;
    kira_dk_sandbox_tier_t sandbox_tier;
    uint32_t               requested_privs;
    uint32_t               restart_budget;     /* 0 uses default budget */
    uint64_t               watchdog_timeout_ms;/* 0 uses default 45000 ms */
    bool                   manifest_signed;
    bool                   has_fallback_gen;
    uint8_t                image_sha256[KIRA_DK_HASH_LEN];
    uint8_t                ed25519_sig[KIRA_DK_SIG_LEN];
} kira_dk_manifest_t;

/* Registered driver instance state */
typedef struct {
    kira_dk_manifest_t  manifest;
    kira_dk_state_t     state;
    kira_dk_device_id_t bound_device;
    bool                has_bound_device;
    uint32_t            restart_count;
    uint32_t            total_faults;
    int                 last_fault_code;
    uint64_t            probe_start_ms;
    uint64_t            last_transition_ms;
    bool                rollback_active;
} kira_dk_driver_t;

/* BYOVD revocation record (by binary SHA-256 hash or signer identity) */
typedef struct {
    bool    by_hash;
    uint8_t sha256[KIRA_DK_HASH_LEN];
    char    signer[KIRA_DK_SIGNER_MAX];
} kira_dk_revocation_t;

/* Per-device TOFU pin for legacy unsigned firmware blobs */
typedef struct {
    kira_dk_device_id_t device;
    uint8_t             fw_sha256[KIRA_DK_HASH_LEN];
    bool                audit_logged;
} kira_dk_tofu_pin_t;

/* Resolved GPU Tier 1 / Tier 2 driver profile */
typedef struct {
    kira_dk_gpu_tier_t     tier;
    const char            *kernel_driver;
    const char            *mesa_driver;
    bool                   vulkan_supported;
    bool                   prefer_gl_fallback;
    bool                   requires_signed_fw_bundle;
    kira_dk_sandbox_tier_t recommended_sandbox;
} kira_dk_gpu_profile_t;

/* Registry-wide counters */
typedef struct {
    size_t registered_count;
    size_t rejected_unsigned;
    size_t rejected_revoked;
    size_t rejected_priv;
    size_t running_count;
    size_t faulted_count;
    size_t quarantined_count;
    size_t rollbacks_triggered;
} kira_dk_stats_t;

/* Caller-owned bounded DriverKit registry (zero static .bss, zero heap) */
typedef struct {
    uint32_t             policy_flags;
    kira_dk_driver_t     drivers[KIRA_DK_MAX_DRIVERS];
    size_t               driver_count;
    kira_dk_revocation_t revocations[KIRA_DK_MAX_REVOKED];
    size_t               revocation_count;
    kira_dk_tofu_pin_t   tofu_pins[KIRA_DK_MAX_TOFU_PINS];
    size_t               tofu_pin_count;
    kira_dk_stats_t      stats;
} kira_driverkit_reg_t;

/* Initialize a caller-owned DriverKit registry */
void kira_driverkit_init(kira_driverkit_reg_t *reg, uint32_t policy_flags);

/* Human-readable string helpers */
const char *kira_driverkit_state_str(kira_dk_state_t state);
const char *kira_driverkit_bus_str(kira_dk_bus_t bus);
const char *kira_driverkit_sandbox_str(kira_dk_sandbox_tier_t tier);
const char *kira_driverkit_gpu_tier_str(kira_dk_gpu_tier_t tier);

/* Verify manifest signature, BYOVD revocation list, and sandbox privileges (fail-closed) */
int kira_driverkit_verify_manifest(const kira_driverkit_reg_t *reg,
                                   const kira_dk_manifest_t *manifest);

/* Register a verified driver manifest into the registry */
int kira_driverkit_register(kira_driverkit_reg_t *reg,
                            const kira_dk_manifest_t *manifest,
                            size_t *out_idx);

/* Add a BYOVD binary hash or signer to the revocation list and quarantine matches */
int kira_driverkit_revoke_hash(kira_driverkit_reg_t *reg,
                               const uint8_t sha256[KIRA_DK_HASH_LEN]);
int kira_driverkit_revoke_signer(kira_driverkit_reg_t *reg,
                                 const char *signer);

/* Pin and verify legacy firmware blobs via per-device TOFU override */
int kira_driverkit_pin_legacy_fw(kira_driverkit_reg_t *reg,
                                 const kira_dk_device_id_t *dev,
                                 const uint8_t fw_sha256[KIRA_DK_HASH_LEN]);
bool kira_driverkit_verify_legacy_fw(const kira_driverkit_reg_t *reg,
                                     const kira_dk_device_id_t *dev,
                                     const uint8_t fw_sha256[KIRA_DK_HASH_LEN],
                                     bool signed_bundle);

/* Compute deterministic HWID/CID match rank (lower is better; KIRA_DK_RANK_NO_MATCH on mismatch) */
uint32_t kira_driverkit_match_rank(const kira_dk_device_id_t *rule,
                                   const kira_dk_device_id_t *dev);

/* Find the highest-ranked eligible driver for a hardware device */
int kira_driverkit_find_best_driver(const kira_driverkit_reg_t *reg,
                                    const kira_dk_device_id_t *dev,
                                    size_t *out_idx,
                                    uint32_t *out_rank);

/* Match and bind the best eligible driver (transitions UNBOUND -> MATCHED) */
int kira_driverkit_bind_device(kira_driverkit_reg_t *reg,
                               const kira_dk_device_id_t *dev,
                               size_t *out_idx,
                               uint32_t *out_rank);

/* Execute a validated lifecycle state transition */
int kira_driverkit_transition(kira_driverkit_reg_t *reg,
                              size_t driver_idx,
                              kira_dk_state_t next_state,
                              uint64_t now_ms);

/* Report a driver fault; trips circuit breaker to QUARANTINED when restart budget is exhausted */
int kira_driverkit_report_fault(kira_driverkit_reg_t *reg,
                                size_t driver_idx,
                                int fault_code,
                                uint64_t now_ms);

/* Attempt supervised restart (FAULTED -> PROBING) if within restart budget */
int kira_driverkit_attempt_restart(kira_driverkit_reg_t *reg,
                                   size_t driver_idx,
                                   uint64_t now_ms);

/* Check probe boot-health watchdog (default 45 s); faults driver on timeout */
int kira_driverkit_check_watchdog(kira_driverkit_reg_t *reg,
                                  size_t driver_idx,
                                  uint64_t now_ms);

/* Explicitly reset a quarantined driver back to UNBOUND (refused if revoked) */
int kira_driverkit_admin_reset(kira_driverkit_reg_t *reg, size_t driver_idx);

/* Select Tier 1 (modern dGPU/iGPU) vs Tier 2 (Intel Haswell/legacy) GPU driver profile */
int kira_driverkit_select_gpu_profile(const kira_dk_device_id_t *dev,
                                      kira_dk_gpu_profile_t *out_profile);

/* Format a concise registry summary string */
int kira_driverkit_format_summary(const kira_driverkit_reg_t *reg,
                                  char *buf, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_KMOD_H */
