#ifndef KIRA_GAMING_H
#define KIRA_GAMING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_GAMING_MAX_GPUS       8
#define KIRA_GAMING_MAX_ICDS       16
#define KIRA_GAMING_MAX_ARGV       16
#define KIRA_GAMING_MAX_ENV        24
#define KIRA_GAMING_PATH_MAX       256
#define KIRA_GAMING_STR_MAX        128
#define KIRA_GAMING_ENV_STR_MAX    320

/* PCI vendor IDs for display controllers */
#define KIRA_PCI_VENDOR_NVIDIA     0x10deu
#define KIRA_PCI_VENDOR_AMD        0x1002u
#define KIRA_PCI_VENDOR_INTEL      0x8086u
#define KIRA_PCI_VENDOR_VIRTIO     0x1af4u
#define KIRA_PCI_VENDOR_QEMU       0x1234u

/* PCI base + subclass codes for display controllers */
#define KIRA_PCI_CLASS_VGA         0x0300u
#define KIRA_PCI_CLASS_3D          0x0302u

/* Default Linux system paths */
#define KIRA_DEFAULT_PCI_SYSFS_DIR "/sys/bus/pci/devices"
#define KIRA_DEFAULT_VULKAN_ICD_DIR "/usr/share/vulkan/icd.d"

typedef enum {
    KIRA_GPU_VENDOR_UNKNOWN = 0,
    KIRA_GPU_VENDOR_NVIDIA  = 1,
    KIRA_GPU_VENDOR_AMD     = 2,
    KIRA_GPU_VENDOR_INTEL   = 3,
    KIRA_GPU_VENDOR_VIRTIO  = 4,
    KIRA_GPU_VENDOR_QEMU    = 5
} kira_gpu_vendor_t;

typedef enum {
    KIRA_RUNNER_NONE   = 0,
    KIRA_RUNNER_PROTON = 1,
    KIRA_RUNNER_WINE   = 2
} kira_game_runner_t;

typedef enum {
    KIRA_SYNC_ESYNC  = 0,
    KIRA_SYNC_FSYNC  = 1,
    KIRA_SYNC_NTSYNC = 2
} kira_sync_backend_t;

typedef enum {
    KIRA_GAMING_OK              = 0,
    KIRA_GAMING_ERR_INVALID_ARG = -1,
    KIRA_GAMING_ERR_NOT_EXE     = -2,
    KIRA_GAMING_ERR_NO_RUNNER   = -3,
    KIRA_GAMING_ERR_BUFFER_FULL = -4
} kira_gaming_status_t;

typedef struct {
    char              bdf[32];
    uint16_t          vendor_id;
    uint16_t          device_id;
    uint32_t          class_code;
    kira_gpu_vendor_t vendor;
    bool              is_3d_controller;
    bool              is_virtual;
    char              driver[64];
} kira_gpu_info_t;

typedef struct {
    char              filename[KIRA_GAMING_STR_MAX];
    char              icd_path[KIRA_GAMING_PATH_MAX];
    char              library_path[KIRA_GAMING_PATH_MAX];
    char              api_version[32];
    kira_gpu_vendor_t vendor_hint;
    bool              is_software;
} kira_vulkan_icd_t;

typedef struct {
    bool has_proton;
    char proton_path[KIRA_GAMING_PATH_MAX];
    bool has_wine;
    char wine_path[KIRA_GAMING_PATH_MAX];
    bool has_gamemode;
    char gamemode_path[KIRA_GAMING_PATH_MAX];
} kira_gaming_tools_t;

typedef struct {
    kira_gpu_info_t     gpus[KIRA_GAMING_MAX_GPUS];
    size_t              gpu_count;
    int                 primary_gpu_index; /* -1 if no GPU detected */

    kira_vulkan_icd_t   icds[KIRA_GAMING_MAX_ICDS];
    size_t              icd_count;
    bool                has_vulkan;
    bool                has_hw_vulkan;

    kira_gaming_tools_t tools;
} kira_gaming_env_t;

typedef struct {
    const char *pci_sysfs_dir;   /* NULL -> KIRA_DEFAULT_PCI_SYSFS_DIR */
    const char *vulkan_icd_dir;  /* NULL -> KIRA_DEFAULT_VULKAN_ICD_DIR */
    const char *bin_search_path; /* NULL -> getenv("PATH") */
} kira_gaming_probe_cfg_t;

typedef struct {
    const char *exe_path;
    const char *game_args[8];
    size_t      game_arg_count;
    const char *compat_data_dir; /* Optional prefix/compatdata directory */
    bool        prefer_proton;
    bool        use_gamemode;
    bool        enable_dxvk;
    bool        enable_esync;
    bool        enable_fsync;
} kira_game_launch_req_t;

typedef struct {
    kira_game_runner_t runner;
    bool               uses_gamemode;
    bool               uses_vulkan;
    bool               uses_wined3d_fallback;
    int                gpu_index;
    int                icd_index;

    char               argv[KIRA_GAMING_MAX_ARGV][KIRA_GAMING_PATH_MAX];
    size_t             argc;

    char               env[KIRA_GAMING_MAX_ENV][KIRA_GAMING_ENV_STR_MAX];
    size_t             env_count;
} kira_launch_plan_t;

/* Vendor & runner naming helpers */
/*
 * Contract: kira_gpu_vendor_from_id / kira_gpu_vendor_name / kira_game_runner_name
 *   requires:   none.
 *   ensures:    pure enum/name mapping returning non-NULL static strings.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_gpu_vendor_t kira_gpu_vendor_from_id(uint16_t vendor_id);
const char       *kira_gpu_vendor_name(kira_gpu_vendor_t vendor);
const char       *kira_game_runner_name(kira_game_runner_t runner);

/* Individual subsystem scanners */
/*
 * Contract: kira_gaming_scan_* / pick_* / detect / build_launch_plan / format_*
 *   requires:   non-NULL output arrays/structs; exe_path != NULL && exe_path[0] != '\0' for launch plan.
 *   ensures:    bounded sysfs/ICD/tool discovery, safe environment/argv construction without shell
 *               metacharacters, and truncation-safe report formatting.
 *   terminates: bounded by KIRA_GAMING_MAX_GPUS / MAX_ICDS / MAX_ENV / MAX_ARGV.
 *   effects:    reads sysfs/filesystem on scan/detect; mutates output structs/buffers.
 */
size_t kira_gaming_scan_gpus(const char *pci_sysfs_dir,
                             kira_gpu_info_t *out_gpus,
                             size_t max_gpus);

size_t kira_gaming_scan_vulkan_icds(const char *vulkan_icd_dir,
                                    kira_vulkan_icd_t *out_icds,
                                    size_t max_icds);

void   kira_gaming_scan_tools(const char *bin_search_path,
                              kira_gaming_tools_t *out_tools);

/* Full environment detection (cfg may be NULL for default system paths) */
int    kira_gaming_detect(const kira_gaming_probe_cfg_t *cfg,
                          kira_gaming_env_t *out_env);

/* Select highest-priority GPU index or matching Vulkan ICD index (-1 if none) */
int    kira_gaming_pick_primary_gpu(const kira_gpu_info_t *gpus, size_t count);
int    kira_gaming_pick_vulkan_icd(const kira_gaming_env_t *env);

/*
 * Contract: kira_gaming_build_launch_plan
 *   requires:   env != NULL && req != NULL && out_plan != NULL.
 *   ensures:    builds argv/env launch plan with path/metacharacter validation and bounded arrays.
 *   terminates: bounded by KIRA_GAMING_MAX_ARGV and KIRA_GAMING_MAX_ENV.
 *   effects:    mutates *out_plan.
 */
int    kira_gaming_build_launch_plan(const kira_gaming_env_t *env,
                                     const kira_game_launch_req_t *req,
                                     kira_launch_plan_t *out_plan);

/*
 * Contract: kira_gaming_format_report
 *   requires:   env != NULL && buf != NULL && buf_cap > 0.
 *   ensures:    writes NUL-terminated diagnostics within buf_cap without truncation overflow.
 *   terminates: bounded by env->gpu_count and env->icd_count.
 *   effects:    mutates buf[0..buf_cap-1].
 */
int    kira_gaming_format_report(const kira_gaming_env_t *env,
                                 char *buf,
                                 size_t buf_cap);

/*
 * Contract: kira_gaming_format_plan
 *   requires:   plan != NULL && buf != NULL && buf_cap > 0.
 *   ensures:    writes NUL-terminated launch plan summary within buf_cap.
 *   terminates: bounded by plan->argc and plan->env_count.
 *   effects:    mutates buf[0..buf_cap-1].
 */
int    kira_gaming_format_plan(const kira_launch_plan_t *plan,
                               char *buf,
                               size_t buf_cap);

/* Proton/Wine synchronization backend selection and shader/cache path validation */
/*
 * Contract: kira_gaming_select_sync_backend / validate_*_cache_path / futex_waitv_bounded / selftests
 *   requires:   path != NULL for validators; v != NULL && 0 < nr_waiters <= 64 for futex_waitv_bounded.
 *   ensures:    rejects '..' traversal, control characters, and shell metacharacters in cache paths;
 *               enforces bounded waiter count on futex_waitv wrapper.
 *   terminates: bounded by 256 bytes (path) / 64 waiters.
 *   effects:    none (pure) except futex_waitv probe/syscall and selftests.
 */
kira_sync_backend_t kira_gaming_select_sync_backend(int has_dev_ntsync,
                                                    int has_futex_waitv);
const char         *kira_gaming_sync_backend_name(kira_sync_backend_t b);
int                 kira_gaming_validate_cache_path(const char *path);

/* Gaming Runtime Hardening */
int                 kira_gaming_validate_shader_cache_path(const char *path);
int                 kira_gaming_w29_selftest(void);

/* futex_waitv probe + bounded wrapper */
#define KIRA_FUTEX_WAITV_MAX    16U
#define KIRA_FUTEX_WAITV_MAX_MS 5000U

typedef struct {
    uint64_t val;
    uint64_t uaddr;
    uint32_t flags;
    uint32_t reserved;
} kira_futex_waitv_t;

/*
 * Contract: kira_gaming_probe_futex_waitv
 *   requires:   none.
 *   ensures:    returns 1 if futex_waitv syscall is supported by kernel, 0 otherwise.
 *   terminates: O(1).
 *   effects:    invokes futex_waitv syscall with NULL/0 probe.
 */
int                 kira_gaming_probe_futex_waitv(void);

/*
 * Contract: kira_gaming_futex_waitv_bounded
 *   requires:   v != NULL && 0 < nr <= KIRA_FUTEX_WAITV_MAX && max_ms <= KIRA_FUTEX_WAITV_MAX_MS.
 *   ensures:    invokes futex_waitv with a bounded CLOCK_MONOTONIC deadline; returns 0 or -errno.
 *   terminates: bounded by max_ms.
 *   effects:    reads CLOCK_MONOTONIC and blocks/returns via futex_waitv syscall.
 */
int                 kira_gaming_futex_waitv_bounded(const kira_futex_waitv_t *v,
                                                    uint32_t nr,
                                                    uint32_t max_ms);

/*
 * Contract: kira_gaming_w30_selftest
 *   requires:   none.
 *   ensures:    exercises futex_waitv bounds and probe checks; returns 0 on pass.
 *   terminates: O(1).
 *   effects:    invokes futex_waitv syscall.
 */
int                 kira_gaming_w30_selftest(void);

#endif /* KIRA_GAMING_H */
