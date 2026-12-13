/*
 * KiraOS v2.2.0 - Vulkan ICD Manifest Parser & GPU Preference Scorer
 *
 * Production-grade C11 subsystem for KiraOS gaming/graphics:
 *   - Strict recursive-descent JSON parser for Khronos Vulkan ICD manifests
 *     (file_format_version, ICD.library_path, ICD.api_version, optional
 *      ICD.is_portability_driver and ICD.library_arch)
 *   - Configurable ICD directory scanner (defaults to /usr/share/vulkan/icd.d)
 *   - Vendor/driver classification (NVIDIA, AMD_RADV, INTEL_ANV, MESA_LVPIPE,
 *     UNKNOWN) and hardware/software tiering
 *   - Numeric Vulkan API version parsing & Khronos-compatible bit packing
 *   - Deterministic GPU preference scoring and discrete-over-software selection
 */

#ifndef KIRA_VK_H
#define KIRA_VK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_VK_DEFAULT_ICD_DIR "/usr/share/vulkan/icd.d"
#define KIRA_VK_PATH_MAX        512
#define KIRA_VK_VER_STR_MAX     32
#define KIRA_VK_ARCH_MAX        16

/* Status / error codes */
typedef enum {
    KIRA_VK_OK = 0,
    KIRA_VK_ERR_INVALID_ARG = -1,
    KIRA_VK_ERR_IO = -2,
    KIRA_VK_ERR_JSON_SYNTAX = -3,
    KIRA_VK_ERR_SCHEMA = -4,
    KIRA_VK_ERR_VERSION = -5,
    KIRA_VK_ERR_OOM = -6,
    KIRA_VK_ERR_OVERFLOW = -7
} kira_vk_status_t;

/* Classified Vulkan ICD vendor / driver */
typedef enum {
    KIRA_VK_VENDOR_UNKNOWN = 0,
    KIRA_VK_VENDOR_NVIDIA,
    KIRA_VK_VENDOR_AMD_RADV,
    KIRA_VK_VENDOR_INTEL_ANV,
    KIRA_VK_VENDOR_MESA_LVPIPE
} kira_vk_vendor_t;

/* Broad GPU hardware/software execution tier */
typedef enum {
    KIRA_VK_GPU_CLASS_UNKNOWN = 0,
    KIRA_VK_GPU_CLASS_DISCRETE,
    KIRA_VK_GPU_CLASS_INTEGRATED,
    KIRA_VK_GPU_CLASS_SOFTWARE
} kira_vk_gpu_class_t;

/* Parsed semantic version (major.minor.patch) with Khronos packed value */
typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
    uint32_t packed; /* ((major & 0x7Fu) << 22) | ((minor & 0x3FFu) << 12) | (patch & 0xFFFu) */
} kira_vk_version_t;

/* Parsed and scored Vulkan ICD manifest entry */
typedef struct {
    char manifest_path[KIRA_VK_PATH_MAX];
    char file_format_version_str[KIRA_VK_VER_STR_MAX];
    kira_vk_version_t file_format_version;

    char library_path[KIRA_VK_PATH_MAX];
    char api_version_str[KIRA_VK_VER_STR_MAX];
    kira_vk_version_t api_version;

    char library_arch[KIRA_VK_ARCH_MAX];
    bool is_portability_driver;
    bool library_exists;

    kira_vk_vendor_t vendor;
    kira_vk_gpu_class_t gpu_class;
    int32_t score;
} kira_vk_icd_t;

/* Dynamic list of discovered Vulkan ICD manifests */
typedef struct {
    kira_vk_icd_t *items;
    size_t count;
    size_t capacity;
    size_t rejected_count;
} kira_vk_icd_list_t;

/* Version utilities */
uint32_t kira_vk_version_pack(uint32_t major, uint32_t minor, uint32_t patch);
kira_vk_status_t kira_vk_parse_version(const char *str, kira_vk_version_t *out);
int kira_vk_version_compare(kira_vk_version_t a, kira_vk_version_t b);

/* Vendor & classification utilities */
kira_vk_vendor_t kira_vk_vendor_classify(const char *library_path,
                                         const char *manifest_path);
const char *kira_vk_vendor_name(kira_vk_vendor_t vendor);
kira_vk_gpu_class_t kira_vk_vendor_gpu_class(kira_vk_vendor_t vendor);
const char *kira_vk_gpu_class_name(kira_vk_gpu_class_t gpu_class);
bool kira_vk_is_software_driver(kira_vk_vendor_t vendor);
const char *kira_vk_status_str(kira_vk_status_t status);

/* Manifest parsing (buffer and file) */
kira_vk_status_t kira_vk_parse_manifest(const char *json_buf,
                                        size_t json_len,
                                        const char *manifest_path,
                                        kira_vk_icd_t *out_icd);
kira_vk_status_t kira_vk_parse_file(const char *file_path,
                                    kira_vk_icd_t *out_icd);

/* Scoring, ranking, and selection */
int32_t kira_vk_score_icd(const kira_vk_icd_t *icd);
void kira_vk_rank_list(kira_vk_icd_list_t *list);
const kira_vk_icd_t *kira_vk_select_best(const kira_vk_icd_list_t *list,
                                         bool allow_software);

/* Directory scanning & list lifecycle */
void kira_vk_list_init(kira_vk_icd_list_t *list);
void kira_vk_list_free(kira_vk_icd_list_t *list);
kira_vk_status_t kira_vk_scan_dir(const char *dir_path,
                                  kira_vk_icd_list_t *out_list);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_VK_H */
