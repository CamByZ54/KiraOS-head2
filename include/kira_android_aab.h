#ifndef KIRA_ANDROID_AAB_H
#define KIRA_ANDROID_AAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.7.0 Android App Bundle (.aab) / Split-APK Device Selector
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Selects the optimal Split-APK install set for Waydroid app installs based on:
 *   - Ordered device ABIs (preferring native x86_64/x86 over binary-translated ARM)
 *   - Screen DPI density bucket (ldpi/mdpi/hdpi/xhdpi/xxhdpi/xxxhdpi)
 *   - Preferred device locales (BCP-47 language & optional region matching)
 *   - Android SDK version compatibility (min_sdk / max_sdk enforcement)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_AAB_OK                 0
#define KIRA_AAB_ERR_ARGS          -1
#define KIRA_AAB_ERR_MIN_SDK       -2
#define KIRA_AAB_ERR_MAX_SDK       -3
#define KIRA_AAB_ERR_NO_BASE       -4
#define KIRA_AAB_ERR_NO_ABI        -5
#define KIRA_AAB_ERR_CAPACITY      -6
#define KIRA_AAB_ERR_FORMAT        -7
#define KIRA_AAB_ERR_BUF_TOO_SMALL -8
#define KIRA_AAB_ERR_UNSAFE_INPUT  -9

/* Limits */
#define KIRA_AAB_MAX_ABIS    8U
#define KIRA_AAB_MAX_LOCALES 16U
#define KIRA_AAB_MAX_SPLITS  64U
#define KIRA_AAB_NAME_MAX    128U
#define KIRA_AAB_LOCALE_MAX  16U
#define KIRA_AAB_PKG_MAX     128U

/* Standard Android screen density DPI values */
#define KIRA_AAB_DPI_LDPI    120U
#define KIRA_AAB_DPI_MDPI    160U
#define KIRA_AAB_DPI_TVDPI   213U
#define KIRA_AAB_DPI_HDPI    240U
#define KIRA_AAB_DPI_XHDPI   320U
#define KIRA_AAB_DPI_XXHDPI  480U
#define KIRA_AAB_DPI_XXXHDPI 640U

typedef enum {
    KIRA_AAB_ABI_NONE = 0,
    KIRA_AAB_ABI_X86_64,
    KIRA_AAB_ABI_X86,
    KIRA_AAB_ABI_ARM64_V8A,
    KIRA_AAB_ABI_ARMEABI_V7A,
    KIRA_AAB_ABI_RISCV64
} kira_aab_abi_t;

typedef enum {
    KIRA_AAB_DPI_BUCKET_NONE = 0,
    KIRA_AAB_DPI_BUCKET_LDPI,
    KIRA_AAB_DPI_BUCKET_MDPI,
    KIRA_AAB_DPI_BUCKET_TVDPI,
    KIRA_AAB_DPI_BUCKET_HDPI,
    KIRA_AAB_DPI_BUCKET_XHDPI,
    KIRA_AAB_DPI_BUCKET_XXHDPI,
    KIRA_AAB_DPI_BUCKET_XXXHDPI
} kira_aab_dpi_bucket_t;

typedef enum {
    KIRA_AAB_SPLIT_UNKNOWN = 0,
    KIRA_AAB_SPLIT_BASE,
    KIRA_AAB_SPLIT_ABI,
    KIRA_AAB_SPLIT_DPI,
    KIRA_AAB_SPLIT_LOCALE,
    KIRA_AAB_SPLIT_FEATURE
} kira_aab_split_kind_t;

typedef struct {
    kira_aab_abi_t abi;
    bool           binary_translated; /* true for libhoudini / libndk_translation */
} kira_aab_device_abi_t;

typedef struct {
    kira_aab_device_abi_t abis[KIRA_AAB_MAX_ABIS];
    size_t                abi_count;

    uint32_t              screen_dpi;
    uint32_t              sdk_version;

    char                  locales[KIRA_AAB_MAX_LOCALES][KIRA_AAB_LOCALE_MAX];
    size_t                locale_count;
} kira_aab_device_t;

typedef struct {
    char                  filename[KIRA_AAB_NAME_MAX];
    kira_aab_split_kind_t kind;
    kira_aab_abi_t        abi;
    kira_aab_dpi_bucket_t dpi_bucket;
    uint32_t              dpi_value;
    char                  locale[KIRA_AAB_LOCALE_MAX];
    uint64_t              size_bytes;
    bool                  required;
} kira_aab_split_t;

typedef struct {
    char             package_name[KIRA_AAB_PKG_MAX];
    uint32_t         version_code;
    uint32_t         min_sdk;
    uint32_t         target_sdk;
    uint32_t         max_sdk; /* 0 = no upper limit */

    kira_aab_split_t splits[KIRA_AAB_MAX_SPLITS];
    size_t           split_count;
} kira_aab_catalog_t;

typedef struct {
    kira_aab_split_t      splits[KIRA_AAB_MAX_SPLITS];
    size_t                count;

    uint64_t              total_bytes;
    kira_aab_abi_t        selected_abi;
    bool                  used_binary_translation;
    kira_aab_dpi_bucket_t selected_dpi_bucket;
    uint32_t              selected_dpi_value;
    size_t                matched_locale_count;
} kira_aab_selection_t;

/*
 * Contract: Error & enum string helpers (kira_aab_strerror, kira_aab_abi_name,
 *           kira_aab_abi_from_str, kira_aab_dpi_bucket_name, kira_aab_dpi_bucket_value,
 *           kira_aab_dpi_bucket_from_str, kira_aab_dpi_closest_bucket)
 *   requires:   none (string inputs may be NULL, yielding NONE/default).
 *   ensures:    returns canonical static string, enum, or DPI bucket value.
 *   terminates: O(1) / O(strlen(str)) bounded.
 *   effects:    none (pure).
 */
const char           *kira_aab_strerror(int err);
const char           *kira_aab_abi_name(kira_aab_abi_t abi);
kira_aab_abi_t        kira_aab_abi_from_str(const char *str);
const char           *kira_aab_dpi_bucket_name(kira_aab_dpi_bucket_t bucket);
uint32_t              kira_aab_dpi_bucket_value(kira_aab_dpi_bucket_t bucket);
kira_aab_dpi_bucket_t kira_aab_dpi_bucket_from_str(const char *str);
kira_aab_dpi_bucket_t kira_aab_dpi_closest_bucket(uint32_t dpi);

/*
 * Contract: kira_aab_device_init / add_abi / add_locale
 *   requires:   dev != NULL; locale != NULL for add_locale; screen_dpi > 0 && sdk_version > 0 for init.
 *   ensures:    initializes *dev or appends ABI/locale within KIRA_AAB_MAX_ABIS / KIRA_AAB_MAX_LOCALES.
 *   terminates: O(KIRA_AAB_MAX_ABIS + KIRA_AAB_MAX_LOCALES).
 *   effects:    mutates *dev.
 */
int kira_aab_device_init(kira_aab_device_t *dev, uint32_t screen_dpi, uint32_t sdk_version);
int kira_aab_device_add_abi(kira_aab_device_t *dev, kira_aab_abi_t abi, bool binary_translated);
int kira_aab_device_add_locale(kira_aab_device_t *dev, const char *locale);

/*
 * Contract: kira_aab_catalog_init / parse_split_filename / add_split / add_filename
 *   requires:   non-NULL pointers; filename != NULL; split->filename NUL-terminated within KIRA_AAB_NAME_MAX.
 *   ensures:    validates split filename against Zip-Slip/shell metacharacters and updates catalog/out.
 *   terminates: O(KIRA_AAB_MAX_SPLITS + KIRA_AAB_NAME_MAX).
 *   effects:    mutates *cat or *out.
 */
int kira_aab_catalog_init(kira_aab_catalog_t *cat,
                          const char         *package_name,
                          uint32_t            version_code,
                          uint32_t            min_sdk,
                          uint32_t            target_sdk);
int kira_aab_parse_split_filename(const char *filename, kira_aab_split_t *out);
int kira_aab_catalog_add_split(kira_aab_catalog_t *cat, const kira_aab_split_t *split);
int kira_aab_catalog_add_filename(kira_aab_catalog_t *cat,
                                  const char         *filename,
                                  uint64_t            size_bytes);

/*
 * Contract: kira_aab_select_splits
 *   requires:   device != NULL && catalog != NULL && out != NULL; sdk_version > 0 && screen_dpi > 0.
 *   ensures:    selects base + compatible ABI + closest DPI + matching locales with overflow-safe total_bytes.
 *   terminates: O(KIRA_AAB_MAX_SPLITS * (KIRA_AAB_MAX_ABIS + KIRA_AAB_MAX_LOCALES)).
 *   effects:    writes *out.
 */
int kira_aab_select_splits(const kira_aab_device_t  *device,
                           const kira_aab_catalog_t *catalog,
                           kira_aab_selection_t     *out);

/*
 * Contract: kira_aab_path_is_safe
 *   requires:   none (returns false if path == NULL or empty).
 *   ensures:    rejects leading '-', "..", control bytes, and POSIX shell metacharacters.
 *   terminates: O(strlen(path)).
 *   effects:    none (pure).
 */
bool kira_aab_path_is_safe(const char *path);

/*
 * Contract: kira_aab_format_waydroid_install_cmd
 *   requires:   sel != NULL && buf != NULL && buf_size > 0.
 *   ensures:    re-verifies split filenames and dir_prefix safety, formats "waydroid app install ..." into buf.
 *   terminates: O(sel->count * KIRA_AAB_NAME_MAX).
 *   effects:    writes buf[0..buf_size-1].
 */
int kira_aab_format_waydroid_install_cmd(const kira_aab_selection_t *sel,
                                         const char                 *dir_prefix,
                                         char                       *buf,
                                         size_t                      buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_AAB_H */
