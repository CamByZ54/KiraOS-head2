#ifndef KIRA_APK_H
#define KIRA_APK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_APK_PATH_MAX   512
#define KIRA_APK_PKG_ID_MAX 128

/* Status / error codes */
#define KIRA_APK_OK           0
#define KIRA_APK_ERR_ARGS    -1
#define KIRA_APK_ERR_IO      -2
#define KIRA_APK_ERR_FORMAT  -3
#define KIRA_APK_ERR_OVERFLOW -4

/* Native ABI bitflags */
#define KIRA_ABI_NONE         0u
#define KIRA_ABI_X86_64      (1u << 0)
#define KIRA_ABI_ARM64_V8A   (1u << 1)
#define KIRA_ABI_ARMEABI_V7A (1u << 2)
#define KIRA_ABI_X86         (1u << 3)

typedef struct {
    bool     valid_zip;
    bool     valid_apk;
    bool     used_central_dir;

    bool     has_manifest;
    bool     has_dex;
    bool     has_resources;
    bool     has_signature;

    bool     has_abi_x86_64;
    bool     has_abi_arm64_v8a;
    bool     has_abi_armeabi_v7a;
    bool     has_abi_x86;
    uint32_t abi_flags;

    uint32_t entry_count;
    uint32_t dex_count;
    uint32_t native_lib_count;

    uint64_t total_compressed_bytes;
    uint64_t total_uncompressed_bytes;
    uint64_t file_size;

    char     apk_path[KIRA_APK_PATH_MAX];
} kira_apk_info_t;

/*
 * Validates a reverse-DNS Android package ID:
 *   - >= 2 dot-separated segments
 *   - each segment starts with [a-zA-Z], remaining chars [a-zA-Z0-9_]
 *   - maximum length KIRA_APK_PKG_ID_MAX (128) characters
 * Returns KIRA_APK_OK if valid, or KIRA_APK_ERR_ARGS if invalid.
 */
int kira_apk_validate_package_id(const char *pkg_id);

/*
 * Checks whether a ZIP/APK entry name is safe against Zip-Slip extraction.
 * Rejects NULL/empty names, leading '/', '..' path traversal, backslashes,
 * control characters, and overly long entry names.
 * Returns 1 if safe, 0 if unsafe.
 */
int kira_apk_is_safe_zip_entry(const char *entry_name);

/*
 * Inspects an Android .apk file by scanning its ZIP Central Directory
 * (falling back to sequential Local File Header scanning if EOCD is absent).
 * Populates *out_info and returns KIRA_APK_OK on success or a negative error code.
 */
int kira_apk_inspect(const char *apk_path, kira_apk_info_t *out_info);

/*
 * Returns true if the inspected APK contains ARM native libraries
 * (arm64-v8a / armeabi-v7a) without an x86_64 native library, indicating
 * ARM binary translation (e.g. libhoudini / libndk) is needed on x86_64 hosts.
 */
bool kira_apk_needs_houdini(const kira_apk_info_t *info);

/*
 * Formats a human-readable summary of detected ABIs into out_buf.
 * Returns KIRA_APK_OK on success or a negative error code.
 */
int kira_apk_abi_summary(const kira_apk_info_t *info, char *out_buf, size_t out_cap);

/*
 * Generates a shell-safe Waydroid install command for apk_path:
 *   waydroid app install '<escaped_apk_path>'
 * Returns KIRA_APK_OK on success or a negative error code.
 */
int kira_waydroid_install_cmd(const char *apk_path, char *out_buf, size_t out_cap);

/*
 * Generates a Waydroid launch command for a validated Android package name:
 *   waydroid app launch <package_name>
 * Returns KIRA_APK_OK on success or a negative error code.
 */
int kira_waydroid_launch_cmd(const char *package_name, char *out_buf, size_t out_cap);

/*
 * Generates a Waydroid session control command ("start", "stop", or "status"):
 *   waydroid session <action>
 * Returns KIRA_APK_OK on success or a negative error code.
 */
int kira_waydroid_session_cmd(const char *action, char *out_buf, size_t out_cap);


/* APK v2/v3 signature scheme flags */
#define KIRA_APK_SIG_NONE     0u
#define KIRA_APK_SIG_V2       (1u << 0)
#define KIRA_APK_SIG_V3       (1u << 1)

int kira_apk_verify_signing_block(const uint8_t *buf, size_t len, uint32_t *out_sig_flags);
bool kira_apk_abi_compatible(uint32_t apk_abi_flags, uint32_t host_abi_mask, bool allow_translation);
int kira_apk_verify_selftest(void);

#endif
