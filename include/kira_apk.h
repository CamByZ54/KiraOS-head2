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
 * Contract: kira_apk_validate_package_id
 *   requires:   pkg_id != NULL (returns KIRA_APK_ERR_ARGS if NULL).
 *   ensures:    returns KIRA_APK_OK iff pkg_id is a valid reverse-DNS ID (<= KIRA_APK_PKG_ID_MAX).
 *   terminates: O(KIRA_APK_PKG_ID_MAX).
 *   effects:    none (pure).
 */
int kira_apk_validate_package_id(const char *pkg_id);

/*
 * Contract: kira_apk_is_safe_zip_entry
 *   requires:   entry_name != NULL (returns 0 if NULL/empty).
 *   ensures:    returns 1 iff entry_name is relative, has no "..", '\\', control bytes, or overflow.
 *   terminates: O(strlen(entry_name)).
 *   effects:    none (pure).
 */
int kira_apk_is_safe_zip_entry(const char *entry_name);

/*
 * Contract: kira_apk_inspect
 *   requires:   apk_path != NULL && out_info != NULL.
 *   ensures:    opens apk_path safely (O_NOFOLLOW), scans EOCD/CD or LFH, populates *out_info.
 *   terminates: bounded by file size and entry count.
 *   effects:    reads apk_path from filesystem; writes *out_info.
 */
int kira_apk_inspect(const char *apk_path, kira_apk_info_t *out_info);

/*
 * Contract: kira_apk_needs_houdini
 *   requires:   info != NULL (returns false if NULL).
 *   ensures:    returns true iff ARM ABI is present without x86_64.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_apk_needs_houdini(const kira_apk_info_t *info);

/*
 * Contract: kira_apk_abi_summary
 *   requires:   info != NULL, out_buf != NULL, out_cap > 0.
 *   ensures:    writes NUL-terminated ABI summary into out_buf without truncation.
 *   terminates: O(1).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_apk_abi_summary(const kira_apk_info_t *info, char *out_buf, size_t out_cap);

/*
 * Contract: kira_waydroid_install_cmd
 *   requires:   apk_path != NULL, out_buf != NULL, out_cap > 0.
 *   ensures:    writes shell-escaped "waydroid app install '...'" command into out_buf.
 *   terminates: O(strlen(apk_path)).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_install_cmd(const char *apk_path, char *out_buf, size_t out_cap);

/*
 * Contract: kira_waydroid_launch_cmd
 *   requires:   package_name != NULL (validated), out_buf != NULL, out_cap > 0.
 *   ensures:    writes "waydroid app launch <package_name>" into out_buf if package_name is valid.
 *   terminates: O(KIRA_APK_PKG_ID_MAX).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_launch_cmd(const char *package_name, char *out_buf, size_t out_cap);

/*
 * Contract: kira_waydroid_session_cmd
 *   requires:   action in {"start", "stop", "status"}, out_buf != NULL, out_cap > 0.
 *   ensures:    writes "waydroid session <action>" into out_buf.
 *   terminates: O(1).
 *   effects:    writes out_buf[0..out_cap-1].
 */
int kira_waydroid_session_cmd(const char *action, char *out_buf, size_t out_cap);


/* APK v2/v3 signature scheme flags */
#define KIRA_APK_SIG_NONE     0u
#define KIRA_APK_SIG_V2       (1u << 0)
#define KIRA_APK_SIG_V3       (1u << 1)

/*
 * Contract: kira_apk_verify_signing_block
 *   requires:   buf != NULL && out_sig_flags != NULL.
 *   ensures:    validates APK Signing Block v2/v3 magic/sizes and sets *out_sig_flags.
 *   terminates: bounded by len and signing block pair count.
 *   effects:    writes *out_sig_flags.
 */
int kira_apk_verify_signing_block(const uint8_t *buf, size_t len, uint32_t *out_sig_flags);

/*
 * Contract: kira_apk_abi_compatible
 *   requires:   none.
 *   ensures:    returns true iff apk_abi_flags is compatible with host_abi_mask (or translation).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_apk_abi_compatible(uint32_t apk_abi_flags, uint32_t host_abi_mask, bool allow_translation);

/*
 * Contract: kira_apk_verify_selftest
 *   requires:   none.
 *   ensures:    runs deterministic self-tests; returns 0 on PASS, non-zero on failure.
 *   terminates: O(1).
 *   effects:    none (stack-local tests).
 */
int kira_apk_verify_selftest(void);

#endif
