#ifndef KIRA_FLATPAK_H
#define KIRA_FLATPAK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_FLATPAK_OK           0
#define KIRA_FLATPAK_ERR_ARGS    -1
#define KIRA_FLATPAK_ERR_FORMAT  -2
#define KIRA_FLATPAK_ERR_OVERFLOW -3
#define KIRA_FLATPAK_ERR_IO      -4
#define KIRA_FLATPAK_ERR_POLICY  -5

/* Field size limits */
#define KIRA_FLATPAK_ID_MAX             128
#define KIRA_FLATPAK_ARCH_MAX           32
#define KIRA_FLATPAK_BRANCH_MAX         64
#define KIRA_FLATPAK_CMD_MAX            128
#define KIRA_FLATPAK_REF_MAX            256
#define KIRA_FLATPAK_TOKEN_MAX          64
#define KIRA_FLATPAK_PATH_MAX           128
#define KIRA_FLATPAK_MAX_ITEMS          16
#define KIRA_FLATPAK_METADATA_MAX_BYTES 65536u

/* App-Ref kind */
typedef enum {
    KIRA_FLATPAK_REF_UNKNOWN = 0,
    KIRA_FLATPAK_REF_APP     = 1,
    KIRA_FLATPAK_REF_RUNTIME = 2
} kira_flatpak_ref_kind_t;

/* Parsed Flatpak / .kira app reference: kind/app_id/arch/branch */
typedef struct {
    kira_flatpak_ref_kind_t kind;
    char app_id[KIRA_FLATPAK_ID_MAX];
    char arch[KIRA_FLATPAK_ARCH_MAX];
    char branch[KIRA_FLATPAK_BRANCH_MAX];
    uint32_t id_segments;
} kira_flatpak_ref_t;

/* Filesystem access mode for a single [Context] filesystems= entry */
typedef enum {
    KIRA_FLATPAK_FS_MODE_RW     = 0,
    KIRA_FLATPAK_FS_MODE_RO     = 1,
    KIRA_FLATPAK_FS_MODE_CREATE = 2
} kira_flatpak_fs_mode_t;

typedef struct {
    char path[KIRA_FLATPAK_PATH_MAX];
    kira_flatpak_fs_mode_t mode;
    bool negated;
} kira_flatpak_fs_entry_t;

/* Parsed Flatpak / .kira INI metadata ([Application] / [Runtime] + [Context]) */
typedef struct {
    bool is_runtime;
    bool has_application_section;
    bool has_context_section;

    char name[KIRA_FLATPAK_ID_MAX];
    char runtime[KIRA_FLATPAK_REF_MAX];
    char sdk[KIRA_FLATPAK_REF_MAX];
    char command[KIRA_FLATPAK_CMD_MAX];

    char shared[KIRA_FLATPAK_MAX_ITEMS][KIRA_FLATPAK_TOKEN_MAX];
    size_t shared_count;

    char sockets[KIRA_FLATPAK_MAX_ITEMS][KIRA_FLATPAK_TOKEN_MAX];
    size_t sockets_count;

    char devices[KIRA_FLATPAK_MAX_ITEMS][KIRA_FLATPAK_TOKEN_MAX];
    size_t devices_count;

    kira_flatpak_fs_entry_t filesystems[KIRA_FLATPAK_MAX_ITEMS];
    size_t filesystems_count;

    bool bus_talk_flatpak_portal;
} kira_flatpak_meta_t;

/* Evaluated host filesystem exposure level (ordered by increasing privilege) */
typedef enum {
    KIRA_FLATPAK_FS_NONE    = 0,
    KIRA_FLATPAK_FS_XDG_RO  = 1,
    KIRA_FLATPAK_FS_XDG_RW  = 2,
    KIRA_FLATPAK_FS_HOME_RO = 3,
    KIRA_FLATPAK_FS_HOME_RW = 4,
    KIRA_FLATPAK_FS_HOST_RO = 5,
    KIRA_FLATPAK_FS_HOST_RW = 6
} kira_flatpak_fs_level_t;

/* Overall sandbox security risk tier */
typedef enum {
    KIRA_FLATPAK_RISK_LOW      = 0, /*  0 .. 24 */
    KIRA_FLATPAK_RISK_MODERATE = 1, /* 25 .. 49 */
    KIRA_FLATPAK_RISK_HIGH     = 2, /* 50 .. 74 */
    KIRA_FLATPAK_RISK_CRITICAL = 3  /* 75 .. 100 */
} kira_flatpak_risk_tier_t;

/* Bitmask of dangerous ambient sandbox escape permissions */
typedef enum {
    KIRA_FLATPAK_RISK_FLAG_NONE         = 0u,
    KIRA_FLATPAK_RISK_FLAG_HOST_FS      = (1u << 0), /* filesystems=host / host-os / host-etc / / */
    KIRA_FLATPAK_RISK_FLAG_SESSION_BUS  = (1u << 1), /* sockets=session-bus (unrestricted D-Bus) */
    KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL   = (1u << 2), /* devices=all (unrestricted /dev access) */
    KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK = (1u << 3)  /* org.freedesktop.Flatpak talk/own (flatpak-spawn) */
} kira_flatpak_risk_flags_t;

/* Concrete sandbox policy flags and risk score derived from metadata */
typedef struct {
    bool allow_net;
    bool allow_ipc;
    bool allow_wayland;
    bool allow_x11;
    bool allow_x11_fallback_only;
    bool allow_gpu_dri;
    bool allow_audio;
    bool allow_all_devices;
    bool allow_session_bus;
    bool allow_system_bus;
    bool allow_flatpak_spawn;

    kira_flatpak_fs_level_t fs_access_level;
    uint32_t risk_score; /* 0..100 */
    kira_flatpak_risk_tier_t risk_tier;
} kira_flatpak_sandbox_t;

/*
 * Validates a reverse-DNS application/runtime identifier (e.g. "com.valvesoftware.Steam").
 * Requires at least 3 dot-separated non-empty segments and valid D-Bus/Flatpak characters.
 * Rejects control characters and ".." traversal sequences.
 * If out_segments is non-NULL, stores the number of segments on success.
 * Returns true if valid, false otherwise.
 */
bool kira_flatpak_validate_app_id(const char *app_id, uint32_t *out_segments);

/*
 * Parses a Flatpak / OCI / .kira ref string of the form:
 *   app/<reverse-dns-id>/<arch>/<branch>
 *   runtime/<reverse-dns-id>/<arch>/<branch>
 * Populates *out and returns KIRA_FLATPAK_OK on success or a negative error code.
 */
int kira_flatpak_parse_ref(const char *ref, kira_flatpak_ref_t *out);

/*
 * Formats a parsed kira_flatpak_ref_t back into canonical "<kind>/<app_id>/<arch>/<branch>".
 * Returns KIRA_FLATPAK_OK on success or a negative error code.
 */
int kira_flatpak_format_ref(const kira_flatpak_ref_t *ref, char *out_buf, size_t out_cap);

/*
 * Parses INI-format Flatpak / .kira manifest metadata containing [Application] (or [Runtime])
 * and [Context] sections (plus optional [Session Bus Policy]).
 * Populates *out and returns KIRA_FLATPAK_OK on success or a negative error code.
 */
int kira_flatpak_parse_metadata(const char *ini_text, kira_flatpak_meta_t *out);

/*
 * Safely reads a regular metadata file using O_RDONLY | O_NOFOLLOW | O_CLOEXEC,
 * validates S_ISREG and size <= KIRA_FLATPAK_METADATA_MAX_BYTES, and parses it.
 * Populates *out and returns KIRA_FLATPAK_OK on success or a negative error code.
 */
int kira_flatpak_parse_metadata_file(const char *path, kira_flatpak_meta_t *out);

/*
 * Evaluates parsed metadata permissions into concrete sandbox flags
 * (allow_net, allow_wayland, allow_x11, allow_gpu_dri, allow_audio, fs_access_level, etc.)
 * and computes a bounded security risk score in [0, 100].
 * Returns KIRA_FLATPAK_OK on success or a negative error code.
 */
int kira_flatpak_eval_sandbox(const kira_flatpak_meta_t *meta, kira_flatpak_sandbox_t *sb);

/*
 * Audits parsed metadata for dangerous ambient sandbox escape permissions:
 *   - KIRA_FLATPAK_RISK_FLAG_HOST_FS      (filesystems=host, host-os, host-etc, /)
 *   - KIRA_FLATPAK_RISK_FLAG_SESSION_BUS  (sockets=session-bus)
 *   - KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL   (devices=all)
 *   - KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK (org.freedesktop.Flatpak talk/own)
 *
 * Returns a bitmask of kira_flatpak_risk_flags_t flags detected (0 if none or on error).
 * If out_status is non-NULL, stores:
 *   - KIRA_FLATPAK_ERR_ARGS / ERR_FORMAT / ERR_OVERFLOW on invalid metadata,
 *   - KIRA_FLATPAK_ERR_POLICY when strict_mode is true and any escape flag is detected,
 *   - KIRA_FLATPAK_OK otherwise.
 */
uint32_t kira_flatpak_audit_permissions(const kira_flatpak_meta_t *meta,
                                        bool strict_mode,
                                        int *out_status);

/*
 * Evaluates parsed metadata into *sb and enforces strict_mode sandbox escape rejection.
 * If out_risk_flags is non-NULL, stores the detected kira_flatpak_risk_flags_t bitmask.
 * When strict_mode is true and any escape flag is set, zeroes *sb (fail-closed)
 * and returns KIRA_FLATPAK_ERR_POLICY.
 */
int kira_flatpak_eval_sandbox_strict(const kira_flatpak_meta_t *meta,
                                     bool strict_mode,
                                     kira_flatpak_sandbox_t *sb,
                                     uint32_t *out_risk_flags);

/*
 * Human-readable string helpers for enum values.
 */
const char *kira_flatpak_kind_str(kira_flatpak_ref_kind_t kind);
const char *kira_flatpak_fs_level_str(kira_flatpak_fs_level_t level);
const char *kira_flatpak_risk_tier_str(kira_flatpak_risk_tier_t tier);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FLATPAK_H */
