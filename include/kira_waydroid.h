#ifndef KIRA_WAYDROID_H
#define KIRA_WAYDROID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include "kira_hugepage.h"
#include "kira_mglru_psi.h"

#define KIRA_WAYDROID_VERSION         "1.6.0"

#define KIRA_WAYDROID_ARCH_MAX        32U
#define KIRA_WAYDROID_PATH_MAX        256U
#define KIRA_WAYDROID_BINDER_MAX      64U
#define KIRA_WAYDROID_VENDOR_MAX      64U
#define KIRA_WAYDROID_PROP_KEY_MAX    96U
#define KIRA_WAYDROID_PROP_VAL_MAX    128U
#define KIRA_WAYDROID_MAX_PROPS       32U
#define KIRA_WAYDROID_PKG_MAX         128U
#define KIRA_WAYDROID_ACTION_MAX      128U
#define KIRA_WAYDROID_URI_MAX         256U
#define KIRA_WAYDROID_IP_MAX          64U
#define KIRA_WAYDROID_CMD_MAX         512U

/* Pre-flight APK validation limits */
#define KIRA_WAYDROID_APK_MAX_BYTES   (512ULL * 1024ULL * 1024ULL)
#define KIRA_WAYDROID_APK_MAX_ENTRIES 65535U

/* Scoped binderfs isolation limits */
#define KIRA_WAYDROID_BINDERFS_MAX_NODES 8U

/* Page-size alignment constants (4 KiB legacy, 16 KiB Android 15+ target) */
#define KIRA_WAYDROID_PAGE_SIZE_4K    4096U
#define KIRA_WAYDROID_PAGE_SIZE_16K   16384U

/* Minimum staging arena size backed by 2 MiB MADV_HUGEPAGE mapping */
#define KIRA_WAYDROID_STAGING_MIN_BYTES KIRA_HUGEPAGE_SIZE

/* Linux capability bit positions for Android container confinement */
#define KIRA_WAYDROID_CAP_CHOWN             (1ULL << 0)
#define KIRA_WAYDROID_CAP_DAC_OVERRIDE      (1ULL << 1)
#define KIRA_WAYDROID_CAP_FOWNER            (1ULL << 3)
#define KIRA_WAYDROID_CAP_FSETID            (1ULL << 4)
#define KIRA_WAYDROID_CAP_KILL              (1ULL << 5)
#define KIRA_WAYDROID_CAP_SETGID            (1ULL << 6)
#define KIRA_WAYDROID_CAP_SETUID            (1ULL << 7)
#define KIRA_WAYDROID_CAP_NET_BIND_SERVICE  (1ULL << 10)
#define KIRA_WAYDROID_CAP_NET_ADMIN         (1ULL << 12)
#define KIRA_WAYDROID_CAP_NET_RAW           (1ULL << 13)
#define KIRA_WAYDROID_CAP_IPC_LOCK          (1ULL << 14)
#define KIRA_WAYDROID_CAP_SYS_MODULE        (1ULL << 16)
#define KIRA_WAYDROID_CAP_SYS_RAWIO         (1ULL << 17)
#define KIRA_WAYDROID_CAP_SYS_CHROOT        (1ULL << 18)
#define KIRA_WAYDROID_CAP_SYS_PTRACE        (1ULL << 19)
#define KIRA_WAYDROID_CAP_SYS_ADMIN         (1ULL << 21)
#define KIRA_WAYDROID_CAP_MKNOD             (1ULL << 27)
#define KIRA_WAYDROID_CAP_AUDIT_WRITE       (1ULL << 29)

/* Confined Android runtime capability allow-list and forbidden mask */
#define KIRA_WAYDROID_CAP_SAFE_MASK                                         \
    (KIRA_WAYDROID_CAP_CHOWN | KIRA_WAYDROID_CAP_FOWNER |                   \
     KIRA_WAYDROID_CAP_FSETID | KIRA_WAYDROID_CAP_KILL |                    \
     KIRA_WAYDROID_CAP_NET_BIND_SERVICE | KIRA_WAYDROID_CAP_IPC_LOCK)

#define KIRA_WAYDROID_CAP_FORBIDDEN_MASK                                    \
    (KIRA_WAYDROID_CAP_DAC_OVERRIDE | KIRA_WAYDROID_CAP_SETGID |            \
     KIRA_WAYDROID_CAP_SETUID | KIRA_WAYDROID_CAP_NET_ADMIN |               \
     KIRA_WAYDROID_CAP_NET_RAW | KIRA_WAYDROID_CAP_SYS_MODULE |             \
     KIRA_WAYDROID_CAP_SYS_RAWIO | KIRA_WAYDROID_CAP_SYS_CHROOT |           \
     KIRA_WAYDROID_CAP_SYS_PTRACE | KIRA_WAYDROID_CAP_SYS_ADMIN |           \
     KIRA_WAYDROID_CAP_MKNOD | KIRA_WAYDROID_CAP_AUDIT_WRITE)

/* Standard Waydroid property keys */
#define KIRA_WAYDROID_PROP_MULTI_WINDOWS       "persist.waydroid.multi_windows"
#define KIRA_WAYDROID_PROP_CURSOR_SUBSURFACE   "persist.waydroid.cursor_on_subsurface"
#define KIRA_WAYDROID_PROP_INVERT_COLORS       "persist.waydroid.invert_colors"
#define KIRA_WAYDROID_PROP_WIDTH               "persist.waydroid.width"
#define KIRA_WAYDROID_PROP_HEIGHT              "persist.waydroid.height"
#define KIRA_WAYDROID_PROP_WIDTH_PADDING       "persist.waydroid.width_padding"
#define KIRA_WAYDROID_PROP_HEIGHT_PADDING      "persist.waydroid.height_padding"
#define KIRA_WAYDROID_PROP_SUSPEND             "persist.waydroid.suspend"

typedef enum {
    KIRA_WAYDROID_OK = 0,
    KIRA_WAYDROID_ERR_INVALID_ARG = -1,
    KIRA_WAYDROID_ERR_PARSE = -2,
    KIRA_WAYDROID_ERR_BUFFER_TOO_SMALL = -3,
    KIRA_WAYDROID_ERR_INVALID_STATE = -4,
    KIRA_WAYDROID_ERR_UNSAFE_INPUT = -5,
    KIRA_WAYDROID_ERR_NOT_FOUND = -6,
    KIRA_WAYDROID_ERR_LIMIT_REACHED = -7,
    KIRA_WAYDROID_ERR_MISSING_FIELD = -8,
    KIRA_WAYDROID_ERR_IO = -9,
    KIRA_WAYDROID_ERR_BAD_APK = -10,
    KIRA_WAYDROID_ERR_ZIP_SLIP = -11
} kira_waydroid_err_t;

typedef enum {
    KIRA_WAYDROID_STATE_STOPPED = 0,
    KIRA_WAYDROID_STATE_STARTING,
    KIRA_WAYDROID_STATE_RUNNING,
    KIRA_WAYDROID_STATE_FROZEN
} kira_waydroid_state_t;

typedef enum {
    KIRA_WAYDROID_CMD_SESSION_START = 0,
    KIRA_WAYDROID_CMD_SESSION_STOP,
    KIRA_WAYDROID_CMD_CONTAINER_FREEZE,
    KIRA_WAYDROID_CMD_CONTAINER_UNFREEZE,
    KIRA_WAYDROID_CMD_STATUS,
    KIRA_WAYDROID_CMD_SHOW_FULL_UI
} kira_waydroid_session_cmd_t;

typedef struct {
    char key[KIRA_WAYDROID_PROP_KEY_MAX];
    char value[KIRA_WAYDROID_PROP_VAL_MAX];
} kira_waydroid_prop_t;

typedef struct {
    /* Core [waydroid] INI properties */
    char arch[KIRA_WAYDROID_ARCH_MAX];
    char images_path[KIRA_WAYDROID_PATH_MAX];
    char binder[KIRA_WAYDROID_BINDER_MAX];
    char vendor_type[KIRA_WAYDROID_VENDOR_MAX];

    bool has_arch;
    bool has_images_path;
    bool has_binder;
    bool has_vendor_type;

    /* Additional [properties] entries */
    kira_waydroid_prop_t props[KIRA_WAYDROID_MAX_PROPS];
    size_t prop_count;
} kira_waydroid_cfg_t;

typedef struct {
    char action[KIRA_WAYDROID_ACTION_MAX];
    char uri[KIRA_WAYDROID_URI_MAX];
    char package_name[KIRA_WAYDROID_PKG_MAX];
    char mime_type[64];
} kira_waydroid_intent_t;

typedef struct {
    uint64_t file_size;
    uint32_t entry_count;
    uint32_t dex_count;
    uint32_t native_lib_count;
    bool     has_manifest;
    bool     has_zip_slip;
    char     offending_entry[KIRA_WAYDROID_PATH_MAX];
} kira_waydroid_apk_check_t;

typedef struct {
    kira_waydroid_cfg_t   cfg;
    kira_waydroid_state_t state;
    bool                  multi_windows;
    bool                  cursor_on_subsurface;
    uint32_t              window_width;
    uint32_t              window_height;
    char                  ip_address[KIRA_WAYDROID_IP_MAX];
    uint32_t              transition_count;
    uint32_t              launch_count;
    uint32_t              intent_count;
} kira_waydroid_ctrl_t;

typedef struct {
    uint8_t  binderfs_max_nodes;
    char     wl_socket_path[KIRA_WAYDROID_PATH_MAX];
    uint32_t session_uid;
    bool     split_privilege;
    bool     allow_privileged_lxc_in_session;
} kira_waydroid_isolation_t;

typedef struct {
    char            pkg[KIRA_WAYDROID_PKG_MAX];
    char            apk_path[KIRA_WAYDROID_PATH_MAX];
    char            rootfs_path[KIRA_WAYDROID_PATH_MAX];
    char            binder_node[KIRA_WAYDROID_PATH_MAX];
    uint32_t        page_size;
    uint32_t        session_uid;
    uint32_t        session_gid;
    uint64_t        cap_mask;
    bool            no_new_privs;
    bool            memfd_enforced;
    bool            ashmem_forbidden;
    bool            binderfs_isolated;
    kira_huge_buf_t staging_arena;
    size_t          staging_capacity;
    size_t          staging_used;
} kira_waydroid_launch_plan_t;

/* -------------------------------------------------------------------------
 * Configuration (waydroid.cfg INI) API
 * ------------------------------------------------------------------------- */

/*
 * Initializes a configuration struct to empty defaults.
 * requires:   cfg may be NULL (no-op) or valid pointer to kira_waydroid_cfg_t.
 * ensures:    all fields zeroed when cfg != NULL.
 * terminates: O(1)
 * effects:    writes *cfg.
 */
void kira_waydroid_cfg_init(kira_waydroid_cfg_t *cfg);

/*
 * Parses Waydroid INI configuration text (e.g. /var/lib/waydroid/waydroid.cfg).
 * requires:   cfg != NULL; ini_text != NULL when ini_len > 0.
 * ensures:    returns KIRA_WAYDROID_OK on valid INI, or negative error code.
 * terminates: O(ini_len)
 * effects:    mutates *cfg.
 */
kira_waydroid_err_t kira_waydroid_cfg_parse(kira_waydroid_cfg_t *cfg,
                                            const char *ini_text,
                                            size_t ini_len);

/*
 * Validates that all 4 required [waydroid] properties are present and safe.
 * requires:   cfg != NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff all core fields and props are valid.
 * terminates: O(cfg->prop_count)
 * effects:    none (read-only).
 */
kira_waydroid_err_t kira_waydroid_cfg_validate(const kira_waydroid_cfg_t *cfg);

/*
 * Looks up a property value in cfg->props by key. Returns NULL if absent.
 * requires:   cfg != NULL, key != NULL.
 * ensures:    returns pointer into cfg->props[i].value or NULL.
 * terminates: O(cfg->prop_count)
 * effects:    none (read-only).
 */
const char *kira_waydroid_cfg_get_prop(const kira_waydroid_cfg_t *cfg,
                                       const char *key);

/* -------------------------------------------------------------------------
 * Session State Machine API
 * ------------------------------------------------------------------------- */

/* Returns the uppercase name of a session state ("STOPPED", etc.). */
const char *kira_waydroid_state_str(kira_waydroid_state_t state);

/* Parses a state string (case-insensitive) into kira_waydroid_state_t. */
kira_waydroid_err_t kira_waydroid_state_parse(const char *str,
                                              kira_waydroid_state_t *out_state);

/* Returns true if transitioning from `from` to `to` is valid. */
bool kira_waydroid_state_can_transition(kira_waydroid_state_t from,
                                        kira_waydroid_state_t to);

/* -------------------------------------------------------------------------
 * Input Validation API (Command Injection Prevention)
 * ------------------------------------------------------------------------- */

/* Validates an Android application package name (e.g. "org.mozilla.firefox"). */
bool kira_waydroid_validate_package(const char *pkg);

/*
 * Validates an Android package name against strict syntax:
 *   [a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+
 * Enforces a maximum length of 128 chars and rejects "..", spaces,
 * control characters, and shell metacharacters.
 */
bool kira_waydroid_valid_pkg_name(const char *pkg);

/*
 * Validates an Android .apk file path, rejecting "..", control characters,
 * shell metacharacters, leading '-', and non-".apk" extensions.
 */
bool kira_waydroid_valid_apk_path(const char *path);

/* Validates an Android/Waydroid property key (e.g. "persist.waydroid.multi_windows"). */
bool kira_waydroid_validate_prop_key(const char *key);

/* Validates an Android/Waydroid property value (no whitespace or shell chars). */
bool kira_waydroid_validate_prop_value(const char *value);

/* Validates an Android intent action (e.g. "android.intent.action.VIEW"). */
bool kira_waydroid_validate_action(const char *action);

/* Validates a safe URI for intent bridging (scheme://... with no shell metachars). */
bool kira_waydroid_validate_uri(const char *uri);

/* Validates a MIME type (e.g. "text/plain", "image/png"). */
bool kira_waydroid_validate_mime(const char *mime);

/* -------------------------------------------------------------------------
 * APK Pre-Flight Validation API
 * ------------------------------------------------------------------------- */

/*
 * Pre-flight validates an Android .apk archive before installation:
 * - Opens with O_RDONLY | O_NOFOLLOW | O_CLOEXEC, verifies regular file and
 *   bounded size (<= KIRA_WAYDROID_APK_MAX_BYTES).
 * - Verifies ZIP local header magic (PK\x03\x04) and parses the ZIP Central
 *   Directory (PK\x05\x06 EOCD -> PK\x01\x02 entries) using 2 MiB hugepage
 *   arenas for large directories.
 * - Rejects zip-slip entry paths containing '..' path components, leading '/',
 *   backslashes, control chars, or embedded NUL bytes.
 * - Verifies AndroidManifest.xml exists and counts classes*.dex and lib/ entries.
 */
kira_waydroid_err_t kira_waydroid_validate_apk_file(const char *apk_path,
                                                    kira_waydroid_apk_check_t *out);

/* -------------------------------------------------------------------------
 * Safe Command Formatting API
 * ------------------------------------------------------------------------- */

/* Formats: waydroid app launch <pkg> */
kira_waydroid_err_t kira_waydroid_format_app_launch(const char *pkg,
                                                    char *out,
                                                    size_t out_cap);

/* Formats: waydroid app install <apk_path> (strict absolute .apk path) */
kira_waydroid_err_t kira_waydroid_format_app_install(const char *apk_path,
                                                     char *out,
                                                     size_t out_cap);

/* Formats: waydroid prop set <key> <value> */
kira_waydroid_err_t kira_waydroid_format_prop_set(const char *key,
                                                  const char *value,
                                                  char *out,
                                                  size_t out_cap);

/* Formats: waydroid prop get <key> */
kira_waydroid_err_t kira_waydroid_format_prop_get(const char *key,
                                                  char *out,
                                                  size_t out_cap);

/* Formats: waydroid prop set persist.waydroid.multi_windows <true|false> */
kira_waydroid_err_t kira_waydroid_format_multi_window(bool enabled,
                                                      char *out,
                                                      size_t out_cap);

/* Formats width and height property commands for Waydroid window geometry. */
kira_waydroid_err_t kira_waydroid_format_window_size(uint32_t width,
                                                     uint32_t height,
                                                     char *out_width_cmd,
                                                     size_t width_cap,
                                                     char *out_height_cmd,
                                                     size_t height_cap);

/* Formats lifecycle commands (session start/stop, container freeze/unfreeze, etc.). */
kira_waydroid_err_t kira_waydroid_format_session_cmd(kira_waydroid_session_cmd_t cmd,
                                                     char *out,
                                                     size_t out_cap);

/*
 * Formats a safe intent bridge command.
 * If only URI is set (action empty, package empty, mime empty):
 *   waydroid app intent <uri>
 * Otherwise formats:
 *   waydroid shell am start -a <action> [-d <uri>] [-t <mime>] [-p <pkg>]
 */
kira_waydroid_err_t kira_waydroid_format_intent_cmd(const kira_waydroid_intent_t *intent,
                                                    char *out,
                                                    size_t out_cap);

/* -------------------------------------------------------------------------
 * Controller API
 * ------------------------------------------------------------------------- */

/* Initializes the Waydroid controller in STOPPED state. */
void kira_waydroid_ctrl_init(kira_waydroid_ctrl_t *ctrl);

/* Loads and validates waydroid.cfg into the controller, syncing known [properties]. */
kira_waydroid_err_t kira_waydroid_ctrl_load_cfg(kira_waydroid_ctrl_t *ctrl,
                                                const char *ini_text,
                                                size_t ini_len);

/* Advances the controller session state machine if the transition is legal. */
kira_waydroid_err_t kira_waydroid_ctrl_set_state(kira_waydroid_ctrl_t *ctrl,
                                                 kira_waydroid_state_t next_state);

/*
 * Parses `waydroid status` text output and synchronizes controller state,
 * IP address, and vendor_type (if present).
 */
kira_waydroid_err_t kira_waydroid_ctrl_sync_status(kira_waydroid_ctrl_t *ctrl,
                                                   const char *status_text,
                                                   size_t status_len);

/*
 * Updates the controller's multi-window setting and formats the corresponding
 * `waydroid prop set persist.waydroid.multi_windows <true|false>` command.
 */
kira_waydroid_err_t kira_waydroid_ctrl_set_multi_window(kira_waydroid_ctrl_t *ctrl,
                                                        bool enabled,
                                                        char *out_cmd,
                                                        size_t out_cap);

/*
 * Formats a safe `waydroid app launch <pkg>` command.
 * Requires the controller session state to be KIRA_WAYDROID_STATE_RUNNING.
 */
kira_waydroid_err_t kira_waydroid_ctrl_launch_app(kira_waydroid_ctrl_t *ctrl,
                                                  const char *pkg,
                                                  char *out_cmd,
                                                  size_t out_cap);

/*
 * Formats a safe intent bridge command.
 * Requires the controller session state to be KIRA_WAYDROID_STATE_RUNNING.
 */
kira_waydroid_err_t kira_waydroid_ctrl_send_intent(kira_waydroid_ctrl_t *ctrl,
                                                   const kira_waydroid_intent_t *intent,
                                                   char *out_cmd,
                                                   size_t out_cap);

/* -------------------------------------------------------------------------
 * Scoped binderfs & Split-Privilege Wayland Socket Isolation API
 * ------------------------------------------------------------------------- */

/*
 * Validates Waydroid container isolation settings:
 * - Requires binderfs_max_nodes in [1, 8].
 * - Rejects allow_privileged_lxc_in_session when split_privilege is enabled.
 * - If wl_socket_path is non-empty, rejects '..' traversal and control chars,
 *   and verifies via lstat() that it is not a symlink, is a UNIX socket
 *   (S_ISSOCK), and is owned by session_uid.
 * Returns KIRA_WAYDROID_OK (0) on success or a negative kira_waydroid_err_t.
 */
int kira_waydroid_validate_isolation(const kira_waydroid_isolation_t *iso);

/* -------------------------------------------------------------------------
 * Waydroid Android APK Binder Bridge Hardening API
 * ------------------------------------------------------------------------- */

/*
 * Validates an Android .apk binder bridge configuration:
 * - Requires binder_node to start with "/dev/binderfs/" (non-empty node name)
 *   or "/dev/binder", without "..", control characters, or shell metacharacters.
 * - Allows apk_abi of "x86_64" or "x86" directly, or "arm64-v8a" /
 *   "armeabi-v7a" ONLY when has_ndk_translation == 1.
 * - Requires install_dir to be a safe absolute path and rejects any path
 *   containing "/data/local/tmp" or "..".
 * Returns 0 on valid bridge config, -1 otherwise.
 */
int kira_waydroid_validate_apk_bridge(const char *binder_node,
                                      const char *apk_abi,
                                      int has_ndk_translation,
                                      const char *install_dir);

/* -------------------------------------------------------------------------
 * Runtime Launch Hardening, 16 KiB Alignment & 2 MiB Staging Arena API
 * ------------------------------------------------------------------------- */

/* Returns true iff value is non-zero and 16 KiB (16384-byte) aligned. */
bool kira_waydroid_is_16k_aligned(uint64_t value);

/*
 * Validates binderfs / ashmem / memfd runtime IPC policy:
 * - binder_node must be a safe "/dev/binderfs/<node>" or "/dev/binder[0-9]*" path.
 * - memfd_enforced must be true.
 * - ashmem_path must be NULL/empty (or not "/dev/ashmem") when memfd is enforced.
 */
kira_waydroid_err_t kira_waydroid_validate_ipc_runtime(const char *binder_node,
                                                       const char *ashmem_path,
                                                       bool memfd_enforced);

/*
 * Validates Android container capability confinement:
 * - Requires no_new_privs == true, uid != 0, gid != 0.
 * - Rejects any bit in KIRA_WAYDROID_CAP_FORBIDDEN_MASK or outside
 *   KIRA_WAYDROID_CAP_SAFE_MASK.
 */
kira_waydroid_err_t kira_waydroid_validate_caps(uint64_t cap_mask,
                                                bool no_new_privs,
                                                uint32_t uid,
                                                uint32_t gid);

/*
 * Initializes a launch-plan descriptor and allocates its staging arena
 * (at least KIRA_WAYDROID_STAGING_MIN_BYTES = 2 MiB via kira_huge_alloc,
 * with no 4 MiB cap).
 */
kira_waydroid_err_t kira_waydroid_launch_plan_init(kira_waydroid_launch_plan_t *plan,
                                                   size_t arena_bytes);

/* Releases the launch-plan staging arena via kira_huge_free and zeroes *plan. */
void kira_waydroid_launch_plan_free(kira_waydroid_launch_plan_t *plan);

/*
 * Validates a complete Waydroid launch plan:
 * - package name, optional apk_path, canonical rootfs_path (no traversal)
 * - binderfs isolation, memfd enforcement, ashmem prohibition
 * - 16 KiB page-size alignment
 * - capability confinement and unprivileged UID/GID
 * - valid >= 2 MiB MADV_HUGEPAGE staging arena bounds
 */
kira_waydroid_err_t kira_waydroid_launch_plan_validate(const kira_waydroid_launch_plan_t *plan);

/* Runs the comprehensive Waydroid runtime and hardening selftest suite. */
int kira_waydroid_selftest(void);

/* -------------------------------------------------------------------------
 * Waydroid 0 MiB Idle Teardown + Private binderfs + memfd
 * ------------------------------------------------------------------------- */

typedef struct {
    uint32_t grace_sec;
    bool     should_teardown;
    bool     use_cgroup_kill;
    bool     wait_populated_zero;
    bool     forbid_mnt_detach;
    uint32_t est_reclaim_mib;
} kira_wd_idle_teardown_plan_t;

int kira_wd_plan_zero_idle_teardown(uint32_t idle_sec,
                                    bool active_windows,
                                    kira_wd_idle_teardown_plan_t *out);

typedef struct {
    bool memfd_enforced;
    bool suspend_action_none;
    bool binderfs_present;
    bool rust_binder_ready;
} kira_wd_binderfs_probe_t;

int kira_wd_probe_binderfs(const char *features_dir,
                           kira_wd_binderfs_probe_t *out);

int kira_wd_w28_selftest(void);


/* -------------------------------------------------------------------------
 * Dynamic BINDER_CTL_ADD Allocator (Linux 6.18+/7.4 Rust Binder)
 * ------------------------------------------------------------------------- */

#define KIRA_WD_MAX_BINDER_NODES 8U
#define KIRA_WD_BINDER_NAME_MAX  32U

typedef struct {
    char     name[256];
    uint32_t major;
    uint32_t minor;
} kira_wd_binderfs_dev_t;

_Static_assert(sizeof(kira_wd_binderfs_dev_t) == 264U,
               "kira_wd_binderfs_dev_t must match Linux struct binderfs_device (264 bytes)");

#define KIRA_BINDER_CTL_ADD _IOWR('b', 1, kira_wd_binderfs_dev_t)

int kira_wd_validate_binder_name(const char *name);

int kira_wd_binder_ctl_add(const char *binder_ctl_path,
                           const char *node_name,
                           uint32_t *out_major,
                           uint32_t *out_minor);

int kira_wd_w29_selftest(void);


/* -------------------------------------------------------------------------
 * Parent-Side PSI-v2 Throttled readahead(2) Prefetcher
 * ------------------------------------------------------------------------- */

#define KIRA_PREFETCH_MAX_EXTENTS 8U
#define KIRA_PREFETCH_MAX_MS      15U

typedef struct {
    uint64_t offset;
    uint32_t length;
    uint32_t flags;
} kira_prefetch_extent_t;

int kira_wd_probe_psi_mem(const char *psi_path,
                          uint32_t *some_bp,
                          uint32_t *full_bp,
                          kira_psi_level_t *out_level);

int kira_wd_prefetch_profile(int base_dirfd,
                             const char *rel_file,
                             const kira_prefetch_extent_t *ext,
                             size_t n_ext,
                             kira_psi_level_t psi,
                             size_t *bytes_queued_out);

int kira_wd_w30_selftest(void);


/* -------------------------------------------------------------------------
 * Kira-BinderFreezeGuard (Two-Phase Binder + Cgroup v2 Freeze)
 * ------------------------------------------------------------------------- */

#define KIRA_WD_FREEZE_DEFAULT_TIMEOUT_MS 100U
#define KIRA_WD_FREEZE_MAX_TIMEOUT_MS     2000U

struct kira_binder_freeze_info {
    uint32_t pid;
    uint32_t enable;
    uint32_t timeout_ms;
};

_Static_assert(sizeof(struct kira_binder_freeze_info) == 12U,
               "kira_binder_freeze_info must match Linux struct binder_freeze_info (12 bytes)");

#define KIRA_BINDER_FREEZE _IOW('b', 14, struct kira_binder_freeze_info)
#ifndef BINDER_FREEZE
#define BINDER_FREEZE KIRA_BINDER_FREEZE
#endif

typedef struct {
    int      binder_fd;
    uint32_t pid;
    uint32_t timeout_ms;
    bool     frozen;
    bool     rolled_back;
    int      last_errno;
} kira_wd_freeze_result_t;

int kira_wd_binder_freeze_two_phase(int binder_fd,
                                    const char *cgroup_freeze_path,
                                    uint32_t pid,
                                    uint32_t timeout_ms,
                                    kira_wd_freeze_result_t *out);

int kira_wd_binder_thaw(int binder_fd,
                        const char *cgroup_freeze_path,
                        uint32_t pid);

int kira_wd_w31_selftest(void);


/* -------------------------------------------------------------------------
 * Kira-Waydroid-GPUFence (Explicit Sync Timeline Handoff)
 * ------------------------------------------------------------------------- */

#define KIRA_W47_GPUFENCE_MIN_TIMEOUT_MS 1U
#define KIRA_W47_GPUFENCE_MAX_TIMEOUT_MS 1000U

typedef struct kira_w47_gpufence_timeline {
    uint64_t last_signaled;
    uint64_t pending_point;
    uint32_t max_timeout_ms;
    uint32_t timeout_drops;
    uint32_t completed_frames;
} kira_w47_gpufence_timeline_t;

int kira_w47_gpufence_init(kira_w47_gpufence_timeline_t *tl,
                           uint32_t max_timeout_ms);

int kira_w47_gpufence_submit(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             int acquire_fd);

int kira_w47_gpufence_signal(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             uint32_t waited_ms);

int kira_w47_waydroid_gpufence_selftest(void);


/* -------------------------------------------------------------------------
 * Hardened Container Mount/Rootfs Isolation, SurfaceFlinger IPC & ART Bridge
 * ------------------------------------------------------------------------- */

#define KIRA_WAYDROID_APK_UNCOMPRESSED_MAX (2ULL * 1024ULL * 1024ULL * 1024ULL)
#define KIRA_WAYDROID_MAX_MOUNTS           8U

#define KIRA_WD_MNT_RDONLY   (1U << 0)
#define KIRA_WD_MNT_NOSUID   (1U << 1)
#define KIRA_WD_MNT_NODEV    (1U << 2)
#define KIRA_WD_MNT_NOEXEC   (1U << 3)
#define KIRA_WD_MNT_PRIVATE  (1U << 4)
#define KIRA_WD_MNT_SHARED   (1U << 5)
#define KIRA_WD_MNT_BIND     (1U << 6)

typedef struct {
    char     source[KIRA_WAYDROID_PATH_MAX];
    char     target[KIRA_WAYDROID_PATH_MAX];
    uint32_t flags;
    bool     read_only;
} kira_waydroid_mount_entry_t;

typedef struct {
    char                       rootfs_path[KIRA_WAYDROID_PATH_MAX];
    char                       data_path[KIRA_WAYDROID_PATH_MAX];
    bool                       use_pivot_root;
    bool                       mount_ns_private;
    bool                       user_ns_unprivileged;
    uint32_t                   uid_map_host;
    uint32_t                   gid_map_host;
    kira_waydroid_mount_entry_t mounts[KIRA_WAYDROID_MAX_MOUNTS];
    size_t                     mount_count;
} kira_waydroid_container_isolation_t;

typedef struct {
    char     wl_socket_path[KIRA_WAYDROID_PATH_MAX];
    char     binder_node[KIRA_WAYDROID_PATH_MAX];
    char     ashmem_path[KIRA_WAYDROID_PATH_MAX];
    uint32_t session_uid;
    uint32_t width;
    uint32_t height;
    uint32_t target_fps;
    bool     memfd_enforced;
    bool     explicit_dmabuf_sync;
    bool     multi_windows;
} kira_waydroid_surfaceflinger_ipc_t;

typedef struct {
    char            pkg[KIRA_WAYDROID_PKG_MAX];
    char            apk_path[KIRA_WAYDROID_PATH_MAX];
    char            apk_abi[32];
    char            compiler_filter[32];
    char            rootfs_path[KIRA_WAYDROID_PATH_MAX];
    uint32_t        page_size;
    int             has_ndk_translation;
    uint64_t        cap_mask;
    bool            no_new_privs;
    uint32_t        session_uid;
    uint32_t        session_gid;
    kira_huge_buf_t staging_arena;
    size_t          staging_capacity;
    size_t          staging_used;
} kira_waydroid_art_bridge_t;

/*
 * Validates container rootfs and bind-mount isolation policy.
 * requires:   iso != NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff rootfs, user/mount namespaces, and
 *             all mount entries satisfy confinement and flag invariants.
 * terminates: O(iso->mount_count)
 * effects:    lstat() on iso->rootfs_path when verify_fs is true.
 */
kira_waydroid_err_t kira_waydroid_validate_mount_isolation(
    const kira_waydroid_container_isolation_t *iso,
    bool verify_fs);

/*
 * Validates Binder, Ashmem-prohibition/memfd, and SurfaceFlinger Wayland IPC.
 * requires:   sf != NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff binder_node, memfd, SurfaceFlinger
 *             geometry/fps, and optional Wayland socket ownership are valid.
 * terminates: O(PATH_MAX)
 * effects:    lstat() on sf->wl_socket_path when verify_socket is true.
 */
kira_waydroid_err_t kira_waydroid_validate_surfaceflinger_ipc(
    const kira_waydroid_surfaceflinger_ipc_t *sf,
    bool verify_socket);

/*
 * Initializes an ART execution bridge with a >= 2 MiB MADV_HUGEPAGE arena
 * (no 4 MiB cap).
 * requires:   bridge != NULL.
 * ensures:    returns KIRA_WAYDROID_OK with valid >= 2 MiB staging_arena.
 * terminates: O(1) syscall
 * effects:    allocates hugepage/heap arena; writes *bridge.
 */
kira_waydroid_err_t kira_waydroid_art_bridge_init(
    kira_waydroid_art_bridge_t *bridge,
    size_t arena_bytes);

/*
 * Releases the ART execution bridge staging arena and zeroes *bridge.
 * requires:   bridge may be NULL or initialized.
 * ensures:    staging_arena freed and *bridge zeroed.
 * terminates: O(1) syscall
 * effects:    munmap/free on staging_arena; writes *bridge.
 */
void kira_waydroid_art_bridge_free(kira_waydroid_art_bridge_t *bridge);

/*
 * Validates the ART execution bridge + SurfaceFlinger IPC and formats a safe
 * execution command.
 * requires:   bridge != NULL, sf != NULL, out_exec_cmd != NULL, out_cap > 0.
 * ensures:    returns KIRA_WAYDROID_OK and writes validated command iff all
 *             ART, ABI/NDK, capability, 16 KiB, and IPC checks pass.
 * terminates: O(PATH_MAX)
 * effects:    writes out_exec_cmd.
 */
kira_waydroid_err_t kira_waydroid_art_bridge_prepare(
    const kira_waydroid_art_bridge_t *bridge,
    const kira_waydroid_surfaceflinger_ipc_t *sf,
    char *out_exec_cmd,
    size_t out_cap);

/*
 * Pre-flight validates an APK and stages it into a >= 2 MiB MADV_HUGEPAGE
 * arena (no 4 MiB cap).
 * requires:   apk_path != NULL, arena != NULL, out_staged_bytes != NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff APK passes validation and is staged
 *             into *arena with *out_staged_bytes == file_size.
 * terminates: O(file_size)
 * effects:    opens/reads apk_path; allocates *arena; writes *out_staged_bytes.
 */
kira_waydroid_err_t kira_waydroid_stage_apk_into_arena(
    const char *apk_path,
    kira_huge_buf_t *arena,
    size_t *out_staged_bytes);

/* -------------------------------------------------------------------------
 * 0-Float INT8 LSM / Syscall Anomaly Guard Scoring
 * ------------------------------------------------------------------------- */

typedef enum {
    KIRA_WD_ANOMALY_ALLOW = 0,
    KIRA_WD_ANOMALY_AUDIT = 1,
    KIRA_WD_ANOMALY_DENY  = 2
} kira_wd_anomaly_action_t;

typedef struct {
    int8_t path_traversal_risk;
    int8_t cap_priv_risk;
    int8_t ipc_ashmem_risk;
    int8_t mount_escape_risk;
    int8_t syscall_burst_z;
    int8_t zip_ratio_risk;
} kira_wd_lsm_features_t;

typedef struct {
    int32_t                  raw_logit;
    uint8_t                  risk_score;
    kira_wd_anomaly_action_t action;
} kira_wd_lsm_verdict_t;

/*
 * Computes a 0-float INT8 quantized LSM/syscall anomaly risk score.
 * requires:   feat != NULL, out != NULL.
 * ensures:    writes clamped risk_score in [0, 100] and ALLOW/AUDIT/DENY action.
 * terminates: O(1)
 * effects:    writes *out.
 */
int kira_wd_lsm_score_int8(const kira_wd_lsm_features_t *feat,
                           kira_wd_lsm_verdict_t *out);

/*
 * Evaluates a Waydroid launch plan and optional APK check with the 0-float INT8
 * LSM anomaly guard.
 * requires:   plan != NULL, out != NULL; apk may be NULL.
 * ensures:    extracts quantized risk features and populates *out verdict.
 * terminates: O(PATH_MAX)
 * effects:    writes *out.
 */
int kira_wd_lsm_eval_launch(const kira_waydroid_launch_plan_t *plan,
                            const kira_waydroid_apk_check_t *apk,
                            int8_t syscall_burst_z,
                            kira_wd_lsm_verdict_t *out);

#endif /* KIRA_WAYDROID_H */
