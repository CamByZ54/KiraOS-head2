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

_Static_assert(KIRA_WAYDROID_STAGING_MIN_BYTES == KIRA_HUGEPAGE_SIZE,
               "Staging arena minimum must match 2 MiB hugepage size");
_Static_assert(sizeof(kira_waydroid_cfg_t) < 65536U,
               "kira_waydroid_cfg_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_ctrl_t) < 65536U,
               "kira_waydroid_ctrl_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_intent_t) < 65536U,
               "kira_waydroid_intent_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_apk_check_t) < 65536U,
               "kira_waydroid_apk_check_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_isolation_t) < 65536U,
               "kira_waydroid_isolation_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_launch_plan_t) < 65536U,
               "kira_waydroid_launch_plan_t must stay < 64 KiB stack frame guard");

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

/*
 * Returns the uppercase name of a session state ("STOPPED", etc.).
 * requires:   any kira_waydroid_state_t enum value.
 * ensures:    returns static uppercase state string.
 * terminates: O(1)
 * effects:    none (pure).
 */
const char *kira_waydroid_state_str(kira_waydroid_state_t state);

/*
 * Parses a state string (case-insensitive) into kira_waydroid_state_t.
 * requires:   str != NULL, out_state != NULL.
 * ensures:    writes *out_state on KIRA_WAYDROID_OK, or returns negative error.
 * terminates: O(1)
 * effects:    writes *out_state on success.
 */
kira_waydroid_err_t kira_waydroid_state_parse(const char *str,
                                              kira_waydroid_state_t *out_state);

/*
 * Returns true if transitioning from `from` to `to` is valid.
 * requires:   valid or invalid state enum values.
 * ensures:    returns true iff transition from -> to is permitted.
 * terminates: O(1)
 * effects:    none (pure).
 */
bool kira_waydroid_state_can_transition(kira_waydroid_state_t from,
                                        kira_waydroid_state_t to);

/* -------------------------------------------------------------------------
 * Input Validation API (Command Injection Prevention)
 * ------------------------------------------------------------------------- */

/*
 * Validates an Android application package name (e.g. "org.mozilla.firefox").
 * requires:   pkg may be NULL or NUL-terminated string.
 * ensures:    returns true iff pkg is a valid Android package identifier.
 * terminates: O(min(strlen(pkg), KIRA_WAYDROID_PKG_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_validate_package(const char *pkg);

/*
 * Validates an Android package name against strict syntax:
 *   [a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+
 * Enforces a maximum length of 128 chars and rejects "..", spaces,
 * control characters, and shell metacharacters.
 * requires:   pkg may be NULL or NUL-terminated string.
 * ensures:    returns true iff pkg matches strict Android package syntax.
 * terminates: O(min(strlen(pkg), KIRA_WAYDROID_PKG_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_valid_pkg_name(const char *pkg);

/*
 * Validates an Android .apk file path, rejecting "..", control characters,
 * shell metacharacters, leading '-', and non-".apk" extensions.
 * requires:   path may be NULL or NUL-terminated string.
 * ensures:    returns true iff path is a safe .apk path.
 * terminates: O(min(strlen(path), KIRA_WAYDROID_PATH_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_valid_apk_path(const char *path);

/*
 * Validates an Android/Waydroid property key (e.g. "persist.waydroid.multi_windows").
 * requires:   key may be NULL or NUL-terminated string.
 * ensures:    returns true iff key is a safe Waydroid property key.
 * terminates: O(min(strlen(key), KIRA_WAYDROID_PROP_KEY_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_validate_prop_key(const char *key);

/*
 * Validates an Android/Waydroid property value (no whitespace or shell chars).
 * requires:   value may be NULL or NUL-terminated string.
 * ensures:    returns true iff value contains no whitespace, control, or shell chars.
 * terminates: O(min(strlen(value), KIRA_WAYDROID_PROP_VAL_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_validate_prop_value(const char *value);

/*
 * Validates an Android intent action (e.g. "android.intent.action.VIEW").
 * requires:   action may be NULL or NUL-terminated string.
 * ensures:    returns true iff action is a valid dotted Android intent action.
 * terminates: O(min(strlen(action), KIRA_WAYDROID_ACTION_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_validate_action(const char *action);

/*
 * Validates a safe URI for intent bridging (scheme://... with no shell metachars).
 * requires:   uri may be NULL or NUL-terminated string.
 * ensures:    returns true iff uri is a safe RFC 3986 URI without shell metachars.
 * terminates: O(min(strlen(uri), KIRA_WAYDROID_URI_MAX))
 * effects:    none (read-only).
 */
bool kira_waydroid_validate_uri(const char *uri);

/*
 * Validates a MIME type (e.g. "text/plain", "image/png").
 * requires:   mime may be NULL or NUL-terminated string.
 * ensures:    returns true iff mime matches type/subtype syntax.
 * terminates: O(min(strlen(mime), 64))
 * effects:    none (read-only).
 */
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
 * requires:   apk_path != NULL; out may be NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff archive is valid and safe; populates *out.
 * terminates: O(file_size_tail + cd_entries)
 * effects:    opens/reads apk_path; allocates temporary hugepage/heap arenas; writes *out.
 */
kira_waydroid_err_t kira_waydroid_validate_apk_file(const char *apk_path,
                                                    kira_waydroid_apk_check_t *out);

/* -------------------------------------------------------------------------
 * Safe Command Formatting API
 * ------------------------------------------------------------------------- */

/*
 * Formats: waydroid app launch <pkg>
 * requires:   pkg != NULL, out != NULL, out_cap > 0.
 * ensures:    writes validated launch command into out on KIRA_WAYDROID_OK.
 * terminates: O(strlen(pkg))
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_app_launch(const char *pkg,
                                                    char *out,
                                                    size_t out_cap);

/*
 * Formats: waydroid app install <apk_path> (strict absolute .apk path)
 * requires:   apk_path != NULL, out != NULL, out_cap > 0.
 * ensures:    writes validated install command into out on KIRA_WAYDROID_OK.
 * terminates: O(strlen(apk_path))
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_app_install(const char *apk_path,
                                                     char *out,
                                                     size_t out_cap);

/*
 * Formats: waydroid prop set <key> <value>
 * requires:   key != NULL, value != NULL, out != NULL, out_cap > 0.
 * ensures:    writes validated prop set command into out on KIRA_WAYDROID_OK.
 * terminates: O(strlen(key) + strlen(value))
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_prop_set(const char *key,
                                                  const char *value,
                                                  char *out,
                                                  size_t out_cap);

/*
 * Formats: waydroid prop get <key>
 * requires:   key != NULL, out != NULL, out_cap > 0.
 * ensures:    writes validated prop get command into out on KIRA_WAYDROID_OK.
 * terminates: O(strlen(key))
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_prop_get(const char *key,
                                                  char *out,
                                                  size_t out_cap);

/*
 * Formats: waydroid prop set persist.waydroid.multi_windows <true|false>
 * requires:   out != NULL, out_cap > 0.
 * ensures:    writes multi_windows property command into out.
 * terminates: O(1)
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_multi_window(bool enabled,
                                                      char *out,
                                                      size_t out_cap);

/*
 * Formats width and height property commands for Waydroid window geometry.
 * requires:   out_width_cmd != NULL, out_height_cmd != NULL, width in [240,7680], height in [240,4320].
 * ensures:    writes width and height property commands on KIRA_WAYDROID_OK.
 * terminates: O(1)
 * effects:    writes out_width_cmd and out_height_cmd.
 */
kira_waydroid_err_t kira_waydroid_format_window_size(uint32_t width,
                                                     uint32_t height,
                                                     char *out_width_cmd,
                                                     size_t width_cap,
                                                     char *out_height_cmd,
                                                     size_t height_cap);

/*
 * Formats lifecycle commands (session start/stop, container freeze/unfreeze, etc.).
 * requires:   out != NULL, out_cap > 0, valid cmd enum.
 * ensures:    writes lifecycle command string into out on KIRA_WAYDROID_OK.
 * terminates: O(1)
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_session_cmd(kira_waydroid_session_cmd_t cmd,
                                                     char *out,
                                                     size_t out_cap);

/*
 * Formats a safe intent bridge command.
 * If only URI is set (action empty, package empty, mime empty):
 *   waydroid app intent <uri>
 * Otherwise formats:
 *   waydroid shell am start -a <action> [-d <uri>] [-t <mime>] [-p <pkg>]
 * requires:   intent != NULL, out != NULL, out_cap > 0.
 * ensures:    writes validated intent command into out on KIRA_WAYDROID_OK.
 * terminates: O(1)
 * effects:    writes out.
 */
kira_waydroid_err_t kira_waydroid_format_intent_cmd(const kira_waydroid_intent_t *intent,
                                                    char *out,
                                                    size_t out_cap);

/* -------------------------------------------------------------------------
 * Controller API
 * ------------------------------------------------------------------------- */

/*
 * Initializes the Waydroid controller in STOPPED state.
 * requires:   ctrl may be NULL or valid pointer.
 * ensures:    zeroes *ctrl and sets state = KIRA_WAYDROID_STATE_STOPPED.
 * terminates: O(1)
 * effects:    writes *ctrl.
 */
void kira_waydroid_ctrl_init(kira_waydroid_ctrl_t *ctrl);

/*
 * Loads and validates waydroid.cfg into the controller, syncing known [properties].
 * requires:   ctrl != NULL; ini_text != NULL when ini_len > 0.
 * ensures:    parses, validates, and applies INI configuration to *ctrl.
 * terminates: O(ini_len)
 * effects:    mutates *ctrl on success.
 */
kira_waydroid_err_t kira_waydroid_ctrl_load_cfg(kira_waydroid_ctrl_t *ctrl,
                                                const char *ini_text,
                                                size_t ini_len);

/*
 * Advances the controller session state machine if the transition is legal.
 * requires:   ctrl != NULL.
 * ensures:    transitions ctrl->state to next_state iff legal.
 * terminates: O(1)
 * effects:    mutates *ctrl on state change.
 */
kira_waydroid_err_t kira_waydroid_ctrl_set_state(kira_waydroid_ctrl_t *ctrl,
                                                 kira_waydroid_state_t next_state);

/*
 * Parses `waydroid status` text output and synchronizes controller state,
 * IP address, and vendor_type (if present).
 * requires:   ctrl != NULL; status_text != NULL when status_len > 0.
 * ensures:    parses status output and updates ctrl state/ip/vendor_type.
 * terminates: O(status_len)
 * effects:    mutates *ctrl.
 */
kira_waydroid_err_t kira_waydroid_ctrl_sync_status(kira_waydroid_ctrl_t *ctrl,
                                                   const char *status_text,
                                                   size_t status_len);

/*
 * Updates the controller's multi-window setting and formats the corresponding
 * `waydroid prop set persist.waydroid.multi_windows <true|false>` command.
 * requires:   ctrl != NULL, out_cmd != NULL, out_cap > 0.
 * ensures:    writes command into out_cmd and updates ctrl->multi_windows.
 * terminates: O(1)
 * effects:    writes out_cmd and ctrl->multi_windows.
 */
kira_waydroid_err_t kira_waydroid_ctrl_set_multi_window(kira_waydroid_ctrl_t *ctrl,
                                                        bool enabled,
                                                        char *out_cmd,
                                                        size_t out_cap);

/*
 * Formats a safe `waydroid app launch <pkg>` command.
 * Requires the controller session state to be KIRA_WAYDROID_STATE_RUNNING.
 * requires:   ctrl != NULL, pkg != NULL, out_cmd != NULL, out_cap > 0, state == RUNNING.
 * ensures:    writes launch command into out_cmd and increments launch_count.
 * terminates: O(strlen(pkg))
 * effects:    writes out_cmd and increments ctrl->launch_count.
 */
kira_waydroid_err_t kira_waydroid_ctrl_launch_app(kira_waydroid_ctrl_t *ctrl,
                                                  const char *pkg,
                                                  char *out_cmd,
                                                  size_t out_cap);

/*
 * Formats a safe intent bridge command.
 * Requires the controller session state to be KIRA_WAYDROID_STATE_RUNNING.
 * requires:   ctrl != NULL, intent != NULL, out_cmd != NULL, out_cap > 0, state == RUNNING.
 * ensures:    writes intent command into out_cmd and increments intent_count.
 * terminates: O(1)
 * effects:    writes out_cmd and increments ctrl->intent_count.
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
 * requires:   iso != NULL.
 * ensures:    returns 0 iff binderfs nodes, split_privilege, and Wayland socket are valid.
 * terminates: O(1) syscall
 * effects:    lstat() on iso->wl_socket_path if non-empty.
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
 * requires:   binder_node != NULL, apk_abi != NULL, install_dir != NULL.
 * ensures:    returns 0 iff binder_node, ABI/NDK gate, and install_dir are safe.
 * terminates: O(PATH_MAX)
 * effects:    none (read-only).
 */
int kira_waydroid_validate_apk_bridge(const char *binder_node,
                                      const char *apk_abi,
                                      int has_ndk_translation,
                                      const char *install_dir);

/* -------------------------------------------------------------------------
 * Runtime Launch Hardening, 16 KiB Alignment & 2 MiB Staging Arena API
 * ------------------------------------------------------------------------- */

/*
 * Returns true iff value is non-zero and 16 KiB (16384-byte) aligned.
 * requires:   any uint64_t value.
 * ensures:    returns true iff value > 0 and (value % 16384) == 0.
 * terminates: O(1)
 * effects:    none (pure).
 */
bool kira_waydroid_is_16k_aligned(uint64_t value);

/*
 * Validates binderfs / ashmem / memfd runtime IPC policy:
 * - binder_node must be a safe "/dev/binderfs/<node>" or "/dev/binder[0-9]*" path.
 * - memfd_enforced must be true.
 * - ashmem_path must be NULL/empty (or not "/dev/ashmem") when memfd is enforced.
 * requires:   binder_node != NULL; ashmem_path may be NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff binderfs, memfd, and ashmem policy pass.
 * terminates: O(min(strlen(binder_node), KIRA_WAYDROID_PATH_MAX))
 * effects:    none (read-only).
 */
kira_waydroid_err_t kira_waydroid_validate_ipc_runtime(const char *binder_node,
                                                       const char *ashmem_path,
                                                       bool memfd_enforced);

/*
 * Validates Android container capability confinement:
 * - Requires no_new_privs == true, uid != 0, gid != 0.
 * - Rejects any bit in KIRA_WAYDROID_CAP_FORBIDDEN_MASK or outside
 *   KIRA_WAYDROID_CAP_SAFE_MASK.
 * requires:   any cap_mask, no_new_privs, uid, gid.
 * ensures:    returns KIRA_WAYDROID_OK iff unprivileged and cap_mask <= SAFE_MASK.
 * terminates: O(1)
 * effects:    none (pure).
 */
kira_waydroid_err_t kira_waydroid_validate_caps(uint64_t cap_mask,
                                                bool no_new_privs,
                                                uint32_t uid,
                                                uint32_t gid);

/*
 * Initializes a launch-plan descriptor and allocates its staging arena
 * (at least KIRA_WAYDROID_STAGING_MIN_BYTES = 2 MiB via kira_huge_alloc,
 * with no 4 MiB cap).
 * requires:   plan != NULL.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE staging_arena and zeroes *plan.
 * terminates: O(1) syscall
 * effects:    allocates anonymous hugepage/heap arena; writes *plan.
 */
kira_waydroid_err_t kira_waydroid_launch_plan_init(kira_waydroid_launch_plan_t *plan,
                                                   size_t arena_bytes);

/*
 * Releases the launch-plan staging arena via kira_huge_free and zeroes *plan.
 * requires:   plan may be NULL or initialized launch plan.
 * ensures:    staging_arena freed and *plan zeroed.
 * terminates: O(1) syscall
 * effects:    munmap/free on staging_arena; zeroes *plan.
 */
void kira_waydroid_launch_plan_free(kira_waydroid_launch_plan_t *plan);

/*
 * Validates a complete Waydroid launch plan:
 * - package name, optional apk_path, canonical rootfs_path (no traversal)
 * - binderfs isolation, memfd enforcement, ashmem prohibition
 * - 16 KiB page-size alignment
 * - capability confinement and unprivileged UID/GID
 * - valid >= 2 MiB MADV_HUGEPAGE staging arena bounds
 * requires:   plan != NULL.
 * ensures:    returns KIRA_WAYDROID_OK iff all launch plan invariants hold.
 * terminates: O(PATH_MAX)
 * effects:    none (read-only).
 */
kira_waydroid_err_t kira_waydroid_launch_plan_validate(const kira_waydroid_launch_plan_t *plan);

/*
 * Runs the comprehensive Waydroid runtime and hardening selftest suite.
 * requires:   none.
 * ensures:    returns 0 iff all Waydroid subsystem and hardening checks pass.
 * terminates: bounded
 * effects:    allocates/frees temporary arenas and /tmp test files.
 */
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

/*
 * Computes zero-idle teardown plan based on idle duration and active windows.
 * requires:   out != NULL.
 * ensures:    populates *out with 90s grace and cgroup-kill policy.
 * terminates: O(1)
 * effects:    writes *out.
 */
int kira_wd_plan_zero_idle_teardown(uint32_t idle_sec,
                                    bool active_windows,
                                    kira_wd_idle_teardown_plan_t *out);

typedef struct {
    bool memfd_enforced;
    bool suspend_action_none;
    bool binderfs_present;
    bool rust_binder_ready;
} kira_wd_binderfs_probe_t;

/*
 * Probes binderfs and rust_binder readiness under features_dir.
 * requires:   out != NULL; features_dir may be NULL.
 * ensures:    populates *out with memfd/suspend/binderfs flags.
 * terminates: O(1) syscall
 * effects:    open()/openat() on features_dir; writes *out.
 */
int kira_wd_probe_binderfs(const char *features_dir,
                           kira_wd_binderfs_probe_t *out);

/*
 * Runs idle teardown and binderfs probe selftests.
 * requires:   none.
 * ensures:    returns 0 iff all checks pass.
 * terminates: O(1)
 * effects:    probes nonexistent path; no persistent state.
 */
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

/*
 * Validates a dynamic binderfs device node name.
 * requires:   name may be NULL or NUL-terminated string.
 * ensures:    returns 0 iff name is 1..31 chars of [A-Za-z0-9_-] not starting with '-'.
 * terminates: O(KIRA_WD_BINDER_NAME_MAX)
 * effects:    none (read-only).
 */
int kira_wd_validate_binder_name(const char *name);

/*
 * Allocates a dynamic binder node via BINDER_CTL_ADD ioctl.
 * requires:   binder_ctl_path != NULL, node_name != NULL.
 * ensures:    returns 0 and writes major/minor on success, or negative -errno.
 * terminates: O(1) syscall
 * effects:    opens binder_ctl_path; increments internal node counter on success.
 */
int kira_wd_binder_ctl_add(const char *binder_ctl_path,
                           const char *node_name,
                           uint32_t *out_major,
                           uint32_t *out_minor);

/*
 * Runs dynamic binderfs allocator selftests.
 * requires:   none.
 * ensures:    returns 0 iff validation and ctl_add error paths pass.
 * terminates: O(1)
 * effects:    opens /dev/null briefly.
 */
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

/*
 * Probes PSI memory pressure and classifies pressure level.
 * requires:   psi_path may be NULL (defaults to /proc/pressure/memory).
 * ensures:    reads avg10 basis points and classifies PSI level.
 * terminates: O(1) syscall
 * effects:    opens/reads psi_path; writes optional outputs.
 */
int kira_wd_probe_psi_mem(const char *psi_path,
                          uint32_t *some_bp,
                          uint32_t *full_bp,
                          kira_psi_level_t *out_level);

/*
 * Issues PSI-throttled readahead(2) for profile extents.
 * requires:   base_dirfd >= 0, rel_file != NULL, n_ext <= KIRA_PREFETCH_MAX_EXTENTS.
 * ensures:    queues bounded readahead within 15 ms budget and writes *bytes_queued_out.
 * terminates: O(n_ext)
 * effects:    openat()/readahead() on rel_file; writes *bytes_queued_out.
 */
int kira_wd_prefetch_profile(int base_dirfd,
                             const char *rel_file,
                             const kira_prefetch_extent_t *ext,
                             size_t n_ext,
                             kira_psi_level_t psi,
                             size_t *bytes_queued_out);

/*
 * Runs PSI-v2 prefetcher selftests.
 * requires:   none.
 * ensures:    returns 0 iff PSI probe and readahead prefetcher tests pass.
 * terminates: O(1)
 * effects:    creates and cleans up temporary directory under /tmp.
 */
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

/*
 * Performs two-phase binder freeze followed by cgroup.freeze, rolling back on failure.
 * requires:   cgroup_freeze_path != NULL, pid > 1.
 * ensures:    freezes binder then cgroup, or rolls back binder freeze and returns -errno.
 * terminates: O(1) syscall
 * effects:    ioctl() on binder_fd; writes cgroup_freeze_path and *out.
 */
int kira_wd_binder_freeze_two_phase(int binder_fd,
                                    const char *cgroup_freeze_path,
                                    uint32_t pid,
                                    uint32_t timeout_ms,
                                    kira_wd_freeze_result_t *out);

/*
 * Thaws cgroup.freeze then binder transactions for pid.
 * requires:   cgroup_freeze_path != NULL, pid > 1.
 * ensures:    writes '0' to cgroup_freeze_path and unfreezes binder_fd.
 * terminates: O(1) syscall
 * effects:    writes cgroup_freeze_path; ioctl() on binder_fd.
 */
int kira_wd_binder_thaw(int binder_fd,
                        const char *cgroup_freeze_path,
                        uint32_t pid);

/*
 * Runs two-phase binder/cgroup freeze selftests.
 * requires:   none.
 * ensures:    returns 0 iff freeze, rollback, and thaw tests pass.
 * terminates: O(1)
 * effects:    creates and cleans up temporary file under /tmp.
 */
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

/*
 * Initializes GPU fence timeline with clamped max_timeout_ms.
 * requires:   tl != NULL.
 * ensures:    zeroes *tl and clamps max_timeout_ms to [1, 1000].
 * terminates: O(1)
 * effects:    writes *tl.
 */
int kira_w47_gpufence_init(kira_w47_gpufence_timeline_t *tl,
                           uint32_t max_timeout_ms);

/*
 * Submits a monotonically increasing sync_point on the timeline.
 * requires:   tl != NULL, acquire_fd >= -1, sync_point > tl->pending_point.
 * ensures:    advances tl->pending_point to sync_point on 0.
 * terminates: O(1)
 * effects:    writes tl->pending_point.
 */
int kira_w47_gpufence_submit(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             int acquire_fd);

/*
 * Signals completion of sync_point and accounts frame or timeout drop.
 * requires:   tl != NULL, tl->last_signaled < sync_point <= tl->pending_point.
 * ensures:    updates last_signaled and records completed_frames or -ETIMEDOUT drop.
 * terminates: O(1)
 * effects:    mutates *tl.
 */
int kira_w47_gpufence_signal(kira_w47_gpufence_timeline_t *tl,
                             uint64_t sync_point,
                             uint32_t waited_ms);

/*
 * Runs GPU fence timeline handoff selftests.
 * requires:   none.
 * ensures:    returns 0 iff all timeline handoff and timeout checks pass.
 * terminates: O(1)
 * effects:    none.
 */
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

_Static_assert(sizeof(kira_waydroid_container_isolation_t) < 65536U,
               "kira_waydroid_container_isolation_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_surfaceflinger_ipc_t) < 65536U,
               "kira_waydroid_surfaceflinger_ipc_t must stay < 64 KiB stack frame guard");
_Static_assert(sizeof(kira_waydroid_art_bridge_t) < 65536U,
               "kira_waydroid_art_bridge_t must stay < 64 KiB stack frame guard");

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
