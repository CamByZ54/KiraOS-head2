#ifndef KIRA_FSTAB_H
#define KIRA_FSTAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_FSTAB_OK             0
#define KIRA_FSTAB_ERR_INVALID   -1
#define KIRA_FSTAB_ERR_IO        -2
#define KIRA_FSTAB_ERR_SYNTAX    -3
#define KIRA_FSTAB_ERR_OVERFLOW  -4
#define KIRA_FSTAB_ERR_DUPLICATE -5
#define KIRA_FSTAB_ERR_NOT_FOUND -6
#define KIRA_FSTAB_ERR_POLICY    -7

/* Fixed capacity limits (100% static/stack-friendly, zero heap required) */
#define KIRA_FSTAB_SPEC_MAX       256
#define KIRA_FSTAB_MOUNT_MAX      256
#define KIRA_FSTAB_FSTYPE_MAX     64
#define KIRA_FSTAB_OPTIONS_MAX    512
#define KIRA_FSTAB_ERRMSG_MAX     160
#define KIRA_FSTAB_MAX_ENTRIES    128
#define KIRA_FSTAB_MAX_FILE_BYTES (256U * 1024U)

#define KIRA_FSTAB_DEFAULT_PATH   "/etc/fstab"

/* Parsed mount option bitmask flags */
#define KIRA_FSTAB_OPT_NONE       0U
#define KIRA_FSTAB_OPT_RO         (1U << 0)
#define KIRA_FSTAB_OPT_RW         (1U << 1)
#define KIRA_FSTAB_OPT_NOATIME    (1U << 2)
#define KIRA_FSTAB_OPT_RELATIME   (1U << 3)
#define KIRA_FSTAB_OPT_NOEXEC     (1U << 4)
#define KIRA_FSTAB_OPT_NOSUID     (1U << 5)
#define KIRA_FSTAB_OPT_NODEV      (1U << 6)
#define KIRA_FSTAB_OPT_SYNC       (1U << 7)
#define KIRA_FSTAB_OPT_ASYNC      (1U << 8)
#define KIRA_FSTAB_OPT_NOAUTO     (1U << 9)
#define KIRA_FSTAB_OPT_NOFAIL     (1U << 10)
#define KIRA_FSTAB_OPT_DEFAULTS   (1U << 11)
#define KIRA_FSTAB_OPT_BIND       (1U << 12)
#define KIRA_FSTAB_OPT_DISCARD    (1U << 13)
#define KIRA_FSTAB_OPT_USER       (1U << 14)
#define KIRA_FSTAB_OPT_NETDEV     (1U << 15)

typedef enum {
    KIRA_FSTAB_SPEC_UNKNOWN   = 0,
    KIRA_FSTAB_SPEC_DEVICE    = 1,
    KIRA_FSTAB_SPEC_UUID      = 2,
    KIRA_FSTAB_SPEC_PARTUUID  = 3,
    KIRA_FSTAB_SPEC_LABEL     = 4,
    KIRA_FSTAB_SPEC_PARTLABEL = 5,
    KIRA_FSTAB_SPEC_NETWORK   = 6,
    KIRA_FSTAB_SPEC_PSEUDO    = 7
} kira_fstab_spec_type_t;

typedef enum {
    KIRA_FSTAB_ACTION_MOUNT  = 0,
    KIRA_FSTAB_ACTION_BIND   = 1,
    KIRA_FSTAB_ACTION_SWAPON = 2
} kira_fstab_action_t;

typedef struct {
    char                   spec[KIRA_FSTAB_SPEC_MAX];
    char                   spec_value[KIRA_FSTAB_SPEC_MAX];
    kira_fstab_spec_type_t spec_type;
    char                   mountpoint[KIRA_FSTAB_MOUNT_MAX];
    char                   fstype[KIRA_FSTAB_FSTYPE_MAX];
    char                   options[KIRA_FSTAB_OPTIONS_MAX];
    uint32_t               flags;
    uint32_t               dump;
    uint32_t               pass;
    uint32_t               line_number;
} kira_fstab_entry_t;

typedef struct {
    kira_fstab_entry_t entries[KIRA_FSTAB_MAX_ENTRIES];
    size_t             count;
    uint32_t           error_line;
    char               error_msg[KIRA_FSTAB_ERRMSG_MAX];
} kira_fstab_table_t;

typedef struct {
    kira_fstab_entry_t  entry;
    kira_fstab_action_t action;
    uint32_t            order_index;
    bool                is_root;
    bool                fsck_required;
    bool                allow_fail;
    bool                is_network;
} kira_fstab_plan_step_t;

typedef struct {
    kira_fstab_plan_step_t steps[KIRA_FSTAB_MAX_ENTRIES];
    size_t                 count;
    size_t                 mount_count;
    size_t                 bind_count;
    size_t                 swap_count;
    size_t                 fsck_count;
    size_t                 skipped_noauto;
} kira_fstab_plan_t;

/* Classifies an fstab fs_spec string and optionally extracts its identifier value. */
kira_fstab_spec_type_t kira_fstab_classify_spec(const char *spec,
                                                char *value_out,
                                                size_t value_cap);

/* Returns a human-readable label for a spec type. */
const char *kira_fstab_spec_type_name(kira_fstab_spec_type_t type);

/* Returns a human-readable label for a mount planner action. */
const char *kira_fstab_action_name(kira_fstab_action_t action);

/* Parses comma-separated mount options into a KIRA_FSTAB_OPT_* bitmask. */
uint32_t kira_fstab_parse_options(const char *options);

/* Checks whether a parsed entry contains a specific option flag or key (e.g. "ro", "errors"). */
bool kira_fstab_entry_has_option(const kira_fstab_entry_t *entry, const char *key);

/* Extracts the value of a key=value option (e.g. "errors=remount-ro" -> "remount-ro").
 * Returns KIRA_FSTAB_OK on match, KIRA_FSTAB_ERR_NOT_FOUND if absent, or error code. */
int kira_fstab_entry_get_option(const kira_fstab_entry_t *entry,
                                const char *key,
                                char *val_out,
                                size_t val_cap);

/* Parses /etc/fstab content from a NUL-terminated string into out.
 * Ignores blank lines and '#' comment lines, parses 6-field entries (defaulting
 * omitted dump/pass fields to 0 per fstab(5)), and rejects syntax errors. */
int kira_fstab_parse_string(const char *text, kira_fstab_table_t *out);

/* Parses an /etc/fstab file from disk into out. */
int kira_fstab_parse_file(const char *path, kira_fstab_table_t *out);

/* Parses the default /etc/fstab file into out. */
int kira_fstab_parse_default(kira_fstab_table_t *out);

/* Validates all entries in table (required fields, mountpoint syntax, and
 * duplicate mountpoints). Duplicate "none" and "swap" entries are permitted.
 * On error, populates table->error_line and table->error_msg. */
int kira_fstab_validate(kira_fstab_table_t *table);

/* Enforces KiraOS mount security policy on a parsed table:
 * - Blocks overlayfs lowerdir=/upperdir=/workdir= options containing "..".
 * - Blocks suid/dev/exec on /tmp (requiring nosuid, nodev, and noexec when
 *   /tmp is configured).
 * Returns KIRA_FSTAB_OK on pass, KIRA_FSTAB_ERR_POLICY on violation (writing
 * a human-readable reason to err_buf if provided), or KIRA_FSTAB_ERR_INVALID. */
int kira_fstab_validate_security_policy(const kira_fstab_table_t *table,
                                        char *err_buf,
                                        size_t err_cap);

/* Checks whether the table contains duplicate mountpoints (ignoring "none"/"swap").
 * If found and first_idx/second_idx are non-NULL, outputs their indices. */
bool kira_fstab_has_duplicate_mountpoints(const kira_fstab_table_t *table,
                                          size_t *first_idx,
                                          size_t *second_idx);

/* Finds an entry by normalized mountpoint path, or returns NULL if not found. */
const kira_fstab_entry_t *kira_fstab_find_by_mountpoint(const kira_fstab_table_t *table,
                                                        const char *mountpoint);

/* Sorts table->entries in-place by mount order:
 * 1. Root ("/") first
 * 2. Ascending fsck pass (0, 1, 2, ...)
 * 3. Shallower mountpoint depth first (parent directories before children)
 * 4. Lexicographical mountpoint order, then original line number. */
int kira_fstab_sort_mount_order(kira_fstab_table_t *table);

/* Validates and builds an ordered Zero-Systemd mount plan from table.
 * If include_noauto is false, entries with the "noauto" option are skipped and
 * counted in out_plan->skipped_noauto. Parent mountpoints are guaranteed to
 * precede nested child mountpoints in the resulting plan. */
int kira_fstab_plan_mounts(const kira_fstab_table_t *table,
                           bool include_noauto,
                           kira_fstab_plan_t *out_plan);

/* Formats a mount plan as a human-readable multi-line boot report.
 * Returns number of characters written (excluding NUL), or negative error code. */
int kira_fstab_format_plan(const kira_fstab_plan_t *plan,
                           char *buf,
                           size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FSTAB_H */
