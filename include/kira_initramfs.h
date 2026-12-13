#ifndef KIRA_INITRAMFS_H
#define KIRA_INITRAMFS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes */
#define KIRA_INITRD_OK              0
#define KIRA_INITRD_ERR_INVALID    -1
#define KIRA_INITRD_ERR_OVERFLOW   -2
#define KIRA_INITRD_ERR_DUPLICATE  -3
#define KIRA_INITRD_ERR_NOT_FOUND  -4
#define KIRA_INITRD_ERR_SYNTAX     -5
#define KIRA_INITRD_ERR_LOOP       -6
#define KIRA_INITRD_ERR_AUDIT_FAIL -7

/* Fixed capacity limits (100% static/stack-friendly, zero heap required) */
#define KIRA_INITRD_PATH_MAX            256
#define KIRA_INITRD_LINK_MAX            256
#define KIRA_INITRD_MODNAME_MAX         64
#define KIRA_INITRD_MAX_ENTRIES         256
#define KIRA_INITRD_MAX_REQ_MODULES     32
#define KIRA_INITRD_MAX_FINDINGS        64
#define KIRA_INITRD_MSG_MAX             160
#define KIRA_INITRD_SPEC_MAX            160
#define KIRA_INITRD_FSTYPE_MAX          32
#define KIRA_INITRD_FLAGS_MAX           256
#define KIRA_INITRD_CONSOLE_MAX         64
#define KIRA_INITRD_ROOTHASH_LEN        64U
#define KIRA_INITRD_ROOTHASH_MAX        65U
#define KIRA_INITRD_MAX_PLAN_STEPS      16
#define KIRA_INITRD_SYMLINK_MAX_DEPTH   16

/* Default target init binary after switch_root (RFC-W13) */
#define KIRA_INITRD_DEFAULT_INIT        "/system/bin/kira-init"

/* Default uncompressed initramfs memory budget: 64 MiB */
#define KIRA_INITRD_DEFAULT_BUDGET_BYTES (64ULL * 1024ULL * 1024ULL)

/* Portable POSIX file-type & permission mode bits (strict C11 compatible) */
#define KIRA_INITRD_IFMT    0170000U
#define KIRA_INITRD_IFIFO   0010000U
#define KIRA_INITRD_IFCHR   0020000U
#define KIRA_INITRD_IFDIR   0040000U
#define KIRA_INITRD_IFBLK   0060000U
#define KIRA_INITRD_IFREG   0100000U
#define KIRA_INITRD_IFLNK   0120000U
#define KIRA_INITRD_IFSOCK  0140000U

#define KIRA_INITRD_PERM_MASK 0007777U
#define KIRA_INITRD_EXEC_MASK 0000111U
#define KIRA_INITRD_INIT_MODE 0000755U

/* Audit error bitmask flags */
#define KIRA_INITRD_AUDIT_OK                    0U
#define KIRA_INITRD_AUDIT_ERR_MISSING_INIT      (1U << 0)
#define KIRA_INITRD_AUDIT_ERR_INIT_NOT_REG      (1U << 1)
#define KIRA_INITRD_AUDIT_ERR_INIT_PERM         (1U << 2)
#define KIRA_INITRD_AUDIT_ERR_MISSING_DEV       (1U << 3)
#define KIRA_INITRD_AUDIT_ERR_MISSING_PROC      (1U << 4)
#define KIRA_INITRD_AUDIT_ERR_MISSING_SYS       (1U << 5)
#define KIRA_INITRD_AUDIT_ERR_MISSING_NEWROOT   (1U << 6)
#define KIRA_INITRD_AUDIT_ERR_BROKEN_SYMLINK    (1U << 7)
#define KIRA_INITRD_AUDIT_ERR_SYMLINK_LOOP      (1U << 8)
#define KIRA_INITRD_AUDIT_ERR_BUDGET_EXCEEDED   (1U << 9)
#define KIRA_INITRD_AUDIT_ERR_MISSING_MODULE    (1U << 10)
#define KIRA_INITRD_AUDIT_ERR_MISSING_RUN       (1U << 11)

/* Audit warning bitmask flags */
#define KIRA_INITRD_AUDIT_WARN_NONE             0U
#define KIRA_INITRD_AUDIT_WARN_INIT_NONROOT_UID (1U << 0)
#define KIRA_INITRD_AUDIT_WARN_NO_DEV_CONSOLE   (1U << 1)
#define KIRA_INITRD_AUDIT_WARN_NO_DEV_NULL      (1U << 2)

typedef enum {
    KIRA_INITRD_SEVERITY_INFO  = 0,
    KIRA_INITRD_SEVERITY_WARN  = 1,
    KIRA_INITRD_SEVERITY_ERROR = 2
} kira_initrd_severity_t;

typedef enum {
    KIRA_INITRD_ROOT_NONE      = 0,
    KIRA_INITRD_ROOT_DEVICE    = 1,
    KIRA_INITRD_ROOT_UUID      = 2,
    KIRA_INITRD_ROOT_PARTUUID  = 3,
    KIRA_INITRD_ROOT_LABEL     = 4,
    KIRA_INITRD_ROOT_PARTLABEL = 5
} kira_initrd_root_kind_t;

typedef enum {
    KIRA_INITRD_SLOT_UNSPECIFIED = 0,
    KIRA_INITRD_SLOT_A           = 1,
    KIRA_INITRD_SLOT_B           = 2
} kira_initrd_slot_t;

typedef enum {
    KIRA_INITRD_STEP_MOUNT_PSEUDO = 0,
    KIRA_INITRD_STEP_MODPROBE     = 1,
    KIRA_INITRD_STEP_WAIT_ROOT    = 2,
    KIRA_INITRD_STEP_MOUNT_ROOT   = 3,
    KIRA_INITRD_STEP_MOVE_MOUNT   = 4,
    KIRA_INITRD_STEP_SWITCH_ROOT  = 5
} kira_initrd_step_action_t;

/* Early-boot initramfs archive entry */
typedef struct {
    char     path[KIRA_INITRD_PATH_MAX];
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint64_t size;
    char     link_target[KIRA_INITRD_LINK_MAX];
    bool     is_executable;
} kira_initrd_entry_t;

/* Early-boot archive entry registry & policy */
typedef struct {
    kira_initrd_entry_t entries[KIRA_INITRD_MAX_ENTRIES];
    size_t              entry_count;
    uint64_t            total_uncompressed_bytes;
    uint64_t            memory_budget_bytes;
    char                required_modules[KIRA_INITRD_MAX_REQ_MODULES][KIRA_INITRD_MODNAME_MAX];
    size_t              required_module_count;
} kira_initrd_manifest_t;

/* Structured audit finding */
typedef struct {
    kira_initrd_severity_t severity;
    uint32_t               code;
    char                   path[KIRA_INITRD_PATH_MAX];
    char                   message[KIRA_INITRD_MSG_MAX];
} kira_initrd_audit_finding_t;

/* Boot readiness audit report */
typedef struct {
    bool                        boot_ready;
    uint32_t                    error_flags;
    uint32_t                    warning_flags;
    uint64_t                    total_uncompressed_bytes;
    uint64_t                    memory_budget_bytes;
    size_t                      total_entries;
    size_t                      file_count;
    size_t                      dir_count;
    size_t                      symlink_count;
    size_t                      broken_symlink_count;
    size_t                      missing_module_count;
    kira_initrd_audit_finding_t findings[KIRA_INITRD_MAX_FINDINGS];
    size_t                      finding_count;
} kira_initrd_audit_report_t;

/* Parsed Linux kernel command line parameters */
typedef struct {
    char                    root_raw[KIRA_INITRD_SPEC_MAX];
    char                    root_value[KIRA_INITRD_SPEC_MAX];
    kira_initrd_root_kind_t root_kind;
    char                    rootfstype[KIRA_INITRD_FSTYPE_MAX];
    char                    rootflags[KIRA_INITRD_FLAGS_MAX];
    char                    roothash[KIRA_INITRD_ROOTHASH_MAX];
    bool                    has_roothash;
    char                    init_path[KIRA_INITRD_PATH_MAX];
    char                    console[KIRA_INITRD_CONSOLE_MAX];
    kira_initrd_slot_t      slot;
    bool                    read_only;
    bool                    quiet;
    bool                    debug;
    bool                    rd_debug;
    bool                    rd_shell;
    bool                    rootwait;
    uint32_t                rootdelay_sec;
    bool                    kira_verity;
    bool                    kira_recovery;
    bool                    kira_overlay;
    size_t                  token_count;
} kira_initrd_cmdline_t;

/* Single deterministic step in an early-boot switch_root plan */
typedef struct {
    uint32_t                  order;
    kira_initrd_step_action_t action;
    char                      source[KIRA_INITRD_SPEC_MAX];
    char                      target[KIRA_INITRD_PATH_MAX];
    char                      fstype[KIRA_INITRD_FSTYPE_MAX];
    char                      options[KIRA_INITRD_FLAGS_MAX];
    uint32_t                  timeout_sec;
} kira_initrd_plan_step_t;

/* Complete deterministic early-boot switch_root mount plan */
typedef struct {
    kira_initrd_cmdline_t   cmdline;
    kira_initrd_plan_step_t steps[KIRA_INITRD_MAX_PLAN_STEPS];
    size_t                  step_count;
    char                    newroot_path[KIRA_INITRD_PATH_MAX];
    char                    target_init[KIRA_INITRD_PATH_MAX];
    bool                    valid;
    char                    error_msg[KIRA_INITRD_MSG_MAX];
} kira_initrd_switch_root_plan_t;

/* Registry API */
int kira_initrd_manifest_init(kira_initrd_manifest_t *manifest,
                              uint64_t memory_budget_bytes);

int kira_initrd_manifest_add_entry(kira_initrd_manifest_t *manifest,
                                   const char *path,
                                   uint32_t mode,
                                   uint32_t uid,
                                   uint32_t gid,
                                   uint64_t size,
                                   const char *link_target);

const kira_initrd_entry_t *kira_initrd_manifest_find(
    const kira_initrd_manifest_t *manifest,
    const char *path);

int kira_initrd_manifest_add_required_module(kira_initrd_manifest_t *manifest,
                                             const char *module_name);

int kira_initrd_manifest_resolve_symlink(const kira_initrd_manifest_t *manifest,
                                         const char *symlink_path,
                                         char *resolved_out,
                                         size_t resolved_out_size);

/* Boot readiness auditor */
int kira_initrd_audit(const kira_initrd_manifest_t *manifest,
                      kira_initrd_audit_report_t *report);

/* Kernel cmdline parser & deterministic switch_root mount planner */
int kira_initrd_parse_cmdline(const char *cmdline,
                              kira_initrd_switch_root_plan_t *plan);

int kira_initrd_validate_plan(const kira_initrd_manifest_t *manifest,
                              const kira_initrd_switch_root_plan_t *plan,
                              char *err_buf,
                              size_t err_buf_size);

int kira_initrd_format_plan(const kira_initrd_switch_root_plan_t *plan,
                            char *out_buf,
                            size_t out_buf_size);

/* Human-readable string helpers */
const char *kira_initrd_root_kind_str(kira_initrd_root_kind_t kind);
const char *kira_initrd_slot_str(kira_initrd_slot_t slot);
const char *kira_initrd_step_action_str(kira_initrd_step_action_t action);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_INITRAMFS_H */
