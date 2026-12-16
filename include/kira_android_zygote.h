#ifndef KIRA_ANDROID_ZYGOTE_H
#define KIRA_ANDROID_ZYGOTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.2.0 Waydroid Android App-Zygote Spawn Request Parser
 * & UID/GID/Capabilities Sandbox Planner
 *
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Implements:
 *   - AOSP/Waydroid Zygote newline-delimited spawn argument parser
 *     (--setuid=, --setgid=, --setgroups=, --nice-name=, --package-name=,
 *      --target-sdk-version=, --runtime-flags=, --seinfo=, plus optional
 *      --app-data-dir=, --instruction-set=, --capabilities=, --mount-external-*)
 *   - Multi-user Android UID allocator & validator
 *     (uid = user_id * 100000 + 10000 + app_id, canonical u<user>_a<app>
 *      formatting, strict rejection of privileged/out-of-range UIDs < 10000)
 *   - Linux capability drop & sandbox planner guaranteeing zero CAP_SYS_ADMIN,
 *     CAP_NET_RAW, and CAP_DAC_OVERRIDE privileges for regular .apk processes
 */

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Android multi-user UID/GID constants (AOSP android_filesystem_config.h) ---- */

#define KIRA_ZYGOTE_PER_USER_RANGE      100000U
#define KIRA_ZYGOTE_FIRST_APP_UID       10000U
#define KIRA_ZYGOTE_LAST_APP_UID        19999U
#define KIRA_ZYGOTE_MAX_APP_ID          9999U
#define KIRA_ZYGOTE_MAX_USER_ID         21474U  /* floor(INT32_MAX / 100000) */

#define KIRA_ZYGOTE_FIRST_APP_ZYGOTE_UID 90000U
#define KIRA_ZYGOTE_LAST_APP_ZYGOTE_UID  98999U
#define KIRA_ZYGOTE_FIRST_ISOLATED_UID   99000U
#define KIRA_ZYGOTE_LAST_ISOLATED_UID    99999U

#define KIRA_ZYGOTE_FIRST_EXT_DATA_GID   20000U
#define KIRA_ZYGOTE_LAST_EXT_DATA_GID    29999U
#define KIRA_ZYGOTE_FIRST_SHARED_GID     50000U
#define KIRA_ZYGOTE_LAST_SHARED_GID      59999U

/* Well-known Android AIDs */
#define KIRA_ZYGOTE_AID_ROOT            0U
#define KIRA_ZYGOTE_AID_SYSTEM          1000U
#define KIRA_ZYGOTE_AID_RADIO           1001U
#define KIRA_ZYGOTE_AID_SHELL           2000U
#define KIRA_ZYGOTE_AID_INET            3003U
#define KIRA_ZYGOTE_AID_NET_RAW         3004U
#define KIRA_ZYGOTE_AID_NET_ADMIN       3005U
#define KIRA_ZYGOTE_AID_NET_BW_STATS    3006U
#define KIRA_ZYGOTE_AID_READPROC        3009U
#define KIRA_ZYGOTE_AID_EVERYBODY       9997U
#define KIRA_ZYGOTE_AID_NOBODY          9999U

/* ---- Limits ---- */

#define KIRA_ZYGOTE_MAX_GROUPS          64U
#define KIRA_ZYGOTE_MAX_NAME_LEN        128U
#define KIRA_ZYGOTE_MAX_SEINFO_LEN      128U
#define KIRA_ZYGOTE_MAX_PATH_LEN        256U
#define KIRA_ZYGOTE_MAX_ABI_LEN         32U
#define KIRA_ZYGOTE_MAX_UID_NAME_LEN    32U
#define KIRA_ZYGOTE_MAX_DOMAIN_LEN      64U
#define KIRA_ZYGOTE_MAX_ARGS            128U

/* Bitmap words for 10,000 app IDs (0..9999): ceil(10000 / 64) = 157 */
#define KIRA_ZYGOTE_UID_BITMAP_WORDS    157U

/* ---- AOSP Zygote runtime flags ---- */

#define KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_JDWP             (UINT32_C(1) << 0)
#define KIRA_ZYGOTE_RFLAG_DEBUG_CHECK_JNI               (UINT32_C(1) << 1)
#define KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_ASSERT           (UINT32_C(1) << 2)
#define KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_SAFEMODE         (UINT32_C(1) << 3)
#define KIRA_ZYGOTE_RFLAG_DEBUG_ENABLE_JNI_LOGGING      (UINT32_C(1) << 4)
#define KIRA_ZYGOTE_RFLAG_DEBUG_GEN_DEBUG_INFO          (UINT32_C(1) << 5)
#define KIRA_ZYGOTE_RFLAG_DEBUG_ALWAYS_JIT              (UINT32_C(1) << 6)
#define KIRA_ZYGOTE_RFLAG_DEBUG_NATIVE_DEBUGGABLE       (UINT32_C(1) << 7)
#define KIRA_ZYGOTE_RFLAG_DEBUG_JAVA_DEBUGGABLE         (UINT32_C(1) << 8)
#define KIRA_ZYGOTE_RFLAG_DISABLE_VERIFIER              (UINT32_C(1) << 9)
#define KIRA_ZYGOTE_RFLAG_ONLY_USE_SYSTEM_OAT_FILES     (UINT32_C(1) << 10)
#define KIRA_ZYGOTE_RFLAG_PROFILE_FROM_SHELL            (UINT32_C(1) << 15)

/* ---- Linux capability bit numbers (matching Linux ABI <linux/capability.h>) ---- */

#define KIRA_ZYGOTE_CAP_CHOWN               0U
#define KIRA_ZYGOTE_CAP_DAC_OVERRIDE        1U
#define KIRA_ZYGOTE_CAP_DAC_READ_SEARCH     2U
#define KIRA_ZYGOTE_CAP_FOWNER              3U
#define KIRA_ZYGOTE_CAP_FSETID              4U
#define KIRA_ZYGOTE_CAP_KILL                5U
#define KIRA_ZYGOTE_CAP_SETGID              6U
#define KIRA_ZYGOTE_CAP_SETUID              7U
#define KIRA_ZYGOTE_CAP_SETPCAP             8U
#define KIRA_ZYGOTE_CAP_NET_BIND_SERVICE    10U
#define KIRA_ZYGOTE_CAP_NET_BROADCAST       11U
#define KIRA_ZYGOTE_CAP_NET_ADMIN           12U
#define KIRA_ZYGOTE_CAP_NET_RAW             13U
#define KIRA_ZYGOTE_CAP_IPC_LOCK            14U
#define KIRA_ZYGOTE_CAP_SYS_CHROOT          18U
#define KIRA_ZYGOTE_CAP_SYS_PTRACE          19U
#define KIRA_ZYGOTE_CAP_SYS_ADMIN           21U
#define KIRA_ZYGOTE_CAP_SYS_BOOT            22U
#define KIRA_ZYGOTE_CAP_SYS_NICE            23U
#define KIRA_ZYGOTE_CAP_SYS_RESOURCE        24U
#define KIRA_ZYGOTE_CAP_SYS_TIME            25U
#define KIRA_ZYGOTE_CAP_SYS_TTY_CONFIG      26U
#define KIRA_ZYGOTE_CAP_MKNOD               27U
#define KIRA_ZYGOTE_CAP_AUDIT_WRITE         29U
#define KIRA_ZYGOTE_CAP_SETFCAP             31U
#define KIRA_ZYGOTE_CAP_MAC_OVERRIDE        32U
#define KIRA_ZYGOTE_CAP_MAC_ADMIN           33U
#define KIRA_ZYGOTE_CAP_WAKE_ALARM          35U
#define KIRA_ZYGOTE_CAP_BLOCK_SUSPEND       36U
#define KIRA_ZYGOTE_CAP_PERFMON             38U
#define KIRA_ZYGOTE_CAP_BPF                 39U
#define KIRA_ZYGOTE_CAP_CHECKPOINT_RESTORE  40U
#define KIRA_ZYGOTE_CAP_LAST_CAP            40U

#define KIRA_ZYGOTE_CAP_BIT(cap)            (UINT64_C(1) << (cap))
#define KIRA_ZYGOTE_CAP_ALL_MASK \
    ((UINT64_C(1) << (KIRA_ZYGOTE_CAP_LAST_CAP + 1U)) - UINT64_C(1))

#define KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK \
    (KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_ADMIN) | \
     KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_RAW) | \
     KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_DAC_OVERRIDE))

/* ---- Error codes ---- */

typedef enum {
    KIRA_ZYGOTE_OK                  =  0,
    KIRA_ZYGOTE_ERR_INVAL           = -1,
    KIRA_ZYGOTE_ERR_SYNTAX          = -2,
    KIRA_ZYGOTE_ERR_RANGE           = -3,
    KIRA_ZYGOTE_ERR_OVERFLOW        = -4,
    KIRA_ZYGOTE_ERR_PRIVILEGED_UID  = -5,
    KIRA_ZYGOTE_ERR_PRIVILEGED_GID  = -6,
    KIRA_ZYGOTE_ERR_FULL            = -7,
    KIRA_ZYGOTE_ERR_ALREADY_ALLOC   = -8,
    KIRA_ZYGOTE_ERR_NOT_ALLOC       = -9,
    KIRA_ZYGOTE_ERR_POLICY_DENIED   = -10
} kira_zygote_err_t;

/* ---- Mount external storage mode ---- */

typedef enum {
    KIRA_ZYGOTE_MOUNT_EXTERNAL_NONE             = 0,
    KIRA_ZYGOTE_MOUNT_EXTERNAL_DEFAULT          = 1,
    KIRA_ZYGOTE_MOUNT_EXTERNAL_FULL             = 2,
    KIRA_ZYGOTE_MOUNT_EXTERNAL_ANDROID_WRITABLE = 3
} kira_zygote_mount_mode_t;

/* ---- Classified Android process sandbox tier ---- */

typedef enum {
    KIRA_ZYGOTE_PROC_UNTRUSTED_APP  = 0,
    KIRA_ZYGOTE_PROC_PRIV_APP       = 1,
    KIRA_ZYGOTE_PROC_ISOLATED_APP   = 2,
    KIRA_ZYGOTE_PROC_SYSTEM_SERVER  = 3
} kira_zygote_proc_class_t;

/* ---- Parsed Zygote spawn request ---- */

typedef struct {
    uint32_t                 uid;
    uint32_t                 gid;
    bool                     has_uid;
    bool                     has_gid;

    uint32_t                 groups[KIRA_ZYGOTE_MAX_GROUPS];
    size_t                   group_count;

    char                     nice_name[KIRA_ZYGOTE_MAX_NAME_LEN];
    char                     package_name[KIRA_ZYGOTE_MAX_NAME_LEN];
    char                     seinfo[KIRA_ZYGOTE_MAX_SEINFO_LEN];
    char                     app_data_dir[KIRA_ZYGOTE_MAX_PATH_LEN];
    char                     instruction_set[KIRA_ZYGOTE_MAX_ABI_LEN];
    char                     entry_class[KIRA_ZYGOTE_MAX_NAME_LEN];

    uint32_t                 target_sdk_version;
    bool                     has_target_sdk;
    uint32_t                 runtime_flags;
    bool                     has_runtime_flags;

    uint64_t                 requested_cap_effective;
    uint64_t                 requested_cap_permitted;
    bool                     has_requested_caps;

    kira_zygote_mount_mode_t mount_external;
    bool                     is_top_app;
    bool                     is_system_server;
    size_t                   parsed_arg_count;
} kira_zygote_spawn_req_t;

/* ---- Multi-user Android UID allocator ---- */

typedef struct {
    uint32_t user_id;
    uint64_t bitmap[KIRA_ZYGOTE_UID_BITMAP_WORDS];
    uint32_t allocated_count;
    uint32_t next_hint;
} kira_zygote_uid_allocator_t;

/* ---- Computed Linux/Android sandbox plan ---- */

typedef struct {
    uint32_t                 uid;
    uint32_t                 gid;
    uint32_t                 user_id;
    uint32_t                 app_id;
    char                     uid_name[KIRA_ZYGOTE_MAX_UID_NAME_LEN];

    kira_zygote_proc_class_t proc_class;
    char                     selinux_domain[KIRA_ZYGOTE_MAX_DOMAIN_LEN];

    uint32_t                 allowed_groups[KIRA_ZYGOTE_MAX_GROUPS];
    size_t                   allowed_group_count;
    size_t                   dropped_group_count;

    /* Final Linux capability masks applied before exec/specialize */
    uint64_t                 cap_effective;
    uint64_t                 cap_permitted;
    uint64_t                 cap_inheritable;
    uint64_t                 cap_ambient;
    uint64_t                 cap_bounding;
    uint64_t                 cap_dropped_mask;

    /* Hardening flags */
    bool                     no_new_privs;
    bool                     seccomp_enabled;
    bool                     dumpable;
    bool                     mount_ns_private;
    kira_zygote_mount_mode_t mount_external;
} kira_zygote_sandbox_plan_t;

/* ---- Zygote newline-delimited command parser ---- */

/*
 * Contract: kira_zygote_parse_spawn_args
 *   requires:   raw_cmd != NULL && out_req != NULL; raw_len > 0.
 *   ensures:    parses newline-delimited Zygote args into *out_req, rejecting NUL bytes,
 *               overflows, and privileged UID/GIDs (< 10000 unless system_server).
 *   terminates: O(raw_len).
 *   effects:    writes *out_req.
 */
int kira_zygote_parse_spawn_args(const char *raw_cmd,
                                 size_t raw_len,
                                 kira_zygote_spawn_req_t *out_req);

/* ---- Multi-user Android UID allocator & utilities ---- */

/*
 * Contract: kira_zygote_uid_alloc_init / alloc / reserve / free
 *   requires:   alloc != NULL; user_id <= KIRA_ZYGOTE_MAX_USER_ID; out_uid != NULL for alloc.
 *   ensures:    manages per-user app UID bitmap [10000..19999] without overflow or double-alloc.
 *   terminates: O(KIRA_ZYGOTE_UID_BITMAP_WORDS).
 *   effects:    mutates *alloc (and *out_uid for alloc).
 */
int  kira_zygote_uid_alloc_init(kira_zygote_uid_allocator_t *alloc, uint32_t user_id);
int  kira_zygote_uid_alloc(kira_zygote_uid_allocator_t *alloc, uint32_t *out_uid);
int  kira_zygote_uid_reserve(kira_zygote_uid_allocator_t *alloc, uint32_t uid);
int  kira_zygote_uid_free(kira_zygote_uid_allocator_t *alloc, uint32_t uid);

/*
 * Contract: kira_zygote_uid_compose / decompose / validate_untrusted / format_uid_name
 *   requires:   non-NULL output pointers; buf_size > 0 for format_uid_name.
 *   ensures:    composes/decomposes multi-user Android UIDs and formats u<user>_a<app> safely.
 *   terminates: O(1).
 *   effects:    writes output pointers / buf; validate_untrusted is pure.
 */
int  kira_zygote_uid_compose(uint32_t user_id, uint32_t app_id, uint32_t *out_uid);
int  kira_zygote_uid_decompose(uint32_t uid,
                               uint32_t *out_user_id,
                               uint32_t *out_app_id,
                               bool *out_is_app);
int  kira_zygote_uid_validate_untrusted(uint32_t uid);
int  kira_zygote_format_uid_name(uint32_t uid, char *buf, size_t buf_size);

/* ---- Linux capability drop & sandbox planner ---- */

/*
 * Contract: kira_zygote_plan_sandbox_policy / plan_sandbox / plan_verify_unprivileged
 *   requires:   req != NULL && out_plan != NULL (plan != NULL for verify).
 *   ensures:    validates NUL-termination and path safety on req, drops forbidden capabilities
 *               (CAP_SYS_ADMIN, CAP_NET_RAW, CAP_DAC_OVERRIDE) for regular apps, writes *out_plan.
 *   terminates: O(KIRA_ZYGOTE_MAX_GROUPS + KIRA_ZYGOTE_MAX_PATH_LEN).
 *   effects:    writes *out_plan; verify_unprivileged is pure.
 */
int  kira_zygote_plan_sandbox_policy(const kira_zygote_spawn_req_t *req,
                                     bool allow_priv_app,
                                     kira_zygote_sandbox_plan_t *out_plan);
int  kira_zygote_plan_sandbox(const kira_zygote_spawn_req_t *req,
                              kira_zygote_sandbox_plan_t *out_plan);
bool kira_zygote_plan_verify_unprivileged(const kira_zygote_sandbox_plan_t *plan);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_ZYGOTE_H */
