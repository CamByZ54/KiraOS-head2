#ifndef KIRA_MACH_GUARD_H
#define KIRA_MACH_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-MachGuard
 * macOS/iOS Darwin Syscall User Dispatch (SUD) Validator, Mach Capability Port
 * Rights & Disposition Guard, Voucher & Audit Token Verifier, OOL Bounds Gate,
 * SIP/Secure-Enclave Vault Boundary Guard, W^X / VM_PROT / Segment / PAC &
 * Hardened Runtime Enforcement, Anti-TOCTOU Copy-In Validator, FairPlay
 * Fail-Closed Exec Gate, 2 MiB HugePage Policy/Audit Arena (no 4 MiB cap),
 * and 0-Float INT8 Trap Anomaly Scorer.
 *
 * Pure ISO C11, 0 B static .bss, 0 B static .data, zero >=64 KiB stack frames.
 * Note: Uses `kira_mg_sud_region_t` to avoid symbol collision with
 * `kira_sud_region_t` in `include/kira_darwin_abi.h`.
 */

/* Mach port capability rights bitmask */
#define KIRA_MPORT_RIGHT_SEND       (1U << 0)
#define KIRA_MPORT_RIGHT_RECEIVE    (1U << 1)
#define KIRA_MPORT_RIGHT_SEND_ONCE  (1U << 2)
#define KIRA_MPORT_RIGHT_ALL        (KIRA_MPORT_RIGHT_SEND | \
                                     KIRA_MPORT_RIGHT_RECEIVE | \
                                     KIRA_MPORT_RIGHT_SEND_ONCE)

/* Canonical XNU Mach IPC port disposition constants (MACH_MSG_TYPE_*) */
#define KIRA_MG_DISP_MOVE_RECEIVE   16U
#define KIRA_MG_DISP_MOVE_SEND      17U
#define KIRA_MG_DISP_MOVE_SEND_ONCE 18U
#define KIRA_MG_DISP_COPY_SEND      19U
#define KIRA_MG_DISP_MAKE_SEND      20U
#define KIRA_MG_DISP_MAKE_SEND_ONCE 21U
#define KIRA_MG_DISP_COPY_RECEIVE   22U

/* Darwin BSD syscall class and number masks */
#define KIRA_MG_BSD_CLASS_MASK      0xFF000000U
#define KIRA_MG_BSD_CLASS           0x02000000U
#define KIRA_MG_BSD_NR_MASK         0x00FFFFFFU
#define KIRA_MG_BSD_MAX_NR          556U

/* SUD selector states (mirrors Linux SYSCALL_DISPATCH_FILTER_ALLOW/BLOCK) */
#define KIRA_MG_SUD_ALLOW           0U
#define KIRA_MG_SUD_BLOCK           1U

/* Canonical XNU Mach trap numbers (negative integers) */
#define KIRA_MG_TRAP_VM_ALLOCATE                  (-10)
#define KIRA_MG_TRAP_VM_DEALLOCATE                (-12)
#define KIRA_MG_TRAP_VM_PROTECT                   (-14)
#define KIRA_MG_TRAP_MACH_REPLY_PORT              (-26)
#define KIRA_MG_TRAP_THREAD_SELF                  (-27)
#define KIRA_MG_TRAP_TASK_SELF                    (-28)
#define KIRA_MG_TRAP_HOST_SELF                    (-29)
#define KIRA_MG_TRAP_HOST_PRIV                    (-30)
#define KIRA_MG_TRAP_MACH_MSG                     (-31)
#define KIRA_MG_TRAP_MACH_MSG_OVERWRITE           (-32)
#define KIRA_MG_TRAP_SEMAPHORE_SIGNAL             (-33)
#define KIRA_MG_TRAP_SEMAPHORE_SIGNAL_ALL         (-34)
#define KIRA_MG_TRAP_SEMAPHORE_SIGNAL_THREAD      (-35)
#define KIRA_MG_TRAP_SEMAPHORE_WAIT               (-36)
#define KIRA_MG_TRAP_SEMAPHORE_WAIT_SIGNAL        (-37)
#define KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT          (-38)
#define KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL   (-39)
#define KIRA_MG_TRAP_TASK_NAME_FOR_PID            (-44)
#define KIRA_MG_TRAP_TASK_FOR_PID                 (-45)
#define KIRA_MG_TRAP_PID_FOR_TASK                 (-46)
#define KIRA_MG_TRAP_THREAD_GET_STATE             (-47)
#define KIRA_MG_TRAP_THREAD_SET_STATE             (-48)
#define KIRA_MG_TRAP_SWTCH_PRI                    (-59)
#define KIRA_MG_TRAP_SWTCH                        (-60)
#define KIRA_MG_TRAP_THREAD_SWITCH                (-61)
#define KIRA_MG_TRAP_MACH_TIMEBASE_INFO           (-89)
#define KIRA_MG_TRAP_MACH_WAIT_UNTIL              (-90)

/* Canonical Darwin BSD syscall numbers (unmasked) */
#define KIRA_MG_BSD_SYS_EXIT        1U
#define KIRA_MG_BSD_SYS_READ        3U
#define KIRA_MG_BSD_SYS_WRITE       4U
#define KIRA_MG_BSD_SYS_OPEN        5U
#define KIRA_MG_BSD_SYS_CLOSE       6U
#define KIRA_MG_BSD_SYS_GETPID      20U
#define KIRA_MG_BSD_SYS_PTRACE      26U
#define KIRA_MG_BSD_SYS_REBOOT      55U
#define KIRA_MG_BSD_SYS_CHROOT      61U
#define KIRA_MG_BSD_SYS_SWAPON      85U
#define KIRA_MG_BSD_SYS_UNMOUNT     159U
#define KIRA_MG_BSD_SYS_MOUNT       167U
#define KIRA_MG_BSD_SYS_FMOUNT      526U

/* Capability port table constants (caller-owned, 0 B static .bss) */
#define KIRA_MG_PORT_TABLE_MAX      32U
#define KIRA_MG_PORT_TABLE_MAGIC    0x4B4D4750U /* "KMGP" */

/* SIP and Secure-Enclave domain flags */
#define KIRA_MG_DOMAIN_USER         (1U << 0)
#define KIRA_MG_DOMAIN_APP_SANDBOX  (1U << 1)
#define KIRA_MG_DOMAIN_SIP_SYSTEM   (1U << 2)
#define KIRA_MG_DOMAIN_SEP_ENCLAVE  (1U << 3)
#define KIRA_MG_DOMAIN_ALL          (KIRA_MG_DOMAIN_USER |        \
                                     KIRA_MG_DOMAIN_APP_SANDBOX | \
                                     KIRA_MG_DOMAIN_SIP_SYSTEM |  \
                                     KIRA_MG_DOMAIN_SEP_ENCLAVE)

/* Secure-Enclave / Data Protection lock states */
#define KIRA_MG_VAULT_LOCK_BFU      0U
#define KIRA_MG_VAULT_LOCK_UNLOCKED 1U
#define KIRA_MG_VAULT_LOCK_AFU      2U

/* Secure-Enclave / Data Protection classes (Class A..D) */
#define KIRA_MG_VAULT_CLASS_A       1U
#define KIRA_MG_VAULT_CLASS_B       2U
#define KIRA_MG_VAULT_CLASS_C       3U
#define KIRA_MG_VAULT_CLASS_D       4U

/* Darwin VM_PROT bitmask for W^X and page-protection enforcement */
#define KIRA_MG_VM_PROT_NONE        0x00U
#define KIRA_MG_VM_PROT_READ        0x01U
#define KIRA_MG_VM_PROT_WRITE       0x02U
#define KIRA_MG_VM_PROT_EXECUTE     0x04U
#define KIRA_MG_VM_PROT_COPY        0x10U
#define KIRA_MG_VM_PROT_ALL         (KIRA_MG_VM_PROT_READ |    \
                                     KIRA_MG_VM_PROT_WRITE |   \
                                     KIRA_MG_VM_PROT_EXECUTE | \
                                     KIRA_MG_VM_PROT_COPY)

/* Code-signing & hardened-runtime entitlement bitmask */
#define KIRA_MG_ENT_NONE            0U
#define KIRA_MG_ENT_JIT             (1U << 0)
#define KIRA_MG_ENT_UNSIGNED_EXEC   (1U << 1)
#define KIRA_MG_ENT_TASK_FOR_PID    (1U << 2)
#define KIRA_MG_ENT_DYLIB_ENV       (1U << 3)
#define KIRA_MG_ENT_PLATFORM_BINARY (1U << 4)
#define KIRA_MG_ENT_ALL             (KIRA_MG_ENT_JIT |           \
                                     KIRA_MG_ENT_UNSIGNED_EXEC | \
                                     KIRA_MG_ENT_TASK_FOR_PID |  \
                                     KIRA_MG_ENT_DYLIB_ENV |     \
                                     KIRA_MG_ENT_PLATFORM_BINARY)

/* Hardened Runtime & ARM64e PAC enforcement flags */
#define KIRA_MG_HR_NONE               0U
#define KIRA_MG_HR_HARDENED_RUNTIME   (1U << 0)
#define KIRA_MG_HR_RESTRICT           (1U << 1)
#define KIRA_MG_HR_LIBRARY_VALIDATION (1U << 2)
#define KIRA_MG_HR_DISABLE_EXEC_MEM   (1U << 3)
#define KIRA_MG_HR_ALLOW_DYLD_ENV     (1U << 4)
#define KIRA_MG_HR_PAC_ARM64E         (1U << 5)
#define KIRA_MG_HR_ALL                (KIRA_MG_HR_HARDENED_RUNTIME |   \
                                       KIRA_MG_HR_RESTRICT |           \
                                       KIRA_MG_HR_LIBRARY_VALIDATION | \
                                       KIRA_MG_HR_DISABLE_EXEC_MEM |   \
                                       KIRA_MG_HR_ALLOW_DYLD_ENV |     \
                                       KIRA_MG_HR_PAC_ARM64E)

/* Mach voucher lifecycle & bounds */
#define KIRA_MG_VOUCHER_FREE      0U
#define KIRA_MG_VOUCHER_ALIVE     1U
#define KIRA_MG_VOUCHER_DEAD      2U
#define KIRA_MG_VOUCHER_MAX_DEPTH 8U

/* Mach OOL memory descriptor copy strategies & bounds */
#define KIRA_MG_OOL_COPY_PHYSICAL 0U
#define KIRA_MG_OOL_COPY_VIRTUAL  1U
#define KIRA_MG_OOL_COPY_ALLOCATE 2U
#define KIRA_MG_OOL_PAGE_SIZE     4096U
#define KIRA_MG_OOL_DEFAULT_MAX   ((size_t)64U * 1024U * 1024U)

/* 2 MiB HugePage guard policy & audit arena constants (no 4 MiB cap) */
#define KIRA_MG_ARENA_MAGIC           0x4B4D4741U /* "KMGA" */
#define KIRA_MG_ARENA_VERSION         1U
#define KIRA_MG_AUDIT_KIND_TRAP       1U
#define KIRA_MG_AUDIT_KIND_BSD        2U
#define KIRA_MG_AUDIT_KIND_VM_PROT    3U
#define KIRA_MG_AUDIT_KIND_PORT       4U
#define KIRA_MG_AUDIT_KIND_ANOMALY    5U
#define KIRA_MG_AUDIT_KIND_VOUCHER    6U
#define KIRA_MG_AUDIT_KIND_OOL        7U
#define KIRA_MG_AUDIT_KIND_PAC_HR     8U
#define KIRA_MG_AUDIT_KIND_COPYIN     9U
#define KIRA_MG_AUDIT_KIND_GUARDED_FD 10U
#define KIRA_MG_AUDIT_KIND_EXC_GUARD  11U

/* Mach guarded-FD flags (mirrors XNU sys/guarded.h GUARD_*) */
#define KIRA_MG_FD_GUARD_CLOSE      (1U << 0)
#define KIRA_MG_FD_GUARD_DUP        (1U << 1)
#define KIRA_MG_FD_GUARD_SOCKET_IPC (1U << 2)
#define KIRA_MG_FD_GUARD_FILEPORT   (1U << 3)
#define KIRA_MG_FD_GUARD_WRITE      (1U << 4)
#define KIRA_MG_FD_GUARD_ALL        (KIRA_MG_FD_GUARD_CLOSE |      \
                                     KIRA_MG_FD_GUARD_DUP |        \
                                     KIRA_MG_FD_GUARD_SOCKET_IPC | \
                                     KIRA_MG_FD_GUARD_FILEPORT |   \
                                     KIRA_MG_FD_GUARD_WRITE)

/* Mach guarded-FD operation codes */
#define KIRA_MG_FD_OP_READ          0U
#define KIRA_MG_FD_OP_CLOSE         1U
#define KIRA_MG_FD_OP_DUP           2U
#define KIRA_MG_FD_OP_SOCKET_IPC    3U
#define KIRA_MG_FD_OP_FILEPORT      4U
#define KIRA_MG_FD_OP_WRITE         5U
#define KIRA_MG_FD_OP_CHGUARD       6U

/* Guarded-FD table constants (caller-owned, 0 B static .bss) */
#define KIRA_MG_FD_TABLE_MAX        32U
#define KIRA_MG_FD_TABLE_MAGIC      0x4B4D4746U /* "KMGF" */

/* Mach EXC_GUARD exception types (mirrors XNU GUARD_TYPE_*) */
#define KIRA_MG_GUARD_TYPE_NONE      0U
#define KIRA_MG_GUARD_TYPE_MACH_PORT 1U
#define KIRA_MG_GUARD_TYPE_FD        2U
#define KIRA_MG_GUARD_TYPE_USER      3U
#define KIRA_MG_GUARD_TYPE_VN        4U
#define KIRA_MG_GUARD_TYPE_VIRT_MEM  5U
#define KIRA_MG_GUARD_TYPE_MAX       KIRA_MG_GUARD_TYPE_VIRT_MEM

/* Mach voucher priority bound (XNU MAXPRI) */
#define KIRA_MG_VOUCHER_MAX_PRIO    127U

/* 0-float INT8 anomaly scoring constants for Darwin/Mach trap sequences */
#define KIRA_MG_SEQ_WINDOW          16U
#define KIRA_MG_SEQ_MAGIC           0x4B4D4753U /* "KMGS" */
#define KIRA_MG_ANOMALY_DEFAULT_THR 64U
#define KIRA_MG_ANOMALY_MAX_SCORE   127U

/* Guard enforcement verdicts */
typedef enum {
    KIRA_MG_ALLOW = 0,
    KIRA_MG_DENY_TRAP,
    KIRA_MG_DENY_FAIRPLAY,
    KIRA_MG_DENY_RIGHTS,
    KIRA_MG_DENY_SUD_RANGE,
    KIRA_MG_DENY_REVOKED,
    KIRA_MG_DENY_SIP_BOUNDARY,
    KIRA_MG_DENY_VAULT_BOUNDARY,
    KIRA_MG_DENY_WX_VIOLATION,
    KIRA_MG_DENY_ENTITLEMENT,
    KIRA_MG_DENY_ANOMALY,
    KIRA_MG_DENY_VOUCHER,
    KIRA_MG_DENY_AUDIT_TOKEN,
    KIRA_MG_DENY_OOL_BOUNDS,
    KIRA_MG_DENY_PAC_AUTH,
    KIRA_MG_DENY_HARDENED_RT,
    KIRA_MG_DENY_TOCTOU,
    KIRA_MG_DENY_GUARDED_FD,
    KIRA_MG_DENY_EXC_GUARD
} kira_mg_verdict_t;

/*
 * Host dispatcher Syscall User Dispatch (SUD) exclusion window [start, end).
 * Named `kira_mg_sud_region_t` to avoid colliding with `kira_sud_region_t`
 * declared in `kira_darwin_abi.h`.
 */
typedef struct {
    uintptr_t start;          /* Inclusive start of host dispatcher region */
    uintptr_t end;            /* Exclusive end of host dispatcher region */
    uint8_t   selector_state; /* KIRA_MG_SUD_ALLOW (0) or KIRA_MG_SUD_BLOCK (1) */
} kira_mg_sud_region_t;

/* Capability port table slot with monotonic generation anti-replay */
typedef struct {
    uint32_t port_name;       /* Non-zero Mach port identifier */
    uint32_t generation;      /* Monotonic anti-replay generation */
    uint32_t owner_uid;       /* Owning task UID */
    uint32_t rights_mask;     /* Valid subset of KIRA_MPORT_RIGHT_ALL */
    uint32_t domain_flags;    /* Valid subset of KIRA_MG_DOMAIN_ALL */
    uint8_t  revoked;         /* 0 = active, 1 = revoked */
    uint8_t  in_use;          /* 0 = free, 1 = allocated */
    uint8_t  _pad[2];
} kira_mg_port_entry_t;

/* Caller-owned capability port guard table (0 B static .bss) */
typedef struct {
    uint32_t             magic;
    uint32_t             next_generation;
    uint32_t             active_count;
    bool                 sip_enforced;
    kira_mg_port_entry_t entries[KIRA_MG_PORT_TABLE_MAX];
} kira_mg_port_table_t;

/*
 * Canonical 32-byte Darwin audit_token_t layout:
 * val[0]=auid, val[1]=euid, val[2]=egid, val[3]=ruid,
 * val[4]=rgid, val[5]=pid,  val[6]=asid, val[7]=pidversion
 */
typedef struct {
    uint32_t val[8];
} kira_mg_audit_token_t;

/* Mach IPC voucher descriptor for capability & PI-boost validation */
typedef struct {
    uint32_t handle;
    uint32_t parent_handle;
    uint32_t generation;
    uint32_t owner_pid;
    uint32_t rights;
    uint8_t  state;
    uint8_t  depth;
    uint8_t  base_prio;
    uint8_t  eff_prio;
} kira_mg_voucher_desc_t;

/* Mach IPC Out-Of-Line (OOL) memory descriptor */
typedef struct {
    uintptr_t addr;
    size_t    size;
    size_t    alignment;      /* 0 -> default (page for VIRTUAL, 1 otherwise) */
    uint32_t  copy_strategy;  /* KIRA_MG_OOL_COPY_* */
    uint32_t  protection;     /* KIRA_MG_VM_PROT_* */
    bool      deallocate;
} kira_mg_ool_desc_t;

/* Mach-O / VM segment descriptor for W^X segment protection enforcement */
typedef struct {
    uintptr_t vmaddr;
    size_t    vmsize;
    uint32_t  initprot;
    uint32_t  maxprot;
    bool      is_code_segment;
} kira_mg_segment_desc_t;

/* Audit event record stored inside a 2 MiB+ HugePage guard arena */
typedef struct {
    uint64_t seq_id;
    uint32_t event_kind;
    int32_t  code;
    uint32_t verdict;
    uint32_t caller_domain;
    uint8_t  anomaly_score;
    uint8_t  _pad[7];
} kira_mg_audit_event_t;

/* Header placed at offset 0 of a 2 MiB+ HugePage guard policy/audit arena */
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t entitlement_mask;
    uint32_t sip_enforced;
    uint64_t arena_bytes;
    uint64_t total_events;
    uint64_t deny_events;
    uint64_t wx_violations;
    uint64_t anomaly_alerts;
    uint32_t audit_capacity;
    uint32_t audit_head;
    uint32_t audit_count;
    uint32_t _pad;
} kira_mg_arena_header_t;

/* Caller-owned handle to a 2 MiB+ MADV_HUGEPAGE policy/audit arena */
typedef struct {
    kira_huge_buf_t buf;
    uint64_t        usable_bytes;
} kira_mg_arena_t;

/* 0-float INT8 trap-sequence anomaly tracker (caller-owned, ~96 B) */
typedef struct {
    uint32_t magic;
    uint8_t  threshold;
    uint8_t  head;
    uint8_t  count;
    uint8_t  last_score;
    uint32_t consecutive_denies;
    uint32_t total_probes;
    int32_t  window_traps[KIRA_MG_SEQ_WINDOW];
} kira_mg_seq_tracker_t;

/* Guarded file descriptor slot (XNU GUARD_* capability cookie model) */
typedef struct {
    int32_t  fd;
    uint32_t guard_flags;
    uint64_t guard_id;
    uint32_t owner_pid;
    uint32_t domain_flags;
    uint8_t  in_use;
    uint8_t  revoked;
    uint8_t  _pad[6];
} kira_mg_guarded_fd_entry_t;

/* Caller-owned guarded-FD table (0 B static .bss, < 64 KiB stack budget) */
typedef struct {
    uint32_t                   magic;
    uint32_t                   active_count;
    bool                       sip_enforced;
    uint8_t                    _pad[3];
    kira_mg_guarded_fd_entry_t entries[KIRA_MG_FD_TABLE_MAX];
} kira_mg_guarded_fd_table_t;

/* Fail-closed EXC_GUARD exception descriptor */
typedef struct {
    uint32_t guard_type;      /* KIRA_MG_GUARD_TYPE_* */
    uint32_t flavor;          /* Operation or subcode flavor */
    uint64_t target_id;       /* Guarded port, FD, or virtual address */
    uint64_t guard_id;        /* Expected or violated guard cookie */
    uint32_t caller_domain;   /* KIRA_MG_DOMAIN_* */
    bool     fatal_policy;    /* True if policy mandates immediate task termination */
    uint8_t  _pad[3];
} kira_mg_guard_exception_t;

#if !defined(__cplusplus)
/* Compile-time stack-frame guards: zero >= 64 KiB public stack structs */
_Static_assert(sizeof(kira_mg_sud_region_t) < 65536U,
               "kira_mg_sud_region_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_port_entry_t) < 65536U,
               "kira_mg_port_entry_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_port_table_t) < 65536U,
               "kira_mg_port_table_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_audit_token_t) == 32U,
               "kira_mg_audit_token_t must match 32-byte Darwin audit_token_t");
_Static_assert(sizeof(kira_mg_voucher_desc_t) < 65536U,
               "kira_mg_voucher_desc_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_ool_desc_t) < 65536U,
               "kira_mg_ool_desc_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_segment_desc_t) < 65536U,
               "kira_mg_segment_desc_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_audit_event_t) < 65536U,
               "kira_mg_audit_event_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_arena_header_t) < 65536U,
               "kira_mg_arena_header_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_arena_t) < 65536U,
               "kira_mg_arena_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_seq_tracker_t) < 65536U,
               "kira_mg_seq_tracker_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_guarded_fd_entry_t) < 65536U,
               "kira_mg_guarded_fd_entry_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_guarded_fd_table_t) < 65536U,
               "kira_mg_guarded_fd_table_t must stay < 64 KiB");
_Static_assert(sizeof(kira_mg_guard_exception_t) < 65536U,
               "kira_mg_guard_exception_t must stay < 64 KiB");
#endif

/*
 * Contract: kira_mach_guard_check_trap
 *   requires:   none (all int32_t inputs accepted)
 *   ensures:    returns KIRA_MG_ALLOW iff trap_num is in the safe Mach trap
 *               allowlist; returns KIRA_MG_DENY_TRAP otherwise (fail-closed).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_trap(int32_t trap_num);

/*
 * Contract: kira_mach_guard_check_trap_entitled
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW if trap_num is in the base allowlist or
 *               the caller holds KIRA_MG_ENT_PLATFORM_BINARY in a trusted
 *               SIP/SEP domain for task_name_for_pid / task_for_pid; otherwise
 *               returns KIRA_MG_DENY_ENTITLEMENT or KIRA_MG_DENY_TRAP.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_trap_entitled(int32_t trap_num,
                                                      uint32_t entitlements,
                                                      uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_check_bsd
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff bsd_num carries KIRA_MG_BSD_CLASS,
 *               has 1 <= nr <= KIRA_MG_BSD_MAX_NR, and is not a denied
 *               privileged syscall; returns KIRA_MG_DENY_TRAP otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_bsd(uint32_t bsd_num);

/*
 * Contract: kira_mach_guard_check_port_rights
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff required_rights != 0, both masks use
 *               only KIRA_MPORT_RIGHT_ALL bits, and (held & required) == required;
 *               returns KIRA_MG_DENY_RIGHTS otherwise.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_port_rights(uint32_t held_rights,
                                                    uint32_t required_rights);

/*
 * Contract: kira_mach_guard_check_port_disposition
 *   requires:   none
 *   ensures:    validates Mach IPC port disposition (MOVE_RECEIVE/MOVE_SEND/
 *               MOVE_SEND_ONCE/COPY_SEND/MAKE_SEND/MAKE_SEND_ONCE) against
 *               held_rights; rejects COPY_RECEIVE and unknown dispositions.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_port_disposition(uint32_t disposition,
                                                         uint32_t held_rights);

/*
 * Contract: kira_mach_guard_check_sud_pc
 *   requires:   host_region may be NULL (fails closed)
 *   ensures:    overflow-safe [start, end) check; returns KIRA_MG_ALLOW if pc
 *               is inside host_region or selector_state == KIRA_MG_SUD_ALLOW;
 *               returns KIRA_MG_DENY_SUD_RANGE on invalid args or guest trap.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_sud_pc(const kira_mg_sud_region_t *host_region,
                                               uintptr_t pc);

/*
 * Contract: kira_mach_guard_check_fairplay
 *   requires:   none
 *   ensures:    returns KIRA_MG_ALLOW iff cryptid == 0U; otherwise returns
 *               KIRA_MG_DENY_FAIRPLAY.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_fairplay(uint32_t cryptid);

/*
 * Contract: kira_mach_guard_authorize_ipc
 *   requires:   none
 *   ensures:    enforces FairPlay cleartext, Mach trap allowlist, and port
 *               rights in strict order, returning the first denial verdict or
 *               KIRA_MG_ALLOW.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_authorize_ipc(int32_t trap_num,
                                                uint32_t held_rights,
                                                uint32_t required_rights,
                                                uint32_t cryptid);

/*
 * Contract: kira_mach_guard_verify_audit_token
 *   requires:   token may be NULL (fails closed)
 *   ensures:    verifies Darwin audit_token_t (euid, pid, pidversion, asid,
 *               auid) against caller_domain and entitlements; fails closed on
 *               NULL, pidversion==0, or pid==0 without SIP+PLATFORM_BINARY.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_verify_audit_token(const kira_mg_audit_token_t *token,
                                                     uint32_t expected_euid,
                                                     uint32_t expected_pid,
                                                     uint32_t caller_domain,
                                                     uint32_t entitlements);

/*
 * Contract: kira_mach_guard_verify_voucher
 *   requires:   voucher may be NULL (fails closed)
 *   ensures:    verifies Mach voucher lifecycle state, non-zero handle and
 *               generation, bounded depth, cycle freedom, priority invariant,
 *               ownership/domain, and required_rights.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_verify_voucher(const kira_mg_voucher_desc_t *voucher,
                                                 uint32_t caller_pid,
                                                 uint32_t caller_domain,
                                                 uint32_t required_rights);

/*
 * Contract: kira_mach_guard_check_ool_desc
 *   requires:   ool may be NULL (fails closed), max_ool_bytes > 0
 *   ensures:    validates OOL address/size non-zero, overflow-safe [addr, addr+size),
 *               size <= max_ool_bytes, power-of-two/page alignment, valid copy
 *               strategy, and W^X / entitlement bounds on OOL protection.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_ool_desc(const kira_mg_ool_desc_t *ool,
                                                 size_t max_ool_bytes,
                                                 uint32_t entitlements,
                                                 uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_check_sip_boundary
 *   requires:   none
 *   ensures:    fails closed on zero or unknown domain bits; enforces SEP
 *               unconditionally and SIP_SYSTEM when sip_enforced is true.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_sip_boundary(bool sip_enforced,
                                                     uint32_t target_domain,
                                                     uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_check_vault_boundary
 *   requires:   none
 *   ensures:    enforces Data Protection Class A-D access rules across BFU,
 *               UNLOCKED, and AFU states; fails closed if shredded or invalid.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_vault_boundary(uint32_t lock_state,
                                                       uint32_t dp_class,
                                                       uint32_t caller_domain,
                                                       bool is_write,
                                                       bool is_already_open,
                                                       bool shredded);

/*
 * Contract: kira_mach_guard_check_vm_prot
 *   requires:   none
 *   ensures:    enforces strict W^X (never simultaneous WRITE+EXECUTE), checks
 *               next_prot <= max_prot, validates known VM_PROT/entitlement/domain
 *               bits, and requires JIT/UNSIGNED_EXEC/PLATFORM_BINARY for W->X
 *               or dynamic RX transitions in sandboxed/user domains.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_vm_prot(uint32_t cur_prot,
                                                uint32_t max_prot,
                                                uint32_t next_prot,
                                                uint32_t entitlements,
                                                uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_check_segment_wx
 *   requires:   seg may be NULL (fails closed)
 *   ensures:    enforces page alignment, overflow-safe [vmaddr, vmaddr+vmsize),
 *               strict W^X on initprot/maxprot, non-writable code segments, and
 *               non-executable data segments.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_segment_wx(const kira_mg_segment_desc_t *seg,
                                                   uint32_t entitlements,
                                                   uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_check_pac_and_hardened_runtime
 *   requires:   none
 *   ensures:    enforces Hardened Runtime restrictions (blocks DYLIB_ENV,
 *               UNSIGNED_EXEC under LIBRARY_VALIDATION, and JIT under
 *               DISABLE_EXEC_MEM) and validates ARM64e PAC pointer signature bits
 *               and context tag when KIRA_MG_HR_PAC_ARM64E is set.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
kira_mg_verdict_t kira_mach_guard_check_pac_and_hardened_runtime(uint64_t signed_ptr,
                                                                 uint64_t expected_ctx_tag,
                                                                 uint32_t hr_flags,
                                                                 uint32_t entitlements,
                                                                 uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_copyin_validate
 *   requires:   user_src != NULL, kernel_dst != NULL, 0 < len <= max_len,
 *               disjoint [user_src, user_src+len) and [kernel_dst, kernel_dst+len)
 *   ensures:    performs single-pass anti-TOCTOU volatile copy-in from user_src
 *               to kernel_dst and validates magic/version solely from kernel_dst;
 *               zeroes kernel_dst on any validation failure.
 *   terminates: O(len)
 *   effects:    writes kernel_dst[0..len-1]
 */
kira_mg_verdict_t kira_mach_guard_copyin_validate(const void *user_src,
                                                  void *kernel_dst,
                                                  size_t len,
                                                  size_t max_len,
                                                  uint32_t expected_magic,
                                                  size_t magic_offset,
                                                  uint32_t expected_version,
                                                  size_t version_offset);

/*
 * Contract: kira_mach_guard_port_table_init
 *   requires:   table != NULL
 *   ensures:    initializes caller-owned port table with magic and sip_enforced;
 *               returns 0 on success or -1 if table == NULL.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    zeroes and initializes *table
 */
int kira_mach_guard_port_table_init(kira_mg_port_table_t *table,
                                    bool sip_enforced);

/*
 * Contract: kira_mach_guard_port_register
 *   requires:   valid initialized table, port_name != 0, valid rights & domains
 *   ensures:    assigns a free slot with monotonic generation; returns 0 on
 *               success, -1 invalid args, -2 table full, -3 duplicate active.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates *table and optionally *out_generation
 */
int kira_mach_guard_port_register(kira_mg_port_table_t *table,
                                  uint32_t port_name,
                                  uint32_t owner_uid,
                                  uint32_t rights_mask,
                                  uint32_t domain_flags,
                                  uint32_t *out_generation);

/*
 * Contract: kira_mach_guard_port_validate
 *   requires:   valid initialized table
 *   ensures:    validates generation, revocation, SIP/SEP boundary, UID, and
 *               rights; consumes SEND_ONCE on success.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    may clear SEND_ONCE and mark slot revoked in *table
 */
kira_mg_verdict_t kira_mach_guard_port_validate(kira_mg_port_table_t *table,
                                                uint32_t port_name,
                                                uint32_t expected_generation,
                                                uint32_t caller_uid,
                                                uint32_t required_rights,
                                                uint32_t caller_domain_flags);

/*
 * Contract: kira_mach_guard_port_revoke
 *   requires:   valid initialized table, port_name != 0
 *   ensures:    marks matching active port revoked; returns 0 on success, -1
 *               invalid args, -2 not found.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates matching slot and active_count in *table
 */
int kira_mach_guard_port_revoke(kira_mg_port_table_t *table,
                                uint32_t port_name,
                                uint32_t expected_generation);

/*
 * Contract: kira_mach_guard_port_revoke_domain
 *   requires:   valid initialized table, valid non-zero domain_mask
 *   ensures:    revokes all active ports intersecting domain_mask and returns
 *               count of newly revoked ports.
 *   terminates: O(KIRA_MG_PORT_TABLE_MAX)
 *   effects:    mutates matching slots and active_count in *table
 */
uint32_t kira_mach_guard_port_revoke_domain(kira_mg_port_table_t *table,
                                            uint32_t domain_mask);

/*
 * Contract: kira_mach_guard_arena_init
 *   requires:   arena != NULL, valid entitlement_mask subset of KIRA_MG_ENT_ALL
 *   ensures:    allocates >= 2 MiB (KIRA_HUGEPAGE_SIZE, no 4 MiB cap) arena via
 *               kira_huge_alloc and initializes policy/audit header; returns 0
 *               on success or -1 on invalid args / allocation failure.
 *   terminates: O(1)
 *   effects:    allocates virtual memory via kira_huge_alloc and populates *arena
 */
int kira_mach_guard_arena_init(kira_mg_arena_t *arena,
                               size_t min_bytes,
                               uint32_t entitlement_mask,
                               bool sip_enforced);

/*
 * Contract: kira_mach_guard_arena_destroy
 *   requires:   arena may be NULL
 *   ensures:    releases HugePage arena via kira_huge_free and zeroes *arena.
 *   terminates: O(1)
 *   effects:    unmaps/frees arena memory
 */
void kira_mach_guard_arena_destroy(kira_mg_arena_t *arena);

/*
 * Contract: kira_mach_guard_arena_record_audit
 *   requires:   initialized valid arena
 *   ensures:    appends an audit event to the HugePage ring buffer and updates
 *               monotonic counters; returns 0 on success or -1 if invalid.
 *   terminates: O(1)
 *   effects:    mutates header and ring slot inside arena->buf.ptr
 */
int kira_mach_guard_arena_record_audit(kira_mg_arena_t *arena,
                                       uint32_t event_kind,
                                       int32_t code,
                                       kira_mg_verdict_t verdict,
                                       uint32_t caller_domain,
                                       uint8_t anomaly_score);

/*
 * Contract: kira_mach_guard_arena_audit_count
 *   requires:   arena may be NULL
 *   ensures:    returns number of retained audit events in the ring buffer (0 if
 *               arena is NULL or invalid).
 *   terminates: O(1)
 *   effects:    none (pure read)
 */
uint32_t kira_mach_guard_arena_audit_count(const kira_mg_arena_t *arena);

/*
 * Contract: kira_mach_guard_arena_get_audit
 *   requires:   valid arena, out_event != NULL, index < audit_count
 *   ensures:    copies the indexed audit event (0 = oldest retained) into
 *               *out_event and returns 0, or -1 on invalid args/bounds.
 *   terminates: O(1)
 *   effects:    writes *out_event
 */
int kira_mach_guard_arena_get_audit(const kira_mg_arena_t *arena,
                                    uint32_t index,
                                    kira_mg_audit_event_t *out_event);

/*
 * Contract: kira_mach_guard_seq_init
 *   requires:   tracker != NULL
 *   ensures:    initializes 0-float INT8 trap-sequence anomaly tracker with
 *               clamped threshold in [1, KIRA_MG_ANOMALY_MAX_SCORE]; returns 0
 *               on success or -1 if tracker == NULL.
 *   terminates: O(KIRA_MG_SEQ_WINDOW)
 *   effects:    zeroes and initializes *tracker
 */
int kira_mach_guard_seq_init(kira_mg_seq_tracker_t *tracker, uint8_t threshold);

/*
 * Contract: kira_mach_guard_seq_score_trap
 *   requires:   valid initialized tracker (magic == KIRA_MG_SEQ_MAGIC,
 *               head < KIRA_MG_SEQ_WINDOW, count <= KIRA_MG_SEQ_WINDOW,
 *               1 <= threshold <= KIRA_MG_ANOMALY_MAX_SCORE,
 *               last_score <= KIRA_MG_ANOMALY_MAX_SCORE)
 *   ensures:    computes 0-float INT8-quantized anomaly score in [0, 127],
 *               updates bounded sliding window and *out_score (if non-NULL),
 *               and returns KIRA_MG_DENY_ANOMALY on corrupt tracker state or
 *               when score >= threshold, else the underlying trap verdict.
 *   terminates: O(KIRA_MG_SEQ_WINDOW)
 *   effects:    mutates *tracker and optionally *out_score
 */
kira_mg_verdict_t kira_mach_guard_seq_score_trap(kira_mg_seq_tracker_t *tracker,
                                                 int32_t trap_num,
                                                 uint32_t caller_domain,
                                                 uint8_t *out_score);

/*
 * Contract: kira_mach_guard_fd_table_init
 *   requires:   table != NULL
 *   ensures:    zeroes and initializes *table with KIRA_MG_FD_TABLE_MAGIC and
 *               sip_enforced; returns 0 on success or -1 if table == NULL.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    zeroes and initializes *table
 */
int kira_mach_guard_fd_table_init(kira_mg_guarded_fd_table_t *table,
                                  bool sip_enforced);

/*
 * Contract: kira_mach_guard_fd_register
 *   requires:   valid initialized table, fd >= 0, guard_id != 0, valid non-zero
 *               guard_flags and domain_flags
 *   ensures:    registers guarded FD in an unused/revoked slot; returns 0 on
 *               success, -1 invalid args, -2 table full, -3 duplicate active fd.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    mutates *table
 */
int kira_mach_guard_fd_register(kira_mg_guarded_fd_table_t *table,
                                int32_t fd,
                                uint64_t guard_id,
                                uint32_t guard_flags,
                                uint32_t owner_pid,
                                uint32_t domain_flags);

/*
 * Contract: kira_mach_guard_fd_check_op
 *   requires:   valid initialized table, fd >= 0
 *   ensures:    enforces SIP/SEP domain boundary, owner_pid (unless trusted),
 *               unbypassable GUARD_DUP/GUARD_SOCKET_IPC/GUARD_FILEPORT, and
 *               exact non-zero guard_id match for GUARD_CLOSE/GUARD_WRITE/CHGUARD;
 *               returns KIRA_MG_ALLOW or fail-closed denial verdict.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    none (pure read)
 */
kira_mg_verdict_t kira_mach_guard_fd_check_op(const kira_mg_guarded_fd_table_t *table,
                                              int32_t fd,
                                              uint32_t op,
                                              uint64_t presented_guard_id,
                                              uint32_t caller_pid,
                                              uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_fd_change_guard
 *   requires:   valid initialized table, fd >= 0, old_guard_id != 0,
 *               new_guard_id != 0, valid non-zero new_flags
 *   ensures:    verifies old_guard_id, domain, and ownership before atomically
 *               updating guard_id and guard_flags; returns KIRA_MG_ALLOW on
 *               success or fail-closed denial verdict.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    mutates matching slot in *table on success
 */
kira_mg_verdict_t kira_mach_guard_fd_change_guard(kira_mg_guarded_fd_table_t *table,
                                                  int32_t fd,
                                                  uint64_t old_guard_id,
                                                  uint64_t new_guard_id,
                                                  uint32_t new_flags,
                                                  uint32_t caller_pid,
                                                  uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_fd_close
 *   requires:   valid initialized table, fd >= 0
 *   ensures:    enforces KIRA_MG_FD_OP_CLOSE (requiring exact guard_id if
 *               GUARD_CLOSE is set) and marks the FD slot revoked on success;
 *               returns KIRA_MG_ALLOW or fail-closed denial verdict.
 *   terminates: O(KIRA_MG_FD_TABLE_MAX)
 *   effects:    revokes matching slot and decrements active_count on success
 */
kira_mg_verdict_t kira_mach_guard_fd_close(kira_mg_guarded_fd_table_t *table,
                                           int32_t fd,
                                           uint64_t presented_guard_id,
                                           uint32_t caller_pid,
                                           uint32_t caller_domain);

/*
 * Contract: kira_mach_guard_enforce_exception
 *   requires:   exc may be NULL, arena may be NULL
 *   ensures:    fail-closed EXC_GUARD enforcement: always returns
 *               KIRA_MG_DENY_EXC_GUARD (never KIRA_MG_ALLOW) and records an
 *               audit event in *arena if arena is valid and initialized.
 *   terminates: O(1)
 *   effects:    optionally appends audit event to *arena
 */
kira_mg_verdict_t kira_mach_guard_enforce_exception(const kira_mg_guard_exception_t *exc,
                                                    kira_mg_arena_t *arena);

/*
 * Contract: kira_mach_guard_selftest
 *   requires:   none
 *   ensures:    exercises all guard paths (traps, BSD, port rights/dispositions,
 *               SUD PC, FairPlay, IPC gate, audit token, voucher, OOL bounds,
 *               SIP/SEP vault, W^X/VM_PROT/segment, PAC/hardened runtime,
 *               anti-TOCTOU copy-in, guarded-FD, fail-closed EXC_GUARD, 2 MiB+
 *               HugePage arena, and 0-float INT8 anomaly scoring); returns 0
 *               on pass or negative error code.
 *   terminates: O(1) bounded
 *   effects:    uses stack-local state and temporary 2 MiB+ HugePage arena
 */
int kira_mach_guard_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACH_GUARD_H */
