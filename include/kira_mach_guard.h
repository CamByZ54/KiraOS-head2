#ifndef KIRA_MACH_GUARD_H
#define KIRA_MACH_GUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-MachGuard
 * macOS/iOS Darwin Syscall User Dispatch (SUD) Validator, Mach Capability Port
 * Rights & Revocation Table, SIP/Secure-Enclave Vault Boundary Guard, and
 * FairPlay Fail-Closed Exec Gate.
 *
 * Pure ISO C11, 0 B static .bss, 0 B static .data, zero heap allocations.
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

/* Darwin BSD syscall class and number masks */
#define KIRA_MG_BSD_CLASS_MASK      0xFF000000U
#define KIRA_MG_BSD_CLASS           0x02000000U
#define KIRA_MG_BSD_NR_MASK         0x00FFFFFFU
#define KIRA_MG_BSD_MAX_NR          556U

/* SUD selector states (mirrors Linux SYSCALL_DISPATCH_FILTER_ALLOW/BLOCK) */
#define KIRA_MG_SUD_ALLOW           0U
#define KIRA_MG_SUD_BLOCK           1U

/* Canonical XNU Mach trap numbers (negative integers) */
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

/* Guard enforcement verdicts */
typedef enum {
    KIRA_MG_ALLOW = 0,
    KIRA_MG_DENY_TRAP,
    KIRA_MG_DENY_FAIRPLAY,
    KIRA_MG_DENY_RIGHTS,
    KIRA_MG_DENY_SUD_RANGE,
    KIRA_MG_DENY_REVOKED,
    KIRA_MG_DENY_SIP_BOUNDARY,
    KIRA_MG_DENY_VAULT_BOUNDARY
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
 * Strict allowlist validator for Darwin/Mach negative trap numbers.
 * Allows safe IPC/self/semaphore/timing traps; denies privileged traps
 * such as task_for_pid (-45), pid_for_task (-46), host_priv (-30), and
 * all unknown or non-negative trap numbers.
 */
kira_mg_verdict_t kira_mach_guard_check_trap(int32_t trap_num);

/*
 * Validates class-qualified Darwin BSD syscall numbers (0x02000000 class mask).
 * Denies invalid classes, out-of-range numbers, and privileged syscalls
 * (ptrace, reboot, chroot, swapon, unmount, mount, fmount).
 */
kira_mg_verdict_t kira_mach_guard_check_bsd(uint32_t bsd_num);

/*
 * Verifies that `held_rights` satisfies every bit in `required_rights`
 * within the valid KIRA_MPORT_RIGHT_* bitmask. Fails closed on zero or
 * unknown right bits.
 */
kira_mg_verdict_t kira_mach_guard_check_port_rights(uint32_t held_rights,
                                                    uint32_t required_rights);

/*
 * Overflow-safe SUD program-counter separation check.
 * Host dispatcher PCs within [start, end) bypass SUD (KIRA_MG_ALLOW).
 * Guest PCs outside [start, end) trap (KIRA_MG_DENY_SUD_RANGE) when
 * selector_state == KIRA_MG_SUD_BLOCK. Fails closed on NULL/invalid regions.
 */
kira_mg_verdict_t kira_mach_guard_check_sud_pc(const kira_mg_sud_region_t *host_region,
                                               uintptr_t pc);

/*
 * Strict fail-closed FairPlay encryption guard for Mach-O LC_ENCRYPTION_INFO*.
 * Only cryptid == 0 (unencrypted binary) is allowed; any non-zero cryptid
 * returns KIRA_MG_DENY_FAIRPLAY.
 */
kira_mg_verdict_t kira_mach_guard_check_fairplay(uint32_t cryptid);

/*
 * Combined Mach IPC authorization gate: verifies FairPlay cleartext status,
 * Mach trap allowlist, and capability port rights in a single entry point.
 */
kira_mg_verdict_t kira_mach_guard_authorize_ipc(int32_t trap_num,
                                                uint32_t held_rights,
                                                uint32_t required_rights,
                                                uint32_t cryptid);

/*
 * Enforces SIP (System Integrity Protection) and Secure-Enclave domain
 * boundaries. Secure-Enclave targets strictly require SEP caller domain;
 * SIP-protected targets require SIP system caller domain when SIP is enforced.
 */
kira_mg_verdict_t kira_mach_guard_check_sip_boundary(bool sip_enforced,
                                                     uint32_t target_domain,
                                                     uint32_t caller_domain);

/*
 * Enforces Secure-Enclave / Data Protection Class A-D vault boundary rules
 * across BFU, UNLOCKED, and AFU lock states. Fails closed when shredded or
 * given invalid states/classes/domains.
 */
kira_mg_verdict_t kira_mach_guard_check_vault_boundary(uint32_t lock_state,
                                                       uint32_t dp_class,
                                                       uint32_t caller_domain,
                                                       bool is_write,
                                                       bool is_already_open,
                                                       bool shredded);

/* Initializes a caller-owned capability port guard table. Returns 0 or -1. */
int kira_mach_guard_port_table_init(kira_mg_port_table_t *table,
                                    bool sip_enforced);

/*
 * Registers a Mach capability port with monotonic generation tracking.
 * Returns 0 on success, -1 on invalid args, -2 if full, -3 if port exists.
 */
int kira_mach_guard_port_register(kira_mg_port_table_t *table,
                                  uint32_t port_name,
                                  uint32_t owner_uid,
                                  uint32_t rights_mask,
                                  uint32_t domain_flags,
                                  uint32_t *out_generation);

/*
 * Validates a capability port against generation, revocation, SIP/SEP domain
 * boundaries, UID ownership, and required rights. Auto-revokes SEND_ONCE
 * rights upon successful validation.
 */
kira_mg_verdict_t kira_mach_guard_port_validate(kira_mg_port_table_t *table,
                                                uint32_t port_name,
                                                uint32_t expected_generation,
                                                uint32_t caller_uid,
                                                uint32_t required_rights,
                                                uint32_t caller_domain_flags);

/*
 * Revokes a registered capability port (matching expected_generation if
 * non-zero). Returns 0 on success, negative error code on failure.
 */
int kira_mach_guard_port_revoke(kira_mg_port_table_t *table,
                                uint32_t port_name,
                                uint32_t expected_generation);

/*
 * Bulk-revokes all active capability ports matching `domain_mask`.
 * Returns the number of ports revoked.
 */
uint32_t kira_mach_guard_port_revoke_domain(kira_mg_port_table_t *table,
                                            uint32_t domain_mask);

/* Module self-test: returns 0 on pass, negative error code on failure. */
int kira_mach_guard_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACH_GUARD_H */
