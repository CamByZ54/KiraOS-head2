#include "kira_mach_guard.h"
#include "kira_darwin_abi.h"
#include "kira_mach_bridge.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "test_mach_guard: FAIL: %s (line %d)\n",          \
                    (msg), __LINE__);                                         \
            return 1;                                                         \
        }                                                                     \
    } while (0)

static int test_mach_traps(void) {
    /* Allowlisted safe Mach traps */
    static const int32_t allowed_traps[] = {
        KIRA_MG_TRAP_MACH_REPLY_PORT,
        KIRA_MG_TRAP_THREAD_SELF,
        KIRA_MG_TRAP_TASK_SELF,
        KIRA_MG_TRAP_HOST_SELF,
        KIRA_MG_TRAP_MACH_MSG,
        KIRA_MG_TRAP_MACH_MSG_OVERWRITE,
        KIRA_MG_TRAP_SEMAPHORE_SIGNAL,
        KIRA_MG_TRAP_SEMAPHORE_SIGNAL_ALL,
        KIRA_MG_TRAP_SEMAPHORE_SIGNAL_THREAD,
        KIRA_MG_TRAP_SEMAPHORE_WAIT,
        KIRA_MG_TRAP_SEMAPHORE_WAIT_SIGNAL,
        KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT,
        KIRA_MG_TRAP_SEMAPHORE_TIMEDWAIT_SIGNAL,
        KIRA_MG_TRAP_SWTCH_PRI,
        KIRA_MG_TRAP_SWTCH,
        KIRA_MG_TRAP_THREAD_SWITCH,
        KIRA_MG_TRAP_MACH_TIMEBASE_INFO,
        KIRA_MG_TRAP_MACH_WAIT_UNTIL
    };

    for (size_t i = 0U; i < sizeof(allowed_traps) / sizeof(allowed_traps[0]); ++i) {
        CHECK(kira_mach_guard_check_trap(allowed_traps[i]) == KIRA_MG_ALLOW,
              "safe Mach trap must be allowed");
    }

    /* Privileged, unknown, and malformed Mach traps must fail closed */
    static const int32_t denied_traps[] = {
        KIRA_MG_TRAP_TASK_FOR_PID,
        KIRA_MG_TRAP_PID_FOR_TASK,
        KIRA_MG_TRAP_TASK_NAME_FOR_PID,
        KIRA_MG_TRAP_HOST_PRIV,
        -70,
        -1,
        0,
        1,
        26,
        -999,
        INT32_MIN,
        INT32_MAX
    };

    for (size_t i = 0U; i < sizeof(denied_traps) / sizeof(denied_traps[0]); ++i) {
        CHECK(kira_mach_guard_check_trap(denied_traps[i]) == KIRA_MG_DENY_TRAP,
              "privileged/unknown Mach trap must be denied");
    }

    return 0;
}

static int test_bsd_syscalls(void) {
    /* Valid BSD class (0x02000000) safe syscalls */
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_EXIT) == KIRA_MG_ALLOW,
          "BSD exit allowed");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_READ) == KIRA_MG_ALLOW,
          "BSD read allowed");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_WRITE) == KIRA_MG_ALLOW,
          "BSD write allowed");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_OPEN) == KIRA_MG_ALLOW,
          "BSD open allowed");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_CLOSE) == KIRA_MG_ALLOW,
          "BSD close allowed");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_GETPID) == KIRA_MG_ALLOW,
          "BSD getpid allowed");

    /* Denied privileged BSD syscalls */
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_PTRACE) == KIRA_MG_DENY_TRAP,
          "BSD ptrace denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_REBOOT) == KIRA_MG_DENY_TRAP,
          "BSD reboot denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_CHROOT) == KIRA_MG_DENY_TRAP,
          "BSD chroot denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_SWAPON) == KIRA_MG_DENY_TRAP,
          "BSD swapon denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_UNMOUNT) == KIRA_MG_DENY_TRAP,
          "BSD unmount denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_MOUNT) == KIRA_MG_DENY_TRAP,
          "BSD mount denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | KIRA_MG_BSD_SYS_FMOUNT) == KIRA_MG_DENY_TRAP,
          "BSD fmount denied");

    /* Invalid class masks & out-of-range numbers */
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_SYS_READ) == KIRA_MG_DENY_TRAP,
          "unmasked BSD syscall denied");
    CHECK(kira_mach_guard_check_bsd(0x01000000U | KIRA_MG_BSD_SYS_READ) == KIRA_MG_DENY_TRAP,
          "Mach class passed to BSD check denied");
    CHECK(kira_mach_guard_check_bsd(0x03000000U | KIRA_MG_BSD_SYS_READ) == KIRA_MG_DENY_TRAP,
          "MDEP class passed to BSD check denied");
    CHECK(kira_mach_guard_check_bsd(0xFF000000U | KIRA_MG_BSD_SYS_READ) == KIRA_MG_DENY_TRAP,
          "invalid high class denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | 0U) == KIRA_MG_DENY_TRAP,
          "BSD syscall 0 (nosys) denied");
    CHECK(kira_mach_guard_check_bsd(KIRA_MG_BSD_CLASS | (KIRA_MG_BSD_MAX_NR + 1U)) == KIRA_MG_DENY_TRAP,
          "BSD syscall above max denied");

    return 0;
}

static int test_port_rights(void) {
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND,
                                            KIRA_MPORT_RIGHT_SEND) == KIRA_MG_ALLOW,
          "exact SEND right allowed");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_RECEIVE,
                                            KIRA_MPORT_RIGHT_RECEIVE) == KIRA_MG_ALLOW,
          "exact RECEIVE right allowed");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND_ONCE,
                                            KIRA_MPORT_RIGHT_SEND_ONCE) == KIRA_MG_ALLOW,
          "exact SEND_ONCE right allowed");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_ALL,
                                            KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE) == KIRA_MG_ALLOW,
          "superset rights allowed");

    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND,
                                            KIRA_MPORT_RIGHT_RECEIVE) == KIRA_MG_DENY_RIGHTS,
          "missing RECEIVE denied");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND,
                                            KIRA_MPORT_RIGHT_SEND | KIRA_MPORT_RIGHT_RECEIVE) == KIRA_MG_DENY_RIGHTS,
          "partial rights denied");
    CHECK(kira_mach_guard_check_port_rights(0U, KIRA_MPORT_RIGHT_SEND) == KIRA_MG_DENY_RIGHTS,
          "zero held rights denied");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_ALL, 0U) == KIRA_MG_DENY_RIGHTS,
          "zero required rights denied");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_SEND | (1U << 3),
                                            KIRA_MPORT_RIGHT_SEND) == KIRA_MG_DENY_RIGHTS,
          "unknown held right bit denied");
    CHECK(kira_mach_guard_check_port_rights(KIRA_MPORT_RIGHT_ALL,
                                            KIRA_MPORT_RIGHT_SEND | (1U << 31)) == KIRA_MG_DENY_RIGHTS,
          "unknown required right bit denied");

    return 0;
}

static int test_sud_pc_separation(void) {
    kira_mg_sud_region_t host_reg;
    host_reg.start = (uintptr_t)0x70000000U;
    host_reg.end   = (uintptr_t)0x70010000U;
    host_reg.selector_state = KIRA_MG_SUD_BLOCK;

    /* Host dispatcher PCs inside [start, end) bypass SUD */
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, host_reg.start) == KIRA_MG_ALLOW,
          "host start boundary allowed");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, host_reg.start + 0x1234U) == KIRA_MG_ALLOW,
          "host interior PC allowed");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, host_reg.end - 1U) == KIRA_MG_ALLOW,
          "host end-1 boundary allowed");

    /* Guest PCs outside [start, end) trap under SUD_BLOCK */
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, host_reg.start - 1U) == KIRA_MG_DENY_SUD_RANGE,
          "guest PC just below host start traps");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, host_reg.end) == KIRA_MG_DENY_SUD_RANGE,
          "guest PC at exclusive host end traps");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, (uintptr_t)0x00401000U) == KIRA_MG_DENY_SUD_RANGE,
          "guest low PC traps");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, UINTPTR_MAX) == KIRA_MG_DENY_SUD_RANGE,
          "guest UINTPTR_MAX PC traps");

    /* Overflow-safe high-address host region near UINTPTR_MAX */
    kira_mg_sud_region_t high_reg;
    high_reg.start = UINTPTR_MAX - (uintptr_t)0xFFU;
    high_reg.end   = UINTPTR_MAX;
    high_reg.selector_state = KIRA_MG_SUD_BLOCK;
    CHECK(kira_mach_guard_check_sud_pc(&high_reg, high_reg.start) == KIRA_MG_ALLOW,
          "high-address host start allowed");
    CHECK(kira_mach_guard_check_sud_pc(&high_reg, UINTPTR_MAX - 1U) == KIRA_MG_ALLOW,
          "high-address host end-1 allowed");
    CHECK(kira_mach_guard_check_sud_pc(&high_reg, UINTPTR_MAX) == KIRA_MG_DENY_SUD_RANGE,
          "high-address exclusive end traps");

    /* Selector ALLOW mode permits guest PC passthrough */
    host_reg.selector_state = KIRA_MG_SUD_ALLOW;
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, (uintptr_t)0x00401000U) == KIRA_MG_ALLOW,
          "SUD_ALLOW selector permits guest PC");

    /* Fail-closed malformed descriptors */
    CHECK(kira_mach_guard_check_sud_pc(NULL, (uintptr_t)0x70000100U) == KIRA_MG_DENY_SUD_RANGE,
          "NULL region denied");
    CHECK(kira_mach_guard_check_sud_pc(&host_reg, 0U) == KIRA_MG_DENY_SUD_RANGE,
          "NULL PC denied");

    kira_mg_sud_region_t bad_reg = { (uintptr_t)0x70010000U, (uintptr_t)0x70000000U, KIRA_MG_SUD_BLOCK };
    CHECK(kira_mach_guard_check_sud_pc(&bad_reg, (uintptr_t)0x70005000U) == KIRA_MG_DENY_SUD_RANGE,
          "inverted region denied");

    kira_mg_sud_region_t empty_reg = { (uintptr_t)0x70000000U, (uintptr_t)0x70000000U, KIRA_MG_SUD_BLOCK };
    CHECK(kira_mach_guard_check_sud_pc(&empty_reg, (uintptr_t)0x70000000U) == KIRA_MG_DENY_SUD_RANGE,
          "empty region denied");

    kira_mg_sud_region_t zero_start = { 0U, (uintptr_t)0x1000U, KIRA_MG_SUD_BLOCK };
    CHECK(kira_mach_guard_check_sud_pc(&zero_start, (uintptr_t)0x100U) == KIRA_MG_DENY_SUD_RANGE,
          "zero start region denied");

    kira_mg_sud_region_t bad_sel = { (uintptr_t)0x70000000U, (uintptr_t)0x70010000U, 2U };
    CHECK(kira_mach_guard_check_sud_pc(&bad_sel, (uintptr_t)0x70000100U) == KIRA_MG_DENY_SUD_RANGE,
          "invalid selector_state denied");

    return 0;
}

static int test_fairplay_guard(void) {
    CHECK(kira_mach_guard_check_fairplay(0U) == KIRA_MG_ALLOW,
          "unencrypted cryptid==0 allowed");
    CHECK(kira_mach_guard_check_fairplay(1U) == KIRA_MG_DENY_FAIRPLAY,
          "FairPlay cryptid==1 denied");
    CHECK(kira_mach_guard_check_fairplay(2U) == KIRA_MG_DENY_FAIRPLAY,
          "FairPlay cryptid==2 denied");
    CHECK(kira_mach_guard_check_fairplay(0x100U) == KIRA_MG_DENY_FAIRPLAY,
          "FairPlay cryptid==0x100 denied");
    CHECK(kira_mach_guard_check_fairplay(UINT32_MAX) == KIRA_MG_DENY_FAIRPLAY,
          "FairPlay cryptid==UINT32_MAX denied");
    return 0;
}

int main(void) {
    if (test_mach_traps() != 0) {
        return 1;
    }
    if (test_bsd_syscalls() != 0) {
        return 1;
    }
    if (test_port_rights() != 0) {
        return 1;
    }
    if (test_sud_pc_separation() != 0) {
        return 1;
    }
    if (test_fairplay_guard() != 0) {
        return 1;
    }
    if (kira_mach_guard_selftest() != 0) {
        fprintf(stderr, "test_mach_guard: selftest failed\n");
        return 1;
    }
    printf("test_mach_guard: PASS (Mach traps + BSD class/deny + port rights + SUD PC + FairPlay fail-closed)\n");
    return 0;
}
