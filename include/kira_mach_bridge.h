#ifndef KIRA_MACH_BRIDGE_H
#define KIRA_MACH_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N123 Kira-MachBridge: Clean-room Darwin/XNU Mach Port & XPC bootstrap
 * bridge mapped over Kira-FastLPC (N129) AF_UNIX + SCM_RIGHTS + SO_PEERCRED.
 * - Supports bootstrap_check_in / bootstrap_look_up for macOS/iOS services
 * - Tracks SEND / RECEIVE port rights per task
 * - Translates SIGSEGV/SIGBUS into synthetic EXC_BAD_ACCESS records
 * - Fails closed (EPERM) on cross-UID task_for_pid() to preserve W^X & Landlock
 * Pure ISO C11, zero static BSS, zero heap allocations.
 */

#define KIRA_MACH_MAX_PORTS       32u
#define KIRA_MACH_SVC_NAME_MAX    48u

#define KIRA_MACH_RIGHT_RECEIVE   (1u << 0)
#define KIRA_MACH_RIGHT_SEND      (1u << 1)
#define KIRA_MACH_RIGHT_SEND_ONCE (1u << 2)

#define KIRA_MACH_EXC_BAD_ACCESS  1u
#define KIRA_MACH_EXC_BAD_INSTR   2u
#define KIRA_MACH_EXC_ARITHMETIC  3u

typedef enum {
    KIRA_MACH_OK = 0,
    KIRA_MACH_ERR_INVALID = -1,
    KIRA_MACH_ERR_FULL = -2,
    KIRA_MACH_ERR_NOT_FOUND = -3,
    KIRA_MACH_ERR_EXISTS = -4,
    KIRA_MACH_ERR_EPERM = -5,
    KIRA_MACH_ERR_NO_RIGHT = -6
} kira_mach_err_t;

typedef struct {
    uint32_t port_name;
    uint32_t owner_uid;
    int32_t  owner_pid;
    uint32_t rights_mask;
    uint32_t send_refs;
    uint32_t exc_count;
    char     service_name[KIRA_MACH_SVC_NAME_MAX];
    bool     active;
} kira_mach_port_t;

typedef struct {
    kira_mach_port_t ports[KIRA_MACH_MAX_PORTS];
    uint32_t         next_port_name;
    uint32_t         active_ports;
    uint32_t         denied_tfp;
} kira_mach_table_t;

void kira_mach_init(kira_mach_table_t *tbl);

kira_mach_err_t kira_mach_bootstrap_check_in(kira_mach_table_t *tbl,
                                             const char *service_name,
                                             uint32_t owner_uid,
                                             int32_t owner_pid,
                                             uint32_t *out_port);

kira_mach_err_t kira_mach_bootstrap_look_up(kira_mach_table_t *tbl,
                                            const char *service_name,
                                            uint32_t caller_uid,
                                            uint32_t *out_port);

kira_mach_err_t kira_mach_task_for_pid(kira_mach_table_t *tbl,
                                       uint32_t caller_uid,
                                       int32_t caller_pid,
                                       uint32_t target_uid,
                                       int32_t target_pid,
                                       uint32_t *out_task_port);

kira_mach_err_t kira_mach_signal_to_exception(int linux_sig,
                                              uint32_t *out_exc_type);

kira_mach_err_t kira_mach_deliver_exception(kira_mach_table_t *tbl,
                                            uint32_t port_name,
                                            int linux_sig);

int kira_mach_bridge_selftest(void);

/*
 * Wave 47 N203 Kira-MachIPC-XPC:
 * Authenticated XPC transport over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS with
 * Linux 6.9+ pidfs (PID_FS_MAGIC 0x50494446) verification, < 6.9 /proc/<pid>/stat
 * starttime fallback, and strict capability bitmask gating.
 */

#define KIRA_W47_PIDFS_MAGIC       0x50494446u
#define KIRA_W47_XPC_MAX_FDS       4u

#define KIRA_W47_XPC_CAP_IPC       (1u << 0)
#define KIRA_W47_XPC_CAP_SHM       (1u << 1)
#define KIRA_W47_XPC_CAP_GPU       (1u << 2)
#define KIRA_W47_XPC_CAP_SANDBOX   (1u << 3)

typedef struct kira_w47_xpc_peer {
    int      pidfd;
    int32_t  pid;
    uint64_t starttime_ticks;
    uint32_t caps;
    uint8_t  verified_pidfs;
} kira_w47_xpc_peer_t;

int kira_w47_xpc_verify_pidfd(int pidfd,
                              int32_t expected_pid,
                              kira_w47_xpc_peer_t *out);

int kira_w47_xpc_check_caps(const kira_w47_xpc_peer_t *peer,
                            uint32_t required_caps);

int kira_w47_xpc_send_recv_seqpacket(int sock_fd,
                                     const void *payload,
                                     size_t len,
                                     const int *fds,
                                     size_t nfds,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len);

int kira_w47_mach_xpc_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACH_BRIDGE_H */
