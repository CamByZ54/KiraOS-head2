#ifndef KIRA_MACH_BRIDGE_H
#define KIRA_MACH_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-MachBridge: Clean-room Darwin/XNU Mach Port, OOL descriptor, and XPC
 * bootstrap bridge mapped over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS + pidfs.
 * - Supports bootstrap_check_in / bootstrap_look_up for macOS/iOS services
 * - Tracks SEND / RECEIVE / SEND_ONCE port rights per task
 * - Supports 2 MiB MADV_HUGEPAGE-backed port & OOL-descriptor arenas (no 4 MiB cap)
 * - Enforces generation-tagged port handles against UAF/ABA, Mach message
 *   header/OOL bounds, and reply-port disposition invariants
 * - Translates SIGSEGV/SIGBUS/SIGILL/SIGFPE into synthetic Mach exceptions
 * - Fails closed (EPERM) on cross-UID task_for_pid() to preserve W^X & Landlock
 * Pure ISO C11, zero static BSS, zero >=64 KiB stack frames.
 */

#define KIRA_MACH_MAX_PORTS       32u
#define KIRA_MACH_SVC_NAME_MAX    48u

#define KIRA_MACH_RIGHT_RECEIVE   (1u << 0)
#define KIRA_MACH_RIGHT_SEND      (1u << 1)
#define KIRA_MACH_RIGHT_SEND_ONCE (1u << 2)

#define KIRA_MACH_EXC_BAD_ACCESS  1u
#define KIRA_MACH_EXC_BAD_INSTR   2u
#define KIRA_MACH_EXC_ARITHMETIC  3u

/* Port handle generation-tag bit layout (20-bit slot index + 12-bit generation) */
#define KIRA_MACH_HANDLE_INDEX_BITS 20u
#define KIRA_MACH_HANDLE_INDEX_MASK ((1u << KIRA_MACH_HANDLE_INDEX_BITS) - 1u)
#define KIRA_MACH_HANDLE_GEN_SHIFT  KIRA_MACH_HANDLE_INDEX_BITS
#define KIRA_MACH_HANDLE_GEN_MASK   0xFFFu
#define KIRA_MACH_HANDLE_GEN_MAX    4094u

/* Mach message port-right dispositions */
#define KIRA_MACH_MSG_TYPE_MOVE_RECEIVE   16u
#define KIRA_MACH_MSG_TYPE_MOVE_SEND      17u
#define KIRA_MACH_MSG_TYPE_MOVE_SEND_ONCE 18u
#define KIRA_MACH_MSG_TYPE_COPY_SEND      19u
#define KIRA_MACH_MSG_TYPE_MAKE_SEND      20u
#define KIRA_MACH_MSG_TYPE_MAKE_SEND_ONCE 21u

#define KIRA_MACH_MSGH_BITS_REMOTE_MASK   0x0000001Fu
#define KIRA_MACH_MSGH_BITS_LOCAL_MASK    0x00001F00u
#define KIRA_MACH_MSGH_BITS_LOCAL_SHIFT   8u
#define KIRA_MACH_MSGH_BITS_VOUCHER_MASK  0x001F0000u
#define KIRA_MACH_MSGH_BITS_VOUCHER_SHIFT 16u
#define KIRA_MACH_MSGH_BITS_COMPLEX       0x80000000u
#define KIRA_MACH_MSGH_BITS_USER_MASK                                          \
    (KIRA_MACH_MSGH_BITS_REMOTE_MASK | KIRA_MACH_MSGH_BITS_LOCAL_MASK |        \
     KIRA_MACH_MSGH_BITS_VOUCHER_MASK | KIRA_MACH_MSGH_BITS_COMPLEX)

/* Mach OOL descriptor types and copy modes */
#define KIRA_MACH_DESC_OOL               1u
#define KIRA_MACH_DESC_OOL_PORTS         2u
#define KIRA_MACH_OOL_PHYSICAL           0u
#define KIRA_MACH_OOL_VIRTUAL            1u
#define KIRA_MACH_OOL_ALLOCATE           2u

/* Default 2 MiB HugePage arena capacities (callers may request larger; no 4 MiB cap) */
#define KIRA_MACH_ARENA_DEFAULT_PORTS    16384u
#define KIRA_MACH_ARENA_DEFAULT_OOLS     16384u

typedef enum {
    KIRA_MACH_OK = 0,
    KIRA_MACH_ERR_INVALID = -1,
    KIRA_MACH_ERR_FULL = -2,
    KIRA_MACH_ERR_NOT_FOUND = -3,
    KIRA_MACH_ERR_EXISTS = -4,
    KIRA_MACH_ERR_EPERM = -5,
    KIRA_MACH_ERR_NO_RIGHT = -6,
    KIRA_MACH_ERR_GUARD = -7,
    KIRA_MACH_ERR_MSG_SIZE = -8,
    KIRA_MACH_ERR_DISPOSITION = -9,
    KIRA_MACH_ERR_NOMEM = -10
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

typedef struct {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    uint32_t msgh_remote_port;
    uint32_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t  msgh_id;
} kira_mach_msg_header_t;

typedef struct {
    uint64_t address;
    uint64_t size;
    uint8_t  deallocate;
    uint8_t  copy;
    uint8_t  type;
    uint8_t  disposition;
    uint32_t count;
} kira_mach_ool_msg_desc_t;

typedef struct {
    uint32_t port_name;
    uint32_t generation;
    uint32_t owner_uid;
    int32_t  owner_pid;
    uint32_t rights_mask;
    uint32_t send_refs;
    uint32_t exc_count;
    uint32_t reply_port;
    uint8_t  reply_disp;
    uint8_t  reply_consumed;
    uint8_t  active;
    uint8_t  reserved;
    char     service_name[KIRA_MACH_SVC_NAME_MAX];
} kira_mach_arena_port_t;

typedef struct {
    uint64_t addr;
    uint64_t size;
    uint32_t owner_port;
    uint32_t target_port;
    uint32_t disposition;
    uint32_t flags;
    uint8_t  in_use;
    uint8_t  pad[7];
} kira_mach_ool_desc_t;

typedef struct {
    kira_huge_buf_t         backing;
    kira_mach_arena_port_t *ports;
    kira_mach_ool_desc_t   *ool_descs;
    uint32_t                port_capacity;
    uint32_t                ool_capacity;
    uint32_t                active_ports;
    uint32_t                active_ools;
    uint32_t                next_gen_seed;
    uint32_t                denied_tfp;
    uint64_t                rejected_msgs;
} kira_mach_arena_t;

/*
 * Initialize fixed-size Mach port table.
 * requires:   tbl != NULL (no-op if NULL).
 * ensures:    all slots zeroed, active_ports == 0, next_port_name == KIRA_MACH_PORT_MIN.
 * terminates: O(1)
 * effects:    mutates *tbl.
 */
void kira_mach_init(kira_mach_table_t *tbl);

/*
 * Register a bootstrap service and allocate its RECEIVE+SEND port.
 * requires:   tbl != NULL, out_port != NULL, owner_pid > 0, valid service_name.
 * ensures:    on KIRA_MACH_OK, *out_port holds the new port handle and active_ports increments.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates *tbl and *out_port.
 */
kira_mach_err_t kira_mach_bootstrap_check_in(kira_mach_table_t *tbl,
                                             const char *service_name,
                                             uint32_t owner_uid,
                                             int32_t owner_pid,
                                             uint32_t *out_port);

/*
 * Look up an active bootstrap service port with UID isolation.
 * requires:   tbl != NULL, out_port != NULL, valid service_name.
 * ensures:    on KIRA_MACH_OK, *out_port holds the port handle and send_refs increments.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates matched port's send_refs and *out_port.
 */
kira_mach_err_t kira_mach_bootstrap_look_up(kira_mach_table_t *tbl,
                                            const char *service_name,
                                            uint32_t caller_uid,
                                            uint32_t *out_port);

/*
 * Resolve task port for pid, failing closed on cross-UID or non-self queries.
 * requires:   tbl != NULL, out_task_port != NULL, caller_pid > 0, target_pid > 0.
 * ensures:    returns KIRA_MACH_OK with self task port iff UID and PID match; else EPERM.
 * terminates: O(1)
 * effects:    increments tbl->denied_tfp on denial; writes *out_task_port on success.
 */
kira_mach_err_t kira_mach_task_for_pid(kira_mach_table_t *tbl,
                                       uint32_t caller_uid,
                                       int32_t caller_pid,
                                       uint32_t target_uid,
                                       int32_t target_pid,
                                       uint32_t *out_task_port);

/*
 * Translate a Linux signal number into a synthetic Mach exception type.
 * requires:   out_exc_type != NULL.
 * ensures:    maps SIGSEGV/SIGBUS/SIGILL/SIGFPE to KIRA_MACH_EXC_*; else INVALID.
 * terminates: O(1)
 * effects:    writes *out_exc_type on success.
 */
kira_mach_err_t kira_mach_signal_to_exception(int linux_sig,
                                              uint32_t *out_exc_type);

/*
 * Deliver a translated Linux signal exception to a RECEIVE-capable Mach port.
 * requires:   tbl != NULL, valid port_name, supported linux_sig.
 * ensures:    increments target port's exc_count on KIRA_MACH_OK.
 * terminates: O(KIRA_MACH_MAX_PORTS)
 * effects:    mutates target port's exc_count.
 */
kira_mach_err_t kira_mach_deliver_exception(kira_mach_table_t *tbl,
                                            uint32_t port_name,
                                            int linux_sig);

/*
 * Run Mach bridge, HugePage arena, generation tag, and message validation selftest.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative error code otherwise.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB HugePage arena; no persistent state.
 */
int kira_mach_bridge_selftest(void);

/*
 * Initialize a 2 MiB MADV_HUGEPAGE-backed Mach port and OOL-descriptor arena.
 * requires:   arena != NULL; port_capacity <= KIRA_MACH_HANDLE_INDEX_MASK - 1.
 * ensures:    allocates >= 2 MiB MADV_HUGEPAGE backing (no 4 MiB cap) and initializes tables.
 * terminates: O(1) syscall + page zeroing
 * effects:    maps anonymous HugePage arena via kira_huge_alloc; mutates *arena.
 */
kira_mach_err_t kira_mach_arena_init(kira_mach_arena_t *arena,
                                     uint32_t port_capacity,
                                     uint32_t ool_capacity);

/*
 * Destroy a HugePage-backed Mach arena and release its memory mapping.
 * requires:   none (no-op if arena == NULL).
 * ensures:    unmaps/frees arena->backing and zeroes *arena.
 * terminates: O(1)
 * effects:    unmaps memory via kira_huge_free; mutates *arena.
 */
void kira_mach_arena_destroy(kira_mach_arena_t *arena);

/*
 * Allocate a generation-tagged port in a HugePage-backed Mach arena.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             rights_mask non-zero and within valid right bits.
 * ensures:    returns KIRA_MACH_OK and encodes (generation << 20) | (slot + 1) in *out_port.
 * terminates: O(arena->port_capacity)
 * effects:    mutates *arena and *out_port.
 */
kira_mach_err_t kira_mach_arena_port_alloc(kira_mach_arena_t *arena,
                                           const char *service_name,
                                           uint32_t owner_uid,
                                           int32_t owner_pid,
                                           uint32_t rights_mask,
                                           uint32_t *out_port);

/*
 * Resolve a generation-tagged port handle, rejecting stale UAF/ABA handles.
 * requires:   arena != NULL, arena->ports != NULL, out_entry != NULL.
 * ensures:    returns KIRA_MACH_OK iff slot is active and generation matches handle;
 *             returns KIRA_MACH_ERR_GUARD on generation mismatch (UAF/ABA).
 * terminates: O(1)
 * effects:    writes *out_entry on success.
 */
kira_mach_err_t kira_mach_arena_port_lookup(kira_mach_arena_t *arena,
                                            uint32_t port_name,
                                            kira_mach_arena_port_t **out_entry);

/*
 * Deallocate a port handle and bump its slot generation tag to invalidate stale refs.
 * requires:   arena != NULL, arena->ports != NULL.
 * ensures:    clears slot, increments generation (1..4094), decrements active_ports.
 * terminates: O(1)
 * effects:    mutates slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_arena_port_dealloc(kira_mach_arena_t *arena,
                                             uint32_t port_name,
                                             uint32_t caller_uid);

/*
 * Register an OOL descriptor in the HugePage-backed arena OOL table.
 * requires:   arena != NULL, arena->ool_descs != NULL, out_slot != NULL, valid owner_port.
 * ensures:    validates address+size non-wrapping (no 4 MiB cap) and stores OOL entry.
 * terminates: O(arena->ool_capacity)
 * effects:    mutates arena->ool_descs, arena->active_ools, and *out_slot.
 */
kira_mach_err_t kira_mach_arena_ool_register(kira_mach_arena_t *arena,
                                             uint32_t owner_port,
                                             uint64_t addr,
                                             uint64_t size,
                                             uint32_t disposition,
                                             uint32_t flags,
                                             uint32_t *out_slot);

/*
 * Release an OOL descriptor slot owned by owner_port.
 * requires:   arena != NULL, arena->ool_descs != NULL, slot < arena->ool_capacity.
 * ensures:    clears OOL slot and decrements active_ools iff owner_port matches.
 * terminates: O(1)
 * effects:    mutates arena->ool_descs[slot] and arena->active_ools.
 */
kira_mach_err_t kira_mach_arena_ool_release(kira_mach_arena_t *arena,
                                            uint32_t slot,
                                            uint32_t owner_port);

/*
 * Validate a Mach message header, size alignment/bounds, and port dispositions.
 * requires:   hdr != NULL, max_msg_size >= sizeof(kira_mach_msg_header_t).
 * ensures:    verifies msgh_bits, 4-byte aligned size <= max_msg_size (no 4 MiB cap),
 *             valid remote disposition, and valid reply-port disposition.
 * terminates: O(1)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_msg_header(const kira_mach_msg_header_t *hdr,
                                              size_t max_msg_size);

/*
 * Validate a Mach OOL or OOL-ports message descriptor.
 * requires:   desc != NULL.
 * ensures:    verifies type, copy/deallocate flags, non-wrapping [address, address + size),
 *             and port-count * sizeof(uint32_t) consistency for OOL_PORTS.
 * terminates: O(1)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_ool_desc(const kira_mach_ool_msg_desc_t *desc);

/*
 * Validate a Mach message header together with its OOL descriptor array.
 * requires:   hdr != NULL; descs != NULL when desc_count > 0.
 * ensures:    enforces COMPLEX bit consistency, overflow-safe body size, and all OOL descs.
 * terminates: O(desc_count)
 * effects:    none (pure validation).
 */
kira_mach_err_t kira_mach_validate_complex_msg(const kira_mach_msg_header_t *hdr,
                                               size_t max_msg_size,
                                               const kira_mach_ool_msg_desc_t *descs,
                                               uint32_t desc_count);

/*
 * Validate a Mach message against live arena ports, generation tags, and reply-port state.
 * requires:   arena != NULL, hdr != NULL.
 * ensures:    enforces header/OOL validity, generation-checked remote/reply ports,
 *             held port rights for dispositions, and single-use SEND_ONCE reply consumption.
 * terminates: O(desc_count)
 * effects:    updates reply_consumed on SEND_ONCE when consume_reply is true;
 *             increments arena->rejected_msgs on failure.
 */
kira_mach_err_t kira_mach_arena_validate_msg(kira_mach_arena_t *arena,
                                             const kira_mach_msg_header_t *hdr,
                                             size_t max_msg_size,
                                             const kira_mach_ool_msg_desc_t *descs,
                                             uint32_t desc_count,
                                             bool consume_reply);

/*
 * Authenticated XPC transport over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS with
 * Linux 6.9+ pidfs (PID_FS_MAGIC 0x50494446) verification, /proc/<pid>/stat
 * starttime fallback, and strict capability bitmask gating.
 */

#define KIRA_XPC_PIDFS_MAGIC       0x50494446u
#define KIRA_XPC_MAX_FDS           4u

#define KIRA_XPC_CAP_IPC           (1u << 0)
#define KIRA_XPC_CAP_SHM           (1u << 1)
#define KIRA_XPC_CAP_GPU           (1u << 2)
#define KIRA_XPC_CAP_SANDBOX       (1u << 3)

typedef struct kira_xpc_peer {
    int      pidfd;
    int32_t  pid;
    uint64_t starttime_ticks;
    uint32_t caps;
    uint8_t  verified_pidfs;
} kira_xpc_peer_t;

/* Compatibility aliases preserving existing public API symbols */
#define KIRA_W47_PIDFS_MAGIC       KIRA_XPC_PIDFS_MAGIC
#define KIRA_W47_XPC_MAX_FDS       KIRA_XPC_MAX_FDS
#define KIRA_W47_XPC_CAP_IPC       KIRA_XPC_CAP_IPC
#define KIRA_W47_XPC_CAP_SHM       KIRA_XPC_CAP_SHM
#define KIRA_W47_XPC_CAP_GPU       KIRA_XPC_CAP_GPU
#define KIRA_W47_XPC_CAP_SANDBOX   KIRA_XPC_CAP_SANDBOX
typedef kira_xpc_peer_t            kira_w47_xpc_peer_t;

/*
 * Verify a pidfd against expected_pid via fstatfs and /proc/self/fdinfo.
 * requires:   out != NULL, expected_pid > 0, pidfd >= 0.
 * ensures:    returns 0 iff pidfd matches expected_pid and is pidfs or anon_inodefs.
 * terminates: bounded I/O
 * effects:    reads /proc/self/fdinfo/<pidfd> and /proc/<pid>/stat; mutates *out.
 */
int kira_xpc_verify_pidfd(int pidfd,
                          int32_t expected_pid,
                          kira_xpc_peer_t *out);

/*
 * Check that a verified XPC peer holds all required capability bits.
 * requires:   peer != NULL, peer->pid > 0, required_caps != 0.
 * ensures:    returns 0 iff peer->caps and required_caps are valid and peer holds all bits.
 * terminates: O(1)
 * effects:    none (pure).
 */
int kira_xpc_check_caps(const kira_xpc_peer_t *peer,
                        uint32_t required_caps);

/*
 * Send a SOCK_SEQPACKET XPC message with optional SCM_RIGHTS FDs and optional reply.
 * requires:   sock_fd >= 0 (AF_UNIX SOCK_SEQPACKET), payload != NULL, 0 < len <= max.
 * ensures:    sends payload + nfds FDs, optionally receives reply and closes received FDs.
 * terminates: bounded by socket send/recv
 * effects:    performs socket I/O and closes any received FDs; mutates *out_buf and *out_len.
 */
int kira_xpc_send_recv_seqpacket(int sock_fd,
                                 const void *payload,
                                 size_t len,
                                 const int *fds,
                                 size_t nfds,
                                 uint8_t *out_buf,
                                 size_t out_cap,
                                 size_t *out_len);

/*
 * Run XPC SOCK_SEQPACKET, SCM_RIGHTS, pidfd, and capability gating selftest.
 * requires:   none
 * ensures:    returns 0 iff all XPC transport checks pass.
 * terminates: bounded
 * effects:    creates and closes temporary socketpair/pipe2/pidfd descriptors.
 */
int kira_xpc_selftest(void);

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
