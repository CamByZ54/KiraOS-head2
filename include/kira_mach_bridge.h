#ifndef KIRA_MACH_BRIDGE_H
#define KIRA_MACH_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
#endif

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-MachBridge: Clean-room Darwin/XNU Mach Port, OOL descriptor, IPC/Trap
 * bridge, and XPC transport mapped over AF_UNIX SOCK_SEQPACKET + SCM_RIGHTS + pidfs.
 * - Supports bootstrap_check_in / bootstrap_look_up for macOS/iOS services
 * - Tracks SEND / RECEIVE / SEND_ONCE / PORT_SET / DEAD_NAME port rights per task
 * - Implements mach_port_allocate/deallocate/mod_refs/insert_right/get_refs
 * - Implements mach_msg send/receive/OOL descriptors, task_self/host_self/reply_port
 * - Implements vm_allocate/vm_protect (W^X)/vm_deallocate, thread/semaphore/clock traps
 * - Supports 2 MiB MADV_HUGEPAGE-backed port, OOL, and IPC arenas (no 4 MiB cap)
 * - Enforces generation-tagged port handles against UAF/ABA, Mach message
 *   header/OOL bounds, and reply-port disposition invariants
 * - Translates SIGSEGV/SIGBUS/SIGILL/SIGFPE into synthetic Mach exceptions
 * - Fails closed (EPERM) on cross-UID task_for_pid() to preserve W^X & Landlock
 * Pure ISO C11, zero static BSS, zero >=64 KiB stack frames.
 */

#define KIRA_MACH_MAX_PORTS       32u
#define KIRA_MACH_SVC_NAME_MAX    48u
#define KIRA_MACH_PORT_NULL       0u
#define KIRA_MACH_PORT_DEAD       UINT32_MAX

#define KIRA_MACH_RIGHT_RECEIVE   (1u << 0)
#define KIRA_MACH_RIGHT_SEND      (1u << 1)
#define KIRA_MACH_RIGHT_SEND_ONCE (1u << 2)
#define KIRA_MACH_RIGHT_PORT_SET  (1u << 3)
#define KIRA_MACH_RIGHT_DEAD_NAME (1u << 4)

/* Canonical XNU mach_port_right_t identifiers */
#define KIRA_MACH_PORT_RIGHT_SEND       0u
#define KIRA_MACH_PORT_RIGHT_RECEIVE    1u
#define KIRA_MACH_PORT_RIGHT_SEND_ONCE  2u
#define KIRA_MACH_PORT_RIGHT_PORT_SET   3u
#define KIRA_MACH_PORT_RIGHT_DEAD_NAME  4u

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

/* mach_msg() option flags */
#define KIRA_MACH_SEND_MSG        0x00000001u
#define KIRA_MACH_RCV_MSG         0x00000002u
#define KIRA_MACH_SEND_TIMEOUT    0x00000010u
#define KIRA_MACH_SEND_INTERRUPT  0x00000040u
#define KIRA_MACH_RCV_TIMEOUT     0x00000100u
#define KIRA_MACH_RCV_INTERRUPT   0x00000400u
#define KIRA_MACH_MSG_OPTION_MASK                                              \
    (KIRA_MACH_SEND_MSG | KIRA_MACH_RCV_MSG | KIRA_MACH_SEND_TIMEOUT |         \
     KIRA_MACH_SEND_INTERRUPT | KIRA_MACH_RCV_TIMEOUT | KIRA_MACH_RCV_INTERRUPT)

/* Mach OOL descriptor types and copy modes */
#define KIRA_MACH_DESC_OOL               1u
#define KIRA_MACH_DESC_OOL_PORTS         2u
#define KIRA_MACH_OOL_PHYSICAL           0u
#define KIRA_MACH_OOL_VIRTUAL            1u
#define KIRA_MACH_OOL_ALLOCATE           2u

/* Canonical XNU Mach trap numbers */
#define KIRA_MACH_TRAP_VM_ALLOCATE         (-10)
#define KIRA_MACH_TRAP_VM_DEALLOCATE       (-12)
#define KIRA_MACH_TRAP_VM_PROTECT          (-14)
#define KIRA_MACH_TRAP_MACH_REPLY_PORT     (-26)
#define KIRA_MACH_TRAP_THREAD_SELF         (-27)
#define KIRA_MACH_TRAP_TASK_SELF           (-28)
#define KIRA_MACH_TRAP_HOST_SELF           (-29)
#define KIRA_MACH_TRAP_MACH_MSG            (-31)
#define KIRA_MACH_TRAP_SEMAPHORE_SIGNAL    (-33)
#define KIRA_MACH_TRAP_SEMAPHORE_SIGNAL_ALL (-34)
#define KIRA_MACH_TRAP_SEMAPHORE_WAIT      (-36)
#define KIRA_MACH_TRAP_SEMAPHORE_TIMEDWAIT (-38)
#define KIRA_MACH_TRAP_TASK_FOR_PID        (-45)
#define KIRA_MACH_TRAP_THREAD_SWITCH       (-61)
#define KIRA_MACH_TRAP_MACH_TIMEBASE_INFO  (-89)
#define KIRA_MACH_TRAP_MACH_WAIT_UNTIL     (-90)

/* Darwin VM protection & allocation flags */
#define KIRA_MACH_VM_PROT_NONE     0x00u
#define KIRA_MACH_VM_PROT_READ     0x01u
#define KIRA_MACH_VM_PROT_WRITE    0x02u
#define KIRA_MACH_VM_PROT_EXECUTE  0x04u
#define KIRA_MACH_VM_PROT_ALL                                                  \
    (KIRA_MACH_VM_PROT_READ | KIRA_MACH_VM_PROT_WRITE | KIRA_MACH_VM_PROT_EXECUTE)

#define KIRA_MACH_VM_FLAGS_FIXED    0x00u
#define KIRA_MACH_VM_FLAGS_ANYWHERE 0x01u

/* Thread switch options */
#define KIRA_MACH_SWITCH_OPTION_NONE    0
#define KIRA_MACH_SWITCH_OPTION_DEPRESS 1
#define KIRA_MACH_SWITCH_OPTION_WAIT    2

/* Default 2 MiB HugePage arena capacities (callers may request larger; no 4 MiB cap) */
#define KIRA_MACH_ARENA_DEFAULT_PORTS    16384u
#define KIRA_MACH_ARENA_DEFAULT_OOLS     16384u
#define KIRA_MACH_IPC_DEFAULT_MSGS       256u
#define KIRA_MACH_IPC_DEFAULT_POOL_BYTES KIRA_HUGEPAGE_SIZE
#define KIRA_MACH_MSG_MAX_DESCS          16u
#define KIRA_MACH_VM_MAX_REGIONS         128u
#define KIRA_MACH_SEM_MAX_COUNT          64u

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
    KIRA_MACH_ERR_NOMEM = -10,
    KIRA_MACH_ERR_TIMED_OUT = -11,
    KIRA_MACH_ERR_EMPTY = -12,
    KIRA_MACH_ERR_DEAD_NAME = -13,
    KIRA_MACH_ERR_ABORTED = -14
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
    uint32_t receive_refs;
    uint32_t send_once_refs;
    uint32_t dead_name_refs;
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

typedef struct {
    kira_mach_msg_header_t   hdr;
    uint32_t                 dest_port;
    uint32_t                 reply_port;
    uint64_t                 payload_offset;
    uint32_t                 payload_len;
    uint32_t                 desc_count;
    uint64_t                 seq_no;
    uint32_t                 ool_slot_count;
    uint8_t                  in_use;
    uint8_t                  pad[3];
    uint32_t                 ool_slots[KIRA_MACH_MSG_MAX_DESCS];
    kira_mach_ool_msg_desc_t descs[KIRA_MACH_MSG_MAX_DESCS];
} kira_mach_msg_slot_t;

typedef struct {
    kira_huge_buf_t buf;
    uint64_t        base_addr;
    uint64_t        size;
    uint32_t        owner_task;
    uint32_t        cur_prot;
    uint32_t        max_prot;
    uint8_t         in_use;
    uint8_t         pad[3];
} kira_mach_vm_region_t;

typedef struct {
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
    atomic_uint_least32_t count;
    atomic_uint_least32_t waiters;
    atomic_uint_least8_t  active;
#else
    volatile uint32_t     count;
    volatile uint32_t     waiters;
    volatile uint8_t      active;
#endif
    uint8_t               pad[3];
    uint32_t              port_name;
    uint32_t              owner_task;
    int32_t               policy;
} kira_mach_sem_t;

typedef struct {
    kira_mach_arena_t       arena;
    kira_huge_buf_t         ipc_backing;
    kira_mach_msg_slot_t   *msg_slots;
    uint8_t                *payload_pool;
    kira_mach_vm_region_t  *vm_regions;
    kira_mach_sem_t        *sems;
    uint32_t                msg_capacity;
    uint32_t                slot_payload_cap;
    size_t                  payload_pool_bytes;
    uint32_t                active_msgs;
    uint64_t                next_seq_no;
    uint32_t                task_self_port;
    uint32_t                host_self_port;
    uint32_t                thread_self_port;
    uint32_t                owner_uid;
    int32_t                 owner_pid;
    uint64_t                msgs_sent;
    uint64_t                msgs_received;
    uint64_t                traps_dispatched;
    uint64_t                wx_denied;
} kira_mach_bridge_ctx_t;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_mach_table_t) < 65536u,
               "kira_mach_table_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_arena_t) < 65536u,
               "kira_mach_arena_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_msg_slot_t) < 65536u,
               "kira_mach_msg_slot_t must stay below 64 KiB stack budget");
_Static_assert(sizeof(kira_mach_bridge_ctx_t) < 65536u,
               "kira_mach_bridge_ctx_t must stay below 64 KiB stack budget");
#endif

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
 * Run Mach bridge, HugePage arena, generation tag, IPC/trap, and validation selftest.
 * requires:   none
 * ensures:    returns 0 iff all checks pass; negative error code otherwise.
 * terminates: bounded
 * effects:    allocates and frees temporary 2 MiB HugePage arenas; no persistent state.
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
 * Allocate a generation-tagged port in a HugePage-backed Mach arena in O(1) time.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             rights_mask non-zero and within valid right bits.
 * ensures:    returns KIRA_MACH_OK and encodes (generation << 20) | (slot + 1) in *out_port.
 * terminates: O(1) amortized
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
 * Allocate a Mach port right (RECEIVE, PORT_SET, or DEAD_NAME) in the arena.
 * requires:   arena != NULL, arena->ports != NULL, owner_pid > 0, out_port != NULL,
 *             right_type in {RECEIVE, PORT_SET, DEAD_NAME}.
 * ensures:    allocates generation-tagged port with initial user refcount 1.
 * terminates: O(arena->port_capacity)
 * effects:    mutates *arena and *out_port.
 */
kira_mach_err_t kira_mach_port_allocate(kira_mach_arena_t *arena,
                                        uint32_t owner_uid,
                                        int32_t owner_pid,
                                        uint32_t right_type,
                                        uint32_t *out_port);

/*
 * Deallocate a user reference on a Mach port, freeing the slot when no rights remain.
 * requires:   arena != NULL, arena->ports != NULL.
 * ensures:    decrements send/send-once/dead-name refs or deallocates slot + bumps generation.
 * terminates: O(1)
 * effects:    mutates port slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_port_deallocate(kira_mach_arena_t *arena,
                                          uint32_t port_name,
                                          uint32_t caller_uid);

/*
 * Modify user reference count for a specific Mach port right with overflow/underflow checks.
 * requires:   arena != NULL, arena->ports != NULL, valid right_type.
 * ensures:    adjusts refcount by delta iff no wrap/underflow; frees slot if all refs reach 0.
 * terminates: O(1)
 * effects:    mutates port slot and arena->active_ports.
 */
kira_mach_err_t kira_mach_port_mod_refs(kira_mach_arena_t *arena,
                                        uint32_t port_name,
                                        uint32_t caller_uid,
                                        uint32_t right_type,
                                        int32_t delta);

/*
 * Insert or derive a Mach port right according to a message disposition.
 * requires:   arena != NULL, arena->ports != NULL, valid disposition.
 * ensures:    verifies held rights allow disposition and updates rights_mask/refs.
 * terminates: O(1)
 * effects:    mutates target port slot.
 */
kira_mach_err_t kira_mach_port_insert_right(kira_mach_arena_t *arena,
                                            uint32_t port_name,
                                            uint32_t caller_uid,
                                            uint32_t disposition);

/*
 * Query user reference count for a Mach port right.
 * requires:   arena != NULL, arena->ports != NULL, out_refs != NULL, valid right_type.
 * ensures:    writes *out_refs on KIRA_MACH_OK.
 * terminates: O(1)
 * effects:    writes *out_refs.
 */
kira_mach_err_t kira_mach_port_get_refs(kira_mach_arena_t *arena,
                                        uint32_t port_name,
                                        uint32_t right_type,
                                        uint32_t *out_refs);

/*
 * Register an OOL descriptor in the HugePage-backed arena OOL table in O(1) time.
 * requires:   arena != NULL, arena->ool_descs != NULL, out_slot != NULL, valid owner_port.
 * ensures:    validates address+size non-wrapping (no 4 MiB cap) and stores OOL entry.
 * terminates: O(1)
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
 *             non-dead remote/local/voucher ports, valid remote and reply-port dispositions.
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
 * Initialize a full Mach kernel-to-KiraOS IPC & trap bridge context backed by
 * 2 MiB MADV_HUGEPAGE arenas (no 4 MiB cap).
 * requires:   ctx != NULL, owner_pid > 0.
 * ensures:    allocates port/OOL arena and IPC/VM/semaphore HugePage arena (>= 2 MiB),
 *             and pins task_self, host_self, and thread_self ports.
 * terminates: O(1) syscalls + page zeroing
 * effects:    maps HugePage arenas via kira_huge_alloc; mutates *ctx.
 */
kira_mach_err_t kira_mach_bridge_ctx_init(kira_mach_bridge_ctx_t *ctx,
                                          uint32_t owner_uid,
                                          int32_t owner_pid,
                                          uint32_t port_capacity,
                                          uint32_t ool_capacity,
                                          uint32_t msg_capacity,
                                          size_t payload_pool_bytes);

/*
 * Destroy a Mach bridge context, unmapping all tracked VM regions and HugePage arenas.
 * requires:   none (no-op if ctx == NULL).
 * ensures:    frees all active VM regions, destroys ipc_backing and arena, zeroes *ctx.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    unmaps memory via kira_huge_free; mutates *ctx.
 */
void kira_mach_bridge_ctx_destroy(kira_mach_bridge_ctx_t *ctx);

/*
 * Return the pinned task_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->task_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->task_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_task_self(const kira_mach_bridge_ctx_t *ctx,
                                    uint32_t *out_port);

/*
 * Return the pinned host_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->host_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->host_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_host_self(const kira_mach_bridge_ctx_t *ctx,
                                    uint32_t *out_port);

/*
 * Return the pinned thread_self port handle for this bridge context.
 * requires:   ctx != NULL, out_port != NULL, ctx->thread_self_port != KIRA_MACH_PORT_NULL.
 * ensures:    writes ctx->thread_self_port to *out_port.
 * terminates: O(1)
 * effects:    writes *out_port.
 */
kira_mach_err_t kira_mach_thread_self(const kira_mach_bridge_ctx_t *ctx,
                                      uint32_t *out_port);

/*
 * Allocate a single-use RECEIVE | SEND_ONCE reply port in the bridge arena.
 * requires:   ctx != NULL, out_port != NULL.
 * ensures:    allocates generation-tagged reply port in ctx->arena.
 * terminates: O(ctx->arena.port_capacity)
 * effects:    mutates ctx->arena and *out_port.
 */
kira_mach_err_t kira_mach_reply_port(kira_mach_bridge_ctx_t *ctx,
                                     uint32_t *out_port);

/*
 * Register a named bootstrap service inside the HugePage-backed bridge arena.
 * requires:   ctx != NULL, valid service_name, out_port != NULL.
 * ensures:    allocates RECEIVE | SEND port bound to service_name and context UID/PID.
 * terminates: O(ctx->arena.port_capacity)
 * effects:    mutates ctx->arena and *out_port.
 */
kira_mach_err_t kira_mach_arena_bootstrap_check_in(kira_mach_bridge_ctx_t *ctx,
                                                   const char *service_name,
                                                   uint32_t *out_port);

/*
 * Look up a named bootstrap service in the HugePage-backed bridge arena with UID isolation.
 * requires:   ctx != NULL, valid service_name, out_port != NULL.
 * ensures:    returns KIRA_MACH_OK and increments send_refs iff UID matches or owner_uid == 0,
 *             rights/pid are valid, and port generation tag matches slot.
 * terminates: O(1) expected via FNV-1a service hash table
 * effects:    mutates matched port's send_refs and *out_port.
 */
kira_mach_err_t kira_mach_arena_bootstrap_look_up(kira_mach_bridge_ctx_t *ctx,
                                                  const char *service_name,
                                                  uint32_t caller_uid,
                                                  uint32_t *out_port);

/*
 * Send and/or receive a Mach message (with optional OOL descriptors) via the HugePage IPC arena.
 * requires:   ctx != NULL, msg_buf != NULL, valid option in KIRA_MACH_MSG_OPTION_MASK.
 * ensures:    validates header/OOL descriptors/dispositions, executes send/receive atomically
 *             in O(1) queue dispatch against bounded per-port FIFO queues, and enforces rcv_size bounds.
 * terminates: O(1 + desc_count)
 * effects:    mutates ctx->msg_slots, ctx->payload_pool, ctx->arena, and msg_buf.
 */
kira_mach_err_t kira_mach_msg(kira_mach_bridge_ctx_t *ctx,
                              kira_mach_msg_header_t *msg_buf,
                              uint32_t option,
                              uint32_t send_size,
                              uint32_t rcv_size,
                              uint32_t rcv_name,
                              uint32_t timeout_ms,
                              uint32_t notify_port);

/*
 * Allocate virtual memory for target_task (2 MiB MADV_HUGEPAGE for >= 2 MiB; no 4 MiB cap).
 * requires:   ctx != NULL, addr_inout != NULL, size > 0.
 * ensures:    fails closed (EPERM) if target_task != task_self_port; maps and tracks RW region.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    maps anonymous memory via kira_huge_alloc/mmap; mutates ctx->vm_regions & *addr_inout.
 */
kira_mach_err_t kira_mach_vm_allocate(kira_mach_bridge_ctx_t *ctx,
                                      uint32_t target_task,
                                      uint64_t *addr_inout,
                                      uint64_t size,
                                      uint32_t flags);

/*
 * Update page protection on a tracked VM region while enforcing strict W^X.
 * requires:   ctx != NULL, size > 0, (new_prot & ~KIRA_MACH_VM_PROT_ALL) == 0.
 * ensures:    rejects simultaneous WRITE|EXECUTE with EPERM; applies mprotect on valid region.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    calls mprotect; mutates region cur_prot/max_prot or increments ctx->wx_denied.
 */
kira_mach_err_t kira_mach_vm_protect(kira_mach_bridge_ctx_t *ctx,
                                     uint32_t target_task,
                                     uint64_t addr,
                                     uint64_t size,
                                     bool set_maximum,
                                     uint32_t new_prot);

/*
 * Deallocate a tracked VM region owned by target_task.
 * requires:   ctx != NULL, addr != 0, size > 0.
 * ensures:    unmaps region via kira_huge_free and clears tracking slot.
 * terminates: O(KIRA_MACH_VM_MAX_REGIONS)
 * effects:    unmaps memory; mutates ctx->vm_regions.
 */
kira_mach_err_t kira_mach_vm_deallocate(kira_mach_bridge_ctx_t *ctx,
                                        uint32_t target_task,
                                        uint64_t addr,
                                        uint64_t size);

/*
 * Yield or depress the calling thread via POSIX sched_yield / bounded nanosleep.
 * requires:   ctx != NULL, option in {NONE, DEPRESS, WAIT}.
 * ensures:    performs bounded thread yield/sleep; returns KIRA_MACH_OK or INVALID.
 * terminates: bounded by capped option_time_ms
 * effects:    invokes sched_yield / nanosleep.
 */
kira_mach_err_t kira_mach_thread_switch(kira_mach_bridge_ctx_t *ctx,
                                        uint32_t new_thread,
                                        int32_t option,
                                        uint32_t option_time_ms);

/*
 * Create a Mach semaphore port with initial non-negative count in O(1) time.
 * requires:   ctx != NULL, out_sem_port != NULL, value >= 0.
 * ensures:    allocates semaphore slot and port handle on KIRA_MACH_OK.
 * terminates: O(1)
 * effects:    mutates ctx->sems, ctx->arena, and *out_sem_port.
 */
kira_mach_err_t kira_mach_semaphore_create(kira_mach_bridge_ctx_t *ctx,
                                           uint32_t task,
                                           uint32_t *out_sem_port,
                                           int32_t policy,
                                           int32_t value);

/*
 * Destroy a Mach semaphore owned by task and invalidate its port handle in O(1) time.
 * requires:   ctx != NULL.
 * ensures:    wakes any waiters, clears semaphore slot, deallocates port.
 * terminates: O(1)
 * effects:    mutates ctx->sems and ctx->arena.
 */
kira_mach_err_t kira_mach_semaphore_destroy(kira_mach_bridge_ctx_t *ctx,
                                            uint32_t task,
                                            uint32_t sem_port);

/*
 * Signal a Mach semaphore, incrementing count and waking one waiter.
 * requires:   ctx != NULL.
 * ensures:    atomically increments count and issues futex wake(1).
 * terminates: O(1)
 * effects:    mutates semaphore count and invokes futex wake.
 */
kira_mach_err_t kira_mach_semaphore_signal(kira_mach_bridge_ctx_t *ctx,
                                           uint32_t sem_port);

/*
 * Signal all waiters on a Mach semaphore.
 * requires:   ctx != NULL.
 * ensures:    wakes all waiters via futex wake(INT32_MAX).
 * terminates: O(1)
 * effects:    mutates semaphore count and invokes futex wake.
 */
kira_mach_err_t kira_mach_semaphore_signal_all(kira_mach_bridge_ctx_t *ctx,
                                               uint32_t sem_port);

/*
 * Wait on a Mach semaphore until count > 0.
 * requires:   ctx != NULL.
 * ensures:    atomically decrements count on success; returns ABORTED if destroyed.
 * terminates: bounded by semaphore signal or destruction
 * effects:    mutates semaphore count/waiters and invokes futex wait.
 */
kira_mach_err_t kira_mach_semaphore_wait(kira_mach_bridge_ctx_t *ctx,
                                         uint32_t sem_port);

/*
 * Timed wait on a Mach semaphore with relative (sec, nsec) timeout.
 * requires:   ctx != NULL, nsec < 1000000000u.
 * ensures:    returns KIRA_MACH_OK on acquire, TIMED_OUT on expiry, ABORTED on destroy.
 * terminates: bounded by (sec, nsec)
 * effects:    mutates semaphore count/waiters and invokes futex timedwait.
 */
kira_mach_err_t kira_mach_semaphore_timedwait(kira_mach_bridge_ctx_t *ctx,
                                              uint32_t sem_port,
                                              uint32_t sec,
                                              uint32_t nsec);

/*
 * Query Mach monotonic timebase ratio (1:1 nanoseconds on Linux CLOCK_MONOTONIC).
 * requires:   out_numer != NULL, out_denom != NULL.
 * ensures:    writes *out_numer = 1, *out_denom = 1.
 * terminates: O(1)
 * effects:    writes *out_numer and *out_denom.
 */
kira_mach_err_t kira_mach_timebase_info(uint32_t *out_numer,
                                        uint32_t *out_denom);

/*
 * Read monotonic Mach absolute time in nanoseconds.
 * requires:   out_ns != NULL.
 * ensures:    writes CLOCK_MONOTONIC nanoseconds to *out_ns.
 * terminates: O(1)
 * effects:    reads system monotonic clock; writes *out_ns.
 */
kira_mach_err_t kira_mach_absolute_time(uint64_t *out_ns);

/*
 * Sleep until an absolute monotonic deadline in nanoseconds.
 * requires:   none.
 * ensures:    sleeps via clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME) if deadline > now.
 * terminates: bounded by deadline_ns
 * effects:    suspends calling thread until deadline_ns.
 */
kira_mach_err_t kira_mach_wait_until(uint64_t deadline_ns);

/*
 * Dispatch a canonical XNU negative Mach trap number with up to 6 register arguments.
 * requires:   ctx != NULL, args != NULL, out_ret != NULL.
 * ensures:    routes supported trap_nr to hardened handler; returns INVALID on unknown traps.
 * terminates: bounded by dispatched trap
 * effects:    depends on trap_nr; writes *out_ret.
 */
kira_mach_err_t kira_mach_trap_dispatch(kira_mach_bridge_ctx_t *ctx,
                                        int32_t trap_nr,
                                        const uint64_t args[6],
                                        uint64_t *out_ret);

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

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(kira_xpc_peer_t) < 65536u,
               "kira_xpc_peer_t must stay below 64 KiB stack budget");
#endif

/*
 * Compatibility wrapper for kira_xpc_verify_pidfd.
 * requires:   out != NULL, expected_pid > 0, pidfd >= 0.
 * ensures:    delegates to kira_xpc_verify_pidfd.
 * terminates: bounded I/O
 * effects:    reads procfs and mutates *out.
 */
int kira_w47_xpc_verify_pidfd(int pidfd,
                              int32_t expected_pid,
                              kira_w47_xpc_peer_t *out);

/*
 * Compatibility wrapper for kira_xpc_check_caps.
 * requires:   peer != NULL, peer->pid > 0, required_caps != 0.
 * ensures:    delegates to kira_xpc_check_caps.
 * terminates: O(1)
 * effects:    none (pure).
 */
int kira_w47_xpc_check_caps(const kira_w47_xpc_peer_t *peer,
                            uint32_t required_caps);

/*
 * Compatibility wrapper for kira_xpc_send_recv_seqpacket.
 * requires:   sock_fd >= 0, payload != NULL, 0 < len <= KIRA_XPC_MAX_PAYLOAD.
 * ensures:    delegates to kira_xpc_send_recv_seqpacket.
 * terminates: bounded by socket send/recv
 * effects:    performs socket I/O and closes any received FDs.
 */
int kira_w47_xpc_send_recv_seqpacket(int sock_fd,
                                     const void *payload,
                                     size_t len,
                                     const int *fds,
                                     size_t nfds,
                                     uint8_t *out_buf,
                                     size_t out_cap,
                                     size_t *out_len);

/*
 * Compatibility wrapper for kira_xpc_selftest.
 * requires:   none
 * ensures:    delegates to kira_xpc_selftest.
 * terminates: bounded
 * effects:    creates and closes temporary descriptors.
 */
int kira_w47_mach_xpc_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MACH_BRIDGE_H */
