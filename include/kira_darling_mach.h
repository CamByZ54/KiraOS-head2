#ifndef KIRA_DARLING_MACH_H
#define KIRA_DARLING_MACH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * N163 Kira-DarlingMach: Clean-Room Zero-LKM Userspace Mach IPC Port/Voucher
 * Broker, mach_msg2 Domain-Separation Hardening, and XPC Bootstrap Registry.
 *
 * Design guarantees:
 *   - Pure ISO C11, zero heap allocations, 0 B static .bss (caller-owned broker)
 *   - Generation-tagged 64-bit port and voucher handles preventing UAF/ABA reuse
 *   - Strict mach_msg2 domain separation:
 *       * Rejects KMACH64_SEND_KOBJECT_CALL targeting user/service queue ports
 *       * Rejects non-kobject IPC targeting kobject ports
 *       * Rejects aux_size != 0 on kobject calls
 *       * Rejects OOL_PORT_ARRAY descriptors in hardened mode
 *       * Enforces desc_count <= KIRA_DMACH_MAX_DESCS (16)
 *   - Clean-room XPC bootstrap service registry with UID ACL and dead-port pruning
 */

#define KIRA_DMACH_MAGIC                 0x4B444D48u /* "KDMH" */
#define KIRA_DMACH_MAX_PORTS             64u
#define KIRA_DMACH_MAX_VOUCHERS          32u
#define KIRA_DMACH_MAX_SERVICES          32u
#define KIRA_DMACH_MSG_POOL_SIZE         32u
#define KIRA_DMACH_DEFAULT_QUEUE_LIMIT   8u
#define KIRA_DMACH_MAX_DESCS             16u
#define KIRA_DMACH_MAX_INLINE_DATA       128u
#define KIRA_DMACH_MAX_AUX_DATA          32u
#define KIRA_DMACH_VOUCHER_ATTR_MAX      64u
#define KIRA_DMACH_SERVICE_NAME_MAX      64u

#define KIRA_DMACH_PORT_NULL             ((kira_dmach_port_t)0ULL)
#define KIRA_DMACH_VOUCHER_NULL          ((kira_dmach_voucher_t)0ULL)
#define KIRA_DMACH_UID_ANY               UINT32_MAX

/* Generation-tagged handles: upper 32 bits = generation, lower 32 bits = slot + 1 */
typedef uint64_t kira_dmach_port_t;
typedef uint64_t kira_dmach_voucher_t;

#define KIRA_DMACH_HANDLE_GEN(h)         ((uint32_t)((uint64_t)(h) >> 32))
#define KIRA_DMACH_HANDLE_INDEX(h)       ((uint32_t)((uint64_t)(h) & 0xFFFFFFFFu))

/* Port domain kinds */
typedef enum {
    KIRA_DMACH_PORT_KIND_NONE    = 0,
    KIRA_DMACH_PORT_KIND_USER    = 1, /* Userspace IPC queue port */
    KIRA_DMACH_PORT_KIND_KOBJECT = 2, /* Broker/kernel object call port */
    KIRA_DMACH_PORT_KIND_SERVICE = 3  /* XPC bootstrap service queue port */
} kira_dmach_port_kind_t;

/* Port rights bitmask */
#define KIRA_DMACH_RIGHT_SEND            (1u << 0)
#define KIRA_DMACH_RIGHT_RECEIVE         (1u << 1)
#define KIRA_DMACH_RIGHT_SEND_ONCE       (1u << 2)
#define KIRA_DMACH_RIGHT_KOBJECT         (1u << 3)
#define KIRA_DMACH_RIGHT_ALL             (KIRA_DMACH_RIGHT_SEND |      \
                                          KIRA_DMACH_RIGHT_RECEIVE |   \
                                          KIRA_DMACH_RIGHT_SEND_ONCE | \
                                          KIRA_DMACH_RIGHT_KOBJECT)

/* mach_msg2 option flags */
#define KMACH64_SEND_MSG                 (1ULL << 0)
#define KMACH64_RCV_MSG                  (1ULL << 1)
#define KMACH64_SEND_KOBJECT_CALL        (1ULL << 2)
#define KMACH64_SEND_NONBLOCKING         (1ULL << 3)
#define KMACH64_SEND_VOUCHER             (1ULL << 4)
#define KMACH64_SEND_FILTER_NONFATAL     (1ULL << 5)
#define KMACH64_KNOWN_OPTIONS_MASK       (KMACH64_SEND_MSG |            \
                                          KMACH64_RCV_MSG |             \
                                          KMACH64_SEND_KOBJECT_CALL |   \
                                          KMACH64_SEND_NONBLOCKING |    \
                                          KMACH64_SEND_VOUCHER |        \
                                          KMACH64_SEND_FILTER_NONFATAL)

/* mach_msg2 descriptor types */
typedef enum {
    KIRA_DMACH_DESC_NONE           = 0,
    KIRA_DMACH_DESC_PORT           = 1, /* Single Mach port right transfer */
    KIRA_DMACH_DESC_OOL_DATA       = 2, /* Bounded out-of-line data region */
    KIRA_DMACH_DESC_OOL_PORT_ARRAY = 3  /* Blocked in hardened mode */
} kira_dmach_desc_type_t;

/* Broker hardening flags */
#define KIRA_DMACH_HARDEN_OOL_PORT_ARRAY (1u << 0)
#define KIRA_DMACH_HARDEN_STRICT_VOUCHER (1u << 1)
#define KIRA_DMACH_HARDEN_ALL            (KIRA_DMACH_HARDEN_OOL_PORT_ARRAY | \
                                          KIRA_DMACH_HARDEN_STRICT_VOUCHER)

typedef enum {
    KIRA_DMACH_OK                     = 0,
    KIRA_DMACH_ERR_INVALID            = -1,
    KIRA_DMACH_ERR_NOT_INIT           = -2,
    KIRA_DMACH_ERR_TABLE_FULL         = -3,
    KIRA_DMACH_ERR_PORT_DEAD          = -4,
    KIRA_DMACH_ERR_STALE_GEN          = -5,
    KIRA_DMACH_ERR_NO_RIGHTS          = -6,
    KIRA_DMACH_ERR_DOMAIN_MISMATCH    = -7,
    KIRA_DMACH_ERR_KOBJ_AUX_FORBIDDEN = -8,
    KIRA_DMACH_ERR_OOL_PORT_FORBIDDEN = -9,
    KIRA_DMACH_ERR_DESC_LIMIT         = -10,
    KIRA_DMACH_ERR_QUEUE_FULL         = -11,
    KIRA_DMACH_ERR_QUEUE_EMPTY        = -12,
    KIRA_DMACH_ERR_PAYLOAD_TOO_LARGE  = -13,
    KIRA_DMACH_ERR_VOUCHER_INVALID    = -14,
    KIRA_DMACH_ERR_SERVICE_EXISTS     = -15,
    KIRA_DMACH_ERR_SERVICE_NOT_FOUND  = -16,
    KIRA_DMACH_ERR_PERMISSION         = -17
} kira_dmach_err_t;

/* mach_msg2 complex descriptor */
typedef struct {
    uint32_t          type;      /* kira_dmach_desc_type_t */
    uint32_t          rights;    /* For KIRA_DMACH_DESC_PORT */
    kira_dmach_port_t port;      /* For KIRA_DMACH_DESC_PORT */
    uint32_t          ool_size;  /* For OOL_DATA / OOL_PORT_ARRAY */
    uint32_t          ool_count; /* Element count for OOL_PORT_ARRAY */
} kira_dmach_desc_t;

/* mach_msg2 message envelope */
typedef struct {
    uint32_t             msgh_id;
    uint32_t             sender_pid;
    kira_dmach_port_t    remote_port;
    kira_dmach_port_t    local_port;
    kira_dmach_voucher_t voucher;
    uint64_t             options;
    uint32_t             desc_count;
    uint32_t             payload_len;
    uint32_t             aux_size;
    uint32_t             reserved;
    kira_dmach_desc_t    descs[KIRA_DMACH_MAX_DESCS];
    uint8_t              payload[KIRA_DMACH_MAX_INLINE_DATA];
    uint8_t              aux_data[KIRA_DMACH_MAX_AUX_DATA];
} kira_dmach_msg2_t;

/* Kobject synchronous call handler */
typedef kira_dmach_err_t (*kira_dmach_kobj_handler_fn)(
    const kira_dmach_msg2_t *req,
    kira_dmach_msg2_t *reply,
    void *ctx);

/* Read-only voucher inspection snapshot */
typedef struct {
    uint32_t generation;
    uint32_t owner_pid;
    uint32_t owner_uid;
    int32_t  importance;
    uint32_t refcount;
    uint16_t attr_len;
    uint8_t  attr[KIRA_DMACH_VOUCHER_ATTR_MAX];
} kira_dmach_voucher_info_t;

/* Security and IPC telemetry counters */
typedef struct {
    uint64_t msgs_sent;
    uint64_t msgs_received;
    uint64_t kobj_calls_handled;
    uint64_t rejected_domain_mismatch;
    uint64_t rejected_kobj_aux;
    uint64_t rejected_ool_port_array;
    uint64_t rejected_desc_limit;
    uint64_t rejected_stale_gen;
} kira_dmach_stats_t;

/* Internal port table entry */
typedef struct {
    uint32_t                   generation;
    uint32_t                   owner_pid;
    uint32_t                   rights;
    uint32_t                   kind;
    int16_t                    head_idx;
    int16_t                    tail_idx;
    uint16_t                   queue_len;
    uint16_t                   queue_limit;
    uint8_t                    active;
    uint8_t                    send_once_burned;
    uint8_t                    pad[6];
    kira_dmach_kobj_handler_fn kobj_handler;
    void                      *kobj_ctx;
} kira_dmach_port_entry_t;

/* Internal voucher table entry */
typedef struct {
    uint32_t generation;
    uint32_t owner_pid;
    uint32_t owner_uid;
    int32_t  importance;
    uint32_t refcount;
    uint16_t attr_len;
    uint8_t  active;
    uint8_t  pad;
    uint8_t  attr[KIRA_DMACH_VOUCHER_ATTR_MAX];
} kira_dmach_voucher_entry_t;

/* Internal XPC bootstrap service registry entry */
typedef struct {
    kira_dmach_port_t port;
    uint32_t          owner_pid;
    uint32_t          required_uid;
    uint8_t           active;
    uint8_t           pad[7];
    char              name[KIRA_DMACH_SERVICE_NAME_MAX];
} kira_dmach_service_entry_t;

/* Internal shared message pool slot */
typedef struct {
    kira_dmach_msg2_t msg;
    int16_t           next_idx;
    uint8_t           in_use;
    uint8_t           pad[5];
} kira_dmach_msg_slot_t;

/* Caller-owned DarlingMach userspace IPC broker (0 B static .bss) */
typedef struct {
    uint32_t                   magic;
    uint32_t                   hardening_flags;
    uint32_t                   next_generation;
    uint32_t                   active_ports;
    uint32_t                   active_vouchers;
    uint32_t                   active_services;
    kira_dmach_stats_t         stats;
    kira_dmach_port_entry_t    ports[KIRA_DMACH_MAX_PORTS];
    kira_dmach_voucher_entry_t vouchers[KIRA_DMACH_MAX_VOUCHERS];
    kira_dmach_service_entry_t services[KIRA_DMACH_MAX_SERVICES];
    kira_dmach_msg_slot_t      msg_pool[KIRA_DMACH_MSG_POOL_SIZE];
} kira_dmach_broker_t;

_Static_assert(sizeof(kira_dmach_desc_t) == 24u,
               "kira_dmach_desc_t must be 24 bytes");
_Static_assert(sizeof(kira_dmach_broker_t) <= 32768u,
               "kira_dmach_broker_t must remain stack-safe (<= 32 KiB)");

/* Initialize caller-owned broker with specified hardening flags (e.g. KIRA_DMACH_HARDEN_ALL) */
kira_dmach_err_t kira_dmach_broker_init(
    kira_dmach_broker_t *broker,
    uint32_t hardening_flags);

/* Securely wipe broker state */
void kira_dmach_broker_wipe(kira_dmach_broker_t *broker);

/* Allocate a userspace queue port or XPC service port */
kira_dmach_err_t kira_dmach_port_alloc(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    kira_dmach_port_kind_t kind,
    uint32_t rights,
    uint16_t queue_limit,
    kira_dmach_port_t *out_port);

/* Allocate a kobject call port with an optional synchronous handler */
kira_dmach_err_t kira_dmach_port_alloc_kobject(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    uint32_t rights,
    kira_dmach_kobj_handler_fn handler,
    void *ctx,
    kira_dmach_port_t *out_port);

/* Destroy a port, drain its queued messages, and advance generation to block UAF/reuse */
kira_dmach_err_t kira_dmach_port_destroy(
    kira_dmach_broker_t *broker,
    kira_dmach_port_t port);

/* Validate that a port handle is live and matches its generation counter */
kira_dmach_err_t kira_dmach_port_validate(
    const kira_dmach_broker_t *broker,
    kira_dmach_port_t port,
    kira_dmach_port_kind_t *out_kind);

/* Create a generation-tagged Mach voucher */
kira_dmach_err_t kira_dmach_voucher_create(
    kira_dmach_broker_t *broker,
    uint32_t owner_pid,
    uint32_t owner_uid,
    int32_t importance,
    const uint8_t *attr,
    uint16_t attr_len,
    kira_dmach_voucher_t *out_voucher);

/* Increment voucher reference count */
kira_dmach_err_t kira_dmach_voucher_retain(
    kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher);

/* Decrement voucher reference count; destroys and advances generation at 0 */
kira_dmach_err_t kira_dmach_voucher_release(
    kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher);

/* Inspect a live voucher */
kira_dmach_err_t kira_dmach_voucher_inspect(
    const kira_dmach_broker_t *broker,
    kira_dmach_voucher_t voucher,
    kira_dmach_voucher_info_t *out_info);

/*
 * Hardened mach_msg2 send / kobject call entry point.
 * For KMACH64_SEND_KOBJECT_CALL, optional out_reply receives handler reply if non-NULL.
 */
kira_dmach_err_t kira_dmach_msg2_send(
    kira_dmach_broker_t *broker,
    const kira_dmach_msg2_t *msg,
    kira_dmach_msg2_t *out_reply);

/* Receive the next FIFO message from a userspace or service queue port */
kira_dmach_err_t kira_dmach_msg2_recv(
    kira_dmach_broker_t *broker,
    kira_dmach_port_t recv_port,
    kira_dmach_msg2_t *out_msg);

/* Register an XPC bootstrap service name bound to a live user/service port */
kira_dmach_err_t kira_dmach_xpc_register(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t owner_pid,
    kira_dmach_port_t service_port,
    uint32_t required_uid);

/* Look up an XPC bootstrap service port with UID ACL and live-port verification */
kira_dmach_err_t kira_dmach_xpc_lookup(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t caller_uid,
    kira_dmach_port_t *out_port);

/* Unregister an XPC bootstrap service (caller_pid must match owner_pid or be 0) */
kira_dmach_err_t kira_dmach_xpc_unregister(
    kira_dmach_broker_t *broker,
    const char *service_name,
    uint32_t caller_pid);

/* Copy current broker security and IPC statistics */
kira_dmach_err_t kira_dmach_get_stats(
    const kira_dmach_broker_t *broker,
    kira_dmach_stats_t *out_stats);

/* Built-in self-test: returns 0 on pass, negative step code on failure */
int kira_darling_mach_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DARLING_MACH_H */
