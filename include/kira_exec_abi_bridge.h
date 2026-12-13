#ifndef KIRA_EXEC_ABI_BRIDGE_H
#define KIRA_EXEC_ABI_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Unified 4-Ecosystem Guest Syscall & ABI Translation Dispatcher
 *
 * Translates guest syscalls from Linux x86_64, Win32/NT, Darwin/macOS, and
 * Android Binder/Bionic into canonical KiraOS operations, enforces a
 * default-deny capability bitmask and strict W^X memory protection at the
 * ABI boundary, and records every decision in a fixed-size audit ring
 * buffer with zero heap allocation.
 * ========================================================================= */

/* Default-deny capability bitmask */
#define KIRA_ABI_CAP_NONE  0U
#define KIRA_ABI_CAP_IO    (1U << 0)
#define KIRA_ABI_CAP_MEM   (1U << 1)
#define KIRA_ABI_CAP_NET   (1U << 2)
#define KIRA_ABI_CAP_PROC  (1U << 3)
#define KIRA_ABI_CAP_ALL   (KIRA_ABI_CAP_IO | KIRA_ABI_CAP_MEM | KIRA_ABI_CAP_NET | KIRA_ABI_CAP_PROC)

/* Canonical memory protection flags */
#define KIRA_ABI_PROT_NONE   0U
#define KIRA_ABI_PROT_READ   (1U << 0)
#define KIRA_ABI_PROT_WRITE  (1U << 1)
#define KIRA_ABI_PROT_EXEC   (1U << 2)

/* Fixed-size audit ring buffer capacity (power of two, no heap allocation) */
#define KIRA_ABI_AUDIT_CAPACITY 64U

/* --- Linux x86_64 syscall numbers --- */
#define KIRA_LINUX_SYS_READ        0ULL
#define KIRA_LINUX_SYS_WRITE       1ULL
#define KIRA_LINUX_SYS_MMAP        9ULL
#define KIRA_LINUX_SYS_MPROTECT    10ULL
#define KIRA_LINUX_SYS_EXIT_GROUP  231ULL

/* --- Win32/NT syscall numbers (x64 NT service table) --- */
#define KIRA_NT_SYS_WRITE_FILE             0x0008ULL
#define KIRA_NT_SYS_ALLOCATE_VIRTUAL_MEM   0x0018ULL
#define KIRA_NT_SYS_TERMINATE_PROCESS      0x002CULL
#define KIRA_NT_SYS_PROTECT_VIRTUAL_MEM    0x0050ULL

/* Win32/NT page protection constants */
#define KIRA_NT_PAGE_NOACCESS              0x01U
#define KIRA_NT_PAGE_READONLY              0x02U
#define KIRA_NT_PAGE_READWRITE             0x04U
#define KIRA_NT_PAGE_WRITECOPY             0x08U
#define KIRA_NT_PAGE_EXECUTE               0x10U
#define KIRA_NT_PAGE_EXECUTE_READ          0x20U
#define KIRA_NT_PAGE_EXECUTE_READWRITE     0x40U
#define KIRA_NT_PAGE_EXECUTE_WRITECOPY     0x80U

/* --- Darwin/macOS XNU BSD syscall numbers (class 0x2000000 | num) --- */
#define KIRA_DARWIN_SYS_EXIT       0x2000001ULL
#define KIRA_DARWIN_SYS_READ       0x2000003ULL
#define KIRA_DARWIN_SYS_WRITE      0x2000004ULL
#define KIRA_DARWIN_SYS_MMAP       0x20000C5ULL

/* --- Android Binder/Bionic syscall & ioctl numbers --- */
#define KIRA_ANDROID_SYS_IOCTL             29ULL
#define KIRA_ANDROID_SYS_WRITE             64ULL
#define KIRA_ANDROID_SYS_EXIT_GROUP        94ULL
#define KIRA_ANDROID_BINDER_WRITE_READ     0xC0306201ULL

/* Guest ABI ecosystem identifiers */
typedef enum {
    KIRA_ABI_ECOSYSTEM_NONE = 0,
    KIRA_ABI_LINUX_X86_64 = 1,
    KIRA_ABI_WIN32_NT = 2,
    KIRA_ABI_DARWIN_MACOS = 3,
    KIRA_ABI_ANDROID_BIONIC = 4
} kira_abi_ecosystem_t;

/* Canonical translated KiraOS operation */
typedef enum {
    KIRA_ABI_OP_UNKNOWN = 0,
    KIRA_ABI_OP_IO_READ = 1,
    KIRA_ABI_OP_IO_WRITE = 2,
    KIRA_ABI_OP_MEM_ALLOC = 3,
    KIRA_ABI_OP_MEM_PROTECT = 4,
    KIRA_ABI_OP_IPC_BINDER = 5,
    KIRA_ABI_OP_PROC_EXIT = 6
} kira_abi_op_t;

/* Dispatch decision & status codes */
typedef enum {
    KIRA_ABI_OK = 0,
    KIRA_ABI_ERR_INVALID = -1,
    KIRA_ABI_ERR_UNSUPPORTED = -2,
    KIRA_ABI_ERR_CAP_DENIED = -3,
    KIRA_ABI_ERR_WX_DENIED = -4,
    KIRA_ABI_ERR_HOST_FAILED = -5
} kira_abi_status_t;

/* Raw guest syscall invocation frame */
typedef struct {
    kira_abi_ecosystem_t ecosystem;
    uint64_t syscall_nr;
    uint64_t args[6];
    uint64_t timestamp_ns;
} kira_abi_guest_req_t;

/* Canonical translated syscall request */
typedef struct {
    kira_abi_ecosystem_t ecosystem;
    kira_abi_op_t op;
    uint64_t guest_syscall_nr;
    uint32_t required_cap;
    uint32_t prot_flags;      /* Canonical KIRA_ABI_PROT_* bits */
    uint64_t handle_or_fd;    /* File descriptor, NT handle, or binder fd */
    uint64_t address;         /* Buffer or base virtual address */
    uint64_t length;          /* Byte count or region size */
    uint64_t flags;           /* Mapping or allocation flags */
    uint64_t offset;          /* File offset or auxiliary parameter */
    int32_t  exit_code;       /* Process termination status */
    bool     wx_violation;    /* True if guest requested simultaneous W+X */
} kira_abi_translated_t;

/* Result of dispatching a guest syscall */
typedef struct {
    kira_abi_status_t status;
    kira_abi_op_t op;
    uint32_t required_cap;
    int64_t guest_return;
    bool allowed;
} kira_abi_dispatch_result_t;

/* Fixed-size audit ring buffer entry */
typedef struct {
    uint64_t seq;
    uint64_t timestamp_ns;
    uint64_t guest_syscall_nr;
    kira_abi_ecosystem_t ecosystem;
    kira_abi_op_t op;
    uint32_t required_cap;
    uint32_t active_caps;
    uint32_t prot_flags;
    kira_abi_status_t status;
    int64_t guest_return;
    bool allowed;
} kira_abi_audit_entry_t;

/* Optional host backend callback invoked only after policy checks pass */
typedef int64_t (*kira_abi_host_fn)(const kira_abi_translated_t *tx,
                                    void *ctx,
                                    kira_abi_status_t *out_status);

/* Dispatcher instance (zero heap allocation, stack-safe footprint) */
typedef struct {
    uint32_t capability_mask;
    bool strict_wx;
    bool guest_exited;
    int32_t guest_exit_code;
    uint64_t next_synth_addr;
    kira_abi_host_fn host_fn;
    void *host_ctx;

    /* Fixed-size ring buffer audit log */
    kira_abi_audit_entry_t audit_ring[KIRA_ABI_AUDIT_CAPACITY];
    uint32_t audit_head;           /* Next write slot [0 .. CAPACITY-1] */
    uint32_t audit_count;          /* Valid entries currently stored [0 .. CAPACITY] */
    uint64_t audit_total_written;  /* Monotonic count of all recorded events */
    uint64_t allowed_count;
    uint64_t denied_count;
    uint64_t wx_denied_count;
} kira_abi_bridge_t;

/**
 * Initialize a guest ABI translation & dispatch bridge.
 *
 * Enforces default-deny: only capabilities explicitly present in
 * `capability_mask` (masked to KIRA_ABI_CAP_ALL) are permitted.
 * W^X enforcement is enabled unconditionally on init.
 */
kira_abi_status_t kira_abi_bridge_init(kira_abi_bridge_t *bridge,
                                       uint32_t capability_mask,
                                       kira_abi_host_fn host_fn,
                                       void *host_ctx);

/**
 * Translate a raw guest syscall request into a canonical KiraOS operation.
 *
 * Does not mutate bridge state or write to the audit log.
 * Detects W+X protection requests and marks `out->wx_violation = true`.
 */
kira_abi_status_t kira_abi_translate(const kira_abi_guest_req_t *req,
                                     kira_abi_translated_t *out);

/**
 * Translate, validate capability & W^X policy, execute, and audit a guest syscall.
 *
 * Every call with a non-NULL bridge and req is recorded in the fixed-size
 * audit ring buffer regardless of whether it is allowed or denied.
 */
kira_abi_status_t kira_abi_dispatch(kira_abi_bridge_t *bridge,
                                    const kira_abi_guest_req_t *req,
                                    kira_abi_dispatch_result_t *out_result);

/**
 * Retrieve an entry from the audit ring buffer by logical age index
 * (0 = oldest retained entry, audit_count - 1 = most recent entry).
 */
kira_abi_status_t kira_abi_audit_get(const kira_abi_bridge_t *bridge,
                                     uint32_t index,
                                     kira_abi_audit_entry_t *out_entry);

/**
 * Return the human-readable name of an ABI ecosystem or canonical operation.
 */
const char *kira_abi_ecosystem_name(kira_abi_ecosystem_t ecosystem);
const char *kira_abi_op_name(kira_abi_op_t op);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EXEC_ABI_BRIDGE_H */
