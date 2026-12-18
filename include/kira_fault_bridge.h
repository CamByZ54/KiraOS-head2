#ifndef KIRA_FAULT_BRIDGE_H
#define KIRA_FAULT_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_abins.h"
#include "kira_hugepage.h"

#if defined(__cplusplus)
#include <atomic>
typedef std::atomic<uint64_t> kira_fb_atomic_u64_t;
#else
#include <stdatomic.h>
typedef _Atomic uint64_t kira_fb_atomic_u64_t;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-FaultBridge: Cross-OS deterministic fault translation and unwind
 * verification bridge for KiraOS.
 * - Unifies Mach-O compact unwind, Windows PE .pdata, ELF .eh_frame, and JIT FDE
 * - Lock-free 64-bit seqlock arena (inline 64-entry arena + caller-owned external
 *   kira_fb_arena_view_t with no 64-entry or 4 MiB limit)
 * - Translates POSIX signals (including continuable SYSCALL_USER_DISPATCH SIGSYS)
 *   to Darwin Mach exceptions and Windows NTSTATUS
 * - Deterministic unwind verifier, KiDispatchException-style user dispatch probe,
 *   and 0-float INT8 unwind anomaly scorer
 * Pure ISO C11, 0 B static .bss, zero heap allocations, zero libm.
 */

#define KIRA_FB_MAX_UNWIND_ENTRIES 64u
#define KIRA_FB_SEQLOCK_MAX_RETRIES 64u
#define KIRA_FB_PC_HISTORY_LEN     8u
#define KIRA_FB_MAX_UNWIND_DEPTH   256u
#define KIRA_FB_MAX_NESTED_FAULTS  4u
#define KIRA_FB_SEHOP_SENTINEL     0xFFFFFFFFFFFFFFFFULL

/* Portable POSIX signal numbers (ISO C11 safe without _POSIX_C_SOURCE) */
#define KIRA_FB_SIG_ILL            4
#define KIRA_FB_SIG_TRAP           5
#define KIRA_FB_SIG_ABRT           6
#define KIRA_FB_SIG_BUS            7
#define KIRA_FB_SIG_FPE            8
#define KIRA_FB_SIG_SEGV           11
#define KIRA_FB_SIG_SYS            31

/* Portable POSIX si_code sub-selectors */
#define KIRA_FB_SI_CODE_GENERIC    0
#define KIRA_FB_FPE_INTDIV         1
#define KIRA_FB_FPE_FLTDIV         3
#define KIRA_FB_FPE_FLTINV         7
#define KIRA_FB_BUS_ADRALN         1
#define KIRA_FB_BUS_ADRERR         2
#define KIRA_FB_SYS_USER_DISPATCH  2

/* Darwin/XNU Mach exception types (strictly kira_fb_ prefixed) */
#define KIRA_FB_MACH_EXC_NONE            0u
#define KIRA_FB_MACH_EXC_BAD_ACCESS      1u
#define KIRA_FB_MACH_EXC_BAD_INSTRUCTION 2u
#define KIRA_FB_MACH_EXC_ARITHMETIC      3u
#define KIRA_FB_MACH_EXC_SOFTWARE        5u
#define KIRA_FB_MACH_EXC_BREAKPOINT      6u

/* Darwin/XNU Mach subcodes */
#define KIRA_FB_MACH_CODE_NONE               0u
#define KIRA_FB_MACH_KERN_INVALID_ADDRESS    1u
#define KIRA_FB_MACH_KERN_PROTECTION_FAILURE 2u
#define KIRA_FB_MACH_CODE_SYSCALL_DISPATCH   2u

/* Windows NTSTATUS exception codes */
#define KIRA_FB_NTSTATUS_ACCESS_VIOLATION       0xC0000005u
#define KIRA_FB_NTSTATUS_IN_PAGE_ERROR          0xC0000006u
#define KIRA_FB_NTSTATUS_ILLEGAL_INSTRUCTION    0xC000001Du
#define KIRA_FB_NTSTATUS_NONCONTINUABLE         0xC0000025u
#define KIRA_FB_NTSTATUS_FLOAT_INVALID_OP       0xC0000090u
#define KIRA_FB_NTSTATUS_INTEGER_DIVIDE_BY_ZERO 0xC0000094u
#define KIRA_FB_NTSTATUS_DATATYPE_MISALIGNMENT  0x80000002u
#define KIRA_FB_NTSTATUS_BREAKPOINT             0x80000003u
#define KIRA_FB_NTSTATUS_SYSCALL_DISPATCH       0x4000001Eu

/* Unwind entry capability / enforcement flags */
#define KIRA_FB_ENTRY_FLAG_NONE    0u
#define KIRA_FB_ENTRY_FLAG_SEHOP   (1u << 0)
#define KIRA_FB_ENTRY_FLAG_CET_SS  (1u << 1)
#define KIRA_FB_ENTRY_FLAG_JIT     (1u << 2)

/* Fault record flags */
#define KIRA_FB_FAULT_FLAG_NONE        0u
#define KIRA_FB_FAULT_FLAG_MEMORY      (1u << 0)
#define KIRA_FB_FAULT_FLAG_INSTRUCTION (1u << 1)
#define KIRA_FB_FAULT_FLAG_ARITHMETIC  (1u << 2)
#define KIRA_FB_FAULT_FLAG_FATAL       (1u << 3)
#define KIRA_FB_FAULT_FLAG_SYSCALL     (1u << 4)
#define KIRA_FB_FAULT_FLAG_CONTINUABLE (1u << 5)

/* Unwind verifier context flags */
#define KIRA_FB_CTX_FLAG_NONE         0u
#define KIRA_FB_CTX_FLAG_SEHOP        (1u << 0)
#define KIRA_FB_CTX_FLAG_SHADOW_STACK (1u << 1)

/* Unwind step input flags */
#define KIRA_FB_STEP_FLAG_NONE         0u
#define KIRA_FB_STEP_FLAG_END_OF_CHAIN (1u << 0)

typedef enum {
    KIRA_FB_OK               = 0,
    KIRA_FB_ERR_INVALID      = -1,
    KIRA_FB_ERR_FULL         = -2,
    KIRA_FB_ERR_NOT_FOUND    = -3,
    KIRA_FB_ERR_OVERLAP      = -4,
    KIRA_FB_ERR_SEALED       = -5,
    KIRA_FB_ERR_CONTENDED    = -6,
    KIRA_FB_ERR_UNSUPPORTED  = -7,
    KIRA_FB_ERR_STACK_BOUNDS = -8,
    KIRA_FB_ERR_CYCLE        = -9,
    KIRA_FB_ERR_DEPTH_LIMIT  = -10,
    KIRA_FB_ERR_NESTED_LIMIT = -11,
    KIRA_FB_ERR_SEHOP        = -12,
    KIRA_FB_ERR_SHADOW_STACK = -13,
    KIRA_FB_ERR_MSG_TOO_LONG = -14,
    KIRA_FB_ERR_COOKIE       = -15,
    KIRA_FB_ERR_IMPERSONATE  = -16,
    KIRA_FB_ERR_NS_DENIED    = -17,
    KIRA_FB_ERR_GUARD        = -18
} kira_fb_err_t;

typedef enum {
    KIRA_FB_UNWIND_NONE          = 0,
    KIRA_FB_UNWIND_MACHO_COMPACT = 1,
    KIRA_FB_UNWIND_PE_PDATA      = 2,
    KIRA_FB_UNWIND_ELF_EHFRAME   = 3,
    KIRA_FB_UNWIND_JIT_FDE       = 4
} kira_fb_unwind_kind_t;

typedef struct {
    uint64_t              text_start;
    uint64_t              text_end;
    uint64_t              unwind_table;
    uint32_t              unwind_size;
    uint32_t              image_id;
    kira_fb_unwind_kind_t kind;
    uint32_t              flags;
} kira_fb_unwind_entry_t;

typedef struct {
    kira_fb_atomic_u64_t   seqlock;
    uint32_t               count;
    uint32_t               sealed;
    kira_fb_unwind_entry_t entries[KIRA_FB_MAX_UNWIND_ENTRIES];
} kira_fb_arena_t;

/* Caller-owned external unwind table view (no 64-entry or 4 MiB cap) */
typedef struct {
    kira_fb_atomic_u64_t    seqlock;
    uint32_t                count;
    uint32_t                capacity;
    uint32_t                sealed;
    uint32_t                reserved;
    kira_fb_unwind_entry_t *entries;
} kira_fb_arena_view_t;

typedef struct {
    int32_t  posix_sig;
    int32_t  posix_code;
    uint32_t mach_exc_type;
    uint32_t mach_exc_code;
    uint32_t ntstatus;
    uint32_t fault_flags;
    uint64_t fault_pc;
    uint64_t fault_addr;
} kira_fb_record_t;

/* SYSCALL_USER_DISPATCH exclusion region bounds [excl_start, excl_end) */
typedef struct {
    uint64_t excl_start;
    uint64_t excl_end;
    uint64_t selector_addr;
    uint8_t  selector_val;
    uint8_t  reserved[7];
} kira_fb_sud_bounds_t;

typedef struct {
    uint64_t                    stack_low_limit;
    uint64_t                    stack_high_limit;
    uint64_t                    user_sp;
    uint64_t                    fault_pc;
    uint64_t                    handler_pc;
    uint32_t                    frame_size;
    uint32_t                    sp_align;
    const kira_fb_record_t     *fault_rec;
    const kira_fb_sud_bounds_t *sud_bounds;
} kira_fb_user_dispatch_req_t;

typedef struct {
    uint64_t prepared_sp;
    uint64_t frame_addr;
    uint64_t handler_pc;
    uint32_t aligned_frame_size;
    uint32_t continuable;
    uint32_t pc_in_sud_exclusion;
    uint32_t reserved;
} kira_fb_user_dispatch_plan_t;

typedef struct {
    uint64_t stack_low_limit;
    uint64_t stack_high_limit;
    uint64_t ssp_low_limit;
    uint64_t ssp_high_limit;
    uint64_t sehop_sentinel_addr;
    uint64_t current_pc;
    uint64_t current_sp;
    uint64_t current_ssp;
    uint64_t pc_history[KIRA_FB_PC_HISTORY_LEN];
    uint32_t pc_history_count;
    uint32_t pc_history_head;
    uint32_t depth;
    uint32_t nested_faults;
    uint32_t flags;
    uint32_t sehop_verified;
} kira_fb_unwind_ctx_t;

typedef struct {
    uint64_t next_pc;
    uint64_t next_sp;
    uint64_t next_ssp;
    uint64_t shadow_return_pc;
    uint64_t seh_next_record;
    uint32_t step_flags;
} kira_fb_step_in_t;

/* Caller-owned inline unwind metadata arena API */
kira_fb_err_t kira_fb_arena_init(kira_fb_arena_t *arena);

kira_fb_err_t kira_fb_arena_register(kira_fb_arena_t *arena,
                                     const kira_fb_unwind_entry_t *entry);

kira_fb_err_t kira_fb_arena_seal(kira_fb_arena_t *arena);

kira_fb_err_t kira_fb_arena_lookup(const kira_fb_arena_t *arena,
                                   uint64_t pc,
                                   kira_fb_unwind_entry_t *out_entry);

/* Caller-owned external unwind table view API (unbounded capacity) */
kira_fb_err_t kira_fb_arena_view_init(kira_fb_arena_view_t *view,
                                          kira_fb_unwind_entry_t *entries,
                                          uint32_t capacity);

kira_fb_err_t kira_fb_arena_view_register(kira_fb_arena_view_t *view,
                                          const kira_fb_unwind_entry_t *entry);

kira_fb_err_t kira_fb_arena_view_seal(kira_fb_arena_view_t *view);

kira_fb_err_t kira_fb_arena_view_lookup(const kira_fb_arena_view_t *view,
                                        uint64_t pc,
                                        kira_fb_unwind_entry_t *out_entry);

/* Cross-OS POSIX signal -> Darwin Mach + Windows NTSTATUS mapper */
kira_fb_err_t kira_fb_map_posix_signal(int posix_sig,
                                       int posix_code,
                                       uint64_t fault_pc,
                                       uint64_t fault_addr,
                                       kira_fb_record_t *out_rec);

/* SYSCALL_USER_DISPATCH exclusion bounds helper and KiDispatchException user-stack/alignment probe */
bool kira_fb_sud_pc_excluded(const kira_fb_sud_bounds_t *sud, uint64_t pc);

kira_fb_err_t kira_fb_prepare_user_dispatch(const kira_fb_user_dispatch_req_t *req,
                                            kira_fb_user_dispatch_plan_t *out_plan);

/* Deterministic unwind verifier API */
kira_fb_err_t kira_fb_unwind_ctx_init(kira_fb_unwind_ctx_t *ctx,
                                      uint64_t stack_low_limit,
                                      uint64_t stack_high_limit,
                                      uint64_t initial_pc,
                                      uint64_t initial_sp,
                                      uint32_t nested_faults,
                                      uint32_t flags);

kira_fb_err_t kira_fb_unwind_ctx_set_shadow_stack(kira_fb_unwind_ctx_t *ctx,
                                                  uint64_t ssp_low_limit,
                                                  uint64_t ssp_high_limit,
                                                  uint64_t initial_ssp);

kira_fb_err_t kira_fb_unwind_ctx_set_sehop(kira_fb_unwind_ctx_t *ctx,
                                           uint64_t sentinel_addr);

kira_fb_err_t kira_fb_step_unwind(const kira_fb_arena_t *arena,
                                  kira_fb_unwind_ctx_t *ctx,
                                  const kira_fb_step_in_t *step,
                                  kira_fb_unwind_entry_t *out_entry);

kira_fb_err_t kira_fb_step_unwind_view(const kira_fb_arena_view_t *view,
                                       kira_fb_unwind_ctx_t *ctx,
                                       const kira_fb_step_in_t *step,
                                       kira_fb_unwind_entry_t *out_entry);

/* 0-float INT8 unwind anomaly scorer returning [0, 127] (fail-closed 127 on invalid args) */
int8_t kira_fb_score_unwind_anomaly_i8(const kira_fb_unwind_ctx_t *ctx,
                                       const kira_fb_step_in_t *step);

/* --------------------------------------------------------------------------
 * Kira-PortBridge: Guarded LPC/ALPC IPC & Uncapped 2 MiB+ Section View
 * -------------------------------------------------------------------------- */

#define KIRA_PB_MAGIC              0x4B504231u /* "KPB1" */
#define KIRA_PB_PROOF_MAGIC        0x4B505031u /* "KPP1" */
#define KIRA_PB_MAX_MSG_BYTES      512u        /* 64-bit NT LPC/ALPC message cap */
#define KIRA_PB_GUARD_THRESHOLD_I8 64          /* INT8 guard score must be < 64 */

#define KIRA_PB_MSG_REQUEST        1u
#define KIRA_PB_MSG_REPLY          2u

#define KIRA_PB_MSG_FLAG_NONE         0u
#define KIRA_PB_MSG_FLAG_SECTION_VIEW (1u << 0)
#define KIRA_PB_MSG_FLAG_KERNELMODE   (1u << 1)
#define KIRA_PB_MSG_FLAG_ALL          (KIRA_PB_MSG_FLAG_SECTION_VIEW | KIRA_PB_MSG_FLAG_KERNELMODE)

/* 64 B guarded IPC message header */
typedef struct {
    uint64_t msg_id;
    uint64_t client_tid;
    uint64_t server_tid;
    uint64_t guard_cookie;
    uint64_t section_offset;
    uint64_t section_len;
    uint32_t caller_ns;
    uint32_t target_ns;
    uint16_t msg_type;
    uint16_t flags;
    uint32_t total_len;
} kira_pb_msg_hdr_t;

/* 48 B chained PortBridge proof record */
typedef struct {
    uint64_t seq;
    uint64_t msg_id;
    uint64_t client_tid;
    uint64_t prev_hash;
    uint64_t rec_hash;
    uint32_t magic;
    uint16_t msg_type;
    int8_t   guard_score;
    uint8_t  verdict;
} kira_pb_proof_rec_t;

/* Caller-owned guarded IPC port descriptor (< 4 KiB) */
typedef struct {
    uint32_t magic;
    uint32_t state;
    uint32_t caller_ns;
    uint32_t target_ns;
    uint64_t section_base;
    uint64_t section_size;
    uint64_t active_reply_client_tid;
    uint64_t active_reply_msg_id;
    uint64_t proof_seq;
    uint64_t last_proof_hash;
    uint8_t  sip_key[16];
    uint8_t  connected;
    uint8_t  reply_pending;
    uint8_t  reserved[6];
} kira_pb_port_t;

#if !defined(__cplusplus)
_Static_assert(sizeof(kira_pb_msg_hdr_t) == 64u, "kira_pb_msg_hdr_t must be exactly 64 B");
_Static_assert(sizeof(kira_pb_proof_rec_t) == 48u, "kira_pb_proof_rec_t must be exactly 48 B");
_Static_assert(sizeof(kira_pb_port_t) < 4096u, "kira_pb_port_t must be < 4 KiB");
#endif

/* Bind a PortBridge descriptor to a validated >= 2 MiB HugePage section (no 4 MiB cap) */
kira_fb_err_t kira_pb_port_bind_huge_section(kira_pb_port_t *port,
                                             const kira_huge_buf_t *buf,
                                             uint32_t caller_ns,
                                             uint32_t target_ns,
                                             const uint8_t key[16]);

/* Compute SipHash-2-4 guard_cookie for a PortBridge message header */
uint64_t kira_pb_compute_cookie(const kira_pb_port_t *port,
                                const kira_pb_msg_hdr_t *msg);

/* 0-float INT8 PortBridge guard scorer returning [0, 127] (fail-closed 127) */
int8_t kira_pb_score_port_guard_i8(const kira_pb_port_t *port,
                                   const kira_abins_ctx_t *abins,
                                   const kira_pb_msg_hdr_t *msg,
                                   int8_t load_q7);

/* Enforce 512 B cap, 1-hop abins policy, SipHash cookie, impersonation lock, INT8 guard, and 48 B proof */
kira_fb_err_t kira_pb_send_and_verify_impersonation(kira_pb_port_t *port,
                                                    const kira_abins_ctx_t *abins,
                                                    const kira_pb_msg_hdr_t *msg,
                                                    int8_t load_q7,
                                                    kira_pb_proof_rec_t *out_proof);

/* Self-test suite: returns 0 on PASS, negative error code on FAIL */
int kira_fb_selftest(void);

/* Dedicated Layer-3 self-test: returns 0 on PASS, negative error code on FAIL */
int kira_fb_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_FAULT_BRIDGE_H */
