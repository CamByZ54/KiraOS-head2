#ifndef KIRA_DARWIN_ABI_H
#define KIRA_DARWIN_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

/*
 * KiraOS Clean-Room Darwin ABI & Mach-O Validation Module
 * Pure C11, zero external libraries beyond libc, 0 B BSS.
 *
 * Provides:
 *   1. Static const 36-entry Darwin BSD/Mach syscall LUT -> Linux x86_64 numbers.
 *   2. Linux Syscall User Dispatch (SUD) selector descriptor & trap evaluator.
 *   3. Bounds-checked Mach-O LC_RPATH and LC_DYLD_CHAINED_FIXUPS validators.
 *   4. 2 MiB MADV_HUGEPAGE translation arena, 0-float INT8 trap anomaly guard,
 *      and 48 B FNV-1a chained KDP1 proof ledger.
 *   5. Built-in self-test (`kira_darwin_abi_selftest`).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_DARWIN_OK                    0
#define KIRA_DARWIN_ERR_ARGS             -1
#define KIRA_DARWIN_ERR_UNKNOWN_SYSCALL  -2
#define KIRA_DARWIN_ERR_BOUNDS           -3
#define KIRA_DARWIN_ERR_OVERFLOW         -4
#define KIRA_DARWIN_ERR_INVALID_CMD      -5
#define KIRA_DARWIN_ERR_BAD_RPATH        -6
#define KIRA_DARWIN_ERR_BAD_FIXUPS       -7
#define KIRA_DARWIN_ERR_INVALID_SUD      -8

/* Darwin syscall class encodings (bits 24..31) */
#define KIRA_DARWIN_CLASS_MASK           0xFF000000U
#define KIRA_DARWIN_NR_MASK              0x00FFFFFFU
#define KIRA_DARWIN_CLASS_MACH           0x01000000U
#define KIRA_DARWIN_CLASS_BSD            0x02000000U
#define KIRA_DARWIN_CLASS_MDEP           0x03000000U

/* Syscall translation flags */
#define KIRA_DARWIN_SC_DIRECT            0x0000U /* Direct 1:1 Linux syscall */
#define KIRA_DARWIN_SC_FLAGS_SHIM        0x0001U /* Requires flag bitmask translation */
#define KIRA_DARWIN_SC_STRUCT_SHIM       0x0002U /* Requires struct layout translation */
#define KIRA_DARWIN_SC_RET_PAIR          0x0004U /* Returns value pair in registers */
#define KIRA_DARWIN_SC_EMULATED          0x0008U /* Emulated via Linux equivalent/shim */
#define KIRA_DARWIN_SC_MACH              0x0010U /* Mach trap (class 0x01000000) */

/* Fixed LUT size */
#define KIRA_DARWIN_SYSCALL_LUT_COUNT    36U

/* Static LUT entry mapping a Darwin BSD/Mach syscall to Linux x86_64 */
typedef struct {
    uint32_t    darwin_nr;  /* Class-qualified Darwin syscall number */
    int32_t     linux_nr;   /* Linux x86_64 syscall number */
    uint16_t    flags;      /* KIRA_DARWIN_SC_* bitmask */
    uint16_t    arg_count;  /* Expected argument count (0..6) */
    const char *name;       /* Canonical syscall name */
} kira_darwin_syscall_map_t;

/* Linux Syscall User Dispatch (PR_SET_SYSCALL_USER_DISPATCH) constants */
#define KIRA_SUD_PR_SET_SYSCALL_USER_DISPATCH 59U
#define KIRA_SUD_MODE_OFF                     0U
#define KIRA_SUD_MODE_ON                      1U
#define KIRA_SUD_FILTER_ALLOW                 0U
#define KIRA_SUD_FILTER_BLOCK                 1U

/* Linux Syscall User Dispatch (SUD) selector descriptor */
typedef struct {
    uintptr_t         excl_start;   /* Start of native Linux exclusion window */
    size_t            excl_len;     /* Byte length of exclusion window */
    volatile uint8_t *selector;     /* Pointer to 1-byte ALLOW/BLOCK selector */
    uint8_t           mode;         /* KIRA_SUD_MODE_OFF or KIRA_SUD_MODE_ON */
    uint8_t           reserved[7];
} kira_sud_region_t;

/* Mach-O load command identifiers */
#define KIRA_DARWIN_LC_RPATH                 0x8000001CU
#define KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS   0x80000034U

/* Structural bounds for Mach-O load command validation */
#define KIRA_DARWIN_RPATH_MIN_CMDSIZE        12U
#define KIRA_DARWIN_RPATH_MAX_CMDSIZE        4096U
#define KIRA_DARWIN_RPATH_MAX_LEN            256U
#define KIRA_DARWIN_LINKEDIT_CMDSIZE         16U
#define KIRA_DARWIN_FIXUPS_HDR_SIZE          28U
#define KIRA_DARWIN_FIXUPS_MAX_SEGMENTS      64U

/* Validated LC_RPATH result */
typedef struct {
    uint32_t cmdsize;
    uint32_t path_offset;
    uint32_t path_len;
    bool     is_relative_token; /* Starts with @loader_path, @executable_path, or @rpath */
    char     path[KIRA_DARWIN_RPATH_MAX_LEN];
} kira_darwin_rpath_info_t;

/* Validated LC_DYLD_CHAINED_FIXUPS header summary */
typedef struct {
    uint32_t dataoff;
    uint32_t datasize;
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
    uint32_t seg_count;
} kira_darwin_fixups_info_t;

/*
 * Contract: kira_darwin_syscall_lut_count
 *   requires:   none.
 *   ensures:    returns KIRA_DARWIN_SYSCALL_LUT_COUNT (36).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
size_t kira_darwin_syscall_lut_count(void);

/*
 * Contract: kira_darwin_syscall_lut_at
 *   requires:   index < KIRA_DARWIN_SYSCALL_LUT_COUNT (returns NULL if out of range).
 *   ensures:    returns pointer to static const syscall LUT entry or NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
const kira_darwin_syscall_map_t *kira_darwin_syscall_lut_at(size_t index);

/*
 * Contract: kira_darwin_syscall_lookup
 *   requires:   none.
 *   ensures:    returns matching static const LUT entry for darwin_nr or NULL.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    none (pure)
 */
const kira_darwin_syscall_map_t *kira_darwin_syscall_lookup(uint32_t darwin_nr);

/*
 * Contract: kira_darwin_syscall_translate
 *   requires:   out_linux_nr != NULL (or NULL if only probing), out_flags != NULL (optional).
 *   ensures:    translates darwin_nr via static LUT or returns KIRA_DARWIN_ERR_UNKNOWN_SYSCALL.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    writes *out_linux_nr and *out_flags when non-NULL.
 */
int kira_darwin_syscall_translate(uint32_t darwin_nr,
                                  int32_t *out_linux_nr,
                                  uint16_t *out_flags);

/*
 * Contract: kira_sud_region_init
 *   requires:   reg != NULL, selector != NULL, excl_start + excl_len does not overflow.
 *   ensures:    initializes *reg in KIRA_SUD_MODE_ON with *selector = KIRA_SUD_FILTER_ALLOW.
 *   terminates: O(1)
 *   effects:    writes *reg and *selector.
 */
int kira_sud_region_init(kira_sud_region_t *reg,
                         uintptr_t excl_start,
                         size_t excl_len,
                         volatile uint8_t *selector);

/*
 * Contract: kira_sud_region_validate
 *   requires:   reg != NULL.
 *   ensures:    returns KIRA_DARWIN_OK iff mode, selector, and exclusion window are valid without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
int kira_sud_region_validate(const kira_sud_region_t *reg);

/*
 * Contract: kira_sud_set_selector
 *   requires:   reg != NULL, filter_state is KIRA_SUD_FILTER_ALLOW or KIRA_SUD_FILTER_BLOCK.
 *   ensures:    updates *reg->selector atomically after validating reg.
 *   terminates: O(1)
 *   effects:    writes *reg->selector.
 */
int kira_sud_set_selector(kira_sud_region_t *reg, uint8_t filter_state);

/*
 * Contract: kira_sud_should_trap
 *   requires:   reg != NULL (returns false on invalid reg).
 *   ensures:    returns true iff SUD is ON, selector == BLOCK, and rip is outside exclusion window.
 *   terminates: O(1)
 *   effects:    reads volatile *reg->selector.
 */
bool kira_sud_should_trap(const kira_sud_region_t *reg, uintptr_t rip);

/*
 * Contract: kira_darwin_validate_lc_rpath
 *   requires:   cmd_buf != NULL, out_info != NULL.
 *   ensures:    validates LC_RPATH cmdsize, path_offset, NUL termination, no traversal ('..'),
 *               and valid @loader_path/@executable_path/@rpath or absolute '/' prefix.
 *   terminates: O(cmdsize) bounded by KIRA_DARWIN_RPATH_MAX_CMDSIZE.
 *   effects:    writes *out_info.
 */
int kira_darwin_validate_lc_rpath(const uint8_t *cmd_buf,
                                  size_t cmd_buf_len,
                                  kira_darwin_rpath_info_t *out_info);

/*
 * Contract: kira_darwin_validate_chained_fixups
 *   requires:   cmd_buf != NULL, image_buf != NULL, out_info != NULL.
 *   ensures:    validates LC_DYLD_CHAINED_FIXUPS command, dyld_chained_fixups_header,
 *               non-overlapping imports/starts tables, and segment starts offsets.
 *   terminates: O(seg_count) bounded by KIRA_DARWIN_FIXUPS_MAX_SEGMENTS.
 *   effects:    writes *out_info.
 */
int kira_darwin_validate_chained_fixups(const uint8_t *cmd_buf,
                                        size_t cmd_buf_len,
                                        const uint8_t *image_buf,
                                        size_t image_len,
                                        kira_darwin_fixups_info_t *out_info);

/* Layer-3 Darwin SUD translation arena, INT8 anomaly guard, and 48 B KDP1 proof ledger */
#define KIRA_DARWIN_PROOF_MAGIC              0x4B445031U /* "KDP1" */
#define KIRA_DARWIN_PROOF_VERSION            1U

#define KIRA_DARWIN_ANOMALY_AUDIT_THRESHOLD  40
#define KIRA_DARWIN_ANOMALY_DENY_THRESHOLD   70

#define KIRA_DARWIN_ANOMALY_FLAG_BAD_SUD     0x01U
#define KIRA_DARWIN_ANOMALY_FLAG_UNKNOWN_SC  0x02U
#define KIRA_DARWIN_ANOMALY_FLAG_BAD_RPATH   0x04U
#define KIRA_DARWIN_ANOMALY_FLAG_BAD_FIXUPS  0x08U
#define KIRA_DARWIN_ANOMALY_FLAG_MACH_BURST  0x10U

typedef enum {
    KIRA_DARWIN_VERDICT_ALLOW = 0,
    KIRA_DARWIN_VERDICT_AUDIT = 1,
    KIRA_DARWIN_VERDICT_DENY  = 2
} kira_darwin_verdict_action_t;

typedef struct {
    int8_t  score_i8; /* 0-float INT8 score in [0..100] */
    uint8_t action;   /* KIRA_DARWIN_VERDICT_{ALLOW,AUDIT,DENY} */
    uint8_t flags;    /* KIRA_DARWIN_ANOMALY_FLAG_* bitmask */
    uint8_t reserved;
} kira_darwin_anomaly_verdict_t;

typedef struct {
    uint32_t magic;              /* KIRA_DARWIN_PROOF_MAGIC ("KDP1") */
    uint16_t version;            /* KIRA_DARWIN_PROOF_VERSION */
    uint8_t  sud_active;         /* 1 iff SUD active, 0 otherwise */
    uint8_t  verdict_action;     /* KIRA_DARWIN_VERDICT_{ALLOW,AUDIT,DENY} */
    int8_t   anomaly_score_i8;   /* 0-float INT8 score in [0..100] */
    uint8_t  hugepage_active;    /* 1 iff 2 MiB MADV_HUGEPAGE advisory succeeded */
    uint16_t reserved;           /* Must be 0 */
    uint32_t seq;                /* Monotonic sequence number */
    uint32_t darwin_nr;          /* Class-qualified Darwin syscall number */
    int32_t  linux_nr;           /* Translated Linux x86_64 syscall number (or -1) */
    uint64_t state_digest;       /* Caller-provided state digest */
    uint64_t prev_chain_digest;  /* Previous record's proof_chain_digest */
    uint64_t proof_chain_digest; /* FNV-1a digest over preceding 40 bytes */
} kira_darwin_proof_rec_t;

_Static_assert(sizeof(kira_darwin_proof_rec_t) == 48U,
               "kira_darwin_proof_rec_t must be exactly 48 bytes");

typedef struct {
    kira_huge_buf_t buf;             /* 2 MiB MADV_HUGEPAGE-backed translation/proof arena */
    size_t          requested_bytes; /* Caller-requested byte size (>= KIRA_HUGEPAGE_SIZE) */
    size_t          capacity_bytes;  /* Actual aligned capacity in bytes */
    size_t          record_capacity; /* Max 48-byte proof records in ring */
    uint32_t        op_count;        /* Monotonic emitted proof count */
    uint64_t        chain_head;      /* Latest proof_chain_digest */
    bool            initialized;     /* True iff arena is active */
} kira_darwin_l3_arena_t;

/*
 * Contract: kira_darwin_l3_arena_init
 *   requires:   ctx != NULL, bytes >= KIRA_HUGEPAGE_SIZE (no 4 MiB cap).
 *   ensures:    allocates a 2 MiB-aligned MADV_HUGEPAGE arena into *ctx and resets chain state.
 *   terminates: O(1)
 *   effects:    maps anonymous memory into ctx->buf and initializes *ctx.
 */
int kira_darwin_l3_arena_init(kira_darwin_l3_arena_t *ctx, size_t bytes);

/*
 * Contract: kira_darwin_l3_arena_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases arena backing memory and zeroes *ctx.
 *   terminates: O(1)
 *   effects:    unmaps/frees ctx->buf and zeroes *ctx.
 */
void kira_darwin_l3_arena_free(kira_darwin_l3_arena_t *ctx);

/*
 * Contract: kira_darwin_trap_anomaly_i8
 *   requires:   out != NULL.
 *   ensures:    computes 0-float INT8 score in [0..100] and verdict (<40 ALLOW, 40..69 AUDIT, >=70 DENY);
 *               fails closed to score 100 (DENY) when reg is NULL or invalid.
 *   terminates: O(KIRA_DARWIN_SYSCALL_LUT_COUNT)
 *   effects:    writes *out.
 */
int kira_darwin_trap_anomaly_i8(const kira_sud_region_t *reg,
                                uint32_t darwin_nr,
                                uint32_t unknown_streak,
                                bool rpath_bad,
                                bool fixup_bad,
                                uint32_t mach_burst,
                                kira_darwin_anomaly_verdict_t *out);

/*
 * Contract: kira_darwin_l3_proof_emit
 *   requires:   ctx != NULL, ctx->initialized, verdict != NULL, out_rec != NULL.
 *   ensures:    emits a 48-byte FNV-1a chained KDP1 proof record into *out_rec and arena ring.
 *   terminates: O(1)
 *   effects:    mutates *out_rec, ctx->op_count, ctx->chain_head, and arena ring slot.
 */
int kira_darwin_l3_proof_emit(kira_darwin_l3_arena_t *ctx,
                              uint32_t darwin_nr,
                              int32_t linux_nr,
                              bool sud_active,
                              uint64_t state_digest,
                              const kira_darwin_anomaly_verdict_t *verdict,
                              kira_darwin_proof_rec_t *out_rec);

/*
 * Contract: kira_darwin_l3_proof_verify
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff rec != NULL, magic == 0x4B445031U, version/fields/thresholds
 *               are consistent, and recomputed FNV-1a digest matches rec->proof_chain_digest.
 *   terminates: O(1)
 *   effects:    none (pure read-only)
 */
bool kira_darwin_l3_proof_verify(const kira_darwin_proof_rec_t *rec);

/*
 * Contract: kira_darwin_abi_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all LUT, SUD, LC_RPATH, chained-fixups, L3 arena, INT8 guard,
 *               and KDP1 proof checks pass.
 *   terminates: O(1)
 *   effects:    stack-local state plus bounded 2 MiB arena selftest allocation/release.
 */
int kira_darwin_abi_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DARWIN_ABI_H */
