#ifndef KIRA_ELF_UNWIND_H
#define KIRA_ELF_UNWIND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.2.0 x86_64 .eh_frame CIE/FDE Unwind Table Parser
 * & DWARF CFA Instruction Decoder for Crash Diagnostics.
 *
 * Pure C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_unwind_ / KIRA_UNWIND_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity & string limits */
#define KIRA_UNWIND_MAX_CIES           32U
#define KIRA_UNWIND_MAX_FDES          256U
#define KIRA_UNWIND_MAX_REGS           32U
#define KIRA_UNWIND_MAX_AUG_LEN        32U
#define KIRA_UNWIND_MAX_STATE_STACK     8U
#define KIRA_UNWIND_REG_CAPACITY       64U

/* Status / error codes */
#define KIRA_UNWIND_OK                  0
#define KIRA_UNWIND_ERR_ARGS           -1
#define KIRA_UNWIND_ERR_EOF            -2
#define KIRA_UNWIND_ERR_OVERFLOW       -3
#define KIRA_UNWIND_ERR_UNSUPPORTED    -4
#define KIRA_UNWIND_ERR_MALFORMED      -5
#define KIRA_UNWIND_ERR_CAPACITY       -6
#define KIRA_UNWIND_ERR_NOT_FOUND      -7
#define KIRA_UNWIND_ERR_SEALED         -8
#define KIRA_UNWIND_ERR_UNSEALED       -9
#define KIRA_UNWIND_ERR_OVERLAP       -10
#define KIRA_UNWIND_ERR_STACK_BOUNDS  -11
#define KIRA_UNWIND_ERR_STACK_PIVOT   -12
#define KIRA_UNWIND_ERR_ALIGNMENT     -13
#define KIRA_UNWIND_ERR_PC_INVALID    -14

/* x86_64 System V ABI DWARF register numbers */
#define KIRA_UNWIND_REG_RAX             0U
#define KIRA_UNWIND_REG_RDX             1U
#define KIRA_UNWIND_REG_RCX             2U
#define KIRA_UNWIND_REG_RBX             3U
#define KIRA_UNWIND_REG_RSI             4U
#define KIRA_UNWIND_REG_RDI             5U
#define KIRA_UNWIND_REG_RBP             6U
#define KIRA_UNWIND_REG_RSP             7U
#define KIRA_UNWIND_REG_R8              8U
#define KIRA_UNWIND_REG_R9              9U
#define KIRA_UNWIND_REG_R10            10U
#define KIRA_UNWIND_REG_R11            11U
#define KIRA_UNWIND_REG_R12            12U
#define KIRA_UNWIND_REG_R13            13U
#define KIRA_UNWIND_REG_R14            14U
#define KIRA_UNWIND_REG_R15            15U
#define KIRA_UNWIND_REG_RIP            16U

/* DWARF Exception Header Pointer Encodings (DW_EH_PE_*) */
#define KIRA_UNWIND_PE_ABSPTR        0x00U
#define KIRA_UNWIND_PE_ULEB128       0x01U
#define KIRA_UNWIND_PE_UDATA2        0x02U
#define KIRA_UNWIND_PE_UDATA4        0x03U
#define KIRA_UNWIND_PE_UDATA8        0x04U
#define KIRA_UNWIND_PE_SLEB128       0x09U
#define KIRA_UNWIND_PE_SDATA2        0x0AU
#define KIRA_UNWIND_PE_SDATA4        0x0BU
#define KIRA_UNWIND_PE_SDATA8        0x0CU
#define KIRA_UNWIND_PE_PCREL         0x10U
#define KIRA_UNWIND_PE_TEXTREL       0x20U
#define KIRA_UNWIND_PE_DATAREL       0x30U
#define KIRA_UNWIND_PE_FUNCREL       0x40U
#define KIRA_UNWIND_PE_ALIGNED       0x50U
#define KIRA_UNWIND_PE_INDIRECT      0x80U
#define KIRA_UNWIND_PE_OMIT          0xFFU

/* DWARF Call Frame Instruction Opcodes (DW_CFA_*) */
#define KIRA_UNWIND_CFA_ADVANCE_LOC        0x40U /* high 2 bits = 0x40, low 6 bits = delta */
#define KIRA_UNWIND_CFA_OFFSET             0x80U /* high 2 bits = 0x80, low 6 bits = reg */
#define KIRA_UNWIND_CFA_RESTORE            0xC0U /* high 2 bits = 0xC0, low 6 bits = reg */
#define KIRA_UNWIND_CFA_NOP                0x00U
#define KIRA_UNWIND_CFA_SET_LOC            0x01U
#define KIRA_UNWIND_CFA_ADVANCE_LOC1       0x02U
#define KIRA_UNWIND_CFA_ADVANCE_LOC2       0x03U
#define KIRA_UNWIND_CFA_ADVANCE_LOC4       0x04U
#define KIRA_UNWIND_CFA_OFFSET_EXTENDED    0x05U
#define KIRA_UNWIND_CFA_RESTORE_EXTENDED   0x06U
#define KIRA_UNWIND_CFA_UNDEFINED          0x07U
#define KIRA_UNWIND_CFA_SAME_VALUE         0x08U
#define KIRA_UNWIND_CFA_REGISTER           0x09U
#define KIRA_UNWIND_CFA_REMEMBER_STATE     0x0AU
#define KIRA_UNWIND_CFA_RESTORE_STATE      0x0BU
#define KIRA_UNWIND_CFA_DEF_CFA            0x0CU
#define KIRA_UNWIND_CFA_DEF_CFA_REGISTER   0x0DU
#define KIRA_UNWIND_CFA_DEF_CFA_OFFSET     0x0EU
#define KIRA_UNWIND_CFA_OFFSET_EXTENDED_SF 0x11U
#define KIRA_UNWIND_CFA_DEF_CFA_SF         0x12U
#define KIRA_UNWIND_CFA_DEF_CFA_OFFSET_SF  0x13U

/* Register restoration rule kind */
typedef enum {
    KIRA_UNWIND_RULE_UNDEFINED = 0,
    KIRA_UNWIND_RULE_SAME_VALUE,
    KIRA_UNWIND_RULE_OFFSET,    /* Saved at memory address (CFA + offset) */
    KIRA_UNWIND_RULE_REGISTER   /* Saved in register `reg` */
} kira_unwind_rule_kind_t;

/* Per-register CFA recovery rule */
typedef struct {
    kira_unwind_rule_kind_t kind;
    int64_t                 offset;
    uint32_t                reg;
} kira_unwind_reg_rule_t;

/* Evaluated CFA state at a target instruction pointer */
typedef struct {
    uint64_t               pc;
    uint32_t               cfa_reg;
    int64_t                cfa_offset;
    uint32_t               return_address_reg;
    kira_unwind_reg_rule_t regs[KIRA_UNWIND_MAX_REGS];
} kira_unwind_cfa_state_t;

/* Parsed .eh_frame Common Information Entry (CIE) */
typedef struct {
    size_t   record_offset;
    uint32_t length;
    uint8_t  version;
    char     augmentation[KIRA_UNWIND_MAX_AUG_LEN];
    uint64_t code_align_factor;
    int64_t  data_align_factor;
    uint64_t return_address_reg;
    uint8_t  fde_encoding;
    uint8_t  lsda_encoding;
    uint8_t  personality_encoding;
    uint64_t personality_addr;
    bool     is_signal_frame;
    size_t   init_insns_offset;
    size_t   init_insns_len;
} kira_unwind_cie_t;

/* Parsed .eh_frame Frame Description Entry (FDE) */
typedef struct {
    size_t   record_offset;
    uint32_t length;
    uint32_t cie_index;
    uint64_t pc_begin;
    uint64_t pc_range;
    uint64_t lsda_addr;
    bool     has_lsda;
    size_t   insns_offset;
    size_t   insns_len;
} kira_unwind_fde_t;

/* Parsed .eh_frame unwind table (retains non-owning view of raw section) */
typedef struct {
    const uint8_t    *eh_frame_data;
    size_t            eh_frame_len;
    uint64_t          eh_frame_vaddr;
    size_t            cie_count;
    kira_unwind_cie_t cies[KIRA_UNWIND_MAX_CIES];
    size_t            fde_count;
    kira_unwind_fde_t fdes[KIRA_UNWIND_MAX_FDES];
} kira_unwind_table_t;

/*
 * Decode an unsigned LEB128 integer with strict bounds and 64-bit
 * shift-overflow protection. On error, *offset is left unmodified.
 */
int kira_unwind_uleb128(const uint8_t *buf, size_t len,
                        size_t *offset, uint64_t *out_val);

/*
 * Decode a signed LEB128 integer with strict bounds, UB-free sign extension,
 * and 64-bit shift-overflow protection. On error, *offset is left unmodified.
 */
int kira_unwind_sleb128(const uint8_t *buf, size_t len,
                        size_t *offset, int64_t *out_val);

/*
 * Walk a raw .eh_frame section buffer and populate out_table with all CIE
 * and FDE records. Stops cleanly on a 32-bit zero length terminator or EOF.
 * eh_frame_vaddr is the virtual load address of the .eh_frame section used
 * to resolve DW_EH_PE_pcrel / DW_EH_PE_datarel encoded pointers.
 */
int kira_unwind_parse_eh_frame(const uint8_t *eh_frame, size_t len,
                               uint64_t eh_frame_vaddr,
                               kira_unwind_table_t *out_table);

/*
 * Find the FDE covering instruction address `pc`
 * (pc_begin <= pc < pc_begin + pc_range). Returns NULL if no FDE matches.
 */
const kira_unwind_fde_t *kira_unwind_find_fde(const kira_unwind_table_t *table,
                                              uint64_t pc);

/*
 * Evaluate the CIE initial instructions followed by the FDE CFA bytecode
 * up to `target_pc`, populating `out_state` with the active CFA rule and
 * per-register recovery rules.
 */
int kira_unwind_eval_cfa(const kira_unwind_table_t *table,
                         const kira_unwind_fde_t *fde,
                         uint64_t target_pc,
                         kira_unwind_cfa_state_t *out_state);

/*
 * Convenience helper: locate the FDE for `pc` via kira_unwind_find_fde()
 * and evaluate its CFA state at `pc` via kira_unwind_eval_cfa().
 */
int kira_unwind_resolve_pc(const kira_unwind_table_t *table,
                           uint64_t pc,
                           const kira_unwind_fde_t **out_fde,
                           kira_unwind_cfa_state_t *out_state);

/*
 * Return the human-readable x86_64 register name for a DWARF register number
 * (e.g. 6 -> "rbp", 7 -> "rsp", 16 -> "rip"), or "unknown" if out of range.
 */
const char *kira_unwind_reg_name(uint32_t dwarf_reg);

/* -------------------------------------------------------------------------
 * Kira-UnwindBridge: Cross-ABI Unwind Registry & Step Validator
 *
 * Caller-owned, zero-BSS registry unifying System V DWARF, Win64 unwind
 * metadata, Darwin compact unwind, and signal-frame trampolines behind a
 * sealed, lock-free O(log N) lookup table and monotonic stack-step verifier.
 * ------------------------------------------------------------------------- */

/* Supported calling-convention / unwind metadata ABIs */
typedef enum {
    KIRA_ABI_SYSV   = 0,
    KIRA_ABI_WIN64  = 1,
    KIRA_ABI_DARWIN = 2,
    KIRA_ABI_SIGNAL = 3
} kira_unwind_abi_t;

/* Canonical frame descriptor flags */
#define KIRA_FRAME_FLAG_NONE          0x0000U
#define KIRA_FRAME_FLAG_EXECUTABLE    0x0001U /* Sealed executable code interval */
#define KIRA_FRAME_FLAG_SIGNAL_FRAME  0x0002U /* Async signal trampoline frame */
#define KIRA_FRAME_FLAG_FRAME_PTR     0x0004U /* Frame-pointer chain active */
#define KIRA_FRAME_FLAG_LEAF          0x0008U /* Leaf frame without stack alloc */
#define KIRA_FRAME_FLAG_NO_EXEC       0x0010U /* Explicitly non-executable region */

/* Compact canonical cross-ABI frame descriptor (32 bytes, natural alignment) */
typedef struct {
    uint64_t pc_start;
    uint64_t pc_end;
    int32_t  cfa_offset;
    int32_t  ra_offset;
    uint16_t abi;
    uint16_t flags;
    uint32_t reg_mask;
} kira_frame_rule_t;

/* Caller-owned fixed-capacity sorted unwind rule registry (0 B global .bss) */
typedef struct {
    kira_frame_rule_t rules[KIRA_UNWIND_REG_CAPACITY];
    size_t            count;
    bool              sealed;
} kira_unwind_registry_t;

/*
 * Initialize a caller-owned unwind registry to an empty, unsealed state.
 */
int kira_unwind_reg_init(kira_unwind_registry_t *reg);

/*
 * Insert a canonical frame rule into an unsealed registry while maintaining
 * strictly sorted, non-overlapping half-open intervals [pc_start, pc_end).
 * Rejects post-seal mutations, empty/inverted ranges (pc_end <= pc_start),
 * unknown ABIs, overlapping intervals, and capacity exhaustion.
 */
int kira_unwind_reg_add(kira_unwind_registry_t *reg,
                        const kira_frame_rule_t *rule);

/*
 * Seal the registry against further mutations and publish its sorted rules
 * for lock-free, async-signal-safe lookups. Idempotent once sealed.
 */
int kira_unwind_reg_seal(kira_unwind_registry_t *reg);

/*
 * Lock-free, async-signal-safe O(log N) binary search for the rule covering
 * `pc` (pc_start <= pc < pc_end). Returns NULL if `reg` is NULL, unsealed,
 * empty, or if no rule covers `pc`.
 */
const kira_frame_rule_t *kira_unwind_reg_lookup(
    const kira_unwind_registry_t *reg, uint64_t pc);

/*
 * Validate a single unwind transition from `cur_sp` to `next_sp` targeting
 * `next_pc` against stack bounds [stack_low, stack_high] and a sealed
 * unwind registry:
 *   1. Requires `reg` to be non-NULL and sealed.
 *   2. Requires stack_low < stack_high and cur_sp, next_sp in [stack_low, stack_high].
 *   3. Enforces 8-byte alignment on both cur_sp and next_sp.
 *   4. Enforces strict monotonic progression (next_sp > cur_sp) to defeat
 *      stack-pivot and infinite-loop attacks.
 *   5. Verifies `next_pc` falls inside a sealed interval marked with
 *      KIRA_FRAME_FLAG_EXECUTABLE (and not KIRA_FRAME_FLAG_NO_EXEC), blocking
 *      SEH and unsealed JIT-table hijack targets.
 */
int kira_unwind_validate_step(uint64_t cur_sp,
                              uint64_t next_sp,
                              uint64_t stack_low,
                              uint64_t stack_high,
                              uint64_t next_pc,
                              const kira_unwind_registry_t *reg);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_UNWIND_H */
