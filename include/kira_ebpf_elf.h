#ifndef KIRA_EBPF_ELF_H
#define KIRA_EBPF_ELF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v2.4.0 — C11 eBPF 64-bit Verifier, Disassembler & VM Interpreter
 * All public symbols are prefixed with kira_ebpf_ / KIRA_EBPF_ to avoid
 * collisions with kira_seccomp or kira_elf.
 * ========================================================================= */

/* Architecture limits */
#define KIRA_EBPF_MAX_REGS      11U    /* r0..r10 (r10 is read-only FP) */
#define KIRA_EBPF_MAX_INSNS     4096U  /* Classic eBPF instruction limit */

/* Register numbers */
#define KIRA_EBPF_REG_0         0U
#define KIRA_EBPF_REG_1         1U
#define KIRA_EBPF_REG_2         2U
#define KIRA_EBPF_REG_3         3U
#define KIRA_EBPF_REG_4         4U
#define KIRA_EBPF_REG_5         5U
#define KIRA_EBPF_REG_6         6U
#define KIRA_EBPF_REG_7         7U
#define KIRA_EBPF_REG_8         8U
#define KIRA_EBPF_REG_9         9U
#define KIRA_EBPF_REG_10        10U    /* Frame pointer (read-only) */

/* Instruction class (bits 0..2) */
#define KIRA_EBPF_CLASS_MASK    0x07U
#define KIRA_EBPF_LD            0x00U
#define KIRA_EBPF_LDX           0x01U
#define KIRA_EBPF_ST            0x02U
#define KIRA_EBPF_STX           0x03U
#define KIRA_EBPF_ALU           0x04U
#define KIRA_EBPF_JMP           0x05U
#define KIRA_EBPF_JMP32         0x06U
#define KIRA_EBPF_ALU64         0x07U

/* Size modifier for LDX/STX (bits 3..4) */
#define KIRA_EBPF_SIZE_MASK     0x18U
#define KIRA_EBPF_W             0x00U  /* 32-bit word */
#define KIRA_EBPF_H             0x08U  /* 16-bit half-word */
#define KIRA_EBPF_B             0x10U  /* 8-bit byte */
#define KIRA_EBPF_DW            0x18U  /* 64-bit double-word */

/* Mode modifier for LDX/STX (bits 5..7) */
#define KIRA_EBPF_MODE_MASK     0xE0U
#define KIRA_EBPF_MEM           0x60U

/* Source operand modifier for ALU64/JMP (bit 3) */
#define KIRA_EBPF_SRC_MASK      0x08U
#define KIRA_EBPF_K             0x00U  /* Immediate (imm) */
#define KIRA_EBPF_X             0x08U  /* Register (src_reg) */

/* Operation code (bits 4..7) */
#define KIRA_EBPF_OP_MASK       0xF0U

/* ALU64 operations */
#define KIRA_EBPF_ADD           0x00U
#define KIRA_EBPF_SUB           0x10U
#define KIRA_EBPF_MUL           0x20U
#define KIRA_EBPF_DIV           0x30U
#define KIRA_EBPF_OR            0x40U
#define KIRA_EBPF_AND           0x50U
#define KIRA_EBPF_LSH           0x60U
#define KIRA_EBPF_RSH           0x70U
#define KIRA_EBPF_XOR           0xA0U
#define KIRA_EBPF_MOV           0xB0U

/* JMP operations */
#define KIRA_EBPF_JA            0x00U
#define KIRA_EBPF_JEQ           0x10U
#define KIRA_EBPF_JGT           0x20U
#define KIRA_EBPF_JGE           0x30U
#define KIRA_EBPF_JNE           0x50U
#define KIRA_EBPF_EXIT          0x90U

/* Standard 8-byte Linux eBPF instruction layout */
typedef struct kira_ebpf_insn {
    uint8_t code;
    uint8_t dst_reg : 4;
    uint8_t src_reg : 4;
    int16_t off;
    int32_t imm;
} kira_ebpf_insn_t;

_Static_assert(sizeof(kira_ebpf_insn_t) == 8U, "kira_ebpf_insn_t must be 8 bytes");

/* Convenience instruction builders */
#define KIRA_EBPF_ALU64_IMM(op, dst, val) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_ALU64 | (op) | KIRA_EBPF_K), \
        .dst_reg = (uint8_t)((dst) & 0x0FU), \
        .src_reg = 0U, \
        .off     = 0, \
        .imm     = (int32_t)(val) \
    })

#define KIRA_EBPF_ALU64_REG(op, dst, src) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_ALU64 | (op) | KIRA_EBPF_X), \
        .dst_reg = (uint8_t)((dst) & 0x0FU), \
        .src_reg = (uint8_t)((src) & 0x0FU), \
        .off     = 0, \
        .imm     = 0 \
    })

#define KIRA_EBPF_JMP_IMM(op, dst, val, rel_off) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_JMP | (op) | KIRA_EBPF_K), \
        .dst_reg = (uint8_t)((dst) & 0x0FU), \
        .src_reg = 0U, \
        .off     = (int16_t)(rel_off), \
        .imm     = (int32_t)(val) \
    })

#define KIRA_EBPF_JMP_REG(op, dst, src, rel_off) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_JMP | (op) | KIRA_EBPF_X), \
        .dst_reg = (uint8_t)((dst) & 0x0FU), \
        .src_reg = (uint8_t)((src) & 0x0FU), \
        .off     = (int16_t)(rel_off), \
        .imm     = 0 \
    })

#define KIRA_EBPF_JMP_A(rel_off) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_JMP | KIRA_EBPF_JA), \
        .dst_reg = 0U, \
        .src_reg = 0U, \
        .off     = (int16_t)(rel_off), \
        .imm     = 0 \
    })

#define KIRA_EBPF_LDX_MEM(sz, dst, src, mem_off) \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_LDX | (sz) | KIRA_EBPF_MEM), \
        .dst_reg = (uint8_t)((dst) & 0x0FU), \
        .src_reg = (uint8_t)((src) & 0x0FU), \
        .off     = (int16_t)(mem_off), \
        .imm     = 0 \
    })

#define KIRA_EBPF_EXIT_INSN() \
    ((kira_ebpf_insn_t){ \
        .code    = (uint8_t)(KIRA_EBPF_JMP | KIRA_EBPF_EXIT), \
        .dst_reg = 0U, \
        .src_reg = 0U, \
        .off     = 0, \
        .imm     = 0 \
    })

/* Verification and execution status codes */
typedef enum kira_ebpf_status {
    KIRA_EBPF_OK = 0,
    KIRA_EBPF_ERR_INVALID_ARG,
    KIRA_EBPF_ERR_PROG_LENGTH,
    KIRA_EBPF_ERR_INVALID_OPCODE,
    KIRA_EBPF_ERR_INVALID_REG,
    KIRA_EBPF_ERR_RO_FRAME_PTR,
    KIRA_EBPF_ERR_BACKWARD_JUMP,
    KIRA_EBPF_ERR_JUMP_OOB,
    KIRA_EBPF_ERR_NO_EXIT,
    KIRA_EBPF_ERR_DIV_BY_ZERO,
    KIRA_EBPF_ERR_INVALID_SHIFT,
    KIRA_EBPF_ERR_OOB_MEM,
    KIRA_EBPF_ERR_INVALID_CTX_PTR,
    KIRA_EBPF_ERR_STEP_LIMIT
} kira_ebpf_status_t;

/* Optional diagnostic report populated by kira_ebpf_verify */
typedef struct kira_ebpf_verify_info {
    kira_ebpf_status_t status;
    size_t             error_pc;
    char               message[128];
} kira_ebpf_verify_info_t;

/*
 * Static safety verifier for 64-bit eBPF bytecode.
 * Checks:
 *  - Program length bounds (1..KIRA_EBPF_MAX_INSNS)
 *  - Valid opcodes, modes, and sizes
 *  - Valid register indices (0..10)
 *  - No writes to R10 (read-only frame pointer)
 *  - Strictly forward, in-bounds jumps (DAG guarantee)
 *  - Mandatory BPF_EXIT termination
 *  - Rejects divide-by-zero immediates and out-of-range shift immediates
 *
 * `out_info` may be NULL.
 */
kira_ebpf_status_t kira_ebpf_verify(
    const kira_ebpf_insn_t  *insns,
    size_t                   insn_cnt,
    kira_ebpf_verify_info_t *out_info
);

/*
 * Lightweight 64-bit eBPF bytecode VM interpreter.
 * Runs kira_ebpf_verify() before executing.
 * Initializes R1 as the context pointer (referencing `ctx` of length `ctx_len`).
 * On KIRA_EBPF_OK, writes R0 to `*out_ret` and (if non-NULL) executed
 * instruction count to `*out_steps`.
 */
kira_ebpf_status_t kira_ebpf_exec(
    const kira_ebpf_insn_t *insns,
    size_t                  insn_cnt,
    const void             *ctx,
    size_t                  ctx_len,
    uint64_t               *out_ret,
    uint32_t               *out_steps
);

/*
 * Disassembles a single 8-byte eBPF instruction into human-readable text.
 * Returns the number of characters written (excluding NUL), or -1 on invalid args.
 */
int kira_ebpf_disasm_insn(
    const kira_ebpf_insn_t *insn,
    char                   *buf,
    size_t                  buf_size
);

/* Returns a static human-readable name for a status code. */
const char *kira_ebpf_status_str(kira_ebpf_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_EBPF_ELF_H */
