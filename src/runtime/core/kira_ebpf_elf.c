#include "kira_ebpf_elf.h"

#include <stdio.h>
#include <string.h>

/*
 * Populate a verifier diagnostic struct when non-NULL.
 *
 * Contract:
 *   requires:   info == NULL || info is writable; msg == NULL || NUL-terminated.
 *   ensures:    No-op if info == NULL; else writes status, error_pc, and bounded message.
 *   terminates: Always terminates in O(1) bounded time.
 *   effects:    Mutates *info when non-NULL.
 */
static void kira_ebpf_set_info(
    kira_ebpf_verify_info_t *info,
    kira_ebpf_status_t       status,
    size_t                   pc,
    const char              *msg
) {
    if (info == NULL) {
        return;
    }
    info->status   = status;
    info->error_pc = pc;
    if (msg != NULL) {
        (void)snprintf(info->message, sizeof(info->message), "%s", msg);
    } else {
        info->message[0] = '\0';
    }
}

/*
 * Map an eBPF LDX size field to byte width (1, 2, 4, 8), or 0 if invalid.
 *
 * Contract:
 *   requires:   Any uint8_t size_field.
 *   ensures:    Returns 1, 2, 4, 8 for valid LDX sizes, else 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static size_t kira_ebpf_ldx_size_bytes(uint8_t size_field) {
    switch (size_field) {
        case KIRA_EBPF_B:  return 1U;
        case KIRA_EBPF_H:  return 2U;
        case KIRA_EBPF_W:  return 4U;
        case KIRA_EBPF_DW: return 8U;
        default:           return 0U;
    }
}

/*
 * Check whether an ALU64 opcode nibble is supported by the KiraOS verifier.
 *
 * Contract:
 *   requires:   Any uint8_t op.
 *   ensures:    Returns true iff op is a supported ALU64 opcode.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static bool kira_ebpf_is_valid_alu64_op(uint8_t op) {
    switch (op) {
        case KIRA_EBPF_ADD:
        case KIRA_EBPF_SUB:
        case KIRA_EBPF_MUL:
        case KIRA_EBPF_DIV:
        case KIRA_EBPF_OR:
        case KIRA_EBPF_AND:
        case KIRA_EBPF_LSH:
        case KIRA_EBPF_RSH:
        case KIRA_EBPF_XOR:
        case KIRA_EBPF_MOV:
            return true;
        default:
            return false;
    }
}

/*
 * Check whether a conditional JMP opcode nibble is supported by the KiraOS verifier.
 *
 * Contract:
 *   requires:   Any uint8_t op.
 *   ensures:    Returns true iff op is one of JEQ, JGT, JGE, JNE.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static bool kira_ebpf_is_valid_jmp_cond_op(uint8_t op) {
    switch (op) {
        case KIRA_EBPF_JEQ:
        case KIRA_EBPF_JGT:
        case KIRA_EBPF_JGE:
        case KIRA_EBPF_JNE:
            return true;
        default:
            return false;
    }
}

/*
 * Map an eBPF verifier/runtime status code to a static human-readable string.
 *
 * Contract:
 *   requires:   Any kira_ebpf_status_t value.
 *   ensures:    Returns a non-NULL NUL-terminated static string literal.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
const char *kira_ebpf_status_str(kira_ebpf_status_t status) {
    switch (status) {
        case KIRA_EBPF_OK:                  return "OK";
        case KIRA_EBPF_ERR_INVALID_ARG:     return "INVALID_ARG";
        case KIRA_EBPF_ERR_PROG_LENGTH:     return "PROG_LENGTH";
        case KIRA_EBPF_ERR_INVALID_OPCODE:  return "INVALID_OPCODE";
        case KIRA_EBPF_ERR_INVALID_REG:     return "INVALID_REG";
        case KIRA_EBPF_ERR_RO_FRAME_PTR:    return "RO_FRAME_PTR";
        case KIRA_EBPF_ERR_BACKWARD_JUMP:   return "BACKWARD_JUMP";
        case KIRA_EBPF_ERR_JUMP_OOB:        return "JUMP_OOB";
        case KIRA_EBPF_ERR_NO_EXIT:         return "NO_EXIT";
        case KIRA_EBPF_ERR_DIV_BY_ZERO:     return "DIV_BY_ZERO";
        case KIRA_EBPF_ERR_INVALID_SHIFT:   return "INVALID_SHIFT";
        case KIRA_EBPF_ERR_OOB_MEM:         return "OOB_MEM";
        case KIRA_EBPF_ERR_INVALID_CTX_PTR: return "INVALID_CTX_PTR";
        case KIRA_EBPF_ERR_STEP_LIMIT:      return "STEP_LIMIT";
        default:                            return "UNKNOWN";
    }
}

/*
 * Score an eBPF instruction stream for structural anomalies using 0-float INT8 math.
 *
 * Contract:
 *   requires:   insns == NULL || insns[0..insn_cnt-1] is readable.
 *   ensures:    0-float deterministic INT8 anomaly guard returning [0, 127]
 *               (fail-closed 127 on NULL/empty/oversized streams).
 *               Returns 0 for a bounded instruction stream with valid registers,
 *               forward-only jumps, no R10 writes, and trailing BPF_EXIT.
 *   terminates: Always terminates in O(insn_cnt) time (bounded by KIRA_EBPF_MAX_INSNS).
 *   effects:    Pure; zero floating-point operations, zero memory mutations.
 */
static inline int8_t ebpf_prog_anomaly_guard_i8(const kira_ebpf_insn_t *insns,
                                                size_t insn_cnt) {
    if (insns == NULL || insn_cnt == 0U || insn_cnt > KIRA_EBPF_MAX_INSNS) {
        return (int8_t)127;
    }
    int32_t score = 0;
    for (size_t pc = 0U; pc < insn_cnt; pc++) {
        const kira_ebpf_insn_t *in = &insns[pc];
        if (in->dst_reg >= KIRA_EBPF_MAX_REGS || in->src_reg >= KIRA_EBPF_MAX_REGS) {
            score += 32;
        }
        uint8_t cls = (uint8_t)(in->code & KIRA_EBPF_CLASS_MASK);
        if ((cls == KIRA_EBPF_ALU64 || cls == KIRA_EBPF_LDX) &&
            in->dst_reg == KIRA_EBPF_REG_10) {
            score += 48;
        }
        if (cls == KIRA_EBPF_JMP) {
            uint8_t op = (uint8_t)(in->code & KIRA_EBPF_OP_MASK);
            if (op != KIRA_EBPF_EXIT && in->off < 0) {
                score += 48;
            }
        }
        if (score >= 127) {
            return (int8_t)127;
        }
    }
    if (insns[insn_cnt - 1U].code != (uint8_t)(KIRA_EBPF_JMP | KIRA_EBPF_EXIT)) {
        score += 64;
    }
    if (score > 127) {
        score = 127;
    }
    return (int8_t)score;
}

/*
 * Statically verify a KiraOS eBPF instruction sequence for DAG safety, bounds, and exit.
 *
 * Contract:
 *   requires:   insns == NULL || insns[0..insn_cnt-1] is readable;
 *               out_info == NULL || out_info is writable.
 *   ensures:    Returns KIRA_EBPF_OK iff 1 <= insn_cnt <= KIRA_EBPF_MAX_INSNS,
 *               all registers are < KIRA_EBPF_MAX_REGS, R10 is read-only, all
 *               jumps are strictly forward within [0..insn_cnt-1], immediate
 *               div/shift operands are valid, and program ends with BPF_EXIT.
 *   terminates: Always terminates in O(insn_cnt) time (bounded by KIRA_EBPF_MAX_INSNS).
 *   effects:    Writes *out_info when non-NULL; no dynamic allocation or I/O.
 */
kira_ebpf_status_t kira_ebpf_verify(
    const kira_ebpf_insn_t  *insns,
    size_t                   insn_cnt,
    kira_ebpf_verify_info_t *out_info
) {
    if (insns == NULL) {
        kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_ARG, 0U, "NULL instruction buffer");
        return KIRA_EBPF_ERR_INVALID_ARG;
    }
    if (insn_cnt == 0U || insn_cnt > KIRA_EBPF_MAX_INSNS) {
        kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_PROG_LENGTH, 0U, "program length out of bounds (1..4096)");
        return KIRA_EBPF_ERR_PROG_LENGTH;
    }

    bool has_exit = false;

    for (size_t pc = 0U; pc < insn_cnt; pc++) {
        const kira_ebpf_insn_t *in = &insns[pc];
        const uint8_t cls = (uint8_t)(in->code & KIRA_EBPF_CLASS_MASK);

        /* Validate register indices (0..10) on every instruction */
        if (in->dst_reg >= KIRA_EBPF_MAX_REGS || in->src_reg >= KIRA_EBPF_MAX_REGS) {
            kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_REG, pc, "register index out of range (0..10)");
            return KIRA_EBPF_ERR_INVALID_REG;
        }

        if (cls == KIRA_EBPF_ALU64) {
            const uint8_t op  = (uint8_t)(in->code & KIRA_EBPF_OP_MASK);
            const uint8_t src = (uint8_t)(in->code & KIRA_EBPF_SRC_MASK);

            if (!kira_ebpf_is_valid_alu64_op(op)) {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "unsupported ALU64 opcode");
                return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            if (in->dst_reg == KIRA_EBPF_REG_10) {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_RO_FRAME_PTR, pc, "cannot write to read-only frame pointer R10");
                return KIRA_EBPF_ERR_RO_FRAME_PTR;
            }
            if (in->off != 0) {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "ALU64 instruction must have off == 0");
                return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            if (src == KIRA_EBPF_K) {
                if (in->src_reg != 0U) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "ALU64_IMM instruction must have src_reg == 0");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
                if (op == KIRA_EBPF_DIV && in->imm == 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_DIV_BY_ZERO, pc, "divide-by-zero immediate rejected");
                    return KIRA_EBPF_ERR_DIV_BY_ZERO;
                }
                if ((op == KIRA_EBPF_LSH || op == KIRA_EBPF_RSH) && (in->imm < 0 || in->imm >= 64)) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_SHIFT, pc, "shift immediate out of range (0..63)");
                    return KIRA_EBPF_ERR_INVALID_SHIFT;
                }
            } else {
                if (in->imm != 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "ALU64_REG instruction must have imm == 0");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
            }
        } else if (cls == KIRA_EBPF_JMP) {
            const uint8_t op  = (uint8_t)(in->code & KIRA_EBPF_OP_MASK);
            const uint8_t src = (uint8_t)(in->code & KIRA_EBPF_SRC_MASK);

            if (op == KIRA_EBPF_EXIT) {
                if (src != KIRA_EBPF_K || in->dst_reg != 0U || in->src_reg != 0U || in->off != 0 || in->imm != 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "malformed BPF_EXIT instruction");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
                has_exit = true;
            } else if (op == KIRA_EBPF_JA) {
                if (src != KIRA_EBPF_K || in->dst_reg != 0U || in->src_reg != 0U || in->imm != 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "malformed BPF_JA instruction");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
                if (in->off < 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_BACKWARD_JUMP, pc, "backward jump violates DAG guarantee");
                    return KIRA_EBPF_ERR_BACKWARD_JUMP;
                }
                int64_t target = (int64_t)pc + 1 + (int64_t)in->off;
                if (target < 0 || (uint64_t)target >= (uint64_t)insn_cnt) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_JUMP_OOB, pc, "unconditional jump target out of bounds");
                    return KIRA_EBPF_ERR_JUMP_OOB;
                }
            } else if (kira_ebpf_is_valid_jmp_cond_op(op)) {
                if (src == KIRA_EBPF_K && in->src_reg != 0U) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "JMP_IMM instruction must have src_reg == 0");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
                if (src == KIRA_EBPF_X && in->imm != 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "JMP_REG instruction must have imm == 0");
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
                }
                if (in->off < 0) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_BACKWARD_JUMP, pc, "backward conditional jump violates DAG guarantee");
                    return KIRA_EBPF_ERR_BACKWARD_JUMP;
                }
                int64_t target = (int64_t)pc + 1 + (int64_t)in->off;
                if (target < 0 || (uint64_t)target >= (uint64_t)insn_cnt) {
                    kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_JUMP_OOB, pc, "conditional jump target out of bounds");
                    return KIRA_EBPF_ERR_JUMP_OOB;
                }
            } else {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "unsupported JMP opcode");
                return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
        } else if (cls == KIRA_EBPF_LDX) {
            const uint8_t mode = (uint8_t)(in->code & KIRA_EBPF_MODE_MASK);
            const uint8_t size = (uint8_t)(in->code & KIRA_EBPF_SIZE_MASK);

            if (mode != KIRA_EBPF_MEM || kira_ebpf_ldx_size_bytes(size) == 0U || in->imm != 0) {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "unsupported LDX instruction mode or size");
                return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            if (in->dst_reg == KIRA_EBPF_REG_10) {
                kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_RO_FRAME_PTR, pc, "LDX_MEM cannot write to read-only frame pointer R10");
                return KIRA_EBPF_ERR_RO_FRAME_PTR;
            }
        } else {
            kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_INVALID_OPCODE, pc, "unsupported instruction class");
            return KIRA_EBPF_ERR_INVALID_OPCODE;
        }
    }

    /*
     * Because all jumps are strictly forward and bounded within [0, insn_cnt - 1],
     * the final instruction cannot be a valid forward jump; it must be BPF_EXIT
     * so no execution path can ever fall off the end of the program.
     */
    const kira_ebpf_insn_t *last = &insns[insn_cnt - 1U];
    if (!has_exit || last->code != (uint8_t)(KIRA_EBPF_JMP | KIRA_EBPF_EXIT)) {
        kira_ebpf_set_info(out_info, KIRA_EBPF_ERR_NO_EXIT, insn_cnt - 1U, "program must terminate with BPF_EXIT");
        return KIRA_EBPF_ERR_NO_EXIT;
    }

    kira_ebpf_set_info(out_info, KIRA_EBPF_OK, 0U, "verified");
    return KIRA_EBPF_OK;
}

typedef enum kira_ebpf_reg_kind {
    KIRA_EBPF_REGKIND_SCALAR = 0,
    KIRA_EBPF_REGKIND_CTX    = 1
} kira_ebpf_reg_kind_t;

/*
 * Convert uint64_t to int64_t using pure ISO C11 two's-complement semantics.
 *
 * Contract:
 *   requires:   Any uint64_t u.
 *   ensures:    Returns exact two's-complement int64_t without implementation-defined cast.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static int64_t kira_ebpf_u64_to_i64_twos(uint64_t u) {
    if (u <= (uint64_t)INT64_MAX) {
        return (int64_t)u;
    }
    return -(int64_t)(~u) - 1;
}

/*
 * Add two int64_t values with signed overflow detection.
 *
 * Contract:
 *   requires:   out != NULL is writable.
 *   ensures:    Returns true and sets *out = a + b iff representable in int64_t; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out on true return.
 */
static bool kira_ebpf_add_i64(int64_t a, int64_t b, int64_t *out) {
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Subtract two int64_t values with signed overflow detection.
 *
 * Contract:
 *   requires:   out != NULL is writable.
 *   ensures:    Returns true and sets *out = a - b iff representable in int64_t; else false.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Mutates *out on true return.
 */
static bool kira_ebpf_sub_i64(int64_t a, int64_t b, int64_t *out) {
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) {
        return false;
    }
    *out = a - b;
    return true;
}

/*
 * Read a 1, 2, 4, or 8-byte little-endian unsigned integer from base + offset.
 *
 * Contract:
 *   requires:   base != NULL and base[offset..offset+width-1] is readable; width in {1,2,4,8}.
 *   ensures:    Returns zero-extended little-endian uint64_t value.
 *   terminates: Always terminates in O(width) time (<= 8 iterations).
 *   effects:    Pure read-only inspection; no side effects.
 */
static uint64_t kira_ebpf_read_le(const uint8_t *base, size_t offset, size_t width) {
    uint64_t v = 0U;
    for (size_t i = 0U; i < width; i++) {
        v |= ((uint64_t)base[offset + i]) << (8U * i);
    }
    return v;
}

/*
 * Verify and execute a bounded eBPF program against a read-only context buffer.
 *
 * Contract:
 *   requires:   insns == NULL || insns[0..insn_cnt-1] readable;
 *               ctx == NULL || ctx[0..ctx_len-1] readable;
 *               out_ret == NULL || writable; out_steps == NULL || writable.
 *   ensures:    Runs kira_ebpf_verify() first; enforces bounded step count
 *               (<= insn_cnt), context pointer provenance, and overflow-safe
 *               bounds checks on every LDX_MEM access. Writes *out_ret on KIRA_EBPF_OK.
 *   terminates: Always terminates in at most insn_cnt interpreter steps.
 *   effects:    Mutates only *out_ret and optional *out_steps.
 */
kira_ebpf_status_t kira_ebpf_exec(
    const kira_ebpf_insn_t *insns,
    size_t                  insn_cnt,
    const void             *ctx,
    size_t                  ctx_len,
    uint64_t               *out_ret,
    uint32_t               *out_steps
) {
    if (out_ret == NULL) {
        return KIRA_EBPF_ERR_INVALID_ARG;
    }
    *out_ret = 0U;
    if (out_steps != NULL) {
        *out_steps = 0U;
    }
    if (ctx == NULL && ctx_len > 0U) {
        return KIRA_EBPF_ERR_INVALID_ARG;
    }

    kira_ebpf_status_t vstat = kira_ebpf_verify(insns, insn_cnt, NULL);
    if (vstat != KIRA_EBPF_OK) {
        return vstat;
    }

    uint64_t             regs[KIRA_EBPF_MAX_REGS]     = {0};
    kira_ebpf_reg_kind_t kinds[KIRA_EBPF_MAX_REGS]    = {KIRA_EBPF_REGKIND_SCALAR};
    int64_t              ctx_offs[KIRA_EBPF_MAX_REGS] = {0};

    /* R1 holds context pointer on program entry */
    if (ctx != NULL) {
        regs[KIRA_EBPF_REG_1]     = (uint64_t)(uintptr_t)ctx;
        kinds[KIRA_EBPF_REG_1]    = KIRA_EBPF_REGKIND_CTX;
        ctx_offs[KIRA_EBPF_REG_1] = 0;
    }

    const uint8_t *ctx_bytes = (const uint8_t *)ctx;
    size_t         pc        = 0U;
    uint32_t       steps     = 0U;

    while (pc < insn_cnt) {
        if (steps >= (uint32_t)insn_cnt) {
            return KIRA_EBPF_ERR_STEP_LIMIT;
        }
        steps++;

        const kira_ebpf_insn_t *in  = &insns[pc];
        const uint8_t           cls = (uint8_t)(in->code & KIRA_EBPF_CLASS_MASK);

        if (cls == KIRA_EBPF_ALU64) {
            const uint8_t op  = (uint8_t)(in->code & KIRA_EBPF_OP_MASK);
            const uint8_t src = (uint8_t)(in->code & KIRA_EBPF_SRC_MASK);
            const uint8_t dst = in->dst_reg;
            const uint64_t rhs = (src == KIRA_EBPF_X)
                               ? regs[in->src_reg]
                               : (uint64_t)(int64_t)in->imm;
            const bool rhs_is_ctx = (src == KIRA_EBPF_X) && (kinds[in->src_reg] == KIRA_EBPF_REGKIND_CTX);

            switch (op) {
                case KIRA_EBPF_MOV:
                    regs[dst] = rhs;
                    if (src == KIRA_EBPF_X) {
                        kinds[dst]    = kinds[in->src_reg];
                        ctx_offs[dst] = ctx_offs[in->src_reg];
                    } else {
                        kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                        ctx_offs[dst] = 0;
                    }
                    break;
                case KIRA_EBPF_ADD: {
                    const uint64_t old_dst = regs[dst];
                    regs[dst] += rhs;
                    if (kinds[dst] == KIRA_EBPF_REGKIND_CTX && !rhs_is_ctx) {
                        int64_t new_off = 0;
                        if (!kira_ebpf_add_i64(ctx_offs[dst], kira_ebpf_u64_to_i64_twos(rhs), &new_off)) {
                            return KIRA_EBPF_ERR_OOB_MEM;
                        }
                        ctx_offs[dst] = new_off;
                    } else if (kinds[dst] == KIRA_EBPF_REGKIND_SCALAR && rhs_is_ctx) {
                        int64_t new_off = 0;
                        if (!kira_ebpf_add_i64(ctx_offs[in->src_reg], kira_ebpf_u64_to_i64_twos(old_dst), &new_off)) {
                            return KIRA_EBPF_ERR_OOB_MEM;
                        }
                        kinds[dst]    = KIRA_EBPF_REGKIND_CTX;
                        ctx_offs[dst] = new_off;
                    } else {
                        kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                        ctx_offs[dst] = 0;
                    }
                    break;
                }
                case KIRA_EBPF_SUB:
                    regs[dst] -= rhs;
                    if (kinds[dst] == KIRA_EBPF_REGKIND_CTX && !rhs_is_ctx) {
                        int64_t new_off = 0;
                        if (!kira_ebpf_sub_i64(ctx_offs[dst], kira_ebpf_u64_to_i64_twos(rhs), &new_off)) {
                            return KIRA_EBPF_ERR_OOB_MEM;
                        }
                        ctx_offs[dst] = new_off;
                    } else {
                        kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                        ctx_offs[dst] = 0;
                    }
                    break;
                case KIRA_EBPF_MUL:
                    regs[dst]    *= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_DIV:
                    if (rhs == 0U) {
                        return KIRA_EBPF_ERR_DIV_BY_ZERO;
                    }
                    regs[dst]    /= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_AND:
                    regs[dst]    &= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_OR:
                    regs[dst]    |= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_XOR:
                    regs[dst]    ^= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_LSH:
                    if (rhs >= 64U) {
                        return KIRA_EBPF_ERR_INVALID_SHIFT;
                    }
                    regs[dst]   <<= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                case KIRA_EBPF_RSH:
                    if (rhs >= 64U) {
                        return KIRA_EBPF_ERR_INVALID_SHIFT;
                    }
                    regs[dst]   >>= rhs;
                    kinds[dst]    = KIRA_EBPF_REGKIND_SCALAR;
                    ctx_offs[dst] = 0;
                    break;
                default:
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            pc++;
        } else if (cls == KIRA_EBPF_JMP) {
            const uint8_t op  = (uint8_t)(in->code & KIRA_EBPF_OP_MASK);
            const uint8_t src = (uint8_t)(in->code & KIRA_EBPF_SRC_MASK);

            if (op == KIRA_EBPF_EXIT) {
                *out_ret = regs[KIRA_EBPF_REG_0];
                if (out_steps != NULL) {
                    *out_steps = steps;
                }
                return KIRA_EBPF_OK;
            }

            if (op == KIRA_EBPF_JA) {
                pc = (size_t)((int64_t)pc + 1 + (int64_t)in->off);
                continue;
            }

            const uint64_t lhs = regs[in->dst_reg];
            const uint64_t rhs = (src == KIRA_EBPF_X)
                               ? regs[in->src_reg]
                               : (uint64_t)(int64_t)in->imm;
            bool take = false;
            switch (op) {
                case KIRA_EBPF_JEQ: take = (lhs == rhs); break;
                case KIRA_EBPF_JNE: take = (lhs != rhs); break;
                case KIRA_EBPF_JGT: take = (lhs > rhs);  break;
                case KIRA_EBPF_JGE: take = (lhs >= rhs); break;
                default:
                    return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            pc = take ? (size_t)((int64_t)pc + 1 + (int64_t)in->off) : (pc + 1U);
        } else if (cls == KIRA_EBPF_LDX) {
            const uint8_t size_field = (uint8_t)(in->code & KIRA_EBPF_SIZE_MASK);
            const size_t  width      = kira_ebpf_ldx_size_bytes(size_field);
            if (width == 0U) {
                return KIRA_EBPF_ERR_INVALID_OPCODE;
            }
            if (ctx_bytes == NULL || kinds[in->src_reg] != KIRA_EBPF_REGKIND_CTX) {
                return KIRA_EBPF_ERR_INVALID_CTX_PTR;
            }

            int64_t byte_off = 0;
            if (!kira_ebpf_add_i64(ctx_offs[in->src_reg], (int64_t)in->off, &byte_off)) {
                return KIRA_EBPF_ERR_OOB_MEM;
            }
            if (byte_off < 0 || (uint64_t)byte_off > (uint64_t)ctx_len ||
                (uint64_t)width > ((uint64_t)ctx_len - (uint64_t)byte_off)) {
                return KIRA_EBPF_ERR_OOB_MEM;
            }

            regs[in->dst_reg]     = kira_ebpf_read_le(ctx_bytes, (size_t)byte_off, width);
            kinds[in->dst_reg]    = KIRA_EBPF_REGKIND_SCALAR;
            ctx_offs[in->dst_reg] = 0;
            pc++;
        } else {
            return KIRA_EBPF_ERR_INVALID_OPCODE;
        }
    }

    return KIRA_EBPF_ERR_NO_EXIT;
}

/*
 * Map an ALU64 opcode nibble to its disassembly mnemonic, or NULL if invalid.
 *
 * Contract:
 *   requires:   Any uint8_t op.
 *   ensures:    Returns static NUL-terminated mnemonic or NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no side effects.
 */
static const char *kira_ebpf_alu64_mnemonic(uint8_t op) {
    switch (op) {
        case KIRA_EBPF_ADD: return "add64";
        case KIRA_EBPF_SUB: return "sub64";
        case KIRA_EBPF_MUL: return "mul64";
        case KIRA_EBPF_DIV: return "div64";
        case KIRA_EBPF_OR:  return "or64";
        case KIRA_EBPF_AND: return "and64";
        case KIRA_EBPF_LSH: return "lsh64";
        case KIRA_EBPF_RSH: return "rsh64";
        case KIRA_EBPF_XOR: return "xor64";
        case KIRA_EBPF_MOV: return "mov64";
        default:            return NULL;
    }
}

/*
 * Map a conditional JMP opcode nibble to its disassembly mnemonic, or NULL if invalid.
 *
 * Contract:
 *   requires:   Any uint8_t op.
 *   ensures:    Returns static NUL-terminated mnemonic or NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no side effects.
 */
static const char *kira_ebpf_jmp_mnemonic(uint8_t op) {
    switch (op) {
        case KIRA_EBPF_JEQ: return "jeq";
        case KIRA_EBPF_JGT: return "jgt";
        case KIRA_EBPF_JGE: return "jge";
        case KIRA_EBPF_JNE: return "jne";
        default:            return NULL;
    }
}

/*
 * Map an LDX size field to its disassembly mnemonic, or NULL if invalid.
 *
 * Contract:
 *   requires:   Any uint8_t size_field.
 *   ensures:    Returns static NUL-terminated mnemonic or NULL.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no side effects.
 */
static const char *kira_ebpf_ldx_mnemonic(uint8_t size_field) {
    switch (size_field) {
        case KIRA_EBPF_B:  return "ldxb";
        case KIRA_EBPF_H:  return "ldxh";
        case KIRA_EBPF_W:  return "ldxw";
        case KIRA_EBPF_DW: return "ldxdw";
        default:           return NULL;
    }
}

/*
 * Disassemble a single eBPF instruction into a caller-supplied text buffer.
 *
 * Contract:
 *   requires:   insn == NULL || readable; buf == NULL || buf[0..buf_size-1] writable.
 *   ensures:    Returns -1 if insn == NULL, buf == NULL, or buf_size == 0;
 *               otherwise formats mnemonic into buf and returns snprintf() length.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Writes buf[0..buf_size-1]; no allocation or I/O.
 */
int kira_ebpf_disasm_insn(
    const kira_ebpf_insn_t *insn,
    char                   *buf,
    size_t                  buf_size
) {
    if (insn == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }

    const uint8_t cls = (uint8_t)(insn->code & KIRA_EBPF_CLASS_MASK);

    if (cls == KIRA_EBPF_ALU64) {
        const uint8_t     op   = (uint8_t)(insn->code & KIRA_EBPF_OP_MASK);
        const uint8_t     src  = (uint8_t)(insn->code & KIRA_EBPF_SRC_MASK);
        const char       *mnem = kira_ebpf_alu64_mnemonic(op);
        if (mnem != NULL) {
            if (src == KIRA_EBPF_X) {
                return snprintf(buf, buf_size, "%s r%u, r%u",
                                mnem, (unsigned)insn->dst_reg, (unsigned)insn->src_reg);
            }
            return snprintf(buf, buf_size, "%s r%u, %d",
                            mnem, (unsigned)insn->dst_reg, (int)insn->imm);
        }
    } else if (cls == KIRA_EBPF_JMP) {
        const uint8_t op  = (uint8_t)(insn->code & KIRA_EBPF_OP_MASK);
        const uint8_t src = (uint8_t)(insn->code & KIRA_EBPF_SRC_MASK);

        if (op == KIRA_EBPF_EXIT && src == KIRA_EBPF_K) {
            return snprintf(buf, buf_size, "exit");
        }
        if (op == KIRA_EBPF_JA && src == KIRA_EBPF_K) {
            return snprintf(buf, buf_size, "ja %+d", (int)insn->off);
        }
        const char *mnem = kira_ebpf_jmp_mnemonic(op);
        if (mnem != NULL) {
            if (src == KIRA_EBPF_X) {
                return snprintf(buf, buf_size, "%s r%u, r%u, %+d",
                                mnem, (unsigned)insn->dst_reg, (unsigned)insn->src_reg, (int)insn->off);
            }
            return snprintf(buf, buf_size, "%s r%u, %d, %+d",
                            mnem, (unsigned)insn->dst_reg, (int)insn->imm, (int)insn->off);
        }
    } else if (cls == KIRA_EBPF_LDX) {
        const uint8_t mode = (uint8_t)(insn->code & KIRA_EBPF_MODE_MASK);
        const uint8_t size = (uint8_t)(insn->code & KIRA_EBPF_SIZE_MASK);
        const char   *mnem = kira_ebpf_ldx_mnemonic(size);
        if (mode == KIRA_EBPF_MEM && mnem != NULL) {
            if (insn->off >= 0) {
                return snprintf(buf, buf_size, "%s r%u, [r%u+%d]",
                                mnem, (unsigned)insn->dst_reg, (unsigned)insn->src_reg, (int)insn->off);
            }
            return snprintf(buf, buf_size, "%s r%u, [r%u%d]",
                            mnem, (unsigned)insn->dst_reg, (unsigned)insn->src_reg, (int)insn->off);
        }
    }

    return snprintf(buf, buf_size, "unknown (code=0x%02x, dst=%u, src=%u, off=%d, imm=%d)",
                    (unsigned)insn->code, (unsigned)insn->dst_reg, (unsigned)insn->src_reg,
                    (int)insn->off, (int)insn->imm);
}
