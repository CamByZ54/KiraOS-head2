#include "kira_ebpf_elf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

static void test_struct_layout(void) {
    CHECK(sizeof(kira_ebpf_insn_t) == 8U, "kira_ebpf_insn_t is exactly 8 bytes");
    kira_ebpf_insn_t insn = KIRA_EBPF_ALU64_REG(KIRA_EBPF_ADD, KIRA_EBPF_REG_3, KIRA_EBPF_REG_7);
    CHECK(insn.code == (uint8_t)(KIRA_EBPF_ALU64 | KIRA_EBPF_ADD | KIRA_EBPF_X), "ALU64_REG code");
    CHECK(insn.dst_reg == 3U && insn.src_reg == 7U, "4-bit dst_reg and src_reg fields");
    CHECK(insn.off == 0 && insn.imm == 0, "ALU64_REG off and imm are zero");
}

static void test_verifier_safety(void) {
    kira_ebpf_verify_info_t info;

    /* 1. NULL and length bounds */
    CHECK(kira_ebpf_verify(NULL, 1U, &info) == KIRA_EBPF_ERR_INVALID_ARG, "reject NULL program");
    kira_ebpf_insn_t exit_only[1] = { KIRA_EBPF_EXIT_INSN() };
    CHECK(kira_ebpf_verify(exit_only, 0U, &info) == KIRA_EBPF_ERR_PROG_LENGTH, "reject zero-length program");
    CHECK(kira_ebpf_verify(exit_only, KIRA_EBPF_MAX_INSNS + 1U, &info) == KIRA_EBPF_ERR_PROG_LENGTH, "reject oversized program");
    CHECK(kira_ebpf_verify(exit_only, 1U, &info) == KIRA_EBPF_OK, "accept minimal BPF_EXIT program");

    /* 2. Invalid register numbers (> 10) */
    kira_ebpf_insn_t bad_dst[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, 11U, 1),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(bad_dst, 2U, &info) == KIRA_EBPF_ERR_INVALID_REG, "reject dst_reg == 11");
    CHECK(info.error_pc == 0U, "error_pc reported for bad dst_reg");

    kira_ebpf_insn_t bad_src[2] = {
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 12U),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(bad_src, 2U, &info) == KIRA_EBPF_ERR_INVALID_REG, "reject src_reg == 12");

    /* 3. Forbid writes to R10 (frame pointer) */
    kira_ebpf_insn_t write_r10_alu[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_10, 8),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(write_r10_alu, 2U, &info) == KIRA_EBPF_ERR_RO_FRAME_PTR, "reject ALU64 write to R10");

    kira_ebpf_insn_t write_r10_ldx[2] = {
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_DW, KIRA_EBPF_REG_10, KIRA_EBPF_REG_1, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(write_r10_ldx, 2U, &info) == KIRA_EBPF_ERR_RO_FRAME_PTR, "reject LDX_MEM write to R10");

    /* Reading R10 is allowed */
    kira_ebpf_insn_t read_r10[2] = {
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, KIRA_EBPF_REG_10),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(read_r10, 2U, &info) == KIRA_EBPF_OK, "allow reading R10");

    /* 4. Backward and out-of-bounds jumps (DAG guarantee) */
    kira_ebpf_insn_t back_ja[2] = {
        KIRA_EBPF_JMP_A(-1),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(back_ja, 2U, &info) == KIRA_EBPF_ERR_BACKWARD_JUMP, "reject backward JA");

    kira_ebpf_insn_t back_jeq[3] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 0),
        KIRA_EBPF_JMP_IMM(KIRA_EBPF_JEQ, KIRA_EBPF_REG_0, 0, -2),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(back_jeq, 3U, &info) == KIRA_EBPF_ERR_BACKWARD_JUMP, "reject backward conditional JMP");

    kira_ebpf_insn_t oob_jmp[2] = {
        KIRA_EBPF_JMP_A(1),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(oob_jmp, 2U, &info) == KIRA_EBPF_ERR_JUMP_OOB, "reject out-of-bounds jump");

    /* 5. Require BPF_EXIT termination */
    kira_ebpf_insn_t no_exit[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_0, 2)
    };
    CHECK(kira_ebpf_verify(no_exit, 2U, &info) == KIRA_EBPF_ERR_NO_EXIT, "reject program without BPF_EXIT");

    /* 6. Reject divide-by-zero immediate */
    kira_ebpf_insn_t div_zero[3] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 100),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_DIV, KIRA_EBPF_REG_0, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_verify(div_zero, 3U, &info) == KIRA_EBPF_ERR_DIV_BY_ZERO, "reject divide-by-zero immediate");
    CHECK(info.error_pc == 1U, "error_pc reported for divide-by-zero");

    /* 7. Enforce unused imm == 0 / src_reg == 0 reserved fields */
    kira_ebpf_insn_t bad_alu_imm_src[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 1),
        KIRA_EBPF_EXIT_INSN()
    };
    bad_alu_imm_src[0].src_reg = KIRA_EBPF_REG_2;
    CHECK(kira_ebpf_verify(bad_alu_imm_src, 2U, &info) == KIRA_EBPF_ERR_INVALID_OPCODE,
          "reject ALU64_IMM with non-zero src_reg");

    kira_ebpf_insn_t bad_alu_reg_imm[2] = {
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_ADD, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1),
        KIRA_EBPF_EXIT_INSN()
    };
    bad_alu_reg_imm[0].imm = 42;
    CHECK(kira_ebpf_verify(bad_alu_reg_imm, 2U, &info) == KIRA_EBPF_ERR_INVALID_OPCODE,
          "reject ALU64_REG with non-zero imm");

    kira_ebpf_insn_t bad_jmp_imm_src[2] = {
        KIRA_EBPF_JMP_IMM(KIRA_EBPF_JEQ, KIRA_EBPF_REG_0, 0, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    bad_jmp_imm_src[0].src_reg = KIRA_EBPF_REG_3;
    CHECK(kira_ebpf_verify(bad_jmp_imm_src, 2U, &info) == KIRA_EBPF_ERR_INVALID_OPCODE,
          "reject JMP_IMM with non-zero src_reg");

    kira_ebpf_insn_t bad_jmp_reg_imm[2] = {
        KIRA_EBPF_JMP_REG(KIRA_EBPF_JNE, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    bad_jmp_reg_imm[0].imm = 7;
    CHECK(kira_ebpf_verify(bad_jmp_reg_imm, 2U, &info) == KIRA_EBPF_ERR_INVALID_OPCODE,
          "reject JMP_REG with non-zero imm");
}

static void test_vm_alu64_all_ops(void) {
    /* Exercise MOV, ADD, SUB, MUL, DIV, AND, OR, XOR, LSH, RSH (both IMM and REG) */
    const kira_ebpf_insn_t prog[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 10),         /* r0 = 10 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_0, 20),         /* r0 = 30 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_SUB, KIRA_EBPF_REG_0, 6),          /* r0 = 24 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MUL, KIRA_EBPF_REG_0, 3),          /* r0 = 72 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_DIV, KIRA_EBPF_REG_0, 4),          /* r0 = 18 (0x12) */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_OR,  KIRA_EBPF_REG_0, 0x05),       /* r0 = 0x17 (23) */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_AND, KIRA_EBPF_REG_0, 0x0F),       /* r0 = 0x07 (7) */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_XOR, KIRA_EBPF_REG_0, 0x03),       /* r0 = 0x04 (4) */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_LSH, KIRA_EBPF_REG_0, 4),          /* r0 = 64 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_RSH, KIRA_EBPF_REG_0, 2),          /* r0 = 16 */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 5),          /* r2 = 5 */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MUL, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2), /* r0 = 80 */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_ADD, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2), /* r0 = 85 */
        KIRA_EBPF_EXIT_INSN()
    };
    uint64_t ret   = 0U;
    uint32_t steps = 0U;
    kira_ebpf_status_t st = kira_ebpf_exec(prog, sizeof(prog) / sizeof(prog[0]), NULL, 0U, &ret, &steps);
    CHECK(st == KIRA_EBPF_OK, "ALU64 full suite executes cleanly");
    CHECK(ret == 85U, "ALU64 result == 85");
    CHECK(steps == 14U, "ALU64 step count == 14");

    /* Runtime register divide-by-zero protection */
    const kira_ebpf_insn_t rt_div0[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 99),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 0),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_DIV, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(rt_div0, 4U, NULL, 0U, &ret, NULL) == KIRA_EBPF_ERR_DIV_BY_ZERO,
          "runtime DIV by zero register returns KIRA_EBPF_ERR_DIV_BY_ZERO");

    /* Runtime ALU64_REG shift bounds (rhs >= 64 rejected with KIRA_EBPF_ERR_INVALID_SHIFT) */
    const kira_ebpf_insn_t rt_lsh_64[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 64),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_LSH, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(rt_lsh_64, 4U, NULL, 0U, &ret, NULL) == KIRA_EBPF_ERR_INVALID_SHIFT,
          "runtime ALU64_REG LSH with rhs == 64 returns KIRA_EBPF_ERR_INVALID_SHIFT");

    const kira_ebpf_insn_t rt_rsh_100[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 128),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 100),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_RSH, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(rt_rsh_100, 4U, NULL, 0U, &ret, NULL) == KIRA_EBPF_ERR_INVALID_SHIFT,
          "runtime ALU64_REG RSH with rhs == 100 returns KIRA_EBPF_ERR_INVALID_SHIFT");

    const kira_ebpf_insn_t rt_lsh_63[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 63),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_LSH, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(rt_lsh_63, 4U, NULL, 0U, &ret, NULL) == KIRA_EBPF_OK && ret == (1ULL << 63),
          "runtime ALU64_REG LSH with rhs == 63 succeeds");
}

static void test_vm_jumps_and_ctx_ldx(void) {
    /* Context packet: [proto:u8=6 (TCP), pad:u8=0, port:u16=443, len:u32=1500, magic:u64=0x1122334455667788] */
    uint8_t pkt[16];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 6U;                  /* offset 0: u8 = 6 */
    pkt[2] = (uint8_t)(443 & 0xFF);
    pkt[3] = (uint8_t)((443 >> 8) & 0xFF); /* offset 2: u16 = 443 */
    uint32_t plen = 1500U;
    memcpy(&pkt[4], &plen, sizeof(plen));  /* offset 4: u32 = 1500 */
    uint64_t magic = 0x1122334455667788ULL;
    memcpy(&pkt[8], &magic, sizeof(magic)); /* offset 8: u64 = magic */

    /*
     * Packet filter:
     *   r2 = *(u8 *)(r1 + 0)
     *   if r2 != 6 goto drop
     *   r3 = *(u16 *)(r1 + 2)
     *   if r3 == 443 goto check_len
     *   ja drop
     * check_len:
     *   r4 = *(u32 *)(r1 + 4)
     *   if r4 > 1000 goto check_ge
     *   ja drop
     * check_ge:
     *   if r4 >= 1500 goto accept
     * drop:
     *   r0 = 0
     *   exit
     * accept:
     *   r0 = *(u64 *)(r1 + 8)
     *   exit
     */
    const kira_ebpf_insn_t filter[] = {
        /* 0 */  KIRA_EBPF_LDX_MEM(KIRA_EBPF_B,  KIRA_EBPF_REG_2, KIRA_EBPF_REG_1, 0),
        /* 1 */  KIRA_EBPF_JMP_IMM(KIRA_EBPF_JNE, KIRA_EBPF_REG_2, 6, 7),      /* -> 9 (drop) */
        /* 2 */  KIRA_EBPF_LDX_MEM(KIRA_EBPF_H,  KIRA_EBPF_REG_3, KIRA_EBPF_REG_1, 2),
        /* 3 */  KIRA_EBPF_JMP_IMM(KIRA_EBPF_JEQ, KIRA_EBPF_REG_3, 443, 1),    /* -> 5 (check_len) */
        /* 4 */  KIRA_EBPF_JMP_A(4),                                           /* -> 9 (drop) */
        /* 5 */  KIRA_EBPF_LDX_MEM(KIRA_EBPF_W,  KIRA_EBPF_REG_4, KIRA_EBPF_REG_1, 4),
        /* 6 */  KIRA_EBPF_JMP_IMM(KIRA_EBPF_JGT, KIRA_EBPF_REG_4, 1000, 1),   /* -> 8 (check_ge) */
        /* 7 */  KIRA_EBPF_JMP_A(1),                                           /* -> 9 (drop) */
        /* 8 */  KIRA_EBPF_JMP_IMM(KIRA_EBPF_JGE, KIRA_EBPF_REG_4, 1500, 2),   /* -> 11 (accept) */
        /* 9 */  KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 0),
        /* 10 */ KIRA_EBPF_EXIT_INSN(),
        /* 11 */ KIRA_EBPF_LDX_MEM(KIRA_EBPF_DW, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1, 8),
        /* 12 */ KIRA_EBPF_EXIT_INSN()
    };

    uint64_t ret = 0U;
    CHECK(kira_ebpf_exec(filter, sizeof(filter) / sizeof(filter[0]), pkt, sizeof(pkt), &ret, NULL) == KIRA_EBPF_OK,
          "packet filter accepts matching TCP:443 packet");
    CHECK(ret == magic, "LDX_MEM DW returns exact 64-bit magic value");

    /* Mutate protocol to UDP (17) -> should drop and return 0 */
    pkt[0] = 17U;
    CHECK(kira_ebpf_exec(filter, sizeof(filter) / sizeof(filter[0]), pkt, sizeof(pkt), &ret, NULL) == KIRA_EBPF_OK,
          "packet filter executes drop path for UDP");
    CHECK(ret == 0U, "packet filter returns 0 on drop");

    /* Pointer arithmetic on context pointer (MOV + ADD + LDX_MEM) */
    const kira_ebpf_insn_t ptr_arith[] = {
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, KIRA_EBPF_REG_1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_2, 4),
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_W, KIRA_EBPF_REG_0, KIRA_EBPF_REG_2, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(ptr_arith, 4U, pkt, sizeof(pkt), &ret, NULL) == KIRA_EBPF_OK,
          "LDX_MEM via derived context pointer succeeds");
    CHECK(ret == 1500U, "derived context pointer reads 1500");

    /* Out-of-bounds context read must be blocked */
    const kira_ebpf_insn_t oob_read[] = {
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_DW, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1, 12),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(oob_read, 2U, pkt, sizeof(pkt), &ret, NULL) == KIRA_EBPF_ERR_OOB_MEM,
          "LDX_MEM out-of-bounds read rejected");

    /* Dereferencing a scalar register as a pointer must be blocked */
    const kira_ebpf_insn_t forged_ptr[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_3, 0x1000),
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_W, KIRA_EBPF_REG_0, KIRA_EBPF_REG_3, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(forged_ptr, 3U, pkt, sizeof(pkt), &ret, NULL) == KIRA_EBPF_ERR_INVALID_CTX_PTR,
          "LDX_MEM from forged scalar register rejected");

    /* INT64_MAX ctx offset wrap-around on ALU64_ADD must return KIRA_EBPF_ERR_OOB_MEM */
    const kira_ebpf_insn_t ctx_add_wrap[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_LSH, KIRA_EBPF_REG_2, 63),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_SUB, KIRA_EBPF_REG_2, 1),          /* r2 = INT64_MAX */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_3, KIRA_EBPF_REG_1),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_ADD, KIRA_EBPF_REG_3, KIRA_EBPF_REG_2), /* ctx_off = INT64_MAX */
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_3, 1),          /* wrap -> OOB_MEM */
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(ctx_add_wrap, sizeof(ctx_add_wrap) / sizeof(ctx_add_wrap[0]), pkt, sizeof(pkt), &ret, NULL)
          == KIRA_EBPF_ERR_OOB_MEM,
          "INT64_MAX ctx offset wrap on ALU64_ADD returns KIRA_EBPF_ERR_OOB_MEM");

    /* INT64_MAX ctx offset wrap-around on LDX_MEM (ctx_offs + in->off) must return KIRA_EBPF_ERR_OOB_MEM */
    const kira_ebpf_insn_t ctx_ldx_wrap[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_LSH, KIRA_EBPF_REG_2, 63),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_SUB, KIRA_EBPF_REG_2, 1),          /* r2 = INT64_MAX */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_3, KIRA_EBPF_REG_1),
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_ADD, KIRA_EBPF_REG_3, KIRA_EBPF_REG_2), /* ctx_off = INT64_MAX */
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_B, KIRA_EBPF_REG_0, KIRA_EBPF_REG_3, 1),  /* INT64_MAX + 1 wrap */
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(ctx_ldx_wrap, sizeof(ctx_ldx_wrap) / sizeof(ctx_ldx_wrap[0]), pkt, sizeof(pkt), &ret, NULL)
          == KIRA_EBPF_ERR_OOB_MEM,
          "INT64_MAX ctx offset wrap on LDX_MEM returns KIRA_EBPF_ERR_OOB_MEM");

    /* Signed ctx offset underflow/overflow on ALU64_SUB must return KIRA_EBPF_ERR_OOB_MEM */
    const kira_ebpf_insn_t ctx_sub_wrap[] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_2, 1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_LSH, KIRA_EBPF_REG_2, 63),         /* r2 = INT64_MIN */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_MOV, KIRA_EBPF_REG_3, KIRA_EBPF_REG_1),
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_3, 1),          /* ctx_off = 1 */
        KIRA_EBPF_ALU64_REG(KIRA_EBPF_SUB, KIRA_EBPF_REG_3, KIRA_EBPF_REG_2), /* 1 - INT64_MIN overflow */
        KIRA_EBPF_EXIT_INSN()
    };
    CHECK(kira_ebpf_exec(ctx_sub_wrap, sizeof(ctx_sub_wrap) / sizeof(ctx_sub_wrap[0]), pkt, sizeof(pkt), &ret, NULL)
          == KIRA_EBPF_ERR_OOB_MEM,
          "signed ctx offset wrap on ALU64_SUB returns KIRA_EBPF_ERR_OOB_MEM");
}

static void test_disassembler(void) {
    char buf[128];
    kira_ebpf_insn_t in;

    in = KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_0, 42);
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "mov64 r0, 42") == 0,
          "disasm mov64 imm");

    in = KIRA_EBPF_ALU64_REG(KIRA_EBPF_XOR, KIRA_EBPF_REG_2, KIRA_EBPF_REG_3);
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "xor64 r2, r3") == 0,
          "disasm xor64 reg");

    in = KIRA_EBPF_LDX_MEM(KIRA_EBPF_DW, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1, 8);
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "ldxdw r0, [r1+8]") == 0,
          "disasm ldxdw");

    in = KIRA_EBPF_JMP_IMM(KIRA_EBPF_JGE, KIRA_EBPF_REG_4, 1500, 2);
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "jge r4, 1500, +2") == 0,
          "disasm jge imm");

    in = KIRA_EBPF_JMP_A(4);
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "ja +4") == 0,
          "disasm ja");

    in = KIRA_EBPF_EXIT_INSN();
    CHECK(kira_ebpf_disasm_insn(&in, buf, sizeof(buf)) > 0 && strcmp(buf, "exit") == 0,
          "disasm exit");

    CHECK(kira_ebpf_disasm_insn(NULL, buf, sizeof(buf)) == -1, "disasm rejects NULL insn");
    CHECK(strcmp(kira_ebpf_status_str(KIRA_EBPF_OK), "OK") == 0, "status_str OK");
}

int main(void) {
    test_struct_layout();
    test_verifier_safety();
    test_vm_alu64_all_ops();
    test_vm_jumps_and_ctx_ldx();
    test_disassembler();

    if (g_fail != 0) {
        fprintf(stderr, "FAIL: test_ebpf_elf (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }

    printf("PASS: test_ebpf_elf (%d assertions)\n", g_pass);
    return 0;
}
