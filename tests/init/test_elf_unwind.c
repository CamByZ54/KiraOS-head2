#include "kira_elf_unwind.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Tiny binary buffer builder for constructing real .eh_frame test images
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t data[1024];
    size_t  len;
} eh_buf_t;

static void emit_u8(eh_buf_t *b, uint8_t v)
{
    assert(b->len + 1U <= sizeof(b->data));
    b->data[b->len++] = v;
}

static void emit_u32_le(eh_buf_t *b, uint32_t v)
{
    assert(b->len + 4U <= sizeof(b->data));
    b->data[b->len++] = (uint8_t)(v & 0xFFU);
    b->data[b->len++] = (uint8_t)((v >> 8U) & 0xFFU);
    b->data[b->len++] = (uint8_t)((v >> 16U) & 0xFFU);
    b->data[b->len++] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void emit_u64_le(eh_buf_t *b, uint64_t v)
{
    emit_u32_le(b, (uint32_t)(v & 0xFFFFFFFFU));
    emit_u32_le(b, (uint32_t)(v >> 32U));
}

static void patch_u32_le(eh_buf_t *b, size_t off, uint32_t v)
{
    assert(off + 4U <= b->len);
    b->data[off + 0U] = (uint8_t)(v & 0xFFU);
    b->data[off + 1U] = (uint8_t)((v >> 8U) & 0xFFU);
    b->data[off + 2U] = (uint8_t)((v >> 16U) & 0xFFU);
    b->data[off + 3U] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void emit_uleb128(eh_buf_t *b, uint64_t v)
{
    do {
        uint8_t byte = (uint8_t)(v & 0x7FU);
        v >>= 7U;
        if (v != 0U) {
            byte |= 0x80U;
        }
        emit_u8(b, byte);
    } while (v != 0U);
}

static void emit_sleb128(eh_buf_t *b, int64_t v)
{
    bool more = true;
    while (more) {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        bool sign_bit = (byte & 0x40U) != 0U;
        if ((v == 0 && !sign_bit) || (v == -1 && sign_bit)) {
            more = false;
        } else {
            byte |= 0x80U;
        }
        emit_u8(b, byte);
    }
}

static void emit_cstr(eh_buf_t *b, const char *s)
{
    size_t n = strlen(s);
    for (size_t i = 0U; i <= n; ++i) {
        emit_u8(b, (uint8_t)s[i]);
    }
}

/* -------------------------------------------------------------------------
 * Test 1: ULEB128 / SLEB128 decoders & edge cases
 * ------------------------------------------------------------------------- */

static void test_leb128(void)
{
    const uint8_t u_bytes[] = { 0x00, 0x7F, 0x80, 0x01, 0xE5, 0x8E, 0x26 };
    size_t off = 0U;
    uint64_t uval = 0U;

    assert(kira_unwind_uleb128(u_bytes, sizeof(u_bytes), &off, &uval) == KIRA_UNWIND_OK);
    assert(uval == 0U && off == 1U);

    assert(kira_unwind_uleb128(u_bytes, sizeof(u_bytes), &off, &uval) == KIRA_UNWIND_OK);
    assert(uval == 127U && off == 2U);

    assert(kira_unwind_uleb128(u_bytes, sizeof(u_bytes), &off, &uval) == KIRA_UNWIND_OK);
    assert(uval == 128U && off == 4U);

    assert(kira_unwind_uleb128(u_bytes, sizeof(u_bytes), &off, &uval) == KIRA_UNWIND_OK);
    assert(uval == 624485U && off == 7U);

    /* SLEB128: -8 (0x78), -123456 (0xC0, 0xBB, 0x78), +63 (0x3F) */
    const uint8_t s_bytes[] = { 0x78, 0xC0, 0xBB, 0x78, 0x3F };
    off = 0U;
    int64_t sval = 0;

    assert(kira_unwind_sleb128(s_bytes, sizeof(s_bytes), &off, &sval) == KIRA_UNWIND_OK);
    assert(sval == -8 && off == 1U);

    assert(kira_unwind_sleb128(s_bytes, sizeof(s_bytes), &off, &sval) == KIRA_UNWIND_OK);
    assert(sval == -123456 && off == 4U);

    assert(kira_unwind_sleb128(s_bytes, sizeof(s_bytes), &off, &sval) == KIRA_UNWIND_OK);
    assert(sval == 63 && off == 5U);

    /* Truncated LEB128 leaves offset untouched */
    const uint8_t bad_eof[] = { 0x80, 0x81 };
    off = 0U;
    assert(kira_unwind_uleb128(bad_eof, sizeof(bad_eof), &off, &uval) == KIRA_UNWIND_ERR_EOF);
    assert(off == 0U);
    assert(kira_unwind_sleb128(bad_eof, sizeof(bad_eof), &off, &sval) == KIRA_UNWIND_ERR_EOF);
    assert(off == 0U);
}

/* -------------------------------------------------------------------------
 * Test 2: Full x86_64 .eh_frame parsing, FDE lookup & CFA evaluation
 * ------------------------------------------------------------------------- */

static void test_eh_frame_and_cfa(void)
{
    const uint64_t eh_vaddr = 0x402000ULL;
    eh_buf_t b;
    memset(&b, 0, sizeof(b));

    /* --- CIE #0 (v1, "zR", pcrel|sdata4 = 0x1B) --- */
    size_t cie0_off = b.len;
    emit_u32_le(&b, 0U); /* placeholder length */
    emit_u32_le(&b, 0U); /* CIE_id = 0 */
    emit_u8(&b, 1U);     /* version = 1 */
    emit_cstr(&b, "zR"); /* augmentation */
    emit_uleb128(&b, 1U);  /* code_align_factor = 1 */
    emit_sleb128(&b, -8);  /* data_align_factor = -8 */
    emit_u8(&b, (uint8_t)KIRA_UNWIND_REG_RIP); /* return_address_reg = 16 */
    emit_uleb128(&b, 1U);  /* aug data length = 1 */
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_PE_PCREL | KIRA_UNWIND_PE_SDATA4)); /* 0x1B */
    /* Initial CFA instructions: def_cfa rsp(7), 8; offset rip(16), 1 (=> CFA-8); nop */
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA);
    emit_uleb128(&b, KIRA_UNWIND_REG_RSP);
    emit_uleb128(&b, 8U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_OFFSET | KIRA_UNWIND_REG_RIP));
    emit_uleb128(&b, 1U);
    emit_u8(&b, KIRA_UNWIND_CFA_NOP);
    patch_u32_le(&b, cie0_off, (uint32_t)(b.len - (cie0_off + 4U)));

    /* --- FDE #0 (function at 0x401000 .. 0x401030, frame-pointer prologue) --- */
    size_t fde0_off = b.len;
    emit_u32_le(&b, 0U); /* placeholder length */
    size_t fde0_cie_ptr_off = b.len;
    emit_u32_le(&b, (uint32_t)(fde0_cie_ptr_off - cie0_off));
    /* pc_begin (pcrel sdata4): target 0x401000 */
    size_t fde0_pc_field = b.len;
    int32_t fde0_rel = (int32_t)((int64_t)0x401000ULL - (int64_t)(eh_vaddr + fde0_pc_field));
    emit_u32_le(&b, (uint32_t)fde0_rel);
    /* pc_range = 0x30 */
    emit_u32_le(&b, 0x30U);
    /* FDE augmentation data length = 0 */
    emit_uleb128(&b, 0U);
    /* CFA bytecode:
     * +0x01 (0x401001): def_cfa_offset 16; offset rbp(6), 2 (=> CFA - 16)
     * +0x03 (0x401004): def_cfa_register rbp(6)
     * +0x04 (0x401008): offset rbx(3), 3 (=> CFA - 24)
     * +0x20 (0x401028): def_cfa rsp(7), 8; restore rbp(6)
     */
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 1U));
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA_OFFSET);
    emit_uleb128(&b, 16U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_OFFSET | KIRA_UNWIND_REG_RBP));
    emit_uleb128(&b, 2U);

    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 3U));
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA_REGISTER);
    emit_uleb128(&b, KIRA_UNWIND_REG_RBP);

    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 4U));
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_OFFSET | KIRA_UNWIND_REG_RBX));
    emit_uleb128(&b, 3U);

    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 0x20U));
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA);
    emit_uleb128(&b, KIRA_UNWIND_REG_RSP);
    emit_uleb128(&b, 8U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_RESTORE | KIRA_UNWIND_REG_RBP));
    emit_u8(&b, KIRA_UNWIND_CFA_NOP);
    patch_u32_le(&b, fde0_off, (uint32_t)(b.len - (fde0_off + 4U)));

    /* --- FDE #1 (frameless function at 0x401040 .. 0x401060, remember/restore state) --- */
    size_t fde1_off = b.len;
    emit_u32_le(&b, 0U);
    size_t fde1_cie_ptr_off = b.len;
    emit_u32_le(&b, (uint32_t)(fde1_cie_ptr_off - cie0_off));
    size_t fde1_pc_field = b.len;
    int32_t fde1_rel = (int32_t)((int64_t)0x401040ULL - (int64_t)(eh_vaddr + fde1_pc_field));
    emit_u32_le(&b, (uint32_t)fde1_rel);
    emit_u32_le(&b, 0x20U);
    emit_uleb128(&b, 0U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 4U));  /* 0x401044 */
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA_OFFSET);
    emit_uleb128(&b, 48U);
    emit_u8(&b, KIRA_UNWIND_CFA_REMEMBER_STATE);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 10U)); /* 0x40104E */
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA_OFFSET);
    emit_uleb128(&b, 8U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_ADVANCE_LOC | 6U));  /* 0x401054 */
    emit_u8(&b, KIRA_UNWIND_CFA_RESTORE_STATE);
    patch_u32_le(&b, fde1_off, (uint32_t)(b.len - (fde1_off + 4U)));

    /* --- CIE #1 (v3, no augmentation, 64-bit absptr) --- */
    size_t cie1_off = b.len;
    emit_u32_le(&b, 0U);
    emit_u32_le(&b, 0U); /* CIE_id = 0 */
    emit_u8(&b, 3U);     /* version = 3 */
    emit_cstr(&b, "");   /* empty augmentation */
    emit_uleb128(&b, 1U);
    emit_sleb128(&b, -8);
    emit_uleb128(&b, KIRA_UNWIND_REG_RIP);
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA);
    emit_uleb128(&b, KIRA_UNWIND_REG_RSP);
    emit_uleb128(&b, 8U);
    emit_u8(&b, (uint8_t)(KIRA_UNWIND_CFA_OFFSET | KIRA_UNWIND_REG_RIP));
    emit_uleb128(&b, 1U);
    patch_u32_le(&b, cie1_off, (uint32_t)(b.len - (cie1_off + 4U)));

    /* --- FDE #2 (kernel high-half address 0xFFFFFFFF80002000 .. +0x100) --- */
    size_t fde2_off = b.len;
    emit_u32_le(&b, 0U);
    size_t fde2_cie_ptr_off = b.len;
    emit_u32_le(&b, (uint32_t)(fde2_cie_ptr_off - cie1_off));
    emit_u64_le(&b, 0xFFFFFFFF80002000ULL);
    emit_u64_le(&b, 0x100ULL);
    emit_u8(&b, KIRA_UNWIND_CFA_ADVANCE_LOC1);
    emit_u8(&b, 0x80U); /* +128 bytes => 0xFFFFFFFF80002080 */
    emit_u8(&b, KIRA_UNWIND_CFA_DEF_CFA_OFFSET);
    emit_uleb128(&b, 64U);
    patch_u32_le(&b, fde2_off, (uint32_t)(b.len - (fde2_off + 4U)));

    /* Terminator record (length = 0) */
    emit_u32_le(&b, 0U);

    /* Parse .eh_frame */
    kira_unwind_table_t table;
    assert(kira_unwind_parse_eh_frame(b.data, b.len, eh_vaddr, &table) == KIRA_UNWIND_OK);
    assert(table.cie_count == 2U);
    assert(table.fde_count == 3U);

    /* Verify CIE #0 metadata */
    assert(table.cies[0].version == 1U);
    assert(strcmp(table.cies[0].augmentation, "zR") == 0);
    assert(table.cies[0].code_align_factor == 1U);
    assert(table.cies[0].data_align_factor == -8);
    assert(table.cies[0].return_address_reg == KIRA_UNWIND_REG_RIP);
    assert(table.cies[0].fde_encoding == 0x1BU);

    /* Verify CIE #1 metadata */
    assert(table.cies[1].version == 3U);
    assert(strcmp(table.cies[1].augmentation, "") == 0);
    assert(table.cies[1].fde_encoding == KIRA_UNWIND_PE_ABSPTR);

    /* Verify FDE lookups */
    assert(kira_unwind_find_fde(&table, 0x400FFFULL) == NULL);
    assert(kira_unwind_find_fde(&table, 0x401030ULL) == NULL); /* exclusive end */
    assert(kira_unwind_find_fde(&table, 0x40103FULL) == NULL); /* gap */

    const kira_unwind_fde_t *f0 = kira_unwind_find_fde(&table, 0x401000ULL);
    assert(f0 != NULL && f0->pc_begin == 0x401000ULL && f0->pc_range == 0x30ULL);
    assert(kira_unwind_find_fde(&table, 0x40102FULL) == f0);

    const kira_unwind_fde_t *f1 = kira_unwind_find_fde(&table, 0x40104EULL);
    assert(f1 != NULL && f1->pc_begin == 0x401040ULL && f1->pc_range == 0x20ULL);

    const kira_unwind_fde_t *f2 = kira_unwind_find_fde(&table, 0xFFFFFFFF80002090ULL);
    assert(f2 != NULL && f2->pc_begin == 0xFFFFFFFF80002000ULL && f2->pc_range == 0x100ULL);

    /* Evaluate CFA across FDE #0 prologue, body, and epilogue */
    kira_unwind_cfa_state_t st;

    /* At entry 0x401000: CFA = rsp + 8, rip = [CFA - 8], rbp = undefined */
    assert(kira_unwind_eval_cfa(&table, f0, 0x401000ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 8);
    assert(st.regs[KIRA_UNWIND_REG_RIP].kind == KIRA_UNWIND_RULE_OFFSET);
    assert(st.regs[KIRA_UNWIND_REG_RIP].offset == -8);
    assert(st.regs[KIRA_UNWIND_REG_RBP].kind == KIRA_UNWIND_RULE_UNDEFINED);

    /* At 0x401001 (after push %rbp): CFA = rsp + 16, rbp = [CFA - 16] */
    assert(kira_unwind_eval_cfa(&table, f0, 0x401001ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 16);
    assert(st.regs[KIRA_UNWIND_REG_RBP].kind == KIRA_UNWIND_RULE_OFFSET);
    assert(st.regs[KIRA_UNWIND_REG_RBP].offset == -16);

    /* At 0x401004 (after mov %rsp, %rbp): CFA = rbp + 16 */
    assert(kira_unwind_eval_cfa(&table, f0, 0x401004ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RBP && st.cfa_offset == 16);
    assert(st.regs[KIRA_UNWIND_REG_RBX].kind == KIRA_UNWIND_RULE_UNDEFINED);

    /* At 0x401015 (function body): CFA = rbp + 16, rbx = [CFA - 24], rbp = [CFA - 16], rip = [CFA - 8] */
    const kira_unwind_fde_t *resolved_fde = NULL;
    assert(kira_unwind_resolve_pc(&table, 0x401015ULL, &resolved_fde, &st) == KIRA_UNWIND_OK);
    assert(resolved_fde == f0);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RBP && st.cfa_offset == 16);
    assert(st.regs[KIRA_UNWIND_REG_RBX].kind == KIRA_UNWIND_RULE_OFFSET);
    assert(st.regs[KIRA_UNWIND_REG_RBX].offset == -24);
    assert(st.regs[KIRA_UNWIND_REG_RBP].offset == -16);
    assert(st.regs[KIRA_UNWIND_REG_RIP].offset == -8);

    /* At 0x40102A (epilogue): CFA = rsp + 8, rbp restored to undefined */
    assert(kira_unwind_eval_cfa(&table, f0, 0x40102AULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 8);
    assert(st.regs[KIRA_UNWIND_REG_RBP].kind == KIRA_UNWIND_RULE_UNDEFINED);

    /* Evaluate FDE #1 remember_state / restore_state */
    assert(kira_unwind_eval_cfa(&table, f1, 0x401048ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 48);

    assert(kira_unwind_eval_cfa(&table, f1, 0x401050ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 8);

    assert(kira_unwind_eval_cfa(&table, f1, 0x401058ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 48);

    /* Evaluate FDE #2 (64-bit kernel address + DW_CFA_advance_loc1) */
    assert(kira_unwind_eval_cfa(&table, f2, 0xFFFFFFFF80002010ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 8);

    assert(kira_unwind_eval_cfa(&table, f2, 0xFFFFFFFF80002090ULL, &st) == KIRA_UNWIND_OK);
    assert(st.cfa_reg == KIRA_UNWIND_REG_RSP && st.cfa_offset == 64);

    /* Register name helper */
    assert(strcmp(kira_unwind_reg_name(KIRA_UNWIND_REG_RBP), "rbp") == 0);
    assert(strcmp(kira_unwind_reg_name(KIRA_UNWIND_REG_RSP), "rsp") == 0);
    assert(strcmp(kira_unwind_reg_name(KIRA_UNWIND_REG_RIP), "rip") == 0);
    assert(strcmp(kira_unwind_reg_name(99U), "unknown") == 0);
}

/* -------------------------------------------------------------------------
 * Test 3: Malformed / truncated / invalid inputs
 * ------------------------------------------------------------------------- */

static void test_error_handling(void)
{
    kira_unwind_table_t table;

    /* NULL args */
    assert(kira_unwind_parse_eh_frame(NULL, 0U, 0U, &table) == KIRA_UNWIND_ERR_ARGS);
    assert(kira_unwind_find_fde(NULL, 0x401000ULL) == NULL);

    /* Truncated record length */
    const uint8_t trunc_len[] = { 0x10, 0x00, 0x00, 0x00, 0x00, 0x00 };
    assert(kira_unwind_parse_eh_frame(trunc_len, sizeof(trunc_len), 0U, &table) == KIRA_UNWIND_ERR_EOF);

    /* FDE with invalid backward CIE_pointer */
    const uint8_t bad_cie_ptr[] = {
        0x08, 0x00, 0x00, 0x00, /* length = 8 */
        0x20, 0x00, 0x00, 0x00, /* CIE_pointer = 32 (> offset 4) */
        0x00, 0x00, 0x00, 0x00
    };
    assert(kira_unwind_parse_eh_frame(bad_cie_ptr, sizeof(bad_cie_ptr), 0U, &table) == KIRA_UNWIND_ERR_MALFORMED);

    /* Unsupported CIE version */
    const uint8_t bad_ver[] = {
        0x08, 0x00, 0x00, 0x00, /* length = 8 */
        0x00, 0x00, 0x00, 0x00, /* CIE_id = 0 */
        0x09, 0x00, 0x01, 0x78  /* version = 9 */
    };
    assert(kira_unwind_parse_eh_frame(bad_ver, sizeof(bad_ver), 0U, &table) == KIRA_UNWIND_ERR_UNSUPPORTED);
}

int main(void)
{
    test_leb128();
    test_eh_frame_and_cfa();
    test_error_handling();

    printf("PASS: test_elf_unwind (LEB128, .eh_frame CIE/FDE parser, CFA decoder, FDE lookup, error checks)\n");
    return 0;
}
