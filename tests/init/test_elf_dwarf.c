#include "kira_elf_dwarf.h"

#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Tiny binary builder helpers for constructing real DWARF v4 & v5 blobs
 * ------------------------------------------------------------------------- */

typedef struct {
    uint8_t data[2048];
    size_t  len;
} test_buf_t;

static void tb_u8(test_buf_t *b, uint8_t v) {
    assert(b->len + 1U <= sizeof(b->data));
    b->data[b->len++] = v;
}

static void tb_u16(test_buf_t *b, uint16_t v) {
    tb_u8(b, (uint8_t)(v & 0xFFU));
    tb_u8(b, (uint8_t)((v >> 8) & 0xFFU));
}

static void tb_u32(test_buf_t *b, uint32_t v) {
    tb_u8(b, (uint8_t)(v & 0xFFU));
    tb_u8(b, (uint8_t)((v >> 8) & 0xFFU));
    tb_u8(b, (uint8_t)((v >> 16) & 0xFFU));
    tb_u8(b, (uint8_t)((v >> 24) & 0xFFU));
}

static void tb_u64(test_buf_t *b, uint64_t v) {
    for (size_t i = 0; i < 8U; ++i) {
        tb_u8(b, (uint8_t)((v >> (i * 8U)) & 0xFFU));
    }
}

static void tb_cstr(test_buf_t *b, const char *s) {
    size_t n = strlen(s) + 1U;
    assert(b->len + n <= sizeof(b->data));
    memcpy(b->data + b->len, s, n);
    b->len += n;
}

static void tb_uleb(test_buf_t *b, uint64_t v) {
    do {
        uint8_t byte = (uint8_t)(v & 0x7FU);
        v >>= 7U;
        if (v != 0U) {
            byte |= 0x80U;
        }
        tb_u8(b, byte);
    } while (v != 0U);
}

static void tb_sleb(test_buf_t *b, int64_t v) {
    for (;;) {
        uint8_t byte = (uint8_t)(v & 0x7F);
        v >>= 7;
        bool done = ((v == 0 && (byte & 0x40U) == 0U) ||
                     (v == -1 && (byte & 0x40U) != 0U));
        if (!done) {
            byte |= 0x80U;
        }
        tb_u8(b, byte);
        if (done) {
            break;
        }
    }
}

static void tb_patch_u32(test_buf_t *b, size_t at, uint32_t v) {
    b->data[at + 0U] = (uint8_t)(v & 0xFFU);
    b->data[at + 1U] = (uint8_t)((v >> 8) & 0xFFU);
    b->data[at + 2U] = (uint8_t)((v >> 16) & 0xFFU);
    b->data[at + 3U] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint8_t make_special_op(uint8_t opcode_base, int8_t line_base,
                               uint8_t line_range, uint8_t op_adv, int8_t line_inc) {
    int adjusted = (int)(line_inc - line_base) + (int)line_range * (int)op_adv;
    assert(adjusted >= 0 && adjusted + (int)opcode_base <= 255);
    return (uint8_t)(adjusted + opcode_base);
}

/* -------------------------------------------------------------------------
 * Test 1: Unsigned & Signed LEB128 (known vectors, boundaries & overflow)
 * ------------------------------------------------------------------------- */

static void test_leb128(void) {
    /* DWARF spec classic ULEB128: 624485 -> 0xE5 0x8E 0x26 */
    const uint8_t u1[] = { 0xE5U, 0x8EU, 0x26U };
    size_t off = 0U;
    uint64_t uval = 0U;
    assert(kira_dwarf_uleb128(u1, sizeof(u1), &off, &uval) == KIRA_DWARF_OK);
    assert(uval == 624485ULL);
    assert(off == 3U);

    /* ULEB128 max uint64_t (10 bytes: 9x 0xFF, 0x01) */
    const uint8_t umax[] = {
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
        0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x01U
    };
    off = 0U;
    assert(kira_dwarf_uleb128(umax, sizeof(umax), &off, &uval) == KIRA_DWARF_OK);
    assert(uval == UINT64_MAX);
    assert(off == 10U);

    /* ULEB128 overflow: 10th byte has bit 1 set (0x02) */
    const uint8_t uovf1[] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
        0x80U, 0x80U, 0x80U, 0x80U, 0x02U
    };
    off = 0U;
    assert(kira_dwarf_uleb128(uovf1, sizeof(uovf1), &off, &uval) == KIRA_DWARF_ERR_OVERFLOW);
    assert(off == 0U); /* offset preserved on error */

    /* ULEB128 overflow: 11 bytes */
    const uint8_t uovf2[] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
        0x80U, 0x80U, 0x80U, 0x80U, 0x81U, 0x00U
    };
    off = 0U;
    assert(kira_dwarf_uleb128(uovf2, sizeof(uovf2), &off, &uval) == KIRA_DWARF_ERR_OVERFLOW);
    assert(off == 0U);

    /* ULEB128 truncated EOF */
    const uint8_t ueof[] = { 0xE5U, 0x8EU };
    off = 0U;
    assert(kira_dwarf_uleb128(ueof, sizeof(ueof), &off, &uval) == KIRA_DWARF_ERR_EOF);
    assert(off == 0U);

    /* DWARF spec classic SLEB128: -123456 -> 0xC0 0xBB 0x78 */
    const uint8_t s1[] = { 0xC0U, 0xBBU, 0x78U };
    int64_t sval = 0;
    off = 0U;
    assert(kira_dwarf_sleb128(s1, sizeof(s1), &off, &sval) == KIRA_DWARF_OK);
    assert(sval == -123456LL);
    assert(off == 3U);

    /* SLEB128 -1 -> 0x7F */
    const uint8_t s_neg1[] = { 0x7FU };
    off = 0U;
    assert(kira_dwarf_sleb128(s_neg1, sizeof(s_neg1), &off, &sval) == KIRA_DWARF_OK);
    assert(sval == -1LL);

    /* SLEB128 INT64_MAX & INT64_MIN round-trip */
    test_buf_t sb;
    memset(&sb, 0, sizeof(sb));
    tb_sleb(&sb, INT64_MAX);
    tb_sleb(&sb, INT64_MIN);
    off = 0U;
    assert(kira_dwarf_sleb128(sb.data, sb.len, &off, &sval) == KIRA_DWARF_OK);
    assert(sval == INT64_MAX);
    assert(kira_dwarf_sleb128(sb.data, sb.len, &off, &sval) == KIRA_DWARF_OK);
    assert(sval == INT64_MIN);
    assert(off == sb.len);

    /* SLEB128 10th-byte sign-mismatch overflow */
    const uint8_t sovf[] = {
        0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
        0x80U, 0x80U, 0x80U, 0x80U, 0x01U /* bit 0=1, bits 1..6=0 -> invalid */
    };
    off = 0U;
    assert(kira_dwarf_sleb128(sovf, sizeof(sovf), &off, &sval) == KIRA_DWARF_ERR_OVERFLOW);
    assert(off == 0U);
}

/* -------------------------------------------------------------------------
 * Test 2: DWARF v4 Complete Unit + Standard/Extended/Special Opcodes + RIP
 * ------------------------------------------------------------------------- */

static void test_dwarf_v4_unit_and_symbolize(void) {
    test_buf_t b;
    memset(&b, 0, sizeof(b));

    const uint8_t opcode_base = 13U;
    const int8_t  line_base   = -5;
    const uint8_t line_range  = 14U;

    /* Unit header */
    size_t unit_len_pos = b.len;
    tb_u32(&b, 0U);                 /* unit_length placeholder */
    tb_u16(&b, 4U);                 /* DWARF v4 */
    size_t hdr_len_pos = b.len;
    tb_u32(&b, 0U);                 /* header_length placeholder */
    size_t hdr_start = b.len;

    tb_u8(&b, 1U);                  /* min_inst_len = 1 */
    tb_u8(&b, 1U);                  /* max_ops_per_inst = 1 */
    tb_u8(&b, 1U);                  /* default_is_stmt = 1 */
    tb_u8(&b, (uint8_t)line_base);  /* line_base = -5 */
    tb_u8(&b, line_range);          /* line_range = 14 */
    tb_u8(&b, opcode_base);         /* opcode_base = 13 */

    /* standard_opcode_lengths[1..12] */
    const uint8_t std_lens[12] = { 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1 };
    for (size_t i = 0; i < 12U; ++i) {
        tb_u8(&b, std_lens[i]);
    }

    /* Include directories (1-based) */
    tb_cstr(&b, "src");             /* dir 1 */
    tb_cstr(&b, "include");         /* dir 2 */
    tb_u8(&b, 0U);                  /* end dirs */

    /* File names (1-based) */
    tb_cstr(&b, "kernel_main.c");   /* file 1 -> src/kernel_main.c */
    tb_uleb(&b, 1U); tb_uleb(&b, 0U); tb_uleb(&b, 0U);
    tb_cstr(&b, "spinlock.h");      /* file 2 -> include/spinlock.h */
    tb_uleb(&b, 2U); tb_uleb(&b, 0U); tb_uleb(&b, 0U);
    tb_u8(&b, 0U);                  /* end files */

    tb_patch_u32(&b, hdr_len_pos, (uint32_t)(b.len - hdr_start));

    /* --- Line-number bytecode program --- */
    /* 1) DW_LNE_set_address 0x401000 */
    tb_u8(&b, 0U);
    tb_uleb(&b, 9U);
    tb_u8(&b, KIRA_DWARF_LNE_SET_ADDRESS);
    tb_u64(&b, 0x401000ULL);

    /* 2) DW_LNS_advance_line +41 -> line = 42, then DW_LNS_copy -> row[0] */
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_LINE);
    tb_sleb(&b, 41);
    tb_u8(&b, KIRA_DWARF_LNS_COPY);

    /* 3) Special opcode: op_adv = 4 (+4 bytes -> 0x401004), line_inc = +3 (-> 45) -> row[1] */
    tb_u8(&b, make_special_op(opcode_base, line_base, line_range, 4U, 3));

    /* 4) Switch to file 2 (spinlock.h), advance_pc +12 (-> 0x401010), advance_line -35 (-> 10), copy -> row[2] */
    tb_u8(&b, KIRA_DWARF_LNS_SET_FILE);
    tb_uleb(&b, 2U);
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_PC);
    tb_uleb(&b, 12U);
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_LINE);
    tb_sleb(&b, -35);
    tb_u8(&b, KIRA_DWARF_LNS_COPY);

    /* 5) DW_LNS_const_add_pc: (255 - 13) / 14 = 17 -> 0x401021, then special op (op_adv=3 -> 0x401024, line_inc=+2 -> 12) -> row[3] */
    tb_u8(&b, KIRA_DWARF_LNS_CONST_ADD_PC);
    tb_u8(&b, make_special_op(opcode_base, line_base, line_range, 3U, 2));

    /* 6) Advance PC +12 (-> 0x401030) and DW_LNE_end_sequence -> row[4] */
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_PC);
    tb_uleb(&b, 12U);
    tb_u8(&b, 0U);
    tb_uleb(&b, 1U);
    tb_u8(&b, KIRA_DWARF_LNE_END_SEQUENCE);

    tb_patch_u32(&b, unit_len_pos, (uint32_t)(b.len - (unit_len_pos + 4U)));

    /* Decode unit */
    size_t off = 0U;
    kira_dwarf_line_unit_t unit;
    assert(kira_dwarf_decode_unit(b.data, b.len, &off, 8U, &unit) == KIRA_DWARF_OK);
    assert(off == b.len);
    assert(unit.header.version == 4U);
    assert(unit.row_count == 5U);

    assert(unit.rows[0].address == 0x401000ULL && unit.rows[0].file_idx == 1U && unit.rows[0].line == 42U);
    assert(unit.rows[1].address == 0x401004ULL && unit.rows[1].file_idx == 1U && unit.rows[1].line == 45U);
    assert(unit.rows[2].address == 0x401010ULL && unit.rows[2].file_idx == 2U && unit.rows[2].line == 10U);
    assert(unit.rows[3].address == 0x401024ULL && unit.rows[3].file_idx == 2U && unit.rows[3].line == 12U);
    assert(unit.rows[4].address == 0x401030ULL && (unit.rows[4].flags & KIRA_DWARF_ROW_END_SEQUENCE) != 0U);

    /* Crash RIP symbolization queries */
    kira_dwarf_loc_t loc;
    char fmt[128];

    /* Exact row start */
    assert(kira_dwarf_symbolize_rip(&unit, 0x401000ULL, &loc) == KIRA_DWARF_OK);
    assert(loc.line == 42U && strcmp(loc.file_path, "src/kernel_main.c") == 0);
    assert(kira_dwarf_format_loc(&loc, fmt, sizeof(fmt)) == KIRA_DWARF_OK);
    assert(strcmp(fmt, "src/kernel_main.c:42") == 0);

    /* Mid-instruction crash RIP inside [0x401004, 0x401010) */
    assert(kira_dwarf_symbolize_rip(&unit, 0x40100BULL, &loc) == KIRA_DWARF_OK);
    assert(loc.line == 45U && strcmp(loc.file_path, "src/kernel_main.c") == 0);

    /* Inlined header crash RIP inside [0x401010, 0x401024) */
    assert(kira_dwarf_symbolize_rip(&unit, 0x401018ULL, &loc) == KIRA_DWARF_OK);
    assert(loc.line == 10U && strcmp(loc.file_path, "include/spinlock.h") == 0);

    /* After const_add_pc inside [0x401024, 0x401030) */
    assert(kira_dwarf_symbolize_rip(&unit, 0x40102FULL, &loc) == KIRA_DWARF_OK);
    assert(loc.line == 12U && strcmp(loc.file_path, "include/spinlock.h") == 0);

    /* Exclusive upper bound (end_sequence) and before sequence must return NOT_FOUND */
    assert(kira_dwarf_symbolize_rip(&unit, 0x401030ULL, &loc) == KIRA_DWARF_ERR_NOT_FOUND);
    assert(kira_dwarf_symbolize_rip(&unit, 0x400FFFULL, &loc) == KIRA_DWARF_ERR_NOT_FOUND);
}

/* -------------------------------------------------------------------------
 * Test 3: DWARF v5 Multi-Unit Section & 0-Based File Table Symbolization
 * ------------------------------------------------------------------------- */

static void test_dwarf_v5_section(void) {
    test_buf_t b;
    memset(&b, 0, sizeof(b));

    const uint8_t opcode_base = 13U;
    const int8_t  line_base   = -5;
    const uint8_t line_range  = 14U;

    size_t unit_len_pos = b.len;
    tb_u32(&b, 0U);                 /* unit_length */
    tb_u16(&b, 5U);                 /* DWARF v5 */
    tb_u8(&b, 8U);                  /* address_size = 8 */
    tb_u8(&b, 0U);                  /* segment_selector_size = 0 */
    size_t hdr_len_pos = b.len;
    tb_u32(&b, 0U);                 /* header_length */
    size_t hdr_start = b.len;

    tb_u8(&b, 1U);                  /* min_inst_len */
    tb_u8(&b, 1U);                  /* max_ops_per_inst */
    tb_u8(&b, 1U);                  /* default_is_stmt */
    tb_u8(&b, (uint8_t)line_base);
    tb_u8(&b, line_range);
    tb_u8(&b, opcode_base);
    const uint8_t std_lens[12] = { 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1 };
    for (size_t i = 0; i < 12U; ++i) {
        tb_u8(&b, std_lens[i]);
    }

    /* DWARF v5 directories: 1 format (PATH, STRING), 2 entries */
    tb_u8(&b, 1U);
    tb_uleb(&b, KIRA_DWARF_LNCT_PATH);
    tb_uleb(&b, KIRA_DWARF_FORM_STRING);
    tb_uleb(&b, 2U);
    tb_cstr(&b, "/kiraos/kernel");  /* dir 0 */
    tb_cstr(&b, "/kiraos/mm");      /* dir 1 */

    /* DWARF v5 files: 2 formats (PATH/STRING, DIR_IDX/UDATA), 2 entries */
    tb_u8(&b, 2U);
    tb_uleb(&b, KIRA_DWARF_LNCT_PATH);
    tb_uleb(&b, KIRA_DWARF_FORM_STRING);
    tb_uleb(&b, KIRA_DWARF_LNCT_DIRECTORY_INDEX);
    tb_uleb(&b, KIRA_DWARF_FORM_UDATA);
    tb_uleb(&b, 2U);
    tb_cstr(&b, "panic.c"); tb_uleb(&b, 0U); /* file 0 */
    tb_cstr(&b, "vmm.c");   tb_uleb(&b, 1U); /* file 1 */

    tb_patch_u32(&b, hdr_len_pos, (uint32_t)(b.len - hdr_start));

    /* Sequence 1: file 0 (panic.c) at 0xFFFF800000100000 */
    tb_u8(&b, 0U); tb_uleb(&b, 9U); tb_u8(&b, KIRA_DWARF_LNE_SET_ADDRESS);
    tb_u64(&b, 0xFFFF800000100000ULL);
    tb_u8(&b, KIRA_DWARF_LNS_SET_FILE); tb_uleb(&b, 0U);
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_LINE); tb_sleb(&b, 99); /* line 100 */
    tb_u8(&b, KIRA_DWARF_LNS_COPY);
    tb_u8(&b, make_special_op(opcode_base, line_base, line_range, 8U, 5)); /* +8B, line 105 */
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_PC); tb_uleb(&b, 8U);
    tb_u8(&b, 0U); tb_uleb(&b, 1U); tb_u8(&b, KIRA_DWARF_LNE_END_SEQUENCE);

    /* Sequence 2 (state reset!): file 1 (default after reset -> vmm.c) at 0xFFFF800000200000 */
    tb_u8(&b, 0U); tb_uleb(&b, 9U); tb_u8(&b, KIRA_DWARF_LNE_SET_ADDRESS);
    tb_u64(&b, 0xFFFF800000200000ULL);
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_LINE); tb_sleb(&b, 249); /* line 250 */
    tb_u8(&b, KIRA_DWARF_LNS_COPY);
    tb_u8(&b, KIRA_DWARF_LNS_ADVANCE_PC); tb_uleb(&b, 16U);
    tb_u8(&b, 0U); tb_uleb(&b, 1U); tb_u8(&b, KIRA_DWARF_LNE_END_SEQUENCE);

    tb_patch_u32(&b, unit_len_pos, (uint32_t)(b.len - (unit_len_pos + 4U)));

    kira_dwarf_loc_t loc;
    char fmt[128];

    assert(kira_dwarf_symbolize_section(b.data, b.len, 8U,
                                        0xFFFF80000010000AULL, &loc) == KIRA_DWARF_OK);
    assert(kira_dwarf_format_loc(&loc, fmt, sizeof(fmt)) == KIRA_DWARF_OK);
    assert(strcmp(fmt, "/kiraos/kernel/panic.c:105") == 0);

    assert(kira_dwarf_symbolize_section(b.data, b.len, 8U,
                                        0xFFFF800000200004ULL, &loc) == KIRA_DWARF_OK);
    assert(kira_dwarf_format_loc(&loc, fmt, sizeof(fmt)) == KIRA_DWARF_OK);
    assert(strcmp(fmt, "/kiraos/mm/vmm.c:250") == 0);
}

/* -------------------------------------------------------------------------
 * Test 4: Standalone kira_dwarf_run_line_prog & Error Guards
 * ------------------------------------------------------------------------- */

static void test_direct_state_machine_and_errors(void) {
    kira_dwarf_line_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version          = 4U;
    hdr.address_size     = 8U;
    hdr.min_inst_len     = 2U;
    hdr.max_ops_per_inst = 1U;
    hdr.default_is_stmt  = 1U;
    hdr.line_base        = -5;
    hdr.line_range       = 14U;
    hdr.opcode_base      = 13U;

    /* Program with 32-bit set_address + special op + end_sequence */
    test_buf_t p;
    memset(&p, 0, sizeof(p));
    tb_u8(&p, 0U); tb_uleb(&p, 5U); tb_u8(&p, KIRA_DWARF_LNE_SET_ADDRESS);
    tb_u32(&p, 0x08048000U);
    tb_u8(&p, KIRA_DWARF_LNS_COPY);
    /* min_inst_len=2, op_adv=3 -> +6 bytes (0x08048006), line_inc=+4 -> line 5 */
    tb_u8(&p, make_special_op(13U, -5, 14U, 3U, 4));
    tb_u8(&p, 0U); tb_uleb(&p, 1U); tb_u8(&p, KIRA_DWARF_LNE_END_SEQUENCE);

    kira_dwarf_line_row_t rows[8];
    size_t row_cnt = 0U;
    assert(kira_dwarf_run_line_prog(&hdr, p.data, p.len, rows, 8U, &row_cnt) == KIRA_DWARF_OK);
    assert(row_cnt == 3U);
    assert(rows[0].address == 0x08048000ULL && rows[0].line == 1U);
    assert(rows[1].address == 0x08048006ULL && rows[1].line == 5U);
    assert((rows[2].flags & KIRA_DWARF_ROW_END_SEQUENCE) != 0U);

    /* Capacity guard */
    assert(kira_dwarf_run_line_prog(&hdr, p.data, p.len, rows, 2U, &row_cnt) == KIRA_DWARF_ERR_CAPACITY);

    /* Malformed header guard (line_range == 0) */
    hdr.line_range = 0U;
    assert(kira_dwarf_run_line_prog(&hdr, p.data, p.len, rows, 8U, &row_cnt) == KIRA_DWARF_ERR_MALFORMED);
}

int main(void) {
    test_leb128();
    test_dwarf_v4_unit_and_symbolize();
    test_dwarf_v5_section();
    test_direct_state_machine_and_errors();

    printf("PASS: test_elf_dwarf (LEB128 bounds/overflow, DWARF v4/v5 state machine, crash RIP symbolizer)\n");
    return 0;
}
