#include "kira_elf_dwarf.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal little-endian & string helpers
 * ------------------------------------------------------------------------- */

static int read_u8(const uint8_t *buf, size_t limit, size_t *pos, uint8_t *out) {
    if (*pos >= limit) {
        return KIRA_DWARF_ERR_EOF;
    }
    *out = buf[*pos];
    (*pos)++;
    return KIRA_DWARF_OK;
}

static int read_u16_le(const uint8_t *buf, size_t limit, size_t *pos, uint16_t *out) {
    if (limit - *pos < 2U) {
        return KIRA_DWARF_ERR_EOF;
    }
    size_t p = *pos;
    *out = (uint16_t)((uint16_t)buf[p] | ((uint16_t)buf[p + 1U] << 8));
    *pos = p + 2U;
    return KIRA_DWARF_OK;
}

static int read_u32_le(const uint8_t *buf, size_t limit, size_t *pos, uint32_t *out) {
    if (limit - *pos < 4U) {
        return KIRA_DWARF_ERR_EOF;
    }
    size_t p = *pos;
    *out = (uint32_t)buf[p]
         | ((uint32_t)buf[p + 1U] << 8)
         | ((uint32_t)buf[p + 2U] << 16)
         | ((uint32_t)buf[p + 3U] << 24);
    *pos = p + 4U;
    return KIRA_DWARF_OK;
}

static int read_u64_le(const uint8_t *buf, size_t limit, size_t *pos, uint64_t *out) {
    if (limit - *pos < 8U) {
        return KIRA_DWARF_ERR_EOF;
    }
    size_t p = *pos;
    uint64_t v = 0;
    for (size_t i = 0; i < 8U; ++i) {
        v |= ((uint64_t)buf[p + i]) << (i * 8U);
    }
    *out = v;
    *pos = p + 8U;
    return KIRA_DWARF_OK;
}

static int read_cstr(const uint8_t *buf, size_t limit, size_t *pos,
                     char *dst, size_t dst_cap) {
    size_t p = *pos;
    size_t start = p;
    while (p < limit && buf[p] != 0U) {
        p++;
    }
    if (p >= limit) {
        return KIRA_DWARF_ERR_EOF;
    }
    size_t slen = p - start;
    if (dst != NULL && dst_cap > 0U) {
        size_t copy_len = (slen < dst_cap - 1U) ? slen : (dst_cap - 1U);
        if (copy_len > 0U) {
            memcpy(dst, buf + start, copy_len);
        }
        dst[copy_len] = '\0';
    }
    *pos = p + 1U; /* consume NUL terminator */
    return KIRA_DWARF_OK;
}

/* -------------------------------------------------------------------------
 * LEB128 Decoders (Unsigned & Signed) with Bounds & Shift-Overflow Guards
 * ------------------------------------------------------------------------- */

int kira_dwarf_uleb128(const uint8_t *buf, size_t len,
                       size_t *offset, uint64_t *out_val) {
    if (buf == NULL || offset == NULL || out_val == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }

    size_t pos = *offset;
    uint64_t result = 0U;
    unsigned int shift = 0U;

    for (;;) {
        if (pos >= len) {
            return KIRA_DWARF_ERR_EOF;
        }
        uint8_t byte = buf[pos++];

        if (shift == 63U) {
            /* 10th byte: only bit 0 fits into uint64_t and continuation must be 0 */
            if ((byte & 0x80U) != 0U || (byte & 0x7EU) != 0U) {
                return KIRA_DWARF_ERR_OVERFLOW;
            }
            result |= ((uint64_t)(byte & 0x01U)) << 63U;
            break;
        }

        result |= ((uint64_t)(byte & 0x7FU)) << shift;
        if ((byte & 0x80U) == 0U) {
            break;
        }
        shift += 7U;
    }

    *offset = pos;
    *out_val = result;
    return KIRA_DWARF_OK;
}

int kira_dwarf_sleb128(const uint8_t *buf, size_t len,
                       size_t *offset, int64_t *out_val) {
    if (buf == NULL || offset == NULL || out_val == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }

    size_t pos = *offset;
    uint64_t uval = 0U;
    unsigned int shift = 0U;
    uint8_t byte = 0U;

    for (;;) {
        if (pos >= len) {
            return KIRA_DWARF_ERR_EOF;
        }
        byte = buf[pos++];

        if (shift == 63U) {
            /* 10th byte: continuation must be 0, and bits 1..6 must match sign bit 0 */
            if ((byte & 0x80U) != 0U) {
                return KIRA_DWARF_ERR_OVERFLOW;
            }
            uint8_t low7 = (uint8_t)(byte & 0x7FU);
            if (low7 != 0x00U && low7 != 0x7FU) {
                return KIRA_DWARF_ERR_OVERFLOW;
            }
            uval |= ((uint64_t)(byte & 0x01U)) << 63U;
            shift = 64U;
            break;
        }

        uval |= ((uint64_t)(byte & 0x7FU)) << shift;
        shift += 7U;
        if ((byte & 0x80U) == 0U) {
            break;
        }
    }

    if (shift < 64U && (byte & 0x40U) != 0U) {
        uval |= (~0ULL << shift);
    }

    int64_t sval = 0;
    memcpy(&sval, &uval, sizeof(sval));
    *offset = pos;
    *out_val = sval;
    return KIRA_DWARF_OK;
}

/* -------------------------------------------------------------------------
 * DWARF v5 Content Descriptor Helpers
 * ------------------------------------------------------------------------- */

typedef struct {
    uint64_t content_type;
    uint64_t form;
} dwarf_v5_fmt_t;

static int parse_v5_form_u64(const uint8_t *buf, size_t limit, size_t *pos,
                             uint64_t form, uint64_t *out_u64) {
    uint8_t  v8  = 0U;
    uint16_t v16 = 0U;
    uint32_t v32 = 0U;
    int rc = KIRA_DWARF_OK;

    switch (form) {
        case KIRA_DWARF_FORM_DATA1:
            rc = read_u8(buf, limit, pos, &v8);
            if (rc == KIRA_DWARF_OK) { *out_u64 = v8; }
            return rc;
        case KIRA_DWARF_FORM_DATA2:
            rc = read_u16_le(buf, limit, pos, &v16);
            if (rc == KIRA_DWARF_OK) { *out_u64 = v16; }
            return rc;
        case KIRA_DWARF_FORM_DATA4:
            rc = read_u32_le(buf, limit, pos, &v32);
            if (rc == KIRA_DWARF_OK) { *out_u64 = v32; }
            return rc;
        case KIRA_DWARF_FORM_DATA8:
            return read_u64_le(buf, limit, pos, out_u64);
        case KIRA_DWARF_FORM_UDATA:
            return kira_dwarf_uleb128(buf, limit, pos, out_u64);
        case KIRA_DWARF_FORM_DATA16:
            if (limit - *pos < 16U) {
                return KIRA_DWARF_ERR_EOF;
            }
            *pos += 16U;
            *out_u64 = 0U;
            return KIRA_DWARF_OK;
        case KIRA_DWARF_FORM_STRING:
            rc = read_cstr(buf, limit, pos, NULL, 0U);
            if (rc == KIRA_DWARF_OK) { *out_u64 = 0U; }
            return rc;
        default:
            return KIRA_DWARF_ERR_UNSUPPORTED;
    }
}

static int parse_v5_tables(const uint8_t *buf, size_t hdr_end, size_t *pos,
                           kira_dwarf_line_header_t *hdr) {
    /* Directories */
    uint8_t dir_fmt_cnt = 0U;
    int rc = read_u8(buf, hdr_end, pos, &dir_fmt_cnt);
    if (rc != KIRA_DWARF_OK) { return rc; }
    if (dir_fmt_cnt > 16U) { return KIRA_DWARF_ERR_UNSUPPORTED; }

    dwarf_v5_fmt_t dir_fmts[16];
    for (uint8_t i = 0; i < dir_fmt_cnt; ++i) {
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &dir_fmts[i].content_type);
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &dir_fmts[i].form);
        if (rc != KIRA_DWARF_OK) { return rc; }
    }

    uint64_t dir_cnt = 0U;
    rc = kira_dwarf_uleb128(buf, hdr_end, pos, &dir_cnt);
    if (rc != KIRA_DWARF_OK) { return rc; }

    for (uint64_t d = 0; d < dir_cnt; ++d) {
        char path_buf[KIRA_DWARF_MAX_NAME_LEN];
        path_buf[0] = '\0';

        for (uint8_t f = 0; f < dir_fmt_cnt; ++f) {
            if (dir_fmts[f].content_type == KIRA_DWARF_LNCT_PATH &&
                dir_fmts[f].form == KIRA_DWARF_FORM_STRING) {
                rc = read_cstr(buf, hdr_end, pos, path_buf, sizeof(path_buf));
                if (rc != KIRA_DWARF_OK) { return rc; }
            } else {
                uint64_t dummy = 0U;
                rc = parse_v5_form_u64(buf, hdr_end, pos, dir_fmts[f].form, &dummy);
                if (rc != KIRA_DWARF_OK) { return rc; }
            }
        }

        if (hdr->dir_count < KIRA_DWARF_MAX_DIRS) {
            memcpy(hdr->dirs[hdr->dir_count], path_buf, KIRA_DWARF_MAX_NAME_LEN);
            hdr->dir_count++;
        }
    }

    /* File names */
    uint8_t file_fmt_cnt = 0U;
    rc = read_u8(buf, hdr_end, pos, &file_fmt_cnt);
    if (rc != KIRA_DWARF_OK) { return rc; }
    if (file_fmt_cnt > 16U) { return KIRA_DWARF_ERR_UNSUPPORTED; }

    dwarf_v5_fmt_t file_fmts[16];
    for (uint8_t i = 0; i < file_fmt_cnt; ++i) {
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &file_fmts[i].content_type);
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &file_fmts[i].form);
        if (rc != KIRA_DWARF_OK) { return rc; }
    }

    uint64_t file_cnt = 0U;
    rc = kira_dwarf_uleb128(buf, hdr_end, pos, &file_cnt);
    if (rc != KIRA_DWARF_OK) { return rc; }

    for (uint64_t fi = 0; fi < file_cnt; ++fi) {
        kira_dwarf_file_entry_t ent;
        memset(&ent, 0, sizeof(ent));

        for (uint8_t f = 0; f < file_fmt_cnt; ++f) {
            if (file_fmts[f].content_type == KIRA_DWARF_LNCT_PATH &&
                file_fmts[f].form == KIRA_DWARF_FORM_STRING) {
                rc = read_cstr(buf, hdr_end, pos, ent.name, sizeof(ent.name));
                if (rc != KIRA_DWARF_OK) { return rc; }
            } else {
                uint64_t val = 0U;
                rc = parse_v5_form_u64(buf, hdr_end, pos, file_fmts[f].form, &val);
                if (rc != KIRA_DWARF_OK) { return rc; }
                if (file_fmts[f].content_type == KIRA_DWARF_LNCT_DIRECTORY_INDEX) {
                    ent.dir_idx = (uint32_t)val;
                } else if (file_fmts[f].content_type == KIRA_DWARF_LNCT_TIMESTAMP) {
                    ent.mtime = val;
                } else if (file_fmts[f].content_type == KIRA_DWARF_LNCT_SIZE) {
                    ent.size = val;
                }
            }
        }

        if (hdr->file_count < KIRA_DWARF_MAX_FILES) {
            hdr->files[hdr->file_count++] = ent;
        }
    }

    return KIRA_DWARF_OK;
}

static int parse_v4_tables(const uint8_t *buf, size_t hdr_end, size_t *pos,
                           kira_dwarf_line_header_t *hdr) {
    /* Include directories: NUL-terminated strings ending with empty string */
    for (;;) {
        if (*pos >= hdr_end) {
            return KIRA_DWARF_ERR_EOF;
        }
        if (buf[*pos] == 0U) {
            (*pos)++;
            break;
        }
        char dir_buf[KIRA_DWARF_MAX_NAME_LEN];
        int rc = read_cstr(buf, hdr_end, pos, dir_buf, sizeof(dir_buf));
        if (rc != KIRA_DWARF_OK) { return rc; }
        if (hdr->dir_count < KIRA_DWARF_MAX_DIRS) {
            memcpy(hdr->dirs[hdr->dir_count], dir_buf, KIRA_DWARF_MAX_NAME_LEN);
            hdr->dir_count++;
        }
    }

    /* File names: {name, dir_idx, mtime, size} ending with empty string */
    for (;;) {
        if (*pos >= hdr_end) {
            return KIRA_DWARF_ERR_EOF;
        }
        if (buf[*pos] == 0U) {
            (*pos)++;
            break;
        }
        kira_dwarf_file_entry_t ent;
        memset(&ent, 0, sizeof(ent));
        uint64_t dir_idx = 0U;

        int rc = read_cstr(buf, hdr_end, pos, ent.name, sizeof(ent.name));
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &dir_idx);
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &ent.mtime);
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = kira_dwarf_uleb128(buf, hdr_end, pos, &ent.size);
        if (rc != KIRA_DWARF_OK) { return rc; }

        ent.dir_idx = (uint32_t)dir_idx;
        if (hdr->file_count < KIRA_DWARF_MAX_FILES) {
            hdr->files[hdr->file_count++] = ent;
        }
    }

    return KIRA_DWARF_OK;
}

/* -------------------------------------------------------------------------
 * DWARF v4/v5 .debug_line Header Parser
 * ------------------------------------------------------------------------- */

int kira_dwarf_parse_header(const uint8_t *buf, size_t len,
                            size_t *offset, uint8_t default_addr_size,
                            kira_dwarf_line_header_t *out_hdr) {
    if (buf == NULL || offset == NULL || out_hdr == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }
    if (default_addr_size != 4U && default_addr_size != 8U) {
        return KIRA_DWARF_ERR_ARGS;
    }

    memset(out_hdr, 0, sizeof(*out_hdr));
    size_t pos = *offset;
    int rc = KIRA_DWARF_OK;

    rc = read_u32_le(buf, len, &pos, &out_hdr->unit_length);
    if (rc != KIRA_DWARF_OK) { return rc; }

    if (out_hdr->unit_length == 0xFFFFFFFFU) {
        /* 64-bit DWARF initial length is not supported */
        return KIRA_DWARF_ERR_UNSUPPORTED;
    }
    if (out_hdr->unit_length > len - pos) {
        return KIRA_DWARF_ERR_EOF;
    }
    size_t unit_end = pos + (size_t)out_hdr->unit_length;
    out_hdr->unit_end = unit_end;

    rc = read_u16_le(buf, unit_end, &pos, &out_hdr->version);
    if (rc != KIRA_DWARF_OK) { return rc; }
    if (out_hdr->version != 4U && out_hdr->version != 5U) {
        return KIRA_DWARF_ERR_UNSUPPORTED;
    }

    if (out_hdr->version == 5U) {
        rc = read_u8(buf, unit_end, &pos, &out_hdr->address_size);
        if (rc != KIRA_DWARF_OK) { return rc; }
        rc = read_u8(buf, unit_end, &pos, &out_hdr->segment_selector_size);
        if (rc != KIRA_DWARF_OK) { return rc; }
        if ((out_hdr->address_size != 4U && out_hdr->address_size != 8U) ||
            out_hdr->segment_selector_size != 0U) {
            return KIRA_DWARF_ERR_UNSUPPORTED;
        }
    } else {
        out_hdr->address_size = default_addr_size;
        out_hdr->segment_selector_size = 0U;
    }

    rc = read_u32_le(buf, unit_end, &pos, &out_hdr->header_length);
    if (rc != KIRA_DWARF_OK) { return rc; }
    if (out_hdr->header_length > unit_end - pos) {
        return KIRA_DWARF_ERR_MALFORMED;
    }
    size_t hdr_end = pos + (size_t)out_hdr->header_length;
    out_hdr->prog_offset = hdr_end;

    rc = read_u8(buf, hdr_end, &pos, &out_hdr->min_inst_len);
    if (rc != KIRA_DWARF_OK) { return rc; }
    rc = read_u8(buf, hdr_end, &pos, &out_hdr->max_ops_per_inst);
    if (rc != KIRA_DWARF_OK) { return rc; }
    rc = read_u8(buf, hdr_end, &pos, &out_hdr->default_is_stmt);
    if (rc != KIRA_DWARF_OK) { return rc; }

    uint8_t lb_raw = 0U;
    rc = read_u8(buf, hdr_end, &pos, &lb_raw);
    if (rc != KIRA_DWARF_OK) { return rc; }
    out_hdr->line_base = (int8_t)lb_raw;

    rc = read_u8(buf, hdr_end, &pos, &out_hdr->line_range);
    if (rc != KIRA_DWARF_OK) { return rc; }
    rc = read_u8(buf, hdr_end, &pos, &out_hdr->opcode_base);
    if (rc != KIRA_DWARF_OK) { return rc; }

    if (out_hdr->min_inst_len == 0U ||
        out_hdr->max_ops_per_inst == 0U ||
        out_hdr->line_range == 0U ||
        out_hdr->opcode_base == 0U) {
        return KIRA_DWARF_ERR_MALFORMED;
    }

    uint8_t std_cnt = (uint8_t)(out_hdr->opcode_base - 1U);
    if (std_cnt > hdr_end - pos) {
        return KIRA_DWARF_ERR_EOF;
    }
    for (uint8_t i = 0; i < std_cnt; ++i) {
        uint8_t olen = buf[pos++];
        if (i < KIRA_DWARF_MAX_STD_OPCODES) {
            out_hdr->std_opcode_lengths[i] = olen;
        }
    }

    if (out_hdr->version == 5U) {
        rc = parse_v5_tables(buf, hdr_end, &pos, out_hdr);
    } else {
        rc = parse_v4_tables(buf, hdr_end, &pos, out_hdr);
    }
    if (rc != KIRA_DWARF_OK) {
        return rc;
    }

    *offset = hdr_end;
    return KIRA_DWARF_OK;
}

/* -------------------------------------------------------------------------
 * DWARF v4/v5 Line-Number State Machine
 * ------------------------------------------------------------------------- */

typedef struct {
    uint64_t address;
    uint32_t op_index;
    uint32_t file;
    uint32_t line;
    uint32_t column;
    bool     is_stmt;
    bool     basic_block;
    bool     end_sequence;
    bool     prologue_end;
    bool     epilogue_beg;
    uint32_t isa;
    uint32_t discriminator;
} dwarf_sm_state_t;

static void sm_reset(dwarf_sm_state_t *st, const kira_dwarf_line_header_t *hdr) {
    st->address       = 0U;
    st->op_index      = 0U;
    st->file          = 1U;
    st->line          = 1U;
    st->column        = 0U;
    st->is_stmt       = (hdr->default_is_stmt != 0U);
    st->basic_block   = false;
    st->end_sequence  = false;
    st->prologue_end  = false;
    st->epilogue_beg  = false;
    st->isa           = 0U;
    st->discriminator = 0U;
}

static void sm_advance_pc(dwarf_sm_state_t *st,
                          const kira_dwarf_line_header_t *hdr,
                          uint64_t op_advance) {
    if (hdr->max_ops_per_inst <= 1U) {
        st->address += (uint64_t)hdr->min_inst_len * op_advance;
    } else {
        uint64_t total_ops = (uint64_t)st->op_index + op_advance;
        st->address += (uint64_t)hdr->min_inst_len * (total_ops / hdr->max_ops_per_inst);
        st->op_index = (uint32_t)(total_ops % hdr->max_ops_per_inst);
    }
}

static void sm_advance_line(dwarf_sm_state_t *st, int64_t delta) {
    int64_t next = (int64_t)st->line + delta;
    if (next < 0) {
        st->line = 0U;
    } else if (next > (int64_t)UINT32_MAX) {
        st->line = UINT32_MAX;
    } else {
        st->line = (uint32_t)next;
    }
}

static int sm_emit_row(const dwarf_sm_state_t *st,
                       kira_dwarf_line_row_t *out_rows,
                       size_t max_rows, size_t *count) {
    if (*count >= max_rows) {
        return KIRA_DWARF_ERR_CAPACITY;
    }
    kira_dwarf_line_row_t *r = &out_rows[*count];
    r->address       = st->address;
    r->file_idx      = st->file;
    r->line          = st->line;
    r->column        = st->column;
    r->isa           = st->isa;
    r->discriminator = st->discriminator;
    r->flags         = 0U;
    if (st->is_stmt)      { r->flags |= KIRA_DWARF_ROW_IS_STMT; }
    if (st->basic_block)  { r->flags |= KIRA_DWARF_ROW_BASIC_BLOCK; }
    if (st->end_sequence) { r->flags |= KIRA_DWARF_ROW_END_SEQUENCE; }
    if (st->prologue_end) { r->flags |= KIRA_DWARF_ROW_PROLOGUE_END; }
    if (st->epilogue_beg) { r->flags |= KIRA_DWARF_ROW_EPILOGUE_BEG; }
    (*count)++;
    return KIRA_DWARF_OK;
}

int kira_dwarf_run_line_prog(kira_dwarf_line_header_t *hdr,
                             const uint8_t *prog, size_t prog_len,
                             kira_dwarf_line_row_t *out_rows,
                             size_t max_rows, size_t *out_row_count) {
    if (hdr == NULL || out_rows == NULL || out_row_count == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }
    if (prog == NULL && prog_len > 0U) {
        return KIRA_DWARF_ERR_ARGS;
    }
    if (hdr->min_inst_len == 0U ||
        hdr->max_ops_per_inst == 0U ||
        hdr->line_range == 0U ||
        hdr->opcode_base == 0U) {
        return KIRA_DWARF_ERR_MALFORMED;
    }

    dwarf_sm_state_t st;
    sm_reset(&st, hdr);

    size_t pos = 0U;
    size_t count = 0U;

    while (pos < prog_len) {
        uint8_t opcode = prog[pos++];

        if (opcode == 0U) {
            /* Extended opcode: 0x00, ULEB128 length, sub-opcode, payload... */
            uint64_t ext_len = 0U;
            int rc = kira_dwarf_uleb128(prog, prog_len, &pos, &ext_len);
            if (rc != KIRA_DWARF_OK) { return rc; }
            if (ext_len == 0U) { return KIRA_DWARF_ERR_MALFORMED; }
            if (ext_len > prog_len - pos) { return KIRA_DWARF_ERR_EOF; }

            size_t ext_end = pos + (size_t)ext_len;
            uint8_t ext_op = prog[pos++];
            size_t payload_len = ext_end - pos;

            switch (ext_op) {
                case KIRA_DWARF_LNE_END_SEQUENCE:
                    st.end_sequence = true;
                    rc = sm_emit_row(&st, out_rows, max_rows, &count);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    sm_reset(&st, hdr);
                    break;

                case KIRA_DWARF_LNE_SET_ADDRESS:
                    if (payload_len == 8U) {
                        rc = read_u64_le(prog, ext_end, &pos, &st.address);
                        if (rc != KIRA_DWARF_OK) { return rc; }
                    } else if (payload_len == 4U) {
                        uint32_t addr32 = 0U;
                        rc = read_u32_le(prog, ext_end, &pos, &addr32);
                        if (rc != KIRA_DWARF_OK) { return rc; }
                        st.address = (uint64_t)addr32;
                    } else {
                        return KIRA_DWARF_ERR_MALFORMED;
                    }
                    st.op_index = 0U;
                    break;

                case KIRA_DWARF_LNE_DEFINE_FILE: {
                    kira_dwarf_file_entry_t ent;
                    memset(&ent, 0, sizeof(ent));
                    uint64_t dir_idx = 0U;
                    rc = read_cstr(prog, ext_end, &pos, ent.name, sizeof(ent.name));
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    rc = kira_dwarf_uleb128(prog, ext_end, &pos, &dir_idx);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    rc = kira_dwarf_uleb128(prog, ext_end, &pos, &ent.mtime);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    rc = kira_dwarf_uleb128(prog, ext_end, &pos, &ent.size);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    ent.dir_idx = (uint32_t)dir_idx;
                    if (hdr->file_count < KIRA_DWARF_MAX_FILES) {
                        hdr->files[hdr->file_count++] = ent;
                    }
                    break;
                }

                case KIRA_DWARF_LNE_SET_DISCRIMINATOR: {
                    uint64_t disc = 0U;
                    rc = kira_dwarf_uleb128(prog, ext_end, &pos, &disc);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.discriminator = (uint32_t)disc;
                    break;
                }

                default:
                    /* Skip unknown extended opcode payload cleanly */
                    break;
            }
            pos = ext_end;
        } else if (opcode < hdr->opcode_base) {
            /* Standard opcode */
            uint64_t uarg = 0U;
            int64_t  sarg = 0;
            uint16_t farg = 0U;
            int rc = KIRA_DWARF_OK;

            switch (opcode) {
                case KIRA_DWARF_LNS_COPY:
                    rc = sm_emit_row(&st, out_rows, max_rows, &count);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.basic_block   = false;
                    st.prologue_end  = false;
                    st.epilogue_beg  = false;
                    st.discriminator = 0U;
                    break;

                case KIRA_DWARF_LNS_ADVANCE_PC:
                    rc = kira_dwarf_uleb128(prog, prog_len, &pos, &uarg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    sm_advance_pc(&st, hdr, uarg);
                    break;

                case KIRA_DWARF_LNS_ADVANCE_LINE:
                    rc = kira_dwarf_sleb128(prog, prog_len, &pos, &sarg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    sm_advance_line(&st, sarg);
                    break;

                case KIRA_DWARF_LNS_SET_FILE:
                    rc = kira_dwarf_uleb128(prog, prog_len, &pos, &uarg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.file = (uint32_t)uarg;
                    break;

                case KIRA_DWARF_LNS_SET_COLUMN:
                    rc = kira_dwarf_uleb128(prog, prog_len, &pos, &uarg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.column = (uint32_t)uarg;
                    break;

                case KIRA_DWARF_LNS_NEGATE_STMT:
                    st.is_stmt = !st.is_stmt;
                    break;

                case KIRA_DWARF_LNS_SET_BASIC_BLOCK:
                    st.basic_block = true;
                    break;

                case KIRA_DWARF_LNS_CONST_ADD_PC: {
                    uint64_t op_adv = (uint64_t)(255U - hdr->opcode_base) / hdr->line_range;
                    sm_advance_pc(&st, hdr, op_adv);
                    break;
                }

                case KIRA_DWARF_LNS_FIXED_ADVANCE_PC:
                    rc = read_u16_le(prog, prog_len, &pos, &farg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.address += (uint64_t)farg;
                    st.op_index = 0U;
                    break;

                case KIRA_DWARF_LNS_SET_PROLOGUE_END:
                    st.prologue_end = true;
                    break;

                case KIRA_DWARF_LNS_SET_EPILOGUE_BEG:
                    st.epilogue_beg = true;
                    break;

                case KIRA_DWARF_LNS_SET_ISA:
                    rc = kira_dwarf_uleb128(prog, prog_len, &pos, &uarg);
                    if (rc != KIRA_DWARF_OK) { return rc; }
                    st.isa = (uint32_t)uarg;
                    break;

                default: {
                    /* Skip operands of unknown standard opcode using header table */
                    uint8_t op_idx = (uint8_t)(opcode - 1U);
                    uint8_t nargs = (op_idx < KIRA_DWARF_MAX_STD_OPCODES)
                                    ? hdr->std_opcode_lengths[op_idx] : 0U;
                    for (uint8_t k = 0; k < nargs; ++k) {
                        rc = kira_dwarf_uleb128(prog, prog_len, &pos, &uarg);
                        if (rc != KIRA_DWARF_OK) { return rc; }
                    }
                    break;
                }
            }
        } else {
            /* Special opcode (opcode >= opcode_base) */
            uint8_t adjusted = (uint8_t)(opcode - hdr->opcode_base);
            uint64_t op_advance = (uint64_t)(adjusted / hdr->line_range);
            int64_t line_inc = (int64_t)hdr->line_base
                             + (int64_t)(adjusted % hdr->line_range);

            sm_advance_pc(&st, hdr, op_advance);
            sm_advance_line(&st, line_inc);

            int rc = sm_emit_row(&st, out_rows, max_rows, &count);
            if (rc != KIRA_DWARF_OK) { return rc; }

            st.basic_block   = false;
            st.prologue_end  = false;
            st.epilogue_beg  = false;
            st.discriminator = 0U;
        }
    }

    *out_row_count = count;
    return KIRA_DWARF_OK;
}

/* -------------------------------------------------------------------------
 * Complete Unit Decoder, File Path Resolver & Crash RIP Symbolizer
 * ------------------------------------------------------------------------- */

int kira_dwarf_decode_unit(const uint8_t *buf, size_t len,
                           size_t *offset, uint8_t default_addr_size,
                           kira_dwarf_line_unit_t *out_unit) {
    if (buf == NULL || offset == NULL || out_unit == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }

    memset(out_unit, 0, sizeof(*out_unit));
    size_t pos = *offset;

    int rc = kira_dwarf_parse_header(buf, len, &pos, default_addr_size, &out_unit->header);
    if (rc != KIRA_DWARF_OK) {
        return rc;
    }

    size_t prog_len = out_unit->header.unit_end - pos;
    rc = kira_dwarf_run_line_prog(&out_unit->header,
                                  buf + pos, prog_len,
                                  out_unit->rows, KIRA_DWARF_MAX_ROWS,
                                  &out_unit->row_count);
    if (rc != KIRA_DWARF_OK) {
        return rc;
    }

    *offset = out_unit->header.unit_end;
    return KIRA_DWARF_OK;
}

int kira_dwarf_resolve_file(const kira_dwarf_line_header_t *hdr,
                            uint32_t file_idx,
                            char *out_path, size_t out_path_size) {
    if (hdr == NULL || out_path == NULL || out_path_size == 0U) {
        return KIRA_DWARF_ERR_ARGS;
    }

    const kira_dwarf_file_entry_t *fe = NULL;
    const char *dir = NULL;

    if (hdr->version == 5U) {
        if (file_idx < hdr->file_count) {
            fe = &hdr->files[file_idx];
            if (fe->dir_idx < hdr->dir_count) {
                dir = hdr->dirs[fe->dir_idx];
            }
        }
    } else {
        /* DWARF v4: 1-based file_idx and 1-based dir_idx (0 = comp_dir) */
        if (file_idx >= 1U && file_idx <= hdr->file_count) {
            fe = &hdr->files[file_idx - 1U];
            if (fe->dir_idx >= 1U && fe->dir_idx <= hdr->dir_count) {
                dir = hdr->dirs[fe->dir_idx - 1U];
            }
        }
    }

    if (fe == NULL || fe->name[0] == '\0') {
        snprintf(out_path, out_path_size, "<unknown>");
        return KIRA_DWARF_ERR_NOT_FOUND;
    }

    if (dir != NULL && dir[0] != '\0' && fe->name[0] != '/') {
        size_t dlen = strlen(dir);
        if (dir[dlen - 1U] == '/') {
            snprintf(out_path, out_path_size, "%s%s", dir, fe->name);
        } else {
            snprintf(out_path, out_path_size, "%s/%s", dir, fe->name);
        }
    } else {
        snprintf(out_path, out_path_size, "%s", fe->name);
    }

    return KIRA_DWARF_OK;
}

int kira_dwarf_symbolize_rip(const kira_dwarf_line_unit_t *unit,
                             uint64_t rip,
                             kira_dwarf_loc_t *out_loc) {
    if (unit == NULL || out_loc == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }

    memset(out_loc, 0, sizeof(*out_loc));
    out_loc->query_rip = rip;

    size_t i = 0U;
    while (i < unit->row_count) {
        /* Locate sequence boundaries [seq_start .. seq_end] */
        size_t seq_start = i;
        size_t seq_end = i;
        while (seq_end < unit->row_count &&
               (unit->rows[seq_end].flags & KIRA_DWARF_ROW_END_SEQUENCE) == 0U) {
            seq_end++;
        }

        bool has_end_marker = (seq_end < unit->row_count);
        size_t last_idx = has_end_marker ? seq_end : (unit->row_count - 1U);

        /*
         * Search rows in this sequence:
         * Each non-end row[k] covers [row[k].address, row[k+1].address).
         * If multiple consecutive rows share the same address == rip, the last
         * non-end_sequence row at that address wins.
         */
        const kira_dwarf_line_row_t *match = NULL;
        for (size_t k = seq_start; k < last_idx; ++k) {
            const kira_dwarf_line_row_t *cur  = &unit->rows[k];
            const kira_dwarf_line_row_t *next = &unit->rows[k + 1U];

            if ((cur->flags & KIRA_DWARF_ROW_END_SEQUENCE) != 0U) {
                continue;
            }
            if (cur->address <= rip && rip < next->address) {
                match = cur;
                break;
            }
        }

        /* Handle unterminated sequence exact-address match on final row */
        if (match == NULL && !has_end_marker &&
            unit->rows[last_idx].address == rip) {
            match = &unit->rows[last_idx];
        }

        if (match != NULL) {
            out_loc->row_addr = match->address;
            out_loc->file_idx = match->file_idx;
            out_loc->line     = match->line;
            out_loc->column   = match->column;
            out_loc->flags    = match->flags;
            (void)kira_dwarf_resolve_file(&unit->header, match->file_idx,
                                          out_loc->file_path,
                                          sizeof(out_loc->file_path));
            return KIRA_DWARF_OK;
        }

        i = has_end_marker ? (seq_end + 1U) : unit->row_count;
    }

    return KIRA_DWARF_ERR_NOT_FOUND;
}

int kira_dwarf_symbolize_section(const uint8_t *section, size_t section_len,
                                 uint8_t default_addr_size, uint64_t rip,
                                 kira_dwarf_loc_t *out_loc) {
    if (section == NULL || out_loc == NULL) {
        return KIRA_DWARF_ERR_ARGS;
    }

    size_t offset = 0U;
    kira_dwarf_line_unit_t unit;

    while (offset < section_len) {
        int rc = kira_dwarf_decode_unit(section, section_len, &offset,
                                        default_addr_size, &unit);
        if (rc != KIRA_DWARF_OK) {
            return rc;
        }
        if (kira_dwarf_symbolize_rip(&unit, rip, out_loc) == KIRA_DWARF_OK) {
            return KIRA_DWARF_OK;
        }
    }

    return KIRA_DWARF_ERR_NOT_FOUND;
}

int kira_dwarf_format_loc(const kira_dwarf_loc_t *loc,
                          char *out_buf, size_t out_buf_size) {
    if (loc == NULL || out_buf == NULL || out_buf_size == 0U) {
        return KIRA_DWARF_ERR_ARGS;
    }
    const char *path = (loc->file_path[0] != '\0') ? loc->file_path : "<unknown>";
    int n = snprintf(out_buf, out_buf_size, "%s:%u", path, loc->line);
    if (n < 0 || (size_t)n >= out_buf_size) {
        return KIRA_DWARF_ERR_CAPACITY;
    }
    return KIRA_DWARF_OK;
}
