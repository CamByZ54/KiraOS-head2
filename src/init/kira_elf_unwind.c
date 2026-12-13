#include "kira_elf_unwind.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal little-endian readers (strictly bounds-checked, UB-free)
 * ------------------------------------------------------------------------- */

static int read_u8(const uint8_t *buf, size_t limit, size_t *pos, uint8_t *out)
{
    if (*pos >= limit) {
        return KIRA_UNWIND_ERR_EOF;
    }
    *out = buf[*pos];
    *pos += 1U;
    return KIRA_UNWIND_OK;
}

static int read_u16_le(const uint8_t *buf, size_t limit, size_t *pos, uint16_t *out)
{
    if (*pos > limit || (limit - *pos) < 2U) {
        return KIRA_UNWIND_ERR_EOF;
    }
    *out = (uint16_t)((uint16_t)buf[*pos] |
                      ((uint16_t)buf[*pos + 1U] << 8U));
    *pos += 2U;
    return KIRA_UNWIND_OK;
}

static int read_u32_le(const uint8_t *buf, size_t limit, size_t *pos, uint32_t *out)
{
    if (*pos > limit || (limit - *pos) < 4U) {
        return KIRA_UNWIND_ERR_EOF;
    }
    *out = ((uint32_t)buf[*pos]) |
           ((uint32_t)buf[*pos + 1U] << 8U) |
           ((uint32_t)buf[*pos + 2U] << 16U) |
           ((uint32_t)buf[*pos + 3U] << 24U);
    *pos += 4U;
    return KIRA_UNWIND_OK;
}

static int read_u64_le(const uint8_t *buf, size_t limit, size_t *pos, uint64_t *out)
{
    if (*pos > limit || (limit - *pos) < 8U) {
        return KIRA_UNWIND_ERR_EOF;
    }
    *out = ((uint64_t)buf[*pos]) |
           ((uint64_t)buf[*pos + 1U] << 8U) |
           ((uint64_t)buf[*pos + 2U] << 16U) |
           ((uint64_t)buf[*pos + 3U] << 24U) |
           ((uint64_t)buf[*pos + 4U] << 32U) |
           ((uint64_t)buf[*pos + 5U] << 40U) |
           ((uint64_t)buf[*pos + 6U] << 48U) |
           ((uint64_t)buf[*pos + 7U] << 56U);
    *pos += 8U;
    return KIRA_UNWIND_OK;
}

/* -------------------------------------------------------------------------
 * LEB128 decoders
 * ------------------------------------------------------------------------- */

int kira_unwind_uleb128(const uint8_t *buf, size_t len,
                        size_t *offset, uint64_t *out_val)
{
    if (buf == NULL || offset == NULL || out_val == NULL || *offset > len) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    size_t pos = *offset;
    uint64_t result = 0U;
    unsigned int shift = 0U;

    while (pos < len) {
        uint8_t byte = buf[pos++];
        uint64_t low = (uint64_t)(byte & 0x7FU);

        if (shift >= 64U || (shift == 63U && low > 1U)) {
            return KIRA_UNWIND_ERR_OVERFLOW;
        }
        result |= (low << shift);
        if ((byte & 0x80U) == 0U) {
            *offset = pos;
            *out_val = result;
            return KIRA_UNWIND_OK;
        }
        shift += 7U;
    }

    return KIRA_UNWIND_ERR_EOF;
}

int kira_unwind_sleb128(const uint8_t *buf, size_t len,
                        size_t *offset, int64_t *out_val)
{
    if (buf == NULL || offset == NULL || out_val == NULL || *offset > len) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    size_t pos = *offset;
    uint64_t uval = 0U;
    unsigned int shift = 0U;

    while (pos < len) {
        uint8_t byte = buf[pos++];
        uint8_t low = (uint8_t)(byte & 0x7FU);

        if (shift >= 64U) {
            return KIRA_UNWIND_ERR_OVERFLOW;
        }
        if (shift == 63U) {
            if ((byte & 0x80U) != 0U) {
                return KIRA_UNWIND_ERR_OVERFLOW;
            }
            if (low != 0x00U && low != 0x7FU) {
                return KIRA_UNWIND_ERR_OVERFLOW;
            }
        }

        uval |= ((uint64_t)low << shift);
        shift += 7U;

        if ((byte & 0x80U) == 0U) {
            if (shift < 64U && (byte & 0x40U) != 0U) {
                uval |= (~(uint64_t)0U) << shift;
            }
            *offset = pos;
            *out_val = (int64_t)uval;
            return KIRA_UNWIND_OK;
        }
    }

    return KIRA_UNWIND_ERR_EOF;
}

/* -------------------------------------------------------------------------
 * DW_EH_PE_* pointer decoder
 * ------------------------------------------------------------------------- */

static int decode_eh_ptr(const uint8_t *buf, size_t limit, size_t *pos,
                         uint8_t encoding, uint64_t eh_frame_vaddr,
                         bool apply_rel, uint64_t *out_val)
{
    if (encoding == KIRA_UNWIND_PE_OMIT) {
        *out_val = 0U;
        return KIRA_UNWIND_OK;
    }

    uint8_t fmt = (uint8_t)(encoding & 0x0FU);
    uint8_t app = (uint8_t)(encoding & 0x70U);
    size_t field_off = *pos;
    uint64_t val = 0U;
    int rc = KIRA_UNWIND_OK;

    switch (fmt) {
    case KIRA_UNWIND_PE_ABSPTR:
    case KIRA_UNWIND_PE_UDATA8:
        rc = read_u64_le(buf, limit, pos, &val);
        break;
    case KIRA_UNWIND_PE_ULEB128:
        rc = kira_unwind_uleb128(buf, limit, pos, &val);
        break;
    case KIRA_UNWIND_PE_UDATA2: {
        uint16_t v16 = 0U;
        rc = read_u16_le(buf, limit, pos, &v16);
        val = (uint64_t)v16;
        break;
    }
    case KIRA_UNWIND_PE_UDATA4: {
        uint32_t v32 = 0U;
        rc = read_u32_le(buf, limit, pos, &v32);
        val = (uint64_t)v32;
        break;
    }
    case KIRA_UNWIND_PE_SLEB128: {
        int64_t sv = 0;
        rc = kira_unwind_sleb128(buf, limit, pos, &sv);
        val = (uint64_t)sv;
        break;
    }
    case KIRA_UNWIND_PE_SDATA2: {
        uint16_t v16 = 0U;
        rc = read_u16_le(buf, limit, pos, &v16);
        val = (uint64_t)(int64_t)(int16_t)v16;
        break;
    }
    case KIRA_UNWIND_PE_SDATA4: {
        uint32_t v32 = 0U;
        rc = read_u32_le(buf, limit, pos, &v32);
        val = (uint64_t)(int64_t)(int32_t)v32;
        break;
    }
    case KIRA_UNWIND_PE_SDATA8:
        rc = read_u64_le(buf, limit, pos, &val);
        break;
    default:
        return KIRA_UNWIND_ERR_UNSUPPORTED;
    }

    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }

    if (apply_rel) {
        switch (app) {
        case KIRA_UNWIND_PE_ABSPTR:
            break;
        case KIRA_UNWIND_PE_PCREL:
            val = (eh_frame_vaddr + (uint64_t)field_off) + val;
            break;
        case KIRA_UNWIND_PE_DATAREL:
            val = eh_frame_vaddr + val;
            break;
        default:
            return KIRA_UNWIND_ERR_UNSUPPORTED;
        }
    }

    *out_val = val;
    return KIRA_UNWIND_OK;
}

/* -------------------------------------------------------------------------
 * .eh_frame CIE / FDE record parser
 * ------------------------------------------------------------------------- */

static int parse_cie_record(const uint8_t *buf, size_t rec_offset,
                            uint32_t rec_len, size_t body_start,
                            size_t rec_end, uint64_t eh_frame_vaddr,
                            kira_unwind_cie_t *cie)
{
    size_t pos = body_start;
    int rc;

    memset(cie, 0, sizeof(*cie));
    cie->record_offset = rec_offset;
    cie->length = rec_len;
    cie->fde_encoding = KIRA_UNWIND_PE_ABSPTR;
    cie->lsda_encoding = KIRA_UNWIND_PE_OMIT;
    cie->personality_encoding = KIRA_UNWIND_PE_OMIT;

    rc = read_u8(buf, rec_end, &pos, &cie->version);
    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }
    if (cie->version != 1U && cie->version != 3U && cie->version != 4U) {
        return KIRA_UNWIND_ERR_UNSUPPORTED;
    }

    /* NUL-terminated augmentation string */
    size_t aug_len = 0U;
    bool found_nul = false;
    while (pos < rec_end) {
        uint8_t ch = buf[pos++];
        if (ch == 0U) {
            found_nul = true;
            break;
        }
        if (aug_len + 1U < KIRA_UNWIND_MAX_AUG_LEN) {
            cie->augmentation[aug_len++] = (char)ch;
        } else {
            return KIRA_UNWIND_ERR_MALFORMED;
        }
    }
    if (!found_nul) {
        return KIRA_UNWIND_ERR_MALFORMED;
    }
    cie->augmentation[aug_len] = '\0';

    /* DWARF v4 adds address_size and segment_selector_size */
    if (cie->version == 4U) {
        uint8_t addr_size = 0U;
        uint8_t seg_size = 0U;
        rc = read_u8(buf, rec_end, &pos, &addr_size);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }
        rc = read_u8(buf, rec_end, &pos, &seg_size);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }
        if ((addr_size != 8U && addr_size != 4U) || seg_size != 0U) {
            return KIRA_UNWIND_ERR_UNSUPPORTED;
        }
    }

    rc = kira_unwind_uleb128(buf, rec_end, &pos, &cie->code_align_factor);
    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }

    rc = kira_unwind_sleb128(buf, rec_end, &pos, &cie->data_align_factor);
    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }

    if (cie->version == 1U) {
        uint8_t ra = 0U;
        rc = read_u8(buf, rec_end, &pos, &ra);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }
        cie->return_address_reg = (uint64_t)ra;
    } else {
        rc = kira_unwind_uleb128(buf, rec_end, &pos, &cie->return_address_reg);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }
    }

    /* Parse LSB 'z' augmentation data if present */
    if (cie->augmentation[0] == 'z') {
        uint64_t aug_data_len = 0U;
        rc = kira_unwind_uleb128(buf, rec_end, &pos, &aug_data_len);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }
        if (aug_data_len > (uint64_t)(rec_end - pos)) {
            return KIRA_UNWIND_ERR_MALFORMED;
        }
        size_t aug_end = pos + (size_t)aug_data_len;

        for (size_t i = 1U; cie->augmentation[i] != '\0'; ++i) {
            char tag = cie->augmentation[i];
            if (tag == 'R') {
                rc = read_u8(buf, aug_end, &pos, &cie->fde_encoding);
                if (rc != KIRA_UNWIND_OK) {
                    return rc;
                }
            } else if (tag == 'L') {
                rc = read_u8(buf, aug_end, &pos, &cie->lsda_encoding);
                if (rc != KIRA_UNWIND_OK) {
                    return rc;
                }
            } else if (tag == 'P') {
                rc = read_u8(buf, aug_end, &pos, &cie->personality_encoding);
                if (rc != KIRA_UNWIND_OK) {
                    return rc;
                }
                rc = decode_eh_ptr(buf, aug_end, &pos,
                                   cie->personality_encoding,
                                   eh_frame_vaddr, true,
                                   &cie->personality_addr);
                if (rc != KIRA_UNWIND_OK) {
                    return rc;
                }
            } else if (tag == 'S') {
                cie->is_signal_frame = true;
            } else {
                /* Unknown augmentation character; stop parsing data */
                break;
            }
        }
        pos = aug_end;
    }

    cie->init_insns_offset = pos;
    cie->init_insns_len = rec_end - pos;
    return KIRA_UNWIND_OK;
}

static int find_cie_by_offset(const kira_unwind_table_t *table,
                              size_t cie_offset, uint32_t *out_idx)
{
    for (size_t i = 0U; i < table->cie_count; ++i) {
        if (table->cies[i].record_offset == cie_offset) {
            *out_idx = (uint32_t)i;
            return KIRA_UNWIND_OK;
        }
    }
    return KIRA_UNWIND_ERR_MALFORMED;
}

int kira_unwind_parse_eh_frame(const uint8_t *eh_frame, size_t len,
                               uint64_t eh_frame_vaddr,
                               kira_unwind_table_t *out_table)
{
    if (eh_frame == NULL || out_table == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    memset(out_table, 0, sizeof(*out_table));
    out_table->eh_frame_data = eh_frame;
    out_table->eh_frame_len = len;
    out_table->eh_frame_vaddr = eh_frame_vaddr;

    size_t pos = 0U;
    while (pos < len) {
        size_t rec_offset = pos;
        uint32_t rec_len = 0U;

        int rc = read_u32_le(eh_frame, len, &pos, &rec_len);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }

        /* 32-bit zero length marks end of .eh_frame section */
        if (rec_len == 0U) {
            break;
        }

        /* 64-bit extended DWARF length is unsupported */
        if (rec_len == 0xFFFFFFFFU) {
            return KIRA_UNWIND_ERR_UNSUPPORTED;
        }

        if (rec_len < 4U) {
            return KIRA_UNWIND_ERR_MALFORMED;
        }
        if ((size_t)rec_len > (len - pos)) {
            return KIRA_UNWIND_ERR_EOF;
        }

        size_t cie_id_offset = pos;
        size_t rec_end = pos + (size_t)rec_len;
        uint32_t cie_id = 0U;

        rc = read_u32_le(eh_frame, rec_end, &pos, &cie_id);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }

        if (cie_id == 0U) {
            /* CIE record */
            if (out_table->cie_count >= KIRA_UNWIND_MAX_CIES) {
                return KIRA_UNWIND_ERR_CAPACITY;
            }
            kira_unwind_cie_t *cie = &out_table->cies[out_table->cie_count];
            rc = parse_cie_record(eh_frame, rec_offset, rec_len, pos, rec_end,
                                  eh_frame_vaddr, cie);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            out_table->cie_count += 1U;
        } else {
            /* FDE record: cie_id is backward byte distance from cie_id_offset */
            if (out_table->fde_count >= KIRA_UNWIND_MAX_FDES) {
                return KIRA_UNWIND_ERR_CAPACITY;
            }
            if ((size_t)cie_id > cie_id_offset) {
                return KIRA_UNWIND_ERR_MALFORMED;
            }

            size_t target_cie_offset = cie_id_offset - (size_t)cie_id;
            uint32_t cie_idx = 0U;
            rc = find_cie_by_offset(out_table, target_cie_offset, &cie_idx);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }

            const kira_unwind_cie_t *cie = &out_table->cies[cie_idx];
            kira_unwind_fde_t *fde = &out_table->fdes[out_table->fde_count];
            memset(fde, 0, sizeof(*fde));
            fde->record_offset = rec_offset;
            fde->length = rec_len;
            fde->cie_index = cie_idx;

            rc = decode_eh_ptr(eh_frame, rec_end, &pos,
                               cie->fde_encoding, eh_frame_vaddr, true,
                               &fde->pc_begin);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }

            rc = decode_eh_ptr(eh_frame, rec_end, &pos,
                               cie->fde_encoding, eh_frame_vaddr, false,
                               &fde->pc_range);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }

            if (cie->augmentation[0] == 'z') {
                uint64_t fde_aug_len = 0U;
                rc = kira_unwind_uleb128(eh_frame, rec_end, &pos, &fde_aug_len);
                if (rc != KIRA_UNWIND_OK) {
                    return rc;
                }
                if (fde_aug_len > (uint64_t)(rec_end - pos)) {
                    return KIRA_UNWIND_ERR_MALFORMED;
                }
                size_t fde_aug_end = pos + (size_t)fde_aug_len;

                if (cie->lsda_encoding != KIRA_UNWIND_PE_OMIT && fde_aug_len > 0U) {
                    rc = decode_eh_ptr(eh_frame, fde_aug_end, &pos,
                                       cie->lsda_encoding, eh_frame_vaddr, true,
                                       &fde->lsda_addr);
                    if (rc != KIRA_UNWIND_OK) {
                        return rc;
                    }
                    fde->has_lsda = true;
                }
                pos = fde_aug_end;
            }

            fde->insns_offset = pos;
            fde->insns_len = rec_end - pos;
            out_table->fde_count += 1U;
        }

        pos = rec_end;
    }

    return KIRA_UNWIND_OK;
}

/* -------------------------------------------------------------------------
 * FDE lookup
 * ------------------------------------------------------------------------- */

const kira_unwind_fde_t *kira_unwind_find_fde(const kira_unwind_table_t *table,
                                              uint64_t pc)
{
    if (table == NULL) {
        return NULL;
    }

    for (size_t i = 0U; i < table->fde_count; ++i) {
        const kira_unwind_fde_t *fde = &table->fdes[i];
        if (fde->pc_range == 0U) {
            continue;
        }
        if (pc >= fde->pc_begin && (pc - fde->pc_begin) < fde->pc_range) {
            return fde;
        }
    }

    return NULL;
}

/* -------------------------------------------------------------------------
 * DWARF CFA bytecode evaluator
 * ------------------------------------------------------------------------- */

static int exec_cfa_bytecode(const uint8_t *eh_frame,
                             size_t insns_offset, size_t insns_len,
                             const kira_unwind_cie_t *cie,
                             uint64_t eh_frame_vaddr,
                             bool stop_at_pc, uint64_t target_pc,
                             const kira_unwind_reg_rule_t *initial_regs,
                             kira_unwind_cfa_state_t *state)
{
    kira_unwind_cfa_state_t stack[KIRA_UNWIND_MAX_STATE_STACK];
    size_t stack_depth = 0U;

    size_t pos = insns_offset;
    size_t end = insns_offset + insns_len;

    while (pos < end) {
        uint8_t op = 0U;
        int rc = read_u8(eh_frame, end, &pos, &op);
        if (rc != KIRA_UNWIND_OK) {
            return rc;
        }

        uint8_t high2 = (uint8_t)(op & 0xC0U);
        uint8_t low6 = (uint8_t)(op & 0x3FU);

        if (high2 == KIRA_UNWIND_CFA_ADVANCE_LOC) {
            uint64_t delta = (uint64_t)low6 * cie->code_align_factor;
            uint64_t new_pc = state->pc + delta;
            if (stop_at_pc && new_pc > target_pc) {
                break;
            }
            state->pc = new_pc;
            continue;
        }

        if (high2 == KIRA_UNWIND_CFA_OFFSET) {
            uint64_t factored = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &factored);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (low6 < KIRA_UNWIND_MAX_REGS) {
                state->regs[low6].kind = KIRA_UNWIND_RULE_OFFSET;
                state->regs[low6].offset = (int64_t)factored * cie->data_align_factor;
                state->regs[low6].reg = 0U;
            }
            continue;
        }

        if (high2 == KIRA_UNWIND_CFA_RESTORE) {
            if (low6 < KIRA_UNWIND_MAX_REGS && initial_regs != NULL) {
                state->regs[low6] = initial_regs[low6];
            }
            continue;
        }

        /* Extended opcodes (high 2 bits == 0x00) */
        switch (op) {
        case KIRA_UNWIND_CFA_NOP:
            break;

        case KIRA_UNWIND_CFA_SET_LOC: {
            uint64_t new_pc = 0U;
            rc = decode_eh_ptr(eh_frame, end, &pos,
                               cie->fde_encoding, eh_frame_vaddr, true,
                               &new_pc);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (stop_at_pc && new_pc > target_pc) {
                return KIRA_UNWIND_OK;
            }
            state->pc = new_pc;
            break;
        }

        case KIRA_UNWIND_CFA_ADVANCE_LOC1: {
            uint8_t d8 = 0U;
            rc = read_u8(eh_frame, end, &pos, &d8);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            uint64_t new_pc = state->pc + (uint64_t)d8 * cie->code_align_factor;
            if (stop_at_pc && new_pc > target_pc) {
                return KIRA_UNWIND_OK;
            }
            state->pc = new_pc;
            break;
        }

        case KIRA_UNWIND_CFA_ADVANCE_LOC2: {
            uint16_t d16 = 0U;
            rc = read_u16_le(eh_frame, end, &pos, &d16);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            uint64_t new_pc = state->pc + (uint64_t)d16 * cie->code_align_factor;
            if (stop_at_pc && new_pc > target_pc) {
                return KIRA_UNWIND_OK;
            }
            state->pc = new_pc;
            break;
        }

        case KIRA_UNWIND_CFA_ADVANCE_LOC4: {
            uint32_t d32 = 0U;
            rc = read_u32_le(eh_frame, end, &pos, &d32);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            uint64_t new_pc = state->pc + (uint64_t)d32 * cie->code_align_factor;
            if (stop_at_pc && new_pc > target_pc) {
                return KIRA_UNWIND_OK;
            }
            state->pc = new_pc;
            break;
        }

        case KIRA_UNWIND_CFA_OFFSET_EXTENDED: {
            uint64_t reg = 0U;
            uint64_t factored = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &factored);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS) {
                state->regs[reg].kind = KIRA_UNWIND_RULE_OFFSET;
                state->regs[reg].offset = (int64_t)factored * cie->data_align_factor;
                state->regs[reg].reg = 0U;
            }
            break;
        }

        case KIRA_UNWIND_CFA_OFFSET_EXTENDED_SF: {
            uint64_t reg = 0U;
            int64_t factored = 0;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            rc = kira_unwind_sleb128(eh_frame, end, &pos, &factored);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS) {
                state->regs[reg].kind = KIRA_UNWIND_RULE_OFFSET;
                state->regs[reg].offset = factored * cie->data_align_factor;
                state->regs[reg].reg = 0U;
            }
            break;
        }

        case KIRA_UNWIND_CFA_RESTORE_EXTENDED: {
            uint64_t reg = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS && initial_regs != NULL) {
                state->regs[reg] = initial_regs[reg];
            }
            break;
        }

        case KIRA_UNWIND_CFA_UNDEFINED: {
            uint64_t reg = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS) {
                state->regs[reg].kind = KIRA_UNWIND_RULE_UNDEFINED;
                state->regs[reg].offset = 0;
                state->regs[reg].reg = 0U;
            }
            break;
        }

        case KIRA_UNWIND_CFA_SAME_VALUE: {
            uint64_t reg = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS) {
                state->regs[reg].kind = KIRA_UNWIND_RULE_SAME_VALUE;
                state->regs[reg].offset = 0;
                state->regs[reg].reg = 0U;
            }
            break;
        }

        case KIRA_UNWIND_CFA_REGISTER: {
            uint64_t reg = 0U;
            uint64_t other_reg = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &other_reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            if (reg < KIRA_UNWIND_MAX_REGS) {
                state->regs[reg].kind = KIRA_UNWIND_RULE_REGISTER;
                state->regs[reg].offset = 0;
                state->regs[reg].reg = (uint32_t)other_reg;
            }
            break;
        }

        case KIRA_UNWIND_CFA_REMEMBER_STATE:
            if (stack_depth >= KIRA_UNWIND_MAX_STATE_STACK) {
                return KIRA_UNWIND_ERR_OVERFLOW;
            }
            stack[stack_depth++] = *state;
            break;

        case KIRA_UNWIND_CFA_RESTORE_STATE: {
            if (stack_depth == 0U) {
                return KIRA_UNWIND_ERR_MALFORMED;
            }
            uint64_t cur_pc = state->pc;
            *state = stack[--stack_depth];
            state->pc = cur_pc;
            break;
        }

        case KIRA_UNWIND_CFA_DEF_CFA: {
            uint64_t reg = 0U;
            uint64_t off = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &off);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            state->cfa_reg = (uint32_t)reg;
            state->cfa_offset = (int64_t)off;
            break;
        }

        case KIRA_UNWIND_CFA_DEF_CFA_REGISTER: {
            uint64_t reg = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            state->cfa_reg = (uint32_t)reg;
            break;
        }

        case KIRA_UNWIND_CFA_DEF_CFA_OFFSET: {
            uint64_t off = 0U;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &off);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            state->cfa_offset = (int64_t)off;
            break;
        }

        case KIRA_UNWIND_CFA_DEF_CFA_SF: {
            uint64_t reg = 0U;
            int64_t factored = 0;
            rc = kira_unwind_uleb128(eh_frame, end, &pos, &reg);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            rc = kira_unwind_sleb128(eh_frame, end, &pos, &factored);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            state->cfa_reg = (uint32_t)reg;
            state->cfa_offset = factored * cie->data_align_factor;
            break;
        }

        case KIRA_UNWIND_CFA_DEF_CFA_OFFSET_SF: {
            int64_t factored = 0;
            rc = kira_unwind_sleb128(eh_frame, end, &pos, &factored);
            if (rc != KIRA_UNWIND_OK) {
                return rc;
            }
            state->cfa_offset = factored * cie->data_align_factor;
            break;
        }

        default:
            return KIRA_UNWIND_ERR_UNSUPPORTED;
        }
    }

    return KIRA_UNWIND_OK;
}

int kira_unwind_eval_cfa(const kira_unwind_table_t *table,
                         const kira_unwind_fde_t *fde,
                         uint64_t target_pc,
                         kira_unwind_cfa_state_t *out_state)
{
    if (table == NULL || fde == NULL || out_state == NULL ||
        table->eh_frame_data == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }
    if (fde->cie_index >= table->cie_count) {
        return KIRA_UNWIND_ERR_MALFORMED;
    }
    if (target_pc < fde->pc_begin ||
        (fde->pc_range > 0U && (target_pc - fde->pc_begin) >= fde->pc_range)) {
        return KIRA_UNWIND_ERR_NOT_FOUND;
    }

    const kira_unwind_cie_t *cie = &table->cies[fde->cie_index];
    if (cie->init_insns_offset > table->eh_frame_len ||
        cie->init_insns_len > table->eh_frame_len - cie->init_insns_offset ||
        fde->insns_offset > table->eh_frame_len ||
        fde->insns_len > table->eh_frame_len - fde->insns_offset) {
        return KIRA_UNWIND_ERR_MALFORMED;
    }

    memset(out_state, 0, sizeof(*out_state));
    out_state->pc = fde->pc_begin;
    out_state->return_address_reg = (uint32_t)cie->return_address_reg;

    /* Phase 1: Evaluate CIE initial instructions */
    int rc = exec_cfa_bytecode(table->eh_frame_data,
                               cie->init_insns_offset, cie->init_insns_len,
                               cie, table->eh_frame_vaddr,
                               false, 0U, NULL, out_state);
    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }

    /* Snapshot CIE initial register rules for DW_CFA_restore */
    kira_unwind_reg_rule_t initial_regs[KIRA_UNWIND_MAX_REGS];
    memcpy(initial_regs, out_state->regs, sizeof(initial_regs));

    /* Phase 2: Evaluate FDE CFA instructions up to target_pc */
    out_state->pc = fde->pc_begin;
    rc = exec_cfa_bytecode(table->eh_frame_data,
                           fde->insns_offset, fde->insns_len,
                           cie, table->eh_frame_vaddr,
                           true, target_pc, initial_regs, out_state);
    if (rc != KIRA_UNWIND_OK) {
        return rc;
    }

    return KIRA_UNWIND_OK;
}

int kira_unwind_resolve_pc(const kira_unwind_table_t *table,
                           uint64_t pc,
                           const kira_unwind_fde_t **out_fde,
                           kira_unwind_cfa_state_t *out_state)
{
    if (table == NULL || out_state == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    const kira_unwind_fde_t *fde = kira_unwind_find_fde(table, pc);
    if (fde == NULL) {
        return KIRA_UNWIND_ERR_NOT_FOUND;
    }
    if (out_fde != NULL) {
        *out_fde = fde;
    }
    return kira_unwind_eval_cfa(table, fde, pc, out_state);
}

const char *kira_unwind_reg_name(uint32_t dwarf_reg)
{
    static const char *const k_names[17] = {
        "rax", "rdx", "rcx", "rbx",
        "rsi", "rdi", "rbp", "rsp",
        "r8",  "r9",  "r10", "r11",
        "r12", "r13", "r14", "r15",
        "rip"
    };
    if (dwarf_reg < 17U) {
        return k_names[dwarf_reg];
    }
    return "unknown";
}

/* -------------------------------------------------------------------------
 * Kira-UnwindBridge: Cross-ABI Unwind Registry & Step Validator
 * ------------------------------------------------------------------------- */

#include <stdatomic.h>

int kira_unwind_reg_init(kira_unwind_registry_t *reg)
{
    if (reg == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    memset(reg, 0, sizeof(*reg));
    return KIRA_UNWIND_OK;
}

int kira_unwind_reg_add(kira_unwind_registry_t *reg,
                        const kira_frame_rule_t *rule)
{
    if (reg == NULL || rule == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }
    if (reg->sealed) {
        return KIRA_UNWIND_ERR_SEALED;
    }
    if (rule->pc_end <= rule->pc_start) {
        return KIRA_UNWIND_ERR_ARGS;
    }
    if (rule->abi > (uint16_t)KIRA_ABI_SIGNAL) {
        return KIRA_UNWIND_ERR_ARGS;
    }
    if (reg->count >= KIRA_UNWIND_REG_CAPACITY) {
        return KIRA_UNWIND_ERR_CAPACITY;
    }

    /* Binary search for the first existing rule with pc_start >= rule->pc_start */
    size_t lo = 0U;
    size_t hi = reg->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (reg->rules[mid].pc_start < rule->pc_start) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }

    /* Check overlap with predecessor [prev.pc_start, prev.pc_end) */
    if (lo > 0U && reg->rules[lo - 1U].pc_end > rule->pc_start) {
        return KIRA_UNWIND_ERR_OVERLAP;
    }

    /* Check overlap with successor [next.pc_start, next.pc_end) */
    if (lo < reg->count && rule->pc_end > reg->rules[lo].pc_start) {
        return KIRA_UNWIND_ERR_OVERLAP;
    }

    /* Shift trailing rules right to preserve sorted order */
    size_t tail = reg->count - lo;
    if (tail > 0U) {
        memmove(&reg->rules[lo + 1U], &reg->rules[lo],
                tail * sizeof(reg->rules[0]));
    }

    reg->rules[lo] = *rule;
    reg->count += 1U;
    return KIRA_UNWIND_OK;
}

int kira_unwind_reg_seal(kira_unwind_registry_t *reg)
{
    if (reg == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }

    atomic_thread_fence(memory_order_release);
    reg->sealed = true;
    atomic_signal_fence(memory_order_release);
    return KIRA_UNWIND_OK;
}

const kira_frame_rule_t *kira_unwind_reg_lookup(
    const kira_unwind_registry_t *reg, uint64_t pc)
{
    if (reg == NULL || !reg->sealed) {
        return NULL;
    }

    atomic_signal_fence(memory_order_acquire);
    atomic_thread_fence(memory_order_acquire);

    size_t count = reg->count;
    if (count == 0U || count > KIRA_UNWIND_REG_CAPACITY) {
        return NULL;
    }

    size_t lo = 0U;
    size_t hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        const kira_frame_rule_t *cur = &reg->rules[mid];
        if (pc < cur->pc_start) {
            hi = mid;
        } else if (pc >= cur->pc_end) {
            lo = mid + 1U;
        } else {
            return cur;
        }
    }

    return NULL;
}

int kira_unwind_validate_step(uint64_t cur_sp,
                              uint64_t next_sp,
                              uint64_t stack_low,
                              uint64_t stack_high,
                              uint64_t next_pc,
                              const kira_unwind_registry_t *reg)
{
    if (reg == NULL) {
        return KIRA_UNWIND_ERR_ARGS;
    }
    if (!reg->sealed) {
        return KIRA_UNWIND_ERR_UNSEALED;
    }
    if (stack_low >= stack_high) {
        return KIRA_UNWIND_ERR_STACK_BOUNDS;
    }
    if (cur_sp < stack_low || cur_sp > stack_high ||
        next_sp < stack_low || next_sp > stack_high) {
        return KIRA_UNWIND_ERR_STACK_BOUNDS;
    }
    if ((cur_sp & 7U) != 0U || (next_sp & 7U) != 0U) {
        return KIRA_UNWIND_ERR_ALIGNMENT;
    }
    if (next_sp <= cur_sp) {
        return KIRA_UNWIND_ERR_STACK_PIVOT;
    }

    const kira_frame_rule_t *rule = kira_unwind_reg_lookup(reg, next_pc);
    if (rule == NULL) {
        return KIRA_UNWIND_ERR_PC_INVALID;
    }
    if ((rule->flags & KIRA_FRAME_FLAG_EXECUTABLE) == 0U ||
        (rule->flags & KIRA_FRAME_FLAG_NO_EXEC) != 0U) {
        return KIRA_UNWIND_ERR_PC_INVALID;
    }

    return KIRA_UNWIND_OK;
}
