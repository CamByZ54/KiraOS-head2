#include "kira_exec_dex_vm.h"

#include <limits.h>
#include <string.h>

/* ZIP format signatures and constants */
#define ZIP_SIG_LFH           0x04034b50U
#define ZIP_SIG_CDFH          0x02014b50U
#define ZIP_SIG_EOCD          0x06054b50U
#define ZIP_LFH_MIN_SIZE      30U
#define ZIP_CDFH_MIN_SIZE     46U
#define ZIP_EOCD_MIN_SIZE     22U
#define ZIP_EOCD_MAX_SEARCH   (65535U + ZIP_EOCD_MIN_SIZE)
#define ZIP_METHOD_STORED     0U

/* DEX table entry sizes */
#define DEX_STRING_ID_SIZE    4U
#define DEX_TYPE_ID_SIZE      4U
#define DEX_PROTO_ID_SIZE     12U
#define DEX_FIELD_ID_SIZE     8U
#define DEX_METHOD_ID_SIZE    8U
#define DEX_CLASS_DEF_SIZE    32U

static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

uint32_t kira_dex_compute_adler32(const uint8_t *buf, size_t len) {
    const uint32_t mod = 65521U;
    uint32_t a = 1U;
    uint32_t b = 0U;

    if (buf == NULL && len > 0U) {
        return 0U;
    }

    for (size_t i = 0U; i < len; ++i) {
        a = (a + (uint32_t)buf[i]) % mod;
        b = (b + a) % mod;
    }
    return (b << 16) | a;
}

static uint32_t compute_crc32(const uint8_t *buf, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)buf[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static bool check_table_span(uint32_t count,
                             uint32_t elem_size,
                             uint32_t offset,
                             uint32_t file_size) {
    if (count == 0U) {
        return (offset == 0U) || (offset >= KIRA_EXEC_DEX_HEADER_SIZE && offset <= file_size);
    }
    if (offset < KIRA_EXEC_DEX_HEADER_SIZE || offset > file_size) {
        return false;
    }
    uint64_t bytes = (uint64_t)count * (uint64_t)elem_size;
    uint64_t end = (uint64_t)offset + bytes;
    return (end <= (uint64_t)file_size);
}

int kira_dex_verify(const uint8_t *dex_buf,
                    size_t dex_len,
                    kira_dex_header_t *out_hdr) {
    if (dex_buf == NULL) {
        return KIRA_EXEC_DEX_ERR_ARGS;
    }
    if (dex_len < KIRA_EXEC_DEX_HEADER_SIZE) {
        return KIRA_EXEC_DEX_ERR_TRUNCATED;
    }
    if (dex_len > KIRA_EXEC_DEX_MAX_FILE_SIZE) {
        return KIRA_EXEC_DEX_ERR_FILE_SIZE;
    }

    /* Validate magic prefix "dex\n" and trailing NUL */
    if (dex_buf[0] != 'd' || dex_buf[1] != 'e' || dex_buf[2] != 'x' ||
        dex_buf[3] != '\n' || dex_buf[7] != '\0') {
        return KIRA_EXEC_DEX_ERR_MAGIC;
    }

    /* Accept real Dalvik versions 035, 038, and 039 */
    uint32_t version = 0U;
    if (dex_buf[4] == '0' && dex_buf[5] == '3' && dex_buf[6] == '5') {
        version = 35U;
    } else if (dex_buf[4] == '0' && dex_buf[5] == '3' && dex_buf[6] == '8') {
        version = 38U;
    } else if (dex_buf[4] == '0' && dex_buf[5] == '3' && dex_buf[6] == '9') {
        version = 39U;
    } else {
        return KIRA_EXEC_DEX_ERR_VERSION;
    }

    kira_dex_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, dex_buf, 8U);
    hdr.version = version;
    hdr.checksum = rd_u32_le(dex_buf + 8U);
    memcpy(hdr.signature, dex_buf + 12U, 20U);
    hdr.file_size = rd_u32_le(dex_buf + 32U);
    hdr.header_size = rd_u32_le(dex_buf + 36U);
    hdr.endian_tag = rd_u32_le(dex_buf + 40U);
    hdr.link_size = rd_u32_le(dex_buf + 44U);
    hdr.link_off = rd_u32_le(dex_buf + 48U);
    hdr.map_off = rd_u32_le(dex_buf + 52U);
    hdr.string_ids_size = rd_u32_le(dex_buf + 56U);
    hdr.string_ids_off = rd_u32_le(dex_buf + 60U);
    hdr.type_ids_size = rd_u32_le(dex_buf + 64U);
    hdr.type_ids_off = rd_u32_le(dex_buf + 68U);
    hdr.proto_ids_size = rd_u32_le(dex_buf + 72U);
    hdr.proto_ids_off = rd_u32_le(dex_buf + 76U);
    hdr.field_ids_size = rd_u32_le(dex_buf + 80U);
    hdr.field_ids_off = rd_u32_le(dex_buf + 84U);
    hdr.method_ids_size = rd_u32_le(dex_buf + 88U);
    hdr.method_ids_off = rd_u32_le(dex_buf + 92U);
    hdr.class_defs_size = rd_u32_le(dex_buf + 96U);
    hdr.class_defs_off = rd_u32_le(dex_buf + 100U);
    hdr.data_size = rd_u32_le(dex_buf + 104U);
    hdr.data_off = rd_u32_le(dex_buf + 108U);

    if (hdr.header_size != KIRA_EXEC_DEX_HEADER_SIZE) {
        return KIRA_EXEC_DEX_ERR_HEADER_SIZE;
    }
    if (hdr.endian_tag != KIRA_EXEC_DEX_ENDIAN_CONST) {
        return KIRA_EXEC_DEX_ERR_ENDIAN;
    }
    if (hdr.file_size < KIRA_EXEC_DEX_HEADER_SIZE || (size_t)hdr.file_size != dex_len) {
        return KIRA_EXEC_DEX_ERR_FILE_SIZE;
    }

    uint32_t expected_adler = kira_dex_compute_adler32(dex_buf + 12U, dex_len - 12U);
    if (expected_adler != hdr.checksum) {
        return KIRA_EXEC_DEX_ERR_CHECKSUM;
    }

    /* Validate header section spans */
    if (!check_table_span(hdr.link_size, 1U, hdr.link_off, hdr.file_size) ||
        !check_table_span(hdr.string_ids_size, DEX_STRING_ID_SIZE, hdr.string_ids_off, hdr.file_size) ||
        !check_table_span(hdr.type_ids_size, DEX_TYPE_ID_SIZE, hdr.type_ids_off, hdr.file_size) ||
        !check_table_span(hdr.proto_ids_size, DEX_PROTO_ID_SIZE, hdr.proto_ids_off, hdr.file_size) ||
        !check_table_span(hdr.field_ids_size, DEX_FIELD_ID_SIZE, hdr.field_ids_off, hdr.file_size) ||
        !check_table_span(hdr.method_ids_size, DEX_METHOD_ID_SIZE, hdr.method_ids_off, hdr.file_size) ||
        !check_table_span(hdr.class_defs_size, DEX_CLASS_DEF_SIZE, hdr.class_defs_off, hdr.file_size) ||
        !check_table_span(hdr.data_size, 1U, hdr.data_off, hdr.file_size)) {
        return KIRA_EXEC_DEX_ERR_SECTION_BOUNDS;
    }
    if (hdr.map_off != 0U &&
        (hdr.map_off < KIRA_EXEC_DEX_HEADER_SIZE || hdr.map_off >= hdr.file_size)) {
        return KIRA_EXEC_DEX_ERR_SECTION_BOUNDS;
    }

    if (out_hdr != NULL) {
        *out_hdr = hdr;
    }
    return KIRA_EXEC_DEX_OK;
}

int kira_dex_vm_exec(const uint16_t *code,
                     size_t code_units,
                     const kira_dex_vm_config_t *cfg,
                     kira_dex_vm_result_t *out_res) {
    if (code == NULL || code_units == 0U || cfg == NULL || out_res == NULL) {
        return KIRA_EXEC_DEX_ERR_ARGS;
    }
    if (cfg->num_regs == 0U || cfg->num_regs > KIRA_EXEC_DEX_MAX_REGS) {
        return KIRA_EXEC_DEX_ERR_REG_BOUNDS;
    }
    if (cfg->init_reg_count > cfg->num_regs) {
        return KIRA_EXEC_DEX_ERR_REG_BOUNDS;
    }
    if (cfg->init_reg_count > 0U && cfg->init_regs == NULL) {
        return KIRA_EXEC_DEX_ERR_ARGS;
    }
    if (cfg->max_steps > KIRA_EXEC_DEX_MAX_FUEL) {
        return KIRA_EXEC_DEX_ERR_ARGS;
    }

    uint32_t fuel_limit = (cfg->max_steps == 0U) ? KIRA_EXEC_DEX_DEFAULT_FUEL : cfg->max_steps;
    uint32_t num_regs = cfg->num_regs;

    memset(out_res, 0, sizeof(*out_res));
    if (cfg->init_reg_count > 0U) {
        memcpy(out_res->regs, cfg->init_regs, (size_t)cfg->init_reg_count * sizeof(int32_t));
    }

    size_t pc = 0U;
    uint32_t steps = 0U;
    int status = KIRA_EXEC_DEX_ERR_NO_RETURN;

    while (pc < code_units) {
        if (steps >= fuel_limit) {
            status = KIRA_EXEC_DEX_ERR_FUEL_EXHAUSTED;
            break;
        }
        steps++;

        uint16_t insn = code[pc];
        uint8_t op = (uint8_t)(insn & 0xFFU);

        switch (op) {
            case KIRA_DEX_OP_NOP:
                pc += 1U;
                break;

            case KIRA_DEX_OP_MOVE: {
                uint32_t va = (uint32_t)((insn >> 8) & 0x0FU);
                uint32_t vb = (uint32_t)((insn >> 12) & 0x0FU);
                if (va >= num_regs || vb >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                out_res->regs[va] = out_res->regs[vb];
                pc += 1U;
                break;
            }

            case KIRA_DEX_OP_RETURN_VOID:
                out_res->has_return_value = false;
                out_res->return_value = 0;
                status = KIRA_EXEC_DEX_OK;
                goto done;

            case KIRA_DEX_OP_RETURN: {
                uint32_t va = (uint32_t)((insn >> 8) & 0xFFU);
                if (va >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                out_res->has_return_value = true;
                out_res->return_value = out_res->regs[va];
                status = KIRA_EXEC_DEX_OK;
                goto done;
            }

            case KIRA_DEX_OP_CONST_4: {
                uint32_t va = (uint32_t)((insn >> 8) & 0x0FU);
                uint32_t imm4 = (uint32_t)((insn >> 12) & 0x0FU);
                if (va >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                uint32_t sext = (imm4 & 0x08U) ? (imm4 | 0xFFFFFFF0U) : imm4;
                out_res->regs[va] = (int32_t)sext;
                pc += 1U;
                break;
            }

            case KIRA_DEX_OP_CONST_16: {
                if (pc + 1U >= code_units) {
                    status = KIRA_EXEC_DEX_ERR_PC_BOUNDS;
                    goto done;
                }
                uint32_t va = (uint32_t)((insn >> 8) & 0xFFU);
                if (va >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                int16_t imm16 = (int16_t)code[pc + 1U];
                out_res->regs[va] = (int32_t)imm16;
                pc += 2U;
                break;
            }

            case KIRA_DEX_OP_GOTO: {
                int8_t rel = (int8_t)((insn >> 8) & 0xFFU);
                int64_t target = (int64_t)pc + (int64_t)rel;
                if (target < 0 || (uint64_t)target >= (uint64_t)code_units) {
                    status = KIRA_EXEC_DEX_ERR_PC_BOUNDS;
                    goto done;
                }
                pc = (size_t)target;
                break;
            }

            case KIRA_DEX_OP_IF_EQ:
            case KIRA_DEX_OP_IF_NE: {
                if (pc + 1U >= code_units) {
                    status = KIRA_EXEC_DEX_ERR_PC_BOUNDS;
                    goto done;
                }
                uint32_t va = (uint32_t)((insn >> 8) & 0x0FU);
                uint32_t vb = (uint32_t)((insn >> 12) & 0x0FU);
                if (va >= num_regs || vb >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                int16_t rel = (int16_t)code[pc + 1U];
                bool cond = (op == KIRA_DEX_OP_IF_EQ)
                    ? (out_res->regs[va] == out_res->regs[vb])
                    : (out_res->regs[va] != out_res->regs[vb]);
                if (cond) {
                    int64_t target = (int64_t)pc + (int64_t)rel;
                    if (target < 0 || (uint64_t)target >= (uint64_t)code_units) {
                        status = KIRA_EXEC_DEX_ERR_PC_BOUNDS;
                        goto done;
                    }
                    pc = (size_t)target;
                } else {
                    pc += 2U;
                }
                break;
            }

            case KIRA_DEX_OP_ADD_INT:
            case KIRA_DEX_OP_SUB_INT:
            case KIRA_DEX_OP_MUL_INT:
            case KIRA_DEX_OP_DIV_INT: {
                if (pc + 1U >= code_units) {
                    status = KIRA_EXEC_DEX_ERR_PC_BOUNDS;
                    goto done;
                }
                uint32_t va = (uint32_t)((insn >> 8) & 0xFFU);
                uint16_t regs_bc = code[pc + 1U];
                uint32_t vb = (uint32_t)(regs_bc & 0xFFU);
                uint32_t vc = (uint32_t)((regs_bc >> 8) & 0xFFU);
                if (va >= num_regs || vb >= num_regs || vc >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                int32_t lhs = out_res->regs[vb];
                int32_t rhs = out_res->regs[vc];
                if (op == KIRA_DEX_OP_ADD_INT) {
                    out_res->regs[va] = (int32_t)((uint32_t)lhs + (uint32_t)rhs);
                } else if (op == KIRA_DEX_OP_SUB_INT) {
                    out_res->regs[va] = (int32_t)((uint32_t)lhs - (uint32_t)rhs);
                } else if (op == KIRA_DEX_OP_MUL_INT) {
                    out_res->regs[va] = (int32_t)((uint32_t)lhs * (uint32_t)rhs);
                } else {
                    if (rhs == 0) {
                        status = KIRA_EXEC_DEX_ERR_DIV_ZERO;
                        goto done;
                    }
                    if (lhs == INT32_MIN && rhs == -1) {
                        status = KIRA_EXEC_DEX_ERR_ARITH_OVERFLOW;
                        goto done;
                    }
                    out_res->regs[va] = lhs / rhs;
                }
                pc += 2U;
                break;
            }

            case KIRA_DEX_OP_ADD_INT_2ADDR: {
                uint32_t va = (uint32_t)((insn >> 8) & 0x0FU);
                uint32_t vb = (uint32_t)((insn >> 12) & 0x0FU);
                if (va >= num_regs || vb >= num_regs) {
                    status = KIRA_EXEC_DEX_ERR_REG_BOUNDS;
                    goto done;
                }
                out_res->regs[va] = (int32_t)((uint32_t)out_res->regs[va] +
                                              (uint32_t)out_res->regs[vb]);
                pc += 1U;
                break;
            }

            default:
                status = KIRA_EXEC_DEX_ERR_OPCODE;
                goto done;
        }
    }

done:
    out_res->steps_executed = steps;
    out_res->final_pc = (uint32_t)pc;
    return status;
}

static bool zip_entry_name_is_safe(const uint8_t *name, size_t len) {
    if (name == NULL || len == 0U) {
        return false;
    }
    /* Reject absolute paths or Windows drive prefixes */
    if (name[0] == '/' || name[0] == '\\') {
        return false;
    }
    if (len >= 2U && name[1] == ':') {
        return false;
    }

    size_t seg_start = 0U;
    for (size_t i = 0U; i <= len; ++i) {
        uint8_t c = (i < len) ? name[i] : (uint8_t)'/';
        if (i < len && (c == '\\' || c < 0x20U)) {
            return false;
        }
        if (c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2U && name[seg_start] == '.' && name[seg_start + 1U] == '.') {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    return true;
}

static bool zip_name_equals_classes_dex(const uint8_t *name, size_t len) {
    static const char kTarget[] = "classes.dex";
    const size_t kTargetLen = sizeof(kTarget) - 1U;
    return (len == kTargetLen) && (memcmp(name, kTarget, kTargetLen) == 0);
}

static bool find_eocd(const uint8_t *buf, size_t len, size_t *out_eocd_off) {
    if (len < ZIP_EOCD_MIN_SIZE) {
        return false;
    }
    size_t max_back = (len < ZIP_EOCD_MAX_SEARCH) ? len : ZIP_EOCD_MAX_SEARCH;
    size_t min_pos = len - max_back;
    size_t pos = len - ZIP_EOCD_MIN_SIZE;

    for (;;) {
        if (rd_u32_le(buf + pos) == ZIP_SIG_EOCD) {
            uint16_t comment_len = rd_u16_le(buf + pos + 20U);
            if (pos + ZIP_EOCD_MIN_SIZE + (size_t)comment_len == len) {
                *out_eocd_off = pos;
                return true;
            }
        }
        if (pos == min_pos) {
            break;
        }
        pos--;
    }
    return false;
}

static int verify_and_extract_lfh(const uint8_t *apk_buf,
                                  size_t apk_len,
                                  size_t lfh_off,
                                  uint16_t expected_method,
                                  uint32_t expected_crc32,
                                  uint32_t expected_size,
                                  const uint8_t **out_dex_ptr,
                                  size_t *out_dex_len) {
    if (lfh_off > apk_len || apk_len - lfh_off < ZIP_LFH_MIN_SIZE) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }
    if (rd_u32_le(apk_buf + lfh_off) != ZIP_SIG_LFH) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }

    uint16_t method = rd_u16_le(apk_buf + lfh_off + 8U);
    uint32_t lfh_crc = rd_u32_le(apk_buf + lfh_off + 14U);
    uint32_t lfh_comp = rd_u32_le(apk_buf + lfh_off + 18U);
    uint32_t lfh_uncomp = rd_u32_le(apk_buf + lfh_off + 22U);
    uint16_t name_len = rd_u16_le(apk_buf + lfh_off + 26U);
    uint16_t extra_len = rd_u16_le(apk_buf + lfh_off + 28U);

    uint64_t name_off = (uint64_t)lfh_off + ZIP_LFH_MIN_SIZE;
    uint64_t data_off = name_off + (uint64_t)name_len + (uint64_t)extra_len;
    if (data_off > (uint64_t)apk_len) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }

    const uint8_t *name_ptr = apk_buf + (size_t)name_off;
    if (!zip_entry_name_is_safe(name_ptr, name_len)) {
        return KIRA_EXEC_DEX_ERR_ZIP_SLIP;
    }
    if (!zip_name_equals_classes_dex(name_ptr, name_len)) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }

    if (method != ZIP_METHOD_STORED || expected_method != ZIP_METHOD_STORED) {
        return KIRA_EXEC_DEX_ERR_UNSUPPORTED_COMP;
    }

    uint32_t data_size = (expected_size != 0U) ? expected_size : lfh_uncomp;
    if (lfh_comp != 0U && lfh_comp != lfh_uncomp) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }
    if (lfh_uncomp != 0U && expected_size != 0U && lfh_uncomp != expected_size) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }
    if ((uint64_t)data_size > (uint64_t)apk_len - data_off) {
        return KIRA_EXEC_DEX_ERR_TRUNCATED;
    }

    const uint8_t *payload = apk_buf + (size_t)data_off;
    uint32_t crc_to_check = (expected_crc32 != 0U) ? expected_crc32 : lfh_crc;
    if (crc_to_check != 0U) {
        if (compute_crc32(payload, (size_t)data_size) != crc_to_check) {
            return KIRA_EXEC_DEX_ERR_CRC32;
        }
    }

    *out_dex_ptr = payload;
    *out_dex_len = (size_t)data_size;
    return KIRA_EXEC_DEX_OK;
}

int kira_apk_extract_dex(const uint8_t *apk_buf,
                         size_t apk_len,
                         const uint8_t **out_dex_ptr,
                         size_t *out_dex_len) {
    if (apk_buf == NULL || out_dex_ptr == NULL || out_dex_len == NULL) {
        return KIRA_EXEC_DEX_ERR_ARGS;
    }
    *out_dex_ptr = NULL;
    *out_dex_len = 0U;

    if (apk_len < ZIP_LFH_MIN_SIZE) {
        return KIRA_EXEC_DEX_ERR_TRUNCATED;
    }

    /* Primary path: scan ZIP Central Directory */
    size_t eocd_off = 0U;
    if (find_eocd(apk_buf, apk_len, &eocd_off)) {
        uint16_t cd_entries = rd_u16_le(apk_buf + eocd_off + 10U);
        uint32_t cd_size = rd_u32_le(apk_buf + eocd_off + 12U);
        uint32_t cd_off = rd_u32_le(apk_buf + eocd_off + 16U);

        if ((uint64_t)cd_off + (uint64_t)cd_size > (uint64_t)eocd_off) {
            return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
        }

        bool found = false;
        size_t found_lfh_off = 0U;
        uint16_t found_method = 0U;
        uint32_t found_crc = 0U;
        uint32_t found_size = 0U;

        size_t pos = (size_t)cd_off;
        size_t cd_end = (size_t)cd_off + (size_t)cd_size;

        for (uint16_t i = 0U; i < cd_entries; ++i) {
            if (cd_end - pos < ZIP_CDFH_MIN_SIZE) {
                return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
            }
            if (rd_u32_le(apk_buf + pos) != ZIP_SIG_CDFH) {
                return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
            }

            uint16_t method = rd_u16_le(apk_buf + pos + 10U);
            uint32_t crc32 = rd_u32_le(apk_buf + pos + 16U);
            uint32_t comp_size = rd_u32_le(apk_buf + pos + 20U);
            uint32_t uncomp_size = rd_u32_le(apk_buf + pos + 24U);
            uint16_t name_len = rd_u16_le(apk_buf + pos + 28U);
            uint16_t extra_len = rd_u16_le(apk_buf + pos + 30U);
            uint16_t comment_len = rd_u16_le(apk_buf + pos + 32U);
            uint32_t lfh_off = rd_u32_le(apk_buf + pos + 42U);

            uint64_t next_pos = (uint64_t)pos + ZIP_CDFH_MIN_SIZE +
                                (uint64_t)name_len + (uint64_t)extra_len +
                                (uint64_t)comment_len;
            if (next_pos > (uint64_t)cd_end) {
                return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
            }

            const uint8_t *name_ptr = apk_buf + pos + ZIP_CDFH_MIN_SIZE;
            if (!zip_entry_name_is_safe(name_ptr, name_len)) {
                return KIRA_EXEC_DEX_ERR_ZIP_SLIP;
            }

            if (!found && zip_name_equals_classes_dex(name_ptr, name_len)) {
                if (method == ZIP_METHOD_STORED && comp_size != uncomp_size) {
                    return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
                }
                found = true;
                found_lfh_off = (size_t)lfh_off;
                found_method = method;
                found_crc = crc32;
                found_size = uncomp_size;
            }

            pos = (size_t)next_pos;
        }

        if (!found) {
            return KIRA_EXEC_DEX_ERR_NOT_FOUND;
        }
        return verify_and_extract_lfh(apk_buf, apk_len, found_lfh_off,
                                      found_method, found_crc, found_size,
                                      out_dex_ptr, out_dex_len);
    }

    /* Fallback path: sequential Local File Header walk */
    size_t pos = 0U;
    uint32_t count = 0U;
    bool found = false;
    size_t found_lfh_off = 0U;
    uint16_t found_method = 0U;
    uint32_t found_crc = 0U;
    uint32_t found_size = 0U;

    while (pos + ZIP_LFH_MIN_SIZE <= apk_len &&
           rd_u32_le(apk_buf + pos) == ZIP_SIG_LFH) {
        if (++count > KIRA_EXEC_DEX_MAX_ZIP_ENTRIES) {
            return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
        }

        uint16_t method = rd_u16_le(apk_buf + pos + 8U);
        uint32_t crc32 = rd_u32_le(apk_buf + pos + 14U);
        uint32_t comp_size = rd_u32_le(apk_buf + pos + 18U);
        uint32_t uncomp_size = rd_u32_le(apk_buf + pos + 22U);
        uint16_t name_len = rd_u16_le(apk_buf + pos + 26U);
        uint16_t extra_len = rd_u16_le(apk_buf + pos + 28U);

        uint64_t data_off = (uint64_t)pos + ZIP_LFH_MIN_SIZE +
                            (uint64_t)name_len + (uint64_t)extra_len;
        uint64_t next_pos = data_off + (uint64_t)comp_size;
        if (next_pos > (uint64_t)apk_len) {
            return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
        }

        const uint8_t *name_ptr = apk_buf + pos + ZIP_LFH_MIN_SIZE;
        if (!zip_entry_name_is_safe(name_ptr, name_len)) {
            return KIRA_EXEC_DEX_ERR_ZIP_SLIP;
        }

        if (!found && zip_name_equals_classes_dex(name_ptr, name_len)) {
            found = true;
            found_lfh_off = pos;
            found_method = method;
            found_crc = crc32;
            found_size = uncomp_size;
        }

        pos = (size_t)next_pos;
    }

    if (count == 0U) {
        return KIRA_EXEC_DEX_ERR_ZIP_FORMAT;
    }
    if (!found) {
        return KIRA_EXEC_DEX_ERR_NOT_FOUND;
    }

    return verify_and_extract_lfh(apk_buf, apk_len, found_lfh_off,
                                  found_method, found_crc, found_size,
                                  out_dex_ptr, out_dex_len);
}
