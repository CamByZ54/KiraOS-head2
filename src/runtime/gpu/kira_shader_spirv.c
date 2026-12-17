/*
 * KiraOS - Khronos SPIR-V Binary Shader Module Inspector & Synthetic Builder
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_shader_spirv.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    const uint32_t *words;
    const uint8_t  *bytes;
    bool            swap;
    bool            is_be;
} kira_spv_reader_t;

/* Internal Khronos SPIR-V Function & CFG opcodes for bounded traversal validation */
#define KIRA_SPV_OP_FUNCTION             54u
#define KIRA_SPV_OP_FUNCTION_PARAMETER   55u
#define KIRA_SPV_OP_FUNCTION_END         56u
#define KIRA_SPV_OP_LOOP_MERGE           246u
#define KIRA_SPV_OP_SELECTION_MERGE      247u
#define KIRA_SPV_OP_LABEL                248u
#define KIRA_SPV_OP_BRANCH               249u
#define KIRA_SPV_OP_BRANCH_CONDITIONAL   250u
#define KIRA_SPV_OP_SWITCH               251u
#define KIRA_SPV_OP_KILL                 252u
#define KIRA_SPV_OP_RETURN               253u
#define KIRA_SPV_OP_RETURN_VALUE         254u
#define KIRA_SPV_OP_UNREACHABLE          255u
#define KIRA_SPV_OP_TERMINATE_INVOCATION 4416u

typedef struct {
    bool     in_function;
    bool     in_block;
    uint32_t function_count;
    uint32_t block_count;
    uint32_t current_func_id;
} kira_spv_cfg_state_t;

/*
 * Contract: kira_spv_read_u32_le
 *   requires:   p != NULL and points to at least 4 readable bytes.
 *   ensures:    decodes a little-endian 32-bit unsigned integer without alignment
 *               assumptions or signed shift UB.
 *   terminates: constant time O(1).
 *   effects:    pure read; no memory mutation.
 */
static inline uint32_t kira_spv_read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: kira_spv_read_u32_be
 *   requires:   p != NULL and points to at least 4 readable bytes.
 *   ensures:    decodes a big-endian 32-bit unsigned integer without alignment
 *               assumptions or signed shift UB.
 *   terminates: constant time O(1).
 *   effects:    pure read; no memory mutation.
 */
static inline uint32_t kira_spv_read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

/*
 * Contract: kira_spv_bswap32
 *   requires:   none.
 *   ensures:    returns byte-swapped 32-bit unsigned value of v.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_spv_bswap32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

/*
 * Contract: kira_spv_fetch_word
 *   requires:   r != NULL, (r->words != NULL || r->bytes != NULL), and idx < word_count.
 *   ensures:    returns the host-endian 32-bit SPIR-V word at index idx without
 *               unaligned pointer dereference or integer overflow.
 *   terminates: constant time O(1).
 *   effects:    pure read; no memory mutation.
 */
static inline uint32_t kira_spv_fetch_word(const kira_spv_reader_t *r, size_t idx) {
    if (r->words != NULL) {
        uint32_t w = r->words[idx];
        return r->swap ? kira_spv_bswap32(w) : w;
    }
    const uint8_t *p = r->bytes + (idx * 4u);
    return r->is_be ? kira_spv_read_u32_be(p) : kira_spv_read_u32_le(p);
}

/*
 * Contract: kira_spv_cap_to_bit
 *   requires:   none.
 *   ensures:    returns capability bitmask flag for known capability, or 0u.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_spv_cap_to_bit(uint32_t cap) {
    switch (cap) {
        case KIRA_SPV_CAP_MATRIX:       return KIRA_SPV_CAP_BIT_MATRIX;
        case KIRA_SPV_CAP_SHADER:       return KIRA_SPV_CAP_BIT_SHADER;
        case KIRA_SPV_CAP_GEOMETRY:     return KIRA_SPV_CAP_BIT_GEOMETRY;
        case KIRA_SPV_CAP_TESSELLATION: return KIRA_SPV_CAP_BIT_TESSELLATION;
        case KIRA_SPV_CAP_FLOAT64:      return KIRA_SPV_CAP_BIT_FLOAT64;
        case KIRA_SPV_CAP_INT64:        return KIRA_SPV_CAP_BIT_INT64;
        default:                        return 0u;
    }
}

/*
 * Contract: kira_spv_id_valid
 *   requires:   none (bound is full uint32_t SPIR-V ID bound).
 *   ensures:    returns true iff 0 < id && id < bound (0-float INT8-safe).
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline bool kira_spv_id_valid(uint32_t id, uint32_t bound) {
    return id != 0u && id < bound;
}

/*
 * Contract: kira_spv_addr_model_valid
 *   requires:   none.
 *   ensures:    returns true iff addr_model is a supported Khronos SPIR-V addressing model.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static bool kira_spv_addr_model_valid(uint32_t addr_model) {
    return addr_model == KIRA_SPV_ADDR_LOGICAL ||
           addr_model == KIRA_SPV_ADDR_PHYSICAL32 ||
           addr_model == KIRA_SPV_ADDR_PHYSICAL64 ||
           addr_model == KIRA_SPV_ADDR_PHYSICAL_STORAGE_64;
}

/*
 * Contract: kira_spv_mem_model_valid
 *   requires:   none.
 *   ensures:    returns true iff mem_model is a supported Khronos SPIR-V memory model.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static bool kira_spv_mem_model_valid(uint32_t mem_model) {
    return mem_model == KIRA_SPV_MEM_SIMPLE ||
           mem_model == KIRA_SPV_MEM_GLSL450 ||
           mem_model == KIRA_SPV_MEM_OPENCL ||
           mem_model == KIRA_SPV_MEM_VULKAN;
}

/*
 * Contract: kira_spv_exec_model_valid
 *   requires:   none.
 *   ensures:    returns true iff exec_model is a known Khronos SPIR-V execution model.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static bool kira_spv_exec_model_valid(uint32_t exec_model) {
    if (exec_model <= KIRA_SPV_EXEC_KERNEL) {
        return true;
    }
    switch (exec_model) {
        case 5267u: /* TaskNV */
        case 5268u: /* MeshNV */
        case 5313u: /* RayGenerationKHR */
        case 5314u: /* IntersectionKHR */
        case 5315u: /* AnyHitKHR */
        case 5316u: /* ClosestHitKHR */
        case 5317u: /* MissKHR */
        case 5318u: /* CallableKHR */
        case 5364u: /* TaskEXT */
        case 5365u: /* MeshEXT */
            return true;
        default:
            return false;
    }
}

_Static_assert(sizeof(kira_spv_module_t) <= 16384u,
               "kira_spv_module_t must remain <= 16 KiB for <64 KiB stack budget");

/*
 * Contract: kira_spv_decode_literal_string
 *   requires:   r != NULL; start_idx and inst_end bound a valid instruction slice
 *               within the underlying stream; dst != NULL implies dst_cap > 0.
 *   ensures:    validates NUL-terminated UTF-8 literal string within [start_idx, inst_end),
 *               optionally copying into dst[0..dst_cap) without buffer overflow, and
 *               writes *out_next_idx = terminating_word + 1 on KIRA_SPV_OK.
 *   terminates: bounded linear scan over words[start_idx..inst_end) (<= 65535 words).
 *   effects:    writes dst (when non-NULL) and *out_next_idx (when non-NULL) only.
 */
static kira_spv_status_t kira_spv_decode_literal_string(const kira_spv_reader_t *r,
                                                        size_t start_idx,
                                                        size_t inst_end,
                                                        char *dst,
                                                        size_t dst_cap,
                                                        size_t *out_next_idx) {
    if (dst && dst_cap > 0u) {
        dst[0] = '\0';
    }
    if (start_idx >= inst_end || (dst != NULL && dst_cap == 0u)) {
        return KIRA_SPV_ERR_MALFORMED_STRING;
    }

    size_t out_len = 0u;
    for (size_t wi = start_idx; wi < inst_end; ++wi) {
        uint32_t w = kira_spv_fetch_word(r, wi);
        for (unsigned byte_i = 0u; byte_i < 4u; ++byte_i) {
            uint8_t ch = (uint8_t)((w >> (byte_i * 8u)) & 0xFFu);
            if (ch == 0u) {
                for (unsigned tail = byte_i + 1u; tail < 4u; ++tail) {
                    if (((w >> (tail * 8u)) & 0xFFu) != 0u) {
                        if (dst && dst_cap > 0u) {
                            dst[0] = '\0';
                        }
                        return KIRA_SPV_ERR_MALFORMED_STRING;
                    }
                }
                if (dst) {
                    dst[out_len] = '\0';
                }
                if (out_next_idx) {
                    *out_next_idx = wi + 1u;
                }
                return KIRA_SPV_OK;
            }
            if (dst) {
                if (out_len + 1u >= dst_cap) {
                    dst[0] = '\0';
                    return KIRA_SPV_ERR_OVERFLOW;
                }
                dst[out_len++] = (char)ch;
            }
        }
    }

    /* Reached end of instruction without finding NUL terminator */
    if (dst && dst_cap > 0u) {
        dst[0] = '\0';
    }
    return KIRA_SPV_ERR_MALFORMED_STRING;
}

/*
 * Contract: kira_spv_validate_header_words
 *   requires:   r != NULL && out != NULL; at least KIRA_SPV_HEADER_WORDS readable.
 *   ensures:    validates SPIR-V magic/endianness, version, bound > 0, schema == 0.
 *   terminates: always (constant-time).
 *   effects:    populates *out header fields and returns KIRA_SPV_OK on valid header.
 */
static kira_spv_status_t kira_spv_validate_header_words(const kira_spv_reader_t *r,
                                                        bool byte_swapped,
                                                        kira_spv_module_t *out) {
    uint32_t magic = kira_spv_fetch_word(r, 0u);
    if (magic != KIRA_SPV_MAGIC) {
        return KIRA_SPV_ERR_BAD_MAGIC;
    }

    uint32_t version = kira_spv_fetch_word(r, 1u);
    /* Per SPIR-V spec, top byte (bits 24..31) and low byte (bits 0..7) must be 0 */
    if ((version & 0xFF0000FFu) != 0u) {
        return KIRA_SPV_ERR_BAD_VERSION;
    }
    uint8_t major = (uint8_t)((version >> 16) & 0xFFu);
    uint8_t minor = (uint8_t)((version >> 8) & 0xFFu);
    if (major == 0u) {
        return KIRA_SPV_ERR_BAD_VERSION;
    }

    uint32_t generator = kira_spv_fetch_word(r, 2u);
    uint32_t bound     = kira_spv_fetch_word(r, 3u);
    uint32_t schema    = kira_spv_fetch_word(r, 4u);

    if (bound == 0u) {
        return KIRA_SPV_ERR_BAD_ID;
    }
    if (schema != 0u) {
        return KIRA_SPV_ERR_BAD_SCHEMA;
    }

    out->header.magic             = magic;
    out->header.version_raw       = version;
    out->header.version_major     = major;
    out->header.version_minor     = minor;
    out->header.generator_id      = generator;
    out->header.generator_tool    = (uint16_t)((generator >> 16) & 0xFFFFu);
    out->header.generator_version = (uint16_t)(generator & 0xFFFFu);
    out->header.bound             = bound;
    out->header.schema            = schema;
    out->header.byte_swapped      = byte_swapped;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_process_inst
 *   requires:   r != NULL && cfg != NULL && out != NULL; wc >= 1 and pos + wc <= stream_words.
 *   ensures:    validates IDs against out->header.bound, records capabilities/entry points/decorations,
 *               enforces CFG function/block/terminator nesting & operand bounds,
 *               rejects duplicate OpMemoryModel, invalid execution models, empty entry names,
 *               self-typed spec constants, and malformed OpDecorate operand counts;
 *               invokes visitor callback if non-NULL.
 *   terminates: always, in O(wc) steps.
 *   effects:    mutates *cfg, *out metadata arrays/counts, and invokes visitor.
 */
static kira_spv_status_t kira_spv_process_inst(const kira_spv_reader_t *r,
                                               size_t pos,
                                               size_t word_offset,
                                               uint16_t wc,
                                               uint16_t op,
                                               kira_spv_cfg_state_t *cfg,
                                               kira_spv_visitor_fn visitor,
                                               void *user_data,
                                               kira_spv_module_t *out) {
    const uint32_t bound = out->header.bound;
    const size_t inst_end = pos + (size_t)wc;

    kira_spv_visit_info_t visit = { 0 };
    if (visitor != NULL) {
        visit.opcode      = op;
        visit.word_count  = wc;
        visit.word_offset = word_offset;
    }

    char literal_buf[KIRA_SPV_ENTRY_NAME_MAX];
    literal_buf[0] = '\0';

    out->instruction_count++;

    switch (op) {
        case KIRA_SPV_OP_NOP: {
            if (wc != 1u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            break;
        }

        case KIRA_SPV_OP_STRING: {
            if (wc < 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t result_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(result_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            size_t next_idx = 0u;
            kira_spv_status_t st = kira_spv_decode_literal_string(
                r, pos + 2u, inst_end, NULL, 0u, &next_idx);
            if (st != KIRA_SPV_OK) {
                return st;
            }
            if (next_idx != inst_end) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            visit.arg0 = result_id;
            break;
        }

        case KIRA_SPV_OP_EXTENSION: {
            if (wc < 2u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            size_t next_idx = 0u;
            kira_spv_status_t st = kira_spv_decode_literal_string(
                r, pos + 1u, inst_end, literal_buf, sizeof(literal_buf), &next_idx);
            if (st != KIRA_SPV_OK) {
                return st;
            }
            if (next_idx != inst_end || literal_buf[0] == '\0') {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            out->extension_count++;
            visit.literal_str = literal_buf;
            break;
        }

        case KIRA_SPV_OP_MEMORY_MODEL: {
            if (wc != 3u || out->has_memory_model) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t addr_model = kira_spv_fetch_word(r, pos + 1u);
            uint32_t mem_model  = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_addr_model_valid(addr_model) ||
                !kira_spv_mem_model_valid(mem_model)) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            out->has_memory_model = true;
            out->addressing_model = addr_model;
            out->memory_model     = mem_model;
            visit.arg0 = addr_model;
            visit.arg1 = mem_model;
            break;
        }

        case KIRA_SPV_OP_CAPABILITY: {
            if (wc != 2u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t cap = kira_spv_fetch_word(r, pos + 1u);
            out->capability_mask |= kira_spv_cap_to_bit(cap);
            if (out->capability_count >= KIRA_SPV_MAX_CAPABILITIES) {
                return KIRA_SPV_ERR_OVERFLOW;
            }
            out->capabilities[out->capability_count++] = cap;
            visit.arg0 = cap;
            break;
        }

        case KIRA_SPV_OP_ENTRY_POINT: {
            if (wc < 4u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            if (out->entry_point_count >= KIRA_SPV_MAX_ENTRY_POINTS) {
                return KIRA_SPV_ERR_OVERFLOW;
            }
            uint32_t exec_model = kira_spv_fetch_word(r, pos + 1u);
            uint32_t entry_id   = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_exec_model_valid(exec_model)) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            if (!kira_spv_id_valid(entry_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }

            kira_spv_entry_point_t *ep = &out->entry_points[out->entry_point_count];
            memset(ep, 0, sizeof(*ep));
            ep->execution_model = exec_model;
            ep->entry_id        = entry_id;

            size_t next_idx = 0u;
            kira_spv_status_t st = kira_spv_decode_literal_string(
                r, pos + 3u, inst_end,
                ep->name, sizeof(ep->name), &next_idx);
            if (st != KIRA_SPV_OK) {
                return st;
            }
            if (ep->name[0] == '\0') {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }

            for (size_t ii = next_idx; ii < inst_end; ++ii) {
                uint32_t iface_id = kira_spv_fetch_word(r, ii);
                if (!kira_spv_id_valid(iface_id, bound)) {
                    return KIRA_SPV_ERR_BAD_ID;
                }
                if (ep->interface_count >= KIRA_SPV_MAX_INTERFACES) {
                    return KIRA_SPV_ERR_OVERFLOW;
                }
                ep->interfaces[ep->interface_count++] = iface_id;
            }
            out->entry_point_count++;
            visit.arg0        = exec_model;
            visit.arg1        = entry_id;
            visit.literal_str = ep->name;
            break;
        }

        case KIRA_SPV_OP_EXECUTION_MODE: {
            if (wc < 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t entry_id = kira_spv_fetch_word(r, pos + 1u);
            uint32_t mode     = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(entry_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            if (mode == KIRA_SPV_MODE_LOCAL_SIZE) {
                if (wc != 6u) {
                    return KIRA_SPV_ERR_MALFORMED_INST;
                }
                for (size_t e = 0u; e < out->entry_point_count; ++e) {
                    if (out->entry_points[e].entry_id == entry_id) {
                        out->entry_points[e].has_local_size = true;
                        out->entry_points[e].local_size[0] = kira_spv_fetch_word(r, pos + 3u);
                        out->entry_points[e].local_size[1] = kira_spv_fetch_word(r, pos + 4u);
                        out->entry_points[e].local_size[2] = kira_spv_fetch_word(r, pos + 5u);
                        break;
                    }
                }
            }
            visit.arg0 = entry_id;
            visit.arg1 = mode;
            break;
        }

        case KIRA_SPV_OP_EXECUTION_MODE_ID: {
            if (wc < 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t entry_id = kira_spv_fetch_word(r, pos + 1u);
            uint32_t mode     = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(entry_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            if (mode == KIRA_SPV_MODE_LOCAL_SIZE_ID && wc != 6u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            for (size_t ii = pos + 3u; ii < inst_end; ++ii) {
                uint32_t op_id = kira_spv_fetch_word(r, ii);
                if (!kira_spv_id_valid(op_id, bound)) {
                    return KIRA_SPV_ERR_BAD_ID;
                }
            }
            out->execution_mode_id_count++;
            visit.arg0 = entry_id;
            visit.arg1 = mode;
            if (wc >= 4u) {
                visit.arg2 = kira_spv_fetch_word(r, pos + 3u);
            }
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT_TRUE:
        case KIRA_SPV_OP_SPEC_CONSTANT_FALSE: {
            if (wc != 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t type_id   = kira_spv_fetch_word(r, pos + 1u);
            uint32_t result_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(type_id, bound) ||
                !kira_spv_id_valid(result_id, bound) ||
                type_id == result_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            out->spec_constant_count++;
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT: {
            if (wc < 4u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t type_id   = kira_spv_fetch_word(r, pos + 1u);
            uint32_t result_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(type_id, bound) ||
                !kira_spv_id_valid(result_id, bound) ||
                type_id == result_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            out->spec_constant_count++;
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            visit.arg2 = kira_spv_fetch_word(r, pos + 3u);
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT_COMPOSITE: {
            if (wc < 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t type_id   = kira_spv_fetch_word(r, pos + 1u);
            uint32_t result_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(type_id, bound) ||
                !kira_spv_id_valid(result_id, bound) ||
                type_id == result_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            for (size_t ii = pos + 3u; ii < inst_end; ++ii) {
                uint32_t elem_id = kira_spv_fetch_word(r, ii);
                if (!kira_spv_id_valid(elem_id, bound)) {
                    return KIRA_SPV_ERR_BAD_ID;
                }
            }
            out->spec_constant_count++;
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            break;
        }

        case KIRA_SPV_OP_DECORATE: {
            if (wc < 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t target_id  = kira_spv_fetch_word(r, pos + 1u);
            uint32_t decoration = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(target_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            if ((decoration == KIRA_SPV_DEC_LOCATION ||
                 decoration == KIRA_SPV_DEC_BINDING ||
                 decoration == KIRA_SPV_DEC_DESCRIPTOR_SET ||
                 decoration == KIRA_SPV_DEC_ARRAY_STRIDE ||
                 decoration == KIRA_SPV_DEC_BUILTIN) &&
                wc != 4u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            if ((decoration == KIRA_SPV_DEC_BLOCK ||
                 decoration == KIRA_SPV_DEC_BUFFER_BLOCK) &&
                wc != 3u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t lit = (wc >= 4u) ? kira_spv_fetch_word(r, pos + 3u) : 0u;

            out->total_decoration_count++;
            if (decoration == KIRA_SPV_DEC_LOCATION) {
                out->location_decoration_count++;
            } else if (decoration == KIRA_SPV_DEC_BINDING) {
                out->binding_decoration_count++;
            } else if (decoration == KIRA_SPV_DEC_DESCRIPTOR_SET) {
                out->descriptor_set_decoration_count++;
            } else if (decoration == KIRA_SPV_DEC_BUILTIN) {
                out->builtin_decoration_count++;
            }

            if (out->decoration_count < KIRA_SPV_MAX_DECORATIONS) {
                kira_spv_decoration_t *dec = &out->decorations[out->decoration_count++];
                dec->target_id   = target_id;
                dec->decoration  = decoration;
                dec->has_literal = (wc >= 4u);
                dec->literal     = lit;
            } else {
                out->overflow_decoration_count++;
            }

            visit.arg0 = target_id;
            visit.arg1 = decoration;
            visit.arg2 = lit;
            break;
        }

        case KIRA_SPV_OP_FUNCTION: {
            if (wc != 5u || cfg->in_function) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t res_type  = kira_spv_fetch_word(r, pos + 1u);
            uint32_t res_id    = kira_spv_fetch_word(r, pos + 2u);
            uint32_t func_type = kira_spv_fetch_word(r, pos + 4u);
            if (!kira_spv_id_valid(res_type, bound) ||
                !kira_spv_id_valid(res_id, bound) ||
                !kira_spv_id_valid(func_type, bound) ||
                res_type == res_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_function     = true;
            cfg->in_block        = false;
            cfg->current_func_id = res_id;
            cfg->function_count++;
            visit.arg0 = res_type;
            visit.arg1 = res_id;
            visit.arg2 = func_type;
            break;
        }

        case KIRA_SPV_OP_FUNCTION_PARAMETER: {
            if (wc != 3u || !cfg->in_function || cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t res_type = kira_spv_fetch_word(r, pos + 1u);
            uint32_t res_id   = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(res_type, bound) ||
                !kira_spv_id_valid(res_id, bound) ||
                res_type == res_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            visit.arg0 = res_type;
            visit.arg1 = res_id;
            break;
        }

        case KIRA_SPV_OP_FUNCTION_END: {
            if (wc != 1u || !cfg->in_function || cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            cfg->in_function     = false;
            cfg->current_func_id = 0u;
            break;
        }

        case KIRA_SPV_OP_LABEL: {
            if (wc != 2u || !cfg->in_function || cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t label_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(label_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_block = true;
            cfg->block_count++;
            visit.arg0 = label_id;
            break;
        }

        case KIRA_SPV_OP_LOOP_MERGE: {
            if (wc < 4u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t merge_id    = kira_spv_fetch_word(r, pos + 1u);
            uint32_t continue_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(merge_id, bound) ||
                !kira_spv_id_valid(continue_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            visit.arg0 = merge_id;
            visit.arg1 = continue_id;
            break;
        }

        case KIRA_SPV_OP_SELECTION_MERGE: {
            if (wc != 3u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t merge_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(merge_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            visit.arg0 = merge_id;
            break;
        }

        case KIRA_SPV_OP_BRANCH: {
            if (wc != 2u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t target_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(target_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_block = false;
            visit.arg0 = target_id;
            break;
        }

        case KIRA_SPV_OP_BRANCH_CONDITIONAL: {
            if ((wc != 4u && wc != 6u) || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t cond_id  = kira_spv_fetch_word(r, pos + 1u);
            uint32_t true_id  = kira_spv_fetch_word(r, pos + 2u);
            uint32_t false_id = kira_spv_fetch_word(r, pos + 3u);
            if (!kira_spv_id_valid(cond_id, bound) ||
                !kira_spv_id_valid(true_id, bound) ||
                !kira_spv_id_valid(false_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_block = false;
            visit.arg0 = cond_id;
            visit.arg1 = true_id;
            visit.arg2 = false_id;
            break;
        }

        case KIRA_SPV_OP_SWITCH: {
            if (wc < 3u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t sel_id = kira_spv_fetch_word(r, pos + 1u);
            uint32_t def_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(sel_id, bound) ||
                !kira_spv_id_valid(def_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_block = false;
            visit.arg0 = sel_id;
            visit.arg1 = def_id;
            break;
        }

        case KIRA_SPV_OP_KILL:
        case KIRA_SPV_OP_RETURN:
        case KIRA_SPV_OP_UNREACHABLE:
        case KIRA_SPV_OP_TERMINATE_INVOCATION: {
            if (wc != 1u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            cfg->in_block = false;
            break;
        }

        case KIRA_SPV_OP_RETURN_VALUE: {
            if (wc != 2u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t val_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(val_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            cfg->in_block = false;
            visit.arg0 = val_id;
            break;
        }

        default:
            /* Other valid SPIR-V instructions are skipped safely by wc */
            break;
    }

    if (visitor != NULL) {
        kira_spv_status_t vst = visitor(&visit, user_data);
        if (vst != KIRA_SPV_OK) {
            return vst;
        }
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_parse_stream_impl
 *   requires:   r != NULL, word_count >= KIRA_SPV_HEADER_WORDS, out != NULL (zeroed).
 *   ensures:    validates SPIR-V header (magic, version, bound, schema), every
 *               instruction word_count (wc >= 1, pos + wc <= word_count) without
 *               integer overflow, and CFG function/block closure; populates *out on KIRA_SPV_OK.
 *   terminates: bounded linear scan of word_count words; pos strictly increases by wc >= 1.
 *   effects:    writes *out only; zero heap allocation and zero floating-point ops.
 */
static kira_spv_status_t kira_spv_parse_stream_impl(const kira_spv_reader_t *r,
                                                    size_t word_count,
                                                    bool byte_swapped,
                                                    kira_spv_visitor_fn visitor,
                                                    void *user_data,
                                                    kira_spv_module_t *out) {
    kira_spv_status_t hst = kira_spv_validate_header_words(r, byte_swapped, out);
    if (hst != KIRA_SPV_OK) {
        return hst;
    }
    out->word_count = word_count;

    kira_spv_cfg_state_t cfg = { 0 };
    size_t pos = KIRA_SPV_HEADER_WORDS;
    while (pos < word_count) {
        uint32_t inst_word = kira_spv_fetch_word(r, pos);
        uint32_t wc = (inst_word >> 16) & 0xFFFFu;
        uint32_t op = inst_word & 0xFFFFu;

        if (wc == 0u) {
            return KIRA_SPV_ERR_BAD_WORD_COUNT;
        }
        if ((size_t)wc > word_count - pos) {
            return KIRA_SPV_ERR_TRUNCATED;
        }

        kira_spv_status_t ist = kira_spv_process_inst(
            r, pos, pos, (uint16_t)wc, (uint16_t)op, &cfg, visitor, user_data, out);
        if (ist != KIRA_SPV_OK) {
            return ist;
        }

        pos += (size_t)wc;
    }

    if (cfg.in_function || cfg.in_block) {
        return KIRA_SPV_ERR_TRUNCATED;
    }

    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_parse_stream
 *   requires:   r != NULL, (r->words != NULL || r->bytes != NULL), out != NULL.
 *   ensures:    zero-initializes *out; on KIRA_SPV_OK *out holds validated header,
 *               capabilities, entry points, and decorations; on error *out is zeroed.
 *   terminates: bounded linear scan of word_count words; each instruction advances pos >= 1.
 *   effects:    writes *out only; zero heap allocation and zero static/BSS state.
 */
static kira_spv_status_t kira_spv_parse_stream(const kira_spv_reader_t *r,
                                               size_t word_count,
                                               bool byte_swapped,
                                               kira_spv_visitor_fn visitor,
                                               void *user_data,
                                               kira_spv_module_t *out) {
    if (!r || (!r->words && !r->bytes) || !out) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (word_count < KIRA_SPV_HEADER_WORDS) {
        return KIRA_SPV_ERR_TOO_SMALL;
    }

    memset(out, 0, sizeof(*out));
    kira_spv_status_t st = kira_spv_parse_stream_impl(
        r, word_count, byte_swapped, visitor, user_data, out);
    if (st != KIRA_SPV_OK) {
        memset(out, 0, sizeof(*out));
    }
    return st;
}

/*
 * Contract: kira_spv_parse_words_ex
 *   requires:   words != NULL, out != NULL.
 *   ensures:    detects host vs. swapped endianness from magic 0x07230203 and
 *               validates words[0..word_count) via bounded streaming inspection.
 *   terminates: linear scan of words[0..word_count).
 *   effects:    writes *out and invokes optional visitor; zero static/BSS state.
 */
kira_spv_status_t kira_spv_parse_words_ex(const uint32_t *words,
                                          size_t word_count,
                                          kira_spv_visitor_fn visitor,
                                          void *user_data,
                                          kira_spv_module_t *out) {
    if (!words || !out) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if ((((uintptr_t)words) & (sizeof(uint32_t) - 1u)) != 0u) {
        return KIRA_SPV_ERR_UNALIGNED;
    }
    if (word_count < KIRA_SPV_HEADER_WORDS) {
        return KIRA_SPV_ERR_TOO_SMALL;
    }
    if (word_count > (SIZE_MAX / sizeof(uint32_t))) {
        return KIRA_SPV_ERR_OVERFLOW;
    }

    bool swap = false;
    if (words[0] == KIRA_SPV_MAGIC) {
        swap = false;
    } else if (words[0] == KIRA_SPV_MAGIC_SWAPPED) {
        swap = true;
    } else {
        return KIRA_SPV_ERR_BAD_MAGIC;
    }

    kira_spv_reader_t reader = {
        .words = words,
        .bytes = NULL,
        .swap  = swap,
        .is_be = false
    };
    return kira_spv_parse_stream(&reader, word_count, swap, visitor, user_data, out);
}

/*
 * Contract: kira_spv_parse_words
 *   requires:   words != NULL when word_count > 0; out != NULL.
 *   ensures:    delegates to kira_spv_parse_words_ex with NULL visitor.
 *   terminates: always, in O(word_count) steps.
 *   effects:    populates *out on success, zeroes *out on failure.
 */
kira_spv_status_t kira_spv_parse_words(const uint32_t *words,
                                       size_t word_count,
                                       kira_spv_module_t *out) {
    return kira_spv_parse_words_ex(words, word_count, NULL, NULL, out);
}

/*
 * Contract: kira_spv_parse_bytes_ex
 *   requires:   bytes != NULL, out != NULL; byte_len is the byte length of bytes.
 *   ensures:    rejects byte_len < 20, unaligned byte_len % 4 != 0, or bad magic;
 *               otherwise validates and parses the full byte stream of arbitrary size.
 *   terminates: linear scan of bytes[0..byte_len) in 4-byte words; pos advances >= 1/inst.
 *   effects:    writes *out and invokes optional visitor; zero static/BSS state.
 */
kira_spv_status_t kira_spv_parse_bytes_ex(const uint8_t *bytes,
                                          size_t byte_len,
                                          kira_spv_visitor_fn visitor,
                                          void *user_data,
                                          kira_spv_module_t *out) {
    if (!bytes || !out) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (byte_len < KIRA_SPV_HEADER_BYTES) {
        return KIRA_SPV_ERR_TOO_SMALL;
    }
    if ((byte_len % 4u) != 0u) {
        return KIRA_SPV_ERR_UNALIGNED;
    }

    uint32_t magic_le = kira_spv_read_u32_le(bytes);
    uint32_t magic_be = kira_spv_read_u32_be(bytes);
    bool is_be = false;
    if (magic_le == KIRA_SPV_MAGIC) {
        is_be = false;
    } else if (magic_be == KIRA_SPV_MAGIC) {
        is_be = true;
    } else {
        return KIRA_SPV_ERR_BAD_MAGIC;
    }

    size_t word_count = byte_len / 4u;
    kira_spv_reader_t reader = {
        .words = NULL,
        .bytes = bytes,
        .swap  = false,
        .is_be = is_be
    };
    return kira_spv_parse_stream(&reader, word_count, is_be, visitor, user_data, out);
}

/*
 * Contract: kira_spv_parse_bytes
 *   requires:   bytes != NULL when byte_len > 0; out != NULL.
 *   ensures:    delegates to kira_spv_parse_bytes_ex with NULL visitor.
 *   terminates: always, in O(byte_len) steps.
 *   effects:    populates *out on success, zeroes *out on failure.
 */
kira_spv_status_t kira_spv_parse_bytes(const uint8_t *bytes,
                                       size_t byte_len,
                                       kira_spv_module_t *out) {
    return kira_spv_parse_bytes_ex(bytes, byte_len, NULL, NULL, out);
}

/*
 * Contract: spv_fd_fill_until
 *   requires:   fd >= 0, ring != NULL, ring_cap == KIRA_HUGEPAGE_SIZE,
 *               buf_pos != NULL, buf_len != NULL, out_eof != NULL,
 *               *buf_pos <= *buf_len <= ring_cap.
 *   ensures:    returns KIRA_SPV_ERR_OVERFLOW if needed_bytes > ring_cap;
 *               otherwise shifts unread bytes to ring[0] and reads from fd
 *               until *buf_len >= needed_bytes, EOF, or I/O error.
 *   terminates: bounded by fd read progress (EOF or needed_bytes reached).
 *   effects:    reads fd, mutates ring[0..ring_cap), *buf_pos, *buf_len, *out_eof.
 */
static kira_spv_status_t spv_fd_fill_until(int fd,
                                           uint8_t *ring,
                                           size_t ring_cap,
                                           size_t *buf_pos,
                                           size_t *buf_len,
                                           size_t needed_bytes,
                                           bool *out_eof) {
    if (needed_bytes > ring_cap) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    if (*buf_len - *buf_pos >= needed_bytes) {
        return KIRA_SPV_OK;
    }
    if (*buf_pos > 0u) {
        size_t avail = *buf_len - *buf_pos;
        if (avail > 0u) {
            memmove(ring, ring + *buf_pos, avail);
        }
        *buf_pos = 0u;
        *buf_len = avail;
    }
    while (*buf_len < needed_bytes) {
        ssize_t r = read(fd, ring + *buf_len, ring_cap - *buf_len);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_SPV_ERR_IO;
        }
        if (r == 0) {
            *out_eof = true;
            break;
        }
        *buf_len += (size_t)r;
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_parse_fd
 *   requires:   fd >= 0, out != NULL.
 *   ensures:    streams SPIR-V binary from fd using a 2 MiB MADV_HUGEPAGE staging ring,
 *               validating header and all instructions without loading whole file into RAM.
 *   terminates: strictly advancing stream reads until EOF or error.
 *   effects:    reads fd, allocates/frees 2 MiB HugePage ring, writes *out.
 */
kira_spv_status_t kira_spv_parse_fd(int fd,
                                    kira_spv_visitor_fn visitor,
                                    void *user_data,
                                    kira_spv_module_t *out) {
    if (fd < 0 || out == NULL) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));

    kira_huge_buf_t ring_arena = { 0 };
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, false, &ring_arena) ||
        !kira_huge_truss_buf_valid(&ring_arena, KIRA_HUGEPAGE_SIZE)) {
        kira_huge_free(&ring_arena);
        return KIRA_SPV_ERR_IO;
    }
    uint8_t *ring = (uint8_t *)ring_arena.ptr;
    const size_t ring_cap = KIRA_HUGEPAGE_SIZE;
    size_t buf_pos = 0u;
    size_t buf_len = 0u;
    bool eof = false;

    kira_spv_status_t st = spv_fd_fill_until(
        fd, ring, ring_cap, &buf_pos, &buf_len, KIRA_SPV_HEADER_BYTES, &eof);
    if (st != KIRA_SPV_OK) {
        kira_huge_free(&ring_arena);
        memset(out, 0, sizeof(*out));
        return st;
    }
    if (buf_len < KIRA_SPV_HEADER_BYTES) {
        kira_huge_free(&ring_arena);
        memset(out, 0, sizeof(*out));
        return KIRA_SPV_ERR_TOO_SMALL;
    }

    uint32_t magic_le = kira_spv_read_u32_le(ring);
    uint32_t magic_be = kira_spv_read_u32_be(ring);
    bool is_be = false;
    if (magic_le == KIRA_SPV_MAGIC) {
        is_be = false;
    } else if (magic_be == KIRA_SPV_MAGIC) {
        is_be = true;
    } else {
        kira_huge_free(&ring_arena);
        memset(out, 0, sizeof(*out));
        return KIRA_SPV_ERR_BAD_MAGIC;
    }

    kira_spv_reader_t hdr_reader = {
        .words = NULL,
        .bytes = ring,
        .swap  = false,
        .is_be = is_be
    };
    st = kira_spv_validate_header_words(&hdr_reader, is_be, out);
    if (st != KIRA_SPV_OK) {
        kira_huge_free(&ring_arena);
        memset(out, 0, sizeof(*out));
        return st;
    }

    buf_pos = KIRA_SPV_HEADER_BYTES;
    size_t total_words = KIRA_SPV_HEADER_WORDS;
    kira_spv_cfg_state_t cfg = { 0 };

    for (;;) {
        if (buf_len - buf_pos < 4u) {
            if (eof) {
                if (buf_len - buf_pos == 0u) {
                    break;
                }
                st = KIRA_SPV_ERR_UNALIGNED;
                break;
            }
            st = spv_fd_fill_until(fd, ring, ring_cap, &buf_pos, &buf_len, 4u, &eof);
            if (st != KIRA_SPV_OK) {
                break;
            }
            size_t avail = buf_len - buf_pos;
            if (avail == 0u) {
                break;
            }
            if (avail < 4u) {
                st = KIRA_SPV_ERR_UNALIGNED;
                break;
            }
        }

        uint32_t inst_word = is_be ? kira_spv_read_u32_be(ring + buf_pos)
                                   : kira_spv_read_u32_le(ring + buf_pos);
        uint32_t wc = (inst_word >> 16) & 0xFFFFu;
        uint32_t op = inst_word & 0xFFFFu;
        if (wc == 0u) {
            st = KIRA_SPV_ERR_BAD_WORD_COUNT;
            break;
        }

        size_t inst_bytes = (size_t)wc * 4u;
        if (buf_len - buf_pos < inst_bytes) {
            if (eof) {
                st = KIRA_SPV_ERR_TRUNCATED;
                break;
            }
            st = spv_fd_fill_until(
                fd, ring, ring_cap, &buf_pos, &buf_len, inst_bytes, &eof);
            if (st != KIRA_SPV_OK) {
                break;
            }
            if (buf_len - buf_pos < inst_bytes) {
                st = KIRA_SPV_ERR_TRUNCATED;
                break;
            }
        }

        kira_spv_reader_t inst_reader = {
            .words = NULL,
            .bytes = ring + buf_pos,
            .swap  = false,
            .is_be = is_be
        };
        st = kira_spv_process_inst(
            &inst_reader, 0u, total_words, (uint16_t)wc, (uint16_t)op,
            &cfg, visitor, user_data, out);
        if (st != KIRA_SPV_OK) {
            break;
        }

        if ((size_t)wc > SIZE_MAX - total_words) {
            st = KIRA_SPV_ERR_OVERFLOW;
            break;
        }
        buf_pos += inst_bytes;
        total_words += (size_t)wc;
    }

    if (st == KIRA_SPV_OK && (cfg.in_function || cfg.in_block)) {
        st = KIRA_SPV_ERR_TRUNCATED;
    }

    kira_huge_free(&ring_arena);
    if (st != KIRA_SPV_OK) {
        memset(out, 0, sizeof(*out));
        return st;
    }
    out->word_count = total_words;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_has_capability
 *   requires:   mod != NULL.
 *   ensures:    returns true iff capability is recorded in bitmask or list.
 *   terminates: always, in O(capability_count) worst-case steps.
 *   effects:    none (pure).
 */
bool kira_spv_has_capability(const kira_spv_module_t *mod, uint32_t capability) {
    if (!mod) {
        return false;
    }
    uint32_t bit = kira_spv_cap_to_bit(capability);
    if (bit != 0u) {
        return (mod->capability_mask & bit) != 0u;
    }
    for (size_t i = 0u; i < mod->capability_count; ++i) {
        if (mod->capabilities[i] == capability) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_spv_find_entry_point
 *   requires:   mod != NULL && name != NULL.
 *   ensures:    returns matching entry point pointer or NULL if not found.
 *   terminates: always, in O(entry_point_count) steps.
 *   effects:    none (pure).
 */
const kira_spv_entry_point_t *kira_spv_find_entry_point(const kira_spv_module_t *mod,
                                                        const char *name) {
    if (!mod || !name) {
        return NULL;
    }
    for (size_t i = 0u; i < mod->entry_point_count; ++i) {
        if (strcmp(mod->entry_points[i].name, name) == 0) {
            return &mod->entry_points[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_spv_get_decoration
 *   requires:   mod != NULL.
 *   ensures:    returns true and writes *out_literal (if non-NULL) iff decoration matches.
 *   terminates: always, in O(decoration_count) steps.
 *   effects:    writes *out_literal on match.
 */
bool kira_spv_get_decoration(const kira_spv_module_t *mod,
                             uint32_t target_id,
                             uint32_t decoration,
                             uint32_t *out_literal) {
    if (!mod) {
        return false;
    }
    for (size_t i = 0u; i < mod->decoration_count; ++i) {
        if (mod->decorations[i].target_id == target_id &&
            mod->decorations[i].decoration == decoration) {
            if (out_literal) {
                *out_literal = mod->decorations[i].literal;
            }
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_spv_exec_model_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated SPIR-V execution model name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_exec_model_name(uint32_t execution_model) {
    switch (execution_model) {
        case KIRA_SPV_EXEC_VERTEX:                  return "Vertex";
        case KIRA_SPV_EXEC_TESSELLATION_CONTROL:    return "TessellationControl";
        case KIRA_SPV_EXEC_TESSELLATION_EVALUATION: return "TessellationEvaluation";
        case KIRA_SPV_EXEC_GEOMETRY:                return "Geometry";
        case KIRA_SPV_EXEC_FRAGMENT:                return "Fragment";
        case KIRA_SPV_EXEC_GLCOMPUTE:               return "GLCompute";
        case KIRA_SPV_EXEC_KERNEL:                  return "Kernel";
        default:                                    return "Unknown";
    }
}

/*
 * Contract: kira_spv_capability_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated SPIR-V capability name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_capability_name(uint32_t capability) {
    switch (capability) {
        case KIRA_SPV_CAP_MATRIX:         return "Matrix";
        case KIRA_SPV_CAP_SHADER:         return "Shader";
        case KIRA_SPV_CAP_GEOMETRY:       return "Geometry";
        case KIRA_SPV_CAP_TESSELLATION:   return "Tessellation";
        case KIRA_SPV_CAP_ADDRESSES:      return "Addresses";
        case KIRA_SPV_CAP_LINKAGE:        return "Linkage";
        case KIRA_SPV_CAP_KERNEL:         return "Kernel";
        case KIRA_SPV_CAP_FLOAT64:        return "Float64";
        case KIRA_SPV_CAP_INT64:          return "Int64";
        case KIRA_SPV_CAP_INT16:          return "Int16";
        case KIRA_SPV_CAP_VULKAN_MEM_MOD: return "VulkanMemoryModel";
        default:                          return "Unknown";
    }
}

/*
 * Contract: kira_spv_decoration_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated SPIR-V decoration name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_decoration_name(uint32_t decoration) {
    switch (decoration) {
        case KIRA_SPV_DEC_BLOCK:          return "Block";
        case KIRA_SPV_DEC_BUFFER_BLOCK:   return "BufferBlock";
        case KIRA_SPV_DEC_ARRAY_STRIDE:   return "ArrayStride";
        case KIRA_SPV_DEC_BUILTIN:        return "BuiltIn";
        case KIRA_SPV_DEC_LOCATION:       return "Location";
        case KIRA_SPV_DEC_BINDING:        return "Binding";
        case KIRA_SPV_DEC_DESCRIPTOR_SET: return "DescriptorSet";
        default:                          return "Unknown";
    }
}

/*
 * Contract: kira_spv_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status diagnostic string.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_status_str(kira_spv_status_t status) {
    switch (status) {
        case KIRA_SPV_OK:                   return "OK";
        case KIRA_SPV_ERR_INVALID_ARG:      return "INVALID_ARG";
        case KIRA_SPV_ERR_TOO_SMALL:        return "TOO_SMALL";
        case KIRA_SPV_ERR_UNALIGNED:        return "UNALIGNED";
        case KIRA_SPV_ERR_BAD_MAGIC:        return "BAD_MAGIC";
        case KIRA_SPV_ERR_BAD_VERSION:      return "BAD_VERSION";
        case KIRA_SPV_ERR_BAD_SCHEMA:       return "BAD_SCHEMA";
        case KIRA_SPV_ERR_BAD_WORD_COUNT:   return "BAD_WORD_COUNT";
        case KIRA_SPV_ERR_TRUNCATED:        return "TRUNCATED";
        case KIRA_SPV_ERR_MALFORMED_INST:   return "MALFORMED_INST";
        case KIRA_SPV_ERR_MALFORMED_STRING: return "MALFORMED_STRING";
        case KIRA_SPV_ERR_BAD_ID:           return "BAD_ID";
        case KIRA_SPV_ERR_OVERFLOW:         return "OVERFLOW";
        case KIRA_SPV_ERR_IO:               return "IO_ERROR";
        default:                            return "UNKNOWN";
    }
}

/* ========================= Synthetic SPIR-V Builder ========================= */

/*
 * Contract: kira_spv_builder_init
 *   requires:   b != NULL && buffer != NULL && major > 0.
 *   ensures:    initializes builder with reserved 5-word header.
 *   terminates: always (constant-time).
 *   effects:    zeroes header words in buffer and initializes *b.
 */
kira_spv_status_t kira_spv_builder_init(kira_spv_builder_t *b,
                                        uint32_t *buffer,
                                        size_t capacity_words,
                                        uint8_t major,
                                        uint8_t minor,
                                        uint32_t generator_id) {
    if (!b || !buffer || major == 0u) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (capacity_words < KIRA_SPV_HEADER_WORDS) {
        return KIRA_SPV_ERR_OVERFLOW;
    }

    b->words         = buffer;
    b->capacity      = capacity_words;
    b->length        = KIRA_SPV_HEADER_WORDS;
    b->version_major = major;
    b->version_minor = minor;
    b->generator_id  = generator_id;
    b->next_id       = 1u;

    /* Reserve header words */
    memset(buffer, 0, KIRA_SPV_HEADER_WORDS * sizeof(uint32_t));
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_builder_alloc_id
 *   requires:   b != NULL.
 *   ensures:    returns unique ID in [1, KIRA_SPV_MAX_BOUND) or 0 on exhaustion.
 *   terminates: always (constant-time).
 *   effects:    increments b->next_id on success.
 */
uint32_t kira_spv_builder_alloc_id(kira_spv_builder_t *b) {
    if (!b || b->next_id == 0u || b->next_id >= KIRA_SPV_MAX_BOUND) {
        return 0u;
    }
    return b->next_id++;
}

/*
 * Contract: kira_spv_builder_emit_raw
 *   requires:   b != NULL && b->words != NULL.
 *   ensures:    appends instruction word + operands if capacity permits without overflow.
 *   terminates: always, in O(operand_count) steps.
 *   effects:    writes to b->words and advances b->length.
 */
kira_spv_status_t kira_spv_builder_emit_raw(kira_spv_builder_t *b,
                                            uint16_t opcode,
                                            const uint32_t *operands,
                                            size_t operand_count) {
    if (!b || !b->words || (operand_count > 0u && !operands)) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (operand_count > 0xFFFEu) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    size_t wc = 1u + operand_count;
    if (b->length > b->capacity || wc > b->capacity - b->length) {
        return KIRA_SPV_ERR_OVERFLOW;
    }

    b->words[b->length++] = kira_spv_make_inst_word((uint16_t)wc, opcode);
    for (size_t i = 0u; i < operand_count; ++i) {
        b->words[b->length++] = operands[i];
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_builder_emit_capability
 *   requires:   b != NULL.
 *   ensures:    emits OpCapability with capability operand.
 *   terminates: always (constant-time).
 *   effects:    mutates builder buffer via kira_spv_builder_emit_raw.
 */
kira_spv_status_t kira_spv_builder_emit_capability(kira_spv_builder_t *b,
                                                   uint32_t capability) {
    return kira_spv_builder_emit_raw(b, KIRA_SPV_OP_CAPABILITY, &capability, 1u);
}

/*
 * Contract: kira_spv_builder_emit_entry_point
 *   requires:   b != NULL && name != NULL.
 *   ensures:    emits OpEntryPoint with NUL-terminated packed UTF-8 name.
 *   terminates: always, in O(strlen(name)) steps.
 *   effects:    mutates builder buffer via kira_spv_builder_emit_raw.
 */
kira_spv_status_t kira_spv_builder_emit_entry_point(kira_spv_builder_t *b,
                                                    uint32_t execution_model,
                                                    uint32_t entry_id,
                                                    const char *name,
                                                    const uint32_t *interfaces,
                                                    size_t interface_count) {
    if (!b || !b->words || !name || entry_id == 0u ||
        (interface_count > 0u && !interfaces)) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (entry_id >= KIRA_SPV_MAX_BOUND) {
        return KIRA_SPV_ERR_BAD_ID;
    }

    size_t name_len = strlen(name);
    if (name_len > (size_t)0xFFFEu * 4u || interface_count > 0xFFFEu) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    /* NUL terminator included, rounded up to 4-byte word count */
    size_t name_words = (name_len + 1u + 3u) / 4u;
    size_t total_operands = 2u + name_words + interface_count;
    if (total_operands > 0xFFFEu) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    size_t wc = 1u + total_operands;
    if (b->length > b->capacity || wc > b->capacity - b->length) {
        return KIRA_SPV_ERR_OVERFLOW;
    }

    for (size_t i = 0u; i < interface_count; ++i) {
        if (interfaces[i] == 0u || interfaces[i] >= KIRA_SPV_MAX_BOUND) {
            return KIRA_SPV_ERR_BAD_ID;
        }
    }

    if (entry_id >= b->next_id) {
        b->next_id = entry_id + 1u;
    }

    b->words[b->length++] = kira_spv_make_inst_word((uint16_t)wc, KIRA_SPV_OP_ENTRY_POINT);
    b->words[b->length++] = execution_model;
    b->words[b->length++] = entry_id;

    for (size_t wi = 0u; wi < name_words; ++wi) {
        uint32_t w = 0u;
        for (size_t bi = 0u; bi < 4u; ++bi) {
            size_t idx = wi * 4u + bi;
            if (idx < name_len) {
                w |= ((uint32_t)(uint8_t)name[idx]) << (bi * 8u);
            }
        }
        b->words[b->length++] = w;
    }

    for (size_t i = 0u; i < interface_count; ++i) {
        if (interfaces[i] >= b->next_id) {
            b->next_id = interfaces[i] + 1u;
        }
        b->words[b->length++] = interfaces[i];
    }

    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_builder_emit_execution_mode
 *   requires:   b != NULL && entry_id > 0 && (literal_count == 0u || literals != NULL) && literal_count <= 0xFFFCu.
 *   ensures:    emits OpExecutionMode instruction.
 *   terminates: always, in O(literal_count) steps.
 *   effects:    mutates builder buffer.
 */
kira_spv_status_t kira_spv_builder_emit_execution_mode(kira_spv_builder_t *b,
                                                       uint32_t entry_id,
                                                       uint32_t mode,
                                                       const uint32_t *literals,
                                                       size_t literal_count) {
    if (!b || !b->words || entry_id == 0u || (literal_count > 0u && !literals)) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (entry_id >= KIRA_SPV_MAX_BOUND) {
        return KIRA_SPV_ERR_BAD_ID;
    }
    if (literal_count > 0xFFFCu) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    size_t total_operands = 2u + literal_count;
    size_t wc = 1u + total_operands;
    if (b->length > b->capacity || wc > b->capacity - b->length) {
        return KIRA_SPV_ERR_OVERFLOW;
    }

    if (entry_id >= b->next_id) {
        b->next_id = entry_id + 1u;
    }

    b->words[b->length++] = kira_spv_make_inst_word((uint16_t)wc, KIRA_SPV_OP_EXECUTION_MODE);
    b->words[b->length++] = entry_id;
    b->words[b->length++] = mode;
    for (size_t i = 0u; i < literal_count; ++i) {
        b->words[b->length++] = literals[i];
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_builder_emit_decorate
 *   requires:   b != NULL.
 *   ensures:    emits OpDecorate instruction with optional literal.
 *   terminates: always (constant-time).
 *   effects:    mutates builder buffer via kira_spv_builder_emit_raw.
 */
kira_spv_status_t kira_spv_builder_emit_decorate(kira_spv_builder_t *b,
                                                 uint32_t target_id,
                                                 uint32_t decoration,
                                                 bool has_literal,
                                                 uint32_t literal) {
    if (!b || !b->words || target_id == 0u) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (target_id >= KIRA_SPV_MAX_BOUND) {
        return KIRA_SPV_ERR_BAD_ID;
    }
    uint32_t ops[3];
    ops[0] = target_id;
    ops[1] = decoration;
    ops[2] = literal;
    kira_spv_status_t st = kira_spv_builder_emit_raw(
        b, KIRA_SPV_OP_DECORATE, ops, has_literal ? 3u : 2u);
    if (st == KIRA_SPV_OK && target_id >= b->next_id) {
        b->next_id = target_id + 1u;
    }
    return st;
}

/*
 * Contract: kira_spv_builder_finalize
 *   requires:   b != NULL && b->words != NULL && b->length >= KIRA_SPV_HEADER_WORDS.
 *   ensures:    writes 5-word SPIR-V header and outputs final word count.
 *   terminates: always (constant-time).
 *   effects:    writes b->words[0..4] and *out_word_count (if non-NULL).
 */
kira_spv_status_t kira_spv_builder_finalize(kira_spv_builder_t *b,
                                            size_t *out_word_count) {
    if (!b || !b->words || b->length < KIRA_SPV_HEADER_WORDS) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (b->next_id == 0u) {
        return KIRA_SPV_ERR_BAD_ID;
    }

    b->words[0] = KIRA_SPV_MAGIC;
    b->words[1] = kira_spv_make_version(b->version_major, b->version_minor);
    b->words[2] = b->generator_id;
    b->words[3] = b->next_id; /* bound: all IDs are in [1, bound - 1] */
    b->words[4] = 0u;         /* schema must be 0 */

    if (out_word_count) {
        *out_word_count = b->length;
    }
    return KIRA_SPV_OK;
}

/* ========================= 0-Float INT8 Anomaly Guard ========================= */

/*
 * Contract: kira_spv_module_anomaly_i8
 *   requires:   none (fail-closed 127 on NULL or invalid SPIR-V header).
 *   ensures:    returns deterministic 0-float INT8 Q7 complexity/anomaly score
 *               in [0, 127] without floating-point operations.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_spv_module_anomaly_i8(const kira_spv_module_t *mod) {
    if (mod == NULL || mod->header.magic != KIRA_SPV_MAGIC ||
        mod->header.version_major == 0u ||
        (mod->header.version_raw & 0xFF0000FFu) != 0u ||
        mod->header.bound == 0u || mod->header.schema != 0u) {
        return 127;
    }
    uint32_t score = 0u;
    if (!mod->has_memory_model) {
        score += 16u;
    }
    if (mod->header.byte_swapped) {
        score += 8u;
    }
    if (mod->overflow_decoration_count > 0u) {
        uint32_t ovf = (mod->overflow_decoration_count > 32u)
                           ? 32u
                           : mod->overflow_decoration_count;
        score += ovf;
    }
    score += (uint32_t)((mod->capability_count * 24u) / KIRA_SPV_MAX_CAPABILITIES);
    score += (uint32_t)((mod->entry_point_count * 24u) / KIRA_SPV_MAX_ENTRY_POINTS);
    return (score > 127u) ? (int8_t)127 : (int8_t)score;
}

/* ========================= Layer-3 Selftest ========================= */

typedef struct {
    uint32_t visited_total;
    uint32_t visited_decorates;
    uint32_t visited_extensions;
} kira_spv_test_visitor_ctx_t;

/*
 * Contract: spv_test_visitor_cb
 *   requires:   info != NULL && user_data != NULL (kira_spv_test_visitor_ctx_t *).
 *   ensures:    increments visited_total and opcode-specific counters; returns KIRA_SPV_OK
 *               or KIRA_SPV_ERR_INVALID_ARG if info or user_data is NULL.
 *   terminates: constant time O(1).
 *   effects:    mutates *(kira_spv_test_visitor_ctx_t *)user_data.
 */
static kira_spv_status_t spv_test_visitor_cb(const kira_spv_visit_info_t *info,
                                             void *user_data) {
    kira_spv_test_visitor_ctx_t *ctx = (kira_spv_test_visitor_ctx_t *)user_data;
    if (!info || !ctx) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    ctx->visited_total++;
    if (info->opcode == KIRA_SPV_OP_DECORATE) {
        ctx->visited_decorates++;
    } else if (info->opcode == KIRA_SPV_OP_EXTENSION) {
        ctx->visited_extensions++;
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_shader_spirv_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff struct size, full uint32_t bound (no 4 MiB cap),
 *               OpExtension/OpMemoryModel/OpExecutionModeId/OpSpecConstant,
 *               >256 decoration overflow telemetry, name/status helpers, and
 *               2 MiB HugePage fd-streaming pass; negative code on failure.
 *   terminates: bounded finite selftest execution.
 *   effects:    allocates/frees 2 MiB HugePage buffers and temporary pipe fd.
 */
int kira_shader_spirv_layer3_selftest(void) {
    if (sizeof(kira_spv_module_t) > 16384u) {
        return -1;
    }

    kira_spv_module_t *mod = (kira_spv_module_t *)calloc(1u, sizeof(*mod));
    if (mod == NULL) {
        return -1;
    }

    /* 1. Verify full uint32_t bound (no 4 MiB cap) */
    uint32_t big_bound[5] = {
        KIRA_SPV_MAGIC, 0x00010600u, 0u, 0x80000001u, 0u
    };
    if (kira_spv_parse_words(big_bound, 5u, mod) != KIRA_SPV_OK) {
        free(mod);
        return -2;
    }
    if (mod->header.bound != 0x80000001u) {
        free(mod);
        return -3;
    }

    /* 2. Validate OpExtension, OpMemoryModel, OpExecutionModeId, OpSpecConstant */
    uint32_t ext_mod[64];
    size_t n = 0u;
    ext_mod[n++] = KIRA_SPV_MAGIC;
    ext_mod[n++] = 0x00010500u;
    ext_mod[n++] = 0u;
    ext_mod[n++] = 16u;
    ext_mod[n++] = 0u;
    /* OpCapability Shader */
    ext_mod[n++] = kira_spv_make_inst_word(2u, KIRA_SPV_OP_CAPABILITY);
    ext_mod[n++] = KIRA_SPV_CAP_SHADER;
    /* OpExtension "SPV_KHR_16bit_storage" -> 21 chars + NUL = 22 bytes = 6 words */
    ext_mod[n++] = kira_spv_make_inst_word(7u, KIRA_SPV_OP_EXTENSION);
    ext_mod[n++] = 0x5F565053u; /* "SPV_" */
    ext_mod[n++] = 0x5F52484Bu; /* "KHR_" */
    ext_mod[n++] = 0x69623631u; /* "16bi" */
    ext_mod[n++] = 0x74735F74u; /* "t_st" */
    ext_mod[n++] = 0x6761726Fu; /* "orag" */
    ext_mod[n++] = 0x00000065u; /* "e\0\0\0" */
    /* OpMemoryModel Logical GLSL450 */
    ext_mod[n++] = kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL);
    ext_mod[n++] = KIRA_SPV_ADDR_LOGICAL;
    ext_mod[n++] = KIRA_SPV_MEM_GLSL450;
    /* OpSpecConstant type=2 res=3 val=64 */
    ext_mod[n++] = kira_spv_make_inst_word(4u, KIRA_SPV_OP_SPEC_CONSTANT);
    ext_mod[n++] = 2u;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 64u;
    /* OpExecutionModeId entry=1 LocalSizeId 3,3,3 */
    ext_mod[n++] = kira_spv_make_inst_word(6u, KIRA_SPV_OP_EXECUTION_MODE_ID);
    ext_mod[n++] = 1u;
    ext_mod[n++] = KIRA_SPV_MODE_LOCAL_SIZE_ID;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 3u;

    kira_spv_test_visitor_ctx_t vctx = { 0u, 0u, 0u };
    if (kira_spv_parse_words_ex(ext_mod, n, spv_test_visitor_cb, &vctx, mod) != KIRA_SPV_OK) {
        free(mod);
        return -4;
    }
    if (!mod->has_memory_model ||
        mod->addressing_model != KIRA_SPV_ADDR_LOGICAL ||
        mod->memory_model != KIRA_SPV_MEM_GLSL450 ||
        mod->extension_count != 1u ||
        mod->spec_constant_count != 1u ||
        mod->execution_mode_id_count != 1u ||
        vctx.visited_extensions != 1u) {
        free(mod);
        return -5;
    }

    /* Reject invalid OpMemoryModel */
    uint32_t bad_mm[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), 99u, 0u
    };
    if (kira_spv_parse_words(bad_mm, 8u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        free(mod);
        return -6;
    }

    /* Reject duplicate OpMemoryModel, invalid execution model, and non-zero string padding */
    uint32_t dup_mm[11] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450
    };
    if (kira_spv_parse_words(dup_mm, 11u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        free(mod);
        return -15;
    }
    uint32_t bad_em[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT), 99999u, 1u, 0x00000061u
    };
    if (kira_spv_parse_words(bad_em, 9u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        free(mod);
        return -16;
    }
    uint32_t bad_pad[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_STRING), 1u, 0x11000061u /* "a\0\0\x11" */
    };
    if (kira_spv_parse_words(bad_pad, 8u, mod) != KIRA_SPV_ERR_MALFORMED_STRING) {
        free(mod);
        return -17;
    }

    /* 3. Verify >256 decorations do NOT overflow and stream via kira_spv_parse_fd() */
    const size_t wbuf_words = 4096u; /* 16 KiB: sufficient for 300 decorations (4820 B) */
    uint32_t *wbuf = (uint32_t *)malloc(wbuf_words * sizeof(uint32_t));
    if (wbuf == NULL) {
        free(mod);
        return -7;
    }
    kira_spv_builder_t b;
    if (kira_spv_builder_init(&b, wbuf, wbuf_words, 1u, 5u, 0u) != KIRA_SPV_OK) {
        free(wbuf);
        free(mod);
        return -8;
    }
    uint32_t target_id = kira_spv_builder_alloc_id(&b);
    for (uint32_t i = 0u; i < 300u; ++i) {
        if (kira_spv_builder_emit_decorate(
                &b, target_id, KIRA_SPV_DEC_LOCATION, true, i) != KIRA_SPV_OK) {
            free(wbuf);
            free(mod);
            return -9;
        }
    }
    size_t wc_total = 0u;
    if (kira_spv_builder_finalize(&b, &wc_total) != KIRA_SPV_OK) {
        free(wbuf);
        free(mod);
        return -10;
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        free(wbuf);
        free(mod);
        return -11;
    }
    const uint8_t *pbytes = (const uint8_t *)wbuf;
    size_t pleft = wc_total * sizeof(uint32_t);
    size_t poff = 0u;
    while (pleft > 0u) {
        ssize_t wr = write(pfd[1], pbytes + poff, pleft);
        if (wr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(pfd[0]);
            close(pfd[1]);
            free(wbuf);
            free(mod);
            return -12;
        }
        poff += (size_t)wr;
        pleft -= (size_t)wr;
    }
    close(pfd[1]);
    free(wbuf);

    memset(&vctx, 0, sizeof(vctx));
    kira_spv_status_t fdst = kira_spv_parse_fd(pfd[0], spv_test_visitor_cb, &vctx, mod);
    close(pfd[0]);

    if (fdst != KIRA_SPV_OK ||
        mod->total_decoration_count != 300u ||
        mod->decoration_count != KIRA_SPV_MAX_DECORATIONS ||
        mod->overflow_decoration_count != (300u - KIRA_SPV_MAX_DECORATIONS) ||
        mod->location_decoration_count != 300u ||
        vctx.visited_decorates != 300u) {
        free(mod);
        return -13;
    }

    /* 4. Verify string helpers and 0-float INT8-safe ID/model validators */
    if (strcmp(kira_spv_capability_name(KIRA_SPV_CAP_SHADER), "Shader") != 0 ||
        strcmp(kira_spv_decoration_name(KIRA_SPV_DEC_LOCATION), "Location") != 0 ||
        strcmp(kira_spv_status_str(KIRA_SPV_OK), "OK") != 0 ||
        kira_spv_id_valid(0u, KIRA_SPV_MAX_BOUND) ||
        !kira_spv_id_valid(1u, KIRA_SPV_MAX_BOUND) ||
        kira_spv_id_valid(KIRA_SPV_MAX_BOUND, KIRA_SPV_MAX_BOUND) ||
        kira_spv_module_anomaly_i8(NULL) != 127 ||
        kira_spv_module_anomaly_i8(mod) >= 64) {
        free(mod);
        return -14;
    }

    /* 5. Verify CFG traversal validation and unaligned word-pointer rejection */
    uint8_t unaligned_buf[24] = { 0 };
    const uint32_t *unaligned_ptr = (const uint32_t *)(unaligned_buf + 1u);
    if (kira_spv_parse_words(unaligned_ptr, 5u, mod) != KIRA_SPV_ERR_UNALIGNED) {
        free(mod);
        return -18;
    }

    uint32_t good_cfg[26] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_FUNCTION_PARAMETER), 2u, 5u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_SELECTION_MERGE), 7u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_BRANCH_CONDITIONAL), 8u, 7u, 9u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(good_cfg, 26u, mod) != KIRA_SPV_OK) {
        free(mod);
        return -19;
    }

    uint32_t unclosed_fn[10] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u
    };
    if (kira_spv_parse_words(unclosed_fn, 10u, mod) != KIRA_SPV_ERR_TRUNCATED) {
        free(mod);
        return -20;
    }

    uint32_t label_outside_fn[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u
    };
    if (kira_spv_parse_words(label_outside_fn, 7u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        free(mod);
        return -21;
    }

    uint32_t bad_branch_id[14] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 99u
    };
    if (kira_spv_parse_words(bad_branch_id, 14u, mod) != KIRA_SPV_ERR_BAD_ID) {
        free(mod);
        return -22;
    }

    free(mod);
    return 0;
}
