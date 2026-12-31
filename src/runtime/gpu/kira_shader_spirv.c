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

/* Internal Khronos SPIR-V Type, Constant, Memory, Function & CFG opcodes for bounded traversal validation */
#define KIRA_SPV_OP_TYPE_INT             21u
#define KIRA_SPV_OP_TYPE_ARRAY           28u
#define KIRA_SPV_OP_TYPE_RUNTIME_ARRAY   29u
#define KIRA_SPV_OP_TYPE_STRUCT          30u
#define KIRA_SPV_OP_TYPE_POINTER         32u
#define KIRA_SPV_OP_CONSTANT             43u
#define KIRA_SPV_OP_FUNCTION             54u
#define KIRA_SPV_OP_FUNCTION_PARAMETER   55u
#define KIRA_SPV_OP_FUNCTION_END         56u
#define KIRA_SPV_OP_FUNCTION_CALL        57u
#define KIRA_SPV_OP_VARIABLE             59u
#define KIRA_SPV_OP_LOAD                 61u
#define KIRA_SPV_OP_STORE                62u
#define KIRA_SPV_OP_ACCESS_CHAIN         65u
#define KIRA_SPV_OP_PHI                  245u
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

/* Khronos SPIR-V §3.7 Storage Class constants */
#define KIRA_SPV_SC_UNIFORM_CONSTANT     0u
#define KIRA_SPV_SC_INPUT                1u
#define KIRA_SPV_SC_UNIFORM              2u
#define KIRA_SPV_SC_OUTPUT               3u
#define KIRA_SPV_SC_WORKGROUP            4u
#define KIRA_SPV_SC_CROSS_WORKGROUP      5u
#define KIRA_SPV_SC_PRIVATE              6u
#define KIRA_SPV_SC_FUNCTION             7u
#define KIRA_SPV_SC_GENERIC              8u
#define KIRA_SPV_SC_PUSH_CONSTANT        9u
#define KIRA_SPV_SC_ATOMIC_COUNTER       10u
#define KIRA_SPV_SC_IMAGE                11u
#define KIRA_SPV_SC_STORAGE_BUFFER       12u
#define KIRA_SPV_SC_PHYSICAL_STORAGE_BUF 5349u

/* SPIR-V §2.4 logical layout monotonic section phases */
typedef enum {
    KIRA_SPV_PHASE_CAP   = 0u,
    KIRA_SPV_PHASE_EXT   = 1u,
    KIRA_SPV_PHASE_MEM   = 2u,
    KIRA_SPV_PHASE_ENTRY = 3u,
    KIRA_SPV_PHASE_DEBUG = 4u,
    KIRA_SPV_PHASE_ANNOT = 5u,
    KIRA_SPV_PHASE_BODY  = 6u
} kira_spv_section_phase_t;

#define KIRA_SPV_MAX_FUNC_IDS       128u
#define KIRA_SPV_MAX_LABEL_IDS      256u
#define KIRA_SPV_MAX_BRANCH_TARGETS 256u
#define KIRA_SPV_MAX_INT_TYPES      32u
#define KIRA_SPV_MAX_SEL_VALUES     128u

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buffer[64];
    size_t   buffer_len;
} spv_sha256_ctx_t;

typedef struct {
    bool                     in_function;
    bool                     in_block;
    bool                     raw_sha256_active;
    kira_spv_section_phase_t section_phase;
    uint32_t                 function_count;
    uint32_t                 block_count;
    uint32_t                 current_func_id;

    /* Streaming canonical little-endian SHA-256 over header + every instruction word */
    spv_sha256_ctx_t         raw_ctx;
    uint8_t                  raw_sha256[32];

    /* Bounded zero-heap OpFunction / intra-function OpLabel & branch target tables */
    uint32_t                 func_ids[KIRA_SPV_MAX_FUNC_IDS];
    uint32_t                 func_id_count;
    uint32_t                 label_ids[KIRA_SPV_MAX_LABEL_IDS];
    uint32_t                 label_id_count;
    uint32_t                 target_ids[KIRA_SPV_MAX_BRANCH_TARGETS];
    uint32_t                 target_id_count;

    /* Bounded OpTypeInt & value selector_width tracking (0 = unknown, 32/64 bits) */
    uint32_t                 int_type_ids[KIRA_SPV_MAX_INT_TYPES];
    uint8_t                  int_type_widths[KIRA_SPV_MAX_INT_TYPES];
    uint32_t                 int_type_count;
    uint32_t                 sel_value_ids[KIRA_SPV_MAX_SEL_VALUES];
    uint8_t                  sel_value_widths[KIRA_SPV_MAX_SEL_VALUES];
    uint32_t                 sel_value_count;
} kira_spv_cfg_state_t;

_Static_assert(sizeof(kira_spv_cfg_state_t) <= 4096u,
               "kira_spv_cfg_state_t must remain <= 4 KiB for stack safety");

/*
 * Contract: kira_spv_advance_phase
 *   requires:   cfg != NULL.
 *   ensures:    enforces monotonic SPIR-V §2.4 section ordering; fails closed
 *               with KIRA_SPV_ERR_MALFORMED_INST if target < cfg->section_phase.
 *   terminates: constant time O(1).
 *   effects:    advances cfg->section_phase on KIRA_SPV_OK.
 */
static inline kira_spv_status_t kira_spv_advance_phase(kira_spv_cfg_state_t *cfg,
                                                       kira_spv_section_phase_t target) {
    if (target < cfg->section_phase) {
        return KIRA_SPV_ERR_MALFORMED_INST;
    }
    cfg->section_phase = target;
    return KIRA_SPV_OK;
}

#define KIRA_SPV_PHASE_ANY 0xFFu
#define KIRA_SPV_WC_ANY    0xFFFFu

typedef struct {
    uint16_t opcode;
    uint8_t  min_phase;       /* kira_spv_section_phase_t or KIRA_SPV_PHASE_ANY */
    uint8_t  min_wc;          /* minimum instruction word count (>= 1u) */
    uint16_t max_wc;          /* maximum instruction word count or KIRA_SPV_WC_ANY */
    uint16_t id_operand_mask; /* bit i set if operand word (pos + 1 + i) is a SPIR-V ID */
} kira_spv_op_desc_t;

_Static_assert(sizeof(kira_spv_op_desc_t) == 8u,
               "kira_spv_op_desc_t must remain compact (8 bytes)");

/* Sorted strictly ascending by opcode for O(log N) binary-search lookup. */
static const kira_spv_op_desc_t k_kira_spv_op_descs[] = {
    { KIRA_SPV_OP_NOP,                      KIRA_SPV_PHASE_ANY,   1u, 1u,              0x0000u },
    { KIRA_SPV_OP_STRING,                   KIRA_SPV_PHASE_DEBUG, 3u, KIRA_SPV_WC_ANY, 0x0001u },
    { KIRA_SPV_OP_EXTENSION,                KIRA_SPV_PHASE_EXT,   2u, KIRA_SPV_WC_ANY, 0x0000u },
    { KIRA_SPV_OP_MEMORY_MODEL,             KIRA_SPV_PHASE_MEM,   3u, 3u,              0x0000u },
    { KIRA_SPV_OP_ENTRY_POINT,              KIRA_SPV_PHASE_ENTRY, 4u, KIRA_SPV_WC_ANY, 0x0002u },
    { KIRA_SPV_OP_EXECUTION_MODE,           KIRA_SPV_PHASE_ENTRY, 3u, KIRA_SPV_WC_ANY, 0x0001u },
    { KIRA_SPV_OP_CAPABILITY,               KIRA_SPV_PHASE_CAP,   2u, 2u,              0x0000u },
    { KIRA_SPV_OP_TYPE_INT,                 KIRA_SPV_PHASE_BODY,  4u, 4u,              0x0001u },
    { KIRA_SPV_OP_TYPE_ARRAY,               KIRA_SPV_PHASE_BODY,  4u, 4u,              0x0007u },
    { KIRA_SPV_OP_TYPE_RUNTIME_ARRAY,       KIRA_SPV_PHASE_BODY,  3u, 3u,              0x0003u },
    { KIRA_SPV_OP_TYPE_STRUCT,              KIRA_SPV_PHASE_BODY,  2u, KIRA_SPV_WC_ANY, 0x0001u },
    { KIRA_SPV_OP_TYPE_POINTER,             KIRA_SPV_PHASE_BODY,  4u, 4u,              0x0005u },
    { KIRA_SPV_OP_CONSTANT,                 KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_SPEC_CONSTANT_TRUE,       KIRA_SPV_PHASE_BODY,  3u, 3u,              0x0003u },
    { KIRA_SPV_OP_SPEC_CONSTANT_FALSE,      KIRA_SPV_PHASE_BODY,  3u, 3u,              0x0003u },
    { KIRA_SPV_OP_SPEC_CONSTANT,            KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_SPEC_CONSTANT_COMPOSITE,  KIRA_SPV_PHASE_BODY,  3u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_FUNCTION,                 KIRA_SPV_PHASE_BODY,  5u, 5u,              0x000Bu },
    { KIRA_SPV_OP_FUNCTION_PARAMETER,       KIRA_SPV_PHASE_BODY,  3u, 3u,              0x0003u },
    { KIRA_SPV_OP_FUNCTION_END,             KIRA_SPV_PHASE_BODY,  1u, 1u,              0x0000u },
    { KIRA_SPV_OP_FUNCTION_CALL,            KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0007u },
    { KIRA_SPV_OP_VARIABLE,                 KIRA_SPV_PHASE_BODY,  4u, 5u,              0x0003u },
    { KIRA_SPV_OP_LOAD,                     KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0007u },
    { KIRA_SPV_OP_STORE,                    KIRA_SPV_PHASE_BODY,  3u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_ACCESS_CHAIN,             KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0007u },
    { KIRA_SPV_OP_DECORATE,                 KIRA_SPV_PHASE_ANNOT, 3u, KIRA_SPV_WC_ANY, 0x0001u },
    { KIRA_SPV_OP_PHI,                      KIRA_SPV_PHASE_BODY,  3u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_LOOP_MERGE,               KIRA_SPV_PHASE_BODY,  4u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_SELECTION_MERGE,          KIRA_SPV_PHASE_BODY,  3u, 3u,              0x0001u },
    { KIRA_SPV_OP_LABEL,                    KIRA_SPV_PHASE_BODY,  2u, 2u,              0x0001u },
    { KIRA_SPV_OP_BRANCH,                   KIRA_SPV_PHASE_BODY,  2u, 2u,              0x0001u },
    { KIRA_SPV_OP_BRANCH_CONDITIONAL,       KIRA_SPV_PHASE_BODY,  4u, 6u,              0x0007u },
    { KIRA_SPV_OP_SWITCH,                   KIRA_SPV_PHASE_BODY,  3u, KIRA_SPV_WC_ANY, 0x0003u },
    { KIRA_SPV_OP_KILL,                     KIRA_SPV_PHASE_BODY,  1u, 1u,              0x0000u },
    { KIRA_SPV_OP_RETURN,                   KIRA_SPV_PHASE_BODY,  1u, 1u,              0x0000u },
    { KIRA_SPV_OP_RETURN_VALUE,             KIRA_SPV_PHASE_BODY,  2u, 2u,              0x0001u },
    { KIRA_SPV_OP_UNREACHABLE,              KIRA_SPV_PHASE_BODY,  1u, 1u,              0x0000u },
    { KIRA_SPV_OP_EXECUTION_MODE_ID,        KIRA_SPV_PHASE_ENTRY, 3u, KIRA_SPV_WC_ANY, 0x0001u },
    { KIRA_SPV_OP_TERMINATE_INVOCATION,     KIRA_SPV_PHASE_BODY,  1u, 1u,              0x0000u }
};

#define KIRA_SPV_OP_DESC_COUNT \
    (sizeof(k_kira_spv_op_descs) / sizeof(k_kira_spv_op_descs[0]))

/*
 * Contract: kira_spv_lookup_op_desc
 *   requires:   k_kira_spv_op_descs is sorted strictly ascending by opcode.
 *   ensures:    returns pointer to matching descriptor in k_kira_spv_op_descs,
 *               or NULL if opcode has no descriptor entry.
 *   terminates: O(log2(KIRA_SPV_OP_DESC_COUNT)) iterations (<= 5 steps).
 *   effects:    none (pure).
 */
static const kira_spv_op_desc_t *kira_spv_lookup_op_desc(uint16_t opcode) {
    size_t lo = 0u;
    size_t hi = KIRA_SPV_OP_DESC_COUNT;
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1u);
        uint16_t mid_op = k_kira_spv_op_descs[mid].opcode;
        if (mid_op == opcode) {
            return &k_kira_spv_op_descs[mid];
        }
        if (mid_op < opcode) {
            lo = mid + 1u;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

/*
 * Contract: kira_spv_check_op_desc
 *   requires:   wc >= 1u.
 *   ensures:    for opcodes present in k_kira_spv_op_descs, enforces
 *               min_wc <= wc <= max_wc and monotonic section phase
 *               (when min_phase != KIRA_SPV_PHASE_ANY); fails closed with
 *               KIRA_SPV_ERR_MALFORMED_INST on violation. Unknown opcodes
 *               (desc == NULL) fail closed with KIRA_SPV_ERR_MALFORMED_INST
 *               and set *out_matched = false.
 *   terminates: O(log2(KIRA_SPV_OP_DESC_COUNT)) time.
 *   effects:    writes *out_matched if non-NULL; pure otherwise.
 */
static inline kira_spv_status_t kira_spv_check_op_desc(
    uint16_t op,
    uint16_t wc,
    kira_spv_section_phase_t cur_phase,
    bool *out_matched) {
    const kira_spv_op_desc_t *desc = kira_spv_lookup_op_desc(op);
    if (out_matched != NULL) {
        *out_matched = (desc != NULL);
    }
    if (desc == NULL) {
        return KIRA_SPV_ERR_MALFORMED_INST;
    }
    if ((uint32_t)wc < (uint32_t)desc->min_wc ||
        (desc->max_wc != KIRA_SPV_WC_ANY && (uint32_t)wc > (uint32_t)desc->max_wc)) {
        return KIRA_SPV_ERR_MALFORMED_INST;
    }
    if (desc->min_phase != KIRA_SPV_PHASE_ANY &&
        (uint32_t)desc->min_phase < (uint32_t)cur_phase) {
        return KIRA_SPV_ERR_MALFORMED_INST;
    }
    return KIRA_SPV_OK;
}


/*
 * Contract: kira_spv_u32_in_set
 *   requires:   count == 0u || set != NULL.
 *   ensures:    returns true iff id appears in set[0..count).
 *   terminates: bounded linear scan over count entries.
 *   effects:    none (pure).
 */
static inline bool kira_spv_u32_in_set(const uint32_t *set,
                                       uint32_t count,
                                       uint32_t id) {
    for (uint32_t i = 0u; i < count; ++i) {
        if (set[i] == id) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_spv_u32_insert_unique
 *   requires:   set != NULL && count != NULL.
 *   ensures:    rejects duplicate ID with KIRA_SPV_ERR_BAD_ID, rejects capacity
 *               overflow with KIRA_SPV_ERR_OVERFLOW, otherwise appends id.
 *   terminates: bounded linear scan over *count entries.
 *   effects:    mutates set and *count on KIRA_SPV_OK.
 */
static inline kira_spv_status_t kira_spv_u32_insert_unique(uint32_t *set,
                                                           uint32_t *count,
                                                           uint32_t cap,
                                                           uint32_t id) {
    if (kira_spv_u32_in_set(set, *count, id)) {
        return KIRA_SPV_ERR_BAD_ID;
    }
    if (*count >= cap) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    set[(*count)++] = id;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_u32_record_target
 *   requires:   set != NULL && count != NULL.
 *   ensures:    deduplicates id in set[0..*count); returns KIRA_SPV_ERR_OVERFLOW
 *               if unique targets exceed cap.
 *   terminates: bounded linear scan over *count entries.
 *   effects:    mutates set and *count when id is newly added.
 */
static inline kira_spv_status_t kira_spv_u32_record_target(uint32_t *set,
                                                           uint32_t *count,
                                                           uint32_t cap,
                                                           uint32_t id) {
    if (kira_spv_u32_in_set(set, *count, id)) {
        return KIRA_SPV_OK;
    }
    if (*count >= cap) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    set[(*count)++] = id;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_cfg_check_branch_targets
 *   requires:   cfg != NULL.
 *   ensures:    returns KIRA_SPV_OK iff every recorded branch/merge target ID
 *               is defined by an OpLabel within the current function; else KIRA_SPV_ERR_BAD_ID.
 *   terminates: O(target_id_count * label_id_count), strictly bounded.
 *   effects:    none (pure).
 */
static kira_spv_status_t kira_spv_cfg_check_branch_targets(const kira_spv_cfg_state_t *cfg) {
    for (uint32_t i = 0u; i < cfg->target_id_count; ++i) {
        if (!kira_spv_u32_in_set(cfg->label_ids, cfg->label_id_count, cfg->target_ids[i])) {
            return KIRA_SPV_ERR_BAD_ID;
        }
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_cfg_check_entry_points
 *   requires:   cfg != NULL && out != NULL.
 *   ensures:    returns KIRA_SPV_OK iff every OpEntryPoint.entry_id matches a
 *               defined OpFunction ID; else KIRA_SPV_ERR_BAD_ID.
 *   terminates: O(entry_point_count * func_id_count), strictly bounded.
 *   effects:    none (pure).
 */
static kira_spv_status_t kira_spv_cfg_check_entry_points(const kira_spv_cfg_state_t *cfg,
                                                         const kira_spv_module_t *out) {
    size_t ep_n = (out->entry_point_count <= KIRA_SPV_MAX_ENTRY_POINTS)
                      ? out->entry_point_count : KIRA_SPV_MAX_ENTRY_POINTS;
    for (size_t i = 0u; i < ep_n; ++i) {
        if (!kira_spv_u32_in_set(cfg->func_ids, cfg->func_id_count,
                                 out->entry_points[i].entry_id)) {
            return KIRA_SPV_ERR_BAD_ID;
        }
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_cfg_record_int_type
 *   requires:   cfg != NULL.
 *   ensures:    records width_bits (32u or 64u, else 0u) for type_id in the
 *               bounded OpTypeInt table; updates in place if already present
 *               and fails closed with KIRA_SPV_ERR_OVERFLOW once
 *               KIRA_SPV_MAX_INT_TYPES is full.
 *   terminates: bounded linear scan over cfg->int_type_count entries.
 *   effects:    mutates cfg->int_type_ids, cfg->int_type_widths, cfg->int_type_count.
 */
static inline kira_spv_status_t kira_spv_cfg_record_int_type(kira_spv_cfg_state_t *cfg,
                                                             uint32_t type_id,
                                                             uint32_t width_bits) {
    uint8_t w = (width_bits == 32u || width_bits == 64u) ? (uint8_t)width_bits : 0u;
    for (uint32_t i = 0u; i < cfg->int_type_count; ++i) {
        if (cfg->int_type_ids[i] == type_id) {
            cfg->int_type_widths[i] = w;
            return KIRA_SPV_OK;
        }
    }
    if (cfg->int_type_count >= KIRA_SPV_MAX_INT_TYPES) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    cfg->int_type_ids[cfg->int_type_count]    = type_id;
    cfg->int_type_widths[cfg->int_type_count] = w;
    cfg->int_type_count++;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_cfg_lookup_int_width
 *   requires:   cfg != NULL.
 *   ensures:    returns recorded bit width (32u or 64u) for type_id, or 0u if unknown.
 *   terminates: bounded linear scan over cfg->int_type_count entries.
 *   effects:    none (pure).
 */
static inline uint8_t kira_spv_cfg_lookup_int_width(const kira_spv_cfg_state_t *cfg,
                                                    uint32_t type_id) {
    for (uint32_t i = 0u; i < cfg->int_type_count; ++i) {
        if (cfg->int_type_ids[i] == type_id) {
            return cfg->int_type_widths[i];
        }
    }
    return 0u;
}

/*
 * Contract: kira_spv_cfg_record_selector_width
 *   requires:   cfg != NULL.
 *   ensures:    records selector_width (32u or 64u) for value_id in the
 *               bounded value table; updates in place if already present and
 *               fails closed with KIRA_SPV_ERR_OVERFLOW once
 *               KIRA_SPV_MAX_SEL_VALUES is full.
 *   terminates: bounded linear scan over cfg->sel_value_count entries.
 *   effects:    mutates cfg->sel_value_ids, cfg->sel_value_widths, cfg->sel_value_count.
 */
static inline kira_spv_status_t kira_spv_cfg_record_selector_width(kira_spv_cfg_state_t *cfg,
                                                                   uint32_t value_id,
                                                                   uint8_t width_bits) {
    if (width_bits != 32u && width_bits != 64u) {
        return KIRA_SPV_OK;
    }
    for (uint32_t i = 0u; i < cfg->sel_value_count; ++i) {
        if (cfg->sel_value_ids[i] == value_id) {
            cfg->sel_value_widths[i] = width_bits;
            return KIRA_SPV_OK;
        }
    }
    if (cfg->sel_value_count >= KIRA_SPV_MAX_SEL_VALUES) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    cfg->sel_value_ids[cfg->sel_value_count]    = value_id;
    cfg->sel_value_widths[cfg->sel_value_count] = width_bits;
    cfg->sel_value_count++;
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_cfg_lookup_selector_width
 *   requires:   cfg != NULL.
 *   ensures:    returns recorded selector bit width (32u or 64u) for value_id,
 *               or 0u if unknown.
 *   terminates: bounded linear scan over cfg->sel_value_count entries.
 *   effects:    none (pure).
 */
static inline uint8_t kira_spv_cfg_lookup_selector_width(const kira_spv_cfg_state_t *cfg,
                                                         uint32_t value_id) {
    for (uint32_t i = 0u; i < cfg->sel_value_count; ++i) {
        if (cfg->sel_value_ids[i] == value_id) {
            return cfg->sel_value_widths[i];
        }
    }
    return 0u;
}

static void spv_sha256_init(spv_sha256_ctx_t *ctx);
static void spv_sha256_final(spv_sha256_ctx_t *ctx, uint8_t out[32]);
static inline void spv_sha256_u32(spv_sha256_ctx_t *ctx, uint32_t v);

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
 * Contract: kira_spv_sat_inc_u32
 *   requires:   counter != NULL.
 *   ensures:    increments *counter by 1, saturating at UINT32_MAX without wraparound.
 *   terminates: constant time O(1).
 *   effects:    mutates *counter.
 */
static inline void kira_spv_sat_inc_u32(uint32_t *counter) {
    if (*counter < UINT32_MAX) {
        (*counter)++;
    }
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

/*
 * Contract: kira_spv_storage_class_valid
 *   requires:   none.
 *   ensures:    returns true iff sc is a supported Khronos SPIR-V §3.7 StorageClass.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline bool kira_spv_storage_class_valid(uint32_t sc) {
    return sc <= KIRA_SPV_SC_STORAGE_BUFFER ||
           sc == KIRA_SPV_SC_PHYSICAL_STORAGE_BUF;
}

/*
 * Contract: kira_spv_storage_class_readonly
 *   requires:   none.
 *   ensures:    returns true iff sc denotes an immutable shader storage class
 *               (UniformConstant, Input, Uniform, or PushConstant).
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline bool kira_spv_storage_class_readonly(uint32_t sc) {
    return sc == KIRA_SPV_SC_UNIFORM_CONSTANT ||
           sc == KIRA_SPV_SC_INPUT ||
           sc == KIRA_SPV_SC_UNIFORM ||
           sc == KIRA_SPV_SC_PUSH_CONSTANT;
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
    uint8_t utf8_need = 0u;
    uint8_t utf8_min = 0x80u;
    uint8_t utf8_max = 0xBFu;
    for (size_t wi = start_idx; wi < inst_end; ++wi) {
        uint32_t w = kira_spv_fetch_word(r, wi);
        for (unsigned byte_i = 0u; byte_i < 4u; ++byte_i) {
            uint8_t ch = (uint8_t)((w >> (byte_i * 8u)) & 0xFFu);
            if (ch == 0u) {
                if (utf8_need != 0u) {
                    if (dst && dst_cap > 0u) {
                        dst[0] = '\0';
                    }
                    return KIRA_SPV_ERR_MALFORMED_STRING;
                }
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
            if (utf8_need == 0u) {
                if (ch < 0x80u) {
                    /* Valid single-byte ASCII */
                } else if (ch >= 0xC2u && ch <= 0xDFu) {
                    utf8_need = 1u;
                    utf8_min = 0x80u;
                    utf8_max = 0xBFu;
                } else if (ch >= 0xE0u && ch <= 0xEFu) {
                    utf8_need = 2u;
                    utf8_min = (ch == 0xE0u) ? 0xA0u : 0x80u;
                    utf8_max = (ch == 0xEDu) ? 0x9Fu : 0xBFu;
                } else if (ch >= 0xF0u && ch <= 0xF4u) {
                    utf8_need = 3u;
                    utf8_min = (ch == 0xF0u) ? 0x90u : 0x80u;
                    utf8_max = (ch == 0xF4u) ? 0x8Fu : 0xBFu;
                } else {
                    if (dst && dst_cap > 0u) {
                        dst[0] = '\0';
                    }
                    return KIRA_SPV_ERR_MALFORMED_STRING;
                }
            } else {
                if (ch < utf8_min || ch > utf8_max) {
                    if (dst && dst_cap > 0u) {
                        dst[0] = '\0';
                    }
                    return KIRA_SPV_ERR_MALFORMED_STRING;
                }
                utf8_need--;
                utf8_min = 0x80u;
                utf8_max = 0xBFu;
            }
            if (dst) {
                if (out_len >= dst_cap - 1u) {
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
 * Contract: kira_spv_validate_header_raw
 *   requires:   r != NULL && out_hdr != NULL; at least KIRA_SPV_HEADER_WORDS readable.
 *   ensures:    validates SPIR-V magic/endianness, version, bound > 0, schema == 0.
 *   terminates: always (constant-time O(1)).
 *   effects:    populates *out_hdr fields and returns KIRA_SPV_OK on valid header.
 */
static kira_spv_status_t kira_spv_validate_header_raw(const kira_spv_reader_t *r,
                                                      bool byte_swapped,
                                                      kira_spv_header_t *out_hdr) {
    if (!r || !out_hdr) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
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

    out_hdr->magic             = magic;
    out_hdr->version_raw       = version;
    out_hdr->version_major     = major;
    out_hdr->version_minor     = minor;
    out_hdr->generator_id      = generator;
    out_hdr->generator_tool    = (uint16_t)((generator >> 16) & 0xFFFFu);
    out_hdr->generator_version = (uint16_t)(generator & 0xFFFFu);
    out_hdr->bound             = bound;
    out_hdr->schema            = schema;
    out_hdr->byte_swapped      = byte_swapped;
    return KIRA_SPV_OK;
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
    if (!r || !out) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    return kira_spv_validate_header_raw(r, byte_swapped, &out->header);
}

/*
 * Contract: kira_spv_process_inst
 *   requires:   r != NULL && cfg != NULL && out != NULL; wc >= 1 and wc <= word_count - pos.
 *   ensures:    rejects wc == 0 (KIRA_SPV_ERR_BAD_WORD_COUNT), pos + wc overflow or
 *               instruction_count overflow (KIRA_SPV_ERR_OVERFLOW); validates IDs strictly
 *               in [1, out->header.bound), records capabilities/entry points/decorations,
 *               enforces CFG function/block/terminator nesting & operand bounds,
 *               rejects duplicate OpMemoryModel, invalid execution models, empty entry names,
 *               self-typed spec constants, and malformed OpDecorate operand counts;
 *               invokes visitor callback if non-NULL.
 *   terminates: always, in O(wc) steps.
 *   effects:    mutates *cfg, *out metadata arrays/counts, and invokes visitor.
 */
static kira_spv_status_t kira_spv_process_inst(const kira_spv_reader_t *r,
                                               size_t pos,
                                               size_t word_count,
                                               size_t word_offset,
                                               uint16_t wc,
                                               uint16_t op,
                                               kira_spv_cfg_state_t *cfg,
                                               kira_spv_visitor_fn visitor,
                                               void *user_data,
                                               kira_spv_module_t *out) {
    if (!r || !cfg || !out) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (wc == 0u) {
        return KIRA_SPV_ERR_BAD_WORD_COUNT;
    }
    if ((size_t)wc > (SIZE_MAX - pos)) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
    if (pos >= word_count || (size_t)wc > (word_count - pos)) {
        return KIRA_SPV_ERR_TRUNCATED;
    }
    if (out->instruction_count == SIZE_MAX) {
        return KIRA_SPV_ERR_OVERFLOW;
    }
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

    if (cfg->raw_sha256_active) {
        for (size_t wi = pos; wi < inst_end; ++wi) {
            spv_sha256_u32(&cfg->raw_ctx, kira_spv_fetch_word(r, wi));
        }
    }

    kira_spv_status_t desc_st = kira_spv_check_op_desc(op, wc, cfg->section_phase, NULL);
    if (desc_st != KIRA_SPV_OK) {
        return desc_st;
    }

    switch (op) {
        case KIRA_SPV_OP_NOP: {
            if (wc != 1u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            break;
        }

        case KIRA_SPV_OP_STRING: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_DEBUG);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_EXT);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_sat_inc_u32(&out->extension_count);
            visit.literal_str = literal_buf;
            break;
        }

        case KIRA_SPV_OP_MEMORY_MODEL: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_MEM);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_CAP);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 2u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            if (out->capability_count >= KIRA_SPV_MAX_CAPABILITIES) {
                return KIRA_SPV_ERR_OVERFLOW;
            }
            uint32_t cap = kira_spv_fetch_word(r, pos + 1u);
            out->capability_mask |= kira_spv_cap_to_bit(cap);
            out->capabilities[out->capability_count++] = cap;
            visit.arg0 = cap;
            break;
        }

        case KIRA_SPV_OP_ENTRY_POINT: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_ENTRY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            for (size_t e = 0u; e < out->entry_point_count; ++e) {
                if (out->entry_points[e].execution_model == exec_model &&
                    strncmp(out->entry_points[e].name, ep->name,
                            KIRA_SPV_ENTRY_NAME_MAX) == 0) {
                    return KIRA_SPV_ERR_MALFORMED_INST;
                }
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
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_ENTRY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_ENTRY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_sat_inc_u32(&out->execution_mode_id_count);
            visit.arg0 = entry_id;
            visit.arg1 = mode;
            if (wc >= 4u) {
                visit.arg2 = kira_spv_fetch_word(r, pos + 3u);
            }
            break;
        }

        case KIRA_SPV_OP_TYPE_INT: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 4u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t res_id = kira_spv_fetch_word(r, pos + 1u);
            uint32_t width  = kira_spv_fetch_word(r, pos + 2u);
            uint32_t sign   = kira_spv_fetch_word(r, pos + 3u);
            if (!kira_spv_id_valid(res_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            if (width == 0u || sign > 1u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            kira_spv_status_t ist = kira_spv_cfg_record_int_type(cfg, res_id, width);
            if (ist != KIRA_SPV_OK) {
                return ist;
            }
            visit.arg0 = res_id;
            visit.arg1 = width;
            visit.arg2 = sign;
            break;
        }

        case KIRA_SPV_OP_CONSTANT: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            uint8_t width = kira_spv_cfg_lookup_int_width(cfg, type_id);
            if (width != 0u) {
                kira_spv_status_t sst = kira_spv_cfg_record_selector_width(cfg, result_id, width);
                if (sst != KIRA_SPV_OK) {
                    return sst;
                }
            }
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            visit.arg2 = kira_spv_fetch_word(r, pos + 3u);
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT_TRUE:
        case KIRA_SPV_OP_SPEC_CONSTANT_FALSE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_sat_inc_u32(&out->spec_constant_count);
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            uint8_t width = kira_spv_cfg_lookup_int_width(cfg, type_id);
            if (width != 0u) {
                kira_spv_status_t sst = kira_spv_cfg_record_selector_width(cfg, result_id, width);
                if (sst != KIRA_SPV_OK) {
                    return sst;
                }
            }
            kira_spv_sat_inc_u32(&out->spec_constant_count);
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            visit.arg2 = kira_spv_fetch_word(r, pos + 3u);
            break;
        }

        case KIRA_SPV_OP_SPEC_CONSTANT_COMPOSITE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_sat_inc_u32(&out->spec_constant_count);
            visit.arg0 = type_id;
            visit.arg1 = result_id;
            break;
        }

        case KIRA_SPV_OP_DECORATE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_ANNOT);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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

            kira_spv_sat_inc_u32(&out->total_decoration_count);
            if (decoration == KIRA_SPV_DEC_LOCATION) {
                kira_spv_sat_inc_u32(&out->location_decoration_count);
            } else if (decoration == KIRA_SPV_DEC_BINDING) {
                kira_spv_sat_inc_u32(&out->binding_decoration_count);
            } else if (decoration == KIRA_SPV_DEC_DESCRIPTOR_SET) {
                kira_spv_sat_inc_u32(&out->descriptor_set_decoration_count);
            } else if (decoration == KIRA_SPV_DEC_BUILTIN) {
                kira_spv_sat_inc_u32(&out->builtin_decoration_count);
            }

            if (out->decoration_count < KIRA_SPV_MAX_DECORATIONS) {
                kira_spv_decoration_t *dec = &out->decorations[out->decoration_count++];
                dec->target_id   = target_id;
                dec->decoration  = decoration;
                dec->has_literal = (wc >= 4u);
                dec->literal     = lit;
            } else {
                kira_spv_sat_inc_u32(&out->overflow_decoration_count);
            }

            visit.arg0 = target_id;
            visit.arg1 = decoration;
            visit.arg2 = lit;
            break;
        }

        case KIRA_SPV_OP_FUNCTION: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 5u || cfg->in_function) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t res_type  = kira_spv_fetch_word(r, pos + 1u);
            uint32_t res_id    = kira_spv_fetch_word(r, pos + 2u);
            uint32_t func_type = kira_spv_fetch_word(r, pos + 4u);
            if (!kira_spv_id_valid(res_type, bound) ||
                !kira_spv_id_valid(res_id, bound) ||
                !kira_spv_id_valid(func_type, bound) ||
                res_type == res_id ||
                res_id == func_type) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            kira_spv_status_t fst = kira_spv_u32_insert_unique(
                cfg->func_ids, &cfg->func_id_count, KIRA_SPV_MAX_FUNC_IDS, res_id);
            if (fst != KIRA_SPV_OK) {
                return fst;
            }
            cfg->in_function     = true;
            cfg->in_block        = false;
            cfg->current_func_id = res_id;
            cfg->label_id_count  = 0u;
            cfg->target_id_count = 0u;
            kira_spv_sat_inc_u32(&cfg->function_count);
            visit.arg0 = res_type;
            visit.arg1 = res_id;
            visit.arg2 = func_type;
            break;
        }

        case KIRA_SPV_OP_FUNCTION_PARAMETER: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            uint8_t width = kira_spv_cfg_lookup_int_width(cfg, res_type);
            if (width != 0u) {
                kira_spv_status_t sst = kira_spv_cfg_record_selector_width(cfg, res_id, width);
                if (sst != KIRA_SPV_OK) {
                    return sst;
                }
            }
            visit.arg0 = res_type;
            visit.arg1 = res_id;
            break;
        }

        case KIRA_SPV_OP_LOAD: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc < 4u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t res_type = kira_spv_fetch_word(r, pos + 1u);
            uint32_t res_id   = kira_spv_fetch_word(r, pos + 2u);
            uint32_t ptr_id   = kira_spv_fetch_word(r, pos + 3u);
            if (!kira_spv_id_valid(res_type, bound) ||
                !kira_spv_id_valid(res_id, bound) ||
                !kira_spv_id_valid(ptr_id, bound) ||
                res_type == res_id) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            uint8_t width = kira_spv_cfg_lookup_int_width(cfg, res_type);
            if (width != 0u) {
                kira_spv_status_t sst = kira_spv_cfg_record_selector_width(cfg, res_id, width);
                if (sst != KIRA_SPV_OK) {
                    return sst;
                }
            }
            visit.arg0 = res_type;
            visit.arg1 = res_id;
            visit.arg2 = ptr_id;
            break;
        }

        case KIRA_SPV_OP_FUNCTION_END: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 1u || !cfg->in_function || cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            kira_spv_status_t tst = kira_spv_cfg_check_branch_targets(cfg);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            cfg->in_function     = false;
            cfg->current_func_id = 0u;
            cfg->label_id_count  = 0u;
            cfg->target_id_count = 0u;
            break;
        }

        case KIRA_SPV_OP_LABEL: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 2u || !cfg->in_function || cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t label_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(label_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            kira_spv_status_t lst = kira_spv_u32_insert_unique(
                cfg->label_ids, &cfg->label_id_count, KIRA_SPV_MAX_LABEL_IDS, label_id);
            if (lst != KIRA_SPV_OK) {
                return lst;
            }
            cfg->in_block = true;
            kira_spv_sat_inc_u32(&cfg->block_count);
            visit.arg0 = label_id;
            break;
        }

        case KIRA_SPV_OP_LOOP_MERGE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc < 4u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t merge_id    = kira_spv_fetch_word(r, pos + 1u);
            uint32_t continue_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(merge_id, bound) ||
                !kira_spv_id_valid(continue_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            kira_spv_status_t tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, merge_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, continue_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            visit.arg0 = merge_id;
            visit.arg1 = continue_id;
            break;
        }

        case KIRA_SPV_OP_SELECTION_MERGE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 3u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t merge_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(merge_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            kira_spv_status_t tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, merge_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            visit.arg0 = merge_id;
            break;
        }

        case KIRA_SPV_OP_BRANCH: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 2u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t target_id = kira_spv_fetch_word(r, pos + 1u);
            if (!kira_spv_id_valid(target_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            kira_spv_status_t tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, target_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            cfg->in_block = false;
            visit.arg0 = target_id;
            break;
        }

        case KIRA_SPV_OP_BRANCH_CONDITIONAL: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            kira_spv_status_t tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, true_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, false_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            cfg->in_block = false;
            visit.arg0 = cond_id;
            visit.arg1 = true_id;
            visit.arg2 = false_id;
            break;
        }

        case KIRA_SPV_OP_SWITCH: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc < 3u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            uint32_t sel_id = kira_spv_fetch_word(r, pos + 1u);
            uint32_t def_id = kira_spv_fetch_word(r, pos + 2u);
            if (!kira_spv_id_valid(sel_id, bound) ||
                !kira_spv_id_valid(def_id, bound)) {
                return KIRA_SPV_ERR_BAD_ID;
            }
            uint8_t sel_width = kira_spv_cfg_lookup_selector_width(cfg, sel_id);
            size_t stride = (sel_width == 64u) ? 3u : 2u;
            if (((wc - 3u) % stride) != 0u) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            kira_spv_status_t tst = kira_spv_u32_record_target(
                cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, def_id);
            if (tst != KIRA_SPV_OK) {
                return tst;
            }
            for (size_t idx = pos + 3u; idx < inst_end; idx += stride) {
                /* 32-bit: [literal_lo, target]; 64-bit: [literal_lo, literal_hi, target] */
                if (stride > (inst_end - idx)) {
                    return KIRA_SPV_ERR_MALFORMED_INST;
                }
                uint32_t case_id = kira_spv_fetch_word(r, idx + (stride - 1u));
                if (!kira_spv_id_valid(case_id, bound)) {
                    return KIRA_SPV_ERR_BAD_ID;
                }
                tst = kira_spv_u32_record_target(
                    cfg->target_ids, &cfg->target_id_count, KIRA_SPV_MAX_BRANCH_TARGETS, case_id);
                if (tst != KIRA_SPV_OK) {
                    return tst;
                }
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
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
            if (wc != 1u || !cfg->in_function || !cfg->in_block) {
                return KIRA_SPV_ERR_MALFORMED_INST;
            }
            cfg->in_block = false;
            break;
        }

        case KIRA_SPV_OP_RETURN_VALUE: {
            kira_spv_status_t pst = kira_spv_advance_phase(cfg, KIRA_SPV_PHASE_BODY);
            if (pst != KIRA_SPV_OK) {
                return pst;
            }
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
            /* Explicit bounds and forward-progress guard for other opcodes */
            if (wc < 1u) {
                return KIRA_SPV_ERR_BAD_WORD_COUNT;
            }
            if (pos >= word_count || (size_t)wc > (word_count - pos) || inst_end <= pos) {
                return KIRA_SPV_ERR_TRUNCATED;
            }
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

typedef struct {
    size_t start;
    size_t end;
} kira_spv_range_t;

/*
 * Contract: kira_spv_cursor_step_valid
 *   requires:   none.
 *   ensures:    returns true iff pos < len, wc >= 1, and wc <= len - pos
 *               without unsigned addition wraparound.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline bool kira_spv_cursor_step_valid(size_t pos, size_t len, uint32_t wc) {
    return pos < len && wc >= 1u && (size_t)wc <= (len - pos);
}

/*
 * Contract: kira_spv_ranges_non_overlapping
 *   requires:   count == 0u || ranges != NULL.
 *   ensures:    returns true iff every half-open interval [start, end) is
 *               non-empty (start < end), sorted, and pairwise disjoint
 *               (mirroring RANGE_INTERSECT: !(a.start < b.end && b.start < a.end)).
 *   terminates: bounded linear scan of count intervals.
 *   effects:    none (pure).
 */
static inline bool kira_spv_ranges_non_overlapping(const kira_spv_range_t *ranges,
                                                   size_t count) {
    if (count == 0u) {
        return true;
    }
    if (ranges == NULL) {
        return false;
    }
    for (size_t i = 0u; i < count; ++i) {
        if (ranges[i].start >= ranges[i].end) {
            return false;
        }
        if (i > 0u) {
            const kira_spv_range_t *prev = &ranges[i - 1u];
            const kira_spv_range_t *cur  = &ranges[i];
            if (cur->start < prev->end) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Contract: kira_spv_inst_cost_guard
 *   requires:   out_cost != NULL (when non-NULL, updated only on true).
 *   ensures:    0-float integer instruction cost guard; returns true iff
 *               acc_cost + (1 + wc) <= max_cost without uint64_t wraparound.
 *   terminates: constant time O(1).
 *   effects:    writes *out_cost on success only.
 */
static inline bool kira_spv_inst_cost_guard(uint64_t acc_cost,
                                            uint32_t wc,
                                            uint64_t max_cost,
                                            uint64_t *out_cost) {
    uint64_t step = 1u + (uint64_t)wc;
    if (acc_cost > max_cost || step > (max_cost - acc_cost)) {
        return false;
    }
    if (out_cost != NULL) {
        *out_cost = acc_cost + step;
    }
    return true;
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
                                                    uint8_t out_raw_sha256[32],
                                                    kira_spv_module_t *out) {
    kira_spv_status_t hst = kira_spv_validate_header_words(r, byte_swapped, out);
    if (hst != KIRA_SPV_OK) {
        return hst;
    }
    out->word_count = word_count;

    kira_spv_cfg_state_t cfg = { 0 };
    if (out_raw_sha256 != NULL) {
        spv_sha256_init(&cfg.raw_ctx);
        cfg.raw_sha256_active = true;
        for (size_t hi = 0u; hi < KIRA_SPV_HEADER_WORDS; ++hi) {
            spv_sha256_u32(&cfg.raw_ctx, kira_spv_fetch_word(r, hi));
        }
    }

    size_t pos = KIRA_SPV_HEADER_WORDS;
    while (pos < word_count) {
        uint32_t inst_word = kira_spv_fetch_word(r, pos);
        uint32_t wc = (inst_word >> 16) & 0xFFFFu;
        uint32_t op = inst_word & 0xFFFFu;

        if (!kira_spv_cursor_step_valid(pos, word_count, wc)) {
            return (wc == 0u) ? KIRA_SPV_ERR_BAD_WORD_COUNT : KIRA_SPV_ERR_TRUNCATED;
        }

        kira_spv_status_t ist = kira_spv_process_inst(
            r, pos, word_count, pos, (uint16_t)wc, (uint16_t)op, &cfg, visitor, user_data, out);
        if (ist != KIRA_SPV_OK) {
            return ist;
        }

        pos += (size_t)wc;
    }

    if (cfg.in_function || cfg.in_block) {
        return KIRA_SPV_ERR_TRUNCATED;
    }

    kira_spv_status_t epst = kira_spv_cfg_check_entry_points(&cfg, out);
    if (epst != KIRA_SPV_OK) {
        return epst;
    }

    if (out_raw_sha256 != NULL) {
        spv_sha256_final(&cfg.raw_ctx, cfg.raw_sha256);
        memcpy(out_raw_sha256, cfg.raw_sha256, 32u);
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
        r, word_count, byte_swapped, visitor, user_data, NULL, out);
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

/* =========================================================================
 * Caller-Owned 2 MiB HugePage Streaming Ring & Deterministic SHA-256 Proof
 * ========================================================================= */

/*
 * Contract: kira_spv_ring_acquire
 *   requires:   out_ring != NULL && out_ptr != NULL && out_cap != NULL.
 *   ensures:    allocates a caller-owned 2 MiB MADV_HUGEPAGE staging arena via
 *               kira_huge_alloc(KIRA_HUGEPAGE_SIZE, ...) when available, or
 *               falls back to caller-provided stack_fallback[0..stack_cap) with
 *               zero heap/BSS state; returns false only if both fail.
 *   terminates: O(1).
 *   effects:    initializes *out_ring, *out_ptr, *out_cap; zero static/BSS state.
 */
static bool kira_spv_ring_acquire(kira_huge_buf_t *out_ring,
                                  uint8_t *stack_fallback,
                                  size_t stack_cap,
                                  uint8_t **out_ptr,
                                  size_t *out_cap) {
    if (out_ring == NULL || out_ptr == NULL || out_cap == NULL) {
        return false;
    }
    memset(out_ring, 0, sizeof(*out_ring));
    *out_ptr = NULL;
    *out_cap = 0u;

    if (kira_huge_alloc(KIRA_HUGEPAGE_SIZE, false, out_ring) &&
        kira_huge_truss_buf_valid(out_ring, KIRA_HUGEPAGE_SIZE)) {
        *out_ptr = (uint8_t *)out_ring->ptr;
        *out_cap = (out_ring->mapped_len > 0u) ? out_ring->mapped_len
                                               : KIRA_HUGEPAGE_SIZE;
        return true;
    }
    kira_huge_free(out_ring);

    if (stack_fallback != NULL && stack_cap >= KIRA_SPV_HEADER_BYTES) {
        *out_ptr = stack_fallback;
        *out_cap = stack_cap;
        return true;
    }
    return false;
}

/*
 * Contract: kira_spv_ring_release
 *   requires:   ring != NULL.
 *   ensures:    releases any 2 MiB MADV_HUGEPAGE/heap allocation in *ring;
 *               no-op when *ring is zeroed (stack-fallback path).
 *   terminates: O(1).
 *   effects:    frees/unmaps *ring and zeroes *ring; zero static/BSS state.
 */
static void kira_spv_ring_release(kira_huge_buf_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(ring);
}

#define KIRA_SPV_PROOF_MAGIC   UINT32_C(0x4B535056) /* "KSPV" */
#define KIRA_SPV_PROOF_VERSION UINT32_C(1)

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t header_bound;
    uint32_t capability_mask;
    uint64_t word_count;
    uint64_t instruction_count;
    uint8_t  raw_sha256[32];
    uint8_t  digest[32];
} kira_spv_proof_t;

/*
 * Contract: spv_rotr32
 *   requires:   none.
 *   ensures:    rotates 32-bit word x right by (n & 31) bits without shift UB.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t spv_rotr32(uint32_t x, uint32_t n) {
    n &= 31u;
    return (n == 0u) ? x : ((x >> n) | (x << (32u - n)));
}

/*
 * Contract: spv_write_le32
 *   requires:   p != NULL with >= 4 writable bytes.
 *   ensures:    encodes v as 4 little-endian bytes at p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static inline void spv_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: spv_write_le64
 *   requires:   p != NULL with >= 8 writable bytes.
 *   ensures:    encodes v as 8 little-endian bytes at p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static inline void spv_write_le64(uint8_t *p, uint64_t v) {
    spv_write_le32(p + 0u, (uint32_t)(v & 0xFFFFFFFFu));
    spv_write_le32(p + 4u, (uint32_t)(v >> 32));
}

/*
 * Contract: spv_sha256_transform
 *   requires:   state != NULL && block != NULL (8 words, 64 bytes).
 *   ensures:    applies one FIPS 180-4 SHA-256 compression round to state.
 *   terminates: always (64 fixed rounds).
 *   effects:    mutates state[0..7].
 */
static void spv_sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    for (uint32_t i = 0u; i < 16u; ++i) {
        size_t j = (size_t)i * 4u;
        w[i] = ((uint32_t)block[j] << 24) |
               ((uint32_t)block[j + 1u] << 16) |
               ((uint32_t)block[j + 2u] << 8) |
               ((uint32_t)block[j + 3u]);
    }
    for (uint32_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = spv_rotr32(w[i - 15u], 7u) ^ spv_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = spv_rotr32(w[i - 2u], 17u) ^ spv_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (uint32_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = spv_rotr32(e, 6u) ^ spv_rotr32(e, 11u) ^ spv_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = spv_rotr32(a, 2u) ^ spv_rotr32(a, 13u) ^ spv_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*
 * Contract: spv_sha256_init
 *   requires:   ctx != NULL.
 *   ensures:    initializes SHA-256 IV and counters.
 *   terminates: O(1).
 *   effects:    mutates *ctx.
 */
static void spv_sha256_init(spv_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0u;
    ctx->buffer_len = 0u;
}

/*
 * Contract: spv_sha256_update
 *   requires:   ctx != NULL; if len > 0, data != NULL.
 *   ensures:    absorbs data[0..len-1] into SHA-256 state; no-op if ctx == NULL,
 *               data == NULL, len == 0, ctx->buffer_len >= 64, or total byte
 *               count would exceed (UINT64_MAX >> 3).
 *   terminates: always, in O(len) steps.
 *   effects:    mutates *ctx.
 */
static void spv_sha256_update(spv_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0u || ctx->buffer_len >= 64u) {
        return;
    }
    const uint64_t max_bytes = UINT64_MAX >> 3;
    if (ctx->total_len > max_bytes || (uint64_t)len > (max_bytes - ctx->total_len)) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t off = 0u;
    if (ctx->buffer_len > 0u) {
        size_t need = 64u - ctx->buffer_len;
        size_t take = (len < need) ? len : need;
        memcpy(ctx->buffer + ctx->buffer_len, data, take);
        ctx->buffer_len += take;
        off += take;
        if (ctx->buffer_len == 64u) {
            spv_sha256_transform(ctx->state, ctx->buffer);
            ctx->buffer_len = 0u;
        }
    }
    while (len - off >= 64u) {
        spv_sha256_transform(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->buffer_len = len - off;
        memcpy(ctx->buffer, data + off, ctx->buffer_len);
    }
}

/*
 * Contract: spv_sha256_final
 *   requires:   ctx != NULL && out != NULL.
 *   ensures:    pads message, finalizes digest, and writes 32-byte out.
 *   terminates: O(1).
 *   effects:    mutates *ctx and out[0..31].
 */
static void spv_sha256_final(spv_sha256_ctx_t *ctx, uint8_t out[32]) {
    if (ctx == NULL || out == NULL) {
        return;
    }
    if (ctx->buffer_len >= 64u) {
        ctx->buffer_len = 0u;
    }
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buffer[ctx->buffer_len++] = 0x80u;
    if (ctx->buffer_len > 56u) {
        while (ctx->buffer_len < 64u) {
            ctx->buffer[ctx->buffer_len++] = 0u;
        }
        spv_sha256_transform(ctx->state, ctx->buffer);
        ctx->buffer_len = 0u;
    }
    while (ctx->buffer_len < 56u) {
        ctx->buffer[ctx->buffer_len++] = 0u;
    }
    for (uint32_t i = 0u; i < 8u; ++i) {
        ctx->buffer[56u + i] = (uint8_t)((bit_len >> ((7u - i) * 8u)) & 0xFFu);
    }
    spv_sha256_transform(ctx->state, ctx->buffer);

    for (uint32_t i = 0u; i < 8u; ++i) {
        out[i * 4u + 0u] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4u + 1u] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4u + 2u] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4u + 3u] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

/*
 * Contract: spv_sha256_u32
 *   requires:   ctx != NULL.
 *   ensures:    feeds canonical little-endian u32 into SHA-256 stream.
 *   terminates: O(1).
 *   effects:    mutates *ctx.
 */
static inline void spv_sha256_u32(spv_sha256_ctx_t *ctx, uint32_t v) {
    uint8_t buf[4];
    spv_write_le32(buf, v);
    spv_sha256_update(ctx, buf, sizeof(buf));
}

/*
 * Contract: spv_sha256_u64
 *   requires:   ctx != NULL.
 *   ensures:    feeds canonical little-endian u64 into SHA-256 stream.
 *   terminates: O(1).
 *   effects:    mutates *ctx.
 */
static inline void spv_sha256_u64(spv_sha256_ctx_t *ctx, uint64_t v) {
    uint8_t buf[8];
    spv_write_le64(buf, v);
    spv_sha256_update(ctx, buf, sizeof(buf));
}

/*
 * Contract: kira_spv_compute_proof
 *   requires:   mod != NULL && out_proof != NULL.
 *   ensures:    validates mod header invariants (magic == KIRA_SPV_MAGIC,
 *               version_major != 0, (version_raw & 0xFF0000FFu) == 0,
 *               bound != 0, schema == 0) and emits deterministic, replayable
 *               FIPS 180-4 SHA-256 proof metadata in *out_proof over canonical
 *               parsed module fields with array counts clamped to compile-time
 *               caps; returns KIRA_SPV_OK or KIRA_SPV_ERR_INVALID_ARG.
 *   terminates: bounded by KIRA_SPV_MAX_CAPABILITIES +
 *               KIRA_SPV_MAX_ENTRY_POINTS * KIRA_SPV_MAX_INTERFACES +
 *               KIRA_SPV_MAX_DECORATIONS.
 *   effects:    writes *out_proof only (pure read of *mod; zero heap allocation).
 */
static kira_spv_status_t kira_spv_compute_proof_with_raw(const kira_spv_module_t *mod,
                                                         const uint8_t raw_sha256[32],
                                                         kira_spv_proof_t *out_proof) {
    if (mod == NULL || out_proof == NULL ||
        mod->header.magic != KIRA_SPV_MAGIC ||
        mod->header.version_major == 0u ||
        (mod->header.version_raw & 0xFF0000FFu) != 0u ||
        mod->header.bound == 0u ||
        mod->header.schema != 0u) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }

    memset(out_proof, 0, sizeof(*out_proof));
    out_proof->magic = KIRA_SPV_PROOF_MAGIC;
    out_proof->version = KIRA_SPV_PROOF_VERSION;
    out_proof->header_bound = mod->header.bound;
    out_proof->capability_mask = mod->capability_mask;
    out_proof->word_count = (uint64_t)mod->word_count;
    out_proof->instruction_count = (uint64_t)mod->instruction_count;
    if (raw_sha256 != NULL) {
        memcpy(out_proof->raw_sha256, raw_sha256, 32u);
    }

    spv_sha256_ctx_t ctx;
    spv_sha256_init(&ctx);

    spv_sha256_u32(&ctx, KIRA_SPV_PROOF_MAGIC);
    spv_sha256_u32(&ctx, KIRA_SPV_PROOF_VERSION);
    spv_sha256_u32(&ctx, mod->header.magic);
    spv_sha256_u32(&ctx, mod->header.version_raw);
    spv_sha256_u32(&ctx, mod->header.generator_id);
    spv_sha256_u32(&ctx, mod->header.bound);
    spv_sha256_u32(&ctx, mod->header.schema);
    spv_sha256_u32(&ctx, mod->header.byte_swapped ? 1u : 0u);
    spv_sha256_u64(&ctx, (uint64_t)mod->word_count);
    spv_sha256_u64(&ctx, (uint64_t)mod->instruction_count);
    spv_sha256_u32(&ctx, mod->capability_mask);
    spv_sha256_u32(&ctx, (raw_sha256 != NULL) ? 1u : 0u);
    spv_sha256_update(&ctx, out_proof->raw_sha256, 32u);

    size_t cap_n = (mod->capability_count <= KIRA_SPV_MAX_CAPABILITIES)
                       ? mod->capability_count : KIRA_SPV_MAX_CAPABILITIES;
    spv_sha256_u64(&ctx, (uint64_t)cap_n);
    for (size_t i = 0u; i < cap_n; ++i) {
        spv_sha256_u32(&ctx, mod->capabilities[i]);
    }

    size_t ep_n = (mod->entry_point_count <= KIRA_SPV_MAX_ENTRY_POINTS)
                      ? mod->entry_point_count : KIRA_SPV_MAX_ENTRY_POINTS;
    spv_sha256_u64(&ctx, (uint64_t)ep_n);
    for (size_t i = 0u; i < ep_n; ++i) {
        const kira_spv_entry_point_t *ep = &mod->entry_points[i];
        spv_sha256_u32(&ctx, ep->execution_model);
        spv_sha256_u32(&ctx, ep->entry_id);
        size_t name_len = strnlen(ep->name, KIRA_SPV_ENTRY_NAME_MAX);
        spv_sha256_u64(&ctx, (uint64_t)name_len);
        spv_sha256_update(&ctx, (const uint8_t *)ep->name, name_len);
        size_t if_n = (ep->interface_count <= KIRA_SPV_MAX_INTERFACES)
                          ? ep->interface_count : KIRA_SPV_MAX_INTERFACES;
        spv_sha256_u64(&ctx, (uint64_t)if_n);
        for (size_t j = 0u; j < if_n; ++j) {
            spv_sha256_u32(&ctx, ep->interfaces[j]);
        }
        spv_sha256_u32(&ctx, ep->has_local_size ? 1u : 0u);
        spv_sha256_u32(&ctx, ep->local_size[0]);
        spv_sha256_u32(&ctx, ep->local_size[1]);
        spv_sha256_u32(&ctx, ep->local_size[2]);
    }

    size_t dec_n = (mod->decoration_count <= KIRA_SPV_MAX_DECORATIONS)
                       ? mod->decoration_count : KIRA_SPV_MAX_DECORATIONS;
    spv_sha256_u64(&ctx, (uint64_t)dec_n);
    for (size_t i = 0u; i < dec_n; ++i) {
        const kira_spv_decoration_t *dec = &mod->decorations[i];
        spv_sha256_u32(&ctx, dec->target_id);
        spv_sha256_u32(&ctx, dec->decoration);
        spv_sha256_u32(&ctx, dec->has_literal ? 1u : 0u);
        spv_sha256_u32(&ctx, dec->literal);
    }

    spv_sha256_u32(&ctx, mod->total_decoration_count);
    spv_sha256_u32(&ctx, mod->overflow_decoration_count);
    spv_sha256_u32(&ctx, mod->location_decoration_count);
    spv_sha256_u32(&ctx, mod->binding_decoration_count);
    spv_sha256_u32(&ctx, mod->descriptor_set_decoration_count);
    spv_sha256_u32(&ctx, mod->builtin_decoration_count);
    spv_sha256_u32(&ctx, mod->extension_count);
    spv_sha256_u32(&ctx, mod->spec_constant_count);
    spv_sha256_u32(&ctx, mod->execution_mode_id_count);
    spv_sha256_u32(&ctx, mod->has_memory_model ? 1u : 0u);
    spv_sha256_u32(&ctx, mod->addressing_model);
    spv_sha256_u32(&ctx, mod->memory_model);

    spv_sha256_final(&ctx, out_proof->digest);
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_compute_proof
 *   requires:   mod != NULL && out_proof != NULL.
 *   ensures:    computes canonical SHA-256 module proof via
 *               kira_spv_compute_proof_with_raw with raw_sha256 == NULL.
 *   terminates: always (bounded by capability, entry-point, and decoration counts).
 *   effects:    writes *out_proof.
 */
static kira_spv_status_t kira_spv_compute_proof(const kira_spv_module_t *mod,
                                                kira_spv_proof_t *out_proof) {
    return kira_spv_compute_proof_with_raw(mod, NULL, out_proof);
}

/*
 * Contract: spv_fd_fill_until
 *   requires:   fd >= 0, ring != NULL, ring_cap >= KIRA_SPV_HEADER_BYTES,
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
    if (fd < 0 || ring == NULL || ring_cap < KIRA_SPV_HEADER_BYTES ||
        buf_pos == NULL || buf_len == NULL || out_eof == NULL ||
        *buf_pos > *buf_len || *buf_len > ring_cap) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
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
        size_t rem = ring_cap - *buf_len;
        ssize_t r = read(fd, ring + *buf_len, rem);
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
        if ((size_t)r > rem) {
            return KIRA_SPV_ERR_IO;
        }
        *buf_len += (size_t)r;
    }
    return KIRA_SPV_OK;
}

/*
 * Contract: kira_spv_parse_fd
 *   requires:   fd >= 0, out != NULL.
 *   ensures:    streams SPIR-V binary from fd using a caller-owned 2 MiB
 *               MADV_HUGEPAGE staging arena (or stack-bounded fallback),
 *               validating header and all instructions without loading whole file
 *               into RAM; rejects wc == 0, truncation, unaligned trailing bytes,
 *               malformed/out-of-bound IDs, and total_words * sizeof(uint32_t)
 *               overflow; zeroes *out on any error.
 *   terminates: strictly advancing stream reads until EOF or error.
 *   effects:    reads fd, acquires/releases caller-owned 2 MiB HugePage ring,
 *               writes *out; zero static/BSS state.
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
    uint8_t stack_fallback[4096];
    uint8_t *ring = NULL;
    size_t ring_cap = 0u;
    if (!kira_spv_ring_acquire(&ring_arena, stack_fallback,
                               sizeof(stack_fallback), &ring, &ring_cap)) {
        return KIRA_SPV_ERR_IO;
    }
    size_t buf_pos = 0u;
    size_t buf_len = 0u;
    bool eof = false;

    kira_spv_status_t st = spv_fd_fill_until(
        fd, ring, ring_cap, &buf_pos, &buf_len, KIRA_SPV_HEADER_BYTES, &eof);
    if (st != KIRA_SPV_OK) {
        kira_spv_ring_release(&ring_arena);
        memset(out, 0, sizeof(*out));
        return st;
    }
    if (buf_len < KIRA_SPV_HEADER_BYTES) {
        kira_spv_ring_release(&ring_arena);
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
        kira_spv_ring_release(&ring_arena);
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
        kira_spv_ring_release(&ring_arena);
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

        _Static_assert(0xFFFFu <= (SIZE_MAX / 4u),
                       "SPIR-V max instruction word count * 4 must fit in size_t");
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

        if ((size_t)wc > (SIZE_MAX / sizeof(uint32_t)) - total_words) {
            st = KIRA_SPV_ERR_OVERFLOW;
            break;
        }

        kira_spv_reader_t inst_reader = {
            .words = NULL,
            .bytes = ring + buf_pos,
            .swap  = false,
            .is_be = is_be
        };
        st = kira_spv_process_inst(
            &inst_reader, 0u, (size_t)wc, total_words, (uint16_t)wc, (uint16_t)op,
            &cfg, visitor, user_data, out);
        if (st != KIRA_SPV_OK) {
            break;
        }

        buf_pos += inst_bytes;
        total_words += (size_t)wc;
    }

    if (st == KIRA_SPV_OK && (cfg.in_function || cfg.in_block)) {
        st = KIRA_SPV_ERR_TRUNCATED;
    }
    if (st == KIRA_SPV_OK) {
        st = kira_spv_cfg_check_entry_points(&cfg, out);
    }
    kira_spv_ring_release(&ring_arena);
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
    size_t cap_n = (mod->capability_count <= KIRA_SPV_MAX_CAPABILITIES)
                       ? mod->capability_count : KIRA_SPV_MAX_CAPABILITIES;
    for (size_t i = 0u; i < cap_n; ++i) {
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
    size_t name_len = strnlen(name, KIRA_SPV_ENTRY_NAME_MAX);
    if (name_len >= KIRA_SPV_ENTRY_NAME_MAX) {
        return NULL;
    }
    size_t ep_n = (mod->entry_point_count <= KIRA_SPV_MAX_ENTRY_POINTS)
                      ? mod->entry_point_count : KIRA_SPV_MAX_ENTRY_POINTS;
    for (size_t i = 0u; i < ep_n; ++i) {
        if (strncmp(mod->entry_points[i].name, name, KIRA_SPV_ENTRY_NAME_MAX) == 0) {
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
    size_t dec_n = (mod->decoration_count <= KIRA_SPV_MAX_DECORATIONS)
                       ? mod->decoration_count : KIRA_SPV_MAX_DECORATIONS;
    for (size_t i = 0u; i < dec_n; ++i) {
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
    if (out_word_count) {
        *out_word_count = 0u;
    }
    if (!b || !b->words || b->capacity < KIRA_SPV_HEADER_WORDS ||
        b->length < KIRA_SPV_HEADER_WORDS || b->length > b->capacity) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    if (b->version_major == 0u) {
        return KIRA_SPV_ERR_BAD_VERSION;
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
    size_t cap_n = (mod->capability_count <= KIRA_SPV_MAX_CAPABILITIES)
                       ? mod->capability_count : KIRA_SPV_MAX_CAPABILITIES;
    size_t ep_n  = (mod->entry_point_count <= KIRA_SPV_MAX_ENTRY_POINTS)
                       ? mod->entry_point_count : KIRA_SPV_MAX_ENTRY_POINTS;
    score += (uint32_t)((cap_n * 24u) / KIRA_SPV_MAX_CAPABILITIES);
    score += (uint32_t)((ep_n * 24u) / KIRA_SPV_MAX_ENTRY_POINTS);
    return (score > 127u) ? (int8_t)127 : (int8_t)score;
}

/* ========================= Heap-Backed Pre-Upload 0-Float INT8 Validator ========================= */

typedef struct {
    kira_huge_buf_t keys_buf;
    kira_huge_buf_t used_buf;
    uint32_t       *keys;
    uint8_t        *used;
    size_t          cap;
    size_t          count;
} kira_spv_dyn_id_set_t;

typedef struct {
    kira_huge_buf_t ids_buf;
    uint32_t       *ids;
    size_t          cap;
    size_t          count;
} kira_spv_dyn_id_vec_t;

typedef struct {
    kira_spv_status_t status;
    int8_t            risk_score_i8;
    bool              upload_allowed;
    uint32_t          func_count;
    uint32_t          label_count;
    uint32_t          entry_count;
    uint32_t          branch_count;
    uint32_t          inst_count;
    uint8_t           sha256[32];
} kira_spv_upload_report_t;

_Static_assert(sizeof(kira_spv_dyn_id_set_t) < 65536u, "kira_spv_dyn_id_set_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_spv_dyn_id_vec_t) < 65536u, "kira_spv_dyn_id_vec_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_spv_upload_report_t) < 65536u, "kira_spv_upload_report_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_spv_id_hash_u32
 *   requires:   none.
 *   ensures:    returns deterministic 32-bit mixed hash of id (0-float).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_spv_id_hash_u32(uint32_t id) {
    uint32_t x = id;
    x ^= x >> 16u;
    x *= UINT32_C(0x7FEB352D);
    x ^= x >> 15u;
    x *= UINT32_C(0x846CA68B);
    x ^= x >> 16u;
    return x;
}

/*
 * Contract: kira_spv_dyn_set_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases hugepage/heap arena backing arrays and zeroes *s.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free on s->keys_buf/s->used_buf and zeroes *s.
 */
static void kira_spv_dyn_set_free(kira_spv_dyn_id_set_t *s) {
    if (s == NULL) {
        return;
    }
    kira_huge_free(&s->keys_buf);
    kira_huge_free(&s->used_buf);
    memset(s, 0, sizeof(*s));
}

/*
 * Contract: kira_spv_dyn_set_clear
 *   requires:   s != NULL.
 *   ensures:    marks all slots empty and resets count to 0 while keeping capacity.
 *   terminates: O(s->cap).
 *   effects:    zeroes s->used and resets s->count.
 */
static void kira_spv_dyn_set_clear(kira_spv_dyn_id_set_t *s) {
    if (s->used != NULL && s->cap > 0u) {
        memset(s->used, 0, s->cap);
    }
    s->count = 0u;
}

/*
 * Contract: kira_spv_dyn_set_grow
 *   requires:   s != NULL.
 *   ensures:    doubles s->cap (starting at 64) with checked size_t math, allocates
 *               zero-initialized backing via kira_huge_alloc (auto-promoting >= 2 MiB
 *               to 2 MiB MADV_HUGEPAGE mmap with no 4 MiB cap), and rehashes all
 *               occupied IDs; returns false on overflow or OOM leaving *s unmodified.
 *   terminates: O(s->cap).
 *   effects:    allocates new arena buffers and releases old buffers on success.
 */
static bool kira_spv_dyn_set_grow(kira_spv_dyn_id_set_t *s) {
    size_t new_cap = (s->cap == 0u) ? 64u : s->cap;
    if (s->cap > 0u) {
        if (s->cap > (SIZE_MAX / 2u)) {
            return false;
        }
        new_cap = s->cap * 2u;
    }
    if (new_cap > (SIZE_MAX / sizeof(uint32_t))) {
        return false;
    }
    size_t keys_bytes = new_cap * sizeof(uint32_t);
    size_t used_bytes = new_cap * sizeof(uint8_t);
    kira_huge_buf_t new_keys_buf = { 0 };
    kira_huge_buf_t new_used_buf = { 0 };
    if (!kira_huge_alloc(keys_bytes, true, &new_keys_buf) ||
        !kira_huge_truss_buf_valid(&new_keys_buf, keys_bytes) ||
        !kira_huge_alloc(used_bytes, true, &new_used_buf) ||
        !kira_huge_truss_buf_valid(&new_used_buf, used_bytes)) {
        kira_huge_free(&new_keys_buf);
        kira_huge_free(&new_used_buf);
        return false;
    }
    uint32_t *new_keys = (uint32_t *)new_keys_buf.ptr;
    uint8_t  *new_used = (uint8_t *)new_used_buf.ptr;
    size_t mask = new_cap - 1u;
    if (s->used != NULL && s->keys != NULL) {
        for (size_t i = 0u; i < s->cap; ++i) {
            if (!s->used[i]) {
                continue;
            }
            size_t idx = (size_t)kira_spv_id_hash_u32(s->keys[i]) & mask;
            bool placed = false;
            for (size_t probe = 0u; probe < new_cap; ++probe) {
                if (!new_used[idx]) {
                    new_keys[idx] = s->keys[i];
                    new_used[idx] = 1u;
                    placed = true;
                    break;
                }
                idx = (idx + 1u) & mask;
            }
            if (!placed) {
                kira_huge_free(&new_keys_buf);
                kira_huge_free(&new_used_buf);
                return false;
            }
        }
    }
    kira_huge_free(&s->keys_buf);
    kira_huge_free(&s->used_buf);
    s->keys_buf = new_keys_buf;
    s->used_buf = new_used_buf;
    s->keys = new_keys;
    s->used = new_used;
    s->cap = new_cap;
    return true;
}

/*
 * Contract: kira_spv_dyn_set_contains
 *   requires:   s != NULL.
 *   ensures:    returns true iff id is stored in *s.
 *   terminates: O(1) expected, bounded by s->cap.
 *   effects:    none (read-only).
 */
static bool kira_spv_dyn_set_contains(const kira_spv_dyn_id_set_t *s, uint32_t id) {
    if (s->cap == 0u || s->used == NULL || s->keys == NULL) {
        return false;
    }
    size_t mask = s->cap - 1u;
    size_t idx = (size_t)kira_spv_id_hash_u32(id) & mask;
    for (size_t probe = 0u; probe < s->cap; ++probe) {
        if (!s->used[idx]) {
            return false;
        }
        if (s->keys[idx] == id) {
            return true;
        }
        idx = (idx + 1u) & mask;
    }
    return false;
}

/*
 * Contract: kira_spv_dyn_set_insert
 *   requires:   s != NULL.
 *   ensures:    returns KIRA_SPV_ERR_BAD_ID if reject_dup && id already exists,
 *               KIRA_SPV_ERR_OVERFLOW on OOM/size_t overflow, else KIRA_SPV_OK
 *               with id present in *s.
 *   terminates: O(1) expected amortized.
 *   effects:    may grow heap arrays; inserts id into *s.
 */
static kira_spv_status_t kira_spv_dyn_set_insert(
    kira_spv_dyn_id_set_t *s,
    uint32_t id,
    bool reject_dup) {
    if (s->cap == 0u || s->count >= (s->cap / 2u)) {
        if (!kira_spv_dyn_set_grow(s)) {
            return KIRA_SPV_ERR_OVERFLOW;
        }
    }
    size_t mask = s->cap - 1u;
    size_t idx = (size_t)kira_spv_id_hash_u32(id) & mask;
    for (size_t probe = 0u; probe < s->cap; ++probe) {
        if (!s->used[idx]) {
            s->used[idx] = 1u;
            s->keys[idx] = id;
            s->count += 1u;
            return KIRA_SPV_OK;
        }
        if (s->keys[idx] == id) {
            return reject_dup ? KIRA_SPV_ERR_BAD_ID : KIRA_SPV_OK;
        }
        idx = (idx + 1u) & mask;
    }
    return KIRA_SPV_ERR_OVERFLOW;
}

/*
 * Contract: kira_spv_dyn_vec_push
 *   requires:   v != NULL.
 *   ensures:    appends id to v->ids, doubling capacity on demand with checked
 *               size_t arithmetic via kira_huge_alloc (auto-promoting >= 2 MiB
 *               to 2 MiB MADV_HUGEPAGE mmap with no 4 MiB cap); returns false
 *               on overflow or OOM leaving *v unmodified.
 *   terminates: O(1) amortized.
 *   effects:    may allocate new arena buffer, copy existing IDs, release old
 *               buffer, and increment v->count.
 */
static bool kira_spv_dyn_vec_push(kira_spv_dyn_id_vec_t *v, uint32_t id) {
    if (v->count == v->cap) {
        size_t new_cap = (v->cap == 0u) ? 32u : v->cap;
        if (v->cap > 0u) {
            if (v->cap > (SIZE_MAX / 2u)) {
                return false;
            }
            new_cap = v->cap * 2u;
        }
        if (new_cap > (SIZE_MAX / sizeof(uint32_t))) {
            return false;
        }
        size_t new_bytes = new_cap * sizeof(uint32_t);
        kira_huge_buf_t new_buf = { 0 };
        if (!kira_huge_alloc(new_bytes, false, &new_buf) ||
            !kira_huge_truss_buf_valid(&new_buf, new_bytes)) {
            kira_huge_free(&new_buf);
            return false;
        }
        uint32_t *next = (uint32_t *)new_buf.ptr;
        if (v->count > 0u && v->ids != NULL) {
            memcpy(next, v->ids, v->count * sizeof(uint32_t));
        }
        kira_huge_free(&v->ids_buf);
        v->ids_buf = new_buf;
        v->ids = next;
        v->cap = new_cap;
    }
    v->ids[v->count++] = id;
    return true;
}

/*
 * Contract: kira_spv_dyn_vec_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases hugepage/heap arena buffer and zeroes *v.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free on v->ids_buf and zeroes *v.
 */
static void kira_spv_dyn_vec_free(kira_spv_dyn_id_vec_t *v) {
    if (v == NULL) {
        return;
    }
    kira_huge_free(&v->ids_buf);
    memset(v, 0, sizeof(*v));
}

/*
 * Contract: kira_spv_validate_upload_i8
 *   requires:   out_report != NULL; words points to word_count uint32_t words
 *               when word_count > 0.
 *   ensures:    performs unbounded heap-backed pre-upload SPIR-V validation
 *               (no 128-function / 256-label cap, no 4 MiB cap) using dynamic
 *               open-addressing ID hash sets, enforces OpSwitch literal/target
 *               stride alignment and case-target label validity, computes canonical
 *               SHA-256 over header + all instruction words, and scores risk with
 *               pure 0-float INT8 Q7 arithmetic in [0, 127]. Fails closed with
 *               risk_score_i8 == 127 and upload_allowed == false on any error,
 *               when max_risk_i8 < 0, when risk_score_i8 == 127, or when
 *               risk_score_i8 > max_risk_i8 (allowed domain: [0, 126]).
 *   terminates: O(word_count) expected linear time; guaranteed cleanup on all paths.
 *   effects:    allocates and frees temporary heap sets/vectors; writes *out_report.
 */
static kira_spv_status_t kira_spv_validate_upload_i8(
    const uint32_t *words,
    size_t word_count,
    int8_t max_risk_i8,
    kira_spv_upload_report_t *out_report) {
    if (out_report == NULL) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    memset(out_report, 0, sizeof(*out_report));
    out_report->risk_score_i8 = 127;
    out_report->upload_allowed = false;

    if (words == NULL || word_count < KIRA_SPV_HEADER_WORDS) {
        out_report->status = (words == NULL) ? KIRA_SPV_ERR_INVALID_ARG : KIRA_SPV_ERR_TOO_SMALL;
        return out_report->status;
    }
    if (word_count > (SIZE_MAX / sizeof(uint32_t))) {
        out_report->status = KIRA_SPV_ERR_OVERFLOW;
        return out_report->status;
    }
    if ((((uintptr_t)words) & 3u) != 0u) {
        out_report->status = KIRA_SPV_ERR_UNALIGNED;
        return out_report->status;
    }

    uint32_t m0 = words[0];
    bool swap = false;
    if (m0 == KIRA_SPV_MAGIC_SWAPPED) {
        swap = true;
    } else if (m0 != KIRA_SPV_MAGIC) {
        out_report->status = KIRA_SPV_ERR_BAD_MAGIC;
        return out_report->status;
    }
    kira_spv_reader_t r = { .words = words, .bytes = NULL, .swap = swap, .is_be = false };
    kira_spv_header_t tmp_hdr;
    memset(&tmp_hdr, 0, sizeof(tmp_hdr));
    kira_spv_status_t st = kira_spv_validate_header_raw(&r, swap, &tmp_hdr);
    if (st != KIRA_SPV_OK) {
        out_report->status = st;
        return st;
    }
    const uint32_t bound = tmp_hdr.bound;

    kira_spv_dyn_id_set_t func_ids = { 0 };
    kira_spv_dyn_id_set_t label_ids = { 0 };
    kira_spv_dyn_id_set_t int64_types = { 0 };
    kira_spv_dyn_id_set_t sel64_vals = { 0 };
    kira_spv_dyn_id_vec_t target_ids = { 0 };
    kira_spv_dyn_id_vec_t entry_ids = { 0 };

    spv_sha256_ctx_t sha_ctx;
    spv_sha256_init(&sha_ctx);
    for (size_t hi = 0u; hi < KIRA_SPV_HEADER_WORDS; ++hi) {
        spv_sha256_u32(&sha_ctx, kira_spv_fetch_word(&r, hi));
    }

    kira_spv_section_phase_t phase = KIRA_SPV_PHASE_CAP;
    bool in_function = false;
    bool in_block = false;
    bool has_memory_model = false;
    bool has_float64 = false;
    bool has_int64 = false;
    uint32_t inst_count = 0u;
    uint32_t func_count = 0u;
    uint32_t label_count = 0u;
    uint32_t branch_count = 0u;
    uint32_t ext_count = 0u;
    uint32_t dec_count = 0u;
    uint32_t desc_checked_count = 0u;
    uint32_t desc_fail_count = 0u;

    size_t pos = KIRA_SPV_HEADER_WORDS;
    while (pos < word_count && st == KIRA_SPV_OK) {
        uint32_t iw = kira_spv_fetch_word(&r, pos);
        uint32_t wc = (iw >> 16) & 0xFFFFu;
        uint32_t op = iw & 0xFFFFu;
        if (!kira_spv_cursor_step_valid(pos, word_count, wc)) {
            st = (wc == 0u) ? KIRA_SPV_ERR_BAD_WORD_COUNT : KIRA_SPV_ERR_TRUNCATED;
            break;
        }
        size_t inst_end = pos + (size_t)wc;
        for (size_t wi = pos; wi < inst_end; ++wi) {
            spv_sha256_u32(&sha_ctx, kira_spv_fetch_word(&r, wi));
        }
        kira_spv_sat_inc_u32(&inst_count);

        bool desc_matched = false;
        kira_spv_status_t desc_st = kira_spv_check_op_desc(
            (uint16_t)op, (uint16_t)wc, phase, &desc_matched);
        if (desc_matched) {
            kira_spv_sat_inc_u32(&desc_checked_count);
        }
        if (desc_st != KIRA_SPV_OK) {
            kira_spv_sat_inc_u32(&desc_fail_count);
            st = desc_st;
            break;
        }

        switch (op) {
            case KIRA_SPV_OP_CAPABILITY: {
                if (KIRA_SPV_PHASE_CAP < phase || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_CAP;
                uint32_t cap = kira_spv_fetch_word(&r, pos + 1u);
                if (cap == KIRA_SPV_CAP_FLOAT64) {
                    has_float64 = true;
                } else if (cap == KIRA_SPV_CAP_INT64) {
                    has_int64 = true;
                }
                break;
            }
            case KIRA_SPV_OP_EXTENSION: {
                if (KIRA_SPV_PHASE_EXT < phase || wc < 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_EXT;
                char ext_buf[KIRA_SPV_ENTRY_NAME_MAX];
                size_t next_idx = 0u;
                st = kira_spv_decode_literal_string(
                    &r, pos + 1u, inst_end, ext_buf, sizeof(ext_buf), &next_idx);
                if (st != KIRA_SPV_OK) {
                    break;
                }
                if (next_idx != inst_end || ext_buf[0] == '\0') {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                kira_spv_sat_inc_u32(&ext_count);
                break;
            }
            case KIRA_SPV_OP_MEMORY_MODEL: {
                if (KIRA_SPV_PHASE_MEM < phase || wc != 3u || has_memory_model) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_MEM;
                uint32_t am = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t mm = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_addr_model_valid(am) || !kira_spv_mem_model_valid(mm)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                has_memory_model = true;
                break;
            }
            case KIRA_SPV_OP_ENTRY_POINT: {
                if (KIRA_SPV_PHASE_ENTRY < phase || wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_ENTRY;
                uint32_t em = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t eid = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_exec_model_valid(em) || !kira_spv_id_valid(eid, bound)) {
                    st = !kira_spv_exec_model_valid(em) ? KIRA_SPV_ERR_MALFORMED_INST : KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                char name_buf[KIRA_SPV_ENTRY_NAME_MAX];
                size_t next_idx = 0u;
                st = kira_spv_decode_literal_string(
                    &r, pos + 3u, inst_end, name_buf, sizeof(name_buf), &next_idx);
                if (st != KIRA_SPV_OK) {
                    break;
                }
                if (name_buf[0] == '\0') {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                for (size_t ii = next_idx; ii < inst_end; ++ii) {
                    uint32_t iface_id = kira_spv_fetch_word(&r, ii);
                    if (!kira_spv_id_valid(iface_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                if (!kira_spv_dyn_vec_push(&entry_ids, eid)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                }
                break;
            }
            case KIRA_SPV_OP_DECORATE: {
                if (KIRA_SPV_PHASE_ANNOT < phase || wc < 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_ANNOT;
                uint32_t tid = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t dec = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(tid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if ((dec == KIRA_SPV_DEC_LOCATION ||
                     dec == KIRA_SPV_DEC_BINDING ||
                     dec == KIRA_SPV_DEC_DESCRIPTOR_SET ||
                     dec == KIRA_SPV_DEC_ARRAY_STRIDE ||
                     dec == KIRA_SPV_DEC_BUILTIN) &&
                    wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                if ((dec == KIRA_SPV_DEC_BLOCK ||
                     dec == KIRA_SPV_DEC_BUFFER_BLOCK) &&
                    wc != 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                kira_spv_sat_inc_u32(&dec_count);
                break;
            }
            case KIRA_SPV_OP_TYPE_INT: {
                if (wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t width_bits = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t sign_flag = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if (width_bits == 0u || sign_flag > 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                if (width_bits == 64u) {
                    st = kira_spv_dyn_set_insert(&int64_types, res_id, false);
                }
                break;
            }
            case KIRA_SPV_OP_CONSTANT: {
                if (wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if (kira_spv_dyn_set_contains(&int64_types, res_type)) {
                    st = kira_spv_dyn_set_insert(&sel64_vals, res_id, false);
                }
                break;
            }
            case KIRA_SPV_OP_LOAD: {
                if (wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t ptr_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(ptr_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if (kira_spv_dyn_set_contains(&int64_types, res_type)) {
                    st = kira_spv_dyn_set_insert(&sel64_vals, res_id, false);
                }
                break;
            }
            case KIRA_SPV_OP_FUNCTION: {
                if (in_function || in_block || wc != 5u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t ret_ty = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t fn_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t fn_ty = kira_spv_fetch_word(&r, pos + 4u);
                if (!kira_spv_id_valid(ret_ty, bound) ||
                    !kira_spv_id_valid(fn_id, bound) ||
                    !kira_spv_id_valid(fn_ty, bound) ||
                    ret_ty == fn_id ||
                    fn_id == fn_ty) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                st = kira_spv_dyn_set_insert(&func_ids, fn_id, true);
                if (st != KIRA_SPV_OK) {
                    break;
                }
                kira_spv_dyn_set_clear(&label_ids);
                target_ids.count = 0u;
                in_function = true;
                in_block = false;
                kira_spv_sat_inc_u32(&func_count);
                break;
            }
            case KIRA_SPV_OP_LABEL: {
                if (!in_function || in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                uint32_t lid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(lid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                st = kira_spv_dyn_set_insert(&label_ids, lid, true);
                if (st != KIRA_SPV_OK) {
                    break;
                }
                in_block = true;
                kira_spv_sat_inc_u32(&label_count);
                break;
            }
            case KIRA_SPV_OP_BRANCH: {
                if (!in_function || !in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                uint32_t tid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(tid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, tid)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_BRANCH_CONDITIONAL: {
                if (!in_function || !in_block || (wc != 4u && wc != 6u)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                uint32_t cond = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t t_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t f_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(cond, bound) ||
                    !kira_spv_id_valid(t_id, bound) ||
                    !kira_spv_id_valid(f_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, t_id) ||
                    !kira_spv_dyn_vec_push(&target_ids, f_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_SWITCH: {
                if (!in_function || !in_block || wc < 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                uint32_t sel_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t def_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(sel_id, bound) ||
                    !kira_spv_id_valid(def_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                size_t stride = kira_spv_dyn_set_contains(&sel64_vals, sel_id) ? 3u : 2u;
                if (((wc - 3u) % stride) != 0u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, def_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    break;
                }
                for (size_t idx = pos + 3u; idx < inst_end; idx += stride) {
                    if (stride > (inst_end - idx)) {
                        st = KIRA_SPV_ERR_MALFORMED_INST;
                        break;
                    }
                    uint32_t case_id = kira_spv_fetch_word(&r, idx + (stride - 1u));
                    if (!kira_spv_id_valid(case_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        break;
                    }
                    if (!kira_spv_dyn_vec_push(&target_ids, case_id)) {
                        st = KIRA_SPV_ERR_OVERFLOW;
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_RETURN:
            case KIRA_SPV_OP_KILL:
            case KIRA_SPV_OP_UNREACHABLE:
            case KIRA_SPV_OP_TERMINATE_INVOCATION: {
                if (!in_function || !in_block || wc != 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                in_block = false;
                break;
            }
            case KIRA_SPV_OP_RETURN_VALUE: {
                if (!in_function || !in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                uint32_t vid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(vid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    break;
                }
                in_block = false;
                break;
            }
            case KIRA_SPV_OP_FUNCTION_END: {
                if (!in_function || in_block || wc != 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    break;
                }
                for (size_t ti = 0u; ti < target_ids.count; ++ti) {
                    if (!kira_spv_dyn_set_contains(&label_ids, target_ids.ids[ti])) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        break;
                    }
                }
                in_function = false;
                in_block = false;
                break;
            }
            default:
                break;
        }
        pos = inst_end;
    }

    if (st == KIRA_SPV_OK && (in_function || in_block)) {
        st = KIRA_SPV_ERR_TRUNCATED;
    }
    if (st == KIRA_SPV_OK) {
        for (size_t ei = 0u; ei < entry_ids.count; ++ei) {
            if (!kira_spv_dyn_set_contains(&func_ids, entry_ids.ids[ei])) {
                st = KIRA_SPV_ERR_BAD_ID;
                break;
            }
        }
    }

    if (st == KIRA_SPV_OK && desc_fail_count != 0u) {
        st = KIRA_SPV_ERR_MALFORMED_INST;
    }

    spv_sha256_u32(&sha_ctx, desc_checked_count);
    spv_sha256_u32(&sha_ctx, desc_fail_count);
    spv_sha256_final(&sha_ctx, out_report->sha256);
    out_report->status = st;
    out_report->func_count = func_count;
    out_report->label_count = label_count;
    out_report->entry_count = (entry_ids.count > UINT32_MAX) ? UINT32_MAX : (uint32_t)entry_ids.count;
    out_report->branch_count = branch_count;
    out_report->inst_count = inst_count;

    if (st == KIRA_SPV_OK) {
        uint32_t risk = 0u;
        if (!has_memory_model) {
            risk += 12u;
        }
        if (swap) {
            risk += 8u;
        }
        if (has_float64) {
            risk += 10u;
        }
        if (has_int64) {
            risk += 6u;
        }
        if (ext_count > 0u) {
            risk += (ext_count > 16u) ? 16u : ext_count;
        }
        if (dec_count > 256u) {
            uint32_t extra = (dec_count - 256u) / 32u;
            risk += (extra > 20u) ? 20u : extra;
        }
        out_report->risk_score_i8 = (risk > 127u) ? (int8_t)127 : (int8_t)risk;
        out_report->upload_allowed = (max_risk_i8 >= 0 &&
                                      out_report->risk_score_i8 >= 0 &&
                                      out_report->risk_score_i8 < 127 &&
                                      out_report->risk_score_i8 <= max_risk_i8);
    }

    kira_spv_dyn_set_free(&func_ids);
    kira_spv_dyn_set_free(&label_ids);
    kira_spv_dyn_set_free(&int64_types);
    kira_spv_dyn_set_free(&sel64_vals);
    kira_spv_dyn_vec_free(&target_ids);
    kira_spv_dyn_vec_free(&entry_ids);
    return st;
}

/* ========================= Study 158 Layer-3 CFG Proof Gate ========================= */

#define KIRA_SPV_CFG_KIND_SELECTION 1u
#define KIRA_SPV_CFG_KIND_LOOP      2u

#define KIRA_SPV_CFG_RULE_NONE            0u
#define KIRA_SPV_CFG_RULE_ARG             1u
#define KIRA_SPV_CFG_RULE_HEADER          2u
#define KIRA_SPV_CFG_RULE_CURSOR          3u
#define KIRA_SPV_CFG_RULE_PHASE_ORDER     4u
#define KIRA_SPV_CFG_RULE_ID_BOUNDS       5u
#define KIRA_SPV_CFG_RULE_MERGE_CONTEXT   6u
#define KIRA_SPV_CFG_RULE_MERGE_ADJACENCY 7u
#define KIRA_SPV_CFG_RULE_MERGE_LIFO      8u
#define KIRA_SPV_CFG_RULE_MERGE_UNCLOSED  9u
#define KIRA_SPV_CFG_RULE_PARAM_CONTEXT   10u
#define KIRA_SPV_CFG_RULE_SWITCH_STRIDE   11u
#define KIRA_SPV_CFG_RULE_SWITCH_DUP_LIT  12u
#define KIRA_SPV_CFG_RULE_DANGLING_TARGET 13u
#define KIRA_SPV_CFG_RULE_DANGLING_ENTRY  14u
#define KIRA_SPV_CFG_RULE_OVERFLOW         15u
#define KIRA_SPV_CFG_RULE_SYNTAX           16u
#define KIRA_SPV_CFG_RULE_TRUNCATED        17u
#define KIRA_SPV_CFG_RULE_STORE_READONLY   18u
#define KIRA_SPV_CFG_RULE_ACCESS_OOB       19u
#define KIRA_SPV_CFG_RULE_PHI_PLACEMENT    20u
#define KIRA_SPV_CFG_RULE_CALL_RECURSION   21u
#define KIRA_SPV_CFG_RULE_VAR_ALIGN_STRIDE 22u

/* 16-byte structured CFG construct frame (HugePage-backed, no 4 MiB cap) */
typedef struct {
    uint32_t kind;
    uint32_t header_label;
    uint32_t merge_label;
    uint32_t continue_label;
} kira_spv_cfg_frame_t;

_Static_assert(sizeof(kira_spv_cfg_frame_t) == 16u,
               "kira_spv_cfg_frame_t must be exactly 16 bytes");

/* 12-byte canonical failure witness tuple mixed into SHA-256 verdict trailer */
typedef struct {
    uint32_t word_offset;
    uint32_t opcode;
    uint32_t rule_id;
} kira_spv_fail_witness_t;

_Static_assert(sizeof(kira_spv_fail_witness_t) == 12u,
               "kira_spv_fail_witness_t must be exactly 12 bytes");

typedef struct {
    kira_huge_buf_t        buf;
    kira_spv_cfg_frame_t  *frames;
    size_t                 cap;
    size_t                 count;
} kira_spv_cfg_stack_t;

typedef struct {
    kira_huge_buf_t keys_buf;
    kira_huge_buf_t used_buf;
    uint64_t       *keys;
    uint8_t        *used;
    size_t          cap;
    size_t          count;
} kira_spv_dyn_u64_set_t;

typedef struct {
    kira_spv_status_t       status;
    int8_t                  risk_score_i8;
    bool                    upload_allowed;
    uint32_t                func_count;
    uint32_t                label_count;
    uint32_t                entry_count;
    uint32_t                branch_count;
    uint32_t                inst_count;
    uint32_t                merge_count;
    uint32_t                max_cfg_depth;
    kira_spv_fail_witness_t witness;
    uint8_t                 sha256[32];
} kira_spv_cfg_proof_report_t;

_Static_assert(sizeof(kira_spv_cfg_stack_t) < 65536u,
               "kira_spv_cfg_stack_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_spv_dyn_u64_set_t) < 65536u,
               "kira_spv_dyn_u64_set_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_spv_cfg_proof_report_t) < 65536u,
               "kira_spv_cfg_proof_report_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_spv_set_witness
 *   requires:   w != NULL.
 *   ensures:    records the first failure witness tuple (word_offset, opcode, rule_id).
 *   terminates: O(1).
 *   effects:    mutates *w when w->rule_id == KIRA_SPV_CFG_RULE_NONE.
 */
static inline void kira_spv_set_witness(kira_spv_fail_witness_t *w,
                                        size_t word_offset,
                                        uint32_t opcode,
                                        uint32_t rule_id) {
    if (w->rule_id != KIRA_SPV_CFG_RULE_NONE) {
        return;
    }
    w->word_offset = (word_offset > UINT32_MAX) ? UINT32_MAX : (uint32_t)word_offset;
    w->opcode = opcode;
    w->rule_id = rule_id;
}

/*
 * Contract: kira_spv_cfg_stack_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases HugePage/heap backing buffer and zeroes *s.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free(&s->buf) and zeroes *s.
 */
static void kira_spv_cfg_stack_free(kira_spv_cfg_stack_t *s) {
    if (s == NULL) {
        return;
    }
    kira_huge_free(&s->buf);
    memset(s, 0, sizeof(*s));
}

/*
 * Contract: kira_spv_cfg_stack_push
 *   requires:   s != NULL && frame != NULL.
 *   ensures:    appends *frame to *s, doubling capacity via kira_huge_alloc
 *               (auto-promoting >= 2 MiB to 2 MiB MADV_HUGEPAGE mmap, no 4 MiB cap);
 *               returns false on size_t overflow or OOM leaving *s intact.
 *   terminates: O(1) amortized.
 *   effects:    may allocate new backing buffer, copy frames, and free old buffer.
 */
static bool kira_spv_cfg_stack_push(kira_spv_cfg_stack_t *s,
                                    const kira_spv_cfg_frame_t *frame) {
    if (s->count == s->cap) {
        size_t new_cap = (s->cap == 0u) ? 64u : s->cap;
        if (s->cap > 0u) {
            if (s->cap > (SIZE_MAX / 2u)) {
                return false;
            }
            new_cap = s->cap * 2u;
        }
        if (new_cap > (SIZE_MAX / sizeof(kira_spv_cfg_frame_t))) {
            return false;
        }
        size_t new_bytes = new_cap * sizeof(kira_spv_cfg_frame_t);
        kira_huge_buf_t new_buf = { 0 };
        if (!kira_huge_alloc(new_bytes, false, &new_buf) ||
            !kira_huge_truss_buf_valid(&new_buf, new_bytes)) {
            kira_huge_free(&new_buf);
            return false;
        }
        kira_spv_cfg_frame_t *new_frames = (kira_spv_cfg_frame_t *)new_buf.ptr;
        if (s->count > 0u && s->frames != NULL) {
            memcpy(new_frames, s->frames, s->count * sizeof(kira_spv_cfg_frame_t));
        }
        kira_huge_free(&s->buf);
        s->buf = new_buf;
        s->frames = new_frames;
        s->cap = new_cap;
    }
    s->frames[s->count] = *frame;
    s->count += 1u;
    return true;
}

/*
 * Contract: kira_spv_hash_u64
 *   requires:   none.
 *   ensures:    returns deterministic 64-bit SplitMix64 hash of v (0-float).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint64_t kira_spv_hash_u64(uint64_t v) {
    v ^= v >> 30u;
    v *= UINT64_C(0xBF58476D1CE4E5B9);
    v ^= v >> 27u;
    v *= UINT64_C(0x94D049BB133111EB);
    v ^= v >> 31u;
    return v;
}

/*
 * Contract: kira_spv_dyn_u64_set_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases HugePage/heap arena arrays and zeroes *s.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free on backing buffers and zeroes *s.
 */
static void kira_spv_dyn_u64_set_free(kira_spv_dyn_u64_set_t *s) {
    if (s == NULL) {
        return;
    }
    kira_huge_free(&s->keys_buf);
    kira_huge_free(&s->used_buf);
    memset(s, 0, sizeof(*s));
}

/*
 * Contract: kira_spv_dyn_u64_set_clear
 *   requires:   s != NULL.
 *   ensures:    marks all slots empty and resets count to 0, retaining capacity.
 *   terminates: O(s->cap).
 *   effects:    zeroes s->used and resets s->count.
 */
static void kira_spv_dyn_u64_set_clear(kira_spv_dyn_u64_set_t *s) {
    if (s->used != NULL && s->cap > 0u) {
        memset(s->used, 0, s->cap);
    }
    s->count = 0u;
}

/*
 * Contract: kira_spv_dyn_u64_set_grow
 *   requires:   s != NULL.
 *   ensures:    doubles s->cap (starting at 64) via kira_huge_alloc (auto-promoting
 *               >= 2 MiB to 2 MiB MADV_HUGEPAGE mmap, no 4 MiB cap) and rehashes
 *               all occupied 64-bit keys; returns false on overflow or OOM.
 *   terminates: O(s->cap).
 *   effects:    allocates new arena buffers and releases old buffers on success.
 */
static bool kira_spv_dyn_u64_set_grow(kira_spv_dyn_u64_set_t *s) {
    size_t new_cap = (s->cap == 0u) ? 64u : s->cap;
    if (s->cap > 0u) {
        if (s->cap > (SIZE_MAX / 2u)) {
            return false;
        }
        new_cap = s->cap * 2u;
    }
    if (new_cap > (SIZE_MAX / sizeof(uint64_t))) {
        return false;
    }
    size_t keys_bytes = new_cap * sizeof(uint64_t);
    size_t used_bytes = new_cap * sizeof(uint8_t);
    kira_huge_buf_t new_keys_buf = { 0 };
    kira_huge_buf_t new_used_buf = { 0 };
    if (!kira_huge_alloc(keys_bytes, true, &new_keys_buf) ||
        !kira_huge_truss_buf_valid(&new_keys_buf, keys_bytes) ||
        !kira_huge_alloc(used_bytes, true, &new_used_buf) ||
        !kira_huge_truss_buf_valid(&new_used_buf, used_bytes)) {
        kira_huge_free(&new_keys_buf);
        kira_huge_free(&new_used_buf);
        return false;
    }
    uint64_t *new_keys = (uint64_t *)new_keys_buf.ptr;
    uint8_t  *new_used = (uint8_t *)new_used_buf.ptr;
    size_t mask = new_cap - 1u;
    if (s->used != NULL && s->keys != NULL) {
        for (size_t i = 0u; i < s->cap; ++i) {
            if (!s->used[i]) {
                continue;
            }
            size_t idx = (size_t)(kira_spv_hash_u64(s->keys[i]) & (uint64_t)mask);
            bool placed = false;
            for (size_t probe = 0u; probe < new_cap; ++probe) {
                if (!new_used[idx]) {
                    new_keys[idx] = s->keys[i];
                    new_used[idx] = 1u;
                    placed = true;
                    break;
                }
                idx = (idx + 1u) & mask;
            }
            if (!placed) {
                kira_huge_free(&new_keys_buf);
                kira_huge_free(&new_used_buf);
                return false;
            }
        }
    }
    kira_huge_free(&s->keys_buf);
    kira_huge_free(&s->used_buf);
    s->keys_buf = new_keys_buf;
    s->used_buf = new_used_buf;
    s->keys = new_keys;
    s->used = new_used;
    s->cap = new_cap;
    return true;
}

/*
 * Contract: kira_spv_dyn_u64_set_insert_unique
 *   requires:   s != NULL.
 *   ensures:    inserts key into *s; returns KIRA_SPV_ERR_MALFORMED_INST on duplicate
 *               literal, KIRA_SPV_ERR_OVERFLOW on OOM/overflow, else KIRA_SPV_OK.
 *   terminates: O(1) expected amortized.
 *   effects:    may grow arena buffers; inserts key into *s.
 */
static kira_spv_status_t kira_spv_dyn_u64_set_insert_unique(
    kira_spv_dyn_u64_set_t *s,
    uint64_t key) {
    if (s->cap == 0u || s->count >= (s->cap / 2u)) {
        if (!kira_spv_dyn_u64_set_grow(s)) {
            return KIRA_SPV_ERR_OVERFLOW;
        }
    }
    size_t mask = s->cap - 1u;
    size_t idx = (size_t)(kira_spv_hash_u64(key) & (uint64_t)mask);
    for (size_t probe = 0u; probe < s->cap; ++probe) {
        if (!s->used[idx]) {
            s->used[idx] = 1u;
            s->keys[idx] = key;
            s->count += 1u;
            return KIRA_SPV_OK;
        }
        if (s->keys[idx] == key) {
            return KIRA_SPV_ERR_MALFORMED_INST;
        }
        idx = (idx + 1u) & mask;
    }
    return KIRA_SPV_ERR_OVERFLOW;
}

/* 8-byte key-value record and 12-byte triple record for HugePage-backed type/var/call tracking */
typedef struct {
    uint32_t key;
    uint32_t val;
} kira_spv_u32_pair_t;

typedef struct {
    kira_huge_buf_t      buf;
    kira_spv_u32_pair_t *items;
    size_t               cap;
    size_t               count;
} kira_spv_pair_vec_t;

typedef struct {
    uint32_t a;
    uint32_t b;
    uint32_t c;
} kira_spv_u32_triple_t;

typedef struct {
    kira_huge_buf_t        buf;
    kira_spv_u32_triple_t *items;
    size_t                 cap;
    size_t                 count;
} kira_spv_triple_vec_t;

_Static_assert(sizeof(kira_spv_pair_vec_t) < 65536u,
               "kira_spv_pair_vec_t exceeds 64 KiB stack guard");
_Static_assert(sizeof(kira_spv_triple_vec_t) < 65536u,
               "kira_spv_triple_vec_t exceeds 64 KiB stack guard");

/*
 * Contract: kira_spv_pair_vec_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases backing HugePage/heap buffer and zeroes *v.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free(&v->buf) and zeroes *v.
 */
static void kira_spv_pair_vec_free(kira_spv_pair_vec_t *v) {
    if (v == NULL) {
        return;
    }
    kira_huge_free(&v->buf);
    memset(v, 0, sizeof(*v));
}

/*
 * Contract: kira_spv_pair_vec_push
 *   requires:   v != NULL.
 *   ensures:    appends (key, val) to *v, doubling capacity via kira_huge_alloc
 *               (no 4 MiB cap); returns false on overflow or OOM leaving *v intact.
 *   terminates: O(1) amortized.
 *   effects:    may allocate/copy/free backing buffer; mutates *v.
 */
static bool kira_spv_pair_vec_push(kira_spv_pair_vec_t *v, uint32_t key, uint32_t val) {
    if (v->count == v->cap) {
        size_t new_cap = (v->cap == 0u) ? 64u : v->cap;
        if (v->cap > 0u) {
            if (v->cap > (SIZE_MAX / 2u)) {
                return false;
            }
            new_cap = v->cap * 2u;
        }
        if (new_cap > (SIZE_MAX / sizeof(kira_spv_u32_pair_t))) {
            return false;
        }
        size_t new_bytes = new_cap * sizeof(kira_spv_u32_pair_t);
        kira_huge_buf_t new_buf = { 0 };
        if (!kira_huge_alloc(new_bytes, false, &new_buf) ||
            !kira_huge_truss_buf_valid(&new_buf, new_bytes)) {
            kira_huge_free(&new_buf);
            return false;
        }
        kira_spv_u32_pair_t *new_items = (kira_spv_u32_pair_t *)new_buf.ptr;
        if (v->count > 0u && v->items != NULL) {
            memcpy(new_items, v->items, v->count * sizeof(kira_spv_u32_pair_t));
        }
        kira_huge_free(&v->buf);
        v->buf = new_buf;
        v->items = new_items;
        v->cap = new_cap;
    }
    v->items[v->count].key = key;
    v->items[v->count].val = val;
    v->count += 1u;
    return true;
}

/*
 * Contract: kira_spv_pair_vec_find
 *   requires:   v != NULL && out_val != NULL.
 *   ensures:    returns true and writes *out_val for the latest entry matching key,
 *               or false if key is not present.
 *   terminates: O(v->count).
 *   effects:    writes *out_val when found; pure otherwise.
 */
static bool kira_spv_pair_vec_find(const kira_spv_pair_vec_t *v,
                                   uint32_t key,
                                   uint32_t *out_val) {
    for (size_t i = v->count; i > 0u; --i) {
        if (v->items[i - 1u].key == key) {
            *out_val = v->items[i - 1u].val;
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_spv_triple_vec_free
 *   requires:   none (NULL-safe).
 *   ensures:    releases backing HugePage/heap buffer and zeroes *v.
 *   terminates: O(1).
 *   effects:    calls kira_huge_free(&v->buf) and zeroes *v.
 */
static void kira_spv_triple_vec_free(kira_spv_triple_vec_t *v) {
    if (v == NULL) {
        return;
    }
    kira_huge_free(&v->buf);
    memset(v, 0, sizeof(*v));
}

/*
 * Contract: kira_spv_triple_vec_push
 *   requires:   v != NULL.
 *   ensures:    appends (a, b, c) to *v, doubling capacity via kira_huge_alloc
 *               (no 4 MiB cap); returns false on overflow or OOM leaving *v intact.
 *   terminates: O(1) amortized.
 *   effects:    may allocate/copy/free backing buffer; mutates *v.
 */
static bool kira_spv_triple_vec_push(kira_spv_triple_vec_t *v,
                                     uint32_t a,
                                     uint32_t b,
                                     uint32_t c) {
    if (v->count == v->cap) {
        size_t new_cap = (v->cap == 0u) ? 64u : v->cap;
        if (v->cap > 0u) {
            if (v->cap > (SIZE_MAX / 2u)) {
                return false;
            }
            new_cap = v->cap * 2u;
        }
        if (new_cap > (SIZE_MAX / sizeof(kira_spv_u32_triple_t))) {
            return false;
        }
        size_t new_bytes = new_cap * sizeof(kira_spv_u32_triple_t);
        kira_huge_buf_t new_buf = { 0 };
        if (!kira_huge_alloc(new_bytes, false, &new_buf) ||
            !kira_huge_truss_buf_valid(&new_buf, new_bytes)) {
            kira_huge_free(&new_buf);
            return false;
        }
        kira_spv_u32_triple_t *new_items = (kira_spv_u32_triple_t *)new_buf.ptr;
        if (v->count > 0u && v->items != NULL) {
            memcpy(new_items, v->items, v->count * sizeof(kira_spv_u32_triple_t));
        }
        kira_huge_free(&v->buf);
        v->buf = new_buf;
        v->items = new_items;
        v->cap = new_cap;
    }
    v->items[v->count].a = a;
    v->items[v->count].b = b;
    v->items[v->count].c = c;
    v->count += 1u;
    return true;
}

/*
 * Contract: kira_spv_triple_vec_find
 *   requires:   v != NULL.
 *   ensures:    returns true and populates non-NULL out_b/out_c for the latest
 *               entry with a == key, or false if absent.
 *   terminates: O(v->count).
 *   effects:    writes *out_b and *out_c when non-NULL and found.
 */
static bool kira_spv_triple_vec_find(const kira_spv_triple_vec_t *v,
                                     uint32_t key,
                                     uint32_t *out_b,
                                     uint32_t *out_c) {
    for (size_t i = v->count; i > 0u; --i) {
        if (v->items[i - 1u].a == key) {
            if (out_b != NULL) {
                *out_b = v->items[i - 1u].b;
            }
            if (out_c != NULL) {
                *out_c = v->items[i - 1u].c;
            }
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_spv_call_graph_has_cycle
 *   requires:   edges != NULL.
 *   ensures:    performs an iterative (zero-recursion) 3-color DFS over the
 *               directed call graph edges (key = caller, val = callee) using
 *               HugePage-backed arrays (no 4 MiB cap). Sets *out_has_cycle = true
 *               iff a directed cycle (self or mutual recursion) is detected.
 *               Returns false only on OOM/overflow (fail-closed caller).
 *   terminates: O(|V| * |E|) bounded by edge count; zero C stack recursion.
 *   effects:    allocates and frees temporary HugePage/heap buffers; writes *out_has_cycle.
 */
static bool kira_spv_call_graph_has_cycle(const kira_spv_pair_vec_t *edges,
                                          bool *out_has_cycle) {
    if (out_has_cycle == NULL) {
        return false;
    }
    *out_has_cycle = false;
    if (edges == NULL || edges->count == 0u) {
        return true;
    }

    /* Collect unique node IDs from edges */
    kira_spv_dyn_id_vec_t nodes = { 0 };
    for (size_t i = 0u; i < edges->count; ++i) {
        uint32_t u = edges->items[i].key;
        uint32_t v = edges->items[i].val;
        if (u == v) {
            *out_has_cycle = true;
            kira_spv_dyn_vec_free(&nodes);
            return true;
        }
        bool seen_u = false;
        bool seen_v = false;
        for (size_t j = 0u; j < nodes.count; ++j) {
            if (nodes.ids[j] == u) {
                seen_u = true;
            }
            if (nodes.ids[j] == v) {
                seen_v = true;
            }
        }
        if (!seen_u && !kira_spv_dyn_vec_push(&nodes, u)) {
            kira_spv_dyn_vec_free(&nodes);
            return false;
        }
        if (!seen_v && !kira_spv_dyn_vec_push(&nodes, v)) {
            kira_spv_dyn_vec_free(&nodes);
            return false;
        }
    }

    size_t n = nodes.count;
    if (n == 0u) {
        kira_spv_dyn_vec_free(&nodes);
        return true;
    }

    kira_huge_buf_t color_buf = { 0 };
    kira_huge_buf_t stack_buf = { 0 };
    if (n > (SIZE_MAX / sizeof(size_t))) {
        kira_spv_dyn_vec_free(&nodes);
        return false;
    }
    if (!kira_huge_alloc(n, true, &color_buf) ||
        !kira_huge_truss_buf_valid(&color_buf, n) ||
        !kira_huge_alloc(n * sizeof(size_t), true, &stack_buf) ||
        !kira_huge_truss_buf_valid(&stack_buf, n * sizeof(size_t))) {
        kira_huge_free(&color_buf);
        kira_huge_free(&stack_buf);
        kira_spv_dyn_vec_free(&nodes);
        return false;
    }
    kira_huge_buf_t edge_idx_buf = { 0 };
    if (!kira_huge_alloc(n * sizeof(size_t), true, &edge_idx_buf) ||
        !kira_huge_truss_buf_valid(&edge_idx_buf, n * sizeof(size_t))) {
        kira_huge_free(&edge_idx_buf);
        kira_huge_free(&color_buf);
        kira_huge_free(&stack_buf);
        kira_spv_dyn_vec_free(&nodes);
        return false;
    }

    uint8_t *color = (uint8_t *)color_buf.ptr;       /* 0=white, 1=gray, 2=black */
    size_t  *stack = (size_t *)stack_buf.ptr;
    size_t  *edge_idx = (size_t *)edge_idx_buf.ptr;

    for (size_t start = 0u; start < n && !(*out_has_cycle); ++start) {
        if (color[start] != 0u) {
            continue;
        }
        size_t sp = 0u;
        color[start] = 1u;
        edge_idx[start] = 0u;
        stack[sp++] = start;

        while (sp > 0u && !(*out_has_cycle)) {
            size_t u_idx = stack[sp - 1u];
            uint32_t u_id = nodes.ids[u_idx];
            bool pushed = false;

            while (edge_idx[u_idx] < edges->count) {
                size_t ei = edge_idx[u_idx]++;
                if (edges->items[ei].key != u_id) {
                    continue;
                }
                uint32_t v_id = edges->items[ei].val;
                size_t v_idx = n;
                for (size_t k = 0u; k < n; ++k) {
                    if (nodes.ids[k] == v_id) {
                        v_idx = k;
                        break;
                    }
                }
                if (v_idx >= n) {
                    continue;
                }
                if (color[v_idx] == 1u) {
                    *out_has_cycle = true;
                    break;
                }
                if (color[v_idx] == 0u) {
                    color[v_idx] = 1u;
                    edge_idx[v_idx] = 0u;
                    stack[sp++] = v_idx;
                    pushed = true;
                    break;
                }
            }
            if (!pushed && !(*out_has_cycle)) {
                color[u_idx] = 2u;
                sp -= 1u;
            }
        }
    }

    kira_huge_free(&edge_idx_buf);
    kira_huge_free(&color_buf);
    kira_huge_free(&stack_buf);
    kira_spv_dyn_vec_free(&nodes);
    return true;
}

/*
 * Contract: kira_spv_cfg_proof_gate
 *   requires:   out_report != NULL; words points to word_count uint32_t words
 *               when word_count > 0.
 *   ensures:    enforces structured CFG proof rules using a 16 B/frame
 *               HugePage-backed construct stack (no 4 MiB cap):
 *               strict OpLoopMerge/OpSelectionMerge before-terminator adjacency,
 *               LIFO construct nesting, OpFunctionParameter 64-bit selector width
 *               propagation, HugePage u64 hash-set duplicate-literal rejection in
 *               OpSwitch, rules 18u-22u (STORE_READONLY, ACCESS_OOB, PHI_PLACEMENT,
 *               CALL_RECURSION via iterative 3-color DFS, VAR_ALIGN_STRIDE), and a
 *               12 B failure witness (word_offset, opcode, rule_id) mixed into the
 *               canonical SHA-256 verdict trailer. Fails closed with
 *               risk_score_i8 == 127 and upload_allowed == false on any error,
 *               when max_risk_i8 < 0, when risk_score_i8 == 127, or when
 *               risk_score_i8 > max_risk_i8 (allowed domain: [0, 126]).
 *   terminates: O(word_count + |V|*|E|) with zero C stack recursion; guaranteed cleanup.
 *   effects:    allocates and frees temporary HugePage/heap arenas; writes *out_report.
 */
static kira_spv_status_t kira_spv_cfg_proof_gate(
    const uint32_t *words,
    size_t word_count,
    int8_t max_risk_i8,
    kira_spv_cfg_proof_report_t *out_report) {
    if (out_report == NULL) {
        return KIRA_SPV_ERR_INVALID_ARG;
    }
    memset(out_report, 0, sizeof(*out_report));
    out_report->risk_score_i8 = 127;
    out_report->upload_allowed = false;

    spv_sha256_ctx_t sha_ctx;
    spv_sha256_init(&sha_ctx);

    kira_spv_fail_witness_t witness = { 0u, 0u, KIRA_SPV_CFG_RULE_NONE };
    kira_spv_status_t st = KIRA_SPV_OK;

    if (words == NULL || word_count < KIRA_SPV_HEADER_WORDS) {
        st = (words == NULL) ? KIRA_SPV_ERR_INVALID_ARG : KIRA_SPV_ERR_TOO_SMALL;
        kira_spv_set_witness(&witness, 0u, 0u, KIRA_SPV_CFG_RULE_ARG);
        out_report->status = st;
        out_report->witness = witness;
        spv_sha256_u32(&sha_ctx, witness.word_offset);
        spv_sha256_u32(&sha_ctx, witness.opcode);
        spv_sha256_u32(&sha_ctx, witness.rule_id);
        spv_sha256_final(&sha_ctx, out_report->sha256);
        return st;
    }
    if (word_count > (SIZE_MAX / sizeof(uint32_t))) {
        st = KIRA_SPV_ERR_OVERFLOW;
        kira_spv_set_witness(&witness, 0u, 0u, KIRA_SPV_CFG_RULE_OVERFLOW);
        out_report->status = st;
        out_report->witness = witness;
        spv_sha256_u32(&sha_ctx, witness.word_offset);
        spv_sha256_u32(&sha_ctx, witness.opcode);
        spv_sha256_u32(&sha_ctx, witness.rule_id);
        spv_sha256_final(&sha_ctx, out_report->sha256);
        return st;
    }
    if ((((uintptr_t)words) & 3u) != 0u) {
        st = KIRA_SPV_ERR_UNALIGNED;
        kira_spv_set_witness(&witness, 0u, 0u, KIRA_SPV_CFG_RULE_ARG);
        out_report->status = st;
        out_report->witness = witness;
        spv_sha256_u32(&sha_ctx, witness.word_offset);
        spv_sha256_u32(&sha_ctx, witness.opcode);
        spv_sha256_u32(&sha_ctx, witness.rule_id);
        spv_sha256_final(&sha_ctx, out_report->sha256);
        return st;
    }

    uint32_t m0 = words[0];
    bool swap = false;
    if (m0 == KIRA_SPV_MAGIC_SWAPPED) {
        swap = true;
    } else if (m0 != KIRA_SPV_MAGIC) {
        st = KIRA_SPV_ERR_BAD_MAGIC;
        kira_spv_set_witness(&witness, 0u, 0u, KIRA_SPV_CFG_RULE_HEADER);
        out_report->status = st;
        out_report->witness = witness;
        spv_sha256_u32(&sha_ctx, witness.word_offset);
        spv_sha256_u32(&sha_ctx, witness.opcode);
        spv_sha256_u32(&sha_ctx, witness.rule_id);
        spv_sha256_final(&sha_ctx, out_report->sha256);
        return st;
    }

    kira_spv_reader_t r = { .words = words, .bytes = NULL, .swap = swap, .is_be = false };
    kira_spv_header_t tmp_hdr;
    memset(&tmp_hdr, 0, sizeof(tmp_hdr));
    st = kira_spv_validate_header_raw(&r, swap, &tmp_hdr);
    if (st != KIRA_SPV_OK) {
        kira_spv_set_witness(&witness, 0u, 0u, KIRA_SPV_CFG_RULE_HEADER);
        out_report->status = st;
        out_report->witness = witness;
        spv_sha256_u32(&sha_ctx, witness.word_offset);
        spv_sha256_u32(&sha_ctx, witness.opcode);
        spv_sha256_u32(&sha_ctx, witness.rule_id);
        spv_sha256_final(&sha_ctx, out_report->sha256);
        return st;
    }
    const uint32_t bound = tmp_hdr.bound;

    for (size_t hi = 0u; hi < KIRA_SPV_HEADER_WORDS; ++hi) {
        spv_sha256_u32(&sha_ctx, kira_spv_fetch_word(&r, hi));
    }

    kira_spv_dyn_id_set_t  func_ids = { 0 };
    kira_spv_dyn_id_set_t  label_ids = { 0 };
    kira_spv_dyn_id_set_t  int64_types = { 0 };
    kira_spv_dyn_id_set_t  sel64_vals = { 0 };
    kira_spv_dyn_id_vec_t  target_ids = { 0 };
    kira_spv_dyn_id_vec_t  entry_ids = { 0 };
    kira_spv_cfg_stack_t   cfg_stack = { 0 };
    kira_spv_dyn_u64_set_t switch_lits = { 0 };
    kira_spv_triple_vec_t  ptr_types = { 0 };      /* (ptr_type_id, storage_class, pointee_type_id) */
    kira_spv_triple_vec_t  var_meta = { 0 };       /* (var_or_chain_id, storage_class, pointee_type_id) */
    kira_spv_pair_vec_t    struct_members = { 0 }; /* (struct_type_id, member_count) */
    kira_spv_triple_vec_t  array_types = { 0 };    /* (array_type_id, elem_type_id, len_const_id) */
    kira_spv_pair_vec_t    const_vals = { 0 };     /* (const_id, u32_value) */
    kira_spv_pair_vec_t    call_edges = { 0 };     /* (caller_fn_id, callee_fn_id) */

    kira_spv_section_phase_t phase = KIRA_SPV_PHASE_CAP;
    bool in_function = false;
    bool in_block = false;
    bool block_seen_non_phi = false;
    bool has_memory_model = false;
    bool has_float64 = false;
    bool has_int64 = false;
    bool pending_merge = false;
    uint32_t pending_merge_kind = 0u;
    uint32_t pending_merge_label = 0u;
    uint32_t pending_continue_label = 0u;
    uint32_t current_label = 0u;
    uint32_t current_func_id = 0u;

    uint32_t inst_count = 0u;
    uint32_t func_count = 0u;
    uint32_t label_count = 0u;
    uint32_t branch_count = 0u;
    uint32_t ext_count = 0u;
    uint32_t dec_count = 0u;
    uint32_t merge_count = 0u;
    uint32_t max_cfg_depth = 0u;
    uint32_t desc_checked_count = 0u;
    uint32_t desc_fail_count = 0u;

    size_t pos = KIRA_SPV_HEADER_WORDS;
    while (pos < word_count && st == KIRA_SPV_OK) {
        uint32_t iw = kira_spv_fetch_word(&r, pos);
        uint32_t wc = (iw >> 16) & 0xFFFFu;
        uint32_t op = iw & 0xFFFFu;
        if (!kira_spv_cursor_step_valid(pos, word_count, wc)) {
            st = (wc == 0u) ? KIRA_SPV_ERR_BAD_WORD_COUNT : KIRA_SPV_ERR_TRUNCATED;
            kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_CURSOR);
            break;
        }
        size_t inst_end = pos + (size_t)wc;
        for (size_t wi = pos; wi < inst_end; ++wi) {
            spv_sha256_u32(&sha_ctx, kira_spv_fetch_word(&r, wi));
        }
        kira_spv_sat_inc_u32(&inst_count);

        bool desc_matched = false;
        kira_spv_status_t desc_st = kira_spv_check_op_desc(
            (uint16_t)op, (uint16_t)wc, phase, &desc_matched);
        if (desc_matched) {
            kira_spv_sat_inc_u32(&desc_checked_count);
        }
        if (desc_st != KIRA_SPV_OK) {
            kira_spv_sat_inc_u32(&desc_fail_count);
            st = desc_st;
            kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
            break;
        }

        /* Enforce strict merge-before-terminator adjacency */
        if (pending_merge) {
            bool adj_ok = false;
            if (pending_merge_kind == KIRA_SPV_CFG_KIND_LOOP) {
                adj_ok = (op == KIRA_SPV_OP_BRANCH || op == KIRA_SPV_OP_BRANCH_CONDITIONAL);
            } else if (pending_merge_kind == KIRA_SPV_CFG_KIND_SELECTION) {
                adj_ok = (op == KIRA_SPV_OP_BRANCH_CONDITIONAL || op == KIRA_SPV_OP_SWITCH);
            }
            if (!adj_ok) {
                st = KIRA_SPV_ERR_MALFORMED_INST;
                kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_ADJACENCY);
                break;
            }
            kira_spv_cfg_frame_t frame;
            frame.kind = pending_merge_kind;
            frame.header_label = current_label;
            frame.merge_label = pending_merge_label;
            frame.continue_label = pending_continue_label;
            if (!kira_spv_cfg_stack_push(&cfg_stack, &frame)) {
                st = KIRA_SPV_ERR_OVERFLOW;
                kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                break;
            }
            uint32_t depth_u32 = (cfg_stack.count > UINT32_MAX)
                                     ? UINT32_MAX
                                     : (uint32_t)cfg_stack.count;
            if (depth_u32 > max_cfg_depth) {
                max_cfg_depth = depth_u32;
            }
            pending_merge = false;
            pending_merge_kind = 0u;
            pending_merge_label = 0u;
            pending_continue_label = 0u;
        }

        if (in_block && op != KIRA_SPV_OP_PHI && op != KIRA_SPV_OP_LABEL) {
            block_seen_non_phi = true;
        }

        switch (op) {
            case KIRA_SPV_OP_CAPABILITY: {
                if (KIRA_SPV_PHASE_CAP < phase || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
                    break;
                }
                phase = KIRA_SPV_PHASE_CAP;
                uint32_t cap = kira_spv_fetch_word(&r, pos + 1u);
                if (cap == KIRA_SPV_CAP_FLOAT64) {
                    has_float64 = true;
                } else if (cap == KIRA_SPV_CAP_INT64) {
                    has_int64 = true;
                }
                break;
            }
            case KIRA_SPV_OP_EXTENSION: {
                if (KIRA_SPV_PHASE_EXT < phase || wc < 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
                    break;
                }
                phase = KIRA_SPV_PHASE_EXT;
                char ext_buf[KIRA_SPV_ENTRY_NAME_MAX];
                size_t next_idx = 0u;
                st = kira_spv_decode_literal_string(
                    &r, pos + 1u, inst_end, ext_buf, sizeof(ext_buf), &next_idx);
                if (st != KIRA_SPV_OK) {
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (next_idx != inst_end || ext_buf[0] == '\0') {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                kira_spv_sat_inc_u32(&ext_count);
                break;
            }
            case KIRA_SPV_OP_MEMORY_MODEL: {
                if (KIRA_SPV_PHASE_MEM < phase || wc != 3u || has_memory_model) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
                    break;
                }
                phase = KIRA_SPV_PHASE_MEM;
                uint32_t am = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t mm = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_addr_model_valid(am) || !kira_spv_mem_model_valid(mm)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                has_memory_model = true;
                break;
            }
            case KIRA_SPV_OP_ENTRY_POINT: {
                if (KIRA_SPV_PHASE_ENTRY < phase || wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
                    break;
                }
                phase = KIRA_SPV_PHASE_ENTRY;
                uint32_t em = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t eid = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_exec_model_valid(em) || !kira_spv_id_valid(eid, bound)) {
                    st = !kira_spv_exec_model_valid(em) ? KIRA_SPV_ERR_MALFORMED_INST : KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op,
                        !kira_spv_exec_model_valid(em) ? KIRA_SPV_CFG_RULE_SYNTAX : KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                char name_buf[KIRA_SPV_ENTRY_NAME_MAX];
                size_t next_idx = 0u;
                st = kira_spv_decode_literal_string(
                    &r, pos + 3u, inst_end, name_buf, sizeof(name_buf), &next_idx);
                if (st != KIRA_SPV_OK) {
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (name_buf[0] == '\0') {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                for (size_t ii = next_idx; ii < inst_end; ++ii) {
                    uint32_t iface_id = kira_spv_fetch_word(&r, ii);
                    if (!kira_spv_id_valid(iface_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                if (!kira_spv_dyn_vec_push(&entry_ids, eid)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                }
                break;
            }
            case KIRA_SPV_OP_DECORATE: {
                if (KIRA_SPV_PHASE_ANNOT < phase || wc < 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHASE_ORDER);
                    break;
                }
                phase = KIRA_SPV_PHASE_ANNOT;
                uint32_t tid = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t dec = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(tid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if ((dec == KIRA_SPV_DEC_LOCATION ||
                     dec == KIRA_SPV_DEC_BINDING ||
                     dec == KIRA_SPV_DEC_DESCRIPTOR_SET ||
                     dec == KIRA_SPV_DEC_ARRAY_STRIDE ||
                     dec == KIRA_SPV_DEC_BUILTIN) &&
                    wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if ((dec == KIRA_SPV_DEC_BLOCK ||
                     dec == KIRA_SPV_DEC_BUFFER_BLOCK) &&
                    wc != 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (dec == KIRA_SPV_DEC_ARRAY_STRIDE) {
                    uint32_t stride_val = kira_spv_fetch_word(&r, pos + 3u);
                    if (stride_val == 0u) {
                        st = KIRA_SPV_ERR_MALFORMED_INST;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_VAR_ALIGN_STRIDE);
                        break;
                    }
                }
                kira_spv_sat_inc_u32(&dec_count);
                break;
            }
            case KIRA_SPV_OP_TYPE_INT: {
                if (wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t width_bits = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t sign_flag = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (width_bits == 0u || sign_flag > 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (width_bits == 64u) {
                    st = kira_spv_dyn_set_insert(&int64_types, res_id, false);
                    if (st != KIRA_SPV_OK) {
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    }
                }
                break;
            }
            case KIRA_SPV_OP_TYPE_ARRAY: {
                if (wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t elem_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t len_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(elem_id, bound) ||
                    !kira_spv_id_valid(len_id, bound) ||
                    res_id == elem_id || res_id == len_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_triple_vec_push(&array_types, res_id, elem_id, len_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                }
                break;
            }
            case KIRA_SPV_OP_TYPE_RUNTIME_ARRAY: {
                if (wc != 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t elem_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(elem_id, bound) ||
                    res_id == elem_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                }
                break;
            }
            case KIRA_SPV_OP_TYPE_STRUCT: {
                if (wc < 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(res_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                for (size_t mi = pos + 2u; mi < inst_end; ++mi) {
                    uint32_t mem_ty = kira_spv_fetch_word(&r, mi);
                    if (!kira_spv_id_valid(mem_ty, bound) || mem_ty == res_id) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                if (st == KIRA_SPV_OK) {
                    uint32_t mem_count = (uint32_t)(wc - 2u);
                    if (!kira_spv_pair_vec_push(&struct_members, res_id, mem_count)) {
                        st = KIRA_SPV_ERR_OVERFLOW;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    }
                }
                break;
            }
            case KIRA_SPV_OP_TYPE_POINTER: {
                if (wc != 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t sc = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t pointee_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(pointee_id, bound) ||
                    res_id == pointee_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_storage_class_valid(sc)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (!kira_spv_triple_vec_push(&ptr_types, res_id, sc, pointee_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                }
                break;
            }
            case KIRA_SPV_OP_VARIABLE: {
                if (wc != 4u && wc != 5u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t sc = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_storage_class_valid(sc)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (wc == 5u) {
                    uint32_t init_id = kira_spv_fetch_word(&r, pos + 4u);
                    if (!kira_spv_id_valid(init_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                /* Rule 22: Function vars must be inside a function; interface buffer vars must be module-scope */
                if ((sc == KIRA_SPV_SC_FUNCTION && (!in_function || !in_block)) ||
                    ((sc == KIRA_SPV_SC_STORAGE_BUFFER ||
                      sc == KIRA_SPV_SC_UNIFORM ||
                      sc == KIRA_SPV_SC_PUSH_CONSTANT) && in_function)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_VAR_ALIGN_STRIDE);
                    break;
                }
                uint32_t pointee_id = 0u;
                (void)kira_spv_triple_vec_find(&ptr_types, res_type, NULL, &pointee_id);
                if (!kira_spv_triple_vec_push(&var_meta, res_id, sc, pointee_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                }
                break;
            }
            case KIRA_SPV_OP_CONSTANT:
            case KIRA_SPV_OP_LOAD: {
                if (wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (op == KIRA_SPV_OP_CONSTANT) {
                    uint32_t cval = kira_spv_fetch_word(&r, pos + 3u);
                    if (!kira_spv_pair_vec_push(&const_vals, res_id, cval)) {
                        st = KIRA_SPV_ERR_OVERFLOW;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                        break;
                    }
                } else {
                    uint32_t ptr_id = kira_spv_fetch_word(&r, pos + 3u);
                    if (!kira_spv_id_valid(ptr_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                if (kira_spv_dyn_set_contains(&int64_types, res_type)) {
                    st = kira_spv_dyn_set_insert(&sel64_vals, res_id, false);
                    if (st != KIRA_SPV_OK) {
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    }
                }
                break;
            }
            case KIRA_SPV_OP_STORE: {
                if (!in_function || !in_block || wc < 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t ptr_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t obj_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(ptr_id, bound) || !kira_spv_id_valid(obj_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                uint32_t sc = 0u;
                if (kira_spv_triple_vec_find(&var_meta, ptr_id, &sc, NULL) &&
                    kira_spv_storage_class_readonly(sc)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_STORE_READONLY);
                    break;
                }
                break;
            }
            case KIRA_SPV_OP_ACCESS_CHAIN: {
                if (!in_function || !in_block || wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t base_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(base_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                for (size_t xi = pos + 4u; xi < inst_end; ++xi) {
                    uint32_t idx_id = kira_spv_fetch_word(&r, xi);
                    if (!kira_spv_id_valid(idx_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                uint32_t base_sc = 0u;
                uint32_t base_pointee = 0u;
                if (kira_spv_triple_vec_find(&var_meta, base_id, &base_sc, &base_pointee)) {
                    if (wc >= 5u) {
                        uint32_t idx0_id = kira_spv_fetch_word(&r, pos + 4u);
                        uint32_t idx0_val = 0u;
                        if (kira_spv_pair_vec_find(&const_vals, idx0_id, &idx0_val)) {
                            uint32_t mem_count = 0u;
                            uint32_t arr_len_id = 0u;
                            uint32_t arr_len_val = 0u;
                            if (kira_spv_pair_vec_find(&struct_members, base_pointee, &mem_count) &&
                                idx0_val >= mem_count) {
                                st = KIRA_SPV_ERR_MALFORMED_INST;
                                kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ACCESS_OOB);
                                break;
                            }
                            if (kira_spv_triple_vec_find(&array_types, base_pointee, NULL, &arr_len_id) &&
                                kira_spv_pair_vec_find(&const_vals, arr_len_id, &arr_len_val) &&
                                idx0_val >= arr_len_val) {
                                st = KIRA_SPV_ERR_MALFORMED_INST;
                                kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ACCESS_OOB);
                                break;
                            }
                        }
                    }
                    uint32_t res_pointee = 0u;
                    (void)kira_spv_triple_vec_find(&ptr_types, res_type, NULL, &res_pointee);
                    if (!kira_spv_triple_vec_push(&var_meta, res_id, base_sc, res_pointee)) {
                        st = KIRA_SPV_ERR_OVERFLOW;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    }
                }
                break;
            }
            case KIRA_SPV_OP_PHI: {
                if (!in_function || !in_block || block_seen_non_phi) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PHI_PLACEMENT);
                    break;
                }
                if (wc < 3u || ((wc - 3u) % 2u) != 0u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                for (size_t pi = pos + 3u; pi < inst_end; pi += 2u) {
                    uint32_t val_id = kira_spv_fetch_word(&r, pi);
                    uint32_t pred_id = kira_spv_fetch_word(&r, pi + 1u);
                    if (!kira_spv_id_valid(val_id, bound) || !kira_spv_id_valid(pred_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                break;
            }
            case KIRA_SPV_OP_FUNCTION_CALL: {
                if (!in_function || !in_block || wc < 4u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t callee_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    !kira_spv_id_valid(callee_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                for (size_t ai = pos + 4u; ai < inst_end; ++ai) {
                    uint32_t arg_id = kira_spv_fetch_word(&r, ai);
                    if (!kira_spv_id_valid(arg_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                if (callee_id == current_func_id) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_CALL_RECURSION);
                    break;
                }
                if (!kira_spv_pair_vec_push(&call_edges, current_func_id, callee_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                }
                break;
            }
            case KIRA_SPV_OP_FUNCTION: {
                if (in_function || in_block || wc != 5u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                phase = KIRA_SPV_PHASE_BODY;
                uint32_t ret_ty = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t fn_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t fn_ty = kira_spv_fetch_word(&r, pos + 4u);
                if (!kira_spv_id_valid(ret_ty, bound) ||
                    !kira_spv_id_valid(fn_id, bound) ||
                    !kira_spv_id_valid(fn_ty, bound) ||
                    ret_ty == fn_id ||
                    fn_id == fn_ty) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                st = kira_spv_dyn_set_insert(&func_ids, fn_id, true);
                if (st != KIRA_SPV_OK) {
                    kira_spv_set_witness(&witness, pos, op,
                        (st == KIRA_SPV_ERR_BAD_ID) ? KIRA_SPV_CFG_RULE_ID_BOUNDS : KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                kira_spv_dyn_set_clear(&label_ids);
                target_ids.count = 0u;
                cfg_stack.count = 0u;
                pending_merge = false;
                pending_merge_kind = 0u;
                pending_merge_label = 0u;
                pending_continue_label = 0u;
                current_label = 0u;
                current_func_id = fn_id;
                block_seen_non_phi = false;
                in_function = true;
                in_block = false;
                kira_spv_sat_inc_u32(&func_count);
                break;
            }
            case KIRA_SPV_OP_FUNCTION_PARAMETER: {
                if (!in_function || in_block || wc != 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_PARAM_CONTEXT);
                    break;
                }
                uint32_t res_type = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t res_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(res_type, bound) ||
                    !kira_spv_id_valid(res_id, bound) ||
                    res_type == res_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (kira_spv_dyn_set_contains(&int64_types, res_type)) {
                    st = kira_spv_dyn_set_insert(&sel64_vals, res_id, false);
                    if (st != KIRA_SPV_OK) {
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    }
                }
                break;
            }
            case KIRA_SPV_OP_LABEL: {
                if (!in_function || in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t lid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(lid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                st = kira_spv_dyn_set_insert(&label_ids, lid, true);
                if (st != KIRA_SPV_OK) {
                    kira_spv_set_witness(&witness, pos, op,
                        (st == KIRA_SPV_ERR_BAD_ID) ? KIRA_SPV_CFG_RULE_ID_BOUNDS : KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                /* Enforce LIFO nesting when encountering a construct merge label */
                for (size_t fi = cfg_stack.count; fi > 0u; --fi) {
                    if (cfg_stack.frames[fi - 1u].merge_label == lid) {
                        if (fi != cfg_stack.count) {
                            st = KIRA_SPV_ERR_MALFORMED_INST;
                            kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_LIFO);
                            break;
                        }
                        cfg_stack.count -= 1u;
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                current_label = lid;
                block_seen_non_phi = false;
                in_block = true;
                kira_spv_sat_inc_u32(&label_count);
                break;
            }
            case KIRA_SPV_OP_LOOP_MERGE: {
                if (!in_function || !in_block || wc < 4u || pending_merge) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_CONTEXT);
                    break;
                }
                uint32_t merge_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t continue_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(merge_id, bound) ||
                    !kira_spv_id_valid(continue_id, bound) ||
                    merge_id == continue_id) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, merge_id) ||
                    !kira_spv_dyn_vec_push(&target_ids, continue_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                pending_merge = true;
                pending_merge_kind = KIRA_SPV_CFG_KIND_LOOP;
                pending_merge_label = merge_id;
                pending_continue_label = continue_id;
                kira_spv_sat_inc_u32(&merge_count);
                break;
            }
            case KIRA_SPV_OP_SELECTION_MERGE: {
                if (!in_function || !in_block || wc != 3u || pending_merge) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_CONTEXT);
                    break;
                }
                uint32_t merge_id = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(merge_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, merge_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                pending_merge = true;
                pending_merge_kind = KIRA_SPV_CFG_KIND_SELECTION;
                pending_merge_label = merge_id;
                pending_continue_label = 0u;
                kira_spv_sat_inc_u32(&merge_count);
                break;
            }
            case KIRA_SPV_OP_BRANCH: {
                if (!in_function || !in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t tid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(tid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, tid)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_BRANCH_CONDITIONAL: {
                if (!in_function || !in_block || (wc != 4u && wc != 6u)) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t cond = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t t_id = kira_spv_fetch_word(&r, pos + 2u);
                uint32_t f_id = kira_spv_fetch_word(&r, pos + 3u);
                if (!kira_spv_id_valid(cond, bound) ||
                    !kira_spv_id_valid(t_id, bound) ||
                    !kira_spv_id_valid(f_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, t_id) ||
                    !kira_spv_dyn_vec_push(&target_ids, f_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_SWITCH: {
                if (!in_function || !in_block || wc < 3u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t sel_id = kira_spv_fetch_word(&r, pos + 1u);
                uint32_t def_id = kira_spv_fetch_word(&r, pos + 2u);
                if (!kira_spv_id_valid(sel_id, bound) ||
                    !kira_spv_id_valid(def_id, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                bool is_sel64 = kira_spv_dyn_set_contains(&sel64_vals, sel_id);
                size_t stride = is_sel64 ? 3u : 2u;
                if (((wc - 3u) % stride) != 0u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SWITCH_STRIDE);
                    break;
                }
                if (!kira_spv_dyn_vec_push(&target_ids, def_id)) {
                    st = KIRA_SPV_ERR_OVERFLOW;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                    break;
                }
                kira_spv_dyn_u64_set_clear(&switch_lits);
                for (size_t idx = pos + 3u; idx < inst_end; idx += stride) {
                    if (stride > (inst_end - idx)) {
                        st = KIRA_SPV_ERR_MALFORMED_INST;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SWITCH_STRIDE);
                        break;
                    }
                    uint64_t lit = (uint64_t)kira_spv_fetch_word(&r, idx);
                    if (is_sel64) {
                        lit |= ((uint64_t)kira_spv_fetch_word(&r, idx + 1u)) << 32u;
                    }
                    kira_spv_status_t lst = kira_spv_dyn_u64_set_insert_unique(&switch_lits, lit);
                    if (lst != KIRA_SPV_OK) {
                        st = lst;
                        kira_spv_set_witness(&witness, pos, op,
                            (lst == KIRA_SPV_ERR_OVERFLOW) ? KIRA_SPV_CFG_RULE_OVERFLOW : KIRA_SPV_CFG_RULE_SWITCH_DUP_LIT);
                        break;
                    }
                    uint32_t case_id = kira_spv_fetch_word(&r, idx + (stride - 1u));
                    if (!kira_spv_id_valid(case_id, bound)) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                        break;
                    }
                    if (!kira_spv_dyn_vec_push(&target_ids, case_id)) {
                        st = KIRA_SPV_ERR_OVERFLOW;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_OVERFLOW);
                        break;
                    }
                }
                if (st != KIRA_SPV_OK) {
                    break;
                }
                in_block = false;
                kira_spv_sat_inc_u32(&branch_count);
                break;
            }
            case KIRA_SPV_OP_RETURN:
            case KIRA_SPV_OP_KILL:
            case KIRA_SPV_OP_UNREACHABLE:
            case KIRA_SPV_OP_TERMINATE_INVOCATION: {
                if (!in_function || !in_block || wc != 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                in_block = false;
                break;
            }
            case KIRA_SPV_OP_RETURN_VALUE: {
                if (!in_function || !in_block || wc != 2u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                uint32_t vid = kira_spv_fetch_word(&r, pos + 1u);
                if (!kira_spv_id_valid(vid, bound)) {
                    st = KIRA_SPV_ERR_BAD_ID;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_ID_BOUNDS);
                    break;
                }
                in_block = false;
                break;
            }
            case KIRA_SPV_OP_FUNCTION_END: {
                if (!in_function || in_block || wc != 1u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_SYNTAX);
                    break;
                }
                if (pending_merge) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_ADJACENCY);
                    break;
                }
                if (cfg_stack.count != 0u) {
                    st = KIRA_SPV_ERR_MALFORMED_INST;
                    kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_MERGE_UNCLOSED);
                    break;
                }
                for (size_t ti = 0u; ti < target_ids.count; ++ti) {
                    if (!kira_spv_dyn_set_contains(&label_ids, target_ids.ids[ti])) {
                        st = KIRA_SPV_ERR_BAD_ID;
                        kira_spv_set_witness(&witness, pos, op, KIRA_SPV_CFG_RULE_DANGLING_TARGET);
                        break;
                    }
                }
                current_label = 0u;
                current_func_id = 0u;
                block_seen_non_phi = false;
                in_function = false;
                in_block = false;
                break;
            }
            default:
                break;
        }
        pos = inst_end;
    }

    if (st == KIRA_SPV_OK && (in_function || in_block || pending_merge || cfg_stack.count != 0u)) {
        st = KIRA_SPV_ERR_TRUNCATED;
        kira_spv_set_witness(&witness, pos, 0u,
            pending_merge ? KIRA_SPV_CFG_RULE_MERGE_ADJACENCY :
            (cfg_stack.count != 0u ? KIRA_SPV_CFG_RULE_MERGE_UNCLOSED : KIRA_SPV_CFG_RULE_TRUNCATED));
    }
    if (st == KIRA_SPV_OK) {
        for (size_t ei = 0u; ei < entry_ids.count; ++ei) {
            if (!kira_spv_dyn_set_contains(&func_ids, entry_ids.ids[ei])) {
                st = KIRA_SPV_ERR_BAD_ID;
                kira_spv_set_witness(&witness, word_count, KIRA_SPV_OP_ENTRY_POINT,
                                     KIRA_SPV_CFG_RULE_DANGLING_ENTRY);
                break;
            }
        }
    }
    if (st == KIRA_SPV_OK && call_edges.count > 0u) {
        bool has_cycle = false;
        if (!kira_spv_call_graph_has_cycle(&call_edges, &has_cycle)) {
            st = KIRA_SPV_ERR_OVERFLOW;
            kira_spv_set_witness(&witness, word_count, KIRA_SPV_OP_FUNCTION_CALL,
                                 KIRA_SPV_CFG_RULE_OVERFLOW);
        } else if (has_cycle) {
            st = KIRA_SPV_ERR_MALFORMED_INST;
            kira_spv_set_witness(&witness, word_count, KIRA_SPV_OP_FUNCTION_CALL,
                                 KIRA_SPV_CFG_RULE_CALL_RECURSION);
        }
    }
    if (st == KIRA_SPV_OK && desc_fail_count != 0u) {
        st = KIRA_SPV_ERR_MALFORMED_INST;
        kira_spv_set_witness(&witness, word_count, 0u, KIRA_SPV_CFG_RULE_PHASE_ORDER);
    }

    /* Mix descriptor telemetry and the canonical 12 B failure witness into SHA-256 trailer */
    spv_sha256_u32(&sha_ctx, desc_checked_count);
    spv_sha256_u32(&sha_ctx, desc_fail_count);
    spv_sha256_u32(&sha_ctx, witness.word_offset);
    spv_sha256_u32(&sha_ctx, witness.opcode);
    spv_sha256_u32(&sha_ctx, witness.rule_id);
    spv_sha256_final(&sha_ctx, out_report->sha256);

    out_report->status = st;
    out_report->func_count = func_count;
    out_report->label_count = label_count;
    out_report->entry_count = (entry_ids.count > UINT32_MAX) ? UINT32_MAX : (uint32_t)entry_ids.count;
    out_report->branch_count = branch_count;
    out_report->inst_count = inst_count;
    out_report->merge_count = merge_count;
    out_report->max_cfg_depth = max_cfg_depth;
    out_report->witness = witness;

    if (st == KIRA_SPV_OK) {
        uint32_t risk = 0u;
        if (!has_memory_model) {
            risk += 12u;
        }
        if (swap) {
            risk += 8u;
        }
        if (has_float64) {
            risk += 10u;
        }
        if (has_int64) {
            risk += 6u;
        }
        if (ext_count > 0u) {
            risk += (ext_count > 16u) ? 16u : ext_count;
        }
        if (dec_count > 256u) {
            uint32_t extra = (dec_count - 256u) / 32u;
            risk += (extra > 20u) ? 20u : extra;
        }
        out_report->risk_score_i8 = (risk > 127u) ? (int8_t)127 : (int8_t)risk;
        out_report->upload_allowed = (max_risk_i8 >= 0 &&
                                      out_report->risk_score_i8 >= 0 &&
                                      out_report->risk_score_i8 < 127 &&
                                      out_report->risk_score_i8 <= max_risk_i8);
    }

    kira_spv_dyn_set_free(&func_ids);
    kira_spv_dyn_set_free(&label_ids);
    kira_spv_dyn_set_free(&int64_types);
    kira_spv_dyn_set_free(&sel64_vals);
    kira_spv_dyn_vec_free(&target_ids);
    kira_spv_dyn_vec_free(&entry_ids);
    kira_spv_cfg_stack_free(&cfg_stack);
    kira_spv_dyn_u64_set_free(&switch_lits);
    kira_spv_triple_vec_free(&ptr_types);
    kira_spv_triple_vec_free(&var_meta);
    kira_spv_pair_vec_free(&struct_members);
    kira_spv_triple_vec_free(&array_types);
    kira_spv_pair_vec_free(&const_vals);
    kira_spv_pair_vec_free(&call_edges);
    return st;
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
 * Contract: spv_selftest_parse_fd_bytes
 *   requires:   (data != NULL || len == 0), mod != NULL, out_status != NULL.
 *   ensures:    writes data[0..len) into a pipe and parses the read end via
 *               kira_spv_parse_fd; closes both pipe descriptors before return.
 *   terminates: bounded by finite len <= pipe buffer capacity.
 *   effects:    creates/writes/closes a temporary pipe and mutates *mod, *out_status.
 */
static int spv_selftest_parse_fd_bytes(const uint8_t *data,
                                       size_t len,
                                       kira_spv_module_t *mod,
                                       kira_spv_status_t *out_status) {
    if ((data == NULL && len > 0u) || mod == NULL || out_status == NULL) {
        return -1;
    }
    int fds[2];
    if (pipe(fds) != 0) {
        return -1;
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t wr = write(fds[1], data + off, len - off);
        if (wr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fds[0]);
            close(fds[1]);
            return -1;
        }
        off += (size_t)wr;
    }
    close(fds[1]);
    *out_status = kira_spv_parse_fd(fds[0], NULL, NULL, mod);
    close(fds[0]);
    return 0;
}

/*
 * Contract: kira_shader_spirv_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff struct size, full uint32_t ID bound,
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

    kira_huge_buf_t mod_buf = { 0 };
    if (!kira_huge_alloc(sizeof(kira_spv_module_t), true, &mod_buf) ||
        !kira_huge_truss_buf_valid(&mod_buf, sizeof(kira_spv_module_t))) {
        kira_huge_free(&mod_buf);
        return -1;
    }
    kira_spv_module_t *mod = (kira_spv_module_t *)mod_buf.ptr;

    /* 1. Verify full uint32_t ID bound */
    uint32_t big_bound[5] = {
        KIRA_SPV_MAGIC, 0x00010600u, 0u, 0x80000001u, 0u
    };
    if (kira_spv_parse_words(big_bound, 5u, mod) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -2;
    }
    if (mod->header.bound != 0x80000001u) {
        kira_huge_free(&mod_buf);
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
    /* OpExecutionModeId entry=1 LocalSizeId 3,3,3 */
    ext_mod[n++] = kira_spv_make_inst_word(6u, KIRA_SPV_OP_EXECUTION_MODE_ID);
    ext_mod[n++] = 1u;
    ext_mod[n++] = KIRA_SPV_MODE_LOCAL_SIZE_ID;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 3u;
    /* OpSpecConstant type=2 res=3 val=64 */
    ext_mod[n++] = kira_spv_make_inst_word(4u, KIRA_SPV_OP_SPEC_CONSTANT);
    ext_mod[n++] = 2u;
    ext_mod[n++] = 3u;
    ext_mod[n++] = 64u;

    kira_spv_test_visitor_ctx_t vctx = { 0u, 0u, 0u };
    if (kira_spv_parse_words_ex(ext_mod, n, spv_test_visitor_cb, &vctx, mod) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -4;
    }
    if (!mod->has_memory_model ||
        mod->addressing_model != KIRA_SPV_ADDR_LOGICAL ||
        mod->memory_model != KIRA_SPV_MEM_GLSL450 ||
        mod->extension_count != 1u ||
        mod->spec_constant_count != 1u ||
        mod->execution_mode_id_count != 1u ||
        vctx.visited_extensions != 1u) {
        kira_huge_free(&mod_buf);
        return -5;
    }

    /* Reject invalid OpMemoryModel */
    uint32_t bad_mm[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), 99u, 0u
    };
    if (kira_spv_parse_words(bad_mm, 8u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -6;
    }

    /* Reject duplicate OpMemoryModel, invalid execution model, and non-zero string padding */
    uint32_t dup_mm[11] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450
    };
    if (kira_spv_parse_words(dup_mm, 11u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -15;
    }
    uint32_t bad_em[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT), 99999u, 1u, 0x00000061u
    };
    if (kira_spv_parse_words(bad_em, 9u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -16;
    }
    uint32_t bad_pad[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_STRING), 1u, 0x11000061u /* "a\0\0\x11" */
    };
    if (kira_spv_parse_words(bad_pad, 8u, mod) != KIRA_SPV_ERR_MALFORMED_STRING) {
        kira_huge_free(&mod_buf);
        return -17;
    }

    /* 3. Verify >256 decorations do NOT overflow and stream via kira_spv_parse_fd() */
    const size_t wbuf_words = 4096u; /* 16 KiB: sufficient for 300 decorations (4820 B) */
    kira_huge_buf_t wbuf_arena = { 0 };
    if (!kira_huge_alloc(wbuf_words * sizeof(uint32_t), false, &wbuf_arena) ||
        !kira_huge_truss_buf_valid(&wbuf_arena, wbuf_words * sizeof(uint32_t))) {
        kira_huge_free(&wbuf_arena);
        kira_huge_free(&mod_buf);
        return -7;
    }
    uint32_t *wbuf = (uint32_t *)wbuf_arena.ptr;
    kira_spv_builder_t b;
    if (kira_spv_builder_init(&b, wbuf, wbuf_words, 1u, 5u, 0u) != KIRA_SPV_OK) {
        kira_huge_free(&wbuf_arena);
        kira_huge_free(&mod_buf);
        return -8;
    }
    uint32_t target_id = kira_spv_builder_alloc_id(&b);
    for (uint32_t i = 0u; i < 300u; ++i) {
        if (kira_spv_builder_emit_decorate(
                &b, target_id, KIRA_SPV_DEC_LOCATION, true, i) != KIRA_SPV_OK) {
            kira_huge_free(&wbuf_arena);
            kira_huge_free(&mod_buf);
            return -9;
        }
    }
    size_t wc_total = 0u;
    if (kira_spv_builder_finalize(&b, &wc_total) != KIRA_SPV_OK) {
        kira_huge_free(&wbuf_arena);
        kira_huge_free(&mod_buf);
        return -10;
    }

    int pfd[2];
    if (pipe(pfd) != 0) {
        kira_huge_free(&wbuf_arena);
        kira_huge_free(&mod_buf);
        return -11;
    }
    const uint8_t *pbytes = (const uint8_t *)wbuf;
    size_t pleft = wc_total * sizeof(uint32_t);
    size_t poff = 0u;
    while (pleft > 0u) {
        ssize_t wr = write(pfd[1], pbytes + poff, pleft);
        if (wr <= 0) {
            if (wr < 0 && errno == EINTR) {
                continue;
            }
            close(pfd[0]);
            close(pfd[1]);
            kira_huge_free(&wbuf_arena);
            kira_huge_free(&mod_buf);
            return -12;
        }
        poff += (size_t)wr;
        pleft -= (size_t)wr;
    }
    close(pfd[1]);
    kira_huge_free(&wbuf_arena);

    memset(&vctx, 0, sizeof(vctx));
    kira_spv_status_t fdst = kira_spv_parse_fd(pfd[0], spv_test_visitor_cb, &vctx, mod);
    close(pfd[0]);

    if (fdst != KIRA_SPV_OK ||
        mod->total_decoration_count != 300u ||
        mod->decoration_count != KIRA_SPV_MAX_DECORATIONS ||
        mod->overflow_decoration_count != (300u - KIRA_SPV_MAX_DECORATIONS) ||
        mod->location_decoration_count != 300u ||
        vctx.visited_decorates != 300u) {
        kira_huge_free(&mod_buf);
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
        kira_huge_free(&mod_buf);
        return -14;
    }

    /* 5. Verify CFG traversal validation and unaligned word-pointer rejection */
    uint8_t unaligned_buf[24] = { 0 };
    const uint32_t *unaligned_ptr = (const uint32_t *)(unaligned_buf + 1u);
    if (kira_spv_parse_words(unaligned_ptr, 5u, mod) != KIRA_SPV_ERR_UNALIGNED) {
        kira_huge_free(&mod_buf);
        return -18;
    }

    uint32_t good_cfg[29] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_FUNCTION_PARAMETER), 2u, 5u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_SELECTION_MERGE), 7u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_BRANCH_CONDITIONAL), 8u, 7u, 9u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 9u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(good_cfg, 29u, mod) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -19;
    }

    kira_spv_proof_t proof_a, proof_b;
    if (kira_spv_compute_proof(mod, &proof_a) != KIRA_SPV_OK ||
        proof_a.magic != KIRA_SPV_PROOF_MAGIC ||
        proof_a.version != KIRA_SPV_PROOF_VERSION ||
        proof_a.word_count != 29u ||
        kira_spv_parse_bytes((const uint8_t *)good_cfg, sizeof(good_cfg), mod) != KIRA_SPV_OK ||
        kira_spv_compute_proof(mod, &proof_b) != KIRA_SPV_OK ||
        memcmp(proof_a.digest, proof_b.digest, sizeof(proof_a.digest)) != 0) {
        kira_huge_free(&mod_buf);
        return -23;
    }

    uint32_t unclosed_fn[10] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u
    };
    if (kira_spv_parse_words(unclosed_fn, 10u, mod) != KIRA_SPV_ERR_TRUNCATED) {
        kira_huge_free(&mod_buf);
        return -20;
    }

    uint32_t label_outside_fn[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u
    };
    if (kira_spv_parse_words(label_outside_fn, 7u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -21;
    }

    uint32_t bad_branch_id[14] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 99u
    };
    if (kira_spv_parse_words(bad_branch_id, 14u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -22;
    }

    /* 6. Verify bounded cursor contract, RANGE_INTERSECT interval check, and 0-float cost guard */
    if (!kira_spv_cursor_step_valid(5u, 10u, 5u) ||
        kira_spv_cursor_step_valid(10u, 10u, 1u) ||
        kira_spv_cursor_step_valid(5u, 10u, 0u) ||
        kira_spv_cursor_step_valid(5u, 10u, 6u)) {
        kira_huge_free(&mod_buf);
        return -24;
    }

    const kira_spv_range_t ok_ranges[3] = { { 5u, 8u }, { 8u, 12u }, { 14u, 20u } };
    const kira_spv_range_t overlap_ranges[2] = { { 5u, 9u }, { 8u, 12u } };
    const kira_spv_range_t inverted_ranges[1] = { { 9u, 9u } };
    if (!kira_spv_ranges_non_overlapping(ok_ranges, 3u) ||
        kira_spv_ranges_non_overlapping(overlap_ranges, 2u) ||
        kira_spv_ranges_non_overlapping(inverted_ranges, 1u) ||
        kira_spv_ranges_non_overlapping(NULL, 1u)) {
        kira_huge_free(&mod_buf);
        return -25;
    }

    uint64_t next_cost = 0u;
    if (!kira_spv_inst_cost_guard(10u, 4u, 20u, &next_cost) ||
        next_cost != 15u ||
        kira_spv_inst_cost_guard(18u, 4u, 20u, &next_cost) ||
        kira_spv_inst_cost_guard(UINT64_MAX, 1u, UINT64_MAX, &next_cost)) {
        kira_huge_free(&mod_buf);
        return -26;
    }

    /* 7. Verify saturating telemetry counter and truncated/unaligned/zero-wc rejection */
    uint32_t sat_cnt = UINT32_MAX - 1u;
    kira_spv_sat_inc_u32(&sat_cnt);
    if (sat_cnt != UINT32_MAX) {
        kira_huge_free(&mod_buf);
        return -27;
    }
    kira_spv_sat_inc_u32(&sat_cnt);
    if (sat_cnt != UINT32_MAX) {
        kira_huge_free(&mod_buf);
        return -28;
    }

    uint32_t short_hdr[5] = { KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u };
    if (kira_spv_parse_bytes((const uint8_t *)short_hdr, 19u, mod) != KIRA_SPV_ERR_TOO_SMALL ||
        kira_spv_parse_words(short_hdr, 4u, mod) != KIRA_SPV_ERR_TOO_SMALL) {
        kira_huge_free(&mod_buf);
        return -29;
    }

    uint32_t trunc_inst[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_DECORATE)
    };
    if (kira_spv_parse_words(trunc_inst, 6u, mod) != KIRA_SPV_ERR_TRUNCATED ||
        kira_spv_parse_bytes((const uint8_t *)trunc_inst, 21u, mod) != KIRA_SPV_ERR_UNALIGNED) {
        kira_huge_free(&mod_buf);
        return -30;
    }

    uint32_t zero_wc[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(0u, KIRA_SPV_OP_NOP)
    };
    if (kira_spv_parse_words(zero_wc, 6u, mod) != KIRA_SPV_ERR_BAD_WORD_COUNT) {
        kira_huge_free(&mod_buf);
        return -31;
    }

    /* 8. Deterministic malformed-SPIR-V regression vectors:
     *    zero opcode word count (non-NOP, byte stream), max-uint16 truncated
     *    instruction length, header magic/bound/schema/version mismatch, and
     *    exact-bound ID off-by-one */
    uint32_t zero_wc_op[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(0u, KIRA_SPV_OP_CAPABILITY)
    };
    if (kira_spv_parse_words(zero_wc_op, 6u, mod) != KIRA_SPV_ERR_BAD_WORD_COUNT ||
        kira_spv_parse_bytes((const uint8_t *)zero_wc_op, sizeof(zero_wc_op), mod) != KIRA_SPV_ERR_BAD_WORD_COUNT) {
        kira_huge_free(&mod_buf);
        return -32;
    }

    uint32_t max_wc_trunc[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(0xFFFFu, KIRA_SPV_OP_DECORATE)
    };
    if (kira_spv_parse_words(max_wc_trunc, 6u, mod) != KIRA_SPV_ERR_TRUNCATED ||
        kira_spv_parse_bytes((const uint8_t *)max_wc_trunc, sizeof(max_wc_trunc), mod) != KIRA_SPV_ERR_TRUNCATED) {
        kira_huge_free(&mod_buf);
        return -33;
    }

    uint32_t bad_magic[5] = {
        0xDEADBEEFu, 0x00010500u, 0u, 4u, 0u
    };
    if (kira_spv_parse_words(bad_magic, 5u, mod) != KIRA_SPV_ERR_BAD_MAGIC ||
        kira_spv_parse_bytes((const uint8_t *)bad_magic, sizeof(bad_magic), mod) != KIRA_SPV_ERR_BAD_MAGIC) {
        kira_huge_free(&mod_buf);
        return -34;
    }

    uint32_t zero_bound[5] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 0u, 0u
    };
    if (kira_spv_parse_words(zero_bound, 5u, mod) != KIRA_SPV_ERR_BAD_ID ||
        kira_spv_parse_bytes((const uint8_t *)zero_bound, sizeof(zero_bound), mod) != KIRA_SPV_ERR_BAD_ID ||
        kira_spv_compute_proof(mod, &proof_a) != KIRA_SPV_ERR_INVALID_ARG) {
        kira_huge_free(&mod_buf);
        return -35;
    }

    uint32_t bad_schema[5] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 1u
    };
    uint32_t bad_version[5] = {
        KIRA_SPV_MAGIC, 0x00000500u, 0u, 4u, 0u
    };
    if (kira_spv_parse_words(bad_schema, 5u, mod) != KIRA_SPV_ERR_BAD_SCHEMA ||
        kira_spv_parse_words(bad_version, 5u, mod) != KIRA_SPV_ERR_BAD_VERSION) {
        kira_huge_free(&mod_buf);
        return -36;
    }

    uint32_t id_eq_bound[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_DECORATE), 4u, KIRA_SPV_DEC_LOCATION, 0u
    };
    if (kira_spv_parse_words(id_eq_bound, 9u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -37;
    }

    if (kira_spv_parse_words(big_bound, 5u, mod) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -38;
    }
    mod->header.version_major = 0u;
    if (kira_spv_compute_proof(mod, &proof_a) != KIRA_SPV_ERR_INVALID_ARG) {
        kira_huge_free(&mod_buf);
        return -38;
    }

    /* 9. Study 151 Lane 10 P0 soundness vectors:
     *    - mutated function body changes raw_sha256 & proof digest
     *    - out-of-order OpCapability after OpFunction rejects
     *    - duplicate OpLabel within a function rejects
     *    - duplicate OpFunction ID rejects
     *    - dangling OpBranch target rejects at OpFunctionEnd
     *    - dangling OpEntryPoint.entry_id rejects at EOF */
    uint32_t body_a[14] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    uint32_t body_b[14] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_UNREACHABLE),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    uint8_t raw_a[32] = { 0 }, raw_b[32] = { 0 };
    kira_spv_reader_t ra = { .words = body_a, .bytes = NULL, .swap = false, .is_be = false };
    kira_spv_reader_t rb = { .words = body_b, .bytes = NULL, .swap = false, .is_be = false };
    memset(mod, 0, sizeof(*mod));
    if (kira_spv_parse_stream_impl(&ra, 14u, false, NULL, NULL, raw_a, mod) != KIRA_SPV_OK ||
        kira_spv_compute_proof_with_raw(mod, raw_a, &proof_a) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -39;
    }
    memset(mod, 0, sizeof(*mod));
    if (kira_spv_parse_stream_impl(&rb, 14u, false, NULL, NULL, raw_b, mod) != KIRA_SPV_OK ||
        kira_spv_compute_proof_with_raw(mod, raw_b, &proof_b) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -40;
    }
    if (memcmp(raw_a, raw_b, 32u) == 0 ||
        memcmp(proof_a.raw_sha256, proof_b.raw_sha256, 32u) == 0 ||
        memcmp(proof_a.digest, proof_b.digest, 32u) == 0) {
        kira_huge_free(&mod_buf);
        return -41;
    }

    uint32_t cap_after_fn[13] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END),
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_CAPABILITY), KIRA_SPV_CAP_SHADER
    };
    if (kira_spv_parse_words(cap_after_fn, 13u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -42;
    }

    uint32_t dup_label[17] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(dup_label, 17u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -43;
    }

    uint32_t dup_fn[17] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END),
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(dup_fn, 17u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -44;
    }

    uint32_t dangling_branch[15] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 2u, 3u, 0u, 4u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 12u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(dangling_branch, 15u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -45;
    }

    uint32_t dangling_entry[10] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_ENTRY_POINT),
        KIRA_SPV_EXEC_GLCOMPUTE, 7u, 0x6E69616Du, 0x00000000u /* "main" */
    };
    if (kira_spv_parse_words(dangling_entry, 10u, mod) != KIRA_SPV_ERR_BAD_ID) {
        kira_huge_free(&mod_buf);
        return -46;
    }

    /* 10. Duplicate OpEntryPoint rejection and deterministic malformed fd fuzz replay */
    uint32_t dup_entry[15] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_ENTRY_POINT),
        KIRA_SPV_EXEC_GLCOMPUTE, 7u, 0x6E69616Du, 0x00000000u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_ENTRY_POINT),
        KIRA_SPV_EXEC_GLCOMPUTE, 8u, 0x6E69616Du, 0x00000000u
    };
    if (kira_spv_parse_words(dup_entry, 15u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -47;
    }

    kira_spv_status_t rst = KIRA_SPV_OK;
    if (spv_selftest_parse_fd_bytes((const uint8_t *)short_hdr, 19u, mod, &rst) != 0 ||
        rst != KIRA_SPV_ERR_TOO_SMALL ||
        spv_selftest_parse_fd_bytes((const uint8_t *)trunc_inst, 21u, mod, &rst) != 0 ||
        rst != KIRA_SPV_ERR_UNALIGNED ||
        spv_selftest_parse_fd_bytes((const uint8_t *)zero_wc_op, sizeof(zero_wc_op), mod, &rst) != 0 ||
        rst != KIRA_SPV_ERR_BAD_WORD_COUNT ||
        spv_selftest_parse_fd_bytes((const uint8_t *)max_wc_trunc, sizeof(max_wc_trunc), mod, &rst) != 0 ||
        rst != KIRA_SPV_ERR_TRUNCATED) {
        kira_huge_free(&mod_buf);
        return -48;
    }

    uint32_t fuzz_seed = 0x5056465Au;
    for (uint32_t case_idx = 0u; case_idx < 16u; ++case_idx) {
        uint8_t fuzz_buf[64];
        memcpy(fuzz_buf, body_a, sizeof(body_a));
        size_t flen = sizeof(body_a) - (case_idx % 8u);
        for (size_t bi = 0u; bi < 4u; ++bi) {
            fuzz_seed ^= fuzz_seed << 13;
            fuzz_seed ^= fuzz_seed >> 17;
            fuzz_seed ^= fuzz_seed << 5;
            size_t pos = (size_t)(fuzz_seed % (uint32_t)flen);
            fuzz_buf[pos] ^= (uint8_t)((fuzz_seed >> 8) | 1u);
        }
        if (spv_selftest_parse_fd_bytes(fuzz_buf, flen, mod, &rst) != 0) {
            kira_huge_free(&mod_buf);
            return -49;
        }
        if (rst != KIRA_SPV_OK && mod->word_count != 0u) {
            kira_huge_free(&mod_buf);
            return -50;
        }
    }

    /* 11. 64-bit OpSwitch stride validation: valid odd-case passes (literal_hi skipped),
     *     malformed stride fails closed */
    uint32_t switch64_ok[34] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 1u, 64u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_CONSTANT), 1u, 2u, 1u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 3u, 4u, 0u, 5u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(6u, KIRA_SPV_OP_SWITCH), 2u, 7u, 1u, 0xDEADBEEFu, 8u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(switch64_ok, 34u, mod) != KIRA_SPV_OK) {
        kira_huge_free(&mod_buf);
        return -51;
    }

    uint32_t switch64_bad_stride[33] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 1u, 64u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_CONSTANT), 1u, 2u, 1u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 3u, 4u, 0u, 5u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_SWITCH), 2u, 7u, 1u, 8u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
        kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
    };
    if (kira_spv_parse_words(switch64_bad_stride, 33u, mod) != KIRA_SPV_ERR_MALFORMED_INST) {
        kira_huge_free(&mod_buf);
        return -52;
    }

    /* 12. Heap-backed pre-upload 0-float INT8 validator: >128 functions and >256 labels */
    {
        kira_spv_upload_report_t rep_a, rep_b;
        if (kira_spv_validate_upload_i8(NULL, 0u, 64, &rep_a) != KIRA_SPV_ERR_INVALID_ARG ||
            rep_a.risk_score_i8 != 127 || rep_a.upload_allowed ||
            kira_spv_validate_upload_i8(bad_magic, 5u, 64, &rep_a) != KIRA_SPV_ERR_BAD_MAGIC ||
            rep_a.risk_score_i8 != 127 || rep_a.upload_allowed ||
            kira_spv_validate_upload_i8(dangling_branch, 15u, 64, &rep_a) != KIRA_SPV_ERR_BAD_ID ||
            rep_a.risk_score_i8 != 127 || rep_a.upload_allowed ||
            kira_spv_validate_upload_i8(dup_label, 17u, 64, &rep_a) != KIRA_SPV_ERR_BAD_ID ||
            rep_a.risk_score_i8 != 127 || rep_a.upload_allowed) {
            kira_huge_free(&mod_buf);
            return -53;
        }

        const uint32_t n_funcs = 140u;
        const uint32_t n_labels_per_fn = 2u; /* 280 total labels across 140 functions */
        size_t big_cap = 16u + (size_t)n_funcs * 14u;
        if (big_cap > (SIZE_MAX / sizeof(uint32_t))) {
            kira_huge_free(&mod_buf);
            return -54;
        }
        size_t big_bytes = big_cap * sizeof(uint32_t);
        kira_huge_buf_t big_spv_buf = { 0 };
        if (!kira_huge_alloc_tier(big_bytes, KIRA_HUGE_TIER_2M, true, &big_spv_buf) ||
            !kira_huge_truss_buf_valid(&big_spv_buf, big_bytes)) {
            kira_huge_free(&big_spv_buf);
            kira_huge_free(&mod_buf);
            return -54;
        }
        uint32_t *big_spv = (uint32_t *)big_spv_buf.ptr;
        size_t p = 0u;
        uint32_t next_id = 3u;
        big_spv[p++] = KIRA_SPV_MAGIC;
        big_spv[p++] = 0x00010500u;
        big_spv[p++] = 0u;
        big_spv[p++] = 0u; /* bound filled below */
        big_spv[p++] = 0u;
        big_spv[p++] = kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL);
        big_spv[p++] = KIRA_SPV_ADDR_LOGICAL;
        big_spv[p++] = KIRA_SPV_MEM_GLSL450;

        for (uint32_t fi = 0u; fi < n_funcs; ++fi) {
            uint32_t fn_id = next_id++;
            uint32_t l0 = next_id++;
            uint32_t l1 = next_id++;
            big_spv[p++] = kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION);
            big_spv[p++] = 1u;
            big_spv[p++] = fn_id;
            big_spv[p++] = 0u;
            big_spv[p++] = 2u;
            big_spv[p++] = kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL);
            big_spv[p++] = l0;
            big_spv[p++] = kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH);
            big_spv[p++] = l1;
            big_spv[p++] = kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL);
            big_spv[p++] = l1;
            big_spv[p++] = kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN);
            big_spv[p++] = kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END);
        }
        big_spv[3] = next_id;

        kira_spv_status_t vst_a = kira_spv_validate_upload_i8(big_spv, p, 32, &rep_a);
        kira_spv_status_t vst_b = kira_spv_validate_upload_i8(big_spv, p, 32, &rep_b);
        kira_huge_free(&big_spv_buf);

        if (vst_a != KIRA_SPV_OK || vst_b != KIRA_SPV_OK ||
            !rep_a.upload_allowed || rep_a.risk_score_i8 != 0 ||
            rep_a.func_count != n_funcs ||
            rep_a.label_count != (n_funcs * n_labels_per_fn) ||
            rep_a.branch_count != n_funcs ||
            memcmp(rep_a.sha256, rep_b.sha256, 32u) != 0) {
            kira_huge_free(&mod_buf);
            return -55;
        }

        uint32_t bad_ep_empty[9] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT),
            KIRA_SPV_EXEC_GLCOMPUTE, 3u, 0u
        };
        uint32_t bad_ep_pad[9] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT),
            KIRA_SPV_EXEC_GLCOMPUTE, 3u, 0x11000061u
        };
        uint32_t bad_ep_iface[10] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_ENTRY_POINT),
            KIRA_SPV_EXEC_GLCOMPUTE, 3u, 0x00000061u, 99u
        };
        uint32_t bad_ext_empty[7] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_EXTENSION), 0u
        };
        uint32_t bad_dec_trunc[8] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_DECORATE), 1u, KIRA_SPV_DEC_LOCATION
        };
        uint32_t bad_fn_self[11] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 3u, 3u, 0u, 4u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_validate_upload_i8(body_a, (SIZE_MAX / sizeof(uint32_t)) + 1u, 64, &rep_a) !=
                KIRA_SPV_ERR_OVERFLOW ||
            kira_spv_validate_upload_i8(bad_ep_empty, 9u, 64, &rep_a) != KIRA_SPV_ERR_MALFORMED_INST ||
            kira_spv_validate_upload_i8(bad_ep_pad, 9u, 64, &rep_a) != KIRA_SPV_ERR_MALFORMED_STRING ||
            kira_spv_validate_upload_i8(bad_ep_iface, 10u, 64, &rep_a) != KIRA_SPV_ERR_BAD_ID ||
            kira_spv_validate_upload_i8(bad_ext_empty, 7u, 64, &rep_a) != KIRA_SPV_ERR_MALFORMED_INST ||
            kira_spv_validate_upload_i8(bad_dec_trunc, 8u, 64, &rep_a) != KIRA_SPV_ERR_MALFORMED_INST ||
            kira_spv_validate_upload_i8(bad_fn_self, 11u, 64, &rep_a) != KIRA_SPV_ERR_BAD_ID) {
            kira_huge_free(&mod_buf);
            return -56;
        }
    }

    /* 13. Unified opcode descriptor table: sorted order, lookup, arity/phase fail-closed */
    {
        for (size_t di = 1u; di < KIRA_SPV_OP_DESC_COUNT; ++di) {
            if (k_kira_spv_op_descs[di - 1u].opcode >= k_kira_spv_op_descs[di].opcode) {
                kira_huge_free(&mod_buf);
                return -57;
            }
        }
        bool matched = false;
        if (kira_spv_lookup_op_desc(KIRA_SPV_OP_BRANCH_CONDITIONAL) == NULL ||
            kira_spv_lookup_op_desc(65535u) != NULL ||
            kira_spv_check_op_desc(KIRA_SPV_OP_MEMORY_MODEL, 3u, KIRA_SPV_PHASE_MEM, &matched) !=
                KIRA_SPV_OK || !matched ||
            kira_spv_check_op_desc(KIRA_SPV_OP_NOP, 1u, KIRA_SPV_PHASE_BODY, &matched) !=
                KIRA_SPV_OK || !matched ||
            kira_spv_check_op_desc(65535u, 1u, KIRA_SPV_PHASE_BODY, &matched) !=
                KIRA_SPV_ERR_MALFORMED_INST || matched ||
            kira_spv_check_op_desc(KIRA_SPV_OP_BRANCH_CONDITIONAL, 3u, KIRA_SPV_PHASE_BODY, &matched) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            kira_spv_check_op_desc(KIRA_SPV_OP_BRANCH_CONDITIONAL, 7u, KIRA_SPV_PHASE_BODY, &matched) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            kira_spv_check_op_desc(KIRA_SPV_OP_CAPABILITY, 2u, KIRA_SPV_PHASE_MEM, &matched) !=
                KIRA_SPV_ERR_MALFORMED_INST) {
            kira_huge_free(&mod_buf);
            return -58;
        }
    }

    /* 14. OpFunction res_id == func_type rejection & builder finalize bounds/version guards */
    {
        uint32_t bad_fn_ty[11] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 3u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_parse_words(bad_fn_ty, 11u, mod) != KIRA_SPV_ERR_BAD_ID) {
            kira_huge_free(&mod_buf);
            return -59;
        }

        uint32_t bbuf[8];
        kira_spv_builder_t b;
        if (kira_spv_builder_init(&b, bbuf, 8u, 1u, 5u, 0u) != KIRA_SPV_OK) {
            kira_huge_free(&mod_buf);
            return -60;
        }
        size_t wc_out = 0u;
        b.length = 9u; /* exceeds capacity */
        if (kira_spv_builder_finalize(&b, &wc_out) != KIRA_SPV_ERR_INVALID_ARG) {
            kira_huge_free(&mod_buf);
            return -61;
        }
        b.length = KIRA_SPV_HEADER_WORDS;
        b.version_major = 0u;
        if (kira_spv_builder_finalize(&b, &wc_out) != KIRA_SPV_ERR_BAD_VERSION) {
            kira_huge_free(&mod_buf);
            return -62;
        }
    }

    /* 15. Pre-upload OpSwitch stride alignment and case-target ID validation */
    {
        kira_spv_upload_report_t rep_sw;
        /* 32-bit selector with misaligned wc=6 (3 extra words, not multiple of stride 2) */
        uint32_t bad_sw_stride[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 32u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 3u, 4u, 7u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(6u, KIRA_SPV_OP_SWITCH), 4u, 7u, 1u, 0u, 7u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        /* 32-bit selector with out-of-bounds case target ID (99 >= bound 16) */
        uint32_t bad_sw_oob[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 32u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 3u, 4u, 7u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_SWITCH), 4u, 7u, 1u, 99u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        /* 32-bit selector with dangling valid case target ID (8 undefined) */
        uint32_t bad_sw_dangling[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 32u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 3u, 4u, 7u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_SWITCH), 4u, 7u, 1u, 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        /* Valid 64-bit selector with wc=6 (stride 3: [lo, hi, target]) */
        uint32_t ok_sw_64[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 64u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_CONSTANT), 3u, 4u, 7u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(6u, KIRA_SPV_OP_SWITCH), 4u, 7u, 1u, 0u, 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_validate_upload_i8(
                bad_sw_stride, sizeof(bad_sw_stride) / sizeof(bad_sw_stride[0]), 64, &rep_sw) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            rep_sw.risk_score_i8 != 127 || rep_sw.upload_allowed ||
            kira_spv_validate_upload_i8(
                bad_sw_oob, sizeof(bad_sw_oob) / sizeof(bad_sw_oob[0]), 64, &rep_sw) !=
                KIRA_SPV_ERR_BAD_ID ||
            rep_sw.risk_score_i8 != 127 || rep_sw.upload_allowed ||
            kira_spv_validate_upload_i8(
                bad_sw_dangling, sizeof(bad_sw_dangling) / sizeof(bad_sw_dangling[0]), 64, &rep_sw) !=
                KIRA_SPV_ERR_BAD_ID ||
            rep_sw.risk_score_i8 != 127 || rep_sw.upload_allowed ||
            kira_spv_validate_upload_i8(
                ok_sw_64, sizeof(ok_sw_64) / sizeof(ok_sw_64[0]), 64, &rep_sw) !=
                KIRA_SPV_OK ||
            !rep_sw.upload_allowed) {
            kira_huge_free(&mod_buf);
            return -63;
        }
    }

    /* 16. Study 158 Layer-3 CFG proof gate:
     *     - valid nested OpLoopMerge + OpSelectionMerge (LIFO)
     *     - merge adjacency violation (OpSelectionMerge followed by OpNop)
     *     - LIFO violation (outer merge label closed before inner)
     *     - OpFunctionParameter 64-bit width propagation into OpSwitch stride 3
     *     - OpSwitch duplicate 32-bit and 64-bit literal rejection + 12 B witness */
    {
        kira_spv_cfg_proof_report_t cfg_rep;

        uint32_t ok_nested_cfg[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 20u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 4u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_LOOP_MERGE), 8u, 7u, 0u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 5u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 5u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_SELECTION_MERGE), 6u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_BRANCH_CONDITIONAL), 9u, 6u, 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 7u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(
                ok_nested_cfg, sizeof(ok_nested_cfg) / sizeof(ok_nested_cfg[0]), 64, &cfg_rep) !=
                KIRA_SPV_OK ||
            !cfg_rep.upload_allowed ||
            cfg_rep.merge_count != 2u ||
            cfg_rep.max_cfg_depth != 2u ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_NONE) {
            kira_huge_free(&mod_buf);
            return -64;
        }

        uint32_t bad_merge_adj[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 4u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_SELECTION_MERGE), 5u, 0u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_NOP),
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_BRANCH_CONDITIONAL), 6u, 5u, 5u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 5u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(
                bad_merge_adj, sizeof(bad_merge_adj) / sizeof(bad_merge_adj[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.upload_allowed ||
            cfg_rep.risk_score_i8 != 127 ||
            cfg_rep.witness.opcode != KIRA_SPV_OP_NOP ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_MERGE_ADJACENCY) {
            kira_huge_free(&mod_buf);
            return -65;
        }

        uint32_t bad_merge_lifo[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 20u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 4u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_LOOP_MERGE), 8u, 7u, 0u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 5u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 5u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_SELECTION_MERGE), 6u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_BRANCH_CONDITIONAL), 9u, 8u, 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_BRANCH), 7u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(
                bad_merge_lifo, sizeof(bad_merge_lifo) / sizeof(bad_merge_lifo[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.upload_allowed ||
            cfg_rep.witness.opcode != KIRA_SPV_OP_LABEL ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_MERGE_LIFO) {
            kira_huge_free(&mod_buf);
            return -66;
        }

        uint32_t ok_param64_sw[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 64u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_FUNCTION_PARAMETER), 3u, 4u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(9u, KIRA_SPV_OP_SWITCH), 4u, 7u, 1u, 0u, 8u, 1u, 1u, 9u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 9u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(
                ok_param64_sw, sizeof(ok_param64_sw) / sizeof(ok_param64_sw[0]), 64, &cfg_rep) !=
                KIRA_SPV_OK ||
            !cfg_rep.upload_allowed) {
            kira_huge_free(&mod_buf);
            return -67;
        }

        uint32_t bad_sw_dup32[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 32u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 3u, 4u, 7u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(7u, KIRA_SPV_OP_SWITCH), 4u, 7u, 42u, 7u, 42u, 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        uint32_t bad_sw_dup64[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 3u, 64u, 0u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 2u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_FUNCTION_PARAMETER), 3u, 4u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 6u,
            kira_spv_make_inst_word(9u, KIRA_SPV_OP_SWITCH), 4u, 7u, 5u, 9u, 8u, 5u, 9u, 9u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 8u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 9u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(
                bad_sw_dup32, sizeof(bad_sw_dup32) / sizeof(bad_sw_dup32[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.upload_allowed ||
            cfg_rep.witness.opcode != KIRA_SPV_OP_SWITCH ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_SWITCH_DUP_LIT ||
            kira_spv_cfg_proof_gate(
                bad_sw_dup64, sizeof(bad_sw_dup64) / sizeof(bad_sw_dup64[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.upload_allowed ||
            cfg_rep.witness.opcode != KIRA_SPV_OP_SWITCH ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_SWITCH_DUP_LIT) {
            kira_huge_free(&mod_buf);
            return -68;
        }
    }

    /* Layer-3 type/storage/access/phi/call-graph rules 18u-22u */
    {
        kira_spv_cfg_proof_report_t cfg_rep;

        /* Rule 18u: OpStore into Uniform (read-only) variable must fail closed */
        uint32_t bad_store_ro[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 1u, 32u, 0u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_POINTER), 2u, KIRA_SPV_SC_UNIFORM, 1u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_VARIABLE), 2u, 3u, KIRA_SPV_SC_UNIFORM,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 1u, 4u, 7u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 5u, 0u, 6u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_STORE), 3u, 4u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(bad_store_ro, sizeof(bad_store_ro) / sizeof(bad_store_ro[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_STORE_READONLY) {
            kira_huge_free(&mod_buf);
            return -69;
        }

        /* Rule 19u: OpAccessChain constant index >= struct member count must fail closed */
        uint32_t bad_access_oob[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_INT), 1u, 32u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_TYPE_STRUCT), 2u, 1u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_POINTER), 3u, KIRA_SPV_SC_STORAGE_BUFFER, 2u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_TYPE_POINTER), 4u, KIRA_SPV_SC_STORAGE_BUFFER, 1u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_VARIABLE), 3u, 5u, KIRA_SPV_SC_STORAGE_BUFFER,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_CONSTANT), 1u, 6u, 1u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 7u, 0u, 8u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 9u,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_ACCESS_CHAIN), 4u, 10u, 5u, 6u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(bad_access_oob, sizeof(bad_access_oob) / sizeof(bad_access_oob[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_ACCESS_OOB) {
            kira_huge_free(&mod_buf);
            return -70;
        }

        /* Rule 20u: OpPhi after OpNop inside a block must fail closed */
        uint32_t bad_phi[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 4u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_NOP),
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_PHI), 1u, 5u, 6u, 4u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(bad_phi, sizeof(bad_phi) / sizeof(bad_phi[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_PHI_PLACEMENT) {
            kira_huge_free(&mod_buf);
            return -71;
        }

        /* Rule 21u: Mutual recursion A -> B -> A must fail closed */
        uint32_t bad_rec[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 3u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 4u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_FUNCTION_CALL), 1u, 5u, 6u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END),
            kira_spv_make_inst_word(5u, KIRA_SPV_OP_FUNCTION), 1u, 6u, 0u, 2u,
            kira_spv_make_inst_word(2u, KIRA_SPV_OP_LABEL), 7u,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_FUNCTION_CALL), 1u, 8u, 3u,
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_RETURN),
            kira_spv_make_inst_word(1u, KIRA_SPV_OP_FUNCTION_END)
        };
        if (kira_spv_cfg_proof_gate(bad_rec, sizeof(bad_rec) / sizeof(bad_rec[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_CALL_RECURSION) {
            kira_huge_free(&mod_buf);
            return -72;
        }

        /* Rule 22u: Zero ArrayStride decoration must fail closed */
        uint32_t bad_stride[] = {
            KIRA_SPV_MAGIC, 0x00010500u, 0u, 16u, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_MEMORY_MODEL), KIRA_SPV_ADDR_LOGICAL, KIRA_SPV_MEM_GLSL450,
            kira_spv_make_inst_word(4u, KIRA_SPV_OP_DECORATE), 3u, KIRA_SPV_DEC_ARRAY_STRIDE, 0u,
            kira_spv_make_inst_word(3u, KIRA_SPV_OP_TYPE_RUNTIME_ARRAY), 3u, 1u
        };
        if (kira_spv_cfg_proof_gate(bad_stride, sizeof(bad_stride) / sizeof(bad_stride[0]), 64, &cfg_rep) !=
                KIRA_SPV_ERR_MALFORMED_INST ||
            cfg_rep.witness.rule_id != KIRA_SPV_CFG_RULE_VAR_ALIGN_STRIDE) {
            kira_huge_free(&mod_buf);
            return -73;
        }
    }

    kira_huge_free(&mod_buf);
    return 0;
}
