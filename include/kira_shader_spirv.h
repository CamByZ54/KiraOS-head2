/*
 * KiraOS - Khronos SPIR-V Binary Shader Module Inspector & Synthetic Builder
 *
 * Production-grade C11 subsystem for Vulkan gaming in KiraOS:
 *   - Real Khronos SPIR-V binary word-stream, byte-stream, and 2 MiB HugePage
 *     file-descriptor streaming parser (magic 0x07230203, endian-aware decoding,
 *     version (major<<16)|(minor<<8), generator ID, full uint32_t bound, schema == 0)
 *   - Strict instruction-stream walker ((word_count << 16) | opcode) with
 *     overflow-safe bounds validation (rejects word_count == 0, truncated
 *     instructions, unterminated UTF-8 strings, out-of-bound IDs)
 *   - Validates OpExtension (10), OpMemoryModel (14), OpEntryPoint (15),
 *     OpExecutionMode (16), OpExecutionModeId (331), OpCapability (17),
 *     OpSpecConstant{True,False,,Composite} (48..51), and OpDecorate (71)
 *   - Visitor callback (kira_spv_visitor_fn) + summary counters eliminating
 *     decorations[256] overflow failures
 *   - Synthetic SPIR-V module builder for compute/fragment/vertex shader pipelines
 */

#ifndef KIRA_SHADER_SPIRV_H
#define KIRA_SHADER_SPIRV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Khronos SPIR-V header constants */
#define KIRA_SPV_MAGIC               0x07230203u
#define KIRA_SPV_MAGIC_SWAPPED       0x03022307u
#define KIRA_SPV_HEADER_WORDS        5u
#define KIRA_SPV_HEADER_BYTES        20u

/* Khronos SPIR-V opcodes */
#define KIRA_SPV_OP_NOP                     0u
#define KIRA_SPV_OP_STRING                  7u
#define KIRA_SPV_OP_EXTENSION               10u
#define KIRA_SPV_OP_MEMORY_MODEL            14u
#define KIRA_SPV_OP_ENTRY_POINT             15u
#define KIRA_SPV_OP_EXECUTION_MODE          16u
#define KIRA_SPV_OP_CAPABILITY              17u
#define KIRA_SPV_OP_SPEC_CONSTANT_TRUE      48u
#define KIRA_SPV_OP_SPEC_CONSTANT_FALSE     49u
#define KIRA_SPV_OP_SPEC_CONSTANT           50u
#define KIRA_SPV_OP_SPEC_CONSTANT_COMPOSITE 51u
#define KIRA_SPV_OP_DECORATE                71u
#define KIRA_SPV_OP_EXECUTION_MODE_ID       331u

/* Khronos SPIR-V Addressing Models (OpMemoryModel operand 0) */
#define KIRA_SPV_ADDR_LOGICAL               0u
#define KIRA_SPV_ADDR_PHYSICAL32            1u
#define KIRA_SPV_ADDR_PHYSICAL64            2u
#define KIRA_SPV_ADDR_PHYSICAL_STORAGE_64   5348u

/* Khronos SPIR-V Memory Models (OpMemoryModel operand 1) */
#define KIRA_SPV_MEM_SIMPLE                 0u
#define KIRA_SPV_MEM_GLSL450                1u
#define KIRA_SPV_MEM_OPENCL                 2u
#define KIRA_SPV_MEM_VULKAN                 3u

/* Khronos SPIR-V Capabilities (OpCapability operand) */
#define KIRA_SPV_CAP_MATRIX          0u
#define KIRA_SPV_CAP_SHADER          1u
#define KIRA_SPV_CAP_GEOMETRY        2u
#define KIRA_SPV_CAP_TESSELLATION    3u
#define KIRA_SPV_CAP_ADDRESSES       4u
#define KIRA_SPV_CAP_LINKAGE         5u
#define KIRA_SPV_CAP_KERNEL          6u
#define KIRA_SPV_CAP_FLOAT64         10u
#define KIRA_SPV_CAP_INT64           11u
#define KIRA_SPV_CAP_INT16           22u
#define KIRA_SPV_CAP_VULKAN_MEM_MOD  5345u

/* Capability bitmask flags for fast inspection */
#define KIRA_SPV_CAP_BIT_MATRIX       (1u << 0)
#define KIRA_SPV_CAP_BIT_SHADER       (1u << 1)
#define KIRA_SPV_CAP_BIT_GEOMETRY     (1u << 2)
#define KIRA_SPV_CAP_BIT_TESSELLATION (1u << 3)
#define KIRA_SPV_CAP_BIT_FLOAT64      (1u << 4)
#define KIRA_SPV_CAP_BIT_INT64        (1u << 5)

/* Khronos SPIR-V Execution Models (OpEntryPoint operand 0) */
#define KIRA_SPV_EXEC_VERTEX                  0u
#define KIRA_SPV_EXEC_TESSELLATION_CONTROL    1u
#define KIRA_SPV_EXEC_TESSELLATION_EVALUATION 2u
#define KIRA_SPV_EXEC_GEOMETRY                3u
#define KIRA_SPV_EXEC_FRAGMENT                4u
#define KIRA_SPV_EXEC_GLCOMPUTE               5u
#define KIRA_SPV_EXEC_KERNEL                  6u

/* Khronos SPIR-V Execution Modes (OpExecutionMode operand 1) */
#define KIRA_SPV_MODE_ORIGIN_UPPER_LEFT       7u
#define KIRA_SPV_MODE_LOCAL_SIZE              17u
#define KIRA_SPV_MODE_LOCAL_SIZE_ID           38u

/* Khronos SPIR-V Decorations (OpDecorate operand 1) */
#define KIRA_SPV_DEC_BLOCK                    2u
#define KIRA_SPV_DEC_BUFFER_BLOCK             3u
#define KIRA_SPV_DEC_ARRAY_STRIDE             6u
#define KIRA_SPV_DEC_BUILTIN                  11u
#define KIRA_SPV_DEC_LOCATION                 30u
#define KIRA_SPV_DEC_BINDING                  33u
#define KIRA_SPV_DEC_DESCRIPTOR_SET           34u

/* Inline cache capacities & full uint32_t SPIR-V ID bound (no 4 MiB cap) */
#define KIRA_SPV_MAX_CAPABILITIES     64u
#define KIRA_SPV_MAX_ENTRY_POINTS     16u
#define KIRA_SPV_MAX_DECORATIONS      256u
#define KIRA_SPV_ENTRY_NAME_MAX       128u
#define KIRA_SPV_MAX_INTERFACES       32u
#define KIRA_SPV_MAX_BOUND            UINT32_MAX

/* Status / error codes */
typedef enum {
    KIRA_SPV_OK = 0,
    KIRA_SPV_ERR_INVALID_ARG = -1,
    KIRA_SPV_ERR_TOO_SMALL = -2,
    KIRA_SPV_ERR_UNALIGNED = -3,
    KIRA_SPV_ERR_BAD_MAGIC = -4,
    KIRA_SPV_ERR_BAD_VERSION = -5,
    KIRA_SPV_ERR_BAD_SCHEMA = -6,
    KIRA_SPV_ERR_BAD_WORD_COUNT = -7,
    KIRA_SPV_ERR_TRUNCATED = -8,
    KIRA_SPV_ERR_MALFORMED_INST = -9,
    KIRA_SPV_ERR_MALFORMED_STRING = -10,
    KIRA_SPV_ERR_BAD_ID = -11,
    KIRA_SPV_ERR_OVERFLOW = -12,
    KIRA_SPV_ERR_IO = -13
} kira_spv_status_t;

/* Parsed SPIR-V header */
typedef struct {
    uint32_t magic;
    uint32_t version_raw;
    uint8_t  version_major;
    uint8_t  version_minor;
    uint32_t generator_id;
    uint16_t generator_tool;
    uint16_t generator_version;
    uint32_t bound;
    uint32_t schema;
    bool     byte_swapped;
} kira_spv_header_t;

/* Parsed OpEntryPoint record */
typedef struct {
    uint32_t execution_model;
    uint32_t entry_id;
    char     name[KIRA_SPV_ENTRY_NAME_MAX];
    uint32_t interfaces[KIRA_SPV_MAX_INTERFACES];
    size_t   interface_count;
    bool     has_local_size;
    uint32_t local_size[3];
} kira_spv_entry_point_t;

/* Parsed OpDecorate record (inline cache up to KIRA_SPV_MAX_DECORATIONS) */
typedef struct {
    uint32_t target_id;
    uint32_t decoration;
    bool     has_literal;
    uint32_t literal;
} kira_spv_decoration_t;

/* Streaming instruction visitor event */
typedef struct {
    uint16_t    opcode;
    uint16_t    word_count;
    size_t      word_offset;
    uint32_t    arg0;
    uint32_t    arg1;
    uint32_t    arg2;
    const char *literal_str;
} kira_spv_visit_info_t;

typedef kira_spv_status_t (*kira_spv_visitor_fn)(const kira_spv_visit_info_t *info,
                                                 void *user_data);

/* Complete parsed SPIR-V module inspection result (~9 KiB struct) */
typedef struct {
    kira_spv_header_t      header;
    size_t                 word_count;
    size_t                 instruction_count;

    uint32_t               capability_mask;
    uint32_t               capabilities[KIRA_SPV_MAX_CAPABILITIES];
    size_t                 capability_count;

    kira_spv_entry_point_t entry_points[KIRA_SPV_MAX_ENTRY_POINTS];
    size_t                 entry_point_count;

    kira_spv_decoration_t  decorations[KIRA_SPV_MAX_DECORATIONS];
    size_t                 decoration_count;

    /* Summary counters (unbounded decoration & metadata telemetry) */
    uint32_t               total_decoration_count;
    uint32_t               overflow_decoration_count;
    uint32_t               location_decoration_count;
    uint32_t               binding_decoration_count;
    uint32_t               descriptor_set_decoration_count;
    uint32_t               builtin_decoration_count;
    uint32_t               extension_count;
    uint32_t               spec_constant_count;
    uint32_t               execution_mode_id_count;
    bool                   has_memory_model;
    uint32_t               addressing_model;
    uint32_t               memory_model;
} kira_spv_module_t;

/* Synthetic SPIR-V binary module builder */
typedef struct {
    uint32_t *words;
    size_t    capacity;
    size_t    length;
    uint8_t   version_major;
    uint8_t   version_minor;
    uint32_t  generator_id;
    uint32_t  next_id;
} kira_spv_builder_t;

/*
 * Contract: kira_spv_make_version
 *   requires:   none.
 *   ensures:    packs (major << 16) | (minor << 8) with top and bottom bytes zero.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_spv_make_version(uint8_t major, uint8_t minor) {
    return ((uint32_t)major << 16) | ((uint32_t)minor << 8);
}

/*
 * Contract: kira_spv_make_inst_word
 *   requires:   none.
 *   ensures:    packs ((uint32_t)word_count << 16) | (uint32_t)opcode.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_spv_make_inst_word(uint16_t word_count, uint16_t opcode) {
    return ((uint32_t)word_count << 16) | (uint32_t)opcode;
}

/* Parser API */
/*
 * Contract: kira_spv_parse_words
 *   requires:   words != NULL, word_count >= KIRA_SPV_HEADER_WORDS, out != NULL.
 *   ensures:    validates SPIR-V header and all instructions in words[0..word_count);
 *               populates *out on KIRA_SPV_OK or zeroes *out on error.
 *   terminates: always, in O(word_count) steps (wc >= 1 per instruction).
 *   effects:    writes *out only; zero heap allocation.
 */
kira_spv_status_t kira_spv_parse_words(const uint32_t *words,
                                       size_t word_count,
                                       kira_spv_module_t *out);

/*
 * Contract: kira_spv_parse_bytes
 *   requires:   bytes != NULL, byte_len >= 20, byte_len % 4 == 0, out != NULL.
 *   ensures:    validates SPIR-V header and all instructions in bytes[0..byte_len);
 *               populates *out on KIRA_SPV_OK or zeroes *out on error.
 *   terminates: always, in O(byte_len / 4) steps.
 *   effects:    writes *out only; zero heap allocation.
 */
kira_spv_status_t kira_spv_parse_bytes(const uint8_t *bytes,
                                       size_t byte_len,
                                       kira_spv_module_t *out);

/*
 * Contract: kira_spv_parse_words_ex
 *   requires:   words != NULL, out != NULL.
 *   ensures:    detects host vs. swapped endianness from magic 0x07230203 and
 *               validates words[0..word_count), invoking optional visitor.
 *   terminates: always, in O(word_count) steps.
 *   effects:    writes *out and invokes visitor (if non-NULL).
 */
kira_spv_status_t kira_spv_parse_words_ex(const uint32_t *words,
                                          size_t word_count,
                                          kira_spv_visitor_fn visitor,
                                          void *user_data,
                                          kira_spv_module_t *out);

/*
 * Contract: kira_spv_parse_bytes_ex
 *   requires:   bytes != NULL, out != NULL.
 *   ensures:    rejects byte_len < 20, unaligned byte_len % 4 != 0, or bad magic;
 *               validates full byte stream and invokes optional visitor.
 *   terminates: always, in O(byte_len / 4) steps.
 *   effects:    writes *out and invokes visitor (if non-NULL).
 */
kira_spv_status_t kira_spv_parse_bytes_ex(const uint8_t *bytes,
                                          size_t byte_len,
                                          kira_spv_visitor_fn visitor,
                                          void *user_data,
                                          kira_spv_module_t *out);

/*
 * Contract: kira_spv_parse_fd
 *   requires:   fd >= 0, out != NULL.
 *   ensures:    streams SPIR-V binary from fd via 2 MiB HugePage ring,
 *               validating header and all instructions without loading whole file.
 *   terminates: bounded by fd read progress until EOF or error.
 *   effects:    reads fd, allocates/frees 2 MiB HugePage ring, writes *out.
 */
kira_spv_status_t kira_spv_parse_fd(int fd,
                                    kira_spv_visitor_fn visitor,
                                    void *user_data,
                                    kira_spv_module_t *out);

/*
 * Contract: kira_shader_spirv_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all SPIR-V bound, metadata, builder, and 2 MiB
 *               HugePage fd-streaming selftests pass; non-zero negative code otherwise.
 *   terminates: bounded finite test suite execution.
 *   effects:    allocates/frees a temporary 2 MiB HugePage ring and pipe fd.
 */
int kira_shader_spirv_layer3_selftest(void);

/* Inspection & query helpers */
/*
 * Contract: kira_spv_has_capability
 *   requires:   none (returns false if mod == NULL).
 *   ensures:    returns true iff capability is recorded in mod->capabilities.
 *   terminates: always, in O(mod->capability_count) steps.
 *   effects:    none (pure).
 */
bool kira_spv_has_capability(const kira_spv_module_t *mod, uint32_t capability);

/*
 * Contract: kira_spv_find_entry_point
 *   requires:   none (returns NULL if mod == NULL or name == NULL).
 *   ensures:    returns pointer to matching entry point record in mod, or NULL.
 *   terminates: always, in O(mod->entry_point_count) steps.
 *   effects:    none (pure).
 */
const kira_spv_entry_point_t *kira_spv_find_entry_point(const kira_spv_module_t *mod,
                                                        const char *name);

/*
 * Contract: kira_spv_get_decoration
 *   requires:   none (returns false if mod == NULL).
 *   ensures:    returns true and writes *out_literal (if non-NULL) on matching decoration.
 *   terminates: always, in O(mod->decoration_count) steps.
 *   effects:    writes *out_literal on match when non-NULL.
 */
bool kira_spv_get_decoration(const kira_spv_module_t *mod,
                             uint32_t target_id,
                             uint32_t decoration,
                             uint32_t *out_literal);

/*
 * Contract: kira_spv_exec_model_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated execution model name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_exec_model_name(uint32_t execution_model);

/*
 * Contract: kira_spv_capability_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated SPIR-V capability name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_capability_name(uint32_t capability);

/*
 * Contract: kira_spv_decoration_name
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated SPIR-V decoration name.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_decoration_name(uint32_t decoration);

/*
 * Contract: kira_spv_status_str
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated status diagnostic string.
 *   terminates: constant time O(1).
 *   effects:    none (pure).
 */
const char *kira_spv_status_str(kira_spv_status_t status);

/* Synthetic SPIR-V Builder API */
/*
 * Contract: kira_spv_builder_init
 *   requires:   b != NULL && buffer != NULL && major > 0 && capacity_words >= 5.
 *   ensures:    initializes builder with reserved 5-word header.
 *   terminates: always (constant-time).
 *   effects:    zeroes header words in buffer and initializes *b.
 */
kira_spv_status_t kira_spv_builder_init(kira_spv_builder_t *b,
                                        uint32_t *buffer,
                                        size_t capacity_words,
                                        uint8_t major,
                                        uint8_t minor,
                                        uint32_t generator_id);

/*
 * Contract: kira_spv_builder_alloc_id
 *   requires:   b != NULL.
 *   ensures:    returns unique ID in [1, KIRA_SPV_MAX_BOUND) or 0 on exhaustion.
 *   terminates: always (constant-time).
 *   effects:    increments b->next_id on success.
 */
uint32_t kira_spv_builder_alloc_id(kira_spv_builder_t *b);

/*
 * Contract: kira_spv_builder_emit_raw
 *   requires:   b != NULL && b->words != NULL; operands != NULL when operand_count > 0.
 *   ensures:    appends instruction word + operands if capacity permits without overflow.
 *   terminates: always, in O(operand_count) steps.
 *   effects:    writes to b->words and advances b->length.
 */
kira_spv_status_t kira_spv_builder_emit_raw(kira_spv_builder_t *b,
                                            uint16_t opcode,
                                            const uint32_t *operands,
                                            size_t operand_count);

/*
 * Contract: kira_spv_builder_emit_capability
 *   requires:   b != NULL.
 *   ensures:    emits OpCapability with capability operand.
 *   terminates: always (constant-time).
 *   effects:    mutates builder buffer via kira_spv_builder_emit_raw.
 */
kira_spv_status_t kira_spv_builder_emit_capability(kira_spv_builder_t *b,
                                                   uint32_t capability);

/*
 * Contract: kira_spv_builder_emit_entry_point
 *   requires:   b != NULL && name != NULL && entry_id > 0.
 *   ensures:    emits OpEntryPoint with NUL-terminated packed UTF-8 name.
 *   terminates: always, in O(strlen(name) + interface_count) steps.
 *   effects:    mutates builder buffer.
 */
kira_spv_status_t kira_spv_builder_emit_entry_point(kira_spv_builder_t *b,
                                                    uint32_t execution_model,
                                                    uint32_t entry_id,
                                                    const char *name,
                                                    const uint32_t *interfaces,
                                                    size_t interface_count);

/*
 * Contract: kira_spv_builder_emit_execution_mode
 *   requires:   b != NULL && entry_id > 0; literals != NULL when literal_count > 0.
 *   ensures:    emits OpExecutionMode instruction.
 *   terminates: always, in O(literal_count) steps.
 *   effects:    mutates builder buffer.
 */
kira_spv_status_t kira_spv_builder_emit_execution_mode(kira_spv_builder_t *b,
                                                       uint32_t entry_id,
                                                       uint32_t mode,
                                                       const uint32_t *literals,
                                                       size_t literal_count);

/*
 * Contract: kira_spv_builder_emit_decorate
 *   requires:   b != NULL && target_id > 0.
 *   ensures:    emits OpDecorate instruction with optional literal.
 *   terminates: always (constant-time).
 *   effects:    mutates builder buffer.
 */
kira_spv_status_t kira_spv_builder_emit_decorate(kira_spv_builder_t *b,
                                                 uint32_t target_id,
                                                 uint32_t decoration,
                                                 bool has_literal,
                                                 uint32_t literal);

/*
 * Contract: kira_spv_builder_finalize
 *   requires:   b != NULL && b->words != NULL && b->length >= KIRA_SPV_HEADER_WORDS.
 *   ensures:    writes 5-word SPIR-V header and stores b->length in *out_word_count (if non-NULL).
 *   terminates: always (constant-time).
 *   effects:    writes b->words[0..4] and optional *out_word_count.
 */
kira_spv_status_t kira_spv_builder_finalize(kira_spv_builder_t *b,
                                            size_t *out_word_count);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SHADER_SPIRV_H */
