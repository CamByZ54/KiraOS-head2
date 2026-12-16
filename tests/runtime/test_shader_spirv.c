/*
 * KiraOS v2.7.0 - Unit Tests for Khronos SPIR-V Binary Shader Module Inspector & Builder
 */

#include "kira_shader_spirv.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_synthetic_compute_module(void) {
    uint32_t words[256];
    kira_spv_builder_t b;
    /* SPIR-V 1.5, Khronos glslang-style generator (tool=8, ver=11) */
    uint32_t gen_id = (8u << 16) | 11u;
    assert(kira_spv_builder_init(&b, words, 256u, 1u, 5u, gen_id) == KIRA_SPV_OK);

    uint32_t entry_id   = kira_spv_builder_alloc_id(&b);
    uint32_t ssbo_in_id = kira_spv_builder_alloc_id(&b);
    uint32_t ssbo_out_id = kira_spv_builder_alloc_id(&b);

    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_SHADER) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_FLOAT64) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_MATRIX) == KIRA_SPV_OK);

    uint32_t ifaces[2] = { ssbo_in_id, ssbo_out_id };
    assert(kira_spv_builder_emit_entry_point(&b, KIRA_SPV_EXEC_GLCOMPUTE,
                                             entry_id, "cs_raymarch",
                                             ifaces, 2u) == KIRA_SPV_OK);

    uint32_t local_sz[3] = { 16u, 16u, 1u };
    assert(kira_spv_builder_emit_execution_mode(&b, entry_id,
                                                KIRA_SPV_MODE_LOCAL_SIZE,
                                                local_sz, 3u) == KIRA_SPV_OK);

    assert(kira_spv_builder_emit_decorate(&b, ssbo_in_id, KIRA_SPV_DEC_DESCRIPTOR_SET, true, 0u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, ssbo_in_id, KIRA_SPV_DEC_BINDING, true, 1u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, ssbo_out_id, KIRA_SPV_DEC_DESCRIPTOR_SET, true, 1u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, ssbo_out_id, KIRA_SPV_DEC_BINDING, true, 2u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_raw(&b, KIRA_SPV_OP_NOP, NULL, 0u) == KIRA_SPV_OK);

    size_t word_count = 0u;
    assert(kira_spv_builder_finalize(&b, &word_count) == KIRA_SPV_OK);
    assert(word_count > KIRA_SPV_HEADER_WORDS);

    kira_spv_module_t mod;
    assert(kira_spv_parse_words(words, word_count, &mod) == KIRA_SPV_OK);

    assert(mod.header.magic == KIRA_SPV_MAGIC);
    assert(mod.header.version_major == 1u);
    assert(mod.header.version_minor == 5u);
    assert(mod.header.version_raw == 0x00010500u);
    assert(mod.header.generator_id == gen_id);
    assert(mod.header.generator_tool == 8u);
    assert(mod.header.generator_version == 11u);
    assert(mod.header.bound == 4u);
    assert(mod.header.schema == 0u);
    assert(mod.instruction_count == 10u);

    assert(mod.capability_count == 3u);
    assert(kira_spv_has_capability(&mod, KIRA_SPV_CAP_SHADER));
    assert(kira_spv_has_capability(&mod, KIRA_SPV_CAP_FLOAT64));
    assert(kira_spv_has_capability(&mod, KIRA_SPV_CAP_MATRIX));
    assert(!kira_spv_has_capability(&mod, KIRA_SPV_CAP_GEOMETRY));
    assert((mod.capability_mask & KIRA_SPV_CAP_BIT_SHADER) != 0u);
    assert((mod.capability_mask & KIRA_SPV_CAP_BIT_FLOAT64) != 0u);
    assert((mod.capability_mask & KIRA_SPV_CAP_BIT_MATRIX) != 0u);

    assert(mod.entry_point_count == 1u);
    const kira_spv_entry_point_t *ep = kira_spv_find_entry_point(&mod, "cs_raymarch");
    assert(ep != NULL);
    assert(ep->execution_model == KIRA_SPV_EXEC_GLCOMPUTE);
    assert(ep->entry_id == entry_id);
    assert(ep->interface_count == 2u);
    assert(ep->interfaces[0] == ssbo_in_id);
    assert(ep->interfaces[1] == ssbo_out_id);
    assert(ep->has_local_size);
    assert(ep->local_size[0] == 16u && ep->local_size[1] == 16u && ep->local_size[2] == 1u);
    assert(strcmp(kira_spv_exec_model_name(ep->execution_model), "GLCompute") == 0);

    uint32_t val = 999u;
    assert(kira_spv_get_decoration(&mod, ssbo_in_id, KIRA_SPV_DEC_DESCRIPTOR_SET, &val) && val == 0u);
    assert(kira_spv_get_decoration(&mod, ssbo_in_id, KIRA_SPV_DEC_BINDING, &val) && val == 1u);
    assert(kira_spv_get_decoration(&mod, ssbo_out_id, KIRA_SPV_DEC_DESCRIPTOR_SET, &val) && val == 1u);
    assert(kira_spv_get_decoration(&mod, ssbo_out_id, KIRA_SPV_DEC_BINDING, &val) && val == 2u);
    assert(!kira_spv_get_decoration(&mod, ssbo_in_id, KIRA_SPV_DEC_LOCATION, &val));
}

static void test_synthetic_fragment_and_vertex_module(void) {
    uint32_t words[256];
    kira_spv_builder_t b;
    assert(kira_spv_builder_init(&b, words, 256u, 1u, 6u, 0x000D0001u) == KIRA_SPV_OK);

    uint32_t vs_id      = kira_spv_builder_alloc_id(&b);
    uint32_t fs_id      = kira_spv_builder_alloc_id(&b);
    uint32_t in_pos_id  = kira_spv_builder_alloc_id(&b);
    uint32_t out_col_id = kira_spv_builder_alloc_id(&b);
    uint32_t sampler_id = kira_spv_builder_alloc_id(&b);

    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_SHADER) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_GEOMETRY) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_capability(&b, KIRA_SPV_CAP_TESSELLATION) == KIRA_SPV_OK);

    /* Test exact 4-byte-aligned name ("main" -> 4 chars + NUL = 2 words) */
    assert(kira_spv_builder_emit_entry_point(&b, KIRA_SPV_EXEC_VERTEX,
                                             vs_id, "main", &in_pos_id, 1u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_entry_point(&b, KIRA_SPV_EXEC_FRAGMENT,
                                             fs_id, "fs_pbr", &out_col_id, 1u) == KIRA_SPV_OK);

    assert(kira_spv_builder_emit_decorate(&b, in_pos_id, KIRA_SPV_DEC_LOCATION, true, 0u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, out_col_id, KIRA_SPV_DEC_LOCATION, true, 1u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, sampler_id, KIRA_SPV_DEC_DESCRIPTOR_SET, true, 2u) == KIRA_SPV_OK);
    assert(kira_spv_builder_emit_decorate(&b, sampler_id, KIRA_SPV_DEC_BINDING, true, 5u) == KIRA_SPV_OK);

    size_t word_count = 0u;
    assert(kira_spv_builder_finalize(&b, &word_count) == KIRA_SPV_OK);

    /* Parse via big-endian byte stream to verify endianness handling */
    uint8_t be_bytes[256 * 4];
    for (size_t i = 0u; i < word_count; ++i) {
        be_bytes[i * 4u + 0u] = (uint8_t)((words[i] >> 24) & 0xFFu);
        be_bytes[i * 4u + 1u] = (uint8_t)((words[i] >> 16) & 0xFFu);
        be_bytes[i * 4u + 2u] = (uint8_t)((words[i] >> 8) & 0xFFu);
        be_bytes[i * 4u + 3u] = (uint8_t)(words[i] & 0xFFu);
    }

    kira_spv_module_t mod;
    assert(kira_spv_parse_bytes(be_bytes, word_count * 4u, &mod) == KIRA_SPV_OK);
    assert(mod.header.byte_swapped == true);
    assert(mod.header.version_major == 1u && mod.header.version_minor == 6u);
    assert(kira_spv_has_capability(&mod, KIRA_SPV_CAP_GEOMETRY));
    assert(kira_spv_has_capability(&mod, KIRA_SPV_CAP_TESSELLATION));

    const kira_spv_entry_point_t *vs = kira_spv_find_entry_point(&mod, "main");
    const kira_spv_entry_point_t *fs = kira_spv_find_entry_point(&mod, "fs_pbr");
    assert(vs != NULL && vs->execution_model == KIRA_SPV_EXEC_VERTEX);
    assert(fs != NULL && fs->execution_model == KIRA_SPV_EXEC_FRAGMENT);

    uint32_t loc = 0u, set = 0u, bind = 0u;
    assert(kira_spv_get_decoration(&mod, in_pos_id, KIRA_SPV_DEC_LOCATION, &loc) && loc == 0u);
    assert(kira_spv_get_decoration(&mod, out_col_id, KIRA_SPV_DEC_LOCATION, &loc) && loc == 1u);
    assert(kira_spv_get_decoration(&mod, sampler_id, KIRA_SPV_DEC_DESCRIPTOR_SET, &set) && set == 2u);
    assert(kira_spv_get_decoration(&mod, sampler_id, KIRA_SPV_DEC_BINDING, &bind) && bind == 5u);
}

static void test_rejection_cases(void) {
    kira_spv_module_t mod;

    /* 1. Null / too small / unaligned */
    assert(kira_spv_parse_words(NULL, 5u, &mod) == KIRA_SPV_ERR_INVALID_ARG);
    uint32_t tiny[4] = { KIRA_SPV_MAGIC, 0x00010300u, 0u, 1u };
    assert(kira_spv_parse_words(tiny, 4u, &mod) == KIRA_SPV_ERR_TOO_SMALL);
    uint8_t short_bytes[19];
    memset(short_bytes, 0, sizeof(short_bytes));
    assert(kira_spv_parse_bytes(short_bytes, sizeof(short_bytes), &mod) == KIRA_SPV_ERR_TOO_SMALL);
    assert(kira_spv_parse_bytes(short_bytes, 0u, &mod) == KIRA_SPV_ERR_TOO_SMALL);
    uint8_t unaligned[22];
    memset(unaligned, 0, sizeof(unaligned));
    assert(kira_spv_parse_bytes(unaligned, sizeof(unaligned), &mod) == KIRA_SPV_ERR_UNALIGNED);
    assert(kira_spv_parse_bytes(unaligned, 21u, &mod) == KIRA_SPV_ERR_UNALIGNED);

    /* 2. Corrupted magic */
    uint32_t bad_magic[5] = { 0xDEADBEEFu, 0x00010500u, 0u, 1u, 0u };
    assert(kira_spv_parse_words(bad_magic, 5u, &mod) == KIRA_SPV_ERR_BAD_MAGIC);

    /* 3. Invalid version (low byte non-zero) */
    uint32_t bad_ver[5] = { KIRA_SPV_MAGIC, 0x00010501u, 0u, 1u, 0u };
    assert(kira_spv_parse_words(bad_ver, 5u, &mod) == KIRA_SPV_ERR_BAD_VERSION);

    /* 4. Non-zero schema */
    uint32_t bad_schema[5] = { KIRA_SPV_MAGIC, 0x00010500u, 0u, 1u, 1u };
    assert(kira_spv_parse_words(bad_schema, 5u, &mod) == KIRA_SPV_ERR_BAD_SCHEMA);

    /* 5. Zero word_count instruction (infinite loop guard) */
    uint32_t zero_wc[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(0u, KIRA_SPV_OP_NOP)
    };
    assert(kira_spv_parse_words(zero_wc, 6u, &mod) == KIRA_SPV_ERR_BAD_WORD_COUNT);

    /* 6. Truncated instruction (claims 5 words, only 2 present) */
    uint32_t trunc_inst[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(5u, KIRA_SPV_OP_CAPABILITY),
        KIRA_SPV_CAP_SHADER
    };
    assert(kira_spv_parse_words(trunc_inst, 7u, &mod) == KIRA_SPV_ERR_TRUNCATED);

    /* 7. Unterminated OpEntryPoint UTF-8 string */
    uint32_t bad_str[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 3u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT),
        KIRA_SPV_EXEC_FRAGMENT,
        1u,
        0x41424344u /* "DCBA" with no NUL byte */
    };
    assert(kira_spv_parse_words(bad_str, 9u, &mod) == KIRA_SPV_ERR_MALFORMED_STRING);

    /* 8. Out-of-bound ID in OpDecorate */
    uint32_t bad_id[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_DECORATE),
        99u, /* >= bound (2) */
        KIRA_SPV_DEC_BINDING,
        0u
    };
    assert(kira_spv_parse_words(bad_id, 9u, &mod) == KIRA_SPV_ERR_BAD_ID);

    /* 9. Missing literal operand on OpDecorate Binding */
    uint32_t bad_dec[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 3u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_DECORATE),
        1u,
        KIRA_SPV_DEC_BINDING
    };
    assert(kira_spv_parse_words(bad_dec, 8u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);
}

static void test_dos_and_string_boundary_hardening(void) {
    kira_spv_module_t mod;

    /* 1. Reject bound == 0; accept full uint32_t bound up to UINT32_MAX (no 4 MiB cap) */
    uint32_t zero_bound[5] = { KIRA_SPV_MAGIC, 0x00010500u, 0u, 0u, 0u };
    assert(kira_spv_parse_words(zero_bound, 5u, &mod) == KIRA_SPV_ERR_BAD_ID);

    uint32_t large_bound[5] = { KIRA_SPV_MAGIC, 0x00010500u, 0u, (4u * 1024u * 1024u) + 1u, 0u };
    assert(kira_spv_parse_words(large_bound, 5u, &mod) == KIRA_SPV_OK);
    assert(mod.header.bound == (4u * 1024u * 1024u) + 1u);

    uint32_t max_u32_bound[5] = { KIRA_SPV_MAGIC, 0x00010500u, 0u, KIRA_SPV_MAX_BOUND, 0u };
    assert(kira_spv_parse_words(max_u32_bound, 5u, &mod) == KIRA_SPV_OK);
    assert(mod.header.bound == UINT32_MAX);

    /* 2. Mid-stream word_count == 0 (infinite-loop DoS after valid instruction) */
    uint32_t mid_zero_wc[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_CAPABILITY),
        KIRA_SPV_CAP_SHADER,
        kira_spv_make_inst_word(0u, KIRA_SPV_OP_CAPABILITY)
    };
    assert(kira_spv_parse_words(mid_zero_wc, 8u, &mod) == KIRA_SPV_ERR_BAD_WORD_COUNT);
    /* Verify output struct is cleanly cleared on mid-stream failure */
    assert(mod.capability_count == 0u);
    assert(mod.instruction_count == 0u);

    /* Also verify word_count == 0 rejection through byte-stream parser */
    assert(kira_spv_parse_bytes((const uint8_t *)mid_zero_wc, sizeof(mid_zero_wc), &mod)
           == KIRA_SPV_ERR_BAD_WORD_COUNT);

    /* 3. Truncated instruction with max uint16 word_count (overflow-safe bounds check) */
    uint32_t max_wc_trunc[6] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(0xFFFFu, KIRA_SPV_OP_NOP)
    };
    assert(kira_spv_parse_words(max_wc_trunc, 6u, &mod) == KIRA_SPV_ERR_TRUNCATED);

    /* 4. OpNop with word_count > 1 must be rejected */
    uint32_t bad_nop[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_NOP),
        0u
    };
    assert(kira_spv_parse_words(bad_nop, 7u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);

    /* 5. Non-NUL-terminated OpEntryPoint followed immediately by a zero word in the
     *    next instruction: parser MUST stop at inst_end (pos + wc) and reject rather
     *    than reading into the following instruction to find a NUL byte. */
    uint32_t ep_bleed[10] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 3u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_ENTRY_POINT),
        KIRA_SPV_EXEC_VERTEX,
        1u,
        0x6E69616Du, /* "main" with NO NUL byte within wc == 4 */
        0x00000000u  /* Next word has NUL bytes, outside OpEntryPoint's word_count */
    };
    assert(kira_spv_parse_words(ep_bleed, 10u, &mod) == KIRA_SPV_ERR_MALFORMED_STRING);

    /* 6. Valid OpString with NUL-terminated literal */
    uint32_t good_opstring[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_STRING),
        1u,
        0x72696B2Fu, /* "/kir" */
        0x00000061u  /* "a\0\0\0" */
    };
    assert(kira_spv_parse_words(good_opstring, 9u, &mod) == KIRA_SPV_OK);
    assert(mod.instruction_count == 1u);

    /* 7. Non-NUL-terminated OpString followed immediately by a zero word in the
     *    next instruction: MUST reject without reading past inst_end. */
    uint32_t opstring_bleed[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_STRING),
        1u,
        0x41424344u, /* "DCBA" with NO NUL byte within wc == 3 */
        0x00000000u  /* Next word outside OpString's word_count */
    };
    assert(kira_spv_parse_words(opstring_bleed, 9u, &mod) == KIRA_SPV_ERR_MALFORMED_STRING);

    /* 8. OpString with too few words, out-of-bound result ID, and trailing words after NUL */
    uint32_t opstring_short[7] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(2u, KIRA_SPV_OP_STRING),
        1u
    };
    assert(kira_spv_parse_words(opstring_short, 7u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);

    uint32_t opstring_bad_id[8] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 2u, 0u,
        kira_spv_make_inst_word(3u, KIRA_SPV_OP_STRING),
        5u, /* >= bound (2) */
        0x00000061u
    };
    assert(kira_spv_parse_words(opstring_bad_id, 8u, &mod) == KIRA_SPV_ERR_BAD_ID);

    uint32_t opstring_trailing[9] = {
        KIRA_SPV_MAGIC, 0x00010500u, 0u, 4u, 0u,
        kira_spv_make_inst_word(4u, KIRA_SPV_OP_STRING),
        1u,
        0x00000061u, /* NUL-terminated in first string word */
        0x12345678u  /* Extra trailing word not allowed in OpString */
    };
    assert(kira_spv_parse_words(opstring_trailing, 9u, &mod) == KIRA_SPV_ERR_MALFORMED_INST);
}

int main(void) {
    test_synthetic_compute_module();
    test_synthetic_fragment_and_vertex_module();
    test_rejection_cases();
    test_dos_and_string_boundary_hardening();

    printf("PASS: test_shader_spirv (compute/fragment/vertex synthesis, big-endian decode, corruption & DoS/string boundary hardening)\n");
    return 0;
}
