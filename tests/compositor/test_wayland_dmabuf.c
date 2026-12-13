#include "kira_wayland_dmabuf.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_dev_and_taxonomy(void) {
    dev_t card0 = kira_wldma_dev_make(226U, 0U);
    dev_t render128 = kira_wldma_dev_make(226U, 128U);
    dev_t high_dev = kira_wldma_dev_make(4095U, 1024U);

    assert(kira_wldma_dev_major(card0) == 226U);
    assert(kira_wldma_dev_minor(card0) == 0U);
    assert(kira_wldma_dev_major(render128) == 226U);
    assert(kira_wldma_dev_minor(render128) == 128U);
    assert(kira_wldma_dev_major(high_dev) == 4095U);
    assert(kira_wldma_dev_minor(high_dev) == 1024U);
    assert(card0 != render128);

    char fcc[KIRA_WLDMA_FOURCC_STR_SIZE];
    assert(kira_wldma_fourcc_to_str(KIRA_WLDMA_FORMAT_XRGB8888, fcc) == KIRA_WLDMA_OK);
    assert(strcmp(fcc, "XR24") == 0);
    assert(kira_wldma_fourcc_to_str(KIRA_WLDMA_FORMAT_NV12, fcc) == KIRA_WLDMA_OK);
    assert(strcmp(fcc, "NV12") == 0);
    assert(kira_wldma_fourcc_to_str(0U, fcc) == KIRA_WLDMA_ERR_INVALID_ARG);

    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_LINEAR) == KIRA_WLDMA_MOD_CLASS_LINEAR);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_INVALID) == KIRA_WLDMA_MOD_CLASS_INVALID);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_I915_X_TILED) == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_I915_4_TILED) == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS) == KIRA_WLDMA_MOD_CLASS_COMPRESSED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_I915_4_TILED_DG2_RC_CCS) == KIRA_WLDMA_MOD_CLASS_COMPRESSED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_AMD_GFX9_64K_S) == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC) == KIRA_WLDMA_MOD_CLASS_COMPRESSED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_AMD_GFX11_64K_R_X_DCC) == KIRA_WLDMA_MOD_CLASS_COMPRESSED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_NVIDIA_BLOCK_LINEAR_2D) == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(kira_wldma_mod_class(KIRA_WLDMA_MOD_ARM_AFBC_16X16_YTR) == KIRA_WLDMA_MOD_CLASS_COMPRESSED);

    assert(strcmp(kira_wldma_mod_class_name(KIRA_WLDMA_MOD_CLASS_COMPRESSED), "COMPRESSED") == 0);
    assert(strcmp(kira_wldma_tranche_kind_name(KIRA_WLDMA_TRANCHE_SCANOUT), "SCANOUT") == 0);
    assert(strcmp(kira_wldma_tranche_kind_name(KIRA_WLDMA_TRANCHE_RENDER), "RENDER") == 0);
}

static void test_table_tranches_and_wire_codec(void) {
    dev_t gpu0 = kira_wldma_dev_make(226U, 128U);
    kira_wldma_table_t table;
    assert(kira_wldma_table_init(&table, gpu0) == KIRA_WLDMA_OK);

    uint16_t idx0 = 0U, idx1 = 0U, idx_dup = 0U;
    assert(kira_wldma_table_add_entry(
               &table, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS, &idx0) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_entry(
               &table, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, &idx1) ==
           KIRA_WLDMA_OK);
    /* Deduplication returns existing index */
    assert(kira_wldma_table_add_entry(
               &table, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS, &idx_dup) ==
           KIRA_WLDMA_OK);
    assert(idx_dup == idx0);
    assert(table.entry_count == 2U);

    /* Reject invalid modifier or zero fourcc */
    assert(kira_wldma_table_add_entry(
               &table, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_INVALID, NULL) ==
           KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_wldma_table_add_entry(
               &table, 0U, KIRA_WLDMA_MOD_LINEAR, NULL) ==
           KIRA_WLDMA_ERR_INVALID_ARG);

    size_t scanout_tr = 0U;
    size_t render_tr = 0U;
    assert(kira_wldma_table_add_tranche(
               &table, KIRA_WLDMA_TRANCHE_SCANOUT, gpu0, KIRA_WLDMA_TRANCHE_FLAG_SCANOUT, &scanout_tr) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_tranche(
               &table, KIRA_WLDMA_TRANCHE_RENDER, gpu0, KIRA_WLDMA_TRANCHE_FLAG_NONE, &render_tr) ==
           KIRA_WLDMA_OK);

    assert(kira_wldma_tranche_add_index(&table, scanout_tr, idx0) == KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_index(&table, scanout_tr, idx0) == KIRA_WLDMA_OK); /* dedup */
    assert(table.tranches[scanout_tr].index_count == 1U);
    assert(kira_wldma_tranche_add_index(&table, scanout_tr, 99U) == KIRA_WLDMA_ERR_OUT_OF_RANGE);
    assert(kira_wldma_tranche_add_pair(
               &table, render_tr, KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_I915_Y_TILED) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_index(&table, render_tr, idx1) == KIRA_WLDMA_OK);
    assert(kira_wldma_table_validate(&table) == KIRA_WLDMA_OK);

    /* Wire codec round-trip (16 bytes per entry) */
    uint8_t wire[3U * KIRA_WLDMA_WIRE_ENTRY_SIZE];
    size_t written = 0U;
    assert(kira_wldma_table_serialize_wire(&table, wire, 16U, &written) ==
           KIRA_WLDMA_ERR_BUFFER_TOO_SMALL);
    assert(kira_wldma_table_serialize_wire(&table, wire, sizeof(wire), &written) == KIRA_WLDMA_OK);
    assert(written == 3U * KIRA_WLDMA_WIRE_ENTRY_SIZE);

    kira_wldma_table_t decoded;
    assert(kira_wldma_table_init(&decoded, gpu0) == KIRA_WLDMA_OK);
    assert(kira_wldma_table_deserialize_wire(&decoded, wire, written) == KIRA_WLDMA_OK);
    assert(decoded.entry_count == table.entry_count);
    for (size_t i = 0; i < table.entry_count; ++i) {
        assert(decoded.entries[i].fourcc == table.entries[i].fourcc);
        assert(decoded.entries[i].padding == 0U);
        assert(decoded.entries[i].modifier == table.entries[i].modifier);
    }

    /* Non-zero padding must be rejected */
    wire[4] = 0xAAU;
    assert(kira_wldma_table_deserialize_wire(&decoded, wire, written) == KIRA_WLDMA_ERR_CORRUPT);
    /* Misaligned byte length must be rejected */
    assert(kira_wldma_table_deserialize_wire(&decoded, wire, written - 3U) == KIRA_WLDMA_ERR_CORRUPT);
}

static void build_standard_compositor_table(kira_wldma_table_t *table, dev_t gpu0) {
    assert(kira_wldma_table_init(table, gpu0) == KIRA_WLDMA_OK);

    size_t scanout_tr = 0U;
    size_t render_tr = 0U;
    assert(kira_wldma_table_add_tranche(
               table, KIRA_WLDMA_TRANCHE_SCANOUT, gpu0, KIRA_WLDMA_TRANCHE_FLAG_SCANOUT, &scanout_tr) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_tranche(
               table, KIRA_WLDMA_TRANCHE_RENDER, gpu0, KIRA_WLDMA_TRANCHE_FLAG_NONE, &render_tr) ==
           KIRA_WLDMA_OK);

    /* Direct-scanout plane formats/modifiers */
    assert(kira_wldma_tranche_add_pair(
               table, scanout_tr, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_4_TILED_DG2_RC_CCS) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               table, scanout_tr, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_4_TILED) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               table, scanout_tr, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR) ==
           KIRA_WLDMA_OK);

    /* Compositor GPU render tranche */
    assert(kira_wldma_tranche_add_pair(
               table, render_tr, KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               table, render_tr, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_Y_TILED) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               table, render_tr, KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_LINEAR) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               table, render_tr, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR) ==
           KIRA_WLDMA_OK);
}

static void test_fullscreen_direct_scanout_and_fallbacks(void) {
    dev_t gpu0 = kira_wldma_dev_make(226U, 128U);
    kira_wldma_table_t table;
    build_standard_compositor_table(&table, gpu0);

    kira_wldma_negotiate_opts_t fs_opts = {
        .fullscreen_hint = true,
        .preferred_fourcc = 0U,
        .require_preferred_fourcc = false,
        .client_device = gpu0,
        .allow_cross_device = false
    };

    /* 1. Client supports all -> prefers SCANOUT + COMPRESSED */
    const kira_wldma_pair_t all_pairs[] = {
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR },
        { KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_4_TILED },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_4_TILED_DG2_RC_CCS }
    };
    kira_wldma_result_t res;
    assert(kira_wldma_negotiate(&table, all_pairs, 4U, &fs_opts, &res) == KIRA_WLDMA_OK);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_SCANOUT);
    assert((res.tranche_flags & KIRA_WLDMA_TRANCHE_FLAG_SCANOUT) != 0U);
    assert(res.modifier == KIRA_WLDMA_MOD_I915_4_TILED_DG2_RC_CCS);
    assert(res.mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED);
    assert(res.direct_scanout == true);
    assert(res.used_linear_fallback == false);

    /* 2. Client lacks compressed scanout -> prefers SCANOUT + TILED over RENDER + COMPRESSED */
    const kira_wldma_pair_t tiled_scanout_pairs[] = {
        { KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_I915_Y_TILED_GEN12_RC_CCS },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_4_TILED },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR }
    };
    assert(kira_wldma_negotiate(&table, tiled_scanout_pairs, 3U, &fs_opts, &res) == KIRA_WLDMA_OK);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_SCANOUT);
    assert(res.modifier == KIRA_WLDMA_MOD_I915_4_TILED);
    assert(res.mod_class == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(res.direct_scanout == true);
    assert(res.used_linear_fallback == false);

    /* 3. Client lacks tiled/compressed scanout -> falls back to RENDER + TILED/COMPRESSED before LINEAR */
    const kira_wldma_pair_t render_fallback_pairs[] = {
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_I915_Y_TILED }
    };
    assert(kira_wldma_negotiate(&table, render_fallback_pairs, 2U, &fs_opts, &res) == KIRA_WLDMA_OK);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_RENDER);
    assert((res.tranche_flags & KIRA_WLDMA_TRANCHE_FLAG_SCANOUT) == 0U);
    assert(res.modifier == KIRA_WLDMA_MOD_I915_Y_TILED);
    assert(res.mod_class == KIRA_WLDMA_MOD_CLASS_TILED);
    assert(res.direct_scanout == false);
    assert(res.used_linear_fallback == false);

    /* 4. Client only supports LINEAR -> final LINEAR fallback */
    const kira_wldma_pair_t linear_only_pairs[] = {
        { KIRA_WLDMA_FORMAT_ARGB8888, KIRA_WLDMA_MOD_LINEAR }
    };
    assert(kira_wldma_negotiate(&table, linear_only_pairs, 1U, &fs_opts, &res) == KIRA_WLDMA_OK);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_RENDER);
    assert(res.fourcc == KIRA_WLDMA_FORMAT_ARGB8888);
    assert(res.modifier == KIRA_WLDMA_MOD_LINEAR);
    assert(res.mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR);
    assert(res.used_linear_fallback == true);
    assert(res.direct_scanout == false);
}

static void test_windowed_and_multigpu_and_preferences(void) {
    dev_t igpu = kira_wldma_dev_make(226U, 128U);
    dev_t dgpu = kira_wldma_dev_make(226U, 129U);

    kira_wldma_table_t table;
    assert(kira_wldma_table_init(&table, igpu) == KIRA_WLDMA_OK);

    size_t scanout_igpu = 0U, render_igpu = 0U, render_dgpu = 0U;
    assert(kira_wldma_table_add_tranche(
               &table, KIRA_WLDMA_TRANCHE_SCANOUT, igpu, KIRA_WLDMA_TRANCHE_FLAG_SCANOUT, &scanout_igpu) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_tranche(
               &table, KIRA_WLDMA_TRANCHE_RENDER, igpu, KIRA_WLDMA_TRANCHE_FLAG_NONE, &render_igpu) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_tranche(
               &table, KIRA_WLDMA_TRANCHE_RENDER, dgpu, KIRA_WLDMA_TRANCHE_FLAG_NONE, &render_dgpu) ==
           KIRA_WLDMA_OK);

    assert(kira_wldma_tranche_add_pair(
               &table, scanout_igpu, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_AMD_GFX11_64K_R_X_DCC) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               &table, render_igpu, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               &table, render_igpu, KIRA_WLDMA_FORMAT_ABGR2101010, KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               &table, render_dgpu, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_tranche_add_pair(
               &table, render_dgpu, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR) ==
           KIRA_WLDMA_OK);

    const kira_wldma_pair_t client_pairs[] = {
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_AMD_GFX11_64K_R_X_DCC },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC },
        { KIRA_WLDMA_FORMAT_ABGR2101010, KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC },
        { KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR }
    };

    /* Windowed (fullscreen_hint = false) with default opts=NULL prefers RENDER over SCANOUT */
    kira_wldma_result_t res;
    assert(kira_wldma_negotiate(&table, client_pairs, 4U, NULL, &res) == KIRA_WLDMA_OK);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_RENDER);
    assert(res.target_device == igpu);
    assert(res.direct_scanout == false);

    /* Multi-GPU: client on dgpu with allow_cross_device=false stays on dgpu */
    kira_wldma_negotiate_opts_t dgpu_opts = {
        .fullscreen_hint = true,
        .preferred_fourcc = 0U,
        .require_preferred_fourcc = false,
        .client_device = dgpu,
        .allow_cross_device = false
    };
    assert(kira_wldma_negotiate(&table, client_pairs, 4U, &dgpu_opts, &res) == KIRA_WLDMA_OK);
    assert(res.target_device == dgpu);
    assert(res.tranche_kind == KIRA_WLDMA_TRANCHE_RENDER);
    assert(res.modifier == KIRA_WLDMA_MOD_AMD_GFX10_RBPLUS_DCC);

    /* Preferred FourCC tie-break (10-bit HDR ABGR2101010 over XRGB8888 in same tier) */
    kira_wldma_negotiate_opts_t hdr_opts = {
        .fullscreen_hint = false,
        .preferred_fourcc = KIRA_WLDMA_FORMAT_ABGR2101010,
        .require_preferred_fourcc = false,
        .client_device = igpu,
        .allow_cross_device = false
    };
    assert(kira_wldma_negotiate(&table, client_pairs, 4U, &hdr_opts, &res) == KIRA_WLDMA_OK);
    assert(res.fourcc == KIRA_WLDMA_FORMAT_ABGR2101010);

    /* Required FourCC with no match returns NO_MATCH */
    kira_wldma_negotiate_opts_t req_nv12 = {
        .fullscreen_hint = true,
        .preferred_fourcc = KIRA_WLDMA_FORMAT_NV12,
        .require_preferred_fourcc = true,
        .client_device = 0,
        .allow_cross_device = true
    };
    assert(kira_wldma_negotiate(&table, client_pairs, 4U, &req_nv12, &res) ==
           KIRA_WLDMA_ERR_NO_MATCH);

    /* Invalid arguments */
    assert(kira_wldma_negotiate(NULL, client_pairs, 4U, NULL, &res) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_wldma_negotiate(&table, client_pairs, 0U, NULL, &res) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_wldma_negotiate(&table, client_pairs, 4U, NULL, NULL) == KIRA_WLDMA_ERR_INVALID_ARG);
}

static void test_plane_params_validator(void) {
    /* Valid 1920x1080 NV12 2-plane buffer (Y + subsampled interleaved UV) */
    const uint64_t nv12_y_bytes = 1920ULL * 1080ULL;
    const uint64_t nv12_uv_bytes = 1920ULL * 540ULL;
    const uint64_t nv12_total = nv12_y_bytes + nv12_uv_bytes;
    const kira_wldma_plane_desc_t nv12_ok[2] = {
        { .fd = 3, .plane_idx = 0U, .offset = 0U, .stride = 1920U, .size_bytes = nv12_total },
        { .fd = 3, .plane_idx = 1U, .offset = (uint32_t)nv12_y_bytes, .stride = 1920U, .size_bytes = nv12_total }
    };
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_ok, 2U) ==
           KIRA_WLDMA_OK);

    /* Valid P010 2-plane buffer (16-bit Y + 16-bit interleaved UV) */
    const uint64_t p010_y_bytes = 3840ULL * 1080ULL;
    const uint64_t p010_uv_bytes = 3840ULL * 540ULL;
    const kira_wldma_plane_desc_t p010_ok[2] = {
        { .fd = 4, .plane_idx = 0U, .offset = 0U, .stride = 3840U, .size_bytes = p010_y_bytes + p010_uv_bytes },
        { .fd = 4, .plane_idx = 1U, .offset = (uint32_t)p010_y_bytes, .stride = 3840U, .size_bytes = p010_y_bytes + p010_uv_bytes }
    };
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_P010, KIRA_WLDMA_MOD_LINEAR, p010_ok, 2U) ==
           KIRA_WLDMA_OK);

    /* Reject NV12 chroma plane too short by 1 byte */
    kira_wldma_plane_desc_t nv12_short[2] = { nv12_ok[0], nv12_ok[1] };
    nv12_short[1].size_bytes = nv12_total - 1ULL;
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_short, 2U) ==
           KIRA_WLDMA_ERR_OUT_OF_RANGE);

    /* Reject NV12 chroma stride below min_stride (half width instead of interleaved UV width) */
    kira_wldma_plane_desc_t nv12_bad_stride[2] = { nv12_ok[0], nv12_ok[1] };
    nv12_bad_stride[1].stride = 960U;
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_bad_stride, 2U) ==
           KIRA_WLDMA_ERR_INVALID_ARG);

    /* Reject duplicate plane_idx */
    kira_wldma_plane_desc_t nv12_dup[2] = { nv12_ok[0], nv12_ok[1] };
    nv12_dup[1].plane_idx = 0U;
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_dup, 2U) ==
           KIRA_WLDMA_ERR_INVALID_ARG);

    /* Reject zero width or height */
    assert(kira_wldma_validate_buffer_params(
               0U, 1080U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_ok, 2U) ==
           KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_wldma_validate_buffer_params(
               1920U, 0U, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, nv12_ok, 2U) ==
           KIRA_WLDMA_ERR_INVALID_ARG);

    /* Reject UINT32_MAX stride overflow */
    const kira_wldma_plane_desc_t stride_overflow = {
        .fd = 5,
        .plane_idx = 0U,
        .offset = 0U,
        .stride = UINT32_MAX,
        .size_bytes = 1920ULL * 1080ULL * 4ULL
    };
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, &stride_overflow, 1U) ==
           KIRA_WLDMA_ERR_OUT_OF_RANGE);

    /* Reject UINT32_MAX offset overflow */
    const kira_wldma_plane_desc_t offset_overflow = {
        .fd = 5,
        .plane_idx = 0U,
        .offset = UINT32_MAX,
        .stride = 1920U * 4U,
        .size_bytes = 1920ULL * 1080ULL * 4ULL
    };
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, &offset_overflow, 1U) ==
           KIRA_WLDMA_ERR_OUT_OF_RANGE);

    /* Reject width * bpp 32-bit wraparound (0x40000001 * 4 == 4 mod 2^32) */
    const kira_wldma_plane_desc_t width_bpp_wrap = {
        .fd = 5,
        .plane_idx = 0U,
        .offset = 0U,
        .stride = 4U,
        .size_bytes = 4096ULL
    };
    assert(kira_wldma_validate_buffer_params(
               0x40000001U, 1U, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, &width_bpp_wrap, 1U) ==
           KIRA_WLDMA_ERR_OUT_OF_RANGE);

    /* Reject negative fd */
    kira_wldma_plane_desc_t bad_fd = {
        .fd = -1, .plane_idx = 0U, .offset = 0U, .stride = 7680U, .size_bytes = 7680ULL * 1080ULL
    };
    assert(kira_wldma_validate_buffer_params(
               1920U, 1080U, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, &bad_fd, 1U) ==
           KIRA_WLDMA_ERR_INVALID_ARG);
}

static void test_atomic_wire_deserialize_and_dedup(void) {
    dev_t gpu0 = kira_wldma_dev_make(226U, 128U);
    kira_wldma_table_t table;
    build_standard_compositor_table(&table, gpu0);

    /* Snapshot the valid table before feeding corrupt wire data */
    kira_wldma_table_t snapshot = table;

    /* Serialize a 2-entry wire buffer, then corrupt the 2nd entry's padding */
    kira_wldma_table_t src;
    assert(kira_wldma_table_init(&src, gpu0) == KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_entry(&src, KIRA_WLDMA_FORMAT_XRGB8888, KIRA_WLDMA_MOD_LINEAR, NULL) ==
           KIRA_WLDMA_OK);
    assert(kira_wldma_table_add_entry(&src, KIRA_WLDMA_FORMAT_NV12, KIRA_WLDMA_MOD_LINEAR, NULL) ==
           KIRA_WLDMA_OK);

    uint8_t wire[3U * KIRA_WLDMA_WIRE_ENTRY_SIZE];
    size_t written = 0U;
    assert(kira_wldma_table_serialize_wire(&src, wire, sizeof(wire), &written) == KIRA_WLDMA_OK);
    assert(written == 2U * KIRA_WLDMA_WIRE_ENTRY_SIZE);

    /* Corrupt entry 1 (after entry 0 already parsed cleanly) */
    wire[KIRA_WLDMA_WIRE_ENTRY_SIZE + 4U] = 0xFFU;
    assert(kira_wldma_table_deserialize_wire(&table, wire, written) == KIRA_WLDMA_ERR_CORRUPT);

    /* Atomic guarantee: *table must be byte-for-byte identical to pre-call snapshot */
    assert(memcmp(&table, &snapshot, sizeof(table)) == 0);

    /* Restore entry 1 and append a duplicate of entry 0 as entry 2 -> deduplicated to 2 entries */
    wire[KIRA_WLDMA_WIRE_ENTRY_SIZE + 4U] = 0x00U;
    memcpy(wire + (2U * KIRA_WLDMA_WIRE_ENTRY_SIZE), wire, KIRA_WLDMA_WIRE_ENTRY_SIZE);
    assert(kira_wldma_table_deserialize_wire(&table, wire, 3U * KIRA_WLDMA_WIRE_ENTRY_SIZE) ==
           KIRA_WLDMA_OK);
    assert(table.entry_count == 2U);
    assert(table.entries[0].fourcc == KIRA_WLDMA_FORMAT_XRGB8888);
    assert(table.entries[0].modifier == KIRA_WLDMA_MOD_LINEAR);
    assert(table.entries[1].fourcc == KIRA_WLDMA_FORMAT_NV12);
    assert(table.entries[1].modifier == KIRA_WLDMA_MOD_LINEAR);
    assert(table.generation == snapshot.generation + 1U);
}

static void test_explicit_syncobj_fence_bridge(void) {
    kira_dmabuf_syncobj_t s;
    memset(&s, 0, sizeof(s));

    /* Advance before attach must fail */
    assert(kira_dmabuf_advance_syncobj(&s, 1ULL, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_advance_syncobj(NULL, 1ULL, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);

    /* Reject NULL, invalid FDs (< 0), and zero timeline points on attach */
    assert(kira_dmabuf_attach_syncobj(NULL, 10, 1ULL, 11, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_attach_syncobj(&s, -1, 1ULL, 11, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_attach_syncobj(&s, 10, 1ULL, -1, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_attach_syncobj(&s, -3, 1ULL, -4, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_attach_syncobj(&s, 10, 0ULL, 11, 1ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_attach_syncobj(&s, 10, 1ULL, 11, 0ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(s.explicit_sync_active == false);

    /* Valid explicit sync attach (including fd 0 as valid non-negative FD) */
    assert(kira_dmabuf_attach_syncobj(&s, 0, 1ULL, 7, 2ULL) == KIRA_WLDMA_OK);
    assert(s.acquire_syncobj_fd == 0);
    assert(s.acquire_point == 1ULL);
    assert(s.release_syncobj_fd == 7);
    assert(s.release_point == 2ULL);
    assert(s.explicit_sync_active == true);

    /* Valid monotonic advance */
    assert(kira_dmabuf_advance_syncobj(&s, 2ULL, 3ULL) == KIRA_WLDMA_OK);
    assert(s.acquire_point == 2ULL);
    assert(s.release_point == 3ULL);
    assert(kira_dmabuf_advance_syncobj(&s, 100ULL, 200ULL) == KIRA_WLDMA_OK);
    assert(s.acquire_point == 100ULL);
    assert(s.release_point == 200ULL);

    /* Reject zero timeline points on advance (state preserved) */
    assert(kira_dmabuf_advance_syncobj(&s, 0ULL, 201ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_advance_syncobj(&s, 101ULL, 0ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(s.acquire_point == 100ULL);
    assert(s.release_point == 200ULL);

    /* Reject non-monotonic point regression (equal or smaller) on either timeline */
    assert(kira_dmabuf_advance_syncobj(&s, 100ULL, 201ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_advance_syncobj(&s, 99ULL, 201ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_advance_syncobj(&s, 101ULL, 200ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(kira_dmabuf_advance_syncobj(&s, 101ULL, 199ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    assert(s.acquire_point == 100ULL);
    assert(s.release_point == 200ULL);

    /* Reject advance if FD was corrupted to negative */
    s.acquire_syncobj_fd = -1;
    assert(kira_dmabuf_advance_syncobj(&s, 101ULL, 201ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
    s.acquire_syncobj_fd = 0;
    s.release_syncobj_fd = -2;
    assert(kira_dmabuf_advance_syncobj(&s, 101ULL, 201ULL) == KIRA_WLDMA_ERR_INVALID_ARG);
}

int main(void) {
    test_dev_and_taxonomy();
    test_table_tranches_and_wire_codec();
    test_fullscreen_direct_scanout_and_fallbacks();
    test_windowed_and_multigpu_and_preferences();
    test_plane_params_validator();
    test_atomic_wire_deserialize_and_dedup();
    test_explicit_syncobj_fence_bridge();

    printf("PASS: test_wayland_dmabuf (7 suites: dev/taxonomy, table+wire codec, fullscreen scanout+fallback, windowed/multi-GPU/prefs, plane-params validator, atomic wire deserialize+dedup, explicit syncobj fence bridge)\n");
    return 0;
}
