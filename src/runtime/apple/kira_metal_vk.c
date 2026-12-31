#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_metal_vk.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_metal_vk_module
 *   requires:   non-NULL Metal/ArgumentBuffer descriptor and Vulkan target.
 *   ensures:    translates Metal argument-buffer & heap bindings to Vulkan with
 *               bounded descriptor indices.
 *   terminates: bounded by resource binding count.
 *   effects:    updates translation descriptor only.
 */

#define KIRA_METAL_SHADER_STAGE_ALL_MASK \
    ((uint32_t)(KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT | \
                KIRA_SHADER_STAGE_COMPUTE | KIRA_SHADER_STAGE_GEOMETRY | \
                KIRA_SHADER_STAGE_TESS_CTRL | KIRA_SHADER_STAGE_TESS_EVAL | \
                KIRA_SHADER_STAGE_MESH))

/* C11 compile-time stack-frame (< 64 KiB) and hugepage ABI guards */
_Static_assert(sizeof(kira_metal_cmd_packet_t) == 64U,
               "command packet must be 64 bytes");
_Static_assert(sizeof(kira_metal_device_t) < 65536U,
               "kira_metal_device_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_cmd_queue_t) < 65536U,
               "kira_metal_cmd_queue_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_cmd_buffer_t) < 65536U,
               "kira_metal_cmd_buffer_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_vk_trans_table_t) < 65536U,
               "kira_metal_vk_trans_table_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_vk_arena_t) < 65536U,
               "kira_metal_vk_arena_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_mtlb_t) < 65536U,
               "kira_metal_mtlb_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_residency_set_t) < 65536U,
               "kira_metal_residency_set_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_render_encoder_t) < 65536U,
               "kira_metal_render_encoder_t must be < 64 KiB");
_Static_assert(sizeof(kira_metal_compute_encoder_t) < 65536U,
               "kira_metal_compute_encoder_t must be < 64 KiB");
_Static_assert(KIRA_METAL_ARENA_SLAB_MIN_BYTES == KIRA_HUGEPAGE_SIZE,
               "arena slab minimum must be 2 MiB hugepage");
_Static_assert(KIRA_METAL_CMD_RING_MIN_BYTES == KIRA_HUGEPAGE_SIZE,
               "command ring minimum must be 2 MiB hugepage");
_Static_assert(KIRA_METAL_VK_MAX_TG_INVOCATIONS == 1024U,
               "compute threadgroup limit must be 1024");

/*
 * Contract: rd_u16_le
 *   requires:   p points to >= 2 readable bytes.
 *   ensures:    returns little-endian uint16_t.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/*
 * Contract: rd_u32_le
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: rd_u64_le
 *   requires:   p points to >= 8 readable bytes.
 *   ensures:    returns little-endian uint64_t.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4U) << 32);
}

/*
 * Contract: wr_u16_le
 *   requires:   p points to >= 2 writable bytes.
 *   ensures:    encodes v in little-endian at p[0..1].
 *   terminates: O(1)
 *   effects:    writes p[0..1].
 */
static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: wr_u32_le
 *   requires:   p points to >= 4 writable bytes.
 *   ensures:    encodes v in little-endian at p[0..3].
 *   terminates: O(1)
 *   effects:    writes p[0..3].
 */
static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: wr_u64_le
 *   requires:   p points to >= 8 writable bytes.
 *   ensures:    encodes v in little-endian at p[0..7].
 *   terminates: O(1)
 *   effects:    writes p[0..7].
 */
static void wr_u64_le(uint8_t *p, uint64_t v) {
    wr_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(p + 4U, (uint32_t)(v >> 32));
}

/*
 * Contract: range_ok
 *   requires:   none
 *   ensures:    returns true iff [off, off+sz) <= limit without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool range_ok(uint64_t off, uint64_t sz, uint64_t limit) {
    return off <= limit && sz <= (limit - off);
}

/*
 * Contract: section_range_ok
 *   requires:   none
 *   ensures:    returns true iff section lies in [header, limit) without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool section_range_ok(uint64_t off, uint64_t sz, uint64_t limit) {
    if (!range_ok(off, sz, limit)) {
        return false;
    }
    if (sz > 0U && off < (uint64_t)KIRA_METAL_MTLB_HEADER_SIZE) {
        return false;
    }
    return true;
}

/*
 * Contract: ranges_overlap_u64
 *   requires:   none
 *   ensures:    returns true iff two non-empty u64 intervals intersect.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ranges_overlap_u64(uint64_t a_start, uint64_t a_len,
                               uint64_t b_start, uint64_t b_len) {
    if (a_len == 0ULL || b_len == 0ULL) {
        return false;
    }
    if (a_start <= b_start) {
        return (b_start - a_start) < a_len;
    }
    return (a_start - b_start) < b_len;
}

/*
 * Contract: vk_set_max_index
 *   requires:   none
 *   ensures:    returns max binding index for vk_set or 0 if invalid.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t vk_set_max_index(uint32_t vk_set) {
    switch (vk_set) {
        case KIRA_METAL_VK_SET_BUFFERS:     return KIRA_METAL_MAX_BUFFERS;
        case KIRA_METAL_VK_SET_TEXTURES:    return KIRA_METAL_MAX_TEXTURES;
        case KIRA_METAL_VK_SET_SAMPLERS:    return KIRA_METAL_MAX_SAMPLERS;
        case KIRA_METAL_VK_SET_ARG_BUFFERS: return KIRA_METAL_MAX_ARG_BUFFERS;
        default:                            return 0U;
    }
}

/*
 * Contract: vk_desc_type_valid_for_set
 *   requires:   none
 *   ensures:    returns true iff dtype is permitted in vk_set.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool vk_desc_type_valid_for_set(uint32_t vk_set,
                                       kira_metal_vk_desc_type_t dtype) {
    switch (vk_set) {
        case KIRA_METAL_VK_SET_BUFFERS:
            return dtype == KIRA_METAL_VK_DESC_UNIFORM_BUFFER ||
                   dtype == KIRA_METAL_VK_DESC_STORAGE_BUFFER;
        case KIRA_METAL_VK_SET_TEXTURES:
            return dtype == KIRA_METAL_VK_DESC_SAMPLED_IMAGE ||
                   dtype == KIRA_METAL_VK_DESC_STORAGE_IMAGE;
        case KIRA_METAL_VK_SET_SAMPLERS:
            return dtype == KIRA_METAL_VK_DESC_SAMPLER;
        case KIRA_METAL_VK_SET_ARG_BUFFERS:
            return dtype == KIRA_METAL_VK_DESC_STORAGE_BUFFER;
        default:
            return false;
    }
}

/*
 * Contract: ranges_overlap_u32
 *   requires:   none
 *   ensures:    returns true iff two u32 intervals intersect.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool ranges_overlap_u32(uint32_t a_start, uint32_t a_len,
                               uint32_t b_start, uint32_t b_len) {
    uint64_t a_end = (uint64_t)a_start + (uint64_t)a_len;
    uint64_t b_end = (uint64_t)b_start + (uint64_t)b_len;
    return (uint64_t)a_start < b_end && (uint64_t)b_start < a_end;
}

/*
 * Contract: vk_layout_validate
 *   requires:   layout != NULL.
 *   ensures:    returns KIRA_METAL_OK iff all bindings, sets, and counts are valid.
 *   terminates: O(binding_count^2)
 *   effects:    none (pure)
 */
static int vk_layout_validate(const kira_metal_vk_layout_t *layout) {
    uint32_t actual_counts[KIRA_METAL_VK_SET_COUNT] = { 0U, 0U, 0U, 0U };
    uint32_t slot_totals[KIRA_METAL_VK_SET_COUNT]   = { 0U, 0U, 0U, 0U };

    if (layout == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (layout->api != KIRA_SHADER_API_METAL_VK) {
        return KIRA_METAL_ERR_BAD_BINDING;
    }
    if (layout->binding_count > KIRA_METAL_MAX_LAYOUT_BINDINGS) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    for (uint32_t i = 0U; i < layout->binding_count; i++) {
        const kira_metal_vk_binding_t *b = &layout->bindings[i];
        uint32_t max_idx = vk_set_max_index(b->vk_set);

        if (max_idx == 0U ||
            !vk_desc_type_valid_for_set(b->vk_set, b->vk_desc_type) ||
            b->stage_mask == 0U ||
            (b->stage_mask & ~KIRA_METAL_SHADER_STAGE_ALL_MASK) != 0U ||
            b->descriptor_count == 0U ||
            b->vk_binding >= max_idx ||
            b->descriptor_count > max_idx - b->vk_binding ||
            b->descriptor_count > max_idx - slot_totals[b->vk_set]) {
            return KIRA_METAL_ERR_BAD_BINDING;
        }

        for (uint32_t j = 0U; j < i; j++) {
            const kira_metal_vk_binding_t *prev = &layout->bindings[j];
            if (prev->vk_set == b->vk_set &&
                ranges_overlap_u32(prev->vk_binding, prev->descriptor_count,
                                   b->vk_binding, b->descriptor_count)) {
                return KIRA_METAL_ERR_DUP_BINDING;
            }
        }

        actual_counts[b->vk_set]++;
        slot_totals[b->vk_set] += b->descriptor_count;
    }

    for (uint32_t s = 0U; s < KIRA_METAL_VK_SET_COUNT; s++) {
        if (layout->set_counts[s] != actual_counts[s]) {
            return KIRA_METAL_ERR_BAD_BINDING;
        }
    }

    return KIRA_METAL_OK;
}

/*
 * Contract: mtlb_fn_name_chars_valid
 *   requires:   name != NULL when len > 0.
 *   ensures:    returns true iff all bytes are printable ASCII (>= 0x20, != 0x7F).
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool mtlb_fn_name_chars_valid(const uint8_t *name, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (name[i] < 0x20U || name[i] == 0x7FU) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: mtlb_parse_header
 *   requires:   buf != NULL, h != NULL.
 *   ensures:    validates magic, file_size <= buf_len, section bounds, and non-overlapping
 *               non-empty sections; zeroes *h on error.
 *   terminates: O(1)
 *   effects:    writes *h only.
 */
static int mtlb_parse_header(const uint8_t *buf,
                             size_t buf_len,
                             kira_metal_mtlb_header_t *h) {
    uint64_t offs[4];
    uint64_t szs[4];

    if (buf == NULL || h == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(h, 0, sizeof(*h));

    if (buf_len < KIRA_METAL_MTLB_HEADER_SIZE) {
        return KIRA_METAL_ERR_TRUNCATED;
    }
    if (rd_u32_le(buf) != KIRA_METAL_MTLB_MAGIC) {
        return KIRA_METAL_ERR_MAGIC;
    }

    h->ver_major         = rd_u16_le(buf + 0x04U);
    h->ver_minor         = rd_u16_le(buf + 0x06U);
    h->flags             = rd_u16_le(buf + 0x08U);
    h->os_type           = buf[0x0AU];
    h->os_ver_major      = buf[0x0BU];
    h->file_size         = rd_u64_le(buf + 0x10U);
    h->fn_list_offset    = rd_u64_le(buf + 0x18U);
    h->fn_list_size      = rd_u64_le(buf + 0x20U);
    h->public_md_offset  = rd_u64_le(buf + 0x28U);
    h->public_md_size    = rd_u64_le(buf + 0x30U);
    h->private_md_offset = rd_u64_le(buf + 0x38U);
    h->private_md_size   = rd_u64_le(buf + 0x40U);
    h->bitcode_offset    = rd_u64_le(buf + 0x48U);
    h->bitcode_size      = rd_u64_le(buf + 0x50U);

    if (h->file_size < KIRA_METAL_MTLB_HEADER_SIZE || h->file_size > (uint64_t)buf_len) {
        memset(h, 0, sizeof(*h));
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (!section_range_ok(h->fn_list_offset, h->fn_list_size, h->file_size) ||
        !section_range_ok(h->public_md_offset, h->public_md_size, h->file_size) ||
        !section_range_ok(h->private_md_offset, h->private_md_size, h->file_size) ||
        !section_range_ok(h->bitcode_offset, h->bitcode_size, h->file_size)) {
        memset(h, 0, sizeof(*h));
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (h->fn_list_size < 4U) {
        memset(h, 0, sizeof(*h));
        return KIRA_METAL_ERR_TRUNCATED;
    }

    offs[0] = h->fn_list_offset;    szs[0] = h->fn_list_size;
    offs[1] = h->public_md_offset;  szs[1] = h->public_md_size;
    offs[2] = h->private_md_offset; szs[2] = h->private_md_size;
    offs[3] = h->bitcode_offset;    szs[3] = h->bitcode_size;
    for (size_t i = 0U; i < 4U; i++) {
        for (size_t j = i + 1U; j < 4U; j++) {
            if (ranges_overlap_u64(offs[i], szs[i], offs[j], szs[j])) {
                memset(h, 0, sizeof(*h));
                return KIRA_METAL_ERR_BOUNDS;
            }
        }
    }

    return KIRA_METAL_OK;
}

/*
 * Contract: mtlb_parse_fn_record
 *   requires:   fn_sec != NULL, h != NULL, fn != NULL, pos_io != NULL.
 *   ensures:    parses one function record at *pos_io, advances *pos_io to rec_end,
 *               and validates NAME, TYPE, HASH, MDSZ, OFFT, ENDT, and section bounds.
 *   terminates: bounded by rec_size <= fn_rem.
 *   effects:    writes *fn and *pos_io.
 */
static int mtlb_parse_fn_record(const uint8_t *fn_sec,
                                uint64_t fn_rem,
                                const kira_metal_mtlb_header_t *h,
                                size_t *pos_io,
                                kira_metal_fn_entry_t *fn) {
    size_t pos = *pos_io;
    uint32_t rec_size;
    size_t rec_end;
    size_t cur;
    bool has_name = false;
    bool has_type = false;
    bool has_mdsz = false;
    bool has_offt = false;
    bool has_endt = false;

    memset(fn, 0, sizeof(*fn));
    if (fn_rem - (uint64_t)pos < 4ULL) {
        return KIRA_METAL_ERR_TRUNCATED;
    }
    rec_size = rd_u32_le(fn_sec + pos);
    if (rec_size < 8U || (uint64_t)rec_size > fn_rem - (uint64_t)pos) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    rec_end = pos + (size_t)rec_size;
    cur = pos + 4U;

    while (rec_end - cur >= 4U) {
        uint32_t tag = rd_u32_le(fn_sec + cur);
        uint16_t tlen;
        cur += 4U;

        /* "ENDT" terminates a function record */
        if (tag == 0x54444E45U) {
            has_endt = true;
            break;
        }
        if (rec_end - cur < 2U) {
            return KIRA_METAL_ERR_TRUNCATED;
        }
        tlen = rd_u16_le(fn_sec + cur);
        cur += 2U;
        if ((size_t)tlen > rec_end - cur) {
            return KIRA_METAL_ERR_BOUNDS;
        }

        if (tag == 0x454D414EU) { /* "NAME" */
            size_t copy_len;
            if (has_name || tlen == 0U || tlen > KIRA_METAL_FN_NAME_MAX) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            copy_len = (size_t)tlen;
            if (fn_sec[cur + copy_len - 1U] == '\0') {
                copy_len--;
            }
            if (copy_len == 0U || copy_len >= KIRA_METAL_FN_NAME_MAX ||
                memchr(fn_sec + cur, '\0', copy_len) != NULL ||
                !mtlb_fn_name_chars_valid(fn_sec + cur, copy_len)) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            memcpy(fn->name, fn_sec + cur, copy_len);
            fn->name[copy_len] = '\0';
            has_name = true;
        } else if (tag == 0x45505954U) { /* "TYPE" */
            uint8_t ftype;
            if (has_type || tlen != 1U) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            ftype = fn_sec[cur];
            if (ftype > (uint8_t)KIRA_METAL_FN_OBJECT) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            fn->type = (kira_metal_fn_type_t)ftype;
            has_type = true;
        } else if (tag == 0x48534148U) { /* "HASH" */
            if (fn->has_hash || tlen != 32U) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            memcpy(fn->air_hash, fn_sec + cur, 32U);
            fn->has_hash = true;
        } else if (tag == 0x5A53444DU) { /* "MDSZ" */
            if (has_mdsz || tlen != 8U) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            fn->bitcode_size = rd_u64_le(fn_sec + cur);
            has_mdsz = true;
        } else if (tag == 0x5446464FU) { /* "OFFT" */
            if (has_offt || tlen != 24U) {
                return KIRA_METAL_ERR_BAD_RECORD;
            }
            fn->public_md_off  = rd_u64_le(fn_sec + cur + 0U);
            fn->private_md_off = rd_u64_le(fn_sec + cur + 8U);
            fn->bitcode_off    = rd_u64_le(fn_sec + cur + 16U);
            has_offt = true;
        }
        cur += (size_t)tlen;
    }

    if (!has_endt || !has_name || !has_type) {
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    if (fn->public_md_off > h->public_md_size ||
        fn->private_md_off > h->private_md_size ||
        fn->bitcode_off > h->bitcode_size ||
        (fn->bitcode_size > 0U &&
         !range_ok(fn->bitcode_off, fn->bitcode_size, h->bitcode_size))) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    *pos_io = rec_end;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_mtlb_parse
 *   requires:   buf != NULL, out_lib != NULL.
 *   ensures:    parses .metallib header and <= KIRA_METAL_MAX_FUNCTIONS records;
 *               zeroes *out_lib on error.
 *   terminates: O(fn_count^2)
 *   effects:    writes *out_lib.
 */
int kira_metal_mtlb_parse(const uint8_t *buf,
                          size_t buf_len,
                          kira_metal_mtlb_t *out_lib) {
    kira_metal_mtlb_header_t *h;
    const uint8_t *fn_sec;
    uint64_t fn_rem;
    uint32_t fn_count;
    size_t pos;
    int err;

    if (buf == NULL || out_lib == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(out_lib, 0, sizeof(*out_lib));

    h = &out_lib->header;
    err = mtlb_parse_header(buf, buf_len, h);
    if (err != KIRA_METAL_OK) {
        goto fail;
    }

    fn_sec   = buf + (size_t)h->fn_list_offset;
    fn_rem   = h->fn_list_size;
    fn_count = rd_u32_le(fn_sec);
    if (fn_count > KIRA_METAL_MAX_FUNCTIONS) {
        err = KIRA_METAL_ERR_TOO_MANY;
        goto fail;
    }

    pos = 4U;
    for (uint32_t i = 0U; i < fn_count; i++) {
        kira_metal_fn_entry_t *fn = &out_lib->functions[i];
        err = mtlb_parse_fn_record(fn_sec, fn_rem, h, &pos, fn);
        if (err != KIRA_METAL_OK) {
            goto fail;
        }
        for (uint32_t j = 0U; j < i; j++) {
            if (strcmp(out_lib->functions[j].name, fn->name) == 0) {
                err = KIRA_METAL_ERR_BAD_RECORD;
                goto fail;
            }
        }
    }

    out_lib->fn_count = fn_count;
    return KIRA_METAL_OK;

fail:
    memset(out_lib, 0, sizeof(*out_lib));
    return err;
}

/*
 * Contract: kira_metal_vk_map_descriptors
 *   requires:   out_layout != NULL, (in_bindings != NULL || count == 0).
 *   ensures:    maps Metal bindings to non-overlapping Vulkan descriptor sets.
 *   terminates: O(count^2)
 *   effects:    writes *out_layout.
 */
int kira_metal_vk_map_descriptors(const kira_metal_binding_t *in_bindings,
                                  size_t count,
                                  kira_metal_vk_layout_t *out_layout) {
    uint32_t set_slot_totals[KIRA_METAL_VK_SET_COUNT] = { 0U, 0U, 0U, 0U };
    int err = KIRA_METAL_OK;

    if (out_layout == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(out_layout, 0, sizeof(*out_layout));

    if (count > 0U && in_bindings == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (count > KIRA_METAL_MAX_LAYOUT_BINDINGS) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    out_layout->api = KIRA_SHADER_API_METAL_VK;

    for (size_t i = 0U; i < count; i++) {
        const kira_metal_binding_t *in = &in_bindings[i];
        kira_metal_vk_binding_t *out = &out_layout->bindings[i];
        uint32_t vk_set;
        uint32_t max_idx;
        kira_metal_vk_desc_type_t dtype;

        if (in->array_count == 0U || in->stage_mask == 0U ||
            (in->stage_mask & ~KIRA_METAL_SHADER_STAGE_ALL_MASK) != 0U) {
            err = KIRA_METAL_ERR_BAD_BINDING;
            goto fail;
        }

        switch (in->kind) {
            case KIRA_METAL_RES_BUFFER:
                vk_set  = KIRA_METAL_VK_SET_BUFFERS;
                max_idx = KIRA_METAL_MAX_BUFFERS;
                dtype   = in->read_write ? KIRA_METAL_VK_DESC_STORAGE_BUFFER
                                         : KIRA_METAL_VK_DESC_UNIFORM_BUFFER;
                break;
            case KIRA_METAL_RES_TEXTURE:
                vk_set  = KIRA_METAL_VK_SET_TEXTURES;
                max_idx = KIRA_METAL_MAX_TEXTURES;
                dtype   = in->read_write ? KIRA_METAL_VK_DESC_STORAGE_IMAGE
                                         : KIRA_METAL_VK_DESC_SAMPLED_IMAGE;
                break;
            case KIRA_METAL_RES_SAMPLER:
                if (in->read_write) {
                    err = KIRA_METAL_ERR_BAD_BINDING;
                    goto fail;
                }
                vk_set  = KIRA_METAL_VK_SET_SAMPLERS;
                max_idx = KIRA_METAL_MAX_SAMPLERS;
                dtype   = KIRA_METAL_VK_DESC_SAMPLER;
                break;
            case KIRA_METAL_RES_ARG_BUFFER:
                vk_set  = KIRA_METAL_VK_SET_ARG_BUFFERS;
                max_idx = KIRA_METAL_MAX_ARG_BUFFERS;
                dtype   = KIRA_METAL_VK_DESC_STORAGE_BUFFER;
                break;
            default:
                err = KIRA_METAL_ERR_BAD_BINDING;
                goto fail;
        }

        if (in->metal_index >= max_idx ||
            in->array_count > max_idx - in->metal_index ||
            in->array_count > max_idx - set_slot_totals[vk_set] ||
            out_layout->set_counts[vk_set] >= max_idx) {
            err = KIRA_METAL_ERR_BAD_BINDING;
            goto fail;
        }

        /* Reject duplicate or overlapping (set, binding..binding+count) ranges */
        for (size_t j = 0U; j < i; j++) {
            const kira_metal_vk_binding_t *prev = &out_layout->bindings[j];
            if (prev->vk_set == vk_set &&
                ranges_overlap_u32(prev->vk_binding, prev->descriptor_count,
                                   in->metal_index, in->array_count)) {
                err = KIRA_METAL_ERR_DUP_BINDING;
                goto fail;
            }
        }

        out->vk_set           = vk_set;
        out->vk_binding       = in->metal_index;
        out->vk_desc_type     = dtype;
        out->stage_mask       = in->stage_mask;
        out->descriptor_count = in->array_count;
        out_layout->set_counts[vk_set]++;
        set_slot_totals[vk_set] += in->array_count;
    }

    out_layout->binding_count = (uint32_t)count;
    return KIRA_METAL_OK;

fail:
    memset(out_layout, 0, sizeof(*out_layout));
    return err;
}

/*
 * Contract: map_stage_bits
 *   requires:   none
 *   ensures:    maps Metal stage mask to Vulkan Sync2 stage2 bits.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t map_stage_bits(uint32_t metal_stages) {
    uint64_t out = KIRA_VK_STAGE2_NONE;
    if ((metal_stages & KIRA_METAL_STAGE_VERTEX) != 0U) {
        out |= KIRA_VK_STAGE2_VERTEX_SHADER;
    }
    if ((metal_stages & KIRA_METAL_STAGE_FRAGMENT) != 0U) {
        out |= KIRA_VK_STAGE2_FRAGMENT_SHADER | KIRA_VK_STAGE2_COLOR_ATTACH;
    }
    if ((metal_stages & KIRA_METAL_STAGE_COMPUTE) != 0U) {
        out |= KIRA_VK_STAGE2_COMPUTE_SHADER;
    }
    if ((metal_stages & KIRA_METAL_STAGE_BLIT) != 0U) {
        out |= KIRA_VK_STAGE2_COPY;
    }
    if ((metal_stages & KIRA_METAL_STAGE_ACCEL_STRUCT) != 0U) {
        out |= KIRA_VK_STAGE2_ACCEL_BUILD;
    }
    return out;
}

/*
 * Contract: map_access_bits
 *   requires:   none
 *   ensures:    maps Metal access mask to Vulkan Sync2 access2 bits.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t map_access_bits(uint32_t metal_access) {
    uint64_t out = KIRA_VK_ACCESS2_NONE;
    if ((metal_access & KIRA_METAL_ACCESS_READ) != 0U) {
        out |= KIRA_VK_ACCESS2_SHADER_READ;
    }
    if ((metal_access & KIRA_METAL_ACCESS_WRITE) != 0U) {
        out |= KIRA_VK_ACCESS2_SHADER_WRITE;
    }
    if ((metal_access & KIRA_METAL_ACCESS_SAMPLED) != 0U) {
        out |= KIRA_VK_ACCESS2_SAMPLED_READ;
    }
    if ((metal_access & KIRA_METAL_ACCESS_RENDER_TGT) != 0U) {
        out |= KIRA_VK_ACCESS2_COLOR_WRITE;
    }
    if ((metal_access & KIRA_METAL_ACCESS_TRANSFER_RD) != 0U) {
        out |= KIRA_VK_ACCESS2_TRANSFER_READ;
    }
    if ((metal_access & KIRA_METAL_ACCESS_TRANSFER_WR) != 0U) {
        out |= KIRA_VK_ACCESS2_TRANSFER_WRITE;
    }
    return out;
}

/*
 * Contract: metal_stage_access_compatible
 *   requires:   none
 *   ensures:    returns true iff metal_access bits are valid for metal_stages.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool metal_stage_access_compatible(uint32_t metal_stages,
                                          uint32_t metal_access) {
    const uint32_t shader_stages =
        KIRA_METAL_STAGE_VERTEX | KIRA_METAL_STAGE_FRAGMENT |
        KIRA_METAL_STAGE_COMPUTE;
    const uint32_t shader_or_as_stages =
        shader_stages | KIRA_METAL_STAGE_ACCEL_STRUCT;

    if ((metal_access & KIRA_METAL_ACCESS_RENDER_TGT) != 0U &&
        (metal_stages & KIRA_METAL_STAGE_FRAGMENT) == 0U) {
        return false;
    }
    if ((metal_access & (KIRA_METAL_ACCESS_TRANSFER_RD |
                         KIRA_METAL_ACCESS_TRANSFER_WR)) != 0U &&
        (metal_stages & KIRA_METAL_STAGE_BLIT) == 0U) {
        return false;
    }
    if ((metal_access & KIRA_METAL_ACCESS_SAMPLED) != 0U &&
        (metal_stages & shader_stages) == 0U) {
        return false;
    }
    if ((metal_access & (KIRA_METAL_ACCESS_READ |
                         KIRA_METAL_ACCESS_WRITE)) != 0U &&
        (metal_stages & shader_or_as_stages) == 0U) {
        return false;
    }
    return true;
}

/*
 * Contract: kira_metal_vk_translate_barrier
 *   requires:   out_barrier != NULL.
 *   ensures:    translates validated Metal src/dst stages & access to Sync2 barrier.
 *   terminates: O(1)
 *   effects:    writes *out_barrier.
 */
int kira_metal_vk_translate_barrier(uint32_t src_metal_stages,
                                    uint32_t src_metal_access,
                                    uint32_t dst_metal_stages,
                                    uint32_t dst_metal_access,
                                    kira_metal_vk_barrier_t *out_barrier) {
    uint64_t src_stages;
    uint64_t dst_stages;

    if (out_barrier == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(out_barrier, 0, sizeof(*out_barrier));

    if (src_metal_stages == 0U || dst_metal_stages == 0U ||
        (src_metal_stages & ~KIRA_METAL_STAGE_ALL_MASK) != 0U ||
        (dst_metal_stages & ~KIRA_METAL_STAGE_ALL_MASK) != 0U ||
        (src_metal_access & ~KIRA_METAL_ACCESS_ALL_MASK) != 0U ||
        (dst_metal_access & ~KIRA_METAL_ACCESS_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }
    if (!metal_stage_access_compatible(src_metal_stages, src_metal_access) ||
        !metal_stage_access_compatible(dst_metal_stages, dst_metal_access)) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    src_stages = map_stage_bits(src_metal_stages);
    dst_stages = map_stage_bits(dst_metal_stages);
    if (src_stages == KIRA_VK_STAGE2_NONE || dst_stages == KIRA_VK_STAGE2_NONE) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    out_barrier->src_stage_mask  = src_stages;
    out_barrier->src_access_mask = map_access_bits(src_metal_access);
    out_barrier->dst_stage_mask  = dst_stages;
    out_barrier->dst_access_mask = map_access_bits(dst_metal_access);
    return KIRA_METAL_OK;
}

/*
 * Contract: ascii_lower
 *   requires:   none
 *   ensures:    returns lowercase ASCII equivalent of c.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

/*
 * Contract: str_contains_ci
 *   requires:   none
 *   ensures:    case-insensitive ASCII substring search.
 *   terminates: O(|haystack| * |needle|)
 *   effects:    none (pure)
 */
static bool str_contains_ci(const char *haystack, const char *needle) {
    size_t hlen, nlen;
    if (haystack == NULL || needle == NULL) {
        return false;
    }
    hlen = strlen(haystack);
    nlen = strlen(needle);
    if (nlen == 0U || nlen > hlen) {
        return false;
    }
    for (size_t i = 0U; i <= hlen - nlen; i++) {
        size_t j = 0U;
        while (j < nlen && ascii_lower(haystack[i + j]) == ascii_lower(needle[j])) {
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_metal_vk_is_software_renderer
 *   requires:   none
 *   ensures:    returns true iff vendor_id or driver_name indicates software Vulkan.
 *   terminates: O(|driver_name|)
 *   effects:    none (pure)
 */
bool kira_metal_vk_is_software_renderer(uint32_t vendor_id, const char *driver_name) {
    if (vendor_id == KIRA_GPU_VENDOR_LLVMPIPE) {
        return true;
    }
    if (driver_name == NULL) {
        return false;
    }
    return str_contains_ci(driver_name, "llvmpipe") ||
           str_contains_ci(driver_name, "lavapipe") ||
           str_contains_ci(driver_name, "softpipe") ||
           str_contains_ci(driver_name, "swiftshader");
}

/*
 * Contract: fnv1a_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    updates 64-bit FNV-1a hash over data[0..len-1].
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static uint64_t fnv1a_update(uint64_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: rotl64
 *   requires:   none
 *   ensures:    returns 64-bit left rotation of x by (r & 63).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t rotl64(uint64_t x, unsigned r) {
    r &= 63U;
    return (r == 0U) ? x : ((x << r) | (x >> (64U - r)));
}

/*
 * Contract: mix_l2_word
 *   requires:   st != NULL (4 words).
 *   ensures:    mixes w into 256-bit ARX state st[0..3].
 *   terminates: O(1)
 *   effects:    mutates st[0..3].
 */
static void mix_l2_word(uint64_t st[4], uint64_t w) {
    st[0] += w;
    st[1] ^= rotl64(st[0], 13U) ^ 0x9E3779B97F4A7C15ULL;
    st[2] += st[1];
    st[3] ^= rotl64(st[2], 29U) ^ 0xBF58476D1CE4E5B9ULL;
    st[0] ^= rotl64(st[3], 43U);
    st[1] += st[0];
    st[2] ^= rotl64(st[1], 17U);
    st[3] += st[2];
}

/*
 * Contract: kira_metal_vk_derive_cache_key
 *   requires:   fn != NULL, layout != NULL, out_key != NULL.
 *   ensures:    derives L1 FNV-1a + L2 256-bit cache key; zeroes *out_key on error.
 *   terminates: O(binding_count + |driver_name|)
 *   effects:    writes *out_key.
 */
int kira_metal_vk_derive_cache_key(const kira_metal_fn_entry_t *fn,
                                   const kira_metal_vk_layout_t *layout,
                                   uint32_t vendor_id,
                                   uint32_t driver_version,
                                   const char *driver_name,
                                   kira_metal_vk_cache_key_t *out_key) {
    uint64_t l1 = 14695981039346656037ULL; /* FNV-1a 64-bit offset basis */
    uint64_t st[4] = {
        0x6A09E667F3BCC908ULL,
        0xBB67AE8584CAA73BULL,
        0x3C6EF372FE94F82BULL,
        0xA54FF53A5F1D36F1ULL
    };
    uint32_t api_tag = (uint32_t)KIRA_SHADER_API_METAL_VK;
    uint32_t fn_type;
    size_t nlen;
    size_t dlen;
    int layout_rc;

    if (out_key != NULL) {
        memset(out_key, 0, sizeof(*out_key));
    }
    if (fn == NULL || layout == NULL || out_key == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }

    layout_rc = vk_layout_validate(layout);
    if (layout_rc != KIRA_METAL_OK) {
        return layout_rc;
    }

    nlen = strnlen(fn->name, sizeof(fn->name));
    if (nlen == 0U || nlen == sizeof(fn->name)) {
        return KIRA_METAL_ERR_ARGS;
    }
    fn_type = (uint32_t)fn->type;
    if (fn_type > (uint32_t)KIRA_METAL_FN_OBJECT) {
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    dlen = (driver_name != NULL) ? strlen(driver_name) : 0U;

    /* L1 FNV-1a: API + function name + type + AIR hash + layout bindings */
    l1 = fnv1a_update(l1, &api_tag, sizeof(api_tag));
    l1 = fnv1a_update(l1, fn->name, nlen);
    l1 = fnv1a_update(l1, &fn_type, sizeof(fn_type));
    l1 = fnv1a_update(l1, fn->air_hash, sizeof(fn->air_hash));
    l1 = fnv1a_update(l1, &layout->binding_count, sizeof(layout->binding_count));
    for (uint32_t i = 0U; i < layout->binding_count; i++) {
        uint32_t packed[5] = {
            layout->bindings[i].vk_set,
            layout->bindings[i].vk_binding,
            (uint32_t)layout->bindings[i].vk_desc_type,
            layout->bindings[i].stage_mask,
            layout->bindings[i].descriptor_count
        };
        l1 = fnv1a_update(l1, packed, sizeof(packed));
    }

    /* L2 256-bit SHA-like ARX compression: L1 + AIR hash + GPU/driver identity */
    mix_l2_word(st, l1);
    mix_l2_word(st, ((uint64_t)vendor_id << 32) | (uint64_t)driver_version);
    for (size_t i = 0U; i < 4U; i++) {
        mix_l2_word(st, rd_u64_le(fn->air_hash + i * 8U));
    }
    if (dlen > 0U) {
        uint64_t dh = fnv1a_update(14695981039346656037ULL, driver_name, dlen);
        mix_l2_word(st, dh);
    }
    /* Final avalanche rounds */
    for (unsigned r = 0U; r < 4U; r++) {
        mix_l2_word(st, (uint64_t)api_tag ^ ((uint64_t)r << 48));
    }

    out_key->api = KIRA_SHADER_API_METAL_VK;
    out_key->l1_fnv1a = l1;
    memcpy(out_key->l2_digest, st, sizeof(st));
    out_key->llvmpipe_gl_fallback = kira_metal_vk_is_software_renderer(vendor_id, driver_name);
    return KIRA_METAL_OK;
}

/* ============================================================================
 * Module A: Staged MTLResidencySet & Parent-Heap Propagation (0 B .bss)
 * ============================================================================ */

/*
 * Contract: kira_metal_residency_init
 *   requires:   set != NULL.
 *   ensures:    zeroes and initializes *set.
 *   terminates: O(1)
 *   effects:    writes *set.
 */
int kira_metal_residency_init(kira_metal_residency_set_t *set) {
    if (set == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(set, 0, sizeof(*set));
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_residency_stage_add
 *   requires:   set != NULL, gpu_res_id != 0.
 *   ensures:    stages resource addition or rejects sparse allocations.
 *   terminates: O(entry_count)
 *   effects:    mutates *set.
 */
int kira_metal_residency_stage_add(kira_metal_residency_set_t *set,
                                    uint64_t gpu_res_id,
                                    uint64_t heap_id,
                                    kira_metal_alloc_kind_t kind) {
    if (set == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (kind == KIRA_METAL_ALLOC_SPARSE) {
        return KIRA_METAL_ERR_SPARSE_REJECTED;
    }
    if (gpu_res_id == 0ULL ||
        (unsigned)kind > (unsigned)KIRA_METAL_ALLOC_SPARSE ||
        (kind == KIRA_METAL_ALLOC_HEAP && heap_id != 0ULL)) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (set->entry_count > KIRA_METAL_MAX_RESIDENCY_ALLOCS) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    for (uint32_t i = 0U; i < set->entry_count; i++) {
        kira_metal_residency_entry_t *e = &set->entries[i];
        if (e->gpu_res_id == gpu_res_id) {
            if (e->heap_id != heap_id || e->kind != kind) {
                return KIRA_METAL_ERR_ARGS;
            }
            if (e->staged_op == (uint8_t)KIRA_METAL_RES_OP_PENDING_REMOVE) {
                e->staged_op = (uint8_t)KIRA_METAL_RES_OP_COMMITTED;
            }
            return KIRA_METAL_OK;
        }
    }

    if (set->entry_count >= KIRA_METAL_MAX_RESIDENCY_ALLOCS) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    set->entries[set->entry_count] = (kira_metal_residency_entry_t){
        .gpu_res_id = gpu_res_id,
        .heap_id    = heap_id,
        .kind       = kind,
        .staged_op  = (uint8_t)KIRA_METAL_RES_OP_PENDING_ADD
    };
    set->entry_count++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_residency_stage_remove
 *   requires:   set != NULL, gpu_res_id != 0.
 *   ensures:    marks committed entry pending-remove or cancels pending-add.
 *   terminates: O(entry_count)
 *   effects:    mutates *set.
 */
int kira_metal_residency_stage_remove(kira_metal_residency_set_t *set,
                                       uint64_t gpu_res_id) {
    if (set == NULL || gpu_res_id == 0ULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (set->entry_count > KIRA_METAL_MAX_RESIDENCY_ALLOCS) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    for (uint32_t i = 0U; i < set->entry_count; i++) {
        kira_metal_residency_entry_t *e = &set->entries[i];
        if (e->gpu_res_id == gpu_res_id) {
            if (e->staged_op == (uint8_t)KIRA_METAL_RES_OP_PENDING_ADD) {
                for (uint32_t j = i + 1U; j < set->entry_count; j++) {
                    set->entries[j - 1U] = set->entries[j];
                }
                set->entry_count--;
                memset(&set->entries[set->entry_count], 0,
                       sizeof(set->entries[0]));
            } else {
                e->staged_op = (uint8_t)KIRA_METAL_RES_OP_PENDING_REMOVE;
            }
            return KIRA_METAL_OK;
        }
    }

    return KIRA_METAL_ERR_NOT_RESIDENT;
}

/*
 * Contract: kira_metal_residency_commit
 *   requires:   set != NULL.
 *   ensures:    compacts pending removals, commits additions, increments commit_gen.
 *   terminates: O(entry_count)
 *   effects:    mutates *set.
 */
int kira_metal_residency_commit(kira_metal_residency_set_t *set,
                                 bool request_resident) {
    uint32_t write_idx = 0U;

    if (set == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (set->entry_count > KIRA_METAL_MAX_RESIDENCY_ALLOCS) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    for (uint32_t i = 0U; i < set->entry_count; i++) {
        kira_metal_residency_entry_t e = set->entries[i];
        if (e.staged_op == (uint8_t)KIRA_METAL_RES_OP_PENDING_REMOVE) {
            continue;
        }
        e.staged_op = (uint8_t)KIRA_METAL_RES_OP_COMMITTED;
        set->entries[write_idx++] = e;
    }
    if (write_idx < set->entry_count) {
        memset(&set->entries[write_idx], 0,
               (size_t)(set->entry_count - write_idx) * sizeof(set->entries[0]));
    }
    set->entry_count = write_idx;
    set->resident = request_resident;
    set->commit_gen++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_residency_contains
 *   requires:   none
 *   ensures:    returns true iff resource or parent heap is committed & resident.
 *   terminates: O(entry_count)
 *   effects:    none (pure)
 */
bool kira_metal_residency_contains(const kira_metal_residency_set_t *set,
                                   uint64_t gpu_res_id,
                                   uint64_t heap_id) {
    uint32_t count;

    if (set == NULL || !set->resident || set->commit_gen == 0ULL ||
        gpu_res_id == 0ULL) {
        return false;
    }

    count = set->entry_count;
    if (count > KIRA_METAL_MAX_RESIDENCY_ALLOCS) {
        count = KIRA_METAL_MAX_RESIDENCY_ALLOCS;
    }

    for (uint32_t i = 0U; i < count; i++) {
        const kira_metal_residency_entry_t *e = &set->entries[i];
        if (e->staged_op == (uint8_t)KIRA_METAL_RES_OP_PENDING_ADD) {
            continue;
        }
        if (e->gpu_res_id == gpu_res_id) {
            return true;
        }
        if (heap_id != 0ULL &&
            e->gpu_res_id == heap_id &&
            e->kind == KIRA_METAL_ALLOC_HEAP) {
            return true;
        }
        if (heap_id != 0ULL && e->heap_id == heap_id) {
            return true;
        }
    }

    return false;
}

/* ============================================================================
 * Module B: MTLEvent/MTLSharedEvent <-> VK_KHR_timeline_semaphore &
 *           Metal 4 Untracked Barrier Validator
 * ============================================================================ */

/*
 * Contract: kira_metal_vk_encode_event_signal
 *   requires:   pool != NULL, op != NULL, out_stage2 != NULL.
 *   ensures:    monotonically signals timeline semaphore and outputs Sync2 stage2.
 *   terminates: O(1)
 *   effects:    updates *pool and writes *out_stage2.
 */
int kira_metal_vk_encode_event_signal(kira_vksync_sem_pool_t *pool,
                                      const kira_metal_event_op_t *op,
                                      kira_vksync_stage2_t *out_stage2) {
    kira_vksync_status_t st;
    kira_vksync_stage2_t stage2;

    if (out_stage2 != NULL) {
        *out_stage2 = KIRA_VKSYNC_STAGE2_NONE;
    }
    if (pool == NULL || op == NULL || out_stage2 == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (op->metal_stages == 0U ||
        (op->metal_stages & ~KIRA_METAL_STAGE_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    stage2 = (kira_vksync_stage2_t)map_stage_bits(op->metal_stages);
    if (stage2 == KIRA_VKSYNC_STAGE2_NONE) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    st = kira_vksync_sem_signal(pool, op->sem_id, op->value);
    if (st == KIRA_VKSYNC_ERR_NON_MONOTONIC) {
        return KIRA_METAL_ERR_NON_MONOTONIC;
    }
    if (st != KIRA_VKSYNC_OK) {
        return KIRA_METAL_ERR_ARGS;
    }

    if (op->is_shared_cpu) {
        stage2 |= KIRA_VKSYNC_STAGE2_HOST;
    }
    *out_stage2 = stage2;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_encode_event_wait
 *   requires:   pool != NULL, op != NULL, out_stage2 != NULL.
 *   ensures:    queries timeline semaphore and outputs Sync2 stage2 & signaled flag.
 *   terminates: O(1)
 *   effects:    writes *out_stage2 and optional *out_already_signaled.
 */
int kira_metal_vk_encode_event_wait(const kira_vksync_sem_pool_t *pool,
                                    const kira_metal_event_op_t *op,
                                    kira_vksync_stage2_t *out_stage2,
                                    bool *out_already_signaled) {
    kira_vksync_status_t st;
    kira_vksync_stage2_t stage2;
    uint64_t cur = 0ULL;

    if (out_stage2 != NULL) {
        *out_stage2 = KIRA_VKSYNC_STAGE2_NONE;
    }
    if (out_already_signaled != NULL) {
        *out_already_signaled = false;
    }
    if (pool == NULL || op == NULL || out_stage2 == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (op->metal_stages == 0U ||
        (op->metal_stages & ~KIRA_METAL_STAGE_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    stage2 = (kira_vksync_stage2_t)map_stage_bits(op->metal_stages);
    if (stage2 == KIRA_VKSYNC_STAGE2_NONE) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    st = kira_vksync_sem_query(pool, op->sem_id, &cur);
    if (st != KIRA_VKSYNC_OK) {
        return KIRA_METAL_ERR_ARGS;
    }

    if (out_already_signaled != NULL) {
        *out_already_signaled = (cur >= op->value);
    }
    if (op->is_shared_cpu) {
        stage2 |= KIRA_VKSYNC_STAGE2_HOST;
    }
    *out_stage2 = stage2;
    return KIRA_METAL_OK;
}

/*
 * Contract: layout_in_range
 *   requires:   none
 *   ensures:    returns true iff layout is a valid kira_vksync_layout_t.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool layout_in_range(kira_vksync_layout_t layout) {
    return (unsigned)layout <= (unsigned)KIRA_VKSYNC_LAYOUT_PRESENT_SRC;
}

/*
 * Contract: layout_dst_access_coherent
 *   requires:   none
 *   ensures:    returns true iff dst_stages/dst_access match new_layout.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool layout_dst_access_coherent(kira_vksync_layout_t new_layout,
                                       uint32_t dst_stages,
                                       uint32_t dst_access) {
    const uint32_t write_bits =
        KIRA_METAL_ACCESS_WRITE |
        KIRA_METAL_ACCESS_RENDER_TGT |
        KIRA_METAL_ACCESS_TRANSFER_WR;

    switch (new_layout) {
        case KIRA_VKSYNC_LAYOUT_GENERAL:
            return true;
        case KIRA_VKSYNC_LAYOUT_COLOR_ATTACHMENT:
            return (dst_access & KIRA_METAL_ACCESS_RENDER_TGT) != 0U;
        case KIRA_VKSYNC_LAYOUT_DEPTH_STENCIL_ATTACHMENT:
            return (dst_stages & KIRA_METAL_STAGE_FRAGMENT) != 0U &&
                   (dst_access & (KIRA_METAL_ACCESS_TRANSFER_RD |
                                  KIRA_METAL_ACCESS_TRANSFER_WR)) == 0U;
        case KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY:
            return (dst_access & write_bits) == 0U;
        case KIRA_VKSYNC_LAYOUT_TRANSFER_SRC:
            return (dst_stages & KIRA_METAL_STAGE_BLIT) != 0U &&
                   (dst_access & KIRA_METAL_ACCESS_TRANSFER_RD) != 0U &&
                   (dst_access & write_bits) == 0U;
        case KIRA_VKSYNC_LAYOUT_TRANSFER_DST:
            return (dst_stages & KIRA_METAL_STAGE_BLIT) != 0U &&
                   (dst_access & KIRA_METAL_ACCESS_TRANSFER_WR) != 0U &&
                   (dst_access & KIRA_METAL_ACCESS_TRANSFER_RD) == 0U;
        case KIRA_VKSYNC_LAYOUT_PRESENT_SRC:
            return (dst_access & write_bits) == 0U;
        case KIRA_VKSYNC_LAYOUT_UNDEFINED:
        default:
            return false;
    }
}

/*
 * Contract: kira_metal_vk_translate_untracked_barrier
 *   requires:   out_barrier != NULL.
 *   ensures:    translates untracked barrier & validates image layout coherence.
 *   terminates: O(1)
 *   effects:    writes *out_barrier.
 */
int kira_metal_vk_translate_untracked_barrier(
        uint32_t src_metal_stages, uint32_t src_metal_access,
        uint32_t dst_metal_stages, uint32_t dst_metal_access,
        bool is_image,
        kira_vksync_layout_t old_layout,
        kira_vksync_layout_t new_layout,
        kira_metal_vk_untracked_barrier_t *out_barrier) {
    int rc;

    if (out_barrier == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(out_barrier, 0, sizeof(*out_barrier));

    rc = kira_metal_vk_translate_barrier(src_metal_stages, src_metal_access,
                                         dst_metal_stages, dst_metal_access,
                                         &out_barrier->barrier);
    if (rc != KIRA_METAL_OK) {
        memset(out_barrier, 0, sizeof(*out_barrier));
        return rc;
    }

    if (is_image) {
        if (!layout_in_range(old_layout) ||
            !layout_in_range(new_layout) ||
            new_layout == KIRA_VKSYNC_LAYOUT_UNDEFINED ||
            !layout_dst_access_coherent(new_layout, dst_metal_stages, dst_metal_access)) {
            memset(out_barrier, 0, sizeof(*out_barrier));
            return KIRA_METAL_ERR_BAD_LAYOUT;
        }
    }

    out_barrier->old_layout = old_layout;
    out_barrier->new_layout = new_layout;
    out_barrier->is_image   = is_image;
    return KIRA_METAL_OK;
}

/* ============================================================================
 * Module C: VK_KHR_dynamic_rendering Validator & ProMotion VRR Present Pace
 * ============================================================================ */

/*
 * Contract: kira_metal_vk_validate_dyn_render
 *   requires:   rp != NULL.
 *   ensures:    returns KIRA_METAL_OK iff attachments, ops, and dimensions are valid.
 *   terminates: O(color_count)
 *   effects:    none (pure)
 */
int kira_metal_vk_validate_dyn_render(const kira_metal_dyn_render_t *rp) {
    uint32_t used_phys_mask = 0U;

    if (rp == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (rp->render_width == 0U || rp->render_height == 0U) {
        return KIRA_METAL_ERR_BAD_RENDER_PASS;
    }
    if (rp->color_count > KIRA_METAL_MAX_COLOR_ATTACHMENTS) {
        return KIRA_METAL_ERR_BAD_RENDER_PASS;
    }
    if ((rp->rendering_flags & ~KIRA_METAL_DYN_RENDER_FLAG_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_RENDER_PASS;
    }
    if (rp->color_count == 0U && !rp->has_depth && !rp->has_stencil) {
        return KIRA_METAL_ERR_BAD_RENDER_PASS;
    }

    for (uint32_t i = 0U; i < rp->color_count; i++) {
        uint8_t phys = rp->logical_to_physical[i];
        uint32_t bit;
        if (phys >= KIRA_METAL_MAX_COLOR_ATTACHMENTS) {
            return KIRA_METAL_ERR_BAD_RENDER_PASS;
        }
        bit = 1U << (uint32_t)phys;
        if ((used_phys_mask & bit) != 0U) {
            return KIRA_METAL_ERR_BAD_RENDER_PASS;
        }
        used_phys_mask |= bit;

        if ((unsigned)rp->color_load_ops[i] > (unsigned)KIRA_METAL_LOAD_CLEAR ||
            (unsigned)rp->color_store_ops[i] > (unsigned)KIRA_METAL_STORE_STORE) {
            return KIRA_METAL_ERR_BAD_RENDER_PASS;
        }
    }

    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_present_pace_init
 *   requires:   pace != NULL, viewport > 0, target_present_ns > 0.
 *   ensures:    initializes ProMotion VRR present pace descriptor.
 *   terminates: O(1)
 *   effects:    writes *pace.
 */
int kira_metal_present_pace_init(kira_metal_present_pace_t *pace,
                                 int32_t viewport_w,
                                 int32_t viewport_h,
                                 uint64_t target_present_ns,
                                 uint64_t min_frame_duration_ns,
                                 bool vrr_enabled) {
    if (pace == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(pace, 0, sizeof(*pace));

    if (viewport_w <= 0 || viewport_h <= 0 || target_present_ns == 0ULL) {
        return KIRA_METAL_ERR_BAD_PACE;
    }
    if (vrr_enabled &&
        (min_frame_duration_ns < KIRA_METAL_VRR_MIN_NS ||
         min_frame_duration_ns > KIRA_METAL_VRR_MAX_NS)) {
        return KIRA_METAL_ERR_BAD_PACE;
    }

    pace->target_present_ns     = target_present_ns;
    pace->min_frame_duration_ns = min_frame_duration_ns;
    pace->viewport_w            = viewport_w;
    pace->viewport_h            = viewport_h;
    pace->vrr_enabled           = vrr_enabled;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_present_pace_add_damage
 *   requires:   pace != NULL.
 *   ensures:    clamps damage rect to viewport or promotes to full_surface_damage.
 *   terminates: O(1)
 *   effects:    mutates *pace.
 */
int kira_metal_present_pace_add_damage(kira_metal_present_pace_t *pace,
                                       kira_damage_rect_t rect) {
    int64_t x0, y0, x1, y1;
    kira_damage_rect_t clamped;

    if (pace == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (pace->viewport_w <= 0 || pace->viewport_h <= 0) {
        return KIRA_METAL_ERR_BAD_PACE;
    }
    if (rect.w <= 0 || rect.h <= 0) {
        return KIRA_METAL_OK;
    }

    x0 = (int64_t)rect.x;
    y0 = (int64_t)rect.y;
    x1 = x0 + (int64_t)rect.w;
    y1 = y0 + (int64_t)rect.h;
    if (x0 < 0) x0 = 0;
    if (y0 < 0) y0 = 0;
    if (x1 > (int64_t)pace->viewport_w) x1 = (int64_t)pace->viewport_w;
    if (y1 > (int64_t)pace->viewport_h) y1 = (int64_t)pace->viewport_h;
    if (x1 <= x0 || y1 <= y0) {
        return KIRA_METAL_OK;
    }

    if (pace->full_surface_damage) {
        return KIRA_METAL_OK;
    }
    if (pace->damage_count >= KIRA_METAL_MAX_PRESENT_DAMAGE) {
        pace->full_surface_damage = true;
        return KIRA_METAL_OK;
    }

    clamped.x = (int32_t)x0;
    clamped.y = (int32_t)y0;
    clamped.w = (int32_t)(x1 - x0);
    clamped.h = (int32_t)(y1 - y0);
    pace->damage_rects[pace->damage_count++] = clamped;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_int8_anomaly_score
 *   requires:   none
 *   ensures:    computes 0-float INT8-quantized anomaly score in [0, 127] from
 *               bad binding, barrier, sparse-alloc, and BDA OOB probe counts.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint8_t kira_metal_vk_int8_anomaly_score(uint32_t bad_binding_probes,
                                                uint32_t bad_barrier_probes,
                                                uint32_t sparse_rejects,
                                                uint32_t bda_oob_probes) {
    uint64_t raw = ((uint64_t)bad_binding_probes * 16ULL) +
                   ((uint64_t)bad_barrier_probes * 20ULL) +
                   ((uint64_t)sparse_rejects * 24ULL) +
                   ((uint64_t)bda_oob_probes * 32ULL);
    if (raw > 127ULL) {
        raw = 127ULL;
    }
    return (uint8_t)raw;
}

/*
 * Contract: kira_metal_vk_arena_extent_valid
 *   requires:   none
 *   ensures:    returns true iff base != NULL, extent_bytes >= KIRA_HUGEPAGE_SIZE (2 MiB),
 *               extent_bytes is a multiple of KIRA_HUGEPAGE_SIZE, base is 2 MiB-aligned,
 *               and [base, base + extent_bytes) does not wrap uintptr_t.
 *               No arbitrary 4 MiB upper cap is imposed.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_metal_vk_arena_extent_valid(const void *base, size_t extent_bytes) {
    if (base == NULL || extent_bytes < KIRA_HUGEPAGE_SIZE) {
        return false;
    }
    if ((extent_bytes & (KIRA_HUGEPAGE_SIZE - 1U)) != 0U) {
        return false;
    }
    if (!kira_huge_truss_is_aligned(base, KIRA_HUGEPAGE_SIZE)) {
        return false;
    }
    return kira_huge_truss_range_valid(base, extent_bytes);
}

/*
 * Contract: kira_metal_vk_validate_stride_offset
 *   requires:   none (out_total may be NULL if only validation is needed).
 *   ensures:    returns KIRA_METAL_OK iff elem_count * stride fits in uint64_t,
 *               offset + total <= arena_bytes without overflow, and offset is
 *               aligned to required_align when required_align != 0 (must be pow2).
 *               On error, sets *out_total = 0 when out_total != NULL.
 *   terminates: O(1)
 *   effects:    writes *out_total only if non-NULL.
 */
static int kira_metal_vk_validate_stride_offset(uint64_t arena_bytes,
                                                uint64_t offset,
                                                uint64_t elem_count,
                                                uint64_t stride,
                                                uint64_t required_align,
                                                uint64_t *out_total) {
    uint64_t total_bytes;

    if (out_total != NULL) {
        *out_total = 0ULL;
    }
    if (required_align != 0ULL && (required_align & (required_align - 1ULL)) != 0ULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (required_align != 0ULL && (offset & (required_align - 1ULL)) != 0ULL) {
        return KIRA_METAL_ERR_BAD_BINDING;
    }
    if (elem_count != 0ULL && stride > UINT64_MAX / elem_count) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    total_bytes = elem_count * stride;
    if (!range_ok(offset, total_bytes, arena_bytes)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (out_total != NULL) {
        *out_total = total_bytes;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_fence_epoch_advance
 *   requires:   out_epoch != NULL.
 *   ensures:    returns KIRA_METAL_OK and stores next_epoch in *out_epoch iff
 *               current_epoch < next_epoch < UINT64_MAX (strictly monotonic,
 *               rejecting UINT64_MAX saturation/wrap).
 *               On error, preserves fail-closed *out_epoch = current_epoch.
 *   terminates: O(1)
 *   effects:    writes *out_epoch only.
 */
static int kira_metal_vk_fence_epoch_advance(uint64_t current_epoch,
                                             uint64_t next_epoch,
                                             uint64_t *out_epoch) {
    if (out_epoch == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    *out_epoch = current_epoch;
    if (current_epoch == UINT64_MAX || next_epoch == UINT64_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (next_epoch <= current_epoch) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    *out_epoch = next_epoch;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_int8_residency_hotness_score
 *   requires:   none
 *   ensures:    computes 0-float INT8 residency/hotness score in [0, 127] for
 *               Metal buffer/pipeline cache entries using saturating integer math.
 *               Fails closed to 0 when !valid_entry or age penalty dominates.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int8_t kira_metal_vk_int8_residency_hotness_score(uint32_t hit_count,
                                                         uint32_t pin_count,
                                                         uint32_t age_epochs,
                                                         bool valid_entry) {
    uint64_t bonus;
    uint64_t penalty;
    uint64_t score;

    if (!valid_entry) {
        return (int8_t)0;
    }
    bonus = ((uint64_t)hit_count * 4ULL) + ((uint64_t)pin_count * 24ULL);
    penalty = (uint64_t)age_epochs * 2ULL;
    if (bonus <= penalty) {
        return (int8_t)0;
    }
    score = bonus - penalty;
    if (score > 127ULL) {
        score = 127ULL;
    }
    return (int8_t)score;
}

/*
 * Contract: kira_metal_vk_staging_arena_alloc_2m
 *   requires:   out_buf != NULL, min_bytes > 0.
 *   ensures:    allocates a >= max(min_bytes, 2 MiB) zero-initialized staging arena
 *               aligned to 2 MiB via kira_huge_alloc_tier (NO 4 MiB cap); zeroes *out_buf
 *               and frees any partial allocation on failure.
 *   terminates: O(1)
 *   effects:    allocates memory via kira_huge_alloc_tier and writes *out_buf.
 */
static int kira_metal_vk_staging_arena_alloc_2m(size_t min_bytes,
                                                kira_huge_buf_t *out_buf) {
    size_t req_bytes;
    size_t aligned_bytes;
    kira_huge_alloc_meta_t meta;

    if (out_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(out_buf, 0, sizeof(*out_buf));

    if (min_bytes == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    req_bytes = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    if (req_bytes > SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    aligned_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned_bytes == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    if (!kira_huge_alloc_tier_policy(aligned_bytes, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, out_buf, &meta) ||
        !kira_huge_truss_buf_valid(out_buf, aligned_bytes) ||
        (out_buf->mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(out_buf);
        memset(out_buf, 0, sizeof(*out_buf));
        return KIRA_METAL_ERR_NOMEM;
    }
    return KIRA_METAL_OK;
}

/* Explicit command record state and hazard masks (0-float, pure bitmasks). */
#define KIRA_METAL_CMD_STATE_RENDER_PASS   (1U << 0)
#define KIRA_METAL_CMD_STATE_COMPUTE_PASS  (1U << 1)
#define KIRA_METAL_CMD_STATE_PSO_BOUND     (1U << 2)
#define KIRA_METAL_CMD_STATE_ARGBUF_BOUND  (1U << 3)
#define KIRA_METAL_CMD_STATE_RESIDENT      (1U << 4)
#define KIRA_METAL_CMD_STATE_VALID_MASK    0x1FU

#define KIRA_METAL_CMD_HAZARD_READ         (1U << 0)
#define KIRA_METAL_CMD_HAZARD_WRITE        (1U << 1)
#define KIRA_METAL_CMD_HAZARD_TRANSFER_RD  (1U << 2)
#define KIRA_METAL_CMD_HAZARD_TRANSFER_WR  (1U << 3)
#define KIRA_METAL_CMD_HAZARD_BARRIER      (1U << 4)
#define KIRA_METAL_CMD_HAZARD_VALID_MASK   0x1FU

#define KIRA_METAL_REPLAY_FNV1A_SEED       0xCBF29CE484222325ULL
#define KIRA_METAL_REPLAY_FNV1A_PRIME      0x00000100000001B3ULL
#define KIRA_METAL_ANOMALY_GUARD_LIMIT     64U

/* 64 B-aligned, 64 B command/argbuf staging record with replay hash chain. */
typedef struct {
    _Alignas(64) uint32_t opcode;
    uint32_t state_mask;
    uint32_t src_hazard_mask;
    uint32_t dst_hazard_mask;
    uint64_t resource_id;
    uint64_t buf_offset;
    uint64_t buf_size;
    uint64_t arg_aux;
    uint64_t prev_hash;
    uint64_t record_hash;
} kira_metal_vk_cmd_record_t;

_Static_assert(sizeof(kira_metal_vk_cmd_record_t) == 64U,
               "kira_metal_vk_cmd_record_t must be 64 bytes");
_Static_assert(_Alignof(kira_metal_vk_cmd_record_t) == 64U,
               "kira_metal_vk_cmd_record_t must be 64-byte aligned");

/*
 * Contract: kira_metal_vk_fnv1a_u64
 *   requires:   none
 *   ensures:    mixes all 8 little-endian bytes of val into h via FNV-1a (0-float).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t kira_metal_vk_fnv1a_u64(uint64_t h, uint64_t val) {
    for (uint32_t i = 0U; i < 8U; i++) {
        h ^= (val >> (i * 8U)) & 0xFFULL;
        h *= KIRA_METAL_REPLAY_FNV1A_PRIME;
    }
    return h;
}

/*
 * Contract: kira_metal_vk_cmd_record_hash
 *   requires:   rec != NULL.
 *   ensures:    returns deterministic 64-bit FNV-1a replay hash over all fields
 *               of *rec except record_hash (including prev_hash chain link).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t kira_metal_vk_cmd_record_hash(const kira_metal_vk_cmd_record_t *rec) {
    uint64_t h = KIRA_METAL_REPLAY_FNV1A_SEED;
    uint64_t word0 = (uint64_t)rec->opcode | ((uint64_t)rec->state_mask << 32);
    uint64_t word1 = (uint64_t)rec->src_hazard_mask | ((uint64_t)rec->dst_hazard_mask << 32);

    h = kira_metal_vk_fnv1a_u64(h, word0);
    h = kira_metal_vk_fnv1a_u64(h, word1);
    h = kira_metal_vk_fnv1a_u64(h, rec->resource_id);
    h = kira_metal_vk_fnv1a_u64(h, rec->buf_offset);
    h = kira_metal_vk_fnv1a_u64(h, rec->buf_size);
    h = kira_metal_vk_fnv1a_u64(h, rec->arg_aux);
    h = kira_metal_vk_fnv1a_u64(h, rec->prev_hash);
    return h;
}

/*
 * Contract: kira_metal_vk_cmd_record_stage
 *   requires:   arena != NULL, chain_hash_io != NULL, out_rec != NULL.
 *   ensures:    validates opcode, explicit hazard/state masks, overflow-safe
 *               [buf_offset, buf_offset+buf_size) <= buf_capacity, and 0-float
 *               INT8 anomaly guard <= KIRA_METAL_ANOMALY_GUARD_LIMIT; allocates
 *               a 64 B-aligned record from the chained 2 MiB MADV_HUGEPAGE arena
 *               (NO 4 MiB cap) and advances *chain_hash_io. Fails closed on error.
 *   terminates: O(1)
 *   effects:    allocates from *arena, writes record, updates *chain_hash_io and *out_rec.
 */
static int kira_metal_vk_cmd_record_stage(kira_metal_vk_arena_t *arena,
                                          uint32_t opcode,
                                          uint32_t state_mask,
                                          uint32_t src_hazard_mask,
                                          uint32_t dst_hazard_mask,
                                          uint64_t resource_id,
                                          uint64_t buf_offset,
                                          uint64_t buf_size,
                                          uint64_t buf_capacity,
                                          uint64_t arg_aux,
                                          uint8_t anomaly_score,
                                          uint64_t *chain_hash_io,
                                          kira_metal_vk_cmd_record_t **out_rec) {
    void *raw = NULL;
    kira_metal_vk_cmd_record_t *rec;
    int rc;

    if (out_rec != NULL) {
        *out_rec = NULL;
    }
    if (arena == NULL || chain_hash_io == NULL || out_rec == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (opcode > (uint32_t)KIRA_METAL_CMD_SIGNAL_EVENT) {
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    if ((state_mask & ~KIRA_METAL_CMD_STATE_VALID_MASK) != 0U ||
        (src_hazard_mask & ~KIRA_METAL_CMD_HAZARD_VALID_MASK) != 0U ||
        (dst_hazard_mask & ~KIRA_METAL_CMD_HAZARD_VALID_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }
    if (anomaly_score > KIRA_METAL_ANOMALY_GUARD_LIMIT) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (!range_ok(buf_offset, buf_size, buf_capacity)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    rc = kira_metal_vk_arena_alloc(arena, sizeof(*rec), 64U, &raw);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    if (!kira_huge_truss_is_aligned(raw, 64U)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    rec = (kira_metal_vk_cmd_record_t *)raw;
    rec->opcode          = opcode;
    rec->state_mask      = state_mask;
    rec->src_hazard_mask = src_hazard_mask;
    rec->dst_hazard_mask = dst_hazard_mask;
    rec->resource_id     = resource_id;
    rec->buf_offset      = buf_offset;
    rec->buf_size        = buf_size;
    rec->arg_aux         = arg_aux;
    rec->prev_hash       = *chain_hash_io;
    rec->record_hash     = kira_metal_vk_cmd_record_hash(rec);

    *chain_hash_io = rec->record_hash;
    *out_rec       = rec;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_cmd_replay_verify
 *   requires:   records != NULL when count > 0, out_chain_hash != NULL.
 *   ensures:    verifies 64 B alignment, valid opcode/hazard/state masks,
 *               prev_hash chaining from seed_hash, and exact record_hash match
 *               for every record in [0, count). Stores final hash in *out_chain_hash
 *               or 0 on error.
 *   terminates: O(count)
 *   effects:    writes *out_chain_hash only.
 */
static int kira_metal_vk_cmd_replay_verify(const kira_metal_vk_cmd_record_t *records,
                                           size_t count,
                                           uint64_t seed_hash,
                                           uint64_t *out_chain_hash) {
    uint64_t expected_prev = seed_hash;

    if (out_chain_hash == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    *out_chain_hash = 0ULL;
    if (count > 0U && records == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (count > 0U && !kira_huge_truss_is_aligned(records, 64U)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    for (size_t i = 0U; i < count; i++) {
        const kira_metal_vk_cmd_record_t *rec = &records[i];
        if (rec->opcode > (uint32_t)KIRA_METAL_CMD_SIGNAL_EVENT) {
            return KIRA_METAL_ERR_BAD_RECORD;
        }
        if ((rec->state_mask & ~KIRA_METAL_CMD_STATE_VALID_MASK) != 0U ||
            (rec->src_hazard_mask & ~KIRA_METAL_CMD_HAZARD_VALID_MASK) != 0U ||
            (rec->dst_hazard_mask & ~KIRA_METAL_CMD_HAZARD_VALID_MASK) != 0U) {
            return KIRA_METAL_ERR_BAD_BARRIER;
        }
        if (rec->prev_hash != expected_prev) {
            return KIRA_METAL_ERR_BAD_STATE;
        }
        if (kira_metal_vk_cmd_record_hash(rec) != rec->record_hash) {
            return KIRA_METAL_ERR_BAD_STATE;
        }
        expected_prev = rec->record_hash;
    }

    *out_chain_hash = expected_prev;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_argbuf_stage_entry
 *   requires:   arena != NULL, chain_hash_io != NULL, out_rec != NULL.
 *   ensures:    validates elem_count * stride fits in uint64_t, offset alignment
 *               and [offset, offset+total) <= argbuf_bytes without overflow, and
 *               stages a 64 B-aligned argument-buffer command record into *arena
 *               with explicit hazard/state masks and replay hash chaining.
 *   terminates: O(1)
 *   effects:    allocates from *arena, updates *chain_hash_io and *out_rec.
 */
static int kira_metal_vk_argbuf_stage_entry(kira_metal_vk_arena_t *arena,
                                            uint64_t resource_id,
                                            uint64_t argbuf_bytes,
                                            uint64_t offset,
                                            uint64_t elem_count,
                                            uint64_t stride,
                                            uint64_t required_align,
                                            uint32_t src_hazard_mask,
                                            uint32_t dst_hazard_mask,
                                            uint8_t anomaly_score,
                                            uint64_t *chain_hash_io,
                                            kira_metal_vk_cmd_record_t **out_rec) {
    uint64_t total_bytes = 0ULL;
    int rc;

    if (out_rec != NULL) {
        *out_rec = NULL;
    }
    if (arena == NULL || chain_hash_io == NULL || out_rec == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    rc = kira_metal_vk_validate_stride_offset(argbuf_bytes, offset, elem_count,
                                              stride, required_align, &total_bytes);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    return kira_metal_vk_cmd_record_stage(
        arena,
        (uint32_t)KIRA_METAL_CMD_SET_COMPUTE_BUF,
        KIRA_METAL_CMD_STATE_ARGBUF_BOUND | KIRA_METAL_CMD_STATE_RESIDENT,
        src_hazard_mask,
        dst_hazard_mask,
        resource_id,
        offset,
        total_bytes,
        argbuf_bytes,
        elem_count,
        anomaly_score,
        chain_hash_io,
        out_rec);
}

/*
 * Contract: kira_metal_vk_staging_selftest
 *   requires:   none
 *   ensures:    returns KIRA_METAL_OK iff >4 MiB 2 MiB-tier staging arena allocation,
 *               chained 2 MiB arena command/argbuf staging, 64 B alignment & hazard masks,
 *               overflow-safe stride/offset validation, 0-float INT8 anomaly guard,
 *               and deterministic replay hash chain + tamper rejection all pass.
 *   terminates: O(1) bounded
 *   effects:    allocates and frees temporary >= 6 MiB staging arenas via kira_huge_free.
 */
static int kira_metal_vk_staging_selftest(void) {
    kira_huge_buf_t stage;
    kira_metal_vk_arena_t *cmd_arena = calloc(1U, sizeof(*cmd_arena));
    kira_metal_binding_t valid_b = { KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_COMPUTE, 1U, true };
    kira_metal_binding_t oob_b   = { KIRA_METAL_RES_BUFFER, KIRA_METAL_MAX_BUFFERS, KIRA_SHADER_STAGE_COMPUTE, 1U, false };
    kira_metal_vk_layout_t layout;
    kira_metal_vk_pipeline_desc_t pdesc;
    kira_metal_vk_cmd_record_t *rec0 = NULL;
    kira_metal_vk_cmd_record_t *rec1 = NULL;
    kira_metal_vk_cmd_record_t *rec_bad = NULL;
    void *big_span = NULL;
    uint64_t chain = KIRA_METAL_REPLAY_FNV1A_SEED;
    uint64_t verified_hash = 0ULL;
    uint32_t tg_inv = 0U;
    uint8_t anomaly_ok;
    uint8_t anomaly_bad;
    uint8_t *bytes;
    int rc = KIRA_METAL_OK;
    const size_t six_mib = (size_t)3U * KIRA_HUGEPAGE_SIZE;

    if (cmd_arena == NULL) {
        return -8;
    }

    if (kira_metal_vk_staging_arena_alloc_2m(0U, &stage) != KIRA_METAL_ERR_ARGS ||
        kira_metal_vk_staging_arena_alloc_2m(SIZE_MAX, &stage) != KIRA_METAL_ERR_OVERFLOW ||
        kira_metal_vk_staging_arena_alloc_2m(KIRA_HUGEPAGE_SIZE, NULL) != KIRA_METAL_ERR_ARGS) {
        free(cmd_arena);
        return -1;
    }

    if (kira_metal_vk_staging_arena_alloc_2m(six_mib, &stage) != KIRA_METAL_OK) {
        free(cmd_arena);
        return -2;
    }
    if (!kira_huge_truss_buf_valid(&stage, six_mib) ||
        (stage.mapped_len > 0U && stage.mapped_len < six_mib)) {
        rc = -3;
        goto cleanup;
    }

    bytes = (uint8_t *)stage.ptr;
    bytes[0] = 0x5AU;
    bytes[six_mib - 1U] = 0xA5U;
    if (bytes[0] != 0x5AU || bytes[six_mib - 1U] != 0xA5U) {
        rc = -4;
        goto cleanup;
    }

    if (kira_metal_vk_map_descriptors(&valid_b, 1U, &layout) != KIRA_METAL_OK ||
        kira_metal_vk_map_descriptors(&oob_b, 1U, &layout) != KIRA_METAL_ERR_BAD_BINDING) {
        rc = -5;
        goto cleanup;
    }

    memset(&pdesc, 0, sizeof(pdesc));
    pdesc.stage_mask = KIRA_SHADER_STAGE_COMPUTE;
    pdesc.push_constant_bytes = 64U;
    pdesc.threadgroup_x = 16U;
    pdesc.threadgroup_y = 8U;
    pdesc.threadgroup_z = 8U;
    if (kira_metal_vk_validate_pipeline(&pdesc, &tg_inv) != KIRA_METAL_OK || tg_inv != 1024U) {
        rc = -6;
        goto cleanup;
    }
    pdesc.threadgroup_x = UINT32_MAX;
    pdesc.threadgroup_y = 2U;
    pdesc.threadgroup_z = 1U;
    if (kira_metal_vk_validate_pipeline(&pdesc, &tg_inv) != KIRA_METAL_ERR_OVERFLOW) {
        rc = -7;
        goto cleanup;
    }

    /* Chained 2 MiB MADV_HUGEPAGE arena (> 4 MiB, NO 4 MiB cap) + 64 B command records */
    if (kira_metal_vk_arena_init(cmd_arena, KIRA_HUGEPAGE_SIZE) != KIRA_METAL_OK) {
        rc = -9;
        goto cleanup;
    }
    anomaly_ok  = kira_metal_vk_int8_anomaly_score(0U, 0U, 0U, 0U);
    anomaly_bad = kira_metal_vk_int8_anomaly_score(4U, 2U, 0U, 1U);
    if (anomaly_ok != 0U || anomaly_bad <= KIRA_METAL_ANOMALY_GUARD_LIMIT) {
        rc = -10;
        goto cleanup;
    }

    if (kira_metal_vk_cmd_record_stage(cmd_arena,
                                       (uint32_t)KIRA_METAL_CMD_BEGIN_COMPUTE,
                                       KIRA_METAL_CMD_STATE_COMPUTE_PASS | KIRA_METAL_CMD_STATE_RESIDENT,
                                       KIRA_METAL_CMD_HAZARD_READ,
                                       KIRA_METAL_CMD_HAZARD_WRITE,
                                       42ULL, 0ULL, 1024ULL, 4096ULL, 1ULL,
                                       anomaly_ok, &chain, &rec0) != KIRA_METAL_OK ||
        !kira_huge_truss_is_aligned(rec0, 64U)) {
        rc = -11;
        goto cleanup;
    }
    if (kira_metal_vk_argbuf_stage_entry(cmd_arena,
                                         42ULL, 4096ULL, 128ULL, 16ULL, 64ULL, 64ULL,
                                         KIRA_METAL_CMD_HAZARD_WRITE,
                                         KIRA_METAL_CMD_HAZARD_READ | KIRA_METAL_CMD_HAZARD_BARRIER,
                                         anomaly_ok, &chain, &rec1) != KIRA_METAL_OK ||
        rec1 != rec0 + 1) {
        rc = -12;
        goto cleanup;
    }

    /* Fail-closed checks: bad hazard mask, OOB offset+size, stride overflow, INT8 anomaly guard */
    if (kira_metal_vk_cmd_record_stage(cmd_arena,
                                       (uint32_t)KIRA_METAL_CMD_BARRIER,
                                       0x80000000U, 0U, 0U,
                                       1ULL, 0ULL, 0ULL, 0ULL, 0ULL,
                                       anomaly_ok, &chain, &rec_bad) != KIRA_METAL_ERR_BAD_BARRIER ||
        kira_metal_vk_cmd_record_stage(cmd_arena,
                                       (uint32_t)KIRA_METAL_CMD_SET_COMPUTE_BUF,
                                       KIRA_METAL_CMD_STATE_COMPUTE_PASS,
                                       KIRA_METAL_CMD_HAZARD_READ,
                                       KIRA_METAL_CMD_HAZARD_READ,
                                       1ULL, UINT64_MAX - 8ULL, 16ULL, UINT64_MAX, 0ULL,
                                       anomaly_ok, &chain, &rec_bad) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_vk_argbuf_stage_entry(cmd_arena,
                                         1ULL, 4096ULL, 0ULL, UINT64_MAX, 2ULL, 16ULL,
                                         0U, 0U, anomaly_ok, &chain, &rec_bad) != KIRA_METAL_ERR_OVERFLOW ||
        kira_metal_vk_cmd_record_stage(cmd_arena,
                                       (uint32_t)KIRA_METAL_CMD_NOP,
                                       0U, 0U, 0U,
                                       1ULL, 0ULL, 0ULL, 0ULL, 0ULL,
                                       anomaly_bad, &chain, &rec_bad) != KIRA_METAL_ERR_BAD_STATE) {
        rc = -13;
        goto cleanup;
    }

    /* Deterministic replay hash chain verify + tamper detection */
    if (kira_metal_vk_cmd_replay_verify(rec0, 2U, KIRA_METAL_REPLAY_FNV1A_SEED, &verified_hash) != KIRA_METAL_OK ||
        verified_hash != chain) {
        rc = -14;
        goto cleanup;
    }
    rec1->arg_aux ^= 1ULL;
    if (kira_metal_vk_cmd_replay_verify(rec0, 2U, KIRA_METAL_REPLAY_FNV1A_SEED, &verified_hash) != KIRA_METAL_ERR_BAD_STATE) {
        rc = -15;
        goto cleanup;
    }
    rec1->arg_aux ^= 1ULL;

    /* Force slab chaining past 4 MiB (allocate 6 MiB on top of primary 2 MiB slab) */
    if (kira_metal_vk_arena_alloc(cmd_arena, six_mib, 64U, &big_span) != KIRA_METAL_OK ||
        cmd_arena->slab_count < 2U ||
        cmd_arena->total_allocated < (size_t)4U * KIRA_HUGEPAGE_SIZE ||
        !kira_huge_truss_is_aligned(big_span, 64U)) {
        rc = -16;
        goto cleanup;
    }

cleanup:
    kira_metal_vk_arena_destroy(cmd_arena);
    free(cmd_arena);
    kira_huge_free(&stage);
    return rc;
}

/*
 * Contract: kira_metal_vk_selftest
 *   requires:   none
 *   ensures:    validates metallib parsing, descriptor mapping, barrier translation,
 *               residency sets, timeline events, dynamic rendering, 0-float INT8
 *               anomaly guard, and >4 MiB 2 MiB MADV_HUGEPAGE translation tables.
 *   terminates: O(1) bounded
 *   effects:    temporary heap/hugepage allocations freed before return.
 */
int kira_metal_vk_selftest(void) {
    uint8_t mtlb[256];
    kira_metal_mtlb_t *lib = calloc(1U, sizeof(*lib));
    kira_metal_vk_layout_t *layout = calloc(1U, sizeof(*layout));
    kira_metal_binding_t bindings[4];
    kira_metal_binding_t bad_bindings[2];
    kira_metal_vk_barrier_t barrier;
    kira_metal_vk_cache_key_t k_sw, k_hw;
    size_t p;
    int rc = KIRA_METAL_OK;

    if (lib == NULL || layout == NULL) {
        free(lib);
        free(layout);
        return -1;
    }

    memset(mtlb, 0, sizeof(mtlb));
    wr_u32_le(mtlb + 0x00U, KIRA_METAL_MTLB_MAGIC);
    wr_u16_le(mtlb + 0x04U, 2U);    /* ver_major */
    wr_u16_le(mtlb + 0x06U, 4U);    /* ver_minor */
    wr_u64_le(mtlb + 0x10U, 192U);  /* file_size */
    wr_u64_le(mtlb + 0x18U, 88U);   /* fn_list_offset */
    wr_u64_le(mtlb + 0x20U, 56U);   /* fn_list_size */
    wr_u64_le(mtlb + 0x48U, 144U);  /* bitcode_offset */
    wr_u64_le(mtlb + 0x50U, 48U);   /* bitcode_size */

    p = 88U;
    wr_u32_le(mtlb + p, 1U); /* fn_count = 1 */
    p += 4U;
    wr_u32_le(mtlb + p, 44U); /* record size */
    p += 4U;
    wr_u32_le(mtlb + p, 0x454D414EU); p += 4U; /* "NAME" */
    wr_u16_le(mtlb + p, 9U); p += 2U;
    memcpy(mtlb + p, "fragMain", 9U); p += 9U;
    wr_u32_le(mtlb + p, 0x45505954U); p += 4U; /* "TYPE" */
    wr_u16_le(mtlb + p, 1U); p += 2U;
    mtlb[p++] = (uint8_t)KIRA_METAL_FN_FRAGMENT;
    wr_u32_le(mtlb + p, 0x5A53444DU); p += 4U; /* "MDSZ" */
    wr_u16_le(mtlb + p, 8U); p += 2U;
    wr_u64_le(mtlb + p, 32U); p += 8U;
    wr_u32_le(mtlb + p, 0x54444E45U);          /* "ENDT" */

    if (kira_metal_mtlb_parse(mtlb, sizeof(mtlb), lib) != KIRA_METAL_OK ||
        lib->fn_count != 1U || strcmp(lib->functions[0].name, "fragMain") != 0 ||
        lib->functions[0].type != KIRA_METAL_FN_FRAGMENT) {
        rc = -1;
        goto done;
    }

    bindings[0] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    bindings[1] = (kira_metal_binding_t){ KIRA_METAL_RES_TEXTURE, 2U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    bindings[2] = (kira_metal_binding_t){ KIRA_METAL_RES_SAMPLER, 1U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    bindings[3] = (kira_metal_binding_t){ KIRA_METAL_RES_ARG_BUFFER, 0U, KIRA_SHADER_STAGE_FRAGMENT, 1U, true };
    if (kira_metal_vk_map_descriptors(bindings, 4U, layout) != KIRA_METAL_OK ||
        layout->api != KIRA_SHADER_API_METAL_VK ||
        layout->set_counts[0] != 1U || layout->set_counts[1] != 1U ||
        layout->set_counts[2] != 1U || layout->set_counts[3] != 1U) {
        rc = -2;
        goto done;
    }

    if (kira_metal_vk_translate_barrier(KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_WRITE,
                                        KIRA_METAL_STAGE_FRAGMENT, KIRA_METAL_ACCESS_SAMPLED,
                                        &barrier) != KIRA_METAL_OK ||
        barrier.src_stage_mask != KIRA_VK_STAGE2_COMPUTE_SHADER ||
        barrier.dst_access_mask != KIRA_VK_ACCESS2_SAMPLED_READ) {
        rc = -3;
        goto done;
    }

    if (kira_metal_vk_derive_cache_key(&lib->functions[0], layout,
                                       KIRA_GPU_VENDOR_LLVMPIPE, 1U, "llvmpipe (LLVM 15)",
                                       &k_sw) != KIRA_METAL_OK ||
        !k_sw.llvmpipe_gl_fallback || k_sw.api != KIRA_SHADER_API_METAL_VK) {
        rc = -4;
        goto done;
    }
    if (kira_metal_vk_derive_cache_key(&lib->functions[0], layout,
                                       0x1002U, 2401U, "RADV NAVI31",
                                       &k_hw) != KIRA_METAL_OK ||
        k_hw.llvmpipe_gl_fallback || k_hw.l1_fnv1a != k_sw.l1_fnv1a ||
        k_hw.l2_digest[0] == k_sw.l2_digest[0]) {
        rc = -5;
        goto done;
    }

    /* Reject overlapping descriptor array ranges, writable samplers, and bad stage masks */
    bad_bindings[0] = (kira_metal_binding_t){ KIRA_METAL_RES_TEXTURE, 2U, KIRA_SHADER_STAGE_FRAGMENT, 4U, false };
    bad_bindings[1] = (kira_metal_binding_t){ KIRA_METAL_RES_TEXTURE, 5U, KIRA_SHADER_STAGE_FRAGMENT, 2U, false };
    if (kira_metal_vk_map_descriptors(bad_bindings, 2U, layout) != KIRA_METAL_ERR_DUP_BINDING ||
        layout->binding_count != 0U) {
        rc = -6;
        goto done;
    }
    bad_bindings[0] = (kira_metal_binding_t){ KIRA_METAL_RES_SAMPLER, 0U, KIRA_SHADER_STAGE_FRAGMENT, 1U, true };
    if (kira_metal_vk_map_descriptors(bad_bindings, 1U, layout) != KIRA_METAL_ERR_BAD_BINDING) {
        rc = -7;
        goto done;
    }
    /* Reject stage/access mismatch in barrier translation and verify fail-closed zeroing */
    if (kira_metal_vk_translate_barrier(KIRA_METAL_STAGE_BLIT, KIRA_METAL_ACCESS_RENDER_TGT,
                                        KIRA_METAL_STAGE_FRAGMENT, KIRA_METAL_ACCESS_SAMPLED,
                                        &barrier) != KIRA_METAL_ERR_BAD_BARRIER ||
        barrier.src_stage_mask != KIRA_VK_STAGE2_NONE ||
        barrier.dst_stage_mask != KIRA_VK_STAGE2_NONE) {
        rc = -8;
        goto done;
    }
    if (kira_metal_vk_translate_barrier(KIRA_METAL_STAGE_VERTEX, KIRA_METAL_ACCESS_TRANSFER_WR,
                                        KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_READ,
                                        &barrier) != KIRA_METAL_ERR_BAD_BARRIER) {
        rc = -9;
        goto done;
    }
    /* Reject malformed layout in cache key derivation */
    layout->api = KIRA_SHADER_API_METAL_VK;
    layout->binding_count = 1U;
    layout->set_counts[0] = 1U;
    layout->bindings[0] = (kira_metal_vk_binding_t){
        KIRA_METAL_VK_SET_BUFFERS, 0U, KIRA_METAL_VK_DESC_UNIFORM_BUFFER, 0U, 1U
    };
    if (kira_metal_vk_derive_cache_key(&lib->functions[0], layout,
                                       0x1002U, 2401U, "RADV NAVI31",
                                       &k_hw) != KIRA_METAL_ERR_BAD_BINDING ||
        k_hw.l1_fnv1a != 0ULL) {
        rc = -10;
        goto done;
    }

    /* Module A: Staged MTLResidencySet + parent-heap propagation + sparse rejection */
    {
        kira_metal_residency_set_t *rset = calloc(1U, sizeof(*rset));
        if (rset == NULL) {
            rc = -11;
            goto done;
        }
        if (kira_metal_residency_init(rset) != KIRA_METAL_OK ||
            kira_metal_residency_stage_add(rset, 0x1001ULL, 0ULL, KIRA_METAL_ALLOC_SPARSE) != KIRA_METAL_ERR_SPARSE_REJECTED ||
            kira_metal_residency_stage_add(rset, 0x2000ULL, 0x2000ULL, KIRA_METAL_ALLOC_HEAP) != KIRA_METAL_ERR_ARGS ||
            kira_metal_residency_stage_add(rset, 0x3000ULL, 0ULL, KIRA_METAL_ALLOC_HEAP) != KIRA_METAL_OK ||
            kira_metal_residency_stage_add(rset, 0x3001ULL, 0x3000ULL, KIRA_METAL_ALLOC_BUFFER) != KIRA_METAL_OK) {
            free(rset);
            rc = -12;
            goto done;
        }
        /* Uncommitted staged entries must not report resident */
        if (kira_metal_residency_contains(rset, 0x3000ULL, 0ULL) ||
            kira_metal_residency_contains(rset, 0x3001ULL, 0x3000ULL)) {
            free(rset);
            rc = -13;
            goto done;
        }
        if (kira_metal_residency_commit(rset, true) != KIRA_METAL_OK ||
            !kira_metal_residency_contains(rset, 0x3000ULL, 0ULL) ||
            !kira_metal_residency_contains(rset, 0x3002ULL, 0x3000ULL)) {
            free(rset);
            rc = -14;
            goto done;
        }
        /* Staged removal keeps entry visible until commit */
        if (kira_metal_residency_stage_remove(rset, 0x3000ULL) != KIRA_METAL_OK ||
            !kira_metal_residency_contains(rset, 0x3000ULL, 0ULL) ||
            kira_metal_residency_commit(rset, true) != KIRA_METAL_OK ||
            kira_metal_residency_contains(rset, 0x3000ULL, 0ULL)) {
            free(rset);
            rc = -15;
            goto done;
        }
        free(rset);
    }

    /* Module B: MTLEvent/MTLSharedEvent <-> timeline semaphore & untracked barrier */
    {
        kira_vksync_sem_pool_t *sem_pool = calloc(1U, sizeof(*sem_pool));
        uint32_t sem_id = 0U;
        kira_vksync_stage2_t s2 = KIRA_VKSYNC_STAGE2_NONE;
        bool signaled = false;
        kira_metal_event_op_t ev_sig;
        kira_metal_event_op_t ev_wait;
        kira_metal_vk_untracked_barrier_t ub;

        if (sem_pool == NULL) {
            rc = -16;
            goto done;
        }
        kira_vksync_sem_pool_init(sem_pool);
        if (kira_vksync_sem_create(sem_pool, 1ULL, "metal_ev", &sem_id) != KIRA_VKSYNC_OK) {
            free(sem_pool);
            rc = -17;
            goto done;
        }
        ev_wait = (kira_metal_event_op_t){ sem_id, 3ULL, KIRA_METAL_STAGE_COMPUTE, false };
        if (kira_metal_vk_encode_event_wait(sem_pool, &ev_wait, &s2, &signaled) != KIRA_METAL_OK ||
            signaled || (s2 & KIRA_VKSYNC_STAGE2_COMPUTE_SHADER) == 0ULL) {
            free(sem_pool);
            rc = -18;
            goto done;
        }
        ev_sig = (kira_metal_event_op_t){ sem_id, 1ULL, KIRA_METAL_STAGE_FRAGMENT, true };
        if (kira_metal_vk_encode_event_signal(sem_pool, &ev_sig, &s2) != KIRA_METAL_ERR_NON_MONOTONIC) {
            free(sem_pool);
            rc = -19;
            goto done;
        }
        ev_sig.value = 3ULL;
        if (kira_metal_vk_encode_event_signal(sem_pool, &ev_sig, &s2) != KIRA_METAL_OK ||
            (s2 & KIRA_VKSYNC_STAGE2_HOST) == 0ULL ||
            kira_metal_vk_encode_event_wait(sem_pool, &ev_wait, &s2, &signaled) != KIRA_METAL_OK ||
            !signaled) {
            free(sem_pool);
            rc = -20;
            goto done;
        }
        if (kira_metal_vk_translate_untracked_barrier(
                KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_WRITE,
                KIRA_METAL_STAGE_FRAGMENT, KIRA_METAL_ACCESS_SAMPLED,
                true, KIRA_VKSYNC_LAYOUT_GENERAL, KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY,
                &ub) != KIRA_METAL_OK ||
            ub.new_layout != KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY) {
            free(sem_pool);
            rc = -21;
            goto done;
        }
        if (kira_metal_vk_translate_untracked_barrier(
                KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_WRITE,
                KIRA_METAL_STAGE_FRAGMENT, KIRA_METAL_ACCESS_RENDER_TGT,
                true, KIRA_VKSYNC_LAYOUT_GENERAL, KIRA_VKSYNC_LAYOUT_SHADER_READ_ONLY,
                &ub) != KIRA_METAL_ERR_BAD_LAYOUT) {
            free(sem_pool);
            rc = -22;
            goto done;
        }
        free(sem_pool);
    }

    /* Module C: VK_KHR_dynamic_rendering validator & ProMotion VRR present pace */
    {
        kira_metal_dyn_render_t rp;
        kira_metal_present_pace_t pace;

        memset(&rp, 0, sizeof(rp));
        rp.color_count = 2U;
        rp.logical_to_physical[0] = 0U;
        rp.logical_to_physical[1] = 1U;
        rp.color_load_ops[0] = KIRA_METAL_LOAD_CLEAR;
        rp.color_store_ops[0] = KIRA_METAL_STORE_STORE;
        rp.color_load_ops[1] = KIRA_METAL_LOAD_LOAD;
        rp.color_store_ops[1] = KIRA_METAL_STORE_STORE;
        rp.has_depth = true;
        rp.rendering_flags = KIRA_METAL_DYN_RENDER_SUSPENDING | KIRA_METAL_DYN_RENDER_RESUMING;
        rp.render_width = 1920U;
        rp.render_height = 1080U;
        if (kira_metal_vk_validate_dyn_render(&rp) != KIRA_METAL_OK) {
            rc = -23;
            goto done;
        }
        rp.logical_to_physical[1] = 0U; /* aliasing */
        if (kira_metal_vk_validate_dyn_render(&rp) != KIRA_METAL_ERR_BAD_RENDER_PASS) {
            rc = -24;
            goto done;
        }

        if (kira_metal_present_pace_init(&pace, 1920, 1080, 1000000ULL, 1000000ULL, true) != KIRA_METAL_ERR_BAD_PACE ||
            kira_metal_present_pace_init(&pace, 1920, 1080, 16666666ULL, 8333333ULL, true) != KIRA_METAL_OK) {
            rc = -25;
            goto done;
        }
        if (kira_metal_present_pace_add_damage(&pace, (kira_damage_rect_t){ -10, -10, 50, 50 }) != KIRA_METAL_OK ||
            pace.damage_count != 1U ||
            pace.damage_rects[0].x != 0 || pace.damage_rects[0].w != 40) {
            rc = -26;
            goto done;
        }
        for (uint32_t i = 0U; i < KIRA_METAL_MAX_PRESENT_DAMAGE; i++) {
            if (kira_metal_present_pace_add_damage(&pace, (kira_damage_rect_t){ (int32_t)i * 10, 0, 8, 8 }) != KIRA_METAL_OK) {
                rc = -27;
                goto done;
            }
        }
        if (!pace.full_surface_damage) {
            rc = -28;
            goto done;
        }
    }

    /* Hardened .metallib section overlap & control-character function name rejection */
    {
        uint8_t bad_mtlb[256];
        memcpy(bad_mtlb, mtlb, sizeof(bad_mtlb));
        wr_u64_le(bad_mtlb + 0x28U, 100U); /* public_md_offset overlaps fn_list [88..144) */
        wr_u64_le(bad_mtlb + 0x30U, 16U);  /* public_md_size */
        if (kira_metal_mtlb_parse(bad_mtlb, sizeof(bad_mtlb), lib) != KIRA_METAL_ERR_BOUNDS) {
            rc = -29;
            goto done;
        }
        memcpy(bad_mtlb, mtlb, sizeof(bad_mtlb));
        bad_mtlb[98U] = (uint8_t)'\n'; /* control char in "fragMain" */
        if (kira_metal_mtlb_parse(bad_mtlb, sizeof(bad_mtlb), lib) != KIRA_METAL_ERR_BAD_RECORD) {
            rc = -30;
            goto done;
        }
    }

    /* 0-float INT8 anomaly guard verification */
    if (kira_metal_vk_int8_anomaly_score(0U, 0U, 0U, 0U) != 0U ||
        kira_metal_vk_int8_anomaly_score(1U, 1U, 1U, 0U) != 60U ||
        kira_metal_vk_int8_anomaly_score(5U, 5U, 5U, 5U) != 127U) {
        rc = -32;
        goto done;
    }

    /* Module E: 2 MiB MADV_HUGEPAGE arena & unbounded translation tables */
    if (kira_metal_vk_trans_table_selftest() != KIRA_METAL_OK) {
        rc = -31;
        goto done;
    }

    /* Module F: MTLDevice/Queue/CmdBuf/Encoders/Resources/IR & >4 MiB ring */
    if (kira_metal_vk_runtime_selftest() != KIRA_METAL_OK) {
        rc = -33;
        goto done;
    }

    if (kira_metal_vk_pipeline_selftest() != KIRA_METAL_OK) {
        rc = -34;
        goto done;
    }

    if (kira_metal_vk_bda_selftest() != KIRA_METAL_OK) {
        rc = -35;
        goto done;
    }

    if (kira_metal4_cache_selftest() != 0) {
        rc = -36;
        goto done;
    }

    /* Hardening: 2 MiB HugePage arena extent alignment, overflow-safe stride/offset,
     * strict monotonic epoch/fence sequencing, and 0-float INT8 residency/hotness scoring */
    {
        const uint8_t *aligned_base = (const uint8_t *)(uintptr_t)KIRA_HUGEPAGE_SIZE;
        uint64_t total_bytes = 0ULL;
        uint64_t epoch_out = 0ULL;

        /* Positive: 2 MiB-aligned 8 MiB extent (exceeds 4 MiB, no artificial cap) */
        if (!kira_metal_vk_arena_extent_valid(aligned_base, (size_t)4U * KIRA_HUGEPAGE_SIZE)) {
            rc = -37;
            goto done;
        }
        /* Negative: NULL, unaligned base, undersized extent, non-multiple of 2 MiB */
        if (kira_metal_vk_arena_extent_valid(NULL, KIRA_HUGEPAGE_SIZE) ||
            kira_metal_vk_arena_extent_valid(aligned_base + 1U, KIRA_HUGEPAGE_SIZE) ||
            kira_metal_vk_arena_extent_valid(aligned_base, KIRA_HUGEPAGE_SIZE / 2U) ||
            kira_metal_vk_arena_extent_valid(aligned_base, KIRA_HUGEPAGE_SIZE + 4096U)) {
            rc = -38;
            goto done;
        }

        /* Positive: aligned stride/offset inside 8 MiB arena */
        if (kira_metal_vk_validate_stride_offset(8ULL * 1024ULL * 1024ULL,
                                                 256ULL, 1024ULL, 64ULL, 256ULL,
                                                 &total_bytes) != KIRA_METAL_OK ||
            total_bytes != 65536ULL) {
            rc = -39;
            goto done;
        }
        /* Negative: non-pow2 align, unaligned offset, mul overflow, OOB */
        if (kira_metal_vk_validate_stride_offset(8ULL * 1024ULL * 1024ULL,
                                                 0ULL, 1ULL, 64ULL, 3ULL,
                                                 &total_bytes) != KIRA_METAL_ERR_ARGS ||
            kira_metal_vk_validate_stride_offset(8ULL * 1024ULL * 1024ULL,
                                                 128ULL, 1ULL, 64ULL, 256ULL,
                                                 &total_bytes) != KIRA_METAL_ERR_BAD_BINDING ||
            kira_metal_vk_validate_stride_offset(UINT64_MAX,
                                                 0ULL, 2ULL, (UINT64_MAX / 2ULL) + 1ULL, 0ULL,
                                                 &total_bytes) != KIRA_METAL_ERR_OVERFLOW ||
            total_bytes != 0ULL ||
            kira_metal_vk_validate_stride_offset(4096ULL,
                                                 4096ULL, 1ULL, 1ULL, 0ULL,
                                                 &total_bytes) != KIRA_METAL_ERR_BOUNDS) {
            rc = -40;
            goto done;
        }

        /* Positive: strictly increasing epoch */
        if (kira_metal_vk_fence_epoch_advance(10ULL, 11ULL, &epoch_out) != KIRA_METAL_OK ||
            epoch_out != 11ULL) {
            rc = -41;
            goto done;
        }
        /* Negative: NULL out, equal/backwards epoch, UINT64_MAX wrap/saturation */
        if (kira_metal_vk_fence_epoch_advance(10ULL, 11ULL, NULL) != KIRA_METAL_ERR_ARGS ||
            kira_metal_vk_fence_epoch_advance(10ULL, 10ULL, &epoch_out) != KIRA_METAL_ERR_BAD_STATE ||
            epoch_out != 10ULL ||
            kira_metal_vk_fence_epoch_advance(10ULL, 9ULL, &epoch_out) != KIRA_METAL_ERR_BAD_STATE ||
            epoch_out != 10ULL ||
            kira_metal_vk_fence_epoch_advance(UINT64_MAX - 1ULL, UINT64_MAX, &epoch_out) != KIRA_METAL_ERR_OVERFLOW ||
            epoch_out != (UINT64_MAX - 1ULL) ||
            kira_metal_vk_fence_epoch_advance(UINT64_MAX, UINT64_MAX, &epoch_out) != KIRA_METAL_ERR_OVERFLOW ||
            epoch_out != UINT64_MAX) {
            rc = -42;
            goto done;
        }

        /* 0-float INT8 residency/hotness score: fail-closed, normal, saturation */
        if (kira_metal_vk_int8_residency_hotness_score(10U, 2U, 0U, false) != 0 ||
            kira_metal_vk_int8_residency_hotness_score(1U, 0U, 5U, true) != 0 ||
            kira_metal_vk_int8_residency_hotness_score(5U, 1U, 2U, true) != 40 ||
            kira_metal_vk_int8_residency_hotness_score(UINT32_MAX, UINT32_MAX, 0U, true) != 127) {
            rc = -43;
            goto done;
        }
    }

    if (kira_metal_vk_staging_selftest() != KIRA_METAL_OK) {
        rc = -44;
        goto done;
    }

done:
    free(lib);
    free(layout);
    return rc;
}

/* ============================================================================
 * Kira-Metal4-ShaderCache
 * Content-addressed precompiled SPIR-V / Fossilize pipeline cache (0 B .bss)
 * ============================================================================ */

#define KIRA_M4_WIRE_HDR_SIZE 56U /* 24B entry + 32B key_hash */
#define KIRA_M4_CHUNK_WORDS   512U /* 2 KiB stack chunk buffer (< 4 KiB frame) */
_Static_assert(KIRA_M4_CHUNK_WORDS * 4U <= 2048U,
               "KIRA_M4_CHUNK_WORDS stack chunk buffer must be <= 2 KiB");

static const uint32_t m4_crc32_lut[256] = {
    0x00000000U, 0x77073096U, 0xEE0E612CU, 0x990951BAU, 0x076DC419U, 0x706AF48FU, 0xE963A535U, 0x9E6495A3U,
    0x0EDB8832U, 0x79DCB8A4U, 0xE0D5E91EU, 0x97D2D988U, 0x09B64C2BU, 0x7EB17CBDU, 0xE7B82D07U, 0x90BF1D91U,
    0x1DB71064U, 0x6AB020F2U, 0xF3B97148U, 0x84BE41DEU, 0x1ADAD47DU, 0x6DDDE4EBU, 0xF4D4B551U, 0x83D385C7U,
    0x136C9856U, 0x646BA8C0U, 0xFD62F97AU, 0x8A65C9ECU, 0x14015C4FU, 0x63066CD9U, 0xFA0F3D63U, 0x8D080DF5U,
    0x3B6E20C8U, 0x4C69105EU, 0xD56041E4U, 0xA2677172U, 0x3C03E4D1U, 0x4B04D447U, 0xD20D85FDU, 0xA50AB56BU,
    0x35B5A8FAU, 0x42B2986CU, 0xDBBBC9D6U, 0xACBCF940U, 0x32D86CE3U, 0x45DF5C75U, 0xDCD60DCFU, 0xABD13D59U,
    0x26D930ACU, 0x51DE003AU, 0xC8D75180U, 0xBFD06116U, 0x21B4F4B5U, 0x56B3C423U, 0xCFBA9599U, 0xB8BDA50FU,
    0x2802B89EU, 0x5F058808U, 0xC60CD9B2U, 0xB10BE924U, 0x2F6F7C87U, 0x58684C11U, 0xC1611DABU, 0xB6662D3DU,
    0x76DC4190U, 0x01DB7106U, 0x98D220BCU, 0xEFD5102AU, 0x71B18589U, 0x06B6B51FU, 0x9FBFE4A5U, 0xE8B8D433U,
    0x7807C9A2U, 0x0F00F934U, 0x9609A88EU, 0xE10E9818U, 0x7F6A0DBBU, 0x086D3D2DU, 0x91646C97U, 0xE6635C01U,
    0x6B6B51F4U, 0x1C6C6162U, 0x856530D8U, 0xF262004EU, 0x6C0695EDU, 0x1B01A57BU, 0x8208F4C1U, 0xF50FC457U,
    0x65B0D9C6U, 0x12B7E950U, 0x8BBEB8EAU, 0xFCB9887CU, 0x62DD1DDFU, 0x15DA2D49U, 0x8CD37CF3U, 0xFBD44C65U,
    0x4DB26158U, 0x3AB551CEU, 0xA3BC0074U, 0xD4BB30E2U, 0x4ADFA541U, 0x3DD895D7U, 0xA4D1C46DU, 0xD3D6F4FBU,
    0x4369E96AU, 0x346ED9FCU, 0xAD678846U, 0xDA60B8D0U, 0x44042D73U, 0x33031DE5U, 0xAA0A4C5FU, 0xDD0D7CC9U,
    0x5005713CU, 0x270241AAU, 0xBE0B1010U, 0xC90C2086U, 0x5768B525U, 0x206F85B3U, 0xB966D409U, 0xCE61E49FU,
    0x5EDEF90EU, 0x29D9C998U, 0xB0D09822U, 0xC7D7A8B4U, 0x59B33D17U, 0x2EB40D81U, 0xB7BD5C3BU, 0xC0BA6CADU,
    0xEDB88320U, 0x9ABFB3B6U, 0x03B6E20CU, 0x74B1D29AU, 0xEAD54739U, 0x9DD277AFU, 0x04DB2615U, 0x73DC1683U,
    0xE3630B12U, 0x94643B84U, 0x0D6D6A3EU, 0x7A6A5AA8U, 0xE40ECF0BU, 0x9309FF9DU, 0x0A00AE27U, 0x7D079EB1U,
    0xF00F9344U, 0x8708A3D2U, 0x1E01F268U, 0x6906C2FEU, 0xF762575DU, 0x806567CBU, 0x196C3671U, 0x6E6B06E7U,
    0xFED41B76U, 0x89D32BE0U, 0x10DA7A5AU, 0x67DD4ACCU, 0xF9B9DF6FU, 0x8EBEEFF9U, 0x17B7BE43U, 0x60B08ED5U,
    0xD6D6A3E8U, 0xA1D1937EU, 0x38D8C2C4U, 0x4FDFF252U, 0xD1BB67F1U, 0xA6BC5767U, 0x3FB506DDU, 0x48B2364BU,
    0xD80D2BDAU, 0xAF0A1B4CU, 0x36034AF6U, 0x41047A60U, 0xDF60EFC3U, 0xA867DF55U, 0x316E8EEFU, 0x4669BE79U,
    0xCB61B38CU, 0xBC66831AU, 0x256FD2A0U, 0x5268E236U, 0xCC0C7795U, 0xBB0B4703U, 0x220216B9U, 0x5505262FU,
    0xC5BA3BBEU, 0xB2BD0B28U, 0x2BB45A92U, 0x5CB36A04U, 0xC2D7FFA7U, 0xB5D0CF31U, 0x2CD99E8BU, 0x5BDEAE1DU,
    0x9B64C2B0U, 0xEC63F226U, 0x756AA39CU, 0x026D930AU, 0x9C0906A9U, 0xEB0E363FU, 0x72076785U, 0x05005713U,
    0x95BF4A82U, 0xE2B87A14U, 0x7BB12BAEU, 0x0CB61B38U, 0x92D28E9BU, 0xE5D5BE0DU, 0x7CDCEFB7U, 0x0BDBDF21U,
    0x86D3D2D4U, 0xF1D4E242U, 0x68DDB3F8U, 0x1FDA836EU, 0x81BE16CDU, 0xF6B9265BU, 0x6FB077E1U, 0x18B74777U,
    0x88085AE6U, 0xFF0F6A70U, 0x66063BCAU, 0x11010B5CU, 0x8F659EFFU, 0xF862AE69U, 0x616BFFD3U, 0x166CCF45U,
    0xA00AE278U, 0xD70DD2EEU, 0x4E048354U, 0x3903B3C2U, 0xA7672661U, 0xD06016F7U, 0x4969474DU, 0x3E6E77DBU,
    0xAED16A4AU, 0xD9D65ADCU, 0x40DF0B66U, 0x37D83BF0U, 0xA9BCAE53U, 0xDEBB9EC5U, 0x47B2CF7FU, 0x30B5FFE9U,
    0xBDBDF21CU, 0xCABAC28AU, 0x53B39330U, 0x24B4A3A6U, 0xBAD03605U, 0xCDD70693U, 0x54DE5729U, 0x23D967BFU,
    0xB3667A2EU, 0xC4614AB8U, 0x5D681B02U, 0x2A6F2B94U, 0xB40BBE37U, 0xC30C8EA1U, 0x5A05DF1BU, 0x2D02EF8DU
};

/*
 * Contract: m4_crc32_update
 *   requires:   data != NULL when len > 0.
 *   ensures:    updates IEEE 802.3 CRC32 over data[0..len-1] via .rodata LUT.
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static uint32_t m4_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        crc = (crc >> 8) ^ m4_crc32_lut[(crc ^ (uint32_t)data[i]) & 0xFFU];
    }
    return crc;
}

/*
 * Contract: m4_crc32_spirv_words
 *   requires:   spirv != NULL when word_count > 0.
 *   ensures:    computes IEEE 802.3 CRC32 over little-endian SPIR-V words.
 *   terminates: O(word_count)
 *   effects:    none (pure)
 */
static uint32_t m4_crc32_spirv_words(const uint32_t *spirv, size_t word_count) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < word_count; i++) {
        uint32_t w = spirv[i];
        crc = (crc >> 8) ^ m4_crc32_lut[(crc ^ (w & 0xFFU)) & 0xFFU];
        crc = (crc >> 8) ^ m4_crc32_lut[(crc ^ ((w >> 8) & 0xFFU)) & 0xFFU];
        crc = (crc >> 8) ^ m4_crc32_lut[(crc ^ ((w >> 16) & 0xFFU)) & 0xFFU];
        crc = (crc >> 8) ^ m4_crc32_lut[(crc ^ ((w >> 24) & 0xFFU)) & 0xFFU];
    }
    return ~crc;
}

/*
 * Contract: m4_derive_key_hash
 *   requires:   out_hash != NULL (32 bytes).
 *   ensures:    derives 256-bit integrity digest for Metal 4 cache entry.
 *   terminates: O(1)
 *   effects:    writes out_hash[0..31].
 */
static void m4_derive_key_hash(uint64_t key,
                               uint32_t spirv_words,
                               uint32_t payload_crc,
                               uint8_t out_hash[32]) {
    uint64_t st[4] = {
        0x6A09E667F3BCC908ULL,
        0xBB67AE8584CAA73BULL,
        0x3C6EF372FE94F82BULL,
        0xA54FF53A5F1D36F1ULL
    };
    mix_l2_word(st, (uint64_t)KIRA_METAL4_CACHE_MAGIC);
    mix_l2_word(st, key);
    mix_l2_word(st, ((uint64_t)spirv_words << 32) | (uint64_t)payload_crc);
    for (unsigned r = 0U; r < 4U; r++) {
        mix_l2_word(st, key ^ ((uint64_t)r << 48));
    }
    for (size_t i = 0U; i < 4U; i++) {
        wr_u64_le(out_hash + i * 8U, st[i]);
    }
}

/*
 * Contract: m4_ct_memeq
 *   requires:   a != NULL, b != NULL when len > 0.
 *   ensures:    constant-time equality check over len bytes.
 *   terminates: O(len)
 *   effects:    none (pure)
 */
static bool m4_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/*
 * Contract: m4_cache_dir_valid
 *   requires:   none
 *   ensures:    returns true iff cache_dir is non-empty, < 240B, no "..", printable.
 *   terminates: O(|cache_dir|)
 *   effects:    none (pure)
 */
static bool m4_cache_dir_valid(const char *cache_dir) {
    size_t len;
    if (cache_dir == NULL || cache_dir[0] == '\0' || cache_dir[0] == '-') {
        return false;
    }
    len = strlen(cache_dir);
    if (len == 0U || len >= 240U) {
        return false;
    }
    if (strstr(cache_dir, "..") != NULL) {
        return false;
    }
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)cache_dir[i];
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: m4_write_all
 *   requires:   fd >= 0, buf != NULL when len > 0.
 *   ensures:    writes len bytes to fd handling EINTR; returns 0 on success.
 *   terminates: bounded by len bytes written or I/O error.
 *   effects:    writes to fd.
 */
static int m4_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/*
 * Contract: m4_read_all
 *   requires:   fd >= 0, buf != NULL when len > 0.
 *   ensures:    reads len bytes from fd handling EINTR; returns 0 on success.
 *   terminates: bounded by len bytes read or EOF/error.
 *   effects:    reads fd, writes buf[0..len-1].
 */
static int m4_read_all(int fd, uint8_t *buf, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/*
 * Contract: kira_metal4_pipeline_key
 *   requires:   none
 *   ensures:    returns deterministic 64-bit FNV-1a pipeline cache key.
 *   terminates: O(len)
 *   effects:    none (pure)
 */
uint64_t kira_metal4_pipeline_key(const void *msl_or_spirv,
                                      size_t len,
                                      uint32_t pipeline_flags) {
    uint64_t h = 14695981039346656037ULL; /* FNV-1a 64-bit offset basis */
    uint8_t meta[16];
    size_t eff_len = (msl_or_spirv != NULL) ? len : 0U;

    wr_u32_le(meta + 0U, KIRA_METAL4_CACHE_MAGIC);
    wr_u32_le(meta + 4U, pipeline_flags);
    wr_u64_le(meta + 8U, (uint64_t)eff_len);

    h = fnv1a_update(h, meta, sizeof(meta));
    if (eff_len > 0U) {
        h = fnv1a_update(h, msl_or_spirv, eff_len);
    }
    return h;
}

/*
 * Contract: kira_metal4_cache_store
 *   requires:   cache_dir != NULL, spirv != NULL, word_count > 0.
 *   ensures:    atomically writes CRC32+ARX-authenticated SPIR-V cache entry.
 *   terminates: O(word_count)
 *   effects:    creates/locks/renames cache file in cache_dir.
 */
int kira_metal4_cache_store(const char *cache_dir,
                                uint64_t key,
                                const uint32_t *spirv,
                                size_t word_count) {
    char final_name[64];
    char tmp_name[96];
    uint8_t hdr[KIRA_M4_WIRE_HDR_SIZE];
    uint8_t chunk[KIRA_M4_CHUNK_WORDS * 4U];
    uint32_t payload_crc;
    int dir_fd = -1;
    int lock_fd = -1;
    int tmp_fd = -1;
    int rc = KIRA_METAL_ERR_BAD_RECORD;
    int n_final, n_tmp;

    if (!m4_cache_dir_valid(cache_dir) || spirv == NULL || word_count == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (word_count > (size_t)UINT32_MAX ||
        (uint64_t)word_count > (UINT64_MAX - (uint64_t)KIRA_M4_WIRE_HDR_SIZE) / 4ULL) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (spirv[0] != KIRA_METAL4_SPIRV_MAGIC) {
        return KIRA_METAL_ERR_MAGIC;
    }

    if (mkdir(cache_dir, 0700) != 0 && errno != EEXIST) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    dir_fd = open(cache_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    n_final = snprintf(final_name, sizeof(final_name), "km4c_%016llx.bin",
                       (unsigned long long)key);
    n_tmp = snprintf(tmp_name, sizeof(tmp_name), "km4c_%016llx.tmp.%ld",
                     (unsigned long long)key, (long)getpid());
    if (n_final <= 0 || (size_t)n_final >= sizeof(final_name) ||
        n_tmp <= 0 || (size_t)n_tmp >= sizeof(tmp_name)) {
        (void)close(dir_fd);
        return KIRA_METAL_ERR_BOUNDS;
    }

    lock_fd = openat(dir_fd, ".km4c.lock",
                     O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock_fd < 0) {
        (void)close(dir_fd);
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    while (flock(lock_fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            (void)close(lock_fd);
            (void)close(dir_fd);
            return KIRA_METAL_ERR_BAD_RECORD;
        }
    }

    (void)unlinkat(dir_fd, tmp_name, 0);
    tmp_fd = openat(dir_fd, tmp_name,
                    O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (tmp_fd < 0) {
        rc = KIRA_METAL_ERR_BAD_RECORD;
        goto out_unlock;
    }

    payload_crc = m4_crc32_spirv_words(spirv, word_count);
    wr_u32_le(hdr + 0U, KIRA_METAL4_CACHE_MAGIC);
    wr_u32_le(hdr + 4U, KIRA_METAL4_CACHE_VERSION);
    wr_u64_le(hdr + 8U, key);
    wr_u32_le(hdr + 16U, (uint32_t)word_count);
    wr_u32_le(hdr + 20U, payload_crc);
    m4_derive_key_hash(key, (uint32_t)word_count, payload_crc, hdr + 24U);

    if (m4_write_all(tmp_fd, hdr, sizeof(hdr)) != 0) {
        rc = KIRA_METAL_ERR_TRUNCATED;
        goto out_cleanup_tmp;
    }

    for (size_t off = 0U; off < word_count; off += KIRA_M4_CHUNK_WORDS) {
        size_t batch = word_count - off;
        if (batch > KIRA_M4_CHUNK_WORDS) {
            batch = KIRA_M4_CHUNK_WORDS;
        }
        for (size_t i = 0U; i < batch; i++) {
            wr_u32_le(chunk + i * 4U, spirv[off + i]);
        }
        if (m4_write_all(tmp_fd, chunk, batch * 4U) != 0) {
            rc = KIRA_METAL_ERR_TRUNCATED;
            goto out_cleanup_tmp;
        }
    }

    if (fsync(tmp_fd) != 0) {
        rc = KIRA_METAL_ERR_BAD_RECORD;
        goto out_cleanup_tmp;
    }
    if (close(tmp_fd) != 0) {
        tmp_fd = -1;
        rc = KIRA_METAL_ERR_BAD_RECORD;
        goto out_unlink_tmp;
    }
    tmp_fd = -1;

    if (renameat(dir_fd, tmp_name, dir_fd, final_name) != 0) {
        rc = KIRA_METAL_ERR_BAD_RECORD;
        goto out_unlink_tmp;
    }

    rc = KIRA_METAL_OK;
    goto out_unlock;

out_cleanup_tmp:
    if (tmp_fd >= 0) {
        (void)close(tmp_fd);
        tmp_fd = -1;
    }
out_unlink_tmp:
    (void)unlinkat(dir_fd, tmp_name, 0);
out_unlock:
    (void)flock(lock_fd, LOCK_UN);
    (void)close(lock_fd);
    (void)close(dir_fd);
    return rc;
}

/*
 * Contract: kira_metal4_cache_load
 *   requires:   cache_dir != NULL, out_spirv != NULL, out_words != NULL.
 *   ensures:    loads and verifies SPIR-V entry; zeroes out_spirv on corruption.
 *   terminates: O(spirv_words)
 *   effects:    reads cache file, writes out_spirv and *out_words.
 */
int kira_metal4_cache_load(const char *cache_dir,
                               uint64_t key,
                               uint32_t *out_spirv,
                               size_t max_words,
                               size_t *out_words) {
    char final_name[64];
    uint8_t hdr[KIRA_M4_WIRE_HDR_SIZE];
    uint8_t expected_hash[32];
    uint8_t chunk[KIRA_M4_CHUNK_WORDS * 4U];
    kira_metal4_cache_entry_t entry;
    struct stat st;
    uint32_t crc;
    uint64_t expected_size;
    int dir_fd = -1;
    int fd = -1;
    int n;

    if (out_words != NULL) {
        *out_words = 0U;
    }
    if (!m4_cache_dir_valid(cache_dir) || out_spirv == NULL ||
        max_words == 0U || out_words == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }

    n = snprintf(final_name, sizeof(final_name), "km4c_%016llx.bin",
                 (unsigned long long)key);
    if (n <= 0 || (size_t)n >= sizeof(final_name)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    dir_fd = open(cache_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir_fd < 0) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    fd = openat(dir_fd, final_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    (void)close(dir_fd);
    if (fd < 0) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < (off_t)KIRA_M4_WIRE_HDR_SIZE) {
        (void)close(fd);
        return KIRA_METAL_ERR_TRUNCATED;
    }

    if (m4_read_all(fd, hdr, sizeof(hdr)) != 0) {
        (void)close(fd);
        return KIRA_METAL_ERR_TRUNCATED;
    }

    entry.magic        = rd_u32_le(hdr + 0U);
    entry.version      = rd_u32_le(hdr + 4U);
    entry.pipeline_key = rd_u64_le(hdr + 8U);
    entry.spirv_words  = rd_u32_le(hdr + 16U);
    entry.payload_crc  = rd_u32_le(hdr + 20U);

    if (entry.magic != KIRA_METAL4_CACHE_MAGIC) {
        (void)close(fd);
        return KIRA_METAL_ERR_MAGIC;
    }
    if (entry.version != KIRA_METAL4_CACHE_VERSION ||
        entry.pipeline_key != key) {
        (void)close(fd);
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    if (entry.spirv_words == 0U) {
        (void)close(fd);
        return KIRA_METAL_ERR_BOUNDS;
    }
    {
        size_t eff_max_words = max_words;
        if (eff_max_words > SIZE_MAX / sizeof(uint32_t)) {
            eff_max_words = SIZE_MAX / sizeof(uint32_t);
        }
        if ((size_t)entry.spirv_words > eff_max_words) {
            (void)close(fd);
            return KIRA_METAL_ERR_OVERFLOW;
        }
    }

    expected_size = (uint64_t)KIRA_M4_WIRE_HDR_SIZE +
                    (uint64_t)entry.spirv_words * 4ULL;
    if ((uint64_t)st.st_size != expected_size) {
        (void)close(fd);
        return KIRA_METAL_ERR_TRUNCATED;
    }

    m4_derive_key_hash(entry.pipeline_key, entry.spirv_words,
                       entry.payload_crc, expected_hash);
    if (!m4_ct_memeq(hdr + 24U, expected_hash, sizeof(expected_hash))) {
        (void)close(fd);
        return KIRA_METAL_ERR_BAD_RECORD;
    }

    crc = 0xFFFFFFFFU;
    for (size_t off = 0U; off < (size_t)entry.spirv_words; off += KIRA_M4_CHUNK_WORDS) {
        size_t batch = (size_t)entry.spirv_words - off;
        if (batch > KIRA_M4_CHUNK_WORDS) {
            batch = KIRA_M4_CHUNK_WORDS;
        }
        if (m4_read_all(fd, chunk, batch * 4U) != 0) {
            (void)close(fd);
            memset(out_spirv, 0, (size_t)entry.spirv_words * sizeof(uint32_t));
            return KIRA_METAL_ERR_TRUNCATED;
        }
        crc = m4_crc32_update(crc, chunk, batch * 4U);
        for (size_t i = 0U; i < batch; i++) {
            out_spirv[off + i] = rd_u32_le(chunk + i * 4U);
        }
    }
    (void)close(fd);

    if ((~crc) != entry.payload_crc) {
        memset(out_spirv, 0, (size_t)entry.spirv_words * sizeof(uint32_t));
        return KIRA_METAL_ERR_BAD_RECORD;
    }
    if (out_spirv[0] != KIRA_METAL4_SPIRV_MAGIC) {
        memset(out_spirv, 0, (size_t)entry.spirv_words * sizeof(uint32_t));
        return KIRA_METAL_ERR_MAGIC;
    }

    *out_words = (size_t)entry.spirv_words;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal4_cache_selftest
 *   requires:   none
 *   ensures:    verifies >4 MiB SPIR-V 2 MiB HugePage round-trip, corruption, and truncation.
 *   terminates: O(1) bounded
 *   effects:    temporary /tmp cache dir and 2 MiB HugePage buffers.
 */
int kira_metal4_cache_selftest(void) {
    char dir[128];
    char entry_path[300];
    char lock_path[300];
    uint32_t valid_spirv[16] = {
        KIRA_METAL4_SPIRV_MAGIC,
        0x00010500U, 0x0008000AU, 0x00000010U,
        0x00000000U, 0x00020011U, 0x00000001U, 0x0003000EU,
        0x00000000U, 0x00000001U, 0x0005000FU, 0x00000004U,
        0x00000004U, 0x6E69616DU, 0x00000000U, 0x000100FD
    };
    uint32_t bad_spirv[4] = { 0xDEADBEEFU, 1U, 2U, 3U };
    uint32_t loaded[16];
    size_t loaded_words = 0U;
    uint64_t k1, k2, k3;
    int rc = 0;
    int fd;
    int n_dir, n_lock, n_entry;

    n_dir = snprintf(dir, sizeof(dir), "/tmp/kira_m4_cache_%ld", (long)getpid());
    if (n_dir <= 0 || (size_t)n_dir >= sizeof(dir)) {
        return -1;
    }
    n_lock = snprintf(lock_path, sizeof(lock_path), "%s/.km4c.lock", dir);
    if (n_lock <= 0 || (size_t)n_lock >= sizeof(lock_path)) {
        return -2;
    }

    /* 1. Deterministic FNV-1a pipeline key */
    k1 = kira_metal4_pipeline_key(valid_spirv, sizeof(valid_spirv), 0x01U);
    k2 = kira_metal4_pipeline_key(valid_spirv, sizeof(valid_spirv), 0x01U);
    k3 = kira_metal4_pipeline_key(valid_spirv, sizeof(valid_spirv), 0x02U);
    if (k1 == 0ULL || k1 != k2 || k1 == k3) {
        return -3;
    }

    n_entry = snprintf(entry_path, sizeof(entry_path), "%s/km4c_%016llx.bin",
                       dir, (unsigned long long)k1);
    if (n_entry <= 0 || (size_t)n_entry >= sizeof(entry_path)) {
        return -4;
    }

    /* 2. Reject invalid cache_dir (.. and empty) and invalid SPIR-V magic */
    if (kira_metal4_cache_store("", k1, valid_spirv, 16U) == KIRA_METAL_OK ||
        kira_metal4_cache_store("/tmp/../tmp/bad_km4c", k1, valid_spirv, 16U) == KIRA_METAL_OK ||
        kira_metal4_cache_store(dir, k1, bad_spirv, 4U) != KIRA_METAL_ERR_MAGIC ||
        kira_metal4_cache_store(dir, k1, valid_spirv, 0U) != KIRA_METAL_ERR_ARGS) {
        rc = -5;
        goto cleanup;
    }

    /* Verify > 4 MiB (5 MiB = 1310720 words) SPIR-V store/load via 2 MiB HugePage */
    {
        const size_t big_words = 1310720U;
        kira_huge_buf_t h_in;
        kira_huge_buf_t h_out;
        uint32_t *big_in;
        uint32_t *big_out;
        uint64_t big_key;
        size_t big_loaded = 0U;
        char big_path[300];
        if (!kira_huge_alloc(big_words * sizeof(uint32_t), true, &h_in)) {
            rc = -14;
            goto cleanup;
        }
        if (!kira_huge_alloc(big_words * sizeof(uint32_t), true, &h_out)) {
            kira_huge_free(&h_in);
            rc = -14;
            goto cleanup;
        }
        big_in = (uint32_t *)h_in.ptr;
        big_out = (uint32_t *)h_out.ptr;
        big_in[0] = KIRA_METAL4_SPIRV_MAGIC;
        big_in[1] = 0x00010500U;
        big_in[big_words - 1U] = 0x000100FDU;
        big_key = kira_metal4_pipeline_key(big_in, big_words * sizeof(uint32_t), 0x04U);
        (void)snprintf(big_path, sizeof(big_path), "%s/km4c_%016llx.bin",
                       dir, (unsigned long long)big_key);
        if (kira_metal4_cache_store(dir, big_key, big_in, big_words) != KIRA_METAL_OK ||
            kira_metal4_cache_load(dir, big_key, big_out, big_words, &big_loaded) != KIRA_METAL_OK ||
            big_loaded != big_words ||
            big_out[big_words - 1U] != 0x000100FDU) {
            (void)unlink(big_path);
            kira_huge_free(&h_in);
            kira_huge_free(&h_out);
            rc = -15;
            goto cleanup;
        }
        (void)unlink(big_path);
        kira_huge_free(&h_in);
        kira_huge_free(&h_out);
    }

    /* 3. Store -> warm load round-trip */
    if (kira_metal4_cache_store(dir, k1, valid_spirv, 16U) != KIRA_METAL_OK) {
        rc = -6;
        goto cleanup;
    }
    memset(loaded, 0, sizeof(loaded));
    if (kira_metal4_cache_load(dir, k1, loaded, 16U, &loaded_words) != KIRA_METAL_OK ||
        loaded_words != 16U ||
        memcmp(loaded, valid_spirv, sizeof(valid_spirv)) != 0) {
        rc = -7;
        goto cleanup;
    }

    /* 4. Corruption rejection (flip a payload byte) */
    fd = open(entry_path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        rc = -8;
        goto cleanup;
    }
    {
        uint8_t b = 0U;
        if (lseek(fd, (off_t)(KIRA_M4_WIRE_HDR_SIZE + 8U), SEEK_SET) < 0 ||
            read(fd, &b, 1U) != 1) {
            (void)close(fd);
            rc = -9;
            goto cleanup;
        }
        b ^= 0x5AU;
        if (lseek(fd, (off_t)(KIRA_M4_WIRE_HDR_SIZE + 8U), SEEK_SET) < 0 ||
            write(fd, &b, 1U) != 1) {
            (void)close(fd);
            rc = -10;
            goto cleanup;
        }
        (void)close(fd);
    }
    if (kira_metal4_cache_load(dir, k1, loaded, 16U, &loaded_words) != KIRA_METAL_ERR_BAD_RECORD ||
        loaded_words != 0U) {
        rc = -11;
        goto cleanup;
    }

    /* 5. Truncation rejection */
    if (truncate(entry_path, (off_t)(KIRA_M4_WIRE_HDR_SIZE + 4U)) != 0) {
        rc = -12;
        goto cleanup;
    }
    if (kira_metal4_cache_load(dir, k1, loaded, 16U, &loaded_words) != KIRA_METAL_ERR_TRUNCATED ||
        loaded_words != 0U) {
        rc = -13;
        goto cleanup;
    }

cleanup:
    (void)unlink(entry_path);
    (void)unlink(lock_path);
    (void)rmdir(dir);
    return rc;
}

/*
 * Contract: kira_metal_vk_validate_pipeline
 *   requires:   desc != NULL.
 *   ensures:    validates stage mask, push constants, threadgroup overflow, and layout.
 *   terminates: O(binding_count^2)
 *   effects:    writes *out_tg_invocations when non-NULL.
 */
int kira_metal_vk_validate_pipeline(const kira_metal_vk_pipeline_desc_t *desc,
                                    uint32_t *out_tg_invocations) {
    uint32_t tg_invocations = 0U;
    if (out_tg_invocations != NULL) { *out_tg_invocations = 0U; }
    if (desc == NULL) { return KIRA_METAL_ERR_ARGS; }
    if (desc->stage_mask == 0U ||
        (desc->stage_mask & ~KIRA_METAL_SHADER_STAGE_ALL_MASK) != 0U ||
        ((desc->stage_mask & KIRA_SHADER_STAGE_COMPUTE) != 0U &&
         desc->stage_mask != KIRA_SHADER_STAGE_COMPUTE)) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }
    if (desc->push_constant_bytes > KIRA_METAL_VK_MAX_PUSH_CONST_BYTES) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if ((desc->push_constant_bytes & 3U) != 0U) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }
    if (desc->stage_mask == KIRA_SHADER_STAGE_COMPUTE) {
        uint32_t xy;
        if (desc->threadgroup_x == 0U || desc->threadgroup_y == 0U ||
            desc->threadgroup_z == 0U) {
            return KIRA_METAL_ERR_BOUNDS;
        }
        if (desc->threadgroup_x > KIRA_METAL_VK_MAX_TG_INVOCATIONS ||
            desc->threadgroup_y > KIRA_METAL_VK_MAX_TG_INVOCATIONS / desc->threadgroup_x) {
            return KIRA_METAL_ERR_OVERFLOW;
        }
        xy = desc->threadgroup_x * desc->threadgroup_y;
        if (desc->threadgroup_z > KIRA_METAL_VK_MAX_TG_INVOCATIONS / xy) {
            return KIRA_METAL_ERR_OVERFLOW;
        }
        tg_invocations = xy * desc->threadgroup_z;
    } else if (desc->threadgroup_x != 0U || desc->threadgroup_y != 0U ||
               desc->threadgroup_z != 0U) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }
    if (desc->layout != NULL) {
        int rc = vk_layout_validate(desc->layout);
        if (rc != KIRA_METAL_OK) { return rc; }
    }
    if (out_tg_invocations != NULL) { *out_tg_invocations = tg_invocations; }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_pipeline_selftest
 *   requires:   none
 *   ensures:    returns KIRA_METAL_OK iff pipeline validation checks pass.
 *   terminates: O(1)
 *   effects:    stack-local tests only.
 */
int kira_metal_vk_pipeline_selftest(void) {
    kira_metal_binding_t b = { KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_COMPUTE, 1U, true };
    kira_metal_vk_layout_t layout;
    uint32_t inv = 0U;
    if (kira_metal_vk_map_descriptors(&b, 1U, &layout) != KIRA_METAL_OK) { return -1; }
    const kira_metal_vk_pipeline_desc_t ok_cs  = { KIRA_SHADER_STAGE_COMPUTE, 128U, 16U, 8U, 8U, &layout };
    const kira_metal_vk_pipeline_desc_t ok_gfx = { KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT, 64U, 0U, 0U, 0U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_pc = { KIRA_SHADER_STAGE_COMPUTE, 132U, 8U, 8U, 1U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_al = { KIRA_SHADER_STAGE_COMPUTE, 6U, 8U, 8U, 1U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_zr = { KIRA_SHADER_STAGE_COMPUTE, 16U, 8U, 0U, 1U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_ov = { KIRA_SHADER_STAGE_COMPUTE, 16U, 65536U, 65536U, 1U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_lm = { KIRA_SHADER_STAGE_COMPUTE, 16U, 32U, 32U, 2U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_mx = { KIRA_SHADER_STAGE_COMPUTE | KIRA_SHADER_STAGE_VERTEX, 16U, 8U, 8U, 1U, NULL };
    const kira_metal_vk_pipeline_desc_t bad_st = { 0x80000000U, 0U, 0U, 0U, 0U, NULL };
    if (kira_metal_vk_validate_pipeline(&ok_cs, &inv) != KIRA_METAL_OK || inv != 1024U ||
        kira_metal_vk_validate_pipeline(&ok_gfx, &inv) != KIRA_METAL_OK || inv != 0U ||
        kira_metal_vk_validate_pipeline(NULL, &inv) != KIRA_METAL_ERR_ARGS ||
        kira_metal_vk_validate_pipeline(&bad_pc, &inv) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_vk_validate_pipeline(&bad_al, &inv) != KIRA_METAL_ERR_BAD_LAYOUT ||
        kira_metal_vk_validate_pipeline(&bad_zr, &inv) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_vk_validate_pipeline(&bad_ov, &inv) != KIRA_METAL_ERR_OVERFLOW ||
        kira_metal_vk_validate_pipeline(&bad_lm, &inv) != KIRA_METAL_ERR_OVERFLOW ||
        kira_metal_vk_validate_pipeline(&bad_mx, &inv) != KIRA_METAL_ERR_BAD_LAYOUT ||
        kira_metal_vk_validate_pipeline(&bad_st, &inv) != KIRA_METAL_ERR_BAD_LAYOUT) {
        return -2;
    }
    return KIRA_METAL_OK;
}

/* ============================================================================
 * Module D: Tier-2 Nested MTLBuffer BDA (Buffer Device Address) Residency
 * ============================================================================ */

/*
 * Contract: bda_ranges_overlap_u64
 *   requires:   none
 *   ensures:    returns true iff two BDA intervals overlap.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool bda_ranges_overlap_u64(uint64_t a_start, uint64_t a_len,
                                   uint64_t b_start, uint64_t b_len) {
    return ranges_overlap_u64(a_start, a_len, b_start, b_len);
}

/*
 * Contract: bda_contains_u64
 *   requires:   none
 *   ensures:    returns true iff [addr, addr+access_size) lies in [base, base+size).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool bda_contains_u64(uint64_t base, uint64_t size,
                             uint64_t addr, uint64_t access_size) {
    if (addr < base || (addr - base) > size) {
        return false;
    }
    return access_size <= size - (addr - base);
}

/*
 * Contract: kira_metal_vk_validate_bda_residency
 *   requires:   set != NULL, (regions != NULL || region_count == 0), (refs != NULL || ref_count == 0).
 *   ensures:    validates acyclic Tier-2 BDA regions, residency, and ref containment.
 *   terminates: O(region_count^2 + ref_count * region_count)
 *   effects:    writes *out_validated_refs when non-NULL.
 */
int kira_metal_vk_validate_bda_residency(
        const kira_metal_residency_set_t *set,
        const kira_metal_bda_region_t *regions,
        size_t region_count,
        const kira_metal_bda_ref_t *refs,
        size_t ref_count,
        uint32_t *out_validated_refs) {
    uint32_t validated = 0U;

    if (out_validated_refs != NULL) {
        *out_validated_refs = 0U;
    }
    if (set == NULL || (region_count > 0U && regions == NULL) ||
        (ref_count > 0U && refs == NULL)) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (region_count > (size_t)UINT32_MAX || ref_count > (size_t)UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }
    if (!set->resident || set->commit_gen == 0ULL) {
        return KIRA_METAL_ERR_BDA_UNRESIDENT;
    }

    for (size_t i = 0U; i < region_count; i++) {
        const kira_metal_bda_region_t *r = &regions[i];
        if (r->gpu_res_id == 0ULL || r->bda_base == 0ULL ||
            (r->bda_base & 3ULL) != 0ULL || r->byte_size == 0ULL ||
            r->byte_size > UINT64_MAX - r->bda_base ||
            r->heap_id == r->gpu_res_id) {
            return KIRA_METAL_ERR_BDA_BOUNDS;
        }
        if (r->depth > KIRA_METAL_MAX_BDA_DEPTH) {
            return KIRA_METAL_ERR_BDA_CYCLE;
        }
        if (!kira_metal_residency_contains(set, r->gpu_res_id, r->heap_id)) {
            return KIRA_METAL_ERR_BDA_UNRESIDENT;
        }
        for (size_t j = 0U; j < i; j++) {
            const kira_metal_bda_region_t *prev = &regions[j];
            if (prev->gpu_res_id == r->gpu_res_id ||
                bda_ranges_overlap_u64(prev->bda_base, prev->byte_size,
                                       r->bda_base, r->byte_size)) {
                return KIRA_METAL_ERR_BDA_BOUNDS;
            }
        }
    }

    for (size_t k = 0U; k < ref_count; k++) {
        const kira_metal_bda_ref_t *ref = &refs[k];
        const kira_metal_bda_region_t *parent = NULL;
        const kira_metal_bda_region_t *target = NULL;

        if (ref->parent_res_id == 0ULL || ref->target_bda == 0ULL ||
            ref->access_size == 0ULL ||
            ref->access_size > UINT64_MAX - ref->target_bda) {
            return KIRA_METAL_ERR_BDA_BOUNDS;
        }
        if (ref->depth == 0U || ref->depth > KIRA_METAL_MAX_BDA_DEPTH) {
            return KIRA_METAL_ERR_BDA_CYCLE;
        }

        for (size_t i = 0U; i < region_count; i++) {
            if (regions[i].gpu_res_id == ref->parent_res_id) {
                parent = &regions[i];
                break;
            }
        }
        if (parent == NULL || !parent->is_arg_buf) {
            return KIRA_METAL_ERR_BDA_BOUNDS;
        }
        if (parent->depth >= ref->depth) {
            return KIRA_METAL_ERR_BDA_CYCLE;
        }

        for (size_t i = 0U; i < region_count; i++) {
            if (bda_contains_u64(regions[i].bda_base, regions[i].byte_size,
                                 ref->target_bda, ref->access_size)) {
                target = &regions[i];
                break;
            }
        }
        if (target == NULL) {
            return KIRA_METAL_ERR_BDA_BOUNDS;
        }
        if (target->is_arg_buf && (ref->target_bda & 3ULL) != 0ULL) {
            return KIRA_METAL_ERR_BDA_BOUNDS;
        }
        if (target->gpu_res_id == parent->gpu_res_id ||
            target->depth < ref->depth) {
            return KIRA_METAL_ERR_BDA_CYCLE;
        }
        if (!kira_metal_residency_contains(set, target->gpu_res_id, target->heap_id)) {
            return KIRA_METAL_ERR_BDA_UNRESIDENT;
        }
        validated++;
    }

    if (out_validated_refs != NULL) {
        *out_validated_refs = validated;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_bda_selftest
 *   requires:   none
 *   ensures:    returns KIRA_METAL_OK iff BDA residency & cycle checks pass.
 *   terminates: O(1)
 *   effects:    temporary heap residency set freed before return.
 */
int kira_metal_vk_bda_selftest(void) {
    kira_metal_residency_set_t *rset = (kira_metal_residency_set_t *)calloc(1U, sizeof(*rset));
    uint32_t validated = 0U;
    int rc = 0;

    if (rset == NULL) {
        return -1;
    }
    if (kira_metal_residency_init(rset) != KIRA_METAL_OK ||
        kira_metal_residency_stage_add(rset, 0xA000ULL, 0ULL, KIRA_METAL_ALLOC_HEAP) != KIRA_METAL_OK ||
        kira_metal_residency_stage_add(rset, 0xB001ULL, 0ULL, KIRA_METAL_ALLOC_BUFFER) != KIRA_METAL_OK ||
        kira_metal_residency_stage_add(rset, 0xB002ULL, 0ULL, KIRA_METAL_ALLOC_BUFFER) != KIRA_METAL_OK ||
        kira_metal_residency_commit(rset, true) != KIRA_METAL_OK) {
        free(rset);
        return -2;
    }

    {
        const kira_metal_bda_region_t regions[3] = {
            { 0xB001ULL, 0ULL,      0x10000000ULL, 4096ULL, 0U, true  }, /* root Tier-2 argbuf */
            { 0xB002ULL, 0ULL,      0x20000000ULL, 4096ULL, 1U, true  }, /* nested argbuf */
            { 0xC003ULL, 0xA000ULL, 0x30000000ULL, 8192ULL, 2U, false }  /* leaf heap-backed MTLBuffer */
        };
        const kira_metal_bda_ref_t ok_refs[2] = {
            { 0xB001ULL, 0x20000000ULL, 64ULL,  1U },
            { 0xB002ULL, 0x30000100ULL, 256ULL, 2U }
        };
        const kira_metal_bda_ref_t oob_ref[1] = {
            { 0xB002ULL, 0x30001F80ULL, 256ULL, 2U } /* overflows 8192B leaf */
        };
        const kira_metal_bda_ref_t cycle_ref[1] = {
            { 0xB002ULL, 0x10000000ULL, 64ULL,  2U } /* back-edge to depth-0 root */
        };
        const kira_metal_bda_region_t unres_regions[2] = {
            { 0xB001ULL, 0ULL, 0x10000000ULL, 4096ULL, 0U, true  },
            { 0xDEADULL, 0ULL, 0x40000000ULL, 4096ULL, 1U, false }
        };

        if (kira_metal_vk_validate_bda_residency(rset, regions, 3U, ok_refs, 2U, &validated) != KIRA_METAL_OK ||
            validated != 2U) {
            rc = -3;
            goto done;
        }
        if (kira_metal_vk_validate_bda_residency(rset, regions, 3U, oob_ref, 1U, &validated) != KIRA_METAL_ERR_BDA_BOUNDS) {
            rc = -4;
            goto done;
        }
        if (kira_metal_vk_validate_bda_residency(rset, regions, 3U, cycle_ref, 1U, &validated) != KIRA_METAL_ERR_BDA_CYCLE) {
            rc = -5;
            goto done;
        }
        if (kira_metal_vk_validate_bda_residency(rset, unres_regions, 2U, NULL, 0U, &validated) != KIRA_METAL_ERR_BDA_UNRESIDENT) {
            rc = -6;
            goto done;
        }
        {
            const kira_metal_bda_region_t self_heap[1] = {
                { 0xB001ULL, 0xB001ULL, 0x10000000ULL, 4096ULL, 0U, true }
            };
            const kira_metal_bda_ref_t unaligned_arg_ref[1] = {
                { 0xB001ULL, 0x20000002ULL, 64ULL, 1U }
            };
            if (kira_metal_vk_validate_bda_residency(rset, self_heap, 1U, NULL, 0U, &validated) != KIRA_METAL_ERR_BDA_BOUNDS) {
                rc = -7;
                goto done;
            }
            if (kira_metal_vk_validate_bda_residency(rset, regions, 3U, unaligned_arg_ref, 1U, &validated) != KIRA_METAL_ERR_BDA_BOUNDS) {
                rc = -8;
                goto done;
            }
        }
    }

done:
    free(rset);
    return rc;
}

/* ============================================================================
 * Module E: 2 MiB MADV_HUGEPAGE Arena & Unbounded Translation Tables (0 B .bss)
 * ============================================================================ */

/*
 * Contract: kira_metal_vk_arena_init
 *   requires:   arena != NULL.
 *   ensures:    allocates primary slab >= max(initial_bytes, 2 MiB) via kira_huge_alloc.
 *   terminates: O(1)
 *   effects:    allocates hugepage-backed memory and initializes *arena.
 */
int kira_metal_vk_arena_init(kira_metal_vk_arena_t *arena, size_t initial_bytes) {
    size_t req_bytes;
    size_t cap;
    kira_huge_alloc_meta_t meta;

    if (arena == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(arena, 0, sizeof(*arena));

    req_bytes = (initial_bytes < KIRA_METAL_ARENA_SLAB_MIN_BYTES)
                ? KIRA_METAL_ARENA_SLAB_MIN_BYTES
                : initial_bytes;
    if (req_bytes > SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    req_bytes = kira_huge_align_up(req_bytes, KIRA_HUGEPAGE_SIZE);
    if (req_bytes == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    if (!kira_huge_alloc_tier_policy(req_bytes, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, &arena->slabs[0], &meta) ||
        !kira_huge_truss_buf_valid(&arena->slabs[0], req_bytes) ||
        (arena->slabs[0].mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(&arena->slabs[0]);
        return KIRA_METAL_ERR_NOMEM;
    }

    cap = (arena->slabs[0].mapped_len > 0U) ? arena->slabs[0].mapped_len : req_bytes;
    arena->slab_caps[0]    = cap;
    arena->slab_used[0]    = 0U;
    arena->slab_count      = 1U;
    arena->total_allocated = cap;
    arena->total_used      = 0U;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_arena_alloc
 *   requires:   arena != NULL, out_ptr != NULL, bytes > 0, align == 0 or pow2 <= 2 MiB.
 *   ensures:    returns aligned zeroed slice in *out_ptr, adding 2 MiB+ slabs as needed.
 *   terminates: O(1)
 *   effects:    mutates *arena and may allocate a new slab via kira_huge_alloc.
 */
int kira_metal_vk_arena_alloc(kira_metal_vk_arena_t *arena,
                               size_t bytes,
                               size_t align,
                               void **out_ptr) {
    size_t eff_align;
    uint32_t top;
    size_t cur_used;
    size_t aligned_off;
    size_t prev_cap;
    size_t next_cap;
    size_t min_needed;
    size_t new_cap;

    if (out_ptr != NULL) {
        *out_ptr = NULL;
    }
    if (arena == NULL || out_ptr == NULL || bytes == 0U ||
        arena->slab_count == 0U || arena->slab_count > KIRA_METAL_ARENA_MAX_SLABS) {
        return KIRA_METAL_ERR_ARGS;
    }

    eff_align = (align == 0U) ? 16U : align;
    if (!kira_huge_truss_is_pow2(eff_align) || eff_align > KIRA_HUGEPAGE_SIZE) {
        return KIRA_METAL_ERR_ARGS;
    }

    top = arena->slab_count - 1U;
    if (arena->slabs[top].ptr == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    cur_used = arena->slab_used[top];
    if (cur_used <= SIZE_MAX - (eff_align - 1U)) {
        aligned_off = kira_huge_align_up(cur_used, eff_align);
        if (aligned_off <= arena->slab_caps[top] &&
            bytes <= arena->slab_caps[top] - aligned_off) {
            uint8_t *base = (uint8_t *)arena->slabs[top].ptr;
            *out_ptr = (void *)(base + aligned_off);
            size_t delta = (aligned_off - cur_used) + bytes;
            arena->slab_used[top] = aligned_off + bytes;
            arena->total_used = (delta <= SIZE_MAX - arena->total_used)
                                    ? (arena->total_used + delta)
                                    : SIZE_MAX;
            return KIRA_METAL_OK;
        }
    }

    if (arena->slab_count >= KIRA_METAL_ARENA_MAX_SLABS) {
        return KIRA_METAL_ERR_TOO_MANY;
    }
    if (bytes > SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    min_needed = kira_huge_align_up(bytes, KIRA_HUGEPAGE_SIZE);
    if (min_needed == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    prev_cap = arena->slab_caps[top];
    next_cap = (prev_cap <= SIZE_MAX / 2U) ? (prev_cap * 2U) : prev_cap;
    if (next_cap < KIRA_METAL_ARENA_SLAB_MIN_BYTES) {
        next_cap = KIRA_METAL_ARENA_SLAB_MIN_BYTES;
    }
    if (next_cap < min_needed) {
        next_cap = min_needed;
    }

    {
        kira_huge_alloc_meta_t meta;
        if (!kira_huge_alloc_tier_policy(next_cap, KIRA_HUGE_TIER_2M, true,
                                         KIRA_HUGE_FORK_BEST_EFFORT,
                                         &arena->slabs[arena->slab_count], &meta) ||
            !kira_huge_truss_buf_valid(&arena->slabs[arena->slab_count], next_cap) ||
            (arena->slabs[arena->slab_count].mapped_len > 0U && !meta.trim_verified)) {
            kira_huge_free(&arena->slabs[arena->slab_count]);
            return KIRA_METAL_ERR_NOMEM;
        }
    }

    new_cap = (arena->slabs[arena->slab_count].mapped_len > 0U)
              ? arena->slabs[arena->slab_count].mapped_len
              : next_cap;
    arena->slab_caps[arena->slab_count] = new_cap;
    arena->slab_used[arena->slab_count] = bytes;
    arena->slab_count++;
    arena->total_allocated = (new_cap <= SIZE_MAX - arena->total_allocated)
                                 ? (arena->total_allocated + new_cap)
                                 : SIZE_MAX;
    arena->total_used = (bytes <= SIZE_MAX - arena->total_used)
                            ? (arena->total_used + bytes)
                            : SIZE_MAX;

    *out_ptr = arena->slabs[arena->slab_count - 1U].ptr;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_arena_reset
 *   requires:   arena != NULL.
 *   ensures:    frees secondary slabs and zeroes used bytes in slab[0].
 *   terminates: O(slab_count)
 *   effects:    mutates *arena.
 */
int kira_metal_vk_arena_reset(kira_metal_vk_arena_t *arena) {
    if (arena == NULL || arena->slab_count == 0U ||
        arena->slab_count > KIRA_METAL_ARENA_MAX_SLABS) {
        return KIRA_METAL_ERR_ARGS;
    }

    for (uint32_t i = 1U; i < arena->slab_count; i++) {
        kira_huge_free(&arena->slabs[i]);
        arena->slab_caps[i] = 0U;
        arena->slab_used[i] = 0U;
    }
    if (arena->slabs[0].ptr != NULL && arena->slab_used[0] > 0U) {
        memset(arena->slabs[0].ptr, 0, arena->slab_used[0]);
    }
    arena->slab_used[0]    = 0U;
    arena->slab_count      = 1U;
    arena->total_allocated = arena->slab_caps[0];
    arena->total_used      = 0U;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_arena_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    frees all slabs in *arena and zeroes *arena.
 *   terminates: O(slab_count)
 *   effects:    unmaps/frees arena slabs and zeroes *arena.
 */
void kira_metal_vk_arena_destroy(kira_metal_vk_arena_t *arena) {
    uint32_t count;
    if (arena == NULL) {
        return;
    }
    count = arena->slab_count;
    if (count > KIRA_METAL_ARENA_MAX_SLABS) {
        count = KIRA_METAL_ARENA_MAX_SLABS;
    }
    for (uint32_t i = 0U; i < count; i++) {
        kira_huge_free(&arena->slabs[i]);
    }
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_metal_vk_trans_table_init
 *   requires:   tbl != NULL.
 *   ensures:    initializes translation table backed by 2 MiB MADV_HUGEPAGE arena.
 *   terminates: O(1)
 *   effects:    allocates arena slabs and initializes *tbl.
 */
int kira_metal_vk_trans_table_init(kira_metal_vk_trans_table_t *tbl,
                                    size_t initial_arena_bytes) {
    int rc;
    void *fn_mem = NULL;
    void *bind_mem = NULL;
    const uint32_t init_fn_cap = 64U;
    const uint32_t init_bind_cap = 128U;

    if (tbl == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(tbl, 0, sizeof(*tbl));

    rc = kira_metal_vk_arena_init(&tbl->arena, initial_arena_bytes);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    rc = kira_metal_vk_arena_alloc(&tbl->arena,
                                   (size_t)init_fn_cap * sizeof(kira_metal_fn_entry_t),
                                   16U, &fn_mem);
    if (rc != KIRA_METAL_OK) {
        kira_metal_vk_arena_destroy(&tbl->arena);
        return rc;
    }

    rc = kira_metal_vk_arena_alloc(&tbl->arena,
                                   (size_t)init_bind_cap * sizeof(kira_metal_vk_binding_t),
                                   16U, &bind_mem);
    if (rc != KIRA_METAL_OK) {
        kira_metal_vk_arena_destroy(&tbl->arena);
        return rc;
    }

    tbl->functions   = (kira_metal_fn_entry_t *)fn_mem;
    tbl->fn_cap      = init_fn_cap;
    tbl->bindings    = (kira_metal_vk_binding_t *)bind_mem;
    tbl->binding_cap = init_bind_cap;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_trans_table_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    destroys arena and zeroes *tbl.
 *   terminates: O(slab_count)
 *   effects:    unmaps/frees arena and zeroes *tbl.
 */
void kira_metal_vk_trans_table_destroy(kira_metal_vk_trans_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    kira_metal_vk_arena_destroy(&tbl->arena);
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: trans_table_grow_functions
 *   requires:   tbl != NULL.
 *   ensures:    grows function table inside 2 MiB HugePage arena to >= min_cap.
 *   terminates: O(log(min_cap))
 *   effects:    mutates tbl->arena, tbl->functions, tbl->fn_cap.
 */
static int trans_table_grow_functions(kira_metal_vk_trans_table_t *tbl,
                                      uint32_t min_cap) {
    size_t new_cap = (tbl->fn_cap == 0U) ? 64U : (size_t)tbl->fn_cap;
    void *new_mem = NULL;
    int rc;

    while (new_cap < (size_t)min_cap) {
        if (new_cap > (size_t)(UINT32_MAX / 2U)) {
            return KIRA_METAL_ERR_OVERFLOW;
        }
        new_cap *= 2U;
    }
    if (new_cap > (size_t)UINT32_MAX ||
        new_cap > SIZE_MAX / sizeof(kira_metal_fn_entry_t)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    rc = kira_metal_vk_arena_alloc(&tbl->arena,
                                   new_cap * sizeof(kira_metal_fn_entry_t),
                                   16U, &new_mem);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    if (tbl->fn_count > 0U && tbl->functions != NULL) {
        memcpy(new_mem, tbl->functions,
               (size_t)tbl->fn_count * sizeof(kira_metal_fn_entry_t));
    }
    tbl->functions = (kira_metal_fn_entry_t *)new_mem;
    tbl->fn_cap    = (uint32_t)new_cap;
    return KIRA_METAL_OK;
}

/*
 * Contract: trans_table_grow_bindings
 *   requires:   tbl != NULL.
 *   ensures:    grows binding table inside 2 MiB HugePage arena to >= min_cap.
 *   terminates: O(log(min_cap))
 *   effects:    mutates tbl->arena, tbl->bindings, tbl->binding_cap.
 */
static int trans_table_grow_bindings(kira_metal_vk_trans_table_t *tbl,
                                     uint32_t min_cap) {
    size_t new_cap = (tbl->binding_cap == 0U) ? 128U : (size_t)tbl->binding_cap;
    void *new_mem = NULL;
    int rc;

    while (new_cap < (size_t)min_cap) {
        if (new_cap > (size_t)(UINT32_MAX / 2U)) {
            return KIRA_METAL_ERR_OVERFLOW;
        }
        new_cap *= 2U;
    }
    if (new_cap > (size_t)UINT32_MAX ||
        new_cap > SIZE_MAX / sizeof(kira_metal_vk_binding_t)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    rc = kira_metal_vk_arena_alloc(&tbl->arena,
                                   new_cap * sizeof(kira_metal_vk_binding_t),
                                   16U, &new_mem);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    if (tbl->binding_count > 0U && tbl->bindings != NULL) {
        memcpy(new_mem, tbl->bindings,
               (size_t)tbl->binding_count * sizeof(kira_metal_vk_binding_t));
    }
    tbl->bindings    = (kira_metal_vk_binding_t *)new_mem;
    tbl->binding_cap = (uint32_t)new_cap;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_trans_table_parse_mtlb
 *   requires:   tbl != NULL, buf != NULL, initialized arena.
 *   ensures:    parses unbounded .metallib functions into HugePage-backed table.
 *   terminates: O(fn_count^2)
 *   effects:    mutates *tbl.
 */
int kira_metal_vk_trans_table_parse_mtlb(kira_metal_vk_trans_table_t *tbl,
                                          const uint8_t *buf,
                                          size_t buf_len) {
    kira_metal_mtlb_header_t hdr;
    const uint8_t *fn_sec;
    uint64_t fn_rem;
    uint32_t fn_count;
    size_t pos;
    int rc;

    if (tbl == NULL || buf == NULL || tbl->arena.slab_count == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }

    rc = mtlb_parse_header(buf, buf_len, &hdr);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    fn_sec   = buf + (size_t)hdr.fn_list_offset;
    fn_rem   = hdr.fn_list_size;
    fn_count = rd_u32_le(fn_sec);
    if ((uint64_t)fn_count > (fn_rem - 4ULL) / 8ULL) {
        return KIRA_METAL_ERR_TRUNCATED;
    }

    if (fn_count > tbl->fn_cap) {
        rc = trans_table_grow_functions(tbl, fn_count);
        if (rc != KIRA_METAL_OK) {
            return rc;
        }
    }

    tbl->fn_count = 0U;
    pos = 4U;
    for (uint32_t i = 0U; i < fn_count; i++) {
        kira_metal_fn_entry_t *fn = &tbl->functions[i];
        rc = mtlb_parse_fn_record(fn_sec, fn_rem, &hdr, &pos, fn);
        if (rc != KIRA_METAL_OK) {
            tbl->fn_count = 0U;
            tbl->has_header = false;
            memset(&tbl->header, 0, sizeof(tbl->header));
            return rc;
        }
        for (uint32_t j = 0U; j < i; j++) {
            if (strcmp(tbl->functions[j].name, fn->name) == 0) {
                tbl->fn_count = 0U;
                tbl->has_header = false;
                memset(&tbl->header, 0, sizeof(tbl->header));
                return KIRA_METAL_ERR_BAD_RECORD;
            }
        }
        tbl->fn_count++;
    }

    tbl->header     = hdr;
    tbl->has_header = true;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_trans_table_add_binding
 *   requires:   tbl != NULL, in_binding != NULL, initialized arena.
 *   ensures:    validates and appends non-overlapping Vulkan descriptor binding.
 *   terminates: O(binding_count)
 *   effects:    mutates *tbl.
 */
int kira_metal_vk_trans_table_add_binding(kira_metal_vk_trans_table_t *tbl,
                                           const kira_metal_binding_t *in_binding,
                                           bool enforce_stage_limits) {
    uint32_t vk_set;
    uint32_t max_idx;
    kira_metal_vk_desc_type_t dtype;
    kira_metal_vk_binding_t *out;
    int rc;

    if (tbl == NULL || in_binding == NULL || tbl->arena.slab_count == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (in_binding->array_count == 0U || in_binding->stage_mask == 0U ||
        (in_binding->stage_mask & ~KIRA_METAL_SHADER_STAGE_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BINDING;
    }

    switch (in_binding->kind) {
        case KIRA_METAL_RES_BUFFER:
            vk_set  = KIRA_METAL_VK_SET_BUFFERS;
            max_idx = KIRA_METAL_MAX_BUFFERS;
            dtype   = in_binding->read_write ? KIRA_METAL_VK_DESC_STORAGE_BUFFER
                                             : KIRA_METAL_VK_DESC_UNIFORM_BUFFER;
            break;
        case KIRA_METAL_RES_TEXTURE:
            vk_set  = KIRA_METAL_VK_SET_TEXTURES;
            max_idx = KIRA_METAL_MAX_TEXTURES;
            dtype   = in_binding->read_write ? KIRA_METAL_VK_DESC_STORAGE_IMAGE
                                             : KIRA_METAL_VK_DESC_SAMPLED_IMAGE;
            break;
        case KIRA_METAL_RES_SAMPLER:
            if (in_binding->read_write) {
                return KIRA_METAL_ERR_BAD_BINDING;
            }
            vk_set  = KIRA_METAL_VK_SET_SAMPLERS;
            max_idx = KIRA_METAL_MAX_SAMPLERS;
            dtype   = KIRA_METAL_VK_DESC_SAMPLER;
            break;
        case KIRA_METAL_RES_ARG_BUFFER:
            vk_set  = KIRA_METAL_VK_SET_ARG_BUFFERS;
            max_idx = KIRA_METAL_MAX_ARG_BUFFERS;
            dtype   = KIRA_METAL_VK_DESC_STORAGE_BUFFER;
            break;
        default:
            return KIRA_METAL_ERR_BAD_BINDING;
    }

    if (enforce_stage_limits) {
        if (in_binding->metal_index >= max_idx ||
            in_binding->array_count > max_idx - in_binding->metal_index ||
            in_binding->array_count > max_idx - tbl->set_slot_totals[vk_set] ||
            tbl->set_counts[vk_set] >= max_idx) {
            return KIRA_METAL_ERR_BAD_BINDING;
        }
    } else {
        if (in_binding->metal_index > UINT32_MAX - in_binding->array_count ||
            in_binding->array_count > UINT32_MAX - tbl->set_slot_totals[vk_set]) {
            return KIRA_METAL_ERR_OVERFLOW;
        }
    }

    for (uint32_t j = 0U; j < tbl->binding_count; j++) {
        const kira_metal_vk_binding_t *prev = &tbl->bindings[j];
        if (prev->vk_set == vk_set &&
            ranges_overlap_u32(prev->vk_binding, prev->descriptor_count,
                               in_binding->metal_index, in_binding->array_count)) {
            return KIRA_METAL_ERR_DUP_BINDING;
        }
    }

    if (tbl->binding_count == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (tbl->binding_count >= tbl->binding_cap) {
        rc = trans_table_grow_bindings(tbl, tbl->binding_count + 1U);
        if (rc != KIRA_METAL_OK) {
            return rc;
        }
    }

    out = &tbl->bindings[tbl->binding_count];
    out->vk_set           = vk_set;
    out->vk_binding       = in_binding->metal_index;
    out->vk_desc_type     = dtype;
    out->stage_mask       = in_binding->stage_mask;
    out->descriptor_count = in_binding->array_count;
    tbl->binding_count++;
    tbl->set_counts[vk_set]++;
    tbl->set_slot_totals[vk_set] += in_binding->array_count;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_trans_table_selftest
 *   requires:   none
 *   ensures:    verifies >4 MiB multi-slab HugePage arena and unbounded tables.
 *   terminates: O(1) bounded
 *   effects:    temporary HugePage arena freed before return.
 */
int kira_metal_vk_trans_table_selftest(void) {
    kira_metal_vk_trans_table_t *tbl = calloc(1U, sizeof(*tbl));
    void *p1 = NULL;
    void *p2 = NULL;
    kira_huge_buf_t mtlb_buf;
    uint8_t *raw;
    const uint32_t fn_n = 48U; /* Exceeds KIRA_METAL_MAX_FUNCTIONS (32) */
    size_t pos;
    int rc = KIRA_METAL_OK;

    if (tbl == NULL) {
        return -1;
    }
    memset(&mtlb_buf, 0, sizeof(mtlb_buf));

    if (kira_metal_vk_trans_table_init(tbl, 0U) != KIRA_METAL_OK ||
        tbl->arena.slab_count != 1U ||
        tbl->arena.slab_caps[0] < KIRA_HUGEPAGE_SIZE) {
        rc = -2;
        goto done;
    }

    /* Verify multi-slab growth beyond 4 MiB in 2 MiB MADV_HUGEPAGE arena */
    if (kira_metal_vk_arena_alloc(&tbl->arena, 2621440U, 64U, &p1) != KIRA_METAL_OK ||
        p1 == NULL || ((uintptr_t)p1 & 63U) != 0U ||
        kira_metal_vk_arena_alloc(&tbl->arena, 2621440U, 64U, &p2) != KIRA_METAL_OK ||
        p2 == NULL || tbl->arena.slab_count < 2U ||
        tbl->arena.total_allocated <= 4U * 1024U * 1024U) {
        rc = -3;
        goto done;
    }

    if (kira_metal_vk_arena_reset(&tbl->arena) != KIRA_METAL_OK ||
        tbl->arena.slab_count != 1U || tbl->arena.total_used != 0U) {
        rc = -4;
        goto done;
    }
    kira_metal_vk_trans_table_destroy(tbl);

    if (kira_metal_vk_trans_table_init(tbl, 0U) != KIRA_METAL_OK) {
        rc = -5;
        goto done;
    }

    /* Unbounded .metallib parse with 48 functions (> KIRA_METAL_MAX_FUNCTIONS) */
    if (!kira_huge_alloc_tier(65536U, KIRA_HUGE_TIER_64K, true, &mtlb_buf)) {
        rc = -6;
        goto done;
    }
    raw = (uint8_t *)mtlb_buf.ptr;
    pos = KIRA_METAL_MTLB_HEADER_SIZE;
    wr_u32_le(raw + pos, fn_n);
    pos += 4U;
    for (uint32_t i = 0U; i < fn_n; i++) {
        char fname[24];
        int flen = snprintf(fname, sizeof(fname), "kern_%03u", (unsigned)i);
        uint16_t name_sz = (uint16_t)(flen + 1);
        size_t rec_start = pos;
        pos += 4U; /* rec_size */
        wr_u32_le(raw + pos, 0x454D414EU); pos += 4U; /* "NAME" */
        wr_u16_le(raw + pos, name_sz); pos += 2U;
        memcpy(raw + pos, fname, name_sz); pos += name_sz;
        wr_u32_le(raw + pos, 0x45505954U); pos += 4U; /* "TYPE" */
        wr_u16_le(raw + pos, 1U); pos += 2U;
        raw[pos++] = (uint8_t)KIRA_METAL_FN_KERNEL;
        wr_u32_le(raw + pos, 0x54444E45U); pos += 4U; /* "ENDT" */
        wr_u32_le(raw + rec_start, (uint32_t)(pos - rec_start));
    }
    wr_u32_le(raw + 0x00U, KIRA_METAL_MTLB_MAGIC);
    wr_u16_le(raw + 0x04U, 2U);
    wr_u16_le(raw + 0x06U, 4U);
    wr_u64_le(raw + 0x10U, (uint64_t)pos);
    wr_u64_le(raw + 0x18U, (uint64_t)KIRA_METAL_MTLB_HEADER_SIZE);
    wr_u64_le(raw + 0x20U, (uint64_t)(pos - KIRA_METAL_MTLB_HEADER_SIZE));

    if (kira_metal_vk_trans_table_parse_mtlb(tbl, raw, pos) != KIRA_METAL_OK ||
        tbl->fn_count != fn_n ||
        strcmp(tbl->functions[47].name, "kern_047") != 0) {
        rc = -7;
        goto done;
    }

    /* Unbounded argument-buffer / bindless binding translation (> 64 bindings) */
    for (uint32_t i = 0U; i < 128U; i++) {
        kira_metal_binding_t b = {
            KIRA_METAL_RES_ARG_BUFFER, i, KIRA_SHADER_STAGE_COMPUTE, 1U, true
        };
        if (kira_metal_vk_trans_table_add_binding(tbl, &b, false) != KIRA_METAL_OK) {
            rc = -8;
            goto done;
        }
    }
    {
        kira_metal_binding_t dup = {
            KIRA_METAL_RES_ARG_BUFFER, 42U, KIRA_SHADER_STAGE_COMPUTE, 1U, true
        };
        kira_metal_binding_t over_limit = {
            KIRA_METAL_RES_SAMPLER, KIRA_METAL_MAX_SAMPLERS, KIRA_SHADER_STAGE_FRAGMENT, 1U, false
        };
        if (kira_metal_vk_trans_table_add_binding(tbl, &dup, false) != KIRA_METAL_ERR_DUP_BINDING ||
            kira_metal_vk_trans_table_add_binding(tbl, &over_limit, true) != KIRA_METAL_ERR_BAD_BINDING ||
            tbl->binding_count != 128U) {
            rc = -9;
            goto done;
        }
    }

done:
    kira_huge_free(&mtlb_buf);
    kira_metal_vk_trans_table_destroy(tbl);
    free(tbl);
    return rc;
}

/* ============================================================================
 * Module F: Metal-to-Vulkan Runtime Translation Layer (0 B .bss)
 * ============================================================================ */

/*
 * Contract: make_handle
 *   requires:   idx < 65535, gen >= 1.
 *   ensures:    packs 16-bit generation and 1-based 16-bit slot index into handle.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static kira_metal_handle_t make_handle(uint32_t gen, uint32_t idx) {
    uint32_t g = (gen & 0xFFFFU);
    if (g == 0U) {
        g = 1U;
    }
    return (kira_metal_handle_t)((g << 16) | ((idx + 1U) & 0xFFFFU));
}

/*
 * Contract: unpack_handle
 *   requires:   out_idx != NULL.
 *   ensures:    returns true iff handle != 0 and slot index < cap; writes *out_idx.
 *   terminates: O(1)
 *   effects:    writes *out_idx.
 */
static bool unpack_handle(kira_metal_handle_t h, uint32_t cap, uint32_t *out_idx) {
    uint32_t slot;
    if (h == KIRA_METAL_INVALID_HANDLE || out_idx == NULL) {
        return false;
    }
    slot = (h & 0xFFFFU);
    if (slot == 0U || (slot - 1U) >= cap) {
        return false;
    }
    *out_idx = slot - 1U;
    return true;
}

/*
 * Contract: map_pixel_format_to_vk
 *   requires:   none
 *   ensures:    maps Metal pixel format to clean-room VkFormat or KIRA_VK_FORMAT_UNDEFINED.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t map_pixel_format_to_vk(kira_metal_pixel_format_t pf) {
    switch (pf) {
        case KIRA_METAL_PF_RGBA8_UNORM:      return KIRA_VK_FORMAT_R8G8B8A8_UNORM;
        case KIRA_METAL_PF_BGRA8_UNORM:      return KIRA_VK_FORMAT_B8G8R8A8_UNORM;
        case KIRA_METAL_PF_R32_FLOAT:        return KIRA_VK_FORMAT_R32_SFLOAT;
        case KIRA_METAL_PF_RGBA16_FLOAT:     return KIRA_VK_FORMAT_R16G16B16A16_SFLOAT;
        case KIRA_METAL_PF_RGBA32_FLOAT:     return KIRA_VK_FORMAT_R32G32B32A32_SFLOAT;
        case KIRA_METAL_PF_DEPTH32_FLOAT:    return KIRA_VK_FORMAT_D32_SFLOAT;
        case KIRA_METAL_PF_DEPTH24_STENCIL8: return KIRA_VK_FORMAT_D24_UNORM_S8_UINT;
        case KIRA_METAL_PF_INVALID:
        default:                             return KIRA_VK_FORMAT_UNDEFINED;
    }
}

/*
 * Contract: is_depth_pixel_format
 *   requires:   none
 *   ensures:    returns true iff pf is a depth or depth-stencil format.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool is_depth_pixel_format(kira_metal_pixel_format_t pf) {
    return pf == KIRA_METAL_PF_DEPTH32_FLOAT ||
           pf == KIRA_METAL_PF_DEPTH24_STENCIL8;
}

/*
 * Contract: lookup_render_pso
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    returns active render PSO or NULL if handle is invalid/stale.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const kira_metal_render_pso_t *lookup_render_pso(
        const kira_metal_device_t *dev,
        kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->render_psos == NULL) {
        return NULL;
    }
    if (!unpack_handle(handle, dev->render_pso_cap, &idx)) {
        return NULL;
    }
    if (!dev->render_psos[idx].in_use || dev->render_psos[idx].handle != handle) {
        return NULL;
    }
    return &dev->render_psos[idx];
}

/*
 * Contract: lookup_compute_pso
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    returns active compute PSO or NULL if handle is invalid/stale.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static const kira_metal_compute_pso_t *lookup_compute_pso(
        const kira_metal_device_t *dev,
        kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->compute_psos == NULL) {
        return NULL;
    }
    if (!unpack_handle(handle, dev->compute_pso_cap, &idx)) {
        return NULL;
    }
    if (!dev->compute_psos[idx].in_use || dev->compute_psos[idx].handle != handle) {
        return NULL;
    }
    return &dev->compute_psos[idx];
}

/*
 * Contract: lookup_queue_mut
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    returns mutable active queue or NULL if handle is invalid/stale.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static kira_metal_cmd_queue_t *lookup_queue_mut(kira_metal_device_t *dev,
                                                kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->queues == NULL) {
        return NULL;
    }
    if (!unpack_handle(handle, dev->queue_cap, &idx)) {
        return NULL;
    }
    if (!dev->queues[idx].in_use || dev->queues[idx].handle != handle) {
        return NULL;
    }
    return &dev->queues[idx];
}

/*
 * Contract: kira_metal_device_init
 *   requires:   dev != NULL.
 *   ensures:    allocates 2 MiB MADV_HUGEPAGE resource/command arenas and resource tables.
 *   terminates: O(1)
 *   effects:    allocates hugepage arenas and initializes *dev.
 */
int kira_metal_device_init(kira_metal_device_t *dev,
                           uint32_t vendor_id,
                           uint32_t device_id,
                           uint32_t driver_version,
                           const char *driver_name,
                           bool unified_memory) {
    void *mem = NULL;
    int rc;

    if (dev == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(dev, 0, sizeof(*dev));

    rc = kira_metal_vk_arena_init(&dev->resource_arena, KIRA_HUGEPAGE_SIZE);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    rc = kira_metal_vk_arena_init(&dev->command_arena, KIRA_HUGEPAGE_SIZE);
    if (rc != KIRA_METAL_OK) {
        kira_metal_vk_arena_destroy(&dev->resource_arena);
        return rc;
    }

    dev->buffer_cap      = KIRA_METAL_DEFAULT_BUF_CAP;
    dev->texture_cap     = KIRA_METAL_DEFAULT_TEX_CAP;
    dev->library_cap     = KIRA_METAL_DEFAULT_LIB_CAP;
    dev->compute_pso_cap = KIRA_METAL_DEFAULT_PSO_CAP;
    dev->render_pso_cap  = KIRA_METAL_DEFAULT_PSO_CAP;
    dev->queue_cap       = KIRA_METAL_DEFAULT_QUEUE_CAP;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->buffer_cap * sizeof(kira_metal_buffer_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->buffers = (kira_metal_buffer_t *)mem;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->texture_cap * sizeof(kira_metal_texture_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->textures = (kira_metal_texture_t *)mem;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->library_cap * sizeof(kira_metal_library_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->libraries = (kira_metal_library_t *)mem;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->compute_pso_cap * sizeof(kira_metal_compute_pso_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->compute_psos = (kira_metal_compute_pso_t *)mem;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->render_pso_cap * sizeof(kira_metal_render_pso_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->render_psos = (kira_metal_render_pso_t *)mem;

    if (kira_metal_vk_arena_alloc(&dev->resource_arena,
            (size_t)dev->queue_cap * sizeof(kira_metal_cmd_queue_t), 16U, &mem) != KIRA_METAL_OK) {
        goto fail;
    }
    dev->queues = (kira_metal_cmd_queue_t *)mem;

    if (kira_metal_residency_init(&dev->residency_set) != KIRA_METAL_OK) {
        goto fail;
    }

    dev->vendor_id            = vendor_id;
    dev->device_id            = device_id;
    dev->driver_version       = driver_version;
    dev->is_software_renderer = kira_metal_vk_is_software_renderer(vendor_id, driver_name);
    dev->unified_memory       = unified_memory;
    dev->max_buffer_length    = (2ULL * 1024ULL * 1024ULL * 1024ULL); /* 2 GiB, no 4 MiB cap */
    dev->max_threads_per_tg   = KIRA_METAL_VK_MAX_TG_INVOCATIONS;
    dev->next_gen             = 1U;
    dev->next_res_id          = 0x1000ULL;

    if (driver_name != NULL) {
        size_t dlen = strnlen(driver_name, sizeof(dev->driver_name) - 1U);
        memcpy(dev->driver_name, driver_name, dlen);
        dev->driver_name[dlen] = '\0';
    }

    dev->initialized = true;
    return KIRA_METAL_OK;

fail:
    kira_metal_vk_arena_destroy(&dev->command_arena);
    kira_metal_vk_arena_destroy(&dev->resource_arena);
    memset(dev, 0, sizeof(*dev));
    return KIRA_METAL_ERR_NOMEM;
}

/*
 * Contract: kira_metal_device_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    releases all host-backed buffers, library translation tables, and arenas.
 *   terminates: O(buffer_cap + library_cap + slab_count)
 *   effects:    frees memory and zeroes *dev.
 */
void kira_metal_device_destroy(kira_metal_device_t *dev) {
    if (dev == NULL) {
        return;
    }
    if (dev->buffers != NULL) {
        for (uint32_t i = 0U; i < dev->buffer_cap; i++) {
            if (dev->buffers[i].in_use && dev->buffers[i].has_host_backing) {
                kira_huge_free(&dev->buffers[i].host_backing);
            }
        }
    }
    if (dev->libraries != NULL) {
        for (uint32_t i = 0U; i < dev->library_cap; i++) {
            if (dev->libraries[i].in_use) {
                kira_metal_vk_trans_table_destroy(&dev->libraries[i].trans_table);
            }
        }
    }
    kira_metal_vk_arena_destroy(&dev->command_arena);
    kira_metal_vk_arena_destroy(&dev->resource_arena);
    memset(dev, 0, sizeof(*dev));
}

/*
 * Contract: kira_metal_device_new_buffer
 *   requires:   dev != NULL, dev->initialized, byte_length > 0, out_handle != NULL.
 *   ensures:    maps storage mode to Vulkan flags and allocates bounds-checked slot.
 *   terminates: O(buffer_cap)
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_buffer(kira_metal_device_t *dev,
                                 uint64_t byte_length,
                                 kira_metal_storage_mode_t storage_mode,
                                 uint64_t heap_id,
                                 bool alloc_host_backing,
                                 kira_metal_handle_t *out_handle) {
    uint32_t mem_flags = 0U;
    uint32_t usage_flags;
    uint32_t slot = UINT32_MAX;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->buffers == NULL ||
        out_handle == NULL || byte_length == 0ULL ||
        byte_length > dev->max_buffer_length ||
        (unsigned)storage_mode > (unsigned)KIRA_METAL_STORAGE_PRIVATE) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (alloc_host_backing &&
        (storage_mode == KIRA_METAL_STORAGE_PRIVATE || byte_length > (uint64_t)SIZE_MAX)) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (dev->next_gen == UINT32_MAX || dev->next_res_id == UINT64_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    switch (storage_mode) {
        case KIRA_METAL_STORAGE_SHARED:
            mem_flags = KIRA_VK_MEM_HOST_VISIBLE | KIRA_VK_MEM_HOST_COHERENT;
            if (dev->unified_memory) {
                mem_flags |= KIRA_VK_MEM_DEVICE_LOCAL;
            }
            break;
        case KIRA_METAL_STORAGE_MANAGED:
            mem_flags = KIRA_VK_MEM_DEVICE_LOCAL | KIRA_VK_MEM_HOST_VISIBLE | KIRA_VK_MEM_HOST_CACHED;
            break;
        case KIRA_METAL_STORAGE_PRIVATE:
        default:
            mem_flags = KIRA_VK_MEM_DEVICE_LOCAL;
            break;
    }

    usage_flags = KIRA_VK_BUF_USAGE_TRANSFER_SRC | KIRA_VK_BUF_USAGE_TRANSFER_DST |
                  KIRA_VK_BUF_USAGE_UNIFORM | KIRA_VK_BUF_USAGE_STORAGE |
                  KIRA_VK_BUF_USAGE_INDEX | KIRA_VK_BUF_USAGE_VERTEX |
                  KIRA_VK_BUF_USAGE_BDA;

    for (uint32_t i = 0U; i < dev->buffer_cap; i++) {
        if (!dev->buffers[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_buffer_t *b = &dev->buffers[slot];
        memset(b, 0, sizeof(*b));
        if (alloc_host_backing) {
            if (!kira_huge_alloc_tier((size_t)byte_length, KIRA_HUGE_TIER_NONE, true, &b->host_backing) ||
                !kira_huge_truss_buf_valid(&b->host_backing, (size_t)byte_length)) {
                kira_huge_free(&b->host_backing);
                return KIRA_METAL_ERR_NOMEM;
            }
            b->has_host_backing = true;
        }
        b->handle         = make_handle(dev->next_gen++, slot);
        b->gpu_res_id     = dev->next_res_id++;
        b->heap_id        = heap_id;
        b->byte_length    = byte_length;
        b->bda_address    = 0x0000100000000000ULL + ((uint64_t)slot << 32);
        b->storage_mode   = storage_mode;
        b->vk_mem_flags   = mem_flags;
        b->vk_usage_flags = usage_flags;
        b->in_use         = true;
        *out_handle       = b->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_device_get_buffer
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    returns active buffer matching handle or NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
const kira_metal_buffer_t *kira_metal_device_get_buffer(const kira_metal_device_t *dev,
                                                        kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->buffers == NULL) {
        return NULL;
    }
    if (!unpack_handle(handle, dev->buffer_cap, &idx)) {
        return NULL;
    }
    if (!dev->buffers[idx].in_use || dev->buffers[idx].handle != handle) {
        return NULL;
    }
    return &dev->buffers[idx];
}

/*
 * Contract: kira_metal_device_destroy_buffer
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    frees host backing and invalidates buffer slot.
 *   terminates: O(1)
 *   effects:    mutates *dev.
 */
int kira_metal_device_destroy_buffer(kira_metal_device_t *dev,
                                     kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->buffers == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!unpack_handle(handle, dev->buffer_cap, &idx) ||
        !dev->buffers[idx].in_use || dev->buffers[idx].handle != handle) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (dev->buffers[idx].has_host_backing) {
        kira_huge_free(&dev->buffers[idx].host_backing);
    }
    memset(&dev->buffers[idx], 0, sizeof(dev->buffers[idx]));
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_buffer_write
 *   requires:   dev != NULL, src != NULL when len > 0.
 *   ensures:    copies src[0..len-1] into host-visible buffer at offset if in bounds.
 *   terminates: O(len)
 *   effects:    writes buffer host backing.
 */
int kira_metal_buffer_write(kira_metal_device_t *dev,
                            kira_metal_handle_t handle,
                            uint64_t offset,
                            const void *src,
                            size_t len) {
    const kira_metal_buffer_t *b = kira_metal_device_get_buffer(dev, handle);
    if (b == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (len > 0U && src == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!b->has_host_backing || b->host_backing.ptr == NULL ||
        (b->vk_mem_flags & KIRA_VK_MEM_HOST_VISIBLE) == 0U) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (!range_ok(offset, (uint64_t)len, b->byte_length)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (len > 0U) {
        memcpy((uint8_t *)b->host_backing.ptr + (size_t)offset, src, len);
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_buffer_read
 *   requires:   dev != NULL, dst != NULL when len > 0.
 *   ensures:    copies [offset, offset+len) from host-visible buffer into dst.
 *   terminates: O(len)
 *   effects:    writes dst[0..len-1].
 */
int kira_metal_buffer_read(const kira_metal_device_t *dev,
                           kira_metal_handle_t handle,
                           uint64_t offset,
                           void *dst,
                           size_t len) {
    const kira_metal_buffer_t *b = kira_metal_device_get_buffer(dev, handle);
    if (b == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (len > 0U && dst == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!b->has_host_backing || b->host_backing.ptr == NULL ||
        (b->vk_mem_flags & KIRA_VK_MEM_HOST_VISIBLE) == 0U) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (!range_ok(offset, (uint64_t)len, b->byte_length)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (len > 0U) {
        memcpy(dst, (const uint8_t *)b->host_backing.ptr + (size_t)offset, len);
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_device_new_texture
 *   requires:   dev != NULL, dev->initialized, width/height/depth > 0, out_handle != NULL.
 *   ensures:    maps pixel_format to Vulkan VkFormat and allocates bounds-checked texture slot.
 *   terminates: O(texture_cap)
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_texture(kira_metal_device_t *dev,
                                  kira_metal_tex_type_t tex_type,
                                  kira_metal_pixel_format_t pixel_format,
                                  uint32_t width,
                                  uint32_t height,
                                  uint32_t depth,
                                  uint32_t mipmap_levels,
                                  uint32_t sample_count,
                                  uint32_t metal_usage,
                                  uint64_t heap_id,
                                  kira_metal_handle_t *out_handle) {
    uint32_t vk_fmt;
    uint32_t slot = UINT32_MAX;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->textures == NULL || out_handle == NULL ||
        (unsigned)tex_type > (unsigned)KIRA_METAL_TEX_2D_ARRAY ||
        width == 0U || height == 0U || depth == 0U ||
        mipmap_levels == 0U || sample_count == 0U || sample_count > 64U ||
        !kira_huge_truss_is_pow2(sample_count) ||
        (sample_count > 1U && mipmap_levels != 1U) ||
        metal_usage == 0U || (metal_usage & ~KIRA_METAL_TEX_USAGE_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (dev->next_gen == UINT32_MAX || dev->next_res_id == UINT64_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    {
        uint32_t max_dim = width > height ? width : height;
        uint32_t max_mips = 1U;
        if (depth > max_dim) {
            max_dim = depth;
        }
        while (max_dim > 1U) {
            max_dim >>= 1U;
            max_mips++;
        }
        if (mipmap_levels > max_mips) {
            return KIRA_METAL_ERR_BOUNDS;
        }
    }

    vk_fmt = map_pixel_format_to_vk(pixel_format);
    if (vk_fmt == KIRA_VK_FORMAT_UNDEFINED) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }

    for (uint32_t i = 0U; i < dev->texture_cap; i++) {
        if (!dev->textures[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_texture_t *t = &dev->textures[slot];
        memset(t, 0, sizeof(*t));
        t->handle         = make_handle(dev->next_gen++, slot);
        t->gpu_res_id     = dev->next_res_id++;
        t->heap_id        = heap_id;
        t->tex_type       = tex_type;
        t->pixel_format   = pixel_format;
        t->vk_format      = vk_fmt;
        t->width          = width;
        t->height         = height;
        t->depth          = depth;
        t->mipmap_levels  = mipmap_levels;
        t->sample_count   = sample_count;
        t->metal_usage    = metal_usage;
        t->vk_image_usage = metal_usage;
        t->current_layout = KIRA_VKSYNC_LAYOUT_UNDEFINED;
        t->in_use         = true;
        *out_handle       = t->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_device_get_texture
 *   requires:   dev != NULL, dev->initialized.
 *   ensures:    returns active texture matching handle or NULL.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
const kira_metal_texture_t *kira_metal_device_get_texture(const kira_metal_device_t *dev,
                                                          kira_metal_handle_t handle) {
    uint32_t idx = 0U;
    if (dev == NULL || !dev->initialized || dev->textures == NULL) {
        return NULL;
    }
    if (!unpack_handle(handle, dev->texture_cap, &idx)) {
        return NULL;
    }
    if (!dev->textures[idx].in_use || dev->textures[idx].handle != handle) {
        return NULL;
    }
    return &dev->textures[idx];
}

/*
 * Contract: spirv_layout_has_binding
 *   requires:   layout != NULL.
 *   ensures:    returns true iff (vk_set, vk_binding) is declared in layout.
 *   terminates: O(layout->binding_count)
 *   effects:    none (pure)
 */
static bool spirv_layout_has_binding(const kira_metal_vk_layout_t *layout,
                                     uint32_t vk_set,
                                     uint32_t vk_binding) {
    for (uint32_t i = 0U; i < layout->binding_count; i++) {
        const kira_metal_vk_binding_t *b = &layout->bindings[i];
        if (b->vk_set == vk_set &&
            vk_binding >= b->vk_binding &&
            vk_binding < b->vk_binding + b->descriptor_count) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_metal_ir_validate_air_and_spirv
 *   requires:   out_report != NULL; at least one of air_bytes or spirv_words non-NULL.
 *   ensures:    validates LLVM/AIR header and/or SPIR-V instruction bounds and descriptors.
 *   terminates: O(spirv_word_count * binding_count)
 *   effects:    writes *out_report.
 */
int kira_metal_ir_validate_air_and_spirv(const uint8_t *air_bytes,
                                         size_t air_len,
                                         const uint32_t *spirv_words,
                                         size_t spirv_word_count,
                                         const kira_metal_vk_layout_t *layout,
                                         kira_metal_ir_validation_report_t *out_report) {
    kira_metal_ir_validation_report_t rep;

    if (out_report == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(&rep, 0, sizeof(rep));
    memset(out_report, 0, sizeof(*out_report));

    if ((air_bytes == NULL && spirv_words == NULL) ||
        (air_bytes != NULL && air_len < 4U) ||
        (spirv_words != NULL && spirv_word_count < 5U)) {
        return KIRA_METAL_ERR_TRUNCATED;
    }

    if (layout != NULL) {
        int lrc = vk_layout_validate(layout);
        if (lrc != KIRA_METAL_OK) {
            return lrc;
        }
    }

    if (air_bytes != NULL) {
        uint32_t magic = rd_u32_le(air_bytes);
        if (magic != KIRA_METAL_AIR_BITCODE_MAGIC &&
            magic != KIRA_METAL_MTLB_MAGIC) {
            return KIRA_METAL_ERR_MAGIC;
        }
        if (magic == KIRA_METAL_MTLB_MAGIC &&
            air_len < KIRA_METAL_MTLB_HEADER_SIZE) {
            return KIRA_METAL_ERR_TRUNCATED;
        }
        rep.air_header_valid = true;
    }

    if (spirv_words != NULL) {
        uint32_t ver_major;
        uint32_t ver_minor;
        size_t pos = 5U;
        uint32_t dec_set_target[64];
        uint32_t dec_set_val[64];
        uint32_t dec_set_n = 0U;
        uint32_t dec_bind_target[64];
        uint32_t dec_bind_val[64];
        uint32_t dec_bind_n = 0U;

        if (spirv_words[0] != KIRA_METAL4_SPIRV_MAGIC) {
            return KIRA_METAL_ERR_MAGIC;
        }
        ver_major = (spirv_words[1] >> 16) & 0xFFU;
        ver_minor = (spirv_words[1] >> 8) & 0xFFU;
        if (ver_major != 1U || ver_minor > 6U ||
            spirv_words[3] == 0U || spirv_words[4] != 0U) {
            return KIRA_METAL_ERR_BAD_IR;
        }
        rep.spirv_header_valid = true;
        rep.spirv_version      = spirv_words[1];
        rep.id_bound           = spirv_words[3];

        while (pos < spirv_word_count) {
            uint32_t op_word = spirv_words[pos];
            uint16_t opcode  = (uint16_t)(op_word & 0xFFFFU);
            uint16_t wc      = (uint16_t)(op_word >> 16);

            if (wc == 0U || (size_t)wc > spirv_word_count - pos) {
                return KIRA_METAL_ERR_BAD_IR;
            }
            if (opcode == 17U) { /* OpCapability */
                if (wc < 2U) {
                    return KIRA_METAL_ERR_BAD_IR;
                }
                rep.capability_count++;
            } else if (opcode == 15U) { /* OpEntryPoint */
                uint32_t entry_id;
                if (wc < 4U) {
                    return KIRA_METAL_ERR_BAD_IR;
                }
                entry_id = spirv_words[pos + 2U];
                if (entry_id == 0U || entry_id >= rep.id_bound) {
                    return KIRA_METAL_ERR_BAD_IR;
                }
                rep.entry_point_count++;
            } else if (opcode == 71U) { /* OpDecorate */
                if (wc >= 4U) {
                    uint32_t target = spirv_words[pos + 1U];
                    uint32_t dec    = spirv_words[pos + 2U];
                    uint32_t val    = spirv_words[pos + 3U];
                    if (target == 0U || target >= rep.id_bound) {
                        return KIRA_METAL_ERR_BAD_IR;
                    }
                    if (dec == 34U) { /* DescriptorSet */
                        if (val >= KIRA_METAL_VK_SET_COUNT) {
                            return KIRA_METAL_ERR_BAD_BINDING;
                        }
                        if (dec_set_n >= 64U) {
                            return KIRA_METAL_ERR_TOO_MANY;
                        }
                        rep.descriptor_set_mask |= (1U << val);
                        dec_set_target[dec_set_n] = target;
                        dec_set_val[dec_set_n]    = val;
                        dec_set_n++;
                    } else if (dec == 33U) { /* Binding */
                        if (dec_bind_n >= 64U) {
                            return KIRA_METAL_ERR_TOO_MANY;
                        }
                        if (val > rep.max_binding_index) {
                            rep.max_binding_index = val;
                        }
                        dec_bind_target[dec_bind_n] = target;
                        dec_bind_val[dec_bind_n]    = val;
                        dec_bind_n++;
                    }
                }
            }
            pos += (size_t)wc;
        }

        if (layout != NULL) {
            for (uint32_t i = 0U; i < dec_set_n; i++) {
                for (uint32_t j = 0U; j < dec_bind_n; j++) {
                    if (dec_set_target[i] == dec_bind_target[j]) {
                        if (!spirv_layout_has_binding(layout,
                                                      dec_set_val[i],
                                                      dec_bind_val[j])) {
                            return KIRA_METAL_ERR_BAD_BINDING;
                        }
                        rep.validated_bindings++;
                    }
                }
            }
        }
        rep.descriptors_valid = true;
    }

    *out_report = rep;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_device_new_library_with_data
 *   requires:   dev != NULL, dev->initialized, mtlb_bytes != NULL, out_handle != NULL.
 *   ensures:    parses .metallib into library's 2 MiB MADV_HUGEPAGE translation table.
 *   terminates: bounded by mtlb_len and fn_count.
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_library_with_data(kira_metal_device_t *dev,
                                            const uint8_t *mtlb_bytes,
                                            size_t mtlb_len,
                                            kira_metal_handle_t *out_handle) {
    uint32_t slot = UINT32_MAX;
    int rc;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->libraries == NULL ||
        mtlb_bytes == NULL || out_handle == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }

    for (uint32_t i = 0U; i < dev->library_cap; i++) {
        if (!dev->libraries[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_library_t *lib = &dev->libraries[slot];
        memset(lib, 0, sizeof(*lib));
        rc = kira_metal_vk_trans_table_init(&lib->trans_table, KIRA_HUGEPAGE_SIZE);
        if (rc != KIRA_METAL_OK) {
            return rc;
        }
        rc = kira_metal_vk_trans_table_parse_mtlb(&lib->trans_table, mtlb_bytes, mtlb_len);
        if (rc != KIRA_METAL_OK) {
            kira_metal_vk_trans_table_destroy(&lib->trans_table);
            return rc;
        }
        lib->handle       = make_handle(dev->next_gen++, slot);
        lib->air_verified = true;
        lib->in_use       = true;
        *out_handle       = lib->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_library_find_function
 *   requires:   dev != NULL, fn_name != NULL, out_fn != NULL.
 *   ensures:    copies matching function entry to *out_fn or returns KIRA_METAL_ERR_BAD_RECORD.
 *   terminates: O(fn_count)
 *   effects:    writes *out_fn.
 */
int kira_metal_library_find_function(const kira_metal_device_t *dev,
                                     kira_metal_handle_t lib_handle,
                                     const char *fn_name,
                                     kira_metal_fn_entry_t *out_fn) {
    uint32_t idx = 0U;
    const kira_metal_library_t *lib;

    if (out_fn != NULL) {
        memset(out_fn, 0, sizeof(*out_fn));
    }
    if (dev == NULL || !dev->initialized || dev->libraries == NULL ||
        fn_name == NULL || fn_name[0] == '\0' || out_fn == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!unpack_handle(lib_handle, dev->library_cap, &idx) ||
        !dev->libraries[idx].in_use || dev->libraries[idx].handle != lib_handle) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    lib = &dev->libraries[idx];
    for (uint32_t i = 0U; i < lib->trans_table.fn_count; i++) {
        if (strcmp(lib->trans_table.functions[i].name, fn_name) == 0) {
            *out_fn = lib->trans_table.functions[i];
            return KIRA_METAL_OK;
        }
    }
    return KIRA_METAL_ERR_BAD_RECORD;
}

/*
 * Contract: kira_metal_device_new_compute_pipeline
 *   requires:   dev != NULL, fn_name != NULL, out_handle != NULL.
 *   ensures:    validates kernel function, descriptors, optional SPIR-V IR, threadgroups,
 *               and derives L1/L2 cache key.
 *   terminates: bounded by fn_count + spirv_word_count + binding_count^2.
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_compute_pipeline(kira_metal_device_t *dev,
                                           kira_metal_handle_t lib_handle,
                                           const char *fn_name,
                                           const kira_metal_binding_t *bindings,
                                           size_t binding_count,
                                           const uint32_t *spirv_words,
                                           size_t spirv_word_count,
                                           uint32_t push_constant_bytes,
                                           uint32_t tg_x,
                                           uint32_t tg_y,
                                           uint32_t tg_z,
                                           kira_metal_handle_t *out_handle) {
    kira_metal_fn_entry_t fn;
    kira_metal_vk_layout_t layout;
    kira_metal_vk_pipeline_desc_t pdesc;
    kira_metal_vk_cache_key_t ckey;
    uint32_t tg_inv = 0U;
    uint32_t slot = UINT32_MAX;
    int rc;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->compute_psos == NULL ||
        fn_name == NULL || out_handle == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (dev->next_gen == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    rc = kira_metal_library_find_function(dev, lib_handle, fn_name, &fn);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    if (fn.type != KIRA_METAL_FN_KERNEL) {
        return KIRA_METAL_ERR_BAD_RECORD;
    }

    rc = kira_metal_vk_map_descriptors(bindings, binding_count, &layout);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    if (spirv_words != NULL) {
        kira_metal_ir_validation_report_t rep;
        rc = kira_metal_ir_validate_air_and_spirv(NULL, 0U,
                                                  spirv_words, spirv_word_count,
                                                  &layout, &rep);
        if (rc != KIRA_METAL_OK) {
            return rc;
        }
    }

    pdesc.stage_mask          = KIRA_SHADER_STAGE_COMPUTE;
    pdesc.push_constant_bytes = push_constant_bytes;
    pdesc.threadgroup_x       = tg_x;
    pdesc.threadgroup_y       = tg_y;
    pdesc.threadgroup_z       = tg_z;
    pdesc.layout              = &layout;
    rc = kira_metal_vk_validate_pipeline(&pdesc, &tg_inv);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    rc = kira_metal_vk_derive_cache_key(&fn, &layout,
                                        dev->vendor_id, dev->driver_version,
                                        dev->driver_name, &ckey);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    for (uint32_t i = 0U; i < dev->compute_pso_cap; i++) {
        if (!dev->compute_psos[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_compute_pso_t *pso = &dev->compute_psos[slot];
        memset(pso, 0, sizeof(*pso));
        pso->handle                 = make_handle(dev->next_gen++, slot);
        pso->library_handle         = lib_handle;
        pso->fn_entry               = fn;
        pso->layout                 = layout;
        pso->pipeline_desc          = pdesc;
        pso->pipeline_desc.layout   = &pso->layout;
        pso->cache_key              = ckey;
        pso->max_total_threads      = tg_inv;
        pso->thread_execution_width = dev->is_software_renderer ? 8U : 32U;
        pso->in_use                 = true;
        *out_handle                 = pso->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_device_new_render_pipeline
 *   requires:   dev != NULL, vertex_fn != NULL, fragment_fn != NULL, out_handle != NULL.
 *   ensures:    validates vertex/fragment functions, descriptors, attachment formats, and cache key.
 *   terminates: bounded by fn_count + binding_count^2.
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_render_pipeline(kira_metal_device_t *dev,
                                          kira_metal_handle_t lib_handle,
                                          const char *vertex_fn,
                                          const char *fragment_fn,
                                          const kira_metal_binding_t *bindings,
                                          size_t binding_count,
                                          uint32_t color_count,
                                          const kira_metal_pixel_format_t *color_formats,
                                          kira_metal_pixel_format_t depth_format,
                                          uint32_t sample_count,
                                          kira_metal_handle_t *out_handle) {
    kira_metal_fn_entry_t vfn, ffn;
    kira_metal_vk_layout_t layout;
    kira_metal_vk_cache_key_t ckey;
    uint32_t slot = UINT32_MAX;
    int rc;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->render_psos == NULL ||
        vertex_fn == NULL || fragment_fn == NULL || out_handle == NULL ||
        color_count > KIRA_METAL_MAX_COLOR_ATTACHMENTS ||
        (color_count > 0U && color_formats == NULL) ||
        sample_count == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (color_count == 0U && depth_format == KIRA_METAL_PF_INVALID) {
        return KIRA_METAL_ERR_BAD_RENDER_PASS;
    }
    if (dev->next_gen == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (sample_count > 64U || !kira_huge_truss_is_pow2(sample_count)) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }
    if (depth_format != KIRA_METAL_PF_INVALID && !is_depth_pixel_format(depth_format)) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }

    rc = kira_metal_library_find_function(dev, lib_handle, vertex_fn, &vfn);
    if (rc != KIRA_METAL_OK || vfn.type != KIRA_METAL_FN_VERTEX) {
        return (rc != KIRA_METAL_OK) ? rc : KIRA_METAL_ERR_BAD_RECORD;
    }
    rc = kira_metal_library_find_function(dev, lib_handle, fragment_fn, &ffn);
    if (rc != KIRA_METAL_OK || ffn.type != KIRA_METAL_FN_FRAGMENT) {
        return (rc != KIRA_METAL_OK) ? rc : KIRA_METAL_ERR_BAD_RECORD;
    }

    rc = kira_metal_vk_map_descriptors(bindings, binding_count, &layout);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    rc = kira_metal_vk_derive_cache_key(&ffn, &layout,
                                        dev->vendor_id, dev->driver_version,
                                        dev->driver_name, &ckey);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    for (uint32_t i = 0U; i < color_count; i++) {
        if (map_pixel_format_to_vk(color_formats[i]) == KIRA_VK_FORMAT_UNDEFINED ||
            is_depth_pixel_format(color_formats[i])) {
            return KIRA_METAL_ERR_BAD_LAYOUT;
        }
    }

    /* Fold vertex shader identity and attachment state into render PSO cache key */
    {
        size_t vlen = strnlen(vfn.name, sizeof(vfn.name));
        uint32_t d_vk = (depth_format != KIRA_METAL_PF_INVALID)
                        ? map_pixel_format_to_vk(depth_format)
                        : KIRA_VK_FORMAT_UNDEFINED;
        ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, vfn.name, vlen);
        ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, vfn.air_hash, sizeof(vfn.air_hash));
        ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, &color_count, sizeof(color_count));
        for (uint32_t i = 0U; i < color_count; i++) {
            uint32_t c_vk = map_pixel_format_to_vk(color_formats[i]);
            ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, &c_vk, sizeof(c_vk));
        }
        ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, &d_vk, sizeof(d_vk));
        ckey.l1_fnv1a = fnv1a_update(ckey.l1_fnv1a, &sample_count, sizeof(sample_count));
        mix_l2_word(ckey.l2_digest, ckey.l1_fnv1a);
        mix_l2_word(ckey.l2_digest, ((uint64_t)d_vk << 32) | (uint64_t)sample_count);
    }

    for (uint32_t i = 0U; i < dev->render_pso_cap; i++) {
        if (!dev->render_psos[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_render_pso_t *pso = &dev->render_psos[slot];
        memset(pso, 0, sizeof(*pso));
        pso->handle         = make_handle(dev->next_gen++, slot);
        pso->library_handle = lib_handle;
        memcpy(pso->vertex_fn, vfn.name, sizeof(pso->vertex_fn));
        memcpy(pso->fragment_fn, ffn.name, sizeof(pso->fragment_fn));
        pso->layout         = layout;
        pso->cache_key      = ckey;
        pso->color_count    = color_count;
        for (uint32_t i = 0U; i < color_count; i++) {
            pso->color_vk_formats[i] = map_pixel_format_to_vk(color_formats[i]);
        }
        pso->depth_vk_format = (depth_format != KIRA_METAL_PF_INVALID)
                               ? map_pixel_format_to_vk(depth_format)
                               : KIRA_VK_FORMAT_UNDEFINED;
        pso->sample_count    = sample_count;
        pso->in_use          = true;
        *out_handle          = pso->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_ring_init
 *   requires:   ring != NULL.
 *   ensures:    allocates >= max(min_bytes, 2 MiB) MADV_HUGEPAGE ring buffer (no 4 MiB cap).
 *   terminates: O(1)
 *   effects:    allocates hugepage buffer and initializes *ring.
 */
int kira_metal_cmd_ring_init(kira_metal_cmd_ring_t *ring, size_t min_bytes) {
    size_t req;
    size_t cap_bytes;
    kira_huge_alloc_meta_t meta;

    if (ring == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(ring, 0, sizeof(*ring));

    req = (min_bytes < KIRA_METAL_CMD_RING_MIN_BYTES)
          ? KIRA_METAL_CMD_RING_MIN_BYTES
          : min_bytes;
    if (req > SIZE_MAX - (KIRA_HUGEPAGE_SIZE - 1U)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    req = kira_huge_align_up(req, KIRA_HUGEPAGE_SIZE);
    if (req == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    if (!kira_huge_alloc_tier_policy(req, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, &ring->backing, &meta) ||
        !kira_huge_truss_buf_valid(&ring->backing, req) ||
        (ring->backing.mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(&ring->backing);
        return KIRA_METAL_ERR_NOMEM;
    }

    cap_bytes = (ring->backing.mapped_len > 0U) ? ring->backing.mapped_len : req;
    ring->packets  = (kira_metal_cmd_packet_t *)ring->backing.ptr;
    ring->capacity = cap_bytes / sizeof(kira_metal_cmd_packet_t);
    if (ring->capacity == 0U) {
        kira_huge_free(&ring->backing);
        memset(ring, 0, sizeof(*ring));
        return KIRA_METAL_ERR_NOMEM;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: cmd_ring_invariant_ok
 *   requires:   none (NULL-safe).
 *   ensures:    returns true iff ring metadata, modular head/count/tail relationship,
 *               and hugepage backing pointer/bounds (when mapped) are consistent.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool cmd_ring_invariant_ok(const kira_metal_cmd_ring_t *ring) {
    size_t expected_tail;

    if (ring == NULL || ring->packets == NULL || ring->capacity == 0U) {
        return false;
    }
    if (ring->backing.mapped_len > 0U) {
        if (!kira_huge_truss_buf_valid(&ring->backing, KIRA_METAL_CMD_RING_MIN_BYTES) ||
            ring->backing.ptr != (const void *)ring->packets ||
            ring->capacity > ring->backing.mapped_len / sizeof(kira_metal_cmd_packet_t)) {
            return false;
        }
    }
    if (ring->head >= ring->capacity ||
        ring->tail >= ring->capacity ||
        ring->count > ring->capacity) {
        return false;
    }
    expected_tail = (ring->count < (ring->capacity - ring->head))
                        ? (ring->head + ring->count)
                        : (ring->count - (ring->capacity - ring->head));
    return expected_tail == ring->tail;
}

/*
 * Contract: buffer_binding_offset_ok
 *   requires:   align_bytes is a non-zero power of two.
 *   ensures:    returns true iff offset <= byte_length and offset is aligned to align_bytes.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool buffer_binding_offset_ok(uint64_t offset,
                                     uint64_t byte_length,
                                     uint64_t align_bytes) {
    if (align_bytes == 0ULL || (align_bytes & (align_bytes - 1ULL)) != 0ULL) {
        return false;
    }
    if (offset > byte_length) {
        return false;
    }
    return (offset & (align_bytes - 1ULL)) == 0ULL;
}

/*
 * Contract: kira_metal_cmd_ring_push
 *   requires:   ring != NULL, ring->packets != NULL, pkt != NULL.
 *   ensures:    appends *pkt to tail iff ring invariant holds, ring is not full,
 *               and total_pushed does not overflow.
 *   terminates: O(1)
 *   effects:    mutates *ring on success only.
 */
int kira_metal_cmd_ring_push(kira_metal_cmd_ring_t *ring,
                             const kira_metal_cmd_packet_t *pkt) {
    if (ring == NULL || ring->packets == NULL || ring->capacity == 0U || pkt == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!cmd_ring_invariant_ok(ring)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (ring->count >= ring->capacity) {
        return KIRA_METAL_ERR_TOO_MANY;
    }
    if (ring->total_pushed == UINT64_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    ring->packets[ring->tail] = *pkt;
    ring->tail = (ring->tail + 1U) % ring->capacity;
    ring->count++;
    ring->total_pushed++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_ring_pop
 *   requires:   ring != NULL, ring->packets != NULL, out_pkt != NULL.
 *   ensures:    pops oldest packet into *out_pkt iff ring invariant holds, count > 0,
 *               and total_popped does not overflow; zeroes *out_pkt on error.
 *   terminates: O(1)
 *   effects:    mutates *ring on success and writes *out_pkt.
 */
int kira_metal_cmd_ring_pop(kira_metal_cmd_ring_t *ring,
                            kira_metal_cmd_packet_t *out_pkt) {
    if (ring == NULL || ring->packets == NULL || ring->capacity == 0U || out_pkt == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!cmd_ring_invariant_ok(ring)) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (ring->count == 0U) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        return KIRA_METAL_ERR_TRUNCATED;
    }
    if (ring->total_popped == UINT64_MAX) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        return KIRA_METAL_ERR_OVERFLOW;
    }
    *out_pkt = ring->packets[ring->head];
    ring->head = (ring->head + 1U) % ring->capacity;
    ring->count--;
    ring->total_popped++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_ring_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    frees hugepage backing and zeroes *ring.
 *   terminates: O(1)
 *   effects:    frees memory and zeroes *ring.
 */
void kira_metal_cmd_ring_destroy(kira_metal_cmd_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->backing);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_metal_device_new_command_queue
 *   requires:   dev != NULL, dev->initialized, out_handle != NULL.
 *   ensures:    initializes queue timeline semaphore pool and returns handle.
 *   terminates: O(queue_cap)
 *   effects:    mutates *dev and writes *out_handle.
 */
int kira_metal_device_new_command_queue(kira_metal_device_t *dev,
                                        const char *label,
                                        kira_metal_handle_t *out_handle) {
    uint32_t slot = UINT32_MAX;

    if (out_handle != NULL) {
        *out_handle = KIRA_METAL_INVALID_HANDLE;
    }
    if (dev == NULL || !dev->initialized || dev->queues == NULL || out_handle == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (dev->next_gen == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    for (uint32_t i = 0U; i < dev->queue_cap; i++) {
        if (!dev->queues[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == UINT32_MAX) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    {
        kira_metal_cmd_queue_t *q = &dev->queues[slot];
        memset(q, 0, sizeof(*q));
        kira_vksync_sem_pool_init(&q->sem_pool);
        q->handle = make_handle(dev->next_gen++, slot);
        if (label != NULL) {
            size_t llen = strnlen(label, sizeof(q->label) - 1U);
            memcpy(q->label, label, llen);
            q->label[llen] = '\0';
        }
        q->in_use   = true;
        *out_handle = q->handle;
    }
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_buffer_create
 *   requires:   dev != NULL, dev->initialized, cmd_buf != NULL.
 *   ensures:    validates queue_handle and initializes 2 MiB hugepage command ring.
 *   terminates: O(1)
 *   effects:    allocates 2 MiB hugepage ring and writes *cmd_buf.
 */
int kira_metal_cmd_buffer_create(kira_metal_device_t *dev,
                                 kira_metal_handle_t queue_handle,
                                 size_t ring_bytes,
                                 kira_metal_cmd_buffer_t *cmd_buf) {
    int rc;
    if (cmd_buf != NULL) {
        memset(cmd_buf, 0, sizeof(*cmd_buf));
    }
    if (dev == NULL || !dev->initialized || cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (dev->next_gen == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (lookup_queue_mut(dev, queue_handle) == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }

    rc = kira_metal_cmd_ring_init(&cmd_buf->ring, ring_bytes);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    cmd_buf->handle         = make_handle(dev->next_gen++, 0U);
    cmd_buf->queue_handle   = queue_handle;
    cmd_buf->state          = KIRA_METAL_CMDBUF_CREATED;
    cmd_buf->active_encoder = KIRA_METAL_ENC_NONE;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_buffer_destroy
 *   requires:   none (NULL-safe).
 *   ensures:    frees command ring and zeroes *cmd_buf.
 *   terminates: O(1)
 *   effects:    frees memory and zeroes *cmd_buf.
 */
void kira_metal_cmd_buffer_destroy(kira_metal_cmd_buffer_t *cmd_buf) {
    if (cmd_buf == NULL) {
        return;
    }
    kira_metal_cmd_ring_destroy(&cmd_buf->ring);
    memset(cmd_buf, 0, sizeof(*cmd_buf));
}

/*
 * Contract: kira_metal_render_encoder_begin
 *   requires:   cmd_buf != NULL, rp != NULL, out_enc != NULL.
 *   ensures:    validates dynamic render pass and records BEGIN_RENDERING packet.
 *   terminates: O(color_count)
 *   effects:    mutates *cmd_buf and initializes *out_enc.
 */
int kira_metal_render_encoder_begin(kira_metal_cmd_buffer_t *cmd_buf,
                                    const kira_metal_dyn_render_t *rp,
                                    kira_metal_render_encoder_t *out_enc) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (out_enc != NULL) {
        memset(out_enc, 0, sizeof(*out_enc));
    }
    if (cmd_buf == NULL || rp == NULL || out_enc == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if ((cmd_buf->state != KIRA_METAL_CMDBUF_CREATED &&
         cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING) ||
        cmd_buf->active_encoder != KIRA_METAL_ENC_NONE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }

    rc = kira_metal_vk_validate_dyn_render(rp);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_BEGIN_RENDERING;
    pkt.flags   = rp->rendering_flags;
    pkt.args[0] = rp->color_count;
    pkt.args[1] = rp->render_width;
    pkt.args[2] = rp->render_height;
    rc = kira_metal_cmd_ring_push(&cmd_buf->ring, &pkt);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    cmd_buf->state          = KIRA_METAL_CMDBUF_ENCODING;
    cmd_buf->active_encoder = KIRA_METAL_ENC_RENDER;
    out_enc->cmd_buf        = cmd_buf;
    out_enc->render_pass    = *rp;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_render_encoder_set_pipeline
 *   requires:   enc != NULL, dev != NULL, !enc->ended.
 *   ensures:    validates CMDBUF_ENCODING and render PSO handle; updates enc->bound_pso
 *               only after SET_RENDER_PSO is committed to the ring.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring on success only.
 */
int kira_metal_render_encoder_set_pipeline(kira_metal_render_encoder_t *enc,
                                           const kira_metal_device_t *dev,
                                           kira_metal_handle_t render_pso_handle) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_RENDER) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (lookup_render_pso(dev, render_pso_handle) == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_SET_RENDER_PSO;
    pkt.args[0] = (uint64_t)render_pso_handle;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->bound_pso = render_pso_handle;
    }
    return rc;
}

/*
 * Contract: kira_metal_render_encoder_set_vertex_buffer
 *   requires:   enc != NULL, dev != NULL, index < KIRA_METAL_MAX_BUFFERS.
 *   ensures:    validates CMDBUF_ENCODING, slot bounds, handle, and 4-byte aligned
 *               offset <= byte_length; updates bound buffer state only on push success.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring on success only.
 */
int kira_metal_render_encoder_set_vertex_buffer(kira_metal_render_encoder_t *enc,
                                                const kira_metal_device_t *dev,
                                                kira_metal_handle_t buf_handle,
                                                uint64_t offset,
                                                uint32_t index) {
    const kira_metal_buffer_t *buf;
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_RENDER) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (index >= KIRA_METAL_MAX_BUFFERS) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    buf = kira_metal_device_get_buffer(dev, buf_handle);
    if (buf == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (!buffer_binding_offset_ok(offset, buf->byte_length, 4ULL)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_SET_VERTEX_BUF;
    pkt.args[0] = (uint64_t)buf_handle;
    pkt.args[1] = offset;
    pkt.args[2] = (uint64_t)index;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->bound_buffers[index]        = buf_handle;
        enc->bound_buffer_offsets[index] = offset;
    }
    return rc;
}

/*
 * Contract: kira_metal_render_encoder_set_fragment_texture
 *   requires:   enc != NULL, dev != NULL, index < KIRA_METAL_MAX_TEXTURES.
 *   ensures:    validates CMDBUF_ENCODING, texture handle, and slot bounds;
 *               updates enc->bound_textures[index] only on push success.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring on success only.
 */
int kira_metal_render_encoder_set_fragment_texture(kira_metal_render_encoder_t *enc,
                                                   const kira_metal_device_t *dev,
                                                   kira_metal_handle_t tex_handle,
                                                   uint32_t index) {
    const kira_metal_texture_t *tex;
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_RENDER) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (index >= KIRA_METAL_MAX_TEXTURES) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    tex = kira_metal_device_get_texture(dev, tex_handle);
    if (tex == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_SET_FRAG_TEX;
    pkt.args[0] = (uint64_t)tex_handle;
    pkt.args[1] = (uint64_t)index;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->bound_textures[index] = tex_handle;
    }
    return rc;
}

/*
 * Contract: kira_metal_render_encoder_draw_primitives
 *   requires:   enc != NULL, !enc->ended, enc->bound_pso != 0, vertex_count > 0, instance_count > 0.
 *   ensures:    records DRAW_PRIMITIVES packet and increments draw_count.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring.
 */
int kira_metal_render_encoder_draw_primitives(kira_metal_render_encoder_t *enc,
                                              uint32_t vertex_start,
                                              uint32_t vertex_count,
                                              uint32_t instance_count) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended || enc->cmd_buf->active_encoder != KIRA_METAL_ENC_RENDER ||
        enc->bound_pso == KIRA_METAL_INVALID_HANDLE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (vertex_count == 0U || instance_count == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (vertex_count > UINT32_MAX - vertex_start || enc->draw_count == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_DRAW_PRIMITIVES;
    pkt.args[0] = (uint64_t)vertex_start;
    pkt.args[1] = (uint64_t)vertex_count;
    pkt.args[2] = (uint64_t)instance_count;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->draw_count++;
    }
    return rc;
}

/*
 * Contract: kira_metal_render_encoder_end
 *   requires:   enc != NULL, !enc->ended.
 *   ensures:    records END_RENDERING packet and clears active_encoder on cmd_buf.
 *   terminates: O(1)
 *   effects:    mutates *enc and *enc->cmd_buf.
 */
int kira_metal_render_encoder_end(kira_metal_render_encoder_t *enc) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended || enc->cmd_buf->active_encoder != KIRA_METAL_ENC_RENDER) {
        return KIRA_METAL_ERR_BAD_STATE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_END_RENDERING;
    pkt.args[0] = (uint64_t)enc->draw_count;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    enc->ended = true;
    enc->cmd_buf->active_encoder = KIRA_METAL_ENC_NONE;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_compute_encoder_begin
 *   requires:   cmd_buf != NULL, out_enc != NULL.
 *   ensures:    records BEGIN_COMPUTE packet and initializes *out_enc.
 *   terminates: O(1)
 *   effects:    mutates *cmd_buf and writes *out_enc.
 */
int kira_metal_compute_encoder_begin(kira_metal_cmd_buffer_t *cmd_buf,
                                     kira_metal_compute_encoder_t *out_enc) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (out_enc != NULL) {
        memset(out_enc, 0, sizeof(*out_enc));
    }
    if (cmd_buf == NULL || out_enc == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if ((cmd_buf->state != KIRA_METAL_CMDBUF_CREATED &&
         cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING) ||
        cmd_buf->active_encoder != KIRA_METAL_ENC_NONE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode = (uint32_t)KIRA_METAL_CMD_BEGIN_COMPUTE;
    rc = kira_metal_cmd_ring_push(&cmd_buf->ring, &pkt);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    cmd_buf->state          = KIRA_METAL_CMDBUF_ENCODING;
    cmd_buf->active_encoder = KIRA_METAL_ENC_COMPUTE;
    out_enc->cmd_buf        = cmd_buf;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_compute_encoder_set_pipeline
 *   requires:   enc != NULL, dev != NULL, !enc->ended.
 *   ensures:    validates CMDBUF_ENCODING and compute PSO handle; updates enc->bound_pso
 *               only after SET_COMPUTE_PSO is committed to the ring.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring on success only.
 */
int kira_metal_compute_encoder_set_pipeline(kira_metal_compute_encoder_t *enc,
                                            const kira_metal_device_t *dev,
                                            kira_metal_handle_t compute_pso_handle) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_COMPUTE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (lookup_compute_pso(dev, compute_pso_handle) == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_SET_COMPUTE_PSO;
    pkt.args[0] = (uint64_t)compute_pso_handle;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->bound_pso = compute_pso_handle;
    }
    return rc;
}

/*
 * Contract: kira_metal_compute_encoder_set_buffer
 *   requires:   enc != NULL, dev != NULL, index < KIRA_METAL_MAX_BUFFERS.
 *   ensures:    validates CMDBUF_ENCODING, slot bounds, handle, and 4-byte aligned
 *               offset <= byte_length; updates bound buffer state only on push success.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring on success only.
 */
int kira_metal_compute_encoder_set_buffer(kira_metal_compute_encoder_t *enc,
                                          const kira_metal_device_t *dev,
                                          kira_metal_handle_t buf_handle,
                                          uint64_t offset,
                                          uint32_t index) {
    const kira_metal_buffer_t *buf;
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_COMPUTE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (index >= KIRA_METAL_MAX_BUFFERS) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    buf = kira_metal_device_get_buffer(dev, buf_handle);
    if (buf == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (!buffer_binding_offset_ok(offset, buf->byte_length, 4ULL)) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_SET_COMPUTE_BUF;
    pkt.args[0] = (uint64_t)buf_handle;
    pkt.args[1] = offset;
    pkt.args[2] = (uint64_t)index;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->bound_buffers[index]        = buf_handle;
        enc->bound_buffer_offsets[index] = offset;
    }
    return rc;
}

/*
 * Contract: kira_metal_compute_encoder_dispatch
 *   requires:   enc != NULL, dev != NULL, !enc->ended, bound_pso != 0, non-zero grid & tg.
 *   ensures:    validates threadgroup invocations <= 1024 without overflow and records DISPATCH_TG.
 *   terminates: O(1)
 *   effects:    mutates *enc and command ring.
 */
int kira_metal_compute_encoder_dispatch(kira_metal_compute_encoder_t *enc,
                                        const kira_metal_device_t *dev,
                                        uint32_t grid_x,
                                        uint32_t grid_y,
                                        uint32_t grid_z,
                                        uint32_t tg_x,
                                        uint32_t tg_y,
                                        uint32_t tg_z) {
    const kira_metal_compute_pso_t *pso;
    kira_metal_cmd_packet_t pkt;
    uint32_t xy;
    int rc;

    if (enc == NULL || dev == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_COMPUTE ||
        enc->bound_pso == KIRA_METAL_INVALID_HANDLE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    if (dev->max_threads_per_tg == 0U) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    pso = lookup_compute_pso(dev, enc->bound_pso);
    if (pso == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (grid_x == 0U || grid_y == 0U || grid_z == 0U ||
        tg_x == 0U || tg_y == 0U || tg_z == 0U) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (enc->dispatch_count == UINT32_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (tg_x > dev->max_threads_per_tg ||
        tg_y > dev->max_threads_per_tg / tg_x) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    xy = tg_x * tg_y;
    if (tg_z > dev->max_threads_per_tg / xy) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_DISPATCH_TG;
    pkt.args[0] = (uint64_t)grid_x;
    pkt.args[1] = (uint64_t)grid_y;
    pkt.args[2] = (uint64_t)grid_z;
    pkt.args[3] = (uint64_t)tg_x;
    pkt.args[4] = (uint64_t)tg_y;
    pkt.args[5] = (uint64_t)tg_z;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc == KIRA_METAL_OK) {
        enc->dispatch_count++;
    }
    return rc;
}

/*
 * Contract: kira_metal_compute_encoder_end
 *   requires:   enc != NULL, !enc->ended.
 *   ensures:    records END_COMPUTE packet and clears active_encoder on cmd_buf.
 *   terminates: O(1)
 *   effects:    mutates *enc and *enc->cmd_buf.
 */
int kira_metal_compute_encoder_end(kira_metal_compute_encoder_t *enc) {
    kira_metal_cmd_packet_t pkt;
    int rc;

    if (enc == NULL || enc->cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (enc->ended ||
        enc->cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING ||
        enc->cmd_buf->active_encoder != KIRA_METAL_ENC_COMPUTE) {
        return KIRA_METAL_ERR_BAD_STATE;
    }

    memset(&pkt, 0, sizeof(pkt));
    pkt.opcode  = (uint32_t)KIRA_METAL_CMD_END_COMPUTE;
    pkt.args[0] = (uint64_t)enc->dispatch_count;
    rc = kira_metal_cmd_ring_push(&enc->cmd_buf->ring, &pkt);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }
    enc->ended = true;
    enc->cmd_buf->active_encoder = KIRA_METAL_ENC_NONE;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_cmd_queue_submit
 *   requires:   dev != NULL, dev->initialized, cmd_buf != NULL.
 *   ensures:    rejects open encoders, out-of-bounds ring metadata, and seq overflow;
 *               drains ring buffer and advances queue submit/completed seq.
 *   terminates: O(cmd_buf->ring.count)
 *   effects:    mutates *dev and *cmd_buf.
 */
int kira_metal_cmd_queue_submit(kira_metal_device_t *dev,
                                kira_metal_cmd_buffer_t *cmd_buf) {
    kira_metal_cmd_queue_t *q;
    kira_metal_cmd_packet_t pkt;

    if (dev == NULL || !dev->initialized || cmd_buf == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (cmd_buf->handle == KIRA_METAL_INVALID_HANDLE ||
        cmd_buf->ring.packets == NULL || cmd_buf->ring.capacity == 0U) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (!cmd_ring_invariant_ok(&cmd_buf->ring)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (cmd_buf->active_encoder != KIRA_METAL_ENC_NONE ||
        (cmd_buf->state != KIRA_METAL_CMDBUF_CREATED &&
         cmd_buf->state != KIRA_METAL_CMDBUF_ENCODING)) {
        return KIRA_METAL_ERR_BAD_STATE;
    }
    q = lookup_queue_mut(dev, cmd_buf->queue_handle);
    if (q == NULL) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (q->submit_seq == UINT64_MAX) {
        return KIRA_METAL_ERR_OVERFLOW;
    }

    cmd_buf->state = KIRA_METAL_CMDBUF_COMMITTED;
    while (cmd_buf->ring.count > 0U) {
        if (kira_metal_cmd_ring_pop(&cmd_buf->ring, &pkt) != KIRA_METAL_OK) {
            cmd_buf->state = KIRA_METAL_CMDBUF_ERROR;
            return KIRA_METAL_ERR_BAD_STATE;
        }
    }
    q->submit_seq++;
    q->completed_seq = q->submit_seq;
    cmd_buf->state   = KIRA_METAL_CMDBUF_COMPLETED;
    return KIRA_METAL_OK;
}

/*
 * Contract: msl_is_ident_char
 *   requires:   none
 *   ensures:    returns true iff c is ASCII alphanumeric or '_'.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool msl_is_ident_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

/*
 * Contract: msl_match_word_at
 *   requires:   src != NULL when len > 0, word != NULL.
 *   ensures:    returns true iff whole-word identifier `word` matches at src[pos].
 *   terminates: O(strlen(word))
 *   effects:    none (pure)
 */
static bool msl_match_word_at(const char *src, size_t len, size_t pos, const char *word) {
    size_t wlen = strlen(word);
    if (pos > len || wlen > len - pos) {
        return false;
    }
    if (pos > 0U && msl_is_ident_char((unsigned char)src[pos - 1U])) {
        return false;
    }
    if (memcmp(src + pos, word, wlen) != 0) {
        return false;
    }
    if (pos + wlen < len && msl_is_ident_char((unsigned char)src[pos + wlen])) {
        return false;
    }
    return true;
}

/*
 * Contract: msl_popcount32
 *   requires:   none
 *   ensures:    returns number of set bits in v.
 *   terminates: O(32)
 *   effects:    none (pure)
 */
static uint32_t msl_popcount32(uint32_t v) {
    uint32_t c = 0U;
    while (v != 0U) {
        c += (v & 1U);
        v >>= 1U;
    }
    return c;
}

/*
 * Contract: kira_metal_msl_validate_and_score
 *   requires:   msl_src != NULL, msl_len > 0, out_report != NULL.
 *   ensures:    rejects embedded NULs, non-printable control chars, and out-of-range
 *               [[buffer(N)]]/[[texture(N)]]/[[sampler(N)]] indices; zeroes *out_report on error.
 *   terminates: O(msl_len)
 *   effects:    writes *out_report only.
 */
int kira_metal_msl_validate_and_score(const char *msl_src,
                                      size_t msl_len,
                                      kira_metal_msl_report_t *out_report) {
    size_t i;
    uint32_t alu_score = 0U;
    uint32_t mem_score = 0U;
    uint32_t tex_count = 0U;
    uint32_t buf_count = 0U;
    uint64_t risk;

    if (out_report != NULL) {
        memset(out_report, 0, sizeof(*out_report));
    }
    if (msl_src == NULL || msl_len == 0U || out_report == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }

    for (i = 0U; i < msl_len; i++) {
        unsigned char uc = (unsigned char)msl_src[i];
        if (uc == 0U || (uc < 0x20U && uc != '\n' && uc != '\r' && uc != '\t') || uc == 0x7FU) {
            memset(out_report, 0, sizeof(*out_report));
            return KIRA_METAL_ERR_BAD_IR;
        }
    }

    for (i = 0U; i < msl_len; i++) {
        if (msl_match_word_at(msl_src, msl_len, i, "vertex")) {
            out_report->has_vertex_entry = true;
        } else if (msl_match_word_at(msl_src, msl_len, i, "fragment")) {
            out_report->has_fragment_entry = true;
        } else if (msl_match_word_at(msl_src, msl_len, i, "kernel")) {
            out_report->has_kernel_entry = true;
        } else if (msl_match_word_at(msl_src, msl_len, i, "threadgroup_barrier") ||
                   msl_match_word_at(msl_src, msl_len, i, "simdgroup_barrier")) {
            if (out_report->barrier_count < UINT32_MAX) {
                out_report->barrier_count++;
            }
        } else if (msl_match_word_at(msl_src, msl_len, i, "fma") ||
                   msl_match_word_at(msl_src, msl_len, i, "mad") ||
                   msl_match_word_at(msl_src, msl_len, i, "sin") ||
                   msl_match_word_at(msl_src, msl_len, i, "cos") ||
                   msl_match_word_at(msl_src, msl_len, i, "exp") ||
                   msl_match_word_at(msl_src, msl_len, i, "log") ||
                   msl_match_word_at(msl_src, msl_len, i, "pow") ||
                   msl_match_word_at(msl_src, msl_len, i, "sqrt") ||
                   msl_match_word_at(msl_src, msl_len, i, "rsqrt") ||
                   msl_match_word_at(msl_src, msl_len, i, "dot") ||
                   msl_match_word_at(msl_src, msl_len, i, "cross") ||
                   msl_match_word_at(msl_src, msl_len, i, "normalize")) {
            alu_score = (alu_score <= UINT32_MAX - 8U) ? (alu_score + 8U) : UINT32_MAX;
        } else if (msl_match_word_at(msl_src, msl_len, i, "sample") ||
                   msl_match_word_at(msl_src, msl_len, i, "read") ||
                   msl_match_word_at(msl_src, msl_len, i, "write") ||
                   msl_match_word_at(msl_src, msl_len, i, "device") ||
                   msl_match_word_at(msl_src, msl_len, i, "threadgroup")) {
            mem_score = (mem_score <= UINT32_MAX - 6U) ? (mem_score + 6U) : UINT32_MAX;
        }

        if (i + 1U < msl_len && msl_src[i] == '[' && msl_src[i + 1U] == '[') {
            size_t j = i + 2U;
            uint32_t kind = 0U; /* 1=buffer, 2=texture, 3=sampler */
            uint32_t idx = 0U;
            bool has_digit = false;

            while (j < msl_len && (msl_src[j] == ' ' || msl_src[j] == '\t')) {
                j++;
            }
            if (j + 7U <= msl_len && memcmp(msl_src + j, "buffer(", 7U) == 0) {
                kind = 1U;
                j += 7U;
            } else if (j + 8U <= msl_len && memcmp(msl_src + j, "texture(", 8U) == 0) {
                kind = 2U;
                j += 8U;
            } else if (j + 8U <= msl_len && memcmp(msl_src + j, "sampler(", 8U) == 0) {
                kind = 3U;
                j += 8U;
            }

            if (kind != 0U) {
                while (j < msl_len && (msl_src[j] == ' ' || msl_src[j] == '\t')) {
                    j++;
                }
                while (j < msl_len && msl_src[j] >= '0' && msl_src[j] <= '9') {
                    has_digit = true;
                    if (idx <= 1000000U) {
                        idx = idx * 10U + (uint32_t)(msl_src[j] - '0');
                    }
                    j++;
                }
                while (j < msl_len && (msl_src[j] == ' ' || msl_src[j] == '\t')) {
                    j++;
                }
                if (!has_digit || j >= msl_len || msl_src[j] != ')') {
                    memset(out_report, 0, sizeof(*out_report));
                    return KIRA_METAL_ERR_BAD_BINDING;
                }
                if (kind == 1U) {
                    if (idx >= KIRA_METAL_MAX_BUFFERS) {
                        memset(out_report, 0, sizeof(*out_report));
                        return KIRA_METAL_ERR_BAD_BINDING;
                    }
                    out_report->buffer_binding_mask |= (1U << idx);
                } else if (kind == 2U) {
                    if (idx >= KIRA_METAL_MAX_TEXTURES) {
                        memset(out_report, 0, sizeof(*out_report));
                        return KIRA_METAL_ERR_BAD_BINDING;
                    }
                    out_report->texture_binding_mask[idx >> 5U] |= (1U << (idx & 31U));
                } else {
                    if (idx >= KIRA_METAL_MAX_SAMPLERS) {
                        memset(out_report, 0, sizeof(*out_report));
                        return KIRA_METAL_ERR_BAD_BINDING;
                    }
                    out_report->sampler_binding_mask |= (1U << idx);
                }
            }
        }
    }

    if (!out_report->has_vertex_entry &&
        !out_report->has_fragment_entry &&
        !out_report->has_kernel_entry) {
        memset(out_report, 0, sizeof(*out_report));
        return KIRA_METAL_ERR_BAD_IR;
    }

    uint32_t len_bonus = (uint32_t)((msl_len > 65536U ? 65536U : msl_len) / 16U);
    alu_score = (alu_score <= UINT32_MAX - len_bonus) ? (alu_score + len_bonus) : UINT32_MAX;
    out_report->alu_cost_score = alu_score;
    out_report->mem_cost_score = mem_score;

    buf_count = msl_popcount32(out_report->buffer_binding_mask);
    tex_count = msl_popcount32(out_report->texture_binding_mask[0]) +
                msl_popcount32(out_report->texture_binding_mask[1]) +
                msl_popcount32(out_report->texture_binding_mask[2]) +
                msl_popcount32(out_report->texture_binding_mask[3]);

    risk = ((uint64_t)out_report->barrier_count * 12ULL) +
           ((uint64_t)buf_count * 3ULL) +
           ((uint64_t)tex_count * 2ULL) +
           ((uint64_t)mem_score / 8ULL) +
           ((uint64_t)alu_score / 16ULL);
    if (risk > 127ULL) {
        risk = 127ULL;
    }
    out_report->int8_risk_score = (uint8_t)risk;
    out_report->valid = true;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_score_pipeline_cost
 *   requires:   layout != NULL, out_cost != NULL, out_int8_risk != NULL.
 *   ensures:    computes deterministic integer cost score and INT8 [0..127] risk score
 *               with zero floating-point operations.
 *   terminates: O(layout->binding_count)
 *   effects:    writes *out_cost and *out_int8_risk only.
 */
int kira_metal_vk_score_pipeline_cost(const kira_metal_vk_layout_t *layout,
                                      uint32_t tg_invocations,
                                      uint32_t push_constant_bytes,
                                      uint32_t *out_cost,
                                      uint8_t *out_int8_risk) {
    uint32_t i;
    uint64_t cost = 10ULL;
    uint64_t risk;

    if (layout == NULL || out_cost == NULL || out_int8_risk == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (layout->binding_count > KIRA_METAL_MAX_LAYOUT_BINDINGS) {
        return KIRA_METAL_ERR_BAD_LAYOUT;
    }

    for (i = 0U; i < layout->binding_count; i++) {
        uint32_t dcount = layout->bindings[i].descriptor_count > 0U
                              ? layout->bindings[i].descriptor_count
                              : 1U;
        uint64_t weight = 4ULL;
        if (layout->bindings[i].vk_desc_type == KIRA_METAL_VK_DESC_STORAGE_BUFFER ||
            layout->bindings[i].vk_desc_type == KIRA_METAL_VK_DESC_STORAGE_IMAGE) {
            weight = 8ULL;
        } else if (layout->bindings[i].vk_desc_type == KIRA_METAL_VK_DESC_SAMPLER) {
            weight = 2ULL;
        }
        cost += (uint64_t)dcount * weight;
    }

    cost += (uint64_t)(tg_invocations / 32U) * 6ULL;
    cost += (uint64_t)(push_constant_bytes / 4U) * 2ULL;
    if (cost > (uint64_t)UINT32_MAX) {
        cost = (uint64_t)UINT32_MAX;
    }
    *out_cost = (uint32_t)cost;

    risk = (cost / 8ULL) + (tg_invocations > 512U ? 20ULL : 0ULL) +
           (push_constant_bytes > 128U ? 15ULL : 0ULL);
    if (risk > 127ULL) {
        risk = 127ULL;
    }
    *out_int8_risk = (uint8_t)risk;
    return KIRA_METAL_OK;
}

typedef struct kira_metal_vk_arg_ring {
    kira_huge_buf_t backing;
    size_t          capacity;
    size_t          head;
    size_t          tail;
    size_t          used;
    uint64_t        staged_ops;
} kira_metal_vk_arg_ring_t;

/*
 * Contract: kira_metal_vk_bda_range_safe
 *   requires:   none
 *   ensures:    returns true iff align_pow2 is a power of two, base_bda != 0,
 *               access_len > 0, [base_bda, base_bda + byte_size) does not wrap,
 *               (base_bda + offset) is aligned to align_pow2, and
 *               [offset, offset + access_len) fits inside byte_size without overflow.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_metal_vk_bda_range_safe(uint64_t base_bda,
                                         uint64_t byte_size,
                                         uint64_t offset,
                                         uint64_t access_len,
                                         uint64_t align_pow2) {
    uint64_t eff_addr;

    if (base_bda == 0ULL || byte_size == 0ULL || access_len == 0ULL) {
        return false;
    }
    if (align_pow2 == 0ULL || (align_pow2 & (align_pow2 - 1ULL)) != 0ULL) {
        return false;
    }
    if (byte_size > (UINT64_MAX - base_bda)) {
        return false;
    }
    if (!range_ok(offset, access_len, byte_size)) {
        return false;
    }
    eff_addr = base_bda + offset;
    return (eff_addr & (align_pow2 - 1ULL)) == 0ULL;
}

/*
 * Contract: kira_metal_vk_arg_ring_init
 *   requires:   ring != NULL.
 *   ensures:    allocates a >= max(min_bytes, 2 MiB) MADV_HUGEPAGE-aligned staging
 *               ring via kira_huge_alloc_tier with no 4 MiB cap, or zeroes *ring on error.
 *   terminates: O(1)
 *   effects:    writes *ring and maps backing memory.
 */
static int kira_metal_vk_arg_ring_init(kira_metal_vk_arg_ring_t *ring,
                                       size_t min_bytes) {
    size_t req;
    kira_huge_alloc_meta_t meta;

    if (ring == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(ring, 0, sizeof(*ring));

    req = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    req = kira_huge_align_up(req, KIRA_HUGEPAGE_SIZE);
    if (req == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc_tier_policy(req, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, &ring->backing, &meta) ||
        !kira_huge_truss_buf_valid(&ring->backing, req) ||
        (ring->backing.mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(&ring->backing);
        memset(ring, 0, sizeof(*ring));
        return KIRA_METAL_ERR_NOMEM;
    }
    ring->capacity = (ring->backing.mapped_len > 0U) ? ring->backing.mapped_len : req;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_arg_ring_destroy
 *   requires:   none
 *   ensures:    frees backing memory if ring != NULL and zeroes *ring.
 *   terminates: O(1)
 *   effects:    releases mapped/heap memory and clears *ring.
 */
static void kira_metal_vk_arg_ring_destroy(kira_metal_vk_arg_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->backing);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_metal_vk_arg_ring_stage
 *   requires:   ring != NULL, src != NULL, len > 0, out_offset != NULL,
 *               align_pow2 is a power of two.
 *   ensures:    copies len bytes from src into an aligned region of the 2 MiB
 *               staging ring without overflow or wrap corruption; sets *out_offset.
 *   terminates: O(len)
 *   effects:    writes ring backing buffer, updates head/used/staged_ops, writes *out_offset.
 */
static int kira_metal_vk_arg_ring_stage(kira_metal_vk_arg_ring_t *ring,
                                        const void *src,
                                        size_t len,
                                        size_t align_pow2,
                                        uint64_t *out_offset) {
    size_t aligned_head;
    size_t pad;
    size_t total;
    uint8_t *dst;

    if (ring == NULL || src == NULL || out_offset == NULL || len == 0U) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!kira_huge_truss_is_pow2(align_pow2) || align_pow2 > KIRA_HUGEPAGE_SIZE) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (ring->capacity < KIRA_HUGEPAGE_SIZE ||
        ring->used > ring->capacity ||
        ring->head >= ring->capacity ||
        ring->tail >= ring->capacity ||
        !kira_huge_truss_buf_valid(&ring->backing, KIRA_HUGEPAGE_SIZE)) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (len > ring->capacity) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    aligned_head = kira_huge_align_up(ring->head, align_pow2);
    if (aligned_head == 0U && ring->head != 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (aligned_head > ring->capacity || len > ring->capacity - aligned_head) {
        /* Wrap cleanly to offset 0 only when contiguous tail space is absent */
        aligned_head = 0U;
        if (ring->used > 0U && ring->tail <= len) {
            return KIRA_METAL_ERR_BOUNDS;
        }
        pad = (ring->used > 0U) ? (ring->capacity - ring->head) : 0U;
    } else {
        if (ring->used > 0U && ring->head < ring->tail &&
            (aligned_head >= ring->tail || len > ring->tail - aligned_head)) {
            return KIRA_METAL_ERR_BOUNDS;
        }
        pad = aligned_head - ring->head;
    }
    if (len > SIZE_MAX - pad) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    total = pad + len;
    if (total > ring->capacity - ring->used) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    dst = (uint8_t *)ring->backing.ptr;
    memcpy(dst + aligned_head, src, len);
    ring->head = (aligned_head + len) % ring->capacity;
    ring->used += total;
    ring->staged_ops++;
    *out_offset = (uint64_t)aligned_head;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_score_arg_ring_pressure
 *   requires:   none
 *   ensures:    returns an integer-only pressure score in [0..126] for a valid
 *               staging ring, or 127 (fail-closed) if ring is NULL, unbacked,
 *               violates invariants, or saturates at maximum pressure.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint8_t kira_metal_vk_score_arg_ring_pressure(
    const kira_metal_vk_arg_ring_t *ring,
    uint32_t descriptor_writes,
    uint32_t bda_refs) {
    uint64_t util_score;
    uint64_t desc_penalty;
    uint64_t bda_penalty;
    uint64_t total;

    if (ring == NULL || ring->capacity < KIRA_HUGEPAGE_SIZE ||
        ring->used > ring->capacity ||
        ring->head >= ring->capacity ||
        ring->tail >= ring->capacity ||
        !kira_huge_truss_buf_valid(&ring->backing, KIRA_HUGEPAGE_SIZE)) {
        return 127U;
    }

    util_score = ((uint64_t)ring->used <= UINT64_MAX / 100ULL)
                     ? (((uint64_t)ring->used * 100ULL) / (uint64_t)ring->capacity)
                     : 100ULL;
    desc_penalty = (uint64_t)(descriptor_writes / 64U);
    bda_penalty = (uint64_t)(bda_refs / 16U);

    if (desc_penalty > 127ULL || bda_penalty > 127ULL) {
        return 127U;
    }
    total = util_score + desc_penalty + bda_penalty;
    if (total >= 127ULL) {
        return 127U;
    }
    return (uint8_t)total;
}

#define KIRA_METAL_VK_POOL_MAGIC        0x4B4D5650U /* "KMVP" */
#define KIRA_METAL_VK_POOL_MAX_BINDINGS 64U
#define KIRA_METAL_VK_POOL_MAX_BARRIERS 32U
#define KIRA_METAL_VK_POOL_MAX_RECORDS  128U
#define KIRA_METAL_VK_POOL_REC_ALIGN    64U
#define KIRA_METAL_VK_POOL_MAX_GROUPS   65535U

typedef enum kira_metal_vk_pool_rec_kind {
    KIRA_METAL_VK_REC_DRAW     = 1U,
    KIRA_METAL_VK_REC_DISPATCH = 2U
} kira_metal_vk_pool_rec_kind_t;

typedef struct kira_metal_vk_pool_handle {
    uint32_t slot;
    uint32_t generation;
} kira_metal_vk_pool_handle_t;

typedef struct kira_metal_vk_pool_binding {
    uint64_t resource_id;
    uint64_t buffer_extent;
    uint64_t offset;
    uint64_t stride;
    uint64_t element_count;
    uint32_t vk_set;
    uint32_t vk_binding;
    uint32_t stage_mask;
    bool     is_mutable;
} kira_metal_vk_pool_binding_t;

typedef struct kira_metal_vk_pool_barrier {
    uint64_t resource_id;
    uint64_t src_stage_mask;
    uint64_t src_access_mask;
    uint64_t dst_stage_mask;
    uint64_t dst_access_mask;
    uint64_t offset;
    uint64_t size;
} kira_metal_vk_pool_barrier_t;

typedef struct kira_metal_vk_pool_cmd_rec {
    uint32_t kind;
    uint32_t generation;
    uint32_t arg_a;
    uint32_t arg_b;
    uint32_t arg_c;
    uint32_t binding_count;
    uint64_t payload_offset;
    uint64_t payload_bytes;
} kira_metal_vk_pool_cmd_rec_t;

typedef struct kira_metal_vk_cmd_pool_arena {
    uint32_t                     magic;
    uint32_t                     generation;
    bool                         faulted;
    kira_huge_buf_t              backing;
    size_t                       capacity;
    size_t                       used_bytes;
    uint32_t                     binding_count;
    uint32_t                     barrier_count;
    uint32_t                     record_count;
    kira_metal_vk_pool_binding_t bindings[KIRA_METAL_VK_POOL_MAX_BINDINGS];
    kira_metal_vk_pool_barrier_t barriers[KIRA_METAL_VK_POOL_MAX_BARRIERS];
} kira_metal_vk_cmd_pool_arena_t;

_Static_assert(sizeof(kira_metal_vk_cmd_pool_arena_t) < 65536U,
               "kira_metal_vk_cmd_pool_arena_t must be < 64 KiB");

/*
 * Contract: kira_metal_vk_checked_span_u64
 *   requires:   out_span != NULL, out_end != NULL.
 *   ensures:    computes span = stride * element_count and end = offset + span
 *               with overflow checks and verifies end <= buffer_extent.
 *   terminates: O(1)
 *   effects:    writes *out_span and *out_end on success; zeroes both on error.
 */
static int kira_metal_vk_checked_span_u64(uint64_t offset,
                                          uint64_t stride,
                                          uint64_t element_count,
                                          uint64_t buffer_extent,
                                          uint64_t *out_span,
                                          uint64_t *out_end) {
    uint64_t span;
    uint64_t end;

    if (out_span == NULL || out_end == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    *out_span = 0ULL;
    *out_end = 0ULL;

    if (buffer_extent == 0ULL) {
        return KIRA_METAL_ERR_BOUNDS;
    }
    if (element_count > 0ULL && stride == 0ULL) {
        return KIRA_METAL_ERR_BAD_BINDING;
    }
    if (stride > 0ULL && element_count > (UINT64_MAX / stride)) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    span = stride * element_count;
    if (offset > UINT64_MAX - span) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    end = offset + span;
    if (end > buffer_extent) {
        return KIRA_METAL_ERR_BOUNDS;
    }

    *out_span = span;
    *out_end = end;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_barrier_cmp_canonical
 *   requires:   a != NULL, b != NULL.
 *   ensures:    returns < 0 if a precedes b, 0 if equal, > 0 if a follows b in
 *               deterministic canonical order (src_stage, dst_stage, resource_id,
 *               offset, size, src_access, dst_access).
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_metal_vk_barrier_cmp_canonical(const kira_metal_vk_pool_barrier_t *a,
                                             const kira_metal_vk_pool_barrier_t *b) {
    if (a->src_stage_mask != b->src_stage_mask) {
        return (a->src_stage_mask < b->src_stage_mask) ? -1 : 1;
    }
    if (a->dst_stage_mask != b->dst_stage_mask) {
        return (a->dst_stage_mask < b->dst_stage_mask) ? -1 : 1;
    }
    if (a->resource_id != b->resource_id) {
        return (a->resource_id < b->resource_id) ? -1 : 1;
    }
    if (a->offset != b->offset) {
        return (a->offset < b->offset) ? -1 : 1;
    }
    if (a->size != b->size) {
        return (a->size < b->size) ? -1 : 1;
    }
    if (a->src_access_mask != b->src_access_mask) {
        return (a->src_access_mask < b->src_access_mask) ? -1 : 1;
    }
    if (a->dst_access_mask != b->dst_access_mask) {
        return (a->dst_access_mask < b->dst_access_mask) ? -1 : 1;
    }
    return 0;
}

/*
 * Contract: kira_metal_vk_cmd_pool_invalidate
 *   requires:   pool != NULL.
 *   ensures:    marks pool faulted, clears active descriptors/barriers/record counts,
 *               and advances generation (skipping 0) so existing handles are stale.
 *   terminates: O(1)
 *   effects:    mutates *pool.
 */
static void kira_metal_vk_cmd_pool_invalidate(kira_metal_vk_cmd_pool_arena_t *pool) {
    uint32_t next_gen;

    if (pool == NULL) {
        return;
    }
    next_gen = pool->generation + 1U;
    if (next_gen == 0U) {
        next_gen = 1U;
    }
    pool->generation = next_gen;
    pool->faulted = true;
    pool->used_bytes = 0U;
    pool->binding_count = 0U;
    pool->barrier_count = 0U;
    pool->record_count = 0U;
}

/*
 * Contract: kira_metal_vk_cmd_pool_handle_valid
 *   requires:   none
 *   ensures:    returns true iff pool is initialized, unfaulted, backed by a valid
 *               >= 2 MiB hugepage arena, and handle matches pool's active generation.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static bool kira_metal_vk_cmd_pool_handle_valid(const kira_metal_vk_cmd_pool_arena_t *pool,
                                                kira_metal_vk_pool_handle_t handle) {
    if (pool == NULL || pool->magic != KIRA_METAL_VK_POOL_MAGIC ||
        pool->faulted || pool->generation == 0U ||
        handle.slot != 0U || handle.generation != pool->generation) {
        return false;
    }
    if (pool->capacity < KIRA_HUGEPAGE_SIZE ||
        pool->used_bytes > pool->capacity ||
        pool->binding_count > KIRA_METAL_VK_POOL_MAX_BINDINGS ||
        pool->barrier_count > KIRA_METAL_VK_POOL_MAX_BARRIERS ||
        pool->record_count > KIRA_METAL_VK_POOL_MAX_RECORDS) {
        return false;
    }
    return kira_huge_truss_buf_valid(&pool->backing, KIRA_HUGEPAGE_SIZE);
}

/*
 * Contract: kira_metal_vk_cmd_pool_init
 *   requires:   pool != NULL, out_handle != NULL.
 *   ensures:    allocates >= max(min_bytes, 2 MiB) via kira_huge_alloc_tier with
 *               KIRA_HUGE_TIER_2M (no 4 MiB cap), initializes generation 1, and
 *               writes *out_handle; zeroes *pool and *out_handle on error.
 *   terminates: O(1)
 *   effects:    maps/allocates backing memory, writes *pool and *out_handle.
 */
static int kira_metal_vk_cmd_pool_init(kira_metal_vk_cmd_pool_arena_t *pool,
                                       size_t min_bytes,
                                       kira_metal_vk_pool_handle_t *out_handle) {
    size_t req;
    kira_huge_alloc_meta_t meta;

    if (pool == NULL || out_handle == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(pool, 0, sizeof(*pool));
    memset(out_handle, 0, sizeof(*out_handle));

    req = (min_bytes < KIRA_HUGEPAGE_SIZE) ? KIRA_HUGEPAGE_SIZE : min_bytes;
    req = kira_huge_align_up(req, KIRA_HUGEPAGE_SIZE);
    if (req == 0U) {
        return KIRA_METAL_ERR_OVERFLOW;
    }
    if (!kira_huge_alloc_tier_policy(req, KIRA_HUGE_TIER_2M, true,
                                     KIRA_HUGE_FORK_BEST_EFFORT, &pool->backing, &meta) ||
        !kira_huge_truss_buf_valid(&pool->backing, req) ||
        (pool->backing.mapped_len > 0U && !meta.trim_verified)) {
        kira_huge_free(&pool->backing);
        memset(pool, 0, sizeof(*pool));
        return KIRA_METAL_ERR_NOMEM;
    }

    pool->magic = KIRA_METAL_VK_POOL_MAGIC;
    pool->generation = 1U;
    pool->faulted = false;
    pool->capacity = (pool->backing.mapped_len > 0U) ? pool->backing.mapped_len : req;
    pool->used_bytes = 0U;
    pool->binding_count = 0U;
    pool->barrier_count = 0U;
    pool->record_count = 0U;
    out_handle->slot = 0U;
    out_handle->generation = pool->generation;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_cmd_pool_destroy
 *   requires:   none
 *   ensures:    releases hugepage backing memory if pool != NULL and zeroes *pool.
 *   terminates: O(1)
 *   effects:    frees backing memory and clears *pool.
 */
static void kira_metal_vk_cmd_pool_destroy(kira_metal_vk_cmd_pool_arena_t *pool) {
    if (pool == NULL) {
        return;
    }
    kira_huge_free(&pool->backing);
    memset(pool, 0, sizeof(*pool));
}

/*
 * Contract: kira_metal_vk_cmd_pool_bind
 *   requires:   pool != NULL, binding != NULL.
 *   ensures:    validates handle generation, checked 64-bit binding offset/stride/extent,
 *               duplicate (set, binding), and cross-stage mutable/read-only resource
 *               aliasing before appending binding to pool.
 *   terminates: O(pool->binding_count)
 *   effects:    appends to pool->bindings and increments pool->binding_count on success.
 */
static int kira_metal_vk_cmd_pool_bind(kira_metal_vk_cmd_pool_arena_t *pool,
                                       kira_metal_vk_pool_handle_t handle,
                                       const kira_metal_vk_pool_binding_t *binding) {
    uint64_t new_span = 0ULL;
    uint64_t new_end = 0ULL;
    uint32_t max_idx;
    int rc;

    if (pool == NULL || binding == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!kira_metal_vk_cmd_pool_handle_valid(pool, handle)) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (pool->binding_count >= KIRA_METAL_VK_POOL_MAX_BINDINGS) {
        return KIRA_METAL_ERR_TOO_MANY;
    }

    max_idx = vk_set_max_index(binding->vk_set);
    if (max_idx == 0U || binding->vk_binding >= max_idx ||
        binding->resource_id == 0ULL ||
        binding->stage_mask == 0U ||
        (binding->stage_mask & ~KIRA_METAL_SHADER_STAGE_ALL_MASK) != 0U) {
        return KIRA_METAL_ERR_BAD_BINDING;
    }

    rc = kira_metal_vk_checked_span_u64(binding->offset,
                                        binding->stride,
                                        binding->element_count,
                                        binding->buffer_extent,
                                        &new_span,
                                        &new_end);
    if (rc != KIRA_METAL_OK) {
        return rc;
    }

    for (uint32_t i = 0U; i < pool->binding_count; i++) {
        const kira_metal_vk_pool_binding_t *prev = &pool->bindings[i];
        uint64_t prev_span = 0ULL;
        uint64_t prev_end = 0ULL;

        if (prev->vk_set == binding->vk_set && prev->vk_binding == binding->vk_binding) {
            return KIRA_METAL_ERR_DUP_BINDING;
        }
        if (prev->resource_id == binding->resource_id) {
            rc = kira_metal_vk_checked_span_u64(prev->offset,
                                                prev->stride,
                                                prev->element_count,
                                                prev->buffer_extent,
                                                &prev_span,
                                                &prev_end);
            if (rc != KIRA_METAL_OK) {
                kira_metal_vk_cmd_pool_invalidate(pool);
                return rc;
            }
            if (ranges_overlap_u64(prev->offset, prev_span, binding->offset, new_span)) {
                if (prev->is_mutable || binding->is_mutable) {
                    if (prev->is_mutable != binding->is_mutable ||
                        prev->stage_mask != binding->stage_mask) {
                        return KIRA_METAL_ERR_BAD_BINDING;
                    }
                }
            }
        }
    }

    pool->bindings[pool->binding_count++] = *binding;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_cmd_pool_add_barrier
 *   requires:   pool != NULL, barrier != NULL.
 *   ensures:    validates handle generation and non-overflowing [offset, offset+size),
 *               then inserts barrier into pool->barriers preserving deterministic
 *               canonical sort order.
 *   terminates: O(pool->barrier_count)
 *   effects:    shifts and inserts into pool->barriers; increments pool->barrier_count.
 */
static int kira_metal_vk_cmd_pool_add_barrier(kira_metal_vk_cmd_pool_arena_t *pool,
                                              kira_metal_vk_pool_handle_t handle,
                                              const kira_metal_vk_pool_barrier_t *barrier) {
    uint32_t insert_at;

    if (pool == NULL || barrier == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!kira_metal_vk_cmd_pool_handle_valid(pool, handle)) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (pool->barrier_count >= KIRA_METAL_VK_POOL_MAX_BARRIERS) {
        return KIRA_METAL_ERR_TOO_MANY;
    }
    if (barrier->resource_id == 0ULL ||
        barrier->src_stage_mask == KIRA_VK_STAGE2_NONE ||
        barrier->dst_stage_mask == KIRA_VK_STAGE2_NONE ||
        barrier->size == 0ULL ||
        barrier->offset > UINT64_MAX - barrier->size) {
        return KIRA_METAL_ERR_BAD_BARRIER;
    }

    insert_at = pool->barrier_count;
    while (insert_at > 0U &&
           kira_metal_vk_barrier_cmp_canonical(&pool->barriers[insert_at - 1U], barrier) > 0) {
        pool->barriers[insert_at] = pool->barriers[insert_at - 1U];
        insert_at--;
    }
    pool->barriers[insert_at] = *barrier;
    pool->barrier_count++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_cmd_pool_append_rec
 *   requires:   pool != NULL, rec != NULL.
 *   ensures:    writes an aligned command record into the 2 MiB hugepage arena or
 *               fails closed by invalidating pool and bumping generation.
 *   terminates: O(1)
 *   effects:    writes backing memory and updates used_bytes/record_count, or faults pool.
 */
static int kira_metal_vk_cmd_pool_append_rec(kira_metal_vk_cmd_pool_arena_t *pool,
                                             const kira_metal_vk_pool_cmd_rec_t *rec) {
    size_t write_off;
    size_t rec_sz;
    uint8_t *dst;

    if (pool->record_count >= KIRA_METAL_VK_POOL_MAX_RECORDS) {
        kira_metal_vk_cmd_pool_invalidate(pool);
        return KIRA_METAL_ERR_TOO_MANY;
    }
    write_off = kira_huge_align_up(pool->used_bytes, KIRA_METAL_VK_POOL_REC_ALIGN);
    rec_sz = sizeof(*rec);
    if ((write_off == 0U && pool->used_bytes != 0U) ||
        write_off > pool->capacity ||
        rec_sz > pool->capacity - write_off) {
        kira_metal_vk_cmd_pool_invalidate(pool);
        return KIRA_METAL_ERR_BOUNDS;
    }

    dst = (uint8_t *)pool->backing.ptr;
    memcpy(dst + write_off, rec, rec_sz);
    pool->used_bytes = write_off + rec_sz;
    pool->record_count++;
    return KIRA_METAL_OK;
}

/*
 * Contract: kira_metal_vk_cmd_pool_record_dispatch
 *   requires:   pool != NULL.
 *   ensures:    validates handle and dispatch dimensions; on malformed dispatch
 *               fails closed with generation-stamped handle invalidation.
 *   terminates: O(1)
 *   effects:    appends dispatch record to hugepage backing or invalidates *pool.
 */
static int kira_metal_vk_cmd_pool_record_dispatch(kira_metal_vk_cmd_pool_arena_t *pool,
                                                  kira_metal_vk_pool_handle_t handle,
                                                  uint32_t groups_x,
                                                  uint32_t groups_y,
                                                  uint32_t groups_z) {
    kira_metal_vk_pool_cmd_rec_t rec;

    if (pool == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!kira_metal_vk_cmd_pool_handle_valid(pool, handle)) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (pool->binding_count == 0U ||
        groups_x == 0U || groups_y == 0U || groups_z == 0U ||
        groups_x > KIRA_METAL_VK_POOL_MAX_GROUPS ||
        groups_y > KIRA_METAL_VK_POOL_MAX_GROUPS ||
        groups_z > KIRA_METAL_VK_POOL_MAX_GROUPS) {
        kira_metal_vk_cmd_pool_invalidate(pool);
        return KIRA_METAL_ERR_BAD_RECORD;
    }

    memset(&rec, 0, sizeof(rec));
    rec.kind = KIRA_METAL_VK_REC_DISPATCH;
    rec.generation = pool->generation;
    rec.arg_a = groups_x;
    rec.arg_b = groups_y;
    rec.arg_c = groups_z;
    rec.binding_count = pool->binding_count;
    return kira_metal_vk_cmd_pool_append_rec(pool, &rec);
}

/*
 * Contract: kira_metal_vk_cmd_pool_record_draw
 *   requires:   pool != NULL.
 *   ensures:    validates handle and draw parameters without overflow; on malformed
 *               draw fails closed with generation-stamped handle invalidation.
 *   terminates: O(1)
 *   effects:    appends draw record to hugepage backing or invalidates *pool.
 */
static int kira_metal_vk_cmd_pool_record_draw(kira_metal_vk_cmd_pool_arena_t *pool,
                                              kira_metal_vk_pool_handle_t handle,
                                              uint32_t vertex_count,
                                              uint32_t instance_count,
                                              uint32_t first_vertex) {
    kira_metal_vk_pool_cmd_rec_t rec;

    if (pool == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    if (!kira_metal_vk_cmd_pool_handle_valid(pool, handle)) {
        return KIRA_METAL_ERR_INVALID_HANDLE;
    }
    if (pool->binding_count == 0U ||
        vertex_count == 0U || instance_count == 0U ||
        first_vertex > UINT32_MAX - vertex_count) {
        kira_metal_vk_cmd_pool_invalidate(pool);
        return KIRA_METAL_ERR_BAD_RECORD;
    }

    memset(&rec, 0, sizeof(rec));
    rec.kind = KIRA_METAL_VK_REC_DRAW;
    rec.generation = pool->generation;
    rec.arg_a = vertex_count;
    rec.arg_b = instance_count;
    rec.arg_c = first_vertex;
    rec.binding_count = pool->binding_count;
    return kira_metal_vk_cmd_pool_append_rec(pool, &rec);
}

/*
 * Contract: kira_metal_vk_runtime_selftest
 *   requires:   none
 *   ensures:    returns 0 iff MTLDevice, Buffer (>4 MiB), Texture, Library, Compute/Render PSO,
 *               AIR/SPIR-V/MSL IR validation, 0-float scoring, Encoders, and >4 MiB Ring pass.
 *   terminates: bounded
 *   effects:    allocates and frees temporary 2 MiB hugepage device/ring/buffer resources.
 */
int kira_metal_vk_runtime_selftest(void) {
    kira_metal_device_t *dev = calloc(1U, sizeof(*dev));
    kira_metal_cmd_buffer_t *cb = calloc(1U, sizeof(*cb));
    kira_metal_cmd_buffer_t *bad_cb = calloc(1U, sizeof(*bad_cb));
    kira_metal_render_encoder_t *renc = calloc(1U, sizeof(*renc));
    kira_metal_compute_encoder_t *cenc = calloc(1U, sizeof(*cenc));
    uint8_t mtlb[384];
    size_t pos;
    kira_metal_handle_t buf_h = 0U, tex_h = 0U, bad_tex_h = 0U, lib_h = 0U;
    kira_metal_handle_t cpso_h = 0U, rpso_h = 0U, rpso2_h = 0U, bad_rpso_h = 0U, q_h = 0U;
    uint8_t write_pat[16];
    uint8_t read_pat[16];
    kira_metal_binding_t c_binds[2];
    kira_metal_binding_t r_binds[2];
    kira_metal_pixel_format_t color_fmts[1] = { KIRA_METAL_PF_BGRA8_UNORM };
    kira_metal_pixel_format_t color_fmts2[1] = { KIRA_METAL_PF_RGBA16_FLOAT };
    kira_metal_dyn_render_t rp;
    kira_metal_ir_validation_report_t ir_rep;
    kira_metal_msl_report_t msl_rep;
    uint32_t pipe_cost = 0U;
    uint8_t pipe_risk = 0U;
    static const char valid_msl[] =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void compMain(device float4 *out [[buffer(0)]],\n"
        "                     texture2d<float, access::read> tex [[texture(1)]],\n"
        "                     uint gid [[thread_position_in_grid]]) {\n"
        "    threadgroup_barrier(mem_flags::mem_threadgroup);\n"
        "    float4 v = tex.read(uint2(gid, 0));\n"
        "    out[gid] = fma(v, float4(2.0), float4(1.0));\n"
        "}\n";
    static const char oob_msl[] =
        "kernel void badBuf(device int *p [[buffer(99)]]) {}\n";
    static const char ctrl_msl[] =
        "kernel void badCtrl(device int *p [[buffer(0)]]) {\x07}\n";
    /* Minimal valid SPIR-V with Capability(Shader), MemoryModel, EntryPoint, DescriptorSet(0), Binding(0) */
    const uint32_t valid_spirv[23] = {
        KIRA_METAL4_SPIRV_MAGIC, 0x00010500U, 0x0008000AU, 0x00000010U, 0x00000000U,
        (2U << 16) | 17U, 1U,                 /* OpCapability Shader */
        (3U << 16) | 14U, 0U, 1U,             /* OpMemoryModel Logical GLSL450 */
        (4U << 16) | 15U, 5U, 4U, 0x6E69616DU,/* OpEntryPoint GLCompute %4 "main" */
        (4U << 16) | 71U, 6U, 34U, 0U,        /* OpDecorate %6 DescriptorSet 0 */
        (4U << 16) | 71U, 6U, 33U, 0U,        /* OpDecorate %6 Binding 0 */
        (1U << 16) | 253U                     /* OpReturn */
    };
    const uint32_t bad_set_spirv[9] = {
        KIRA_METAL4_SPIRV_MAGIC, 0x00010500U, 0x0008000AU, 0x00000010U, 0x00000000U,
        (4U << 16) | 71U, 6U, 34U, 9U         /* DescriptorSet 9 (> 3) */
    };
    const uint8_t air_hdr[4] = { 0x42U, 0x43U, 0xC0U, 0xDEU }; /* 'BC' 0xC0 0xDE */
    int rc = KIRA_METAL_OK;

    if (dev == NULL || cb == NULL || bad_cb == NULL || renc == NULL || cenc == NULL) {
        free(dev); free(cb); free(bad_cb); free(renc); free(cenc);
        return -1;
    }

    if (kira_metal_device_init(dev, 0x1002U, 0x744CU, 2401U, "RADV NAVI31", true) != KIRA_METAL_OK ||
        dev->resource_arena.slab_caps[0] < KIRA_HUGEPAGE_SIZE ||
        dev->command_arena.slab_caps[0] < KIRA_HUGEPAGE_SIZE) {
        rc = -2;
        goto cleanup;
    }

    /* 1. > 4 MiB (6 MiB) MTLBuffer with 2 MiB HugePage host backing & bounds checks */
    if (kira_metal_device_new_buffer(dev, 6ULL * 1024ULL * 1024ULL,
                                     KIRA_METAL_STORAGE_SHARED, 0ULL, true, &buf_h) != KIRA_METAL_OK) {
        rc = -3;
        goto cleanup;
    }
    memset(write_pat, 0xA5, sizeof(write_pat));
    memset(read_pat, 0, sizeof(read_pat));
    if (kira_metal_buffer_write(dev, buf_h, (6ULL * 1024ULL * 1024ULL) - 16ULL,
                                write_pat, sizeof(write_pat)) != KIRA_METAL_OK ||
        kira_metal_buffer_read(dev, buf_h, (6ULL * 1024ULL * 1024ULL) - 16ULL,
                               read_pat, sizeof(read_pat)) != KIRA_METAL_OK ||
        memcmp(write_pat, read_pat, sizeof(write_pat)) != 0 ||
        kira_metal_buffer_write(dev, buf_h, (6ULL * 1024ULL * 1024ULL) - 8ULL,
                                write_pat, sizeof(write_pat)) != KIRA_METAL_ERR_BOUNDS) {
        rc = -4;
        goto cleanup;
    }

    /* 2. MTLTexture mapping + non-power-of-2 sample_count rejection */
    if (kira_metal_device_new_texture(dev, KIRA_METAL_TEX_2D, KIRA_METAL_PF_BGRA8_UNORM,
                                      1920U, 1080U, 1U, 1U, 1U,
                                      KIRA_METAL_TEX_USAGE_READ | KIRA_METAL_TEX_USAGE_RENDER_TARGET,
                                      0ULL, &tex_h) != KIRA_METAL_OK ||
        kira_metal_device_get_texture(dev, tex_h)->vk_format != KIRA_VK_FORMAT_B8G8R8A8_UNORM ||
        kira_metal_device_new_texture(dev, KIRA_METAL_TEX_2D, KIRA_METAL_PF_BGRA8_UNORM,
                                      64U, 64U, 1U, 1U, 3U,
                                      KIRA_METAL_TEX_USAGE_RENDER_TARGET,
                                      0ULL, &bad_tex_h) != KIRA_METAL_ERR_ARGS) {
        rc = -5;
        goto cleanup;
    }

    /* 3. Build 3-function .metallib (vertMain, fragMain, compMain) -> MTLLibrary */
    memset(mtlb, 0, sizeof(mtlb));
    pos = KIRA_METAL_MTLB_HEADER_SIZE;
    wr_u32_le(mtlb + pos, 3U); pos += 4U;
    {
        const char *names[3] = { "vertMain", "fragMain", "compMain" };
        uint8_t types[3] = {
            (uint8_t)KIRA_METAL_FN_VERTEX,
            (uint8_t)KIRA_METAL_FN_FRAGMENT,
            (uint8_t)KIRA_METAL_FN_KERNEL
        };
        for (int i = 0; i < 3; i++) {
            size_t rec_start = pos;
            uint16_t nsz = (uint16_t)(strlen(names[i]) + 1U);
            pos += 4U;
            wr_u32_le(mtlb + pos, 0x454D414EU); pos += 4U;
            wr_u16_le(mtlb + pos, nsz); pos += 2U;
            memcpy(mtlb + pos, names[i], nsz); pos += nsz;
            wr_u32_le(mtlb + pos, 0x45505954U); pos += 4U;
            wr_u16_le(mtlb + pos, 1U); pos += 2U;
            mtlb[pos++] = types[i];
            wr_u32_le(mtlb + pos, 0x54444E45U); pos += 4U;
            wr_u32_le(mtlb + rec_start, (uint32_t)(pos - rec_start));
        }
    }
    wr_u32_le(mtlb + 0x00U, KIRA_METAL_MTLB_MAGIC);
    wr_u16_le(mtlb + 0x04U, 2U);
    wr_u16_le(mtlb + 0x06U, 4U);
    wr_u64_le(mtlb + 0x10U, (uint64_t)pos);
    wr_u64_le(mtlb + 0x18U, (uint64_t)KIRA_METAL_MTLB_HEADER_SIZE);
    wr_u64_le(mtlb + 0x20U, (uint64_t)(pos - KIRA_METAL_MTLB_HEADER_SIZE));

    if (kira_metal_device_new_library_with_data(dev, mtlb, pos, &lib_h) != KIRA_METAL_OK) {
        rc = -6;
        goto cleanup;
    }

    /* 4. AIR/SPIR-V/MSL IR descriptor validation, 0-float scoring & PSO creation */
    c_binds[0] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_COMPUTE, 1U, true };
    c_binds[1] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 1U, KIRA_SHADER_STAGE_COMPUTE, 1U, false };
    if (kira_metal_device_new_compute_pipeline(dev, lib_h, "compMain",
                                               c_binds, 2U, valid_spirv, 23U,
                                               64U, 8U, 8U, 1U, &cpso_h) != KIRA_METAL_OK) {
        rc = -7;
        goto cleanup;
    }
    if (kira_metal_ir_validate_air_and_spirv(air_hdr, sizeof(air_hdr),
                                             valid_spirv, 23U,
                                             &lookup_compute_pso(dev, cpso_h)->layout,
                                             &ir_rep) != KIRA_METAL_OK ||
        !ir_rep.air_header_valid || !ir_rep.spirv_header_valid ||
        ir_rep.validated_bindings != 1U) {
        rc = -8;
        goto cleanup;
    }
    if (kira_metal_ir_validate_air_and_spirv(NULL, 0U, bad_set_spirv, 9U, NULL, &ir_rep) != KIRA_METAL_ERR_BAD_BINDING) {
        rc = -9;
        goto cleanup;
    }
    if (kira_metal_msl_validate_and_score(valid_msl, sizeof(valid_msl) - 1U, &msl_rep) != KIRA_METAL_OK ||
        !msl_rep.valid || !msl_rep.has_kernel_entry ||
        (msl_rep.buffer_binding_mask & 1U) == 0U ||
        (msl_rep.texture_binding_mask[0] & 2U) == 0U ||
        msl_rep.barrier_count != 1U || msl_rep.int8_risk_score > 127U ||
        kira_metal_msl_validate_and_score(oob_msl, sizeof(oob_msl) - 1U, &msl_rep) != KIRA_METAL_ERR_BAD_BINDING ||
        kira_metal_msl_validate_and_score(ctrl_msl, sizeof(ctrl_msl) - 1U, &msl_rep) != KIRA_METAL_ERR_BAD_IR) {
        rc = -16;
        goto cleanup;
    }
    if (kira_metal_vk_score_pipeline_cost(&lookup_compute_pso(dev, cpso_h)->layout,
                                          64U, 32U, &pipe_cost, &pipe_risk) != KIRA_METAL_OK ||
        pipe_cost == 0U || pipe_risk > 127U) {
        rc = -17;
        goto cleanup;
    }

    r_binds[0] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_VERTEX, 1U, false };
    r_binds[1] = (kira_metal_binding_t){ KIRA_METAL_RES_TEXTURE, 0U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    if (kira_metal_device_new_render_pipeline(dev, lib_h, "vertMain", "fragMain",
                                              r_binds, 2U, 1U, color_fmts,
                                              KIRA_METAL_PF_DEPTH32_FLOAT, 1U, &rpso_h) != KIRA_METAL_OK ||
        kira_metal_device_new_render_pipeline(dev, lib_h, "vertMain", "fragMain",
                                              r_binds, 2U, 1U, color_fmts2,
                                              KIRA_METAL_PF_DEPTH32_FLOAT, 1U, &rpso2_h) != KIRA_METAL_OK ||
        lookup_render_pso(dev, rpso_h)->cache_key.l1_fnv1a ==
            lookup_render_pso(dev, rpso2_h)->cache_key.l1_fnv1a ||
        kira_metal_device_new_render_pipeline(dev, lib_h, "vertMain", "fragMain",
                                              r_binds, 2U, 1U, color_fmts,
                                              KIRA_METAL_PF_DEPTH32_FLOAT, 3U, &bad_rpso_h) != KIRA_METAL_ERR_BAD_LAYOUT) {
        rc = -10;
        goto cleanup;
    }

    /* 5. MTLCommandQueue + > 4 MiB (6 MiB) 2 MiB HugePage MTLCommandBuffer + Render & Compute Encoders */
    if (kira_metal_device_new_command_queue(dev, "main_q", &q_h) != KIRA_METAL_OK ||
        kira_metal_cmd_buffer_create(dev, q_h, 6U * 1024U * 1024U, cb) != KIRA_METAL_OK ||
        cb->ring.backing.mapped_len < 6U * 1024U * 1024U) {
        rc = -11;
        goto cleanup;
    }

    memset(&rp, 0, sizeof(rp));
    rp.color_count = 1U;
    rp.color_load_ops[0] = KIRA_METAL_LOAD_CLEAR;
    rp.color_store_ops[0] = KIRA_METAL_STORE_STORE;
    rp.render_width = 1920U;
    rp.render_height = 1080U;

    if (kira_metal_render_encoder_begin(cb, &rp, renc) != KIRA_METAL_OK ||
        kira_metal_render_encoder_set_pipeline(renc, dev, rpso_h) != KIRA_METAL_OK ||
        kira_metal_render_encoder_set_vertex_buffer(renc, dev, buf_h, 2ULL, 0U) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_render_encoder_set_vertex_buffer(renc, dev, buf_h, UINT64_MAX, 0U) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_render_encoder_set_vertex_buffer(renc, dev, buf_h, 0ULL, KIRA_METAL_MAX_BUFFERS) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_render_encoder_set_vertex_buffer(renc, dev, buf_h, 0ULL, 0U) != KIRA_METAL_OK ||
        kira_metal_render_encoder_set_fragment_texture(renc, dev, tex_h, KIRA_METAL_MAX_TEXTURES) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_render_encoder_set_fragment_texture(renc, dev, tex_h, 0U) != KIRA_METAL_OK ||
        kira_metal_render_encoder_draw_primitives(renc, 0U, 3U, 1U) != KIRA_METAL_OK ||
        kira_metal_render_encoder_end(renc) != KIRA_METAL_OK) {
        rc = -12;
        goto cleanup;
    }

    if (kira_metal_compute_encoder_begin(cb, cenc) != KIRA_METAL_OK ||
        kira_metal_compute_encoder_set_pipeline(cenc, dev, cpso_h) != KIRA_METAL_OK ||
        kira_metal_compute_encoder_set_buffer(cenc, dev, buf_h, 1ULL, 0U) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_compute_encoder_set_buffer(cenc, dev, buf_h, UINT64_MAX, 0U) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_compute_encoder_set_buffer(cenc, dev, buf_h, 0ULL, KIRA_METAL_MAX_BUFFERS) != KIRA_METAL_ERR_BOUNDS ||
        kira_metal_compute_encoder_set_buffer(cenc, dev, buf_h, 0ULL, 0U) != KIRA_METAL_OK ||
        kira_metal_compute_encoder_dispatch(cenc, dev, 16U, 1U, 1U, 8U, 8U, 1U) != KIRA_METAL_OK ||
        kira_metal_compute_encoder_end(cenc) != KIRA_METAL_OK) {
        rc = -13;
        goto cleanup;
    }

    /* Fail-closed rejection when ring head/count/tail invariant is violated */
    {
        size_t saved_tail = cb->ring.tail;
        cb->ring.tail = (saved_tail + 1U) % cb->ring.capacity;
        if (kira_metal_cmd_queue_submit(dev, cb) != KIRA_METAL_ERR_BOUNDS) {
            cb->ring.tail = saved_tail;
            rc = -18;
            goto cleanup;
        }
        cb->ring.tail = saved_tail;
    }

    if (kira_metal_cmd_queue_submit(dev, bad_cb) != KIRA_METAL_ERR_INVALID_HANDLE ||
        kira_metal_cmd_queue_submit(dev, cb) != KIRA_METAL_OK ||
        cb->state != KIRA_METAL_CMDBUF_COMPLETED ||
        cb->ring.count != 0U || cb->ring.total_pushed != 11ULL) {
        rc = -14;
        goto cleanup;
    }

    /* 6. Stale handle & bounds-check rejection */
    if (kira_metal_device_destroy_buffer(dev, buf_h) != KIRA_METAL_OK ||
        kira_metal_device_get_buffer(dev, buf_h) != NULL) {
        rc = -15;
        goto cleanup;
    }

    /* 7. 2 MiB MADV_HUGEPAGE arg-buffer staging ring (>4 MiB), BDA checks, 0-float pressure */
    {
        kira_metal_vk_arg_ring_t arg_ring;
        uint64_t staged_off = 0U;
        uint8_t payload[32];
        uint8_t score;

        memset(payload, 0x5AU, sizeof(payload));
        if (!kira_metal_vk_bda_range_safe(0x0000100000000000ULL, 4096ULL, 64ULL, 32ULL, 16ULL) ||
            kira_metal_vk_bda_range_safe(0x0000100000000000ULL, 4096ULL, 66ULL, 32ULL, 16ULL) ||
            kira_metal_vk_bda_range_safe(UINT64_MAX - 8ULL, 16ULL, 0ULL, 8ULL, 8ULL) ||
            kira_metal_vk_bda_range_safe(0x1000ULL, 64ULL, 0ULL, 16ULL, 3ULL)) {
            rc = -19;
            goto cleanup;
        }
        if (kira_metal_vk_score_arg_ring_pressure(NULL, 0U, 0U) != 127U ||
            kira_metal_vk_arg_ring_init(&arg_ring, 6U * 1024U * 1024U) != KIRA_METAL_OK ||
            arg_ring.capacity < 6U * 1024U * 1024U ||
            kira_metal_vk_arg_ring_stage(&arg_ring, payload, sizeof(payload), 16U, &staged_off) != KIRA_METAL_OK ||
            staged_off != 0U ||
            memcmp((const uint8_t *)arg_ring.backing.ptr + staged_off, payload, sizeof(payload)) != 0 ||
            kira_metal_vk_arg_ring_stage(&arg_ring, payload, sizeof(payload), 3U, &staged_off) != KIRA_METAL_ERR_ARGS) {
            kira_metal_vk_arg_ring_destroy(&arg_ring);
            rc = -20;
            goto cleanup;
        }
        score = kira_metal_vk_score_arg_ring_pressure(&arg_ring, 128U, 32U);
        if (score > 126U) {
            kira_metal_vk_arg_ring_destroy(&arg_ring);
            rc = -21;
            goto cleanup;
        }
        /* Corrupt ring invariant and verify fail-closed 127 score */
        arg_ring.used = arg_ring.capacity + 1U;
        if (kira_metal_vk_score_arg_ring_pressure(&arg_ring, 0U, 0U) != 127U) {
            kira_metal_vk_arg_ring_destroy(&arg_ring);
            rc = -22;
            goto cleanup;
        }
        kira_metal_vk_arg_ring_destroy(&arg_ring);
    }

    /* 8. Hardened 2 MiB HugePage descriptor/command-pool arena (>4 MiB):
     *    checked 64-bit binding validation, cross-stage aliasing guard,
     *    canonical barrier order, and fail-closed generation invalidation. */
    {
        kira_metal_vk_cmd_pool_arena_t *pool = calloc(1U, sizeof(*pool));
        kira_metal_vk_pool_handle_t ph;
        kira_metal_vk_pool_binding_t b_ro;
        kira_metal_vk_pool_binding_t b_rw;
        kira_metal_vk_pool_binding_t b_bad;
        kira_metal_vk_pool_barrier_t bar_late;
        kira_metal_vk_pool_barrier_t bar_early;

        if (pool == NULL) {
            rc = -23;
            goto cleanup;
        }
        if (kira_metal_vk_cmd_pool_init(pool, 6U * 1024U * 1024U, &ph) != KIRA_METAL_OK ||
            pool->capacity < 6U * 1024U * 1024U ||
            !kira_metal_vk_cmd_pool_handle_valid(pool, ph)) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -24;
            goto cleanup;
        }

        b_ro = (kira_metal_vk_pool_binding_t){
            .resource_id   = 101ULL,
            .buffer_extent = 4096ULL,
            .offset        = 0ULL,
            .stride        = 16ULL,
            .element_count = 64ULL,
            .vk_set        = KIRA_METAL_VK_SET_BUFFERS,
            .vk_binding    = 0U,
            .stage_mask    = KIRA_SHADER_STAGE_VERTEX,
            .is_mutable    = false
        };
        b_rw = (kira_metal_vk_pool_binding_t){
            .resource_id   = 102ULL,
            .buffer_extent = 8192ULL,
            .offset        = 256ULL,
            .stride        = 32ULL,
            .element_count = 128ULL,
            .vk_set        = KIRA_METAL_VK_SET_BUFFERS,
            .vk_binding    = 1U,
            .stage_mask    = KIRA_SHADER_STAGE_COMPUTE,
            .is_mutable    = true
        };
        if (kira_metal_vk_cmd_pool_bind(pool, ph, &b_ro) != KIRA_METAL_OK ||
            kira_metal_vk_cmd_pool_bind(pool, ph, &b_rw) != KIRA_METAL_OK) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -25;
            goto cleanup;
        }

        /* Overflow (stride * element_count), OOB (end > extent), and cross-stage mutable alias */
        b_bad = b_ro;
        b_bad.vk_binding = 2U;
        b_bad.resource_id = 200ULL;
        b_bad.stride = UINT64_MAX / 2ULL;
        b_bad.element_count = 4ULL;
        if (kira_metal_vk_cmd_pool_bind(pool, ph, &b_bad) != KIRA_METAL_ERR_OVERFLOW) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -26;
            goto cleanup;
        }
        b_bad.stride = 64ULL;
        b_bad.offset = 4064ULL;
        b_bad.element_count = 1ULL;
        if (kira_metal_vk_cmd_pool_bind(pool, ph, &b_bad) != KIRA_METAL_ERR_BOUNDS) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -27;
            goto cleanup;
        }
        b_bad = b_ro;
        b_bad.vk_binding = 3U;
        b_bad.stage_mask = KIRA_SHADER_STAGE_COMPUTE;
        b_bad.is_mutable = true;
        if (kira_metal_vk_cmd_pool_bind(pool, ph, &b_bad) != KIRA_METAL_ERR_BAD_BINDING) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -28;
            goto cleanup;
        }

        /* Canonical barrier ordering (insert later stage before earlier stage) */
        bar_late = (kira_metal_vk_pool_barrier_t){
            .resource_id     = 102ULL,
            .src_stage_mask  = KIRA_VK_STAGE2_COMPUTE_SHADER,
            .src_access_mask = KIRA_VK_ACCESS2_SHADER_WRITE,
            .dst_stage_mask  = KIRA_VK_STAGE2_FRAGMENT_SHADER,
            .dst_access_mask = KIRA_VK_ACCESS2_SHADER_READ,
            .offset          = 0ULL,
            .size            = 4096ULL
        };
        bar_early = (kira_metal_vk_pool_barrier_t){
            .resource_id     = 101ULL,
            .src_stage_mask  = KIRA_VK_STAGE2_VERTEX_SHADER,
            .src_access_mask = KIRA_VK_ACCESS2_SHADER_READ,
            .dst_stage_mask  = KIRA_VK_STAGE2_COMPUTE_SHADER,
            .dst_access_mask = KIRA_VK_ACCESS2_SHADER_WRITE,
            .offset          = 0ULL,
            .size            = 1024ULL
        };
        if (kira_metal_vk_cmd_pool_add_barrier(pool, ph, &bar_late) != KIRA_METAL_OK ||
            kira_metal_vk_cmd_pool_add_barrier(pool, ph, &bar_early) != KIRA_METAL_OK ||
            pool->barrier_count != 2U ||
            pool->barriers[0].resource_id != 101ULL ||
            pool->barriers[1].resource_id != 102ULL ||
            kira_metal_vk_barrier_cmp_canonical(&pool->barriers[0], &pool->barriers[1]) >= 0) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -29;
            goto cleanup;
        }

        /* Valid dispatch + draw records */
        if (kira_metal_vk_cmd_pool_record_dispatch(pool, ph, 8U, 4U, 1U) != KIRA_METAL_OK ||
            kira_metal_vk_cmd_pool_record_draw(pool, ph, 36U, 2U, 0U) != KIRA_METAL_OK ||
            pool->record_count != 2U) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -30;
            goto cleanup;
        }

        /* Malformed dispatch fails closed and invalidates generation-stamped handle */
        if (kira_metal_vk_cmd_pool_record_dispatch(pool, ph, 0U, 1U, 1U) != KIRA_METAL_ERR_BAD_RECORD ||
            !pool->faulted ||
            pool->generation == ph.generation ||
            kira_metal_vk_cmd_pool_handle_valid(pool, ph) ||
            kira_metal_vk_cmd_pool_bind(pool, ph, &b_ro) != KIRA_METAL_ERR_INVALID_HANDLE ||
            kira_metal_vk_cmd_pool_record_draw(pool, ph, 3U, 1U, 0U) != KIRA_METAL_ERR_INVALID_HANDLE) {
            kira_metal_vk_cmd_pool_destroy(pool);
            free(pool);
            rc = -31;
            goto cleanup;
        }
        kira_metal_vk_cmd_pool_destroy(pool);
        free(pool);
    }

cleanup:
    kira_metal_cmd_buffer_destroy(cb);
    kira_metal_device_destroy(dev);
    free(dev);
    free(cb);
    free(bad_cb);
    free(renc);
    free(cenc);
    return rc;
}
