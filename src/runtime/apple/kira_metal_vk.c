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

static uint16_t rd_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd_u64_le(const uint8_t *p) {
    return (uint64_t)rd_u32_le(p) | ((uint64_t)rd_u32_le(p + 4U) << 32);
}

static void wr_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_u64_le(uint8_t *p, uint64_t v) {
    wr_u32_le(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32_le(p + 4U, (uint32_t)(v >> 32));
}

static bool range_ok(uint64_t off, uint64_t sz, uint64_t limit) {
    return off <= limit && sz <= (limit - off);
}

static bool section_range_ok(uint64_t off, uint64_t sz, uint64_t limit) {
    if (!range_ok(off, sz, limit)) {
        return false;
    }
    if (sz > 0U && off < (uint64_t)KIRA_METAL_MTLB_HEADER_SIZE) {
        return false;
    }
    return true;
}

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

static uint32_t vk_set_max_index(uint32_t vk_set) {
    switch (vk_set) {
        case KIRA_METAL_VK_SET_BUFFERS:     return KIRA_METAL_MAX_BUFFERS;
        case KIRA_METAL_VK_SET_TEXTURES:    return KIRA_METAL_MAX_TEXTURES;
        case KIRA_METAL_VK_SET_SAMPLERS:    return KIRA_METAL_MAX_SAMPLERS;
        case KIRA_METAL_VK_SET_ARG_BUFFERS: return KIRA_METAL_MAX_ARG_BUFFERS;
        default:                            return 0U;
    }
}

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

static bool ranges_overlap_u32(uint32_t a_start, uint32_t a_len,
                               uint32_t b_start, uint32_t b_len) {
    uint64_t a_end = (uint64_t)a_start + (uint64_t)a_len;
    uint64_t b_end = (uint64_t)b_start + (uint64_t)b_len;
    return (uint64_t)a_start < b_end && (uint64_t)b_start < a_end;
}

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

static char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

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

static uint64_t fnv1a_update(uint64_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0U; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t rotl64(uint64_t x, unsigned r) {
    r &= 63U;
    return (r == 0U) ? x : ((x << r) | (x >> (64U - r)));
}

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

int kira_metal_residency_init(kira_metal_residency_set_t *set) {
    if (set == NULL) {
        return KIRA_METAL_ERR_ARGS;
    }
    memset(set, 0, sizeof(*set));
    return KIRA_METAL_OK;
}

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

static bool layout_in_range(kira_vksync_layout_t layout) {
    return (unsigned)layout <= (unsigned)KIRA_VKSYNC_LAYOUT_PRESENT_SRC;
}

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

    /* Module E: 2 MiB MADV_HUGEPAGE arena & unbounded translation tables */
    if (kira_metal_vk_trans_table_selftest() != KIRA_METAL_OK) {
        rc = -31;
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
#define KIRA_M4_CHUNK_WORDS   256U

static uint32_t m4_crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (unsigned bit = 0U; bit < 8U; bit++) {
            uint32_t mask = 0U - (crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

static uint32_t m4_crc32_spirv_words(const uint32_t *spirv, size_t word_count) {
    uint32_t crc = 0xFFFFFFFFU;
    uint8_t le[4];
    for (size_t i = 0U; i < word_count; i++) {
        wr_u32_le(le, spirv[i]);
        crc = m4_crc32_update(crc, le, sizeof(le));
    }
    return ~crc;
}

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

static bool m4_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0U; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

static bool m4_cache_dir_valid(const char *cache_dir) {
    size_t len;
    if (cache_dir == NULL || cache_dir[0] == '\0') {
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
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
    }
    return true;
}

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
    if ((size_t)entry.spirv_words > max_words) {
        (void)close(fd);
        return KIRA_METAL_ERR_OVERFLOW;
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

static bool bda_ranges_overlap_u64(uint64_t a_start, uint64_t a_len,
                                   uint64_t b_start, uint64_t b_len) {
    return ranges_overlap_u64(a_start, a_len, b_start, b_len);
}

static bool bda_contains_u64(uint64_t base, uint64_t size,
                             uint64_t addr, uint64_t access_size) {
    if (addr < base || (addr - base) > size) {
        return false;
    }
    return access_size <= size - (addr - base);
}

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

    if (!kira_huge_alloc(req_bytes, true, &arena->slabs[0])) {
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
    cur_used = arena->slab_used[top];
    if (cur_used <= SIZE_MAX - (eff_align - 1U)) {
        aligned_off = kira_huge_align_up(cur_used, eff_align);
        if (aligned_off <= arena->slab_caps[top] &&
            bytes <= arena->slab_caps[top] - aligned_off) {
            uint8_t *base = (uint8_t *)arena->slabs[top].ptr;
            *out_ptr = (void *)(base + aligned_off);
            arena->slab_used[top] = aligned_off + bytes;
            arena->total_used += (aligned_off - cur_used) + bytes;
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

    if (!kira_huge_alloc(next_cap, true, &arena->slabs[arena->slab_count])) {
        return KIRA_METAL_ERR_NOMEM;
    }

    new_cap = (arena->slabs[arena->slab_count].mapped_len > 0U)
              ? arena->slabs[arena->slab_count].mapped_len
              : next_cap;
    arena->slab_caps[arena->slab_count] = new_cap;
    arena->slab_used[arena->slab_count] = bytes;
    arena->slab_count++;
    if (arena->total_allocated <= SIZE_MAX - new_cap) {
        arena->total_allocated += new_cap;
    }
    if (arena->total_used <= SIZE_MAX - bytes) {
        arena->total_used += bytes;
    }

    *out_ptr = arena->slabs[arena->slab_count - 1U].ptr;
    return KIRA_METAL_OK;
}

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

void kira_metal_vk_trans_table_destroy(kira_metal_vk_trans_table_t *tbl) {
    if (tbl == NULL) {
        return;
    }
    kira_metal_vk_arena_destroy(&tbl->arena);
    memset(tbl, 0, sizeof(*tbl));
}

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
    if (new_cap > (size_t)UINT32_MAX) {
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
    if (new_cap > (size_t)UINT32_MAX) {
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
    if (!kira_huge_alloc(65536U, true, &mtlb_buf)) {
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
