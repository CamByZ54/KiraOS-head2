#include "kira_wayland_dmabuf.h"

#include <string.h>

_Static_assert(sizeof(kira_wldma_format_entry_t) == KIRA_WLDMA_WIRE_ENTRY_SIZE,
               "kira_wldma_format_entry_t must be 16 bytes for zwp_linux_dmabuf_feedback_v1");

typedef struct {
    uint32_t bytes_per_sample;
    uint32_t hsub;
    uint32_t vsub;
} kira_wldma_plane_layout_t;

typedef struct {
    size_t plane_count;
    kira_wldma_plane_layout_t planes[KIRA_WLDMA_MAX_PLANES];
} kira_wldma_format_layout_t;

static bool kira_wldma_get_format_layout(uint32_t fourcc, kira_wldma_format_layout_t *out) {
    if (out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    switch (fourcc) {
        case KIRA_WLDMA_FORMAT_XRGB8888:
        case KIRA_WLDMA_FORMAT_ARGB8888:
        case KIRA_WLDMA_FORMAT_XBGR8888:
        case KIRA_WLDMA_FORMAT_ABGR8888:
        case KIRA_WLDMA_FORMAT_XRGB2101010:
        case KIRA_WLDMA_FORMAT_ARGB2101010:
        case KIRA_WLDMA_FORMAT_ABGR2101010:
            out->plane_count = 1U;
            out->planes[0] = (kira_wldma_plane_layout_t){ 4U, 1U, 1U };
            return true;

        case KIRA_WLDMA_FORMAT_RGB565:
            out->plane_count = 1U;
            out->planes[0] = (kira_wldma_plane_layout_t){ 2U, 1U, 1U };
            return true;

        case KIRA_WLDMA_FORMAT_NV12:
            /* Plane 0: 8-bit Y; Plane 1: interleaved 8-bit U/V (2 bytes per 2x2 chroma sample) */
            out->plane_count = 2U;
            out->planes[0] = (kira_wldma_plane_layout_t){ 1U, 1U, 1U };
            out->planes[1] = (kira_wldma_plane_layout_t){ 2U, 2U, 2U };
            return true;

        case KIRA_WLDMA_FORMAT_P010:
            /* Plane 0: 16-bit Y; Plane 1: interleaved 16-bit U/V (4 bytes per 2x2 chroma sample) */
            out->plane_count = 2U;
            out->planes[0] = (kira_wldma_plane_layout_t){ 2U, 1U, 1U };
            out->planes[1] = (kira_wldma_plane_layout_t){ 4U, 2U, 2U };
            return true;

        case KIRA_WLDMA_FORMAT_YUV420:
            /* Plane 0: 8-bit Y; Plane 1: 8-bit U (2x2); Plane 2: 8-bit V (2x2) */
            out->plane_count = 3U;
            out->planes[0] = (kira_wldma_plane_layout_t){ 1U, 1U, 1U };
            out->planes[1] = (kira_wldma_plane_layout_t){ 1U, 2U, 2U };
            out->planes[2] = (kira_wldma_plane_layout_t){ 1U, 2U, 2U };
            return true;

        default:
            return false;
    }
}

static uint32_t kira_wldma_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t kira_wldma_read_le64(const uint8_t *p) {
    return ((uint64_t)kira_wldma_read_le32(p)) |
           ((uint64_t)kira_wldma_read_le32(p + 4) << 32);
}

static void kira_wldma_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void kira_wldma_write_le64(uint8_t *p, uint64_t v) {
    kira_wldma_write_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    kira_wldma_write_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

/* Linux glibc/uapi dev_t encoding (pure C11 without sys/sysmacros.h) */
dev_t kira_wldma_dev_make(uint32_t major, uint32_t minor) {
    uint64_t dev = 0ULL;
    dev |= ((uint64_t)(major & 0x00000FFFU) << 8);
    dev |= ((uint64_t)(major & 0xFFFFF000U) << 32);
    dev |= ((uint64_t)(minor & 0x000000FFU));
    dev |= ((uint64_t)(minor & 0xFFFFFF00U) << 12);
    return (dev_t)dev;
}

uint32_t kira_wldma_dev_major(dev_t dev) {
    uint64_t v = (uint64_t)dev;
    uint32_t major = 0U;
    major |= (uint32_t)((v >> 8) & 0x00000FFFULL);
    major |= (uint32_t)((v >> 32) & 0xFFFFF000ULL);
    return major;
}

uint32_t kira_wldma_dev_minor(dev_t dev) {
    uint64_t v = (uint64_t)dev;
    uint32_t minor = 0U;
    minor |= (uint32_t)(v & 0x000000FFULL);
    minor |= (uint32_t)((v >> 12) & 0xFFFFFF00ULL);
    return minor;
}

uint8_t kira_wldma_mod_vendor(uint64_t modifier) {
    return (uint8_t)((modifier >> 56) & 0xFFULL);
}

kira_wldma_mod_class_t kira_wldma_mod_class(uint64_t modifier) {
    if (modifier == KIRA_WLDMA_MOD_INVALID) {
        return KIRA_WLDMA_MOD_CLASS_INVALID;
    }
    if (modifier == KIRA_WLDMA_MOD_LINEAR) {
        return KIRA_WLDMA_MOD_CLASS_LINEAR;
    }

    uint8_t vendor = kira_wldma_mod_vendor(modifier);
    uint64_t payload = modifier & 0x00FFFFFFFFFFFFFFULL;

    switch (vendor) {
        case KIRA_WLDMA_MOD_VENDOR_NONE:
            return KIRA_WLDMA_MOD_CLASS_INVALID;

        case KIRA_WLDMA_MOD_VENDOR_INTEL:
            /* Intel CCS / MC-CCS / RC-CCS compressed modifier IDs */
            if (payload == 4ULL || payload == 5ULL || payload == 6ULL ||
                payload == 7ULL || payload == 8ULL || payload == 10ULL ||
                payload == 11ULL || payload == 12ULL) {
                return KIRA_WLDMA_MOD_CLASS_COMPRESSED;
            }
            return KIRA_WLDMA_MOD_CLASS_TILED;

        case KIRA_WLDMA_MOD_VENDOR_AMD:
            if ((payload & KIRA_WLDMA_AMD_DCC_BIT) != 0ULL) {
                return KIRA_WLDMA_MOD_CLASS_COMPRESSED;
            }
            return KIRA_WLDMA_MOD_CLASS_TILED;

        case KIRA_WLDMA_MOD_VENDOR_ARM:
            /* ARM AFBC / AFRC modifiers are compressed layouts */
            return KIRA_WLDMA_MOD_CLASS_COMPRESSED;

        default:
            /* NVIDIA block-linear, Qualcomm UBWC/tiled, and other vendor layouts */
            return KIRA_WLDMA_MOD_CLASS_TILED;
    }
}

kira_wldma_status_t kira_wldma_fourcc_to_str(
    uint32_t fourcc,
    char out[KIRA_WLDMA_FOURCC_STR_SIZE]) {
    if (out == NULL || fourcc == 0U) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    out[0] = (char)(fourcc & 0xFFU);
    out[1] = (char)((fourcc >> 8) & 0xFFU);
    out[2] = (char)((fourcc >> 16) & 0xFFU);
    out[3] = (char)((fourcc >> 24) & 0xFFU);
    out[4] = '\0';
    return KIRA_WLDMA_OK;
}

const char *kira_wldma_mod_class_name(kira_wldma_mod_class_t mod_class) {
    switch (mod_class) {
        case KIRA_WLDMA_MOD_CLASS_LINEAR:     return "LINEAR";
        case KIRA_WLDMA_MOD_CLASS_TILED:      return "TILED";
        case KIRA_WLDMA_MOD_CLASS_COMPRESSED: return "COMPRESSED";
        case KIRA_WLDMA_MOD_CLASS_INVALID:
        default:                              return "INVALID";
    }
}

const char *kira_wldma_tranche_kind_name(kira_wldma_tranche_kind_t kind) {
    switch (kind) {
        case KIRA_WLDMA_TRANCHE_SCANOUT: return "SCANOUT";
        case KIRA_WLDMA_TRANCHE_RENDER:  return "RENDER";
        default:                         return "UNKNOWN";
    }
}

kira_wldma_status_t kira_wldma_table_init(kira_wldma_table_t *table, dev_t main_device) {
    if (table == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    memset(table, 0, sizeof(*table));
    table->main_device = main_device;
    table->generation = 1U;
    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_table_find_entry(
    const kira_wldma_table_t *table,
    uint32_t fourcc,
    uint64_t modifier,
    uint16_t *out_index) {
    if (table == NULL || fourcc == 0U) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < table->entry_count; ++i) {
        if (table->entries[i].fourcc == fourcc &&
            table->entries[i].modifier == modifier) {
            if (out_index != NULL) {
                *out_index = (uint16_t)i;
            }
            return KIRA_WLDMA_OK;
        }
    }
    return KIRA_WLDMA_ERR_NO_MATCH;
}

kira_wldma_status_t kira_wldma_table_add_entry(
    kira_wldma_table_t *table,
    uint32_t fourcc,
    uint64_t modifier,
    uint16_t *out_index) {
    if (table == NULL || fourcc == 0U ||
        kira_wldma_mod_class(modifier) == KIRA_WLDMA_MOD_CLASS_INVALID) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    uint16_t existing = 0U;
    if (kira_wldma_table_find_entry(table, fourcc, modifier, &existing) == KIRA_WLDMA_OK) {
        if (out_index != NULL) {
            *out_index = existing;
        }
        return KIRA_WLDMA_OK;
    }

    if (table->entry_count >= KIRA_WLDMA_MAX_ENTRIES) {
        return KIRA_WLDMA_ERR_FULL;
    }

    uint16_t idx = (uint16_t)table->entry_count;
    table->entries[idx].fourcc = fourcc;
    table->entries[idx].padding = 0U;
    table->entries[idx].modifier = modifier;
    table->entry_count++;
    table->generation++;

    if (out_index != NULL) {
        *out_index = idx;
    }
    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_table_add_tranche(
    kira_wldma_table_t *table,
    kira_wldma_tranche_kind_t kind,
    dev_t target_device,
    uint32_t flags,
    size_t *out_tranche_idx) {
    if (table == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (kind != KIRA_WLDMA_TRANCHE_RENDER && kind != KIRA_WLDMA_TRANCHE_SCANOUT) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (table->tranche_count >= KIRA_WLDMA_MAX_TRANCHES) {
        return KIRA_WLDMA_ERR_FULL;
    }

    size_t idx = table->tranche_count;
    kira_wldma_tranche_t *tranche = &table->tranches[idx];
    memset(tranche, 0, sizeof(*tranche));
    tranche->kind = kind;
    tranche->target_device = (target_device != (dev_t)0) ? target_device : table->main_device;
    tranche->flags = flags;
    if (kind == KIRA_WLDMA_TRANCHE_SCANOUT) {
        tranche->flags |= KIRA_WLDMA_TRANCHE_FLAG_SCANOUT;
    } else {
        tranche->flags &= ~KIRA_WLDMA_TRANCHE_FLAG_SCANOUT;
    }

    table->tranche_count++;
    table->generation++;

    if (out_tranche_idx != NULL) {
        *out_tranche_idx = idx;
    }
    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_tranche_add_index(
    kira_wldma_table_t *table,
    size_t tranche_idx,
    uint16_t entry_index) {
    if (table == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (tranche_idx >= table->tranche_count || entry_index >= table->entry_count) {
        return KIRA_WLDMA_ERR_OUT_OF_RANGE;
    }

    kira_wldma_tranche_t *tranche = &table->tranches[tranche_idx];
    for (size_t i = 0; i < tranche->index_count; ++i) {
        if (tranche->indices[i] == entry_index) {
            return KIRA_WLDMA_OK;
        }
    }

    if (tranche->index_count >= KIRA_WLDMA_MAX_TRANCHE_INDICES) {
        return KIRA_WLDMA_ERR_FULL;
    }

    tranche->indices[tranche->index_count++] = entry_index;
    table->generation++;
    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_tranche_add_pair(
    kira_wldma_table_t *table,
    size_t tranche_idx,
    uint32_t fourcc,
    uint64_t modifier) {
    if (table == NULL || tranche_idx >= table->tranche_count) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    uint16_t entry_idx = 0U;
    kira_wldma_status_t st = kira_wldma_table_add_entry(table, fourcc, modifier, &entry_idx);
    if (st != KIRA_WLDMA_OK) {
        return st;
    }
    return kira_wldma_tranche_add_index(table, tranche_idx, entry_idx);
}

kira_wldma_status_t kira_wldma_table_validate(const kira_wldma_table_t *table) {
    if (table == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (table->entry_count > KIRA_WLDMA_MAX_ENTRIES ||
        table->tranche_count > KIRA_WLDMA_MAX_TRANCHES) {
        return KIRA_WLDMA_ERR_CORRUPT;
    }

    for (size_t i = 0; i < table->entry_count; ++i) {
        const kira_wldma_format_entry_t *e = &table->entries[i];
        if (e->fourcc == 0U || e->padding != 0U ||
            kira_wldma_mod_class(e->modifier) == KIRA_WLDMA_MOD_CLASS_INVALID) {
            return KIRA_WLDMA_ERR_CORRUPT;
        }
    }

    for (size_t t = 0; t < table->tranche_count; ++t) {
        const kira_wldma_tranche_t *tr = &table->tranches[t];
        if (tr->kind != KIRA_WLDMA_TRANCHE_RENDER &&
            tr->kind != KIRA_WLDMA_TRANCHE_SCANOUT) {
            return KIRA_WLDMA_ERR_CORRUPT;
        }
        if (tr->index_count > KIRA_WLDMA_MAX_TRANCHE_INDICES) {
            return KIRA_WLDMA_ERR_CORRUPT;
        }
        for (size_t k = 0; k < tr->index_count; ++k) {
            if (tr->indices[k] >= table->entry_count) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
        }
    }

    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_table_serialize_wire(
    const kira_wldma_table_t *table,
    uint8_t *buf,
    size_t buf_size,
    size_t *out_written) {
    if (table == NULL || buf == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    kira_wldma_status_t st = kira_wldma_table_validate(table);
    if (st != KIRA_WLDMA_OK) {
        return st;
    }

    size_t required = table->entry_count * KIRA_WLDMA_WIRE_ENTRY_SIZE;
    if (buf_size < required) {
        return KIRA_WLDMA_ERR_BUFFER_TOO_SMALL;
    }

    for (size_t i = 0; i < table->entry_count; ++i) {
        uint8_t *dst = buf + (i * KIRA_WLDMA_WIRE_ENTRY_SIZE);
        kira_wldma_write_le32(dst, table->entries[i].fourcc);
        kira_wldma_write_le32(dst + 4, 0U);
        kira_wldma_write_le64(dst + 8, table->entries[i].modifier);
    }

    if (out_written != NULL) {
        *out_written = required;
    }
    return KIRA_WLDMA_OK;
}

kira_wldma_status_t kira_wldma_table_deserialize_wire(
    kira_wldma_table_t *table,
    const uint8_t *buf,
    size_t buf_size) {
    if (table == NULL || buf == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if ((buf_size % KIRA_WLDMA_WIRE_ENTRY_SIZE) != 0U) {
        return KIRA_WLDMA_ERR_CORRUPT;
    }

    size_t count = buf_size / KIRA_WLDMA_WIRE_ENTRY_SIZE;
    if (count > KIRA_WLDMA_MAX_ENTRIES) {
        return KIRA_WLDMA_ERR_FULL;
    }

    /* Atomic parse into temporary table; commit to *table only on full success */
    kira_wldma_table_t tmp;
    kira_wldma_table_init(&tmp, table->main_device);

    for (size_t i = 0; i < count; ++i) {
        const uint8_t *src = buf + (i * KIRA_WLDMA_WIRE_ENTRY_SIZE);
        uint32_t fourcc = kira_wldma_read_le32(src);
        uint32_t padding = kira_wldma_read_le32(src + 4);
        uint64_t modifier = kira_wldma_read_le64(src + 8);
        if (fourcc == 0U || padding != 0U ||
            kira_wldma_mod_class(modifier) == KIRA_WLDMA_MOD_CLASS_INVALID) {
            return KIRA_WLDMA_ERR_CORRUPT;
        }
        /* Deduplicate (fourcc, modifier) pairs */
        if (kira_wldma_table_find_entry(&tmp, fourcc, modifier, NULL) == KIRA_WLDMA_OK) {
            continue;
        }
        tmp.entries[tmp.entry_count].fourcc = fourcc;
        tmp.entries[tmp.entry_count].padding = 0U;
        tmp.entries[tmp.entry_count].modifier = modifier;
        tmp.entry_count++;
    }

    tmp.generation = table->generation + 1U;
    *table = tmp;
    return KIRA_WLDMA_OK;
}

int kira_wldma_validate_buffer_params(uint32_t width, uint32_t height,
                                      uint32_t fourcc, uint64_t modifier,
                                      const kira_wldma_plane_desc_t *planes,
                                      size_t plane_count) {
    if (width == 0U || height == 0U || fourcc == 0U ||
        planes == NULL || plane_count == 0U) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    kira_wldma_mod_class_t mod_class = kira_wldma_mod_class(modifier);
    if (mod_class == KIRA_WLDMA_MOD_CLASS_INVALID) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    if (plane_count > KIRA_WLDMA_MAX_PLANES) {
        return KIRA_WLDMA_ERR_OUT_OF_RANGE;
    }

    kira_wldma_format_layout_t layout;
    if (!kira_wldma_get_format_layout(fourcc, &layout)) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    if (mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED) {
        if (plane_count < layout.plane_count) {
            return KIRA_WLDMA_ERR_INVALID_ARG;
        }
    } else if (plane_count != layout.plane_count) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    bool seen[KIRA_WLDMA_MAX_PLANES] = { false, false, false, false };

    for (size_t i = 0; i < plane_count; ++i) {
        const kira_wldma_plane_desc_t *p = &planes[i];

        if (p->fd < 0) {
            return KIRA_WLDMA_ERR_INVALID_ARG;
        }
        if (p->plane_idx >= plane_count) {
            return KIRA_WLDMA_ERR_OUT_OF_RANGE;
        }
        if (seen[p->plane_idx]) {
            return KIRA_WLDMA_ERR_INVALID_ARG;
        }
        seen[p->plane_idx] = true;

        if (p->stride == 0U || p->size_bytes == 0ULL) {
            return KIRA_WLDMA_ERR_INVALID_ARG;
        }

        uint64_t stride64 = (uint64_t)p->stride;
        uint64_t offset64 = (uint64_t)p->offset;

        if (p->plane_idx < layout.plane_count) {
            const kira_wldma_plane_layout_t *pl = &layout.planes[p->plane_idx];
            uint64_t plane_w = ((uint64_t)width + (uint64_t)pl->hsub - 1ULL) / (uint64_t)pl->hsub;
            uint64_t plane_h = ((uint64_t)height + (uint64_t)pl->vsub - 1ULL) / (uint64_t)pl->vsub;

            if (plane_w == 0ULL || plane_h == 0ULL) {
                return KIRA_WLDMA_ERR_INVALID_ARG;
            }
            if (plane_w > UINT64_MAX / (uint64_t)pl->bytes_per_sample) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
            uint64_t min_stride = plane_w * (uint64_t)pl->bytes_per_sample;
            if (min_stride > (uint64_t)UINT32_MAX) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
            if (stride64 < min_stride) {
                return KIRA_WLDMA_ERR_INVALID_ARG;
            }

            if (stride64 > UINT64_MAX / plane_h) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
            uint64_t plane_bytes = stride64 * plane_h;
            if (plane_bytes > UINT64_MAX - offset64) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
            if (offset64 + plane_bytes > p->size_bytes) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
        } else {
            /* Compressed auxiliary metadata plane: require at least one stride within backing size */
            if (stride64 > UINT64_MAX - offset64) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
            if (offset64 + stride64 > p->size_bytes) {
                return KIRA_WLDMA_ERR_OUT_OF_RANGE;
            }
        }
    }

    return KIRA_WLDMA_OK;
}

static bool kira_wldma_client_supports(
    const kira_wldma_pair_t *client_pairs,
    size_t client_pair_count,
    uint32_t fourcc,
    uint64_t modifier) {
    for (size_t i = 0; i < client_pair_count; ++i) {
        if (client_pairs[i].fourcc == fourcc &&
            client_pairs[i].modifier == modifier) {
            return true;
        }
    }
    return false;
}

static uint32_t kira_wldma_tier_score(
    bool fullscreen_hint,
    bool is_scanout,
    kira_wldma_mod_class_t mod_class) {
    if (fullscreen_hint) {
        /* Fullscreen direct-scanout priority:
         * 6: SCANOUT + COMPRESSED
         * 5: SCANOUT + TILED
         * 4: RENDER  + COMPRESSED
         * 3: RENDER  + TILED
         * 2: SCANOUT + LINEAR
         * 1: RENDER  + LINEAR
         */
        if (is_scanout) {
            if (mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED) return 600000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_TILED)      return 500000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR)     return 200000U;
        } else {
            if (mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED) return 400000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_TILED)      return 300000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR)     return 100000U;
        }
    } else {
        /* Windowed compositing priority:
         * 6: RENDER  + COMPRESSED
         * 5: RENDER  + TILED
         * 4: SCANOUT + COMPRESSED (composited, direct_scanout = false)
         * 3: SCANOUT + TILED      (composited, direct_scanout = false)
         * 2: RENDER  + LINEAR
         * 1: SCANOUT + LINEAR     (composited, direct_scanout = false)
         */
        if (!is_scanout) {
            if (mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED) return 600000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_TILED)      return 500000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR)     return 200000U;
        } else {
            if (mod_class == KIRA_WLDMA_MOD_CLASS_COMPRESSED) return 400000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_TILED)      return 300000U;
            if (mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR)     return 100000U;
        }
    }
    return 0U;
}

kira_wldma_status_t kira_wldma_negotiate(
    const kira_wldma_table_t *table,
    const kira_wldma_pair_t *client_pairs,
    size_t client_pair_count,
    const kira_wldma_negotiate_opts_t *opts,
    kira_wldma_result_t *out_result) {
    if (table == NULL || client_pairs == NULL || client_pair_count == 0U || out_result == NULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    kira_wldma_status_t st = kira_wldma_table_validate(table);
    if (st != KIRA_WLDMA_OK) {
        return st;
    }

    kira_wldma_negotiate_opts_t effective;
    if (opts != NULL) {
        effective = *opts;
    } else {
        memset(&effective, 0, sizeof(effective));
        effective.allow_cross_device = true;
    }

    bool found = false;
    kira_wldma_result_t best;
    memset(&best, 0, sizeof(best));

    for (size_t t = 0; t < table->tranche_count; ++t) {
        const kira_wldma_tranche_t *tr = &table->tranches[t];

        if (effective.client_device != (dev_t)0 &&
            tr->target_device != effective.client_device &&
            !effective.allow_cross_device) {
            continue;
        }

        bool is_scanout = (tr->kind == KIRA_WLDMA_TRANCHE_SCANOUT) &&
                          ((tr->flags & KIRA_WLDMA_TRANCHE_FLAG_SCANOUT) != 0U);

        for (size_t i = 0; i < tr->index_count; ++i) {
            uint16_t entry_idx = tr->indices[i];
            const kira_wldma_format_entry_t *entry = &table->entries[entry_idx];

            kira_wldma_mod_class_t mod_class = kira_wldma_mod_class(entry->modifier);
            if (mod_class == KIRA_WLDMA_MOD_CLASS_INVALID) {
                continue;
            }

            if (effective.require_preferred_fourcc &&
                effective.preferred_fourcc != 0U &&
                entry->fourcc != effective.preferred_fourcc) {
                continue;
            }

            if (!kira_wldma_client_supports(
                    client_pairs, client_pair_count, entry->fourcc, entry->modifier)) {
                continue;
            }

            uint32_t score = kira_wldma_tier_score(effective.fullscreen_hint, is_scanout, mod_class);

            if (effective.client_device != (dev_t)0) {
                if (tr->target_device == effective.client_device) {
                    score += 20000U;
                }
            } else if (tr->target_device == table->main_device) {
                score += 10000U;
            }

            if (effective.preferred_fourcc != 0U &&
                entry->fourcc == effective.preferred_fourcc) {
                score += 5000U;
            }

            score += (uint32_t)(KIRA_WLDMA_MAX_TRANCHES - t) * 256U;
            score += (uint32_t)(KIRA_WLDMA_MAX_TRANCHE_INDICES - i);

            if (!found || score > best.score) {
                found = true;
                best.fourcc = entry->fourcc;
                best.modifier = entry->modifier;
                best.target_device = tr->target_device;
                best.tranche_kind = tr->kind;
                best.tranche_flags = tr->flags;
                best.tranche_index = t;
                best.table_index = entry_idx;
                best.mod_class = mod_class;
                best.direct_scanout = effective.fullscreen_hint && is_scanout;
                best.used_linear_fallback = (mod_class == KIRA_WLDMA_MOD_CLASS_LINEAR);
                best.score = score;
            }
        }
    }

    if (!found) {
        return KIRA_WLDMA_ERR_NO_MATCH;
    }

    *out_result = best;
    return KIRA_WLDMA_OK;
}

int kira_dmabuf_attach_syncobj(kira_dmabuf_syncobj_t *s,
                               int acq_fd, uint64_t acq_pt,
                               int rel_fd, uint64_t rel_pt) {
    if (s == NULL || acq_fd < 0 || rel_fd < 0 || acq_pt == 0ULL || rel_pt == 0ULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    s->acquire_syncobj_fd = acq_fd;
    s->acquire_point = acq_pt;
    s->release_syncobj_fd = rel_fd;
    s->release_point = rel_pt;
    s->explicit_sync_active = true;
    return KIRA_WLDMA_OK;
}

int kira_dmabuf_advance_syncobj(kira_dmabuf_syncobj_t *s,
                                uint64_t next_acq_pt, uint64_t next_rel_pt) {
    if (s == NULL || !s->explicit_sync_active ||
        s->acquire_syncobj_fd < 0 || s->release_syncobj_fd < 0) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (next_acq_pt == 0ULL || next_rel_pt == 0ULL) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }
    if (next_acq_pt <= s->acquire_point || next_rel_pt <= s->release_point) {
        return KIRA_WLDMA_ERR_INVALID_ARG;
    }

    s->acquire_point = next_acq_pt;
    s->release_point = next_rel_pt;
    return KIRA_WLDMA_OK;
}
