#include "kira_w45_iosurface.h"

#include <string.h>

/* Module N185: Kira-WindowServerIOSurface
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */

static uint32_t resolve_bytes_per_pixel(uint32_t bpp) {
    switch (bpp) {
        case 1u:
        case 2u:
        case 4u:
        case 8u:
            return bpp;
        case 16u:
        case 24u:
        case 32u:
        case 64u:
            return bpp / 8u;
        default:
            return 0u;
    }
}

static bool checked_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (a != 0u && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
    return true;
}

static bool checked_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (b > UINT64_MAX - a) {
        return false;
    }
    *out = a + b;
    return true;
}

static uint32_t encode_handle(uint32_t slot_idx, uint32_t seq) {
    uint32_t tag = (seq & 0x00FFFFFFu);
    if (tag == 0u) {
        tag = 1u;
    }
    return (tag << 8u) | ((slot_idx + 1u) & 0xFFu);
}

static int lookup_entry(kira_w45_iosurf_registry_t *reg,
                        uint32_t handle,
                        uint32_t caller_pid,
                        kira_w45_iosurf_entry_t **out_entry,
                        uint32_t *out_idx) {
    if (reg == NULL || !reg->initialized || handle == 0u || caller_pid == 0u) {
        return KIRA_IOSURF_ERR_INVAL;
    }
    uint32_t raw_idx = (handle & 0xFFu);
    if (raw_idx == 0u || raw_idx > KIRA_IOSURF_MAX_SURFACES) {
        return KIRA_IOSURF_ERR_NOENT;
    }
    uint32_t idx = raw_idx - 1u;
    kira_w45_iosurf_entry_t *e = &reg->entries[idx];
    if (!e->in_use || e->handle != handle) {
        return KIRA_IOSURF_ERR_NOENT;
    }
    if (e->owner_pid != caller_pid) {
        return KIRA_IOSURF_ERR_PERM;
    }
    *out_entry = e;
    if (out_idx != NULL) {
        *out_idx = idx;
    }
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_init(kira_w45_iosurf_registry_t *reg) {
    if (reg == NULL) {
        return KIRA_IOSURF_ERR_INVAL;
    }
    memset(reg, 0, sizeof(*reg));
    reg->global_gen = 1u;
    reg->initialized = true;
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_create(kira_w45_iosurf_registry_t *reg, uint32_t owner_pid,
                           uint32_t width, uint32_t height, uint32_t bpp,
                           uint32_t *out_handle) {
    if (reg == NULL || !reg->initialized || out_handle == NULL || owner_pid == 0u) {
        return KIRA_IOSURF_ERR_INVAL;
    }
    if (width == 0u || height == 0u || width > KIRA_IOSURF_MAX_DIM || height > KIRA_IOSURF_MAX_DIM) {
        return KIRA_IOSURF_ERR_INVAL;
    }
    uint32_t bytes_per_px = resolve_bytes_per_pixel(bpp);
    if (bytes_per_px == 0u) {
        return KIRA_IOSURF_ERR_INVAL;
    }

    uint64_t raw_stride = 0u;
    uint64_t aligned_stride = 0u;
    if (!checked_mul_u64((uint64_t)width, (uint64_t)bytes_per_px, &raw_stride) ||
        !checked_add_u64(raw_stride, (uint64_t)(KIRA_IOSURF_STRIDE_ALIGN - 1u), &aligned_stride)) {
        return KIRA_IOSURF_ERR_OVERFLOW;
    }
    aligned_stride &= ~((uint64_t)(KIRA_IOSURF_STRIDE_ALIGN - 1u));
    if (aligned_stride == 0u || aligned_stride > UINT32_MAX || (aligned_stride % KIRA_IOSURF_STRIDE_ALIGN) != 0u) {
        return KIRA_IOSURF_ERR_ALIGN;
    }

    uint64_t plane_bytes = 0u;
    if (!checked_mul_u64(aligned_stride, (uint64_t)height, &plane_bytes) ||
        plane_bytes > KIRA_IOSURF_MAX_PLANE_BYTES) {
        return KIRA_IOSURF_ERR_OVERFLOW;
    }

    uint32_t slot = KIRA_IOSURF_MAX_SURFACES;
    for (uint32_t i = 0u; i < KIRA_IOSURF_MAX_SURFACES; ++i) {
        if (!reg->entries[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot == KIRA_IOSURF_MAX_SURFACES) {
        return KIRA_IOSURF_ERR_NOMEM;
    }

    reg->slot_seq[slot] += 1u;
    uint32_t handle = encode_handle(slot, reg->slot_seq[slot]);
    kira_w45_iosurf_entry_t *e = &reg->entries[slot];
    memset(e, 0, sizeof(*e));

    reg->global_gen += 1u;
    e->handle = handle;
    e->owner_pid = owner_pid;
    e->width = width;
    e->height = height;
    e->bpp = bpp;
    e->bytes_per_pixel = bytes_per_px;
    e->plane_count = 1u;
    e->generation = reg->global_gen;
    e->fence_state = KIRA_IOSURF_FENCE_IDLE;
    e->total_bytes = plane_bytes;
    e->in_use = true;
    e->planes[0].stride = (uint32_t)aligned_stride;
    e->planes[0].height = height;
    e->planes[0].offset = 0u;
    e->planes[0].byte_size = plane_bytes;
    e->planes[0].active = true;

    reg->active_count += 1u;
    *out_handle = handle;
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_set_plane(kira_w45_iosurf_registry_t *reg, uint32_t handle,
                              uint32_t caller_pid, uint32_t plane_idx,
                              uint32_t stride, uint32_t height, uint64_t offset) {
    kira_w45_iosurf_entry_t *e = NULL;
    int rc = lookup_entry(reg, handle, caller_pid, &e, NULL);
    if (rc != KIRA_IOSURF_OK) return rc;
    if (e->fence_state == KIRA_IOSURF_FENCE_ACQUIRED) return KIRA_IOSURF_ERR_STATE;
    if (plane_idx >= KIRA_IOSURF_MAX_PLANES || height == 0u || height > KIRA_IOSURF_MAX_DIM) {
        return KIRA_IOSURF_ERR_INVAL;
    }
    if (stride == 0u || (stride % KIRA_IOSURF_STRIDE_ALIGN) != 0u) {
        return KIRA_IOSURF_ERR_ALIGN;
    }
    uint64_t plane_bytes = 0u;
    uint64_t end_off = 0u;
    if (!checked_mul_u64((uint64_t)stride, (uint64_t)height, &plane_bytes) ||
        plane_bytes > KIRA_IOSURF_MAX_PLANE_BYTES ||
        !checked_add_u64(offset, plane_bytes, &end_off)) {
        return KIRA_IOSURF_ERR_OVERFLOW;
    }

    e->planes[plane_idx].stride = stride;
    e->planes[plane_idx].height = height;
    e->planes[plane_idx].offset = offset;
    e->planes[plane_idx].byte_size = plane_bytes;
    e->planes[plane_idx].active = true;

    uint32_t count = 0u;
    uint64_t total = 0u;
    for (uint32_t i = 0u; i < KIRA_IOSURF_MAX_PLANES; ++i) {
        if (e->planes[i].active) {
            count += 1u;
            if (!checked_add_u64(total, e->planes[i].byte_size, &total)) {
                return KIRA_IOSURF_ERR_OVERFLOW;
            }
        }
    }
    e->plane_count = count;
    e->total_bytes = total;
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_lock(kira_w45_iosurf_registry_t *reg, uint32_t handle,
                         uint32_t caller_pid, uint64_t *out_gen) {
    kira_w45_iosurf_entry_t *e = NULL;
    int rc = lookup_entry(reg, handle, caller_pid, &e, NULL);
    if (rc != KIRA_IOSURF_OK) return rc;
    if (e->fence_state == KIRA_IOSURF_FENCE_ACQUIRED) return KIRA_IOSURF_ERR_STATE;
    e->fence_state = KIRA_IOSURF_FENCE_ACQUIRED;
    e->acquire_fence += 1u;
    if (out_gen != NULL) {
        *out_gen = e->generation;
    }
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_unlock(kira_w45_iosurf_registry_t *reg, uint32_t handle,
                           uint32_t caller_pid, uint32_t dmg_x, uint32_t dmg_y,
                           uint32_t dmg_w, uint32_t dmg_h) {
    kira_w45_iosurf_entry_t *e = NULL;
    int rc = lookup_entry(reg, handle, caller_pid, &e, NULL);
    if (rc != KIRA_IOSURF_OK) return rc;
    if (e->fence_state != KIRA_IOSURF_FENCE_ACQUIRED) return KIRA_IOSURF_ERR_STATE;
    if ((dmg_w == 0u) != (dmg_h == 0u)) return KIRA_IOSURF_ERR_BOUNDS;

    if (dmg_w > 0u) {
        if (dmg_x > e->width || dmg_w > e->width - dmg_x ||
            dmg_y > e->height || dmg_h > e->height - dmg_y) {
            return KIRA_IOSURF_ERR_BOUNDS;
        }
        if (!e->has_damage) {
            e->damage = (kira_w45_iosurf_rect_t){dmg_x, dmg_y, dmg_w, dmg_h};
            e->has_damage = true;
        } else {
            uint32_t x0 = (dmg_x < e->damage.x) ? dmg_x : e->damage.x;
            uint32_t y0 = (dmg_y < e->damage.y) ? dmg_y : e->damage.y;
            uint32_t cur_x1 = e->damage.x + e->damage.w;
            uint32_t cur_y1 = e->damage.y + e->damage.h;
            uint32_t new_x1 = dmg_x + dmg_w;
            uint32_t new_y1 = dmg_y + dmg_h;
            e->damage.x = x0;
            e->damage.y = y0;
            e->damage.w = ((new_x1 > cur_x1) ? new_x1 : cur_x1) - x0;
            e->damage.h = ((new_y1 > cur_y1) ? new_y1 : cur_y1) - y0;
        }
    }

    reg->global_gen += 1u;
    e->generation = reg->global_gen;
    e->release_fence += 1u;
    e->fence_state = KIRA_IOSURF_FENCE_RELEASED;
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_consume_damage(kira_w45_iosurf_registry_t *reg, uint32_t handle,
                                   uint32_t caller_pid, kira_w45_iosurf_rect_t *out_rect,
                                   bool *out_has_damage) {
    kira_w45_iosurf_entry_t *e = NULL;
    int rc = lookup_entry(reg, handle, caller_pid, &e, NULL);
    if (rc != KIRA_IOSURF_OK) return rc;
    if (out_rect == NULL || out_has_damage == NULL) return KIRA_IOSURF_ERR_INVAL;
    if (e->fence_state == KIRA_IOSURF_FENCE_ACQUIRED) return KIRA_IOSURF_ERR_STATE;
    *out_has_damage = e->has_damage;
    *out_rect = e->damage;
    memset(&e->damage, 0, sizeof(e->damage));
    e->has_damage = false;
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_destroy(kira_w45_iosurf_registry_t *reg, uint32_t handle, uint32_t caller_pid) {
    kira_w45_iosurf_entry_t *e = NULL;
    uint32_t idx = 0u;
    int rc = lookup_entry(reg, handle, caller_pid, &e, &idx);
    if (rc != KIRA_IOSURF_OK) return rc;
    if (e->fence_state == KIRA_IOSURF_FENCE_ACQUIRED) return KIRA_IOSURF_ERR_STATE;
    memset(e, 0, sizeof(*e));
    reg->slot_seq[idx] += 1u;
    if (reg->active_count > 0u) {
        reg->active_count -= 1u;
    }
    return KIRA_IOSURF_OK;
}

int kira_w45_iosurf_selftest(void) {
    kira_w45_iosurf_registry_t reg;
    if (kira_w45_iosurf_init(&reg) != KIRA_IOSURF_OK) return 1;

    uint32_t h1 = 0u;
    if (kira_w45_iosurf_create(&reg, 0u, 1920u, 1080u, 4u, &h1) == KIRA_IOSURF_OK) return 2;
    if (kira_w45_iosurf_create(&reg, 100u, 0u, 1080u, 4u, &h1) == KIRA_IOSURF_OK) return 3;
    if (kira_w45_iosurf_create(&reg, 100u, KIRA_IOSURF_MAX_DIM + 1u, 64u, 4u, &h1) == KIRA_IOSURF_OK) return 4;
    if (kira_w45_iosurf_create(&reg, 100u, 64u, 64u, 3u, &h1) == KIRA_IOSURF_OK) return 5;

    if (kira_w45_iosurf_create(&reg, 100u, 1920u, 1080u, 4u, &h1) != KIRA_IOSURF_OK || h1 == 0u) return 6;
    if (kira_w45_iosurf_set_plane(&reg, h1, 100u, 1u, 100u, 540u, 8294400ULL) != KIRA_IOSURF_ERR_ALIGN) return 7;
    if (kira_w45_iosurf_set_plane(&reg, h1, 100u, 1u, 0xFFFFFFC0u, 16384u, 0u) != KIRA_IOSURF_ERR_OVERFLOW) return 8;
    if (kira_w45_iosurf_set_plane(&reg, h1, 100u, 1u, 1920u, 540u, 8294400ULL) != KIRA_IOSURF_OK) return 9;

    uint64_t g1 = 0u, g2 = 0u;
    if (kira_w45_iosurf_lock(&reg, h1, 999u, &g1) != KIRA_IOSURF_ERR_PERM) return 10;
    if (kira_w45_iosurf_lock(&reg, h1, 100u, &g1) != KIRA_IOSURF_OK) return 11;
    if (kira_w45_iosurf_lock(&reg, h1, 100u, &g2) != KIRA_IOSURF_ERR_STATE) return 12;
    if (kira_w45_iosurf_destroy(&reg, h1, 100u) != KIRA_IOSURF_ERR_STATE) return 13;

    if (kira_w45_iosurf_unlock(&reg, h1, 100u, 1900u, 0u, 30u, 10u) != KIRA_IOSURF_ERR_BOUNDS) return 14;
    if (kira_w45_iosurf_unlock(&reg, h1, 100u, 10u, 20u, 100u, 50u) != KIRA_IOSURF_OK) return 15;
    if (kira_w45_iosurf_lock(&reg, h1, 100u, &g2) != KIRA_IOSURF_OK || g2 <= g1) return 16;
    if (kira_w45_iosurf_unlock(&reg, h1, 100u, 50u, 10u, 200u, 100u) != KIRA_IOSURF_OK) return 17;

    kira_w45_iosurf_rect_t dmg = {0u, 0u, 0u, 0u};
    bool has_dmg = false;
    if (kira_w45_iosurf_consume_damage(&reg, h1, 100u, &dmg, &has_dmg) != KIRA_IOSURF_OK) return 18;
    if (!has_dmg || dmg.x != 10u || dmg.y != 10u || dmg.w != 240u || dmg.h != 100u) return 19;

    if (kira_w45_iosurf_destroy(&reg, h1, 999u) != KIRA_IOSURF_ERR_PERM) return 20;
    if (kira_w45_iosurf_destroy(&reg, h1, 100u) != KIRA_IOSURF_OK) return 21;
    if (kira_w45_iosurf_lock(&reg, h1, 100u, &g1) != KIRA_IOSURF_ERR_NOENT) return 22;

    uint32_t handles[KIRA_IOSURF_MAX_SURFACES];
    for (uint32_t i = 0u; i < KIRA_IOSURF_MAX_SURFACES; ++i) {
        if (kira_w45_iosurf_create(&reg, 200u + i, 64u, 64u, 32u, &handles[i]) != KIRA_IOSURF_OK) return 23;
    }
    uint32_t extra = 0u;
    if (kira_w45_iosurf_create(&reg, 300u, 64u, 64u, 32u, &extra) != KIRA_IOSURF_ERR_NOMEM) return 24;
    for (uint32_t i = 0u; i < KIRA_IOSURF_MAX_SURFACES; ++i) {
        if (kira_w45_iosurf_destroy(&reg, handles[i], 200u + i) != KIRA_IOSURF_OK) return 25;
    }
    return (reg.active_count == 0u) ? 0 : 26;
}
