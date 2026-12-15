#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_binderbox.h"
#include "kira_art16_gate.h"

#include <fcntl.h>
#include <string.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL   0x0001U
#define F_SEAL_SHRINK 0x0002U
#define F_SEAL_GROW   0x0004U
#define F_SEAL_WRITE  0x0008U
#endif

/*
 * Contract: kira_binderbox_module
 *   requires:   non-NULL binder transaction/freezer descriptor.
 *   ensures:    enforces Binder capability, 16 KiB ELF/ZIP alignment via kira_art16_gate,
 *               2 MiB HugePage parcel arenas, zero-copy scatter-gather bounds,
 *               F_SEAL_* memfd view invariants, and 0-float INT8 IPC anomaly scoring.
 *   terminates: bounded slot lookup (O(log N) binary search) and bounded SG/feature loops.
 *   effects:    updates caller-owned binderbox state only (0 B .bss).
 */

/*
 * Contract: kira_bbox_quantize_ratio_i8
 *   requires:   limit > 0.
 *   ensures:    returns quantized INT8 feature in [0, 127] using pure integer math (0-float).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_bbox_quantize_ratio_i8(uint32_t value, uint32_t limit) {
    if (limit == 0U) {
        return 127;
    }
    uint64_t scaled = ((uint64_t)value * 32ULL) / (uint64_t)limit;
    if (scaled > 127ULL) {
        return 127;
    }
    return (int8_t)scaled;
}

/*
 * Contract: kira_bbox_clamp_i8
 *   requires:   none.
 *   ensures:    returns value clamped to [0, 127] as int8_t.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_bbox_clamp_i8(uint32_t value) {
    return (value > 127U) ? (int8_t)127 : (int8_t)value;
}

/*
 * Contract: kira_bbox_validate_binderfs_path
 *   requires:   dev_path != NULL and NUL-terminated within KIRA_BBOX_MAX_PATH_LEN.
 *   ensures:    returns KIRA_BBOX_OK iff path is strictly confined to /dev/binderfs/<node>,
 *               /dev/anbox-binder, or /dev/binder without traversal or control bytes.
 *   terminates: O(min(strlen(dev_path), KIRA_BBOX_MAX_PATH_LEN)).
 *   effects:    none (pure).
 */
int kira_bbox_validate_binderfs_path(const char *dev_path) {
    if (!dev_path || !dev_path[0]) {
        return KIRA_BBOX_ERR_ARG;
    }
    /* Reject path traversal, dot segments, backslashes, double/trailing slashes, or control bytes. */
    size_t len = 0U;
    for (const char *p = dev_path; *p; p++, len++) {
        if (len >= KIRA_BBOX_MAX_PATH_LEN - 1U) {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU || c == '\\') {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
        if (c == '/' && p[1] == '/') {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
        if (c == '.' && (p == dev_path || p[-1] == '/')) {
            if (p[1] == '\0' || p[1] == '/') {
                return KIRA_BBOX_ERR_PATH_UNSAFE;
            }
            if (p[1] == '.' && (p[2] == '\0' || p[2] == '/')) {
                return KIRA_BBOX_ERR_PATH_UNSAFE;
            }
        }
    }
    if (len == 0U || dev_path[len - 1U] == '/') {
        return KIRA_BBOX_ERR_PATH_UNSAFE;
    }
    static const char pfx[] = "/dev/binderfs/";
    const size_t pfx_len = sizeof(pfx) - 1U;
    if (strncmp(dev_path, pfx, pfx_len) == 0 && dev_path[pfx_len] != '\0') {
        return KIRA_BBOX_OK;
    }
    if (strcmp(dev_path, "/dev/anbox-binder") == 0 ||
        strcmp(dev_path, "/dev/binder") == 0) {
        return KIRA_BBOX_OK;
    }
    return KIRA_BBOX_ERR_PATH_UNSAFE;
}

/*
 * Contract: kira_bbox_select_transport
 *   requires:   out_flags != NULL.
 *   ensures:    returns KIRA_BBOX_ERR_PARCEL_LIMIT if parcel_bytes > KIRA_BBOX_MAX_PARCEL_BYTES;
 *               otherwise sets *out_flags (KIRA_BBOX_TF_MEMFD_ZC if >= threshold) and returns KIRA_BBOX_OK.
 *   terminates: O(1).
 *   effects:    writes *out_flags only (0 B .bss).
 */
int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags) {
    if (!out_flags) {
        return KIRA_BBOX_ERR_ARG;
    }
    *out_flags = 0U;
    if (parcel_bytes > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (parcel_bytes >= KIRA_BBOX_ZC_THRESHOLD) {
        *out_flags = KIRA_BBOX_TF_MEMFD_ZC;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_audit_elf64_align
 *   requires:   buf != NULL, out != NULL, host_page_size >= KIRA_BBOX_PAGE_4K.
 *   ensures:    populates *out via kira_art16_verify_elf64; fails closed with
 *               KIRA_BBOX_ERR_ALIGN_4K_ONLY when 4 KiB-only on >= 16 KiB host.
 *   terminates: bounded by ELF phnum (<= KIRA_ART16_MAX_PHNUM).
 *   effects:    writes *out only (0 B .bss).
 */
int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out) {
    if (!buf || !out || host_page_size < KIRA_BBOX_PAGE_4K) {
        return KIRA_BBOX_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->host_page_size = host_page_size;

    kira_art16_report_t rep;
    kira_art16_status_t gate_rc = kira_art16_verify_elf64(buf, len, &rep);
    if (gate_rc == KIRA_ART16_ERR_INVAL) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }

    out->load_segments = rep.pt_load_count;
    out->min_load_align = (rep.min_load_align > UINT32_MAX)
                              ? UINT32_MAX
                              : (uint32_t)rep.min_load_align;
    out->page16k_ready = (gate_rc == KIRA_ART16_OK);
    out->use_memfd_zc = true;
    out->binderfs_confined = true;

    if (host_page_size >= KIRA_BBOX_PAGE_16K && !out->page16k_ready) {
        return KIRA_BBOX_ERR_ALIGN_4K_ONLY;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_audit_apk_zip_so
 *   requires:   page_size is a non-zero power of two.
 *   ensures:    returns KIRA_BBOX_OK iff STORED (method 0) and zip_data_offset % page_size == 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_bbox_audit_apk_zip_so(uint64_t zip_data_offset,
                               uint32_t compression_method,
                               uint32_t page_size) {
    kira_art16_status_t rc =
        kira_art16_verify_apk_so_offset(zip_data_offset, compression_method, page_size);
    if (rc == KIRA_ART16_OK) {
        return KIRA_BBOX_OK;
    }
    if (rc == KIRA_ART16_ERR_INVAL) {
        return KIRA_BBOX_ERR_ARG;
    }
    return KIRA_BBOX_ERR_ALIGN_4K_ONLY;
}

/*
 * Contract: kira_bbox_parcel_alloc
 *   requires:   out != NULL, 0 < parcel_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 *   ensures:    on KIRA_BBOX_OK, out->buf passes kira_huge_truss_buf_valid(&out->buf, parcel_bytes)
 *               and is 2 MiB-aligned with MADV_HUGEPAGE advisory when >= KIRA_HUGEPAGE_SIZE.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    allocates caller-owned memory/mapping into *out (0 B .bss).
 */
int kira_bbox_parcel_alloc(size_t parcel_bytes, kira_bbox_parcel_arena_t *out) {
    if (!out || parcel_bytes == 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    uint32_t flags = 0U;
    int rc = kira_bbox_select_transport(parcel_bytes, &flags);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    memset(out, 0, sizeof(*out));
    if (!kira_huge_alloc(parcel_bytes, true, &out->buf)) {
        return KIRA_BBOX_ERR_NOMEM;
    }
    if (!kira_huge_truss_buf_valid(&out->buf, parcel_bytes)) {
        kira_huge_free(&out->buf);
        memset(out, 0, sizeof(*out));
        return KIRA_BBOX_ERR_NOMEM;
    }
    if (parcel_bytes >= KIRA_HUGEPAGE_SIZE && out->buf.mapped_len >= KIRA_HUGEPAGE_SIZE) {
        if (!kira_huge_truss_is_aligned(out->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
            kira_huge_free(&out->buf);
            memset(out, 0, sizeof(*out));
            return KIRA_BBOX_ERR_NOMEM;
        }
        if (!out->buf.hugepage_hint) {
            out->buf.hugepage_hint =
                kira_huge_advise_tier(out->buf.ptr, out->buf.mapped_len, KIRA_HUGE_TIER_2M);
            if (!out->buf.hugepage_hint) {
                out->buf.hugepage_hint =
                    kira_huge_advise_collapse(out->buf.ptr, out->buf.mapped_len);
            }
        }
    }
    out->requested_bytes = parcel_bytes;
    out->transport_flags = flags;
    out->seal_flags = 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_parcel_arena_valid
 *   requires:   none.
 *   ensures:    returns true iff arena != NULL, requested_bytes in (0, KIRA_BBOX_MAX_PARCEL_BYTES],
 *               and backing buffer satisfies HugePage truss postconditions.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_bbox_parcel_arena_valid(const kira_bbox_parcel_arena_t *arena) {
    if (!arena || arena->requested_bytes == 0U ||
        arena->requested_bytes > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return false;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, arena->requested_bytes)) {
        return false;
    }
    if (arena->requested_bytes >= KIRA_HUGEPAGE_SIZE &&
        arena->buf.mapped_len >= KIRA_HUGEPAGE_SIZE) {
        if (!kira_huge_truss_is_aligned(arena->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
            return false;
        }
    }
    return true;
}

/*
 * Contract: kira_bbox_parcel_free
 *   requires:   arena == NULL or valid/zeroed kira_bbox_parcel_arena_t.
 *   ensures:    releases backing memory/mapping and zeros *arena.
 *   terminates: O(1).
 *   effects:    frees memory in *arena and zeros *arena.
 */
void kira_bbox_parcel_free(kira_bbox_parcel_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_bbox_validate_sg_tx
 *   requires:   tx != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff data_bytes, offsets_bytes, fd_count, and all
 *               scatter-gather segments lie within arena_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES
 *               without integer overflow or alignment violations.
 *   terminates: O(min(tx->seg_count, KIRA_BBOX_MAX_SG_IOVS)).
 *   effects:    writes *out_total_bytes if non-NULL (0 B .bss).
 */
int kira_bbox_validate_sg_tx(const kira_bbox_sg_tx_t *tx, uint64_t *out_total_bytes) {
    if (!tx) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tx->arena_bytes == 0U || tx->arena_bytes > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (tx->data_bytes > tx->arena_bytes || tx->offsets_bytes > tx->arena_bytes) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if ((tx->offsets_bytes % (uint64_t)sizeof(uint64_t)) != 0U) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if ((tx->offsets_bytes / (uint64_t)sizeof(uint64_t)) > (uint64_t)KIRA_BBOX_MAX_OBJECTS) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if (tx->data_bytes > tx->arena_bytes - tx->offsets_bytes) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if (tx->fd_count > KIRA_BBOX_MAX_OBJECTS || tx->seg_count > KIRA_BBOX_MAX_SG_IOVS) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if (tx->seg_count > 0U && tx->segs == NULL) {
        return KIRA_BBOX_ERR_ARG;
    }

    uint64_t total_sg = 0U;
    for (uint32_t i = 0U; i < tx->seg_count; ++i) {
        const kira_bbox_sg_seg_t *seg = &tx->segs[i];
        if ((seg->flags & ~KIRA_BBOX_TF_MEMFD_ZC) != 0U) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        if (seg->length == 0U || seg->length > tx->arena_bytes) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        if (seg->offset > tx->arena_bytes - seg->length) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        if (seg->align != 0U) {
            if ((seg->align & (seg->align - 1U)) != 0U) {
                return KIRA_BBOX_ERR_SG_BOUNDS;
            }
            if ((seg->offset & ((uint64_t)seg->align - 1ULL)) != 0ULL) {
                return KIRA_BBOX_ERR_SG_BOUNDS;
            }
        }
        if (total_sg > tx->arena_bytes - seg->length) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        total_sg += seg->length;
    }

    uint64_t base_sum = tx->data_bytes + tx->offsets_bytes;
    if (total_sg > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES - base_sum) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (out_total_bytes != NULL) {
        *out_total_bytes = base_sum + total_sg;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_score_ipc_anomaly
 *   requires:   tel != NULL, out != NULL.
 *   ensures:    computes 0-float INT8 feature vector, raw_logit, clamped risk_score [0, 100],
 *               is_anomalous flag, and threat_flags for flood, handle spray, and binderfs escape.
 *   terminates: O(1) (fixed 6-feature INT8 dot product).
 *   effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_score_ipc_anomaly(const kira_bbox_ipc_telemetry_t *tel,
                                kira_bbox_anomaly_score_t *out) {
    if (!tel || !out) {
        return KIRA_BBOX_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));

    static const int8_t k_weights[6] = { 2, 3, 2, 5, 3, 2 };
    static const int32_t k_bias = -48;

    uint32_t tx_limit = (tel->tx_window_limit > 0U) ? tel->tx_window_limit : 256U;
    uint32_t fd_limit = (tel->fd_handle_limit > 0U) ? tel->fd_handle_limit : 32U;

    out->features[0] = kira_bbox_quantize_ratio_i8(tel->tx_per_window, tx_limit);
    out->features[1] = kira_bbox_clamp_i8(
        (tel->invalid_obj_count > 6U) ? 127U : (tel->invalid_obj_count * 24U));
    out->features[2] = kira_bbox_quantize_ratio_i8(tel->fd_handle_count, fd_limit);
    out->features[3] = kira_bbox_clamp_i8(
        (tel->binderfs_violations > 2U) ? 127U : (tel->binderfs_violations * 64U));
    out->features[4] = kira_bbox_clamp_i8(
        (tel->sg_bounds_failures > 3U) ? 127U : (tel->sg_bounds_failures * 48U));
    out->features[5] = (out->features[0] > 32 &&
                        (out->features[1] > 0 || out->features[2] > 32))
                           ? (int8_t)64
                           : (int8_t)0;

    int32_t dot = 0;
    for (size_t i = 0U; i < 6U; ++i) {
        dot += (int32_t)out->features[i] * (int32_t)k_weights[i];
    }
    out->raw_logit = dot + k_bias;

    int32_t scaled = (dot * 100) / 300;
    if (scaled < 0) {
        scaled = 0;
    } else if (scaled > 100) {
        scaled = 100;
    }
    out->risk_score = (uint8_t)scaled;

    uint32_t threats = KIRA_BBOX_THREAT_NONE;
    if (out->features[0] >= 48) {
        threats |= KIRA_BBOX_THREAT_TX_FLOOD;
    }
    if (tel->invalid_obj_count > 0U || out->features[2] >= 48) {
        threats |= KIRA_BBOX_THREAT_HANDLE_SPRAY;
    }
    if (tel->binderfs_violations > 0U) {
        threats |= KIRA_BBOX_THREAT_FS_ESCAPE;
    }
    out->threat_flags = threats;
    out->is_anomalous = (out->risk_score >= 50U ||
                         tel->binderfs_violations > 0U ||
                         tel->sg_bounds_failures > 0U)
                            ? 1U
                            : 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_view_table_init
 *   requires:   tbl == NULL or valid writable pointer.
 *   ensures:    tbl->count == 0 and all entries zeroed when tbl != NULL.
 *   terminates: O(1).
 *   effects:    zeros *tbl.
 */
void kira_bbox_view_table_init(kira_bbox_view_table_t *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

/*
 * Contract: kira_bbox_view_table_insert
 *   requires:   tbl != NULL, entry != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   ensures:    preserves strictly ascending view_id order; rejects duplicates and full tables.
 *   terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    mutates *tbl only.
 */
int kira_bbox_view_table_insert(kira_bbox_view_table_t *tbl,
                                const kira_bbox_memfd_view_t *entry) {
    if (!tbl || !entry || tbl->count > KIRA_BBOX_VIEW_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tbl->count == KIRA_BBOX_VIEW_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_FULL;
    }

    /* Binary search for insertion point by view_id */
    uint32_t lo = 0U;
    uint32_t hi = tbl->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2U;
        if (tbl->entries[mid].view_id < entry->view_id) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    if (lo < tbl->count && tbl->entries[lo].view_id == entry->view_id) {
        return KIRA_BBOX_ERR_ARG;
    }

    if (lo < tbl->count) {
        memmove(&tbl->entries[lo + 1U], &tbl->entries[lo],
                (size_t)(tbl->count - lo) * sizeof(tbl->entries[0]));
    }
    tbl->entries[lo] = *entry;
    tbl->count++;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_view_table_find
 *   requires:   tbl != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   ensures:    returns pointer to matching entry or NULL if absent/invalid.
 *   terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    none (pure).
 */
const kira_bbox_memfd_view_t *kira_bbox_view_table_find(const kira_bbox_view_table_t *tbl,
                                                        uint64_t view_id) {
    if (!tbl || tbl->count > KIRA_BBOX_VIEW_MAX_ENTRIES) {
        return NULL;
    }
    uint32_t lo = 0U;
    uint32_t hi = tbl->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2U;
        uint64_t mid_id = tbl->entries[mid].view_id;
        if (mid_id == view_id) {
            return &tbl->entries[mid];
        }
        if (mid_id < view_id) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return NULL;
}

/*
 * Contract: kira_bbox_memfd_apply_seals
 *   requires:   fd >= 0, seals != 0.
 *   ensures:    applies requested F_SEAL_* flags via fcntl and verifies via F_GET_SEALS.
 *   terminates: O(1) syscalls.
 *   effects:    updates kernel seal state on fd; writes *out_seals if non-NULL.
 */
int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals) {
    if (fd < 0 || seals == 0U || (seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    int kseals = 0;
    if ((seals & KIRA_BBOX_SEAL_SEAL) != 0U) {
        kseals |= (int)F_SEAL_SEAL;
    }
    if ((seals & KIRA_BBOX_SEAL_SHRINK) != 0U) {
        kseals |= (int)F_SEAL_SHRINK;
    }
    if ((seals & KIRA_BBOX_SEAL_GROW) != 0U) {
        kseals |= (int)F_SEAL_GROW;
    }
    if ((seals & KIRA_BBOX_SEAL_WRITE) != 0U) {
        kseals |= (int)F_SEAL_WRITE;
    }
    if (fcntl(fd, F_ADD_SEALS, kseals) < 0) {
        return KIRA_BBOX_ERR_SEAL;
    }
    int cur = fcntl(fd, F_GET_SEALS);
    if (cur < 0) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (out_seals != NULL) {
        *out_seals = (uint32_t)cur;
    }
    return (((uint32_t)cur & seals) == seals) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_SEAL;
}

/*
 * Contract: kira_bbox_memfd_verify_seals
 *   requires:   tbl != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff view_id exists, is sealed, and has required_seals.
 *   terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    none (pure).
 */
int kira_bbox_memfd_verify_seals(const kira_bbox_view_table_t *tbl,
                                 uint64_t view_id,
                                 uint32_t required_seals) {
    const kira_bbox_memfd_view_t *v = kira_bbox_view_table_find(tbl, view_id);
    if (!v) {
        return KIRA_BBOX_ERR_NOT_FOUND;
    }
    if (!v->sealed || (v->seal_flags & required_seals) != required_seals) {
        return KIRA_BBOX_ERR_SEAL;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: wr_le16
 *   requires:   p points to >= 2 writable bytes.
 *   ensures:    writes 16-bit little-endian v to p[0..1].
 *   terminates: O(1).
 *   effects:    writes p[0..1].
 */
static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: wr_le32
 *   requires:   p points to >= 4 writable bytes.
 *   ensures:    writes 32-bit little-endian v to p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: wr_le64
 *   requires:   p points to >= 8 writable bytes.
 *   ensures:    writes 64-bit little-endian v to p[0..7].
 *   terminates: O(1).
 *   effects:    writes p[0..7].
 */
static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFU));
    wr_le32(p + 4U, (uint32_t)(v >> 32));
}

/*
 * Contract: kira_binderbox_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff HugePage parcel arena, sorted view table, F_SEAL_* tracking,
 *               scatter-gather bounds, and 0-float INT8 anomaly scorer checks pass.
 *   terminates: O(1) bounded test vectors.
 *   effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_layer3_selftest(void) {
    /* 1. Verify lifted parcel cap (64 MiB max, no 4 MiB cap) via 2 MiB HugePage arena */
    uint32_t flags = 0U;
    size_t large_parcel = (size_t)8U * 1024U * 1024U;
    if (kira_bbox_select_transport(large_parcel, &flags) != KIRA_BBOX_OK ||
        flags != KIRA_BBOX_TF_MEMFD_ZC) {
        return -1;
    }

    kira_bbox_parcel_arena_t arena;
    if (kira_bbox_parcel_alloc((size_t)2U * 1024U * 1024U, &arena) != KIRA_BBOX_OK ||
        !kira_bbox_parcel_arena_valid(&arena) ||
        arena.buf.ptr == NULL || arena.buf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_bbox_parcel_free(&arena);
        return -2;
    }
    kira_bbox_parcel_free(&arena);
    if (kira_bbox_parcel_arena_valid(&arena)) {
        return -2;
    }

    /* 2. Verify sorted non-mutating ~2 KiB view table and F_SEAL_* tracking */
    kira_bbox_view_table_t tbl;
    if (sizeof(tbl) > 2048U) {
        return -3;
    }
    kira_bbox_view_table_init(&tbl);

    const uint64_t ids[3] = { 300ULL, 100ULL, 200ULL };
    for (size_t i = 0U; i < 3U; ++i) {
        kira_bbox_memfd_view_t e;
        memset(&e, 0, sizeof(e));
        e.view_id = ids[i];
        e.size_bytes = (i + 1U) * (uint64_t)KIRA_BBOX_PAGE_16K;
        e.memfd = (int32_t)(10 + (int32_t)i);
        e.seal_flags = (ids[i] == 200ULL) ? KIRA_BBOX_SEAL_IMMUTABLE : KIRA_BBOX_SEAL_SHRINK;
        e.transport_flags = KIRA_BBOX_TF_MEMFD_ZC;
        e.sealed = 1U;
        if (kira_bbox_view_table_insert(&tbl, &e) != KIRA_BBOX_OK) {
            return -4;
        }
    }

    if (tbl.entries[0].view_id != 100ULL ||
        tbl.entries[1].view_id != 200ULL ||
        tbl.entries[2].view_id != 300ULL) {
        return -5;
    }
    if (kira_bbox_memfd_verify_seals(&tbl, 200ULL, KIRA_BBOX_SEAL_IMMUTABLE) != KIRA_BBOX_OK) {
        return -6;
    }
    if (kira_bbox_memfd_verify_seals(&tbl, 100ULL, KIRA_BBOX_SEAL_WRITE) != KIRA_BBOX_ERR_SEAL) {
        return -7;
    }
    if (kira_bbox_view_table_find(&tbl, 999ULL) != NULL) {
        return -8;
    }

    /* 3. Deduplicated APK ZIP .so offset check */
    if (kira_bbox_audit_apk_zip_so(0x4000ULL, 0U, KIRA_BBOX_PAGE_16K) != KIRA_BBOX_OK ||
        kira_bbox_audit_apk_zip_so(0x1000ULL, 0U, KIRA_BBOX_PAGE_16K) != KIRA_BBOX_ERR_ALIGN_4K_ONLY) {
        return -9;
    }

    /* 4. Zero-copy scatter-gather transaction bounds check */
    const kira_bbox_sg_seg_t valid_segs[2] = {
        { 0x4000ULL, 0x4000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC },
        { 0x8000ULL, 0x8000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC }
    };
    kira_bbox_sg_tx_t tx;
    memset(&tx, 0, sizeof(tx));
    tx.arena_bytes = (uint64_t)KIRA_HUGEPAGE_SIZE;
    tx.data_bytes = 4096ULL;
    tx.offsets_bytes = 16ULL;
    tx.seg_count = 2U;
    tx.fd_count = 2U;
    tx.segs = valid_segs;

    uint64_t total_sg_bytes = 0ULL;
    if (kira_bbox_validate_sg_tx(&tx, &total_sg_bytes) != KIRA_BBOX_OK ||
        total_sg_bytes != (4096ULL + 16ULL + 0xC000ULL)) {
        return -10;
    }

    /* Reject integer wrap / out-of-arena scatter-gather segment */
    const kira_bbox_sg_seg_t bad_seg[1] = {
        { UINT64_MAX - 16ULL, 64ULL, KIRA_BBOX_PAGE_4K, 0U }
    };
    tx.seg_count = 1U;
    tx.segs = bad_seg;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_ERR_SG_BOUNDS) {
        return -11;
    }

    /* Reject unaligned scatter-gather segment */
    const kira_bbox_sg_seg_t unaligned_seg[1] = {
        { 0x1000ULL, 0x4000ULL, KIRA_BBOX_PAGE_16K, 0U }
    };
    tx.segs = unaligned_seg;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_ERR_SG_BOUNDS) {
        return -12;
    }

    /* 5. 0-float INT8 Binder IPC anomaly scorer checks */
    kira_bbox_ipc_telemetry_t tel;
    kira_bbox_anomaly_score_t score;

    /* Normal traffic */
    memset(&tel, 0, sizeof(tel));
    tel.tx_per_window = 64U;
    tel.tx_window_limit = 256U;
    tel.fd_handle_count = 4U;
    tel.fd_handle_limit = 32U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous != 0U || score.threat_flags != KIRA_BBOX_THREAT_NONE) {
        return -13;
    }

    /* Transaction flood */
    memset(&tel, 0, sizeof(tel));
    tel.tx_per_window = 1024U;
    tel.tx_window_limit = 256U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_TX_FLOOD) == 0U) {
        return -14;
    }

    /* Invalid object / FD handle spray */
    memset(&tel, 0, sizeof(tel));
    tel.invalid_obj_count = 4U;
    tel.fd_handle_count = 96U;
    tel.fd_handle_limit = 32U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_HANDLE_SPRAY) == 0U) {
        return -15;
    }

    /* binderfs escape attempt */
    memset(&tel, 0, sizeof(tel));
    tel.binderfs_violations = 1U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_FS_ESCAPE) == 0U) {
        return -16;
    }

    return 0;
}

/*
 * Contract: kira_binderbox_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all BinderBox alignment, confinement, transport,
 *               and Layer-3 selftests pass.
 *   terminates: O(1) bounded test vectors.
 *   effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_selftest(void) {
    uint8_t elf[128];
    memset(elf, 0, sizeof(elf));
    elf[0] = 0x7FU; elf[1] = 'E'; elf[2] = 'L'; elf[3] = 'F';
    elf[4] = 2U;    elf[5] = 1U;  elf[6] = 1U;
    wr_le64(elf + 32U, 64U);
    wr_le16(elf + 54U, 56U);
    wr_le16(elf + 56U, 1U);

    /* PT_LOAD with 16 KiB alignment */
    wr_le32(elf + 64U + 0U, 1U); /* PT_LOAD */
    wr_le64(elf + 64U + 40U, KIRA_BBOX_PAGE_16K);
    wr_le64(elf + 64U + 48U, KIRA_BBOX_PAGE_16K);

    kira_bbox_profile_t prof;
    if (kira_bbox_audit_elf64_align(elf, sizeof(elf), KIRA_BBOX_PAGE_16K, &prof) != KIRA_BBOX_OK) {
        return -1;
    }
    if (!prof.page16k_ready || prof.min_load_align != KIRA_BBOX_PAGE_16K) {
        return -2;
    }

    /* 4 KiB-only ELF on 16 KiB host must fail closed */
    wr_le64(elf + 64U + 48U, KIRA_BBOX_PAGE_4K);
    if (kira_bbox_audit_elf64_align(elf, sizeof(elf), KIRA_BBOX_PAGE_16K, &prof) != KIRA_BBOX_ERR_ALIGN_4K_ONLY) {
        return -3;
    }

    /* binderfs path confinement */
    if (kira_bbox_validate_binderfs_path("/dev/binderfs/kira-waydroid") != KIRA_BBOX_OK) {
        return -4;
    }
    if (kira_bbox_validate_binderfs_path("/dev/binderfs/../kmem") != KIRA_BBOX_ERR_PATH_UNSAFE) {
        return -5;
    }

    /* Zero-copy threshold and 64 MiB parcel cap */
    uint32_t flags = 0U;
    if (kira_bbox_select_transport(8192U, &flags) != KIRA_BBOX_OK || flags != KIRA_BBOX_TF_MEMFD_ZC) {
        return -6;
    }
    if (kira_bbox_select_transport(KIRA_BBOX_MAX_PARCEL_BYTES + 1U, &flags) != KIRA_BBOX_ERR_PARCEL_LIMIT) {
        return -7;
    }

    if (kira_binderbox_layer3_selftest() != 0) {
        return -8;
    }

    return 0;
}
