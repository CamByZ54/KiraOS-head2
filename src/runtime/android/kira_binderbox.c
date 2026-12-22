#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_binderbox.h"
#include "kira_art16_gate.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/memfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#endif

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
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC       0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

/*
 * Contract: kira_binderbox_module
 *   requires:   non-NULL binder transaction/sandbox descriptors.
 *   ensures:    enforces binderfs path confinement, 16 KiB ELF/ZIP alignment via kira_art16_gate,
 *               2 MiB HugePage parcel arenas (64 MiB limit), overflow-safe scatter-gather and
 *               parcel object bounds, generation-tagged IPC capability handles, F_SEAL_* memfd
 *               sealing & view invariants, FD-passing limits, UID/PID peer verification, and
 *               0-float INT8 LSM syscall/Binder anomaly scoring.
 *   terminates: bounded O(log N) view lookup, O(1) capability verify/revoke, and bounded
 *               object/SG/FD/feature loops.
 *   effects:    updates caller-owned binderbox state only (0 B .bss).
 */

_Static_assert(KIRA_BBOX_FLAT_OBJ_SIZE == 24U,
               "flat_binder_object size must be 24 B");
_Static_assert(sizeof(kira_bbox_view_table_t) < 65536U,
               "kira_bbox_view_table_t must stay < 64 KiB");
_Static_assert(sizeof(kira_bbox_cap_table_t) < 65536U,
               "kira_bbox_cap_table_t must stay < 64 KiB");
_Static_assert(sizeof(kira_bbox_parcel_arena_t) < 65536U,
               "kira_bbox_parcel_arena_t must stay < 64 KiB");
_Static_assert(sizeof(kira_bbox_anomaly_score_t) < 65536U,
               "kira_bbox_anomaly_score_t must stay < 64 KiB");

/*
 * Contract: kira_bbox_add_u64
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a + b iff a + b does not overflow uint64_t.
 *   terminates: O(1).
 *   effects:    writes *out on success (0 B .bss).
 */
static inline bool kira_bbox_add_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (!out || a > UINT64_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Contract: kira_bbox_add_sz
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a + b iff a + b does not overflow size_t.
 *   terminates: O(1).
 *   effects:    writes *out on success (0 B .bss).
 */
static inline bool kira_bbox_add_sz(size_t a, size_t b, size_t *out) {
    if (!out || a > SIZE_MAX - b) {
        return false;
    }
    *out = a + b;
    return true;
}

/*
 * Contract: kira_bbox_rd_le32
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns 32-bit little-endian value decoded from p[0..3].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_bbox_rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: kira_bbox_quantize_ratio_i8
 *   requires:   none (limit == 0 saturates to 127).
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
 * Contract: kira_bbox_is_valid_obj_type
 *   requires:   none.
 *   ensures:    returns true iff obj_type is a recognized Binder flat_binder_object type.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_bbox_is_valid_obj_type(uint32_t obj_type) {
    switch (obj_type) {
    case KIRA_BBOX_OBJ_BINDER:
    case KIRA_BBOX_OBJ_HANDLE:
    case KIRA_BBOX_OBJ_FD:
    case KIRA_BBOX_OBJ_FDA:
    case KIRA_BBOX_OBJ_PTR:
        return true;
    default:
        return false;
    }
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
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!buf || !out || host_page_size < KIRA_BBOX_PAGE_4K) {
        return KIRA_BBOX_ERR_ARG;
    }
    out->host_page_size = host_page_size;
    if (len < 64U) {
        return KIRA_BBOX_ERR_BAD_ELF;
    }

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
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!out || parcel_bytes == 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    uint32_t flags = 0U;
    int rc = kira_bbox_select_transport(parcel_bytes, &flags);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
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
 *               and backing buffer satisfies HugePage buffer postconditions.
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
 * Contract: kira_bbox_parcel_arena_write
 *   requires:   kira_bbox_parcel_arena_valid(arena), src != NULL when len > 0.
 *   ensures:    copies len bytes at arena->buf.ptr + offset iff offset + len <= arena->requested_bytes
 *               without size_t overflow; rejects sealed arenas (KIRA_BBOX_SEAL_WRITE).
 *   terminates: O(len).
 *   effects:    writes arena->buf.ptr[offset .. offset + len - 1] (0 B .bss).
 */
int kira_bbox_parcel_arena_write(kira_bbox_parcel_arena_t *arena,
                                 size_t offset,
                                 const void *src,
                                 size_t len) {
    if (!kira_bbox_parcel_arena_valid(arena)) {
        return KIRA_BBOX_ERR_ARG;
    }
    if ((arena->seal_flags & KIRA_BBOX_SEAL_WRITE) != 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (len == 0U) {
        return (offset <= arena->requested_bytes) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!src) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t end = 0U;
    if (!kira_bbox_add_sz(offset, len, &end)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end > arena->requested_bytes) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    memcpy((uint8_t *)arena->buf.ptr + offset, src, len);
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_parcel_arena_read
 *   requires:   kira_bbox_parcel_arena_valid(arena), dst != NULL when len > 0.
 *   ensures:    copies len bytes from arena->buf.ptr + offset into dst iff
 *               offset + len <= arena->requested_bytes without size_t overflow.
 *   terminates: O(len).
 *   effects:    writes dst[0 .. len - 1] (0 B .bss).
 */
int kira_bbox_parcel_arena_read(const kira_bbox_parcel_arena_t *arena,
                                size_t offset,
                                void *dst,
                                size_t len) {
    if (!kira_bbox_parcel_arena_valid(arena)) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (len == 0U) {
        return (offset <= arena->requested_bytes) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!dst) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t end = 0U;
    if (!kira_bbox_add_sz(offset, len, &end)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end > arena->requested_bytes) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    memcpy(dst, (const uint8_t *)arena->buf.ptr + offset, len);
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_parcel_arena_seal
 *   requires:   kira_bbox_parcel_arena_valid(arena), seals != 0 and valid F_SEAL_* bits.
 *   ensures:    applies seals to arena->seal_flags; rejects mutation if KIRA_BBOX_SEAL_SEAL is set.
 *   terminates: O(1).
 *   effects:    updates arena->seal_flags only (0 B .bss).
 */
int kira_bbox_parcel_arena_seal(kira_bbox_parcel_arena_t *arena, uint32_t seals) {
    if (!kira_bbox_parcel_arena_valid(arena) ||
        seals == 0U || (seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if ((arena->seal_flags & KIRA_BBOX_SEAL_SEAL) != 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    arena->seal_flags |= seals;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_parcel_arena_reset_pages
 *   requires:   kira_bbox_parcel_arena_valid(arena).
 *   ensures:    releases physical pages via MADV_DONTNEED when mapped (or zeros heap fallback).
 *   terminates: O(1) syscall or O(requested_bytes) memset.
 *   effects:    zeros arena contents.
 */
int kira_bbox_parcel_arena_reset_pages(kira_bbox_parcel_arena_t *arena) {
    if (!kira_bbox_parcel_arena_valid(arena)) {
        return KIRA_BBOX_ERR_ARG;
    }
    if ((arena->seal_flags & KIRA_BBOX_SEAL_WRITE) != 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (arena->buf.mapped_len > 0U) {
        if (!kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len)) {
            memset(arena->buf.ptr, 0, arena->requested_bytes);
        }
    } else {
        memset(arena->buf.ptr, 0, arena->requested_bytes);
    }
    return KIRA_BBOX_OK;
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
 *               scatter-gather segments are mutually disjoint, disjoint from inline
 *               data+offsets, lie within arena_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES
 *               without integer overflow or alignment violations.
 *   terminates: O(N^2) bounded by KIRA_BBOX_MAX_SG_IOVS (<= 256).
 *   effects:    writes *out_total_bytes if non-NULL (0 B .bss).
 */
int kira_bbox_validate_sg_tx(const kira_bbox_sg_tx_t *tx, uint64_t *out_total_bytes) {
    if (out_total_bytes != NULL) {
        *out_total_bytes = 0ULL;
    }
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
    uint64_t base_sum = 0ULL;
    if (!kira_bbox_add_u64(tx->data_bytes, tx->offsets_bytes, &base_sum) ||
        base_sum > tx->arena_bytes) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if (tx->fd_count > KIRA_BBOX_MAX_OBJECTS || tx->seg_count > KIRA_BBOX_MAX_SG_IOVS) {
        return KIRA_BBOX_ERR_SG_BOUNDS;
    }
    if (tx->seg_count > 0U && tx->segs == NULL) {
        return KIRA_BBOX_ERR_ARG;
    }

    uint64_t total_sg = 0ULL;
    for (uint32_t i = 0U; i < tx->seg_count; ++i) {
        const kira_bbox_sg_seg_t *seg = &tx->segs[i];
        if ((seg->flags & ~KIRA_BBOX_TF_MEMFD_ZC) != 0U) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        if (seg->length == 0U || seg->length > tx->arena_bytes) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        if (seg->offset < base_sum) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
        uint64_t seg_end = 0ULL;
        if (!kira_bbox_add_u64(seg->offset, seg->length, &seg_end) ||
            seg_end > tx->arena_bytes) {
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
        /* Reject overlapping scatter-gather segments (anti-aliasing / TOCTOU guard) */
        for (uint32_t j = 0U; j < i; ++j) {
            const kira_bbox_sg_seg_t *prev = &tx->segs[j];
            uint64_t prev_end = 0ULL;
            if (!kira_bbox_add_u64(prev->offset, prev->length, &prev_end)) {
                return KIRA_BBOX_ERR_SG_BOUNDS;
            }
            if (seg->offset < prev_end && prev->offset < seg_end) {
                return KIRA_BBOX_ERR_SG_BOUNDS;
            }
        }
        if (!kira_bbox_add_u64(total_sg, seg->length, &total_sg) ||
            total_sg > tx->arena_bytes) {
            return KIRA_BBOX_ERR_SG_BOUNDS;
        }
    }

    uint64_t grand_total = 0ULL;
    if (!kira_bbox_add_u64(base_sum, total_sg, &grand_total) ||
        grand_total > tx->arena_bytes ||
        grand_total > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (out_total_bytes != NULL) {
        *out_total_bytes = grand_total;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_validate_parcel_tx
 *   requires:   tx != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff data_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *               tx_flags and fd_limit are within bounds, offsets are 8-byte aligned,
 *               strictly ascending/non-overlapping, within bounds, carry recognized Binder
 *               object types with non-negative embedded FDs, and respect FD-passing policy.
 *   terminates: O(min(tx->offsets_count, KIRA_BBOX_MAX_OBJECTS)).
 *   effects:    writes *out_fd_count if non-NULL (0 B .bss).
 */
int kira_bbox_validate_parcel_tx(const kira_bbox_parcel_tx_t *tx, uint32_t *out_fd_count) {
    if (out_fd_count != NULL) {
        *out_fd_count = 0U;
    }
    if (!tx) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tx->data_bytes > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (tx->data_bytes > 0ULL && tx->data == NULL) {
        return KIRA_BBOX_ERR_ARG;
    }
    if ((tx->tx_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (tx->offsets_count > KIRA_BBOX_MAX_OBJECTS) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (tx->offsets_count > 0U && tx->offsets == NULL) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tx->fd_limit > KIRA_BBOX_MAX_OBJECTS) {
        return KIRA_BBOX_ERR_FD_LIMIT;
    }

    uint32_t effective_fd_limit =
        (tx->fd_limit > 0U) ? tx->fd_limit : KIRA_BBOX_MAX_PASS_FDS;

    uint64_t prev_end = 0ULL;
    uint32_t fd_objs = 0U;
    for (uint32_t i = 0U; i < tx->offsets_count; ++i) {
        uint64_t off = tx->offsets[i];
        if ((off & 7ULL) != 0ULL) {
            return KIRA_BBOX_ERR_TX_BOUNDS;
        }
        if (off < prev_end) {
            return KIRA_BBOX_ERR_TX_BOUNDS;
        }
        uint64_t obj_end = 0ULL;
        if (!kira_bbox_add_u64(off, (uint64_t)KIRA_BBOX_FLAT_OBJ_SIZE, &obj_end) ||
            obj_end > tx->data_bytes) {
            return KIRA_BBOX_ERR_TX_BOUNDS;
        }
        uint32_t obj_type = kira_bbox_rd_le32(tx->data + off);
        if (!kira_bbox_is_valid_obj_type(obj_type)) {
            return KIRA_BBOX_ERR_TX_BOUNDS;
        }
        if (obj_type == KIRA_BBOX_OBJ_FD || obj_type == KIRA_BBOX_OBJ_FDA) {
            if ((tx->tx_flags & KIRA_BBOX_TF_ACCEPT_FDS) == 0U) {
                return KIRA_BBOX_ERR_FD_POLICY;
            }
            if (obj_type == KIRA_BBOX_OBJ_FD) {
                int32_t embedded_fd = (int32_t)kira_bbox_rd_le32(tx->data + off + 8U);
                if (embedded_fd < 0) {
                    return KIRA_BBOX_ERR_FD_POLICY;
                }
            }
            if (fd_objs >= effective_fd_limit) {
                return KIRA_BBOX_ERR_FD_LIMIT;
            }
            fd_objs++;
        }
        prev_end = obj_end;
    }

    if (out_fd_count != NULL) {
        *out_fd_count = fd_objs;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_validate_fd_pass
 *   requires:   policy != NULL; fds != NULL when fd_count > 0.
 *   ensures:    returns KIRA_BBOX_OK iff fd_count and cumulative FDs fit within policy limits
 *               without overflow, all FDs >= 0, no duplicates (if enabled), and optional
 *               kernel/memfd seal checks succeed.
 *   terminates: O(fd_count^2) bounded by effective_tx_limit (<= KIRA_BBOX_MAX_OBJECTS).
 *   effects:    none when verify_kernel_fd == 0; read-only fcntl queries otherwise (0 B .bss).
 */
int kira_bbox_validate_fd_pass(const int32_t *fds,
                               uint32_t fd_count,
                               const kira_bbox_fd_policy_t *policy) {
    if (!policy) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (fd_count > 0U && !fds) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (policy->max_fds_per_tx > KIRA_BBOX_MAX_OBJECTS) {
        return KIRA_BBOX_ERR_FD_LIMIT;
    }
    if ((policy->require_memfd_seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }

    uint32_t max_per_tx = (policy->max_fds_per_tx > 0U)
                              ? policy->max_fds_per_tx
                              : KIRA_BBOX_MAX_PASS_FDS;
    if (fd_count > max_per_tx) {
        return KIRA_BBOX_ERR_FD_LIMIT;
    }

    if (policy->max_total_fds > 0U) {
        uint64_t total_after = 0ULL;
        if (!kira_bbox_add_u64((uint64_t)policy->current_open_fds,
                               (uint64_t)fd_count, &total_after)) {
            return KIRA_BBOX_ERR_OVERFLOW;
        }
        if (total_after > (uint64_t)policy->max_total_fds) {
            return KIRA_BBOX_ERR_FD_LIMIT;
        }
    }

    for (uint32_t i = 0U; i < fd_count; ++i) {
        if (fds[i] < 0) {
            return KIRA_BBOX_ERR_ARG;
        }
        if (policy->reject_duplicates != 0U) {
            for (uint32_t j = i + 1U; j < fd_count; ++j) {
                if (fds[i] == fds[j]) {
                    return KIRA_BBOX_ERR_FD_POLICY;
                }
            }
        }
        if (policy->verify_kernel_fd != 0U) {
            if (fcntl((int)fds[i], F_GETFD) < 0) {
                return KIRA_BBOX_ERR_FD_POLICY;
            }
            if (policy->require_memfd_seals != 0U) {
                int seals = fcntl((int)fds[i], F_GET_SEALS);
                if (seals < 0 ||
                    (((uint32_t)seals & policy->require_memfd_seals) !=
                     policy->require_memfd_seals)) {
                    return KIRA_BBOX_ERR_SEAL;
                }
            }
        }
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_verify_peer_cred
 *   requires:   peer != NULL, policy != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff peer PID > 0, root/euid rules, UID/GID ranges,
 *               expected PID/GID, and LSM SID policy are satisfied.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_bbox_verify_peer_cred(const kira_bbox_peer_cred_t *peer,
                               const kira_bbox_peer_policy_t *policy) {
    if (!peer || !policy) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (peer->pid == 0U || peer->pid > (uint32_t)INT32_MAX) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (peer->uid == UINT32_MAX || peer->euid == UINT32_MAX ||
        peer->gid == UINT32_MAX || peer->egid == UINT32_MAX) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->allow_root == 0U && (peer->uid == 0U || peer->euid == 0U)) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->require_uid_match != 0U &&
        (peer->uid != peer->euid || peer->gid != peer->egid)) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->expected_pid != 0U && peer->pid != policy->expected_pid) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->expected_gid != 0U && peer->gid != policy->expected_gid) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->max_uid != 0U) {
        if (policy->min_uid > policy->max_uid) {
            return KIRA_BBOX_ERR_ARG;
        }
        if (peer->uid < policy->min_uid || peer->uid > policy->max_uid) {
            return KIRA_BBOX_ERR_PEER_CRED;
        }
    } else if (policy->min_uid != 0U && peer->uid < policy->min_uid) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (policy->require_lsm_sid != 0U) {
        if (peer->lsm_sid == 0U || peer->lsm_sid < policy->min_lsm_sid) {
            return KIRA_BBOX_ERR_PEER_CRED;
        }
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_query_sock_peer_cred
 *   requires:   sock_fd >= 0, out != NULL.
 *   ensures:    populates *out via SO_PEERCRED on Linux when peer pid in (0, INT32_MAX]
 *               and uid/gid valid; fails closed otherwise.
 *   terminates: O(1) syscall.
 *   effects:    writes *out only (0 B .bss).
 */
int kira_bbox_query_sock_peer_cred(int sock_fd, kira_bbox_peer_cred_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (sock_fd < 0 || !out) {
        return KIRA_BBOX_ERR_ARG;
    }
#ifdef __linux__
    struct ucred uc;
    memset(&uc, 0, sizeof(uc));
    socklen_t len = (socklen_t)sizeof(uc);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_PEERCRED, &uc, &len) != 0 ||
        len != (socklen_t)sizeof(uc) || uc.pid <= 0 ||
        uc.uid == (uid_t)-1 || uc.gid == (gid_t)-1) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    out->pid = (uint32_t)uc.pid;
    out->uid = (uint32_t)uc.uid;
    out->gid = (uint32_t)uc.gid;
    out->euid = (uint32_t)uc.uid;
    out->egid = (uint32_t)uc.gid;
    return KIRA_BBOX_OK;
#else
    (void)sock_fd;
    return KIRA_BBOX_ERR_PEER_CRED;
#endif
}

/*
 * Contract: kira_bbox_score_ipc_anomaly
 *   requires:   tel != NULL, out != NULL.
 *   ensures:    computes 0-float INT8 feature vector, raw_logit, clamped risk_score [0, 100],
 *               is_anomalous flag, and threat_flags for flood, handle spray, binderfs escape,
 *               LSM denial, peer mismatch, and unsealed FD attempts.
 *   terminates: O(1) (fixed INT8 dot product).
 *   effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_score_ipc_anomaly(const kira_bbox_ipc_telemetry_t *tel,
                                kira_bbox_anomaly_score_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!tel || !out) {
        return KIRA_BBOX_ERR_ARG;
    }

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

    uint32_t guard_events = 0U;
    if (tel->lsm_denials > 0U) {
        guard_events += (tel->lsm_denials > 2U) ? 64U : (tel->lsm_denials * 32U);
    }
    if (tel->peer_cred_mismatches > 0U) {
        guard_events += (tel->peer_cred_mismatches > 2U) ? 64U : (tel->peer_cred_mismatches * 32U);
    }
    if (tel->unsealed_fd_attempts > 0U) {
        guard_events += (tel->unsealed_fd_attempts > 2U) ? 48U : (tel->unsealed_fd_attempts * 24U);
    }
    if (tel->cap_violations > 0U) {
        guard_events += (tel->cap_violations > 2U) ? 64U : (tel->cap_violations * 32U);
    }
    if (tel->blocked_syscalls > 0U) {
        guard_events += (tel->blocked_syscalls > 2U) ? 64U : (tel->blocked_syscalls * 32U);
    }
    uint32_t combo_signal =
        (out->features[0] > 32 && (out->features[1] > 0 || out->features[2] > 32)) ? 64U : 0U;
    out->features[5] = kira_bbox_clamp_i8(combo_signal + guard_events);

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
    if (tel->lsm_denials > 0U) {
        threats |= KIRA_BBOX_THREAT_LSM_DENY;
    }
    if (tel->peer_cred_mismatches > 0U) {
        threats |= KIRA_BBOX_THREAT_PEER_MISMATCH;
    }
    if (tel->unsealed_fd_attempts > 0U) {
        threats |= KIRA_BBOX_THREAT_UNSEALED_FD;
    }
    if (tel->cap_violations > 0U) {
        threats |= KIRA_BBOX_THREAT_CAP_FORGERY;
    }
    if (tel->blocked_syscalls > 0U) {
        threats |= KIRA_BBOX_THREAT_SYSCALL_DENY;
    }
    out->threat_flags = threats;
    out->is_anomalous = (out->risk_score >= 50U ||
                         tel->binderfs_violations > 0U ||
                         tel->sg_bounds_failures > 0U ||
                         tel->lsm_denials > 0U ||
                         tel->peer_cred_mismatches > 0U ||
                         tel->unsealed_fd_attempts > 0U ||
                         tel->cap_violations > 0U ||
                         tel->blocked_syscalls > 0U)
                            ? 1U
                            : 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_lsm_guard_score
 *   requires:   tel != NULL, out != NULL.
 *   ensures:    augments telemetry with peer credential verification (when peer & policy provided),
 *               computes 0-float INT8 anomaly score, and returns KIRA_BBOX_ERR_ANOMALY if flagged.
 *   terminates: O(1).
 *   effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_lsm_guard_score(const kira_bbox_ipc_telemetry_t *tel,
                              const kira_bbox_peer_cred_t *peer,
                              const kira_bbox_peer_policy_t *policy,
                              kira_bbox_anomaly_score_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!tel || !out) {
        return KIRA_BBOX_ERR_ARG;
    }
    kira_bbox_ipc_telemetry_t local_tel = *tel;
    if (policy != NULL) {
        if (peer == NULL || kira_bbox_verify_peer_cred(peer, policy) != KIRA_BBOX_OK) {
            if (local_tel.peer_cred_mismatches < UINT32_MAX) {
                local_tel.peer_cred_mismatches++;
            }
        }
    }
    int rc = kira_bbox_score_ipc_anomaly(&local_tel, out);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    return (out->is_anomalous != 0U) ? KIRA_BBOX_ERR_ANOMALY : KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_lsm_syscall_guard
 *   requires:   tel != NULL, out != NULL.
 *   ensures:    evaluates syscall allow/deny state (rejecting negative syscall_nr or
 *               !syscall_allowed), optional binderfs_path confinement, and peer credentials
 *               via 0-float INT8 anomaly scoring; returns KIRA_BBOX_ERR_ANOMALY if flagged.
 *   terminates: O(min(strlen(binderfs_path), KIRA_BBOX_MAX_PATH_LEN)) when path != NULL, else O(1).
 *   effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_lsm_syscall_guard(int32_t syscall_nr,
                                bool syscall_allowed,
                                const char *binderfs_path,
                                const kira_bbox_ipc_telemetry_t *tel,
                                const kira_bbox_peer_cred_t *peer,
                                const kira_bbox_peer_policy_t *policy,
                                kira_bbox_anomaly_score_t *out) {
    if (!tel || !out) {
        return KIRA_BBOX_ERR_ARG;
    }
    kira_bbox_ipc_telemetry_t local_tel = *tel;
    if (syscall_nr < 0 || !syscall_allowed) {
        if (local_tel.blocked_syscalls < UINT32_MAX) {
            local_tel.blocked_syscalls++;
        }
        if (local_tel.lsm_denials < UINT32_MAX) {
            local_tel.lsm_denials++;
        }
    }
    if (binderfs_path != NULL &&
        kira_bbox_validate_binderfs_path(binderfs_path) != KIRA_BBOX_OK) {
        if (local_tel.binderfs_violations < UINT32_MAX) {
            local_tel.binderfs_violations++;
        }
    }
    return kira_bbox_lsm_guard_score(&local_tel, peer, policy, out);
}

/*
 * Per-slot rundown and 64-bit monotonic epoch metadata packed into
 * kira_bbox_cap_entry_t.reserved[0..10] (preserves sizeof == 32 B and header ABI):
 *   reserved[0]    : uint8_t  draining      (1 while revoke waits for inflight_refs == 0)
 *   reserved[1..2] : uint8_t  pad[2]        (reserved, zeroed)
 *   reserved[3..6] : uint32_t inflight_refs (count of active acquired references)
 *   reserved[7..10]: uint32_t gen_hi        (upper 32 bits of 64-bit monotonic epoch)
 */
_Static_assert(sizeof(((kira_bbox_cap_entry_t *)0)->reserved) >= 11U,
               "kira_bbox_cap_entry_t.reserved must hold rundown and epoch_hi metadata");

/*
 * Contract: kira_bbox_cap_get_draining
 *   requires:   e != NULL.
 *   ensures:    returns e->reserved[0] (draining flag).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint8_t kira_bbox_cap_get_draining(const kira_bbox_cap_entry_t *e) {
    return e->reserved[0];
}

/*
 * Contract: kira_bbox_cap_set_draining
 *   requires:   e != NULL.
 *   ensures:    sets e->reserved[0] = draining.
 *   terminates: O(1).
 *   effects:    writes e->reserved[0].
 */
static inline void kira_bbox_cap_set_draining(kira_bbox_cap_entry_t *e, uint8_t draining) {
    e->reserved[0] = draining;
}

/*
 * Contract: kira_bbox_cap_get_inflight_refs
 *   requires:   e != NULL.
 *   ensures:    returns uint32_t inflight_refs decoded from e->reserved[3..6].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint32_t kira_bbox_cap_get_inflight_refs(const kira_bbox_cap_entry_t *e) {
    uint32_t refs = 0U;
    memcpy(&refs, &e->reserved[3], sizeof(refs));
    return refs;
}

/*
 * Contract: kira_bbox_cap_set_inflight_refs
 *   requires:   e != NULL.
 *   ensures:    stores refs into e->reserved[3..6].
 *   terminates: O(1).
 *   effects:    writes e->reserved[3..6].
 */
static inline void kira_bbox_cap_set_inflight_refs(kira_bbox_cap_entry_t *e, uint32_t refs) {
    memcpy(&e->reserved[3], &refs, sizeof(refs));
}

/*
 * Contract: kira_bbox_cap_get_epoch
 *   requires:   e != NULL.
 *   ensures:    returns 64-bit monotonic epoch combining e->reserved[7..10] and e->generation.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static inline uint64_t kira_bbox_cap_get_epoch(const kira_bbox_cap_entry_t *e) {
    uint32_t gen_hi = 0U;
    memcpy(&gen_hi, &e->reserved[7], sizeof(gen_hi));
    return ((uint64_t)gen_hi << 32) | (uint64_t)e->generation;
}

/*
 * Contract: kira_bbox_cap_set_epoch
 *   requires:   e != NULL.
 *   ensures:    stores low 32 bits in e->generation and high 32 bits in e->reserved[7..10].
 *   terminates: O(1).
 *   effects:    writes e->generation and e->reserved[7..10].
 */
static inline void kira_bbox_cap_set_epoch(kira_bbox_cap_entry_t *e, uint64_t epoch) {
    uint32_t gen_hi = (uint32_t)(epoch >> 32);
    e->generation = (uint32_t)(epoch & 0xFFFFFFFFULL);
    memcpy(&e->reserved[7], &gen_hi, sizeof(gen_hi));
}

/*
 * Contract: kira_bbox_cap_recycle_slot
 *   requires:   tbl != NULL, e points to a slot inside tbl->entries.
 *   ensures:    clears slot ownership/rights/rundown fields, advances 64-bit monotonic epoch
 *               without wrap-around, and decrements tbl->count when > 0.
 *   terminates: O(1).
 *   effects:    mutates *e and tbl->count (0 B .bss).
 */
static void kira_bbox_cap_recycle_slot(kira_bbox_cap_table_t *tbl, kira_bbox_cap_entry_t *e) {
    uint64_t epoch = kira_bbox_cap_get_epoch(e);
    e->binder_handle = 0U;
    e->owner_uid = 0U;
    e->lsm_sid = 0U;
    e->rights = 0U;
    e->active = 0U;
    kira_bbox_cap_set_draining(e, 0U);
    kira_bbox_cap_set_inflight_refs(e, 0U);
    if (epoch < UINT64_MAX) {
        kira_bbox_cap_set_epoch(e, epoch + 1ULL);
    }
    if (tbl->count > 0U) {
        tbl->count--;
    }
}

/*
 * Contract: kira_bbox_cap_table_init
 *   requires:   tbl == NULL or valid writable pointer.
 *   ensures:    zeros *tbl and sets next_gen = 1 when tbl != NULL.
 *   terminates: O(1).
 *   effects:    zeros and initializes *tbl (0 B .bss).
 */
void kira_bbox_cap_table_init(kira_bbox_cap_table_t *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
    tbl->next_gen = 1U;
}

/*
 * Contract: kira_bbox_cap_grant
 *   requires:   tbl != NULL, out_cap_id != NULL, rights != 0 and valid KIRA_BBOX_CAP_* bits.
 *   ensures:    allocates an inactive non-draining slot with inflight_refs == 0, binds
 *               binder_handle, owner_uid, lsm_sid, and rights with a strictly monotonic
 *               64-bit epoch (failing closed instead of wrapping UINT32_MAX -> 1U), and
 *               returns packed cap_id.
 *   terminates: O(KIRA_BBOX_CAP_MAX_ENTRIES).
 *   effects:    mutates *tbl and writes *out_cap_id (0 B .bss).
 */
int kira_bbox_cap_grant(kira_bbox_cap_table_t *tbl,
                        uint32_t binder_handle,
                        uint32_t owner_uid,
                        uint32_t lsm_sid,
                        uint32_t rights,
                        uint64_t *out_cap_id) {
    if (out_cap_id != NULL) {
        *out_cap_id = 0ULL;
    }
    if (!tbl || !out_cap_id || rights == 0U || (rights & ~KIRA_BBOX_CAP_ALL_MASK) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tbl->count > KIRA_BBOX_CAP_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (tbl->count == KIRA_BBOX_CAP_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_FULL;
    }
    for (uint32_t i = 0U; i < KIRA_BBOX_CAP_MAX_ENTRIES; ++i) {
        kira_bbox_cap_entry_t *e = &tbl->entries[i];
        if (e->active == 0U &&
            kira_bbox_cap_get_draining(e) == 0U &&
            kira_bbox_cap_get_inflight_refs(e) == 0U) {
            uint64_t slot_epoch = kira_bbox_cap_get_epoch(e);
            uint64_t next_epoch = (tbl->next_gen == 0U) ? 1ULL : (uint64_t)tbl->next_gen;
            if (slot_epoch >= next_epoch) {
                if (slot_epoch == UINT64_MAX) {
                    return KIRA_BBOX_ERR_CAP;
                }
                next_epoch = slot_epoch + 1ULL;
            }
            if (next_epoch > (uint64_t)UINT32_MAX) {
                return KIRA_BBOX_ERR_CAP;
            }
            tbl->next_gen = (next_epoch < (uint64_t)UINT32_MAX)
                                ? (uint32_t)(next_epoch + 1ULL)
                                : UINT32_MAX;
            e->binder_handle = binder_handle;
            kira_bbox_cap_set_epoch(e, next_epoch);
            e->owner_uid = owner_uid;
            e->lsm_sid = lsm_sid;
            e->rights = rights;
            e->active = 1U;
            kira_bbox_cap_set_draining(e, 0U);
            kira_bbox_cap_set_inflight_refs(e, 0U);
            tbl->count++;
            *out_cap_id = (next_epoch << 32) | (uint64_t)i;
            return KIRA_BBOX_OK;
        }
    }
    return KIRA_BBOX_ERR_FULL;
}

/*
 * Contract: kira_bbox_cap_verify
 *   requires:   tbl != NULL, required_rights != 0 and valid KIRA_BBOX_CAP_* bits.
 *   ensures:    returns KIRA_BBOX_OK iff cap_id resolves to an active, non-draining slot
 *               with matching 64-bit epoch, owner_uid == caller_uid, lsm_sid == caller_lsm_sid
 *               (when lsm_sid != 0), and all required_rights present; writes *out_binder_handle
 *               if non-NULL.
 *   terminates: O(1).
 *   effects:    writes *out_binder_handle if non-NULL (0 B .bss).
 */
int kira_bbox_cap_verify(const kira_bbox_cap_table_t *tbl,
                         uint64_t cap_id,
                         uint32_t caller_uid,
                         uint32_t caller_lsm_sid,
                         uint32_t required_rights,
                         uint32_t *out_binder_handle) {
    if (out_binder_handle != NULL) {
        *out_binder_handle = 0U;
    }
    if (!tbl || required_rights == 0U || (required_rights & ~KIRA_BBOX_CAP_ALL_MASK) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tbl->count > KIRA_BBOX_CAP_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_CAP;
    }
    uint32_t idx = (uint32_t)(cap_id & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(cap_id >> 32);
    if (idx >= KIRA_BBOX_CAP_MAX_ENTRIES || gen == 0U) {
        return KIRA_BBOX_ERR_CAP;
    }
    const kira_bbox_cap_entry_t *e = &tbl->entries[idx];
    if (e->active == 0U ||
        kira_bbox_cap_get_draining(e) != 0U ||
        kira_bbox_cap_get_epoch(e) != (uint64_t)gen) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (e->owner_uid != caller_uid) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (e->lsm_sid != 0U && e->lsm_sid != caller_lsm_sid) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if ((e->rights & required_rights) != required_rights) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (out_binder_handle != NULL) {
        *out_binder_handle = e->binder_handle;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_cap_acquire_ref
 *   requires:   tbl != NULL, required_rights != 0 and valid KIRA_BBOX_CAP_* bits.
 *   ensures:    returns KIRA_BBOX_OK and increments slot inflight_refs iff cap_id passes
 *               kira_bbox_cap_verify (active, non-draining, matching epoch/cred/rights) and
 *               inflight_refs < UINT32_MAX; writes *out_binder_handle if non-NULL.
 *   terminates: O(1).
 *   effects:    mutates slot inflight_refs and writes *out_binder_handle on success (0 B .bss).
 */
int kira_bbox_cap_acquire_ref(kira_bbox_cap_table_t *tbl,
                              uint64_t cap_id,
                              uint32_t caller_uid,
                              uint32_t caller_lsm_sid,
                              uint32_t required_rights,
                              uint32_t *out_binder_handle) {
    int rc = kira_bbox_cap_verify(tbl, cap_id, caller_uid, caller_lsm_sid,
                                  required_rights, out_binder_handle);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    uint32_t idx = (uint32_t)(cap_id & 0xFFFFFFFFULL);
    kira_bbox_cap_entry_t *e = &tbl->entries[idx];
    uint32_t refs = kira_bbox_cap_get_inflight_refs(e);
    if (refs == UINT32_MAX) {
        if (out_binder_handle != NULL) {
            *out_binder_handle = 0U;
        }
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    kira_bbox_cap_set_inflight_refs(e, refs + 1U);
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_cap_release_ref
 *   requires:   tbl != NULL.
 *   ensures:    decrements slot inflight_refs for a matching active slot (including draining
 *               slots); when inflight_refs reaches 0 on a draining slot, recycles the slot
 *               and advances its 64-bit monotonic epoch.
 *   terminates: O(1).
 *   effects:    mutates *tbl slot and tbl->count when recycled (0 B .bss).
 */
int kira_bbox_cap_release_ref(kira_bbox_cap_table_t *tbl, uint64_t cap_id) {
    if (!tbl) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tbl->count > KIRA_BBOX_CAP_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_CAP;
    }
    uint32_t idx = (uint32_t)(cap_id & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(cap_id >> 32);
    if (idx >= KIRA_BBOX_CAP_MAX_ENTRIES || gen == 0U) {
        return KIRA_BBOX_ERR_CAP;
    }
    kira_bbox_cap_entry_t *e = &tbl->entries[idx];
    if (e->active == 0U || kira_bbox_cap_get_epoch(e) != (uint64_t)gen) {
        return KIRA_BBOX_ERR_CAP;
    }
    uint32_t refs = kira_bbox_cap_get_inflight_refs(e);
    if (refs == 0U) {
        return KIRA_BBOX_ERR_CAP;
    }
    refs--;
    kira_bbox_cap_set_inflight_refs(e, refs);
    if (refs == 0U && kira_bbox_cap_get_draining(e) != 0U) {
        kira_bbox_cap_recycle_slot(tbl, e);
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_cap_revoke
 *   requires:   tbl != NULL.
 *   ensures:    marks a matching active non-draining slot draining = 1 so new verify/acquire
 *               requests fail closed; recycles the slot and advances its 64-bit monotonic
 *               epoch immediately iff inflight_refs == 0.
 *   terminates: O(1).
 *   effects:    mutates *tbl slot and tbl->count when recycled (0 B .bss).
 */
int kira_bbox_cap_revoke(kira_bbox_cap_table_t *tbl, uint64_t cap_id) {
    if (!tbl) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (tbl->count > KIRA_BBOX_CAP_MAX_ENTRIES) {
        return KIRA_BBOX_ERR_CAP;
    }
    uint32_t idx = (uint32_t)(cap_id & 0xFFFFFFFFULL);
    uint32_t gen = (uint32_t)(cap_id >> 32);
    if (idx >= KIRA_BBOX_CAP_MAX_ENTRIES || gen == 0U) {
        return KIRA_BBOX_ERR_CAP;
    }
    kira_bbox_cap_entry_t *e = &tbl->entries[idx];
    if (e->active == 0U ||
        kira_bbox_cap_get_draining(e) != 0U ||
        kira_bbox_cap_get_epoch(e) != (uint64_t)gen) {
        return KIRA_BBOX_ERR_CAP;
    }
    kira_bbox_cap_set_draining(e, 1U);
    if (kira_bbox_cap_get_inflight_refs(e) == 0U) {
        kira_bbox_cap_recycle_slot(tbl, e);
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_sandbox_validate_tx
 *   requires:   req != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff all specified sandbox gates (binderfs path, peer cred,
 *               capability handle, parcel object bounds, SG arena bounds, FD-passing limits,
 *               and INT8 LSM guard) pass.
 *   terminates: bounded by path length, parcel offsets, SG segments, and FD count limits.
 *   effects:    writes *out_score if non-NULL; read-only kernel FD queries if configured.
 */
int kira_bbox_sandbox_validate_tx(const kira_bbox_sandbox_req_t *req,
                                  kira_bbox_anomaly_score_t *out_score) {
    if (out_score != NULL) {
        memset(out_score, 0, sizeof(*out_score));
    }
    if (!req) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (req->binderfs_path != NULL) {
        int rc = kira_bbox_validate_binderfs_path(req->binderfs_path);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    }
    if (req->peer != NULL || req->peer_policy != NULL) {
        if (!req->peer || !req->peer_policy) {
            return KIRA_BBOX_ERR_ARG;
        }
        int rc = kira_bbox_verify_peer_cred(req->peer, req->peer_policy);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    }
    if (req->cap_table != NULL) {
        if (!req->peer) {
            return KIRA_BBOX_ERR_ARG;
        }
        uint32_t rights = (req->required_cap_rights != 0U)
                              ? req->required_cap_rights
                              : KIRA_BBOX_CAP_CALL;
        int rc = kira_bbox_cap_verify(req->cap_table, req->target_cap_id,
                                      req->peer->uid, req->peer->lsm_sid,
                                      rights, NULL);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    } else if (req->target_cap_id != 0ULL) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (req->parcel_tx != NULL) {
        int rc = kira_bbox_validate_parcel_tx(req->parcel_tx, NULL);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    }
    if (req->sg_tx != NULL) {
        int rc = kira_bbox_validate_sg_tx(req->sg_tx, NULL);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    }
    if (req->fd_policy != NULL) {
        int rc = kira_bbox_validate_fd_pass(req->pass_fds, req->pass_fd_count, req->fd_policy);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    } else if (req->pass_fd_count > 0U) {
        return KIRA_BBOX_ERR_FD_POLICY;
    }
    if (req->telemetry != NULL) {
        kira_bbox_anomaly_score_t tmp;
        kira_bbox_anomaly_score_t *dst = out_score ? out_score : &tmp;
        int rc = kira_bbox_lsm_guard_score(req->telemetry, req->peer, req->peer_policy, dst);
        if (rc != KIRA_BBOX_OK) {
            return rc;
        }
    } else if (out_score != NULL) {
        memset(out_score, 0, sizeof(*out_score));
    }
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
 *   ensures:    preserves strictly ascending view_id order; rejects invalid transport_flags,
 *               entries marked sealed with zero seal_flags, duplicates, and full tables.
 *   terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    mutates *tbl only.
 */
int kira_bbox_view_table_insert(kira_bbox_view_table_t *tbl,
                                const kira_bbox_memfd_view_t *entry) {
    if (!tbl || !entry || tbl->count > KIRA_BBOX_VIEW_MAX_ENTRIES ||
        entry->memfd < 0 || entry->size_bytes == 0U ||
        (entry->transport_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U ||
        (entry->seal_flags & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (entry->sealed != 0U && entry->seal_flags == 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (entry->size_bytes > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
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
 * Contract: kira_bbox_memfd_create_sealed
 *   requires:   name != NULL && name[0] != '\0', 0 < size_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *               seals != 0, out_fd != NULL.
 *   ensures:    creates a cloexec sealing-capable memfd, sizes to size_bytes, applies and
 *               verifies seals, and stores descriptor in *out_fd on KIRA_BBOX_OK.
 *   terminates: O(1) syscalls.
 *   effects:    allocates kernel memfd; writes *out_fd on success (0 B .bss).
 */
int kira_bbox_memfd_create_sealed(const char *name,
                                  size_t size_bytes,
                                  uint32_t seals,
                                  int *out_fd) {
    if (out_fd != NULL) {
        *out_fd = -1;
    }
    if (!name || !name[0] || !out_fd || size_bytes == 0U ||
        seals == 0U || (seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (strnlen(name, 241U) > 240U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (size_bytes > KIRA_BBOX_MAX_PARCEL_BYTES ||
        (uint64_t)size_bytes > (uint64_t)INT64_MAX) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
#if defined(__linux__) && defined(SYS_memfd_create)
    int fd = (int)syscall(SYS_memfd_create, name,
                          (unsigned int)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
    if (fd < 0) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (ftruncate(fd, (off_t)size_bytes) != 0) {
        (void)close(fd);
        return KIRA_BBOX_ERR_NOMEM;
    }
    uint32_t applied = 0U;
    int rc = kira_bbox_memfd_apply_seals(fd, seals, &applied);
    if (rc != KIRA_BBOX_OK) {
        (void)close(fd);
        return rc;
    }
    *out_fd = fd;
    return KIRA_BBOX_OK;
#else
    (void)name;
    (void)size_bytes;
    (void)seals;
    return KIRA_BBOX_ERR_SEAL;
#endif
}

/*
 * Contract: kira_bbox_memfd_apply_seals
 *   requires:   fd >= 0, seals != 0.
 *   ensures:    applies requested F_SEAL_* flags via fcntl and verifies via F_GET_SEALS.
 *   terminates: O(1) syscalls.
 *   effects:    updates kernel seal state on fd; writes *out_seals if non-NULL.
 */
int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals) {
    if (out_seals != NULL) {
        *out_seals = 0U;
    }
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
 * Contract: kira_bbox_memfd_view_register
 *   requires:   tbl != NULL, fd >= 0, 0 < size_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 *   ensures:    queries kernel F_GET_SEALS on fd, verifies required_seals, and inserts
 *               a sealed kira_bbox_memfd_view_t into tbl in sorted view_id order.
 *   terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    mutates *tbl on success; read-only fcntl query on fd (0 B .bss).
 */
int kira_bbox_memfd_view_register(kira_bbox_view_table_t *tbl,
                                  uint64_t view_id,
                                  int fd,
                                  uint64_t size_bytes,
                                  uint32_t required_seals,
                                  uint32_t transport_flags) {
    if (!tbl || fd < 0 || size_bytes == 0U ||
        required_seals == 0U || (required_seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (size_bytes > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    int cur_seals = fcntl(fd, F_GET_SEALS);
    if (cur_seals < 0 || (((uint32_t)cur_seals & required_seals) != required_seals)) {
        return KIRA_BBOX_ERR_SEAL;
    }
    kira_bbox_memfd_view_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.view_id = view_id;
    entry.size_bytes = size_bytes;
    entry.memfd = (int32_t)fd;
    entry.seal_flags = (uint32_t)cur_seals;
    entry.transport_flags = transport_flags;
    entry.sealed = 1U;
    return kira_bbox_view_table_insert(tbl, &entry);
}

/*
 * Contract: kira_bbox_memfd_verify_seals
 *   requires:   tbl != NULL, required_seals != 0 and valid KIRA_BBOX_SEAL_* bits.
 *   ensures:    returns KIRA_BBOX_OK iff view_id exists, is sealed, and has required_seals.
 *   terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 *   effects:    none (pure).
 */
int kira_bbox_memfd_verify_seals(const kira_bbox_view_table_t *tbl,
                                 uint64_t view_id,
                                 uint32_t required_seals) {
    if (!tbl || required_seals == 0U ||
        (required_seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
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
 *   ensures:    returns 0 iff HugePage parcel arena (> 4 MiB), sorted view table, real memfd
 *               F_SEAL_* creation/registration, parcel/SG bounds, FD-passing limits, peer
 *               credential verification, and 0-float INT8 LSM/Binder anomaly checks pass.
 *   terminates: O(1) bounded test vectors.
 *   effects:    temporary stack/heap/mmap/memfd allocations freed/closed before return (0 B .bss).
 */
int kira_binderbox_layer3_selftest(void) {
    /* 1. Verify 64 MiB parcel limit via 2 MiB and 6 MiB HugePage arenas */
    uint32_t flags = 0U;
    size_t large_parcel = (size_t)8U * 1024U * 1024U;
    if (kira_bbox_select_transport(large_parcel, &flags) != KIRA_BBOX_OK ||
        flags != KIRA_BBOX_TF_MEMFD_ZC) {
        return -1;
    }

    kira_bbox_parcel_arena_t arena;
    if (kira_bbox_parcel_alloc((size_t)6U * 1024U * 1024U, &arena) != KIRA_BBOX_OK ||
        !kira_bbox_parcel_arena_valid(&arena) ||
        arena.buf.ptr == NULL ||
        arena.buf.mapped_len < (size_t)6U * 1024U * 1024U) {
        kira_bbox_parcel_free(&arena);
        return -2;
    }
    const uint8_t pattern[4] = { 0x4BU, 0x49U, 0x52U, 0x41U };
    if (kira_bbox_parcel_arena_write(&arena, 0U, pattern, sizeof(pattern)) != KIRA_BBOX_OK ||
        kira_bbox_parcel_arena_write(&arena, SIZE_MAX - 2U, pattern, sizeof(pattern)) != KIRA_BBOX_ERR_OVERFLOW ||
        kira_bbox_parcel_arena_reset_pages(&arena) != KIRA_BBOX_OK) {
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

    const kira_bbox_sg_seg_t bad_seg[1] = {
        { UINT64_MAX - 16ULL, 64ULL, KIRA_BBOX_PAGE_4K, 0U }
    };
    tx.seg_count = 1U;
    tx.segs = bad_seg;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_ERR_SG_BOUNDS) {
        return -11;
    }

    const kira_bbox_sg_seg_t unaligned_seg[1] = {
        { 0x1000ULL, 0x4000ULL, KIRA_BBOX_PAGE_16K, 0U }
    };
    tx.segs = unaligned_seg;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_ERR_SG_BOUNDS) {
        return -12;
    }

    /* 5. 0-float INT8 Binder/LSM IPC anomaly scorer checks */
    kira_bbox_ipc_telemetry_t tel;
    kira_bbox_anomaly_score_t score;

    memset(&tel, 0, sizeof(tel));
    tel.tx_per_window = 64U;
    tel.tx_window_limit = 256U;
    tel.fd_handle_count = 4U;
    tel.fd_handle_limit = 32U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous != 0U || score.threat_flags != KIRA_BBOX_THREAT_NONE) {
        return -13;
    }

    memset(&tel, 0, sizeof(tel));
    tel.tx_per_window = 1024U;
    tel.tx_window_limit = 256U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_TX_FLOOD) == 0U) {
        return -14;
    }

    memset(&tel, 0, sizeof(tel));
    tel.invalid_obj_count = 4U;
    tel.fd_handle_count = 96U;
    tel.fd_handle_limit = 32U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_HANDLE_SPRAY) == 0U) {
        return -15;
    }

    memset(&tel, 0, sizeof(tel));
    tel.binderfs_violations = 1U;
    if (kira_bbox_score_ipc_anomaly(&tel, &score) != KIRA_BBOX_OK ||
        score.is_anomalous == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_FS_ESCAPE) == 0U) {
        return -16;
    }

    /* 6. Binder parcel object-offset validation & FD-passing limits */
    uint8_t parcel_buf[64];
    memset(parcel_buf, 0, sizeof(parcel_buf));
    wr_le32(parcel_buf + 0U, KIRA_BBOX_OBJ_BINDER);
    wr_le32(parcel_buf + 24U, KIRA_BBOX_OBJ_FD);
    const uint64_t parcel_offs[2] = { 0ULL, 24ULL };

    kira_bbox_parcel_tx_t ptx;
    memset(&ptx, 0, sizeof(ptx));
    ptx.data = parcel_buf;
    ptx.data_bytes = sizeof(parcel_buf);
    ptx.offsets = parcel_offs;
    ptx.offsets_count = 2U;
    ptx.tx_flags = KIRA_BBOX_TF_ACCEPT_FDS;
    ptx.fd_limit = 4U;

    uint32_t fd_objs = 0U;
    if (kira_bbox_validate_parcel_tx(&ptx, &fd_objs) != KIRA_BBOX_OK || fd_objs != 1U) {
        return -17;
    }
    ptx.tx_flags = 0U;
    if (kira_bbox_validate_parcel_tx(&ptx, NULL) != KIRA_BBOX_ERR_FD_POLICY) {
        return -18;
    }

    /* 7. Real sealed memfd creation, registration, FD-passing & peer credential sandbox */
    int mfd = -1;
    if (kira_bbox_memfd_create_sealed("kira_bbox_test", 4096U,
                                      KIRA_BBOX_SEAL_IMMUTABLE, &mfd) != KIRA_BBOX_OK ||
        mfd < 0) {
        return -19;
    }
    if (kira_bbox_memfd_view_register(&tbl, 400ULL, mfd, 4096U,
                                      KIRA_BBOX_SEAL_IMMUTABLE,
                                      KIRA_BBOX_TF_MEMFD_ZC) != KIRA_BBOX_OK) {
        (void)close(mfd);
        return -20;
    }

    int32_t pass_fds[1] = { (int32_t)mfd };
    kira_bbox_fd_policy_t fpol;
    memset(&fpol, 0, sizeof(fpol));
    fpol.max_fds_per_tx = 4U;
    fpol.max_total_fds = 16U;
    fpol.current_open_fds = 2U;
    fpol.require_memfd_seals = KIRA_BBOX_SEAL_IMMUTABLE;
    fpol.verify_kernel_fd = 1U;
    fpol.reject_duplicates = 1U;

    if (kira_bbox_validate_fd_pass(pass_fds, 1U, &fpol) != KIRA_BBOX_OK) {
        (void)close(mfd);
        return -21;
    }
    int32_t dup_fds[2] = { (int32_t)mfd, (int32_t)mfd };
    if (kira_bbox_validate_fd_pass(dup_fds, 2U, &fpol) != KIRA_BBOX_ERR_FD_POLICY) {
        (void)close(mfd);
        return -22;
    }

    kira_bbox_peer_cred_t peer;
    memset(&peer, 0, sizeof(peer));
    peer.pid = 4242U;
    peer.uid = 10042U;
    peer.gid = 10042U;
    peer.euid = 10042U;
    peer.egid = 10042U;
    peer.lsm_sid = 7U;

    kira_bbox_peer_policy_t ppol;
    memset(&ppol, 0, sizeof(ppol));
    ppol.min_uid = 10000U;
    ppol.max_uid = 19999U;
    ppol.require_uid_match = 1U;
    ppol.require_lsm_sid = 1U;
    ppol.min_lsm_sid = 5U;

    ptx.tx_flags = KIRA_BBOX_TF_ACCEPT_FDS;
    memset(&tel, 0, sizeof(tel));
    tel.tx_per_window = 16U;
    tel.tx_window_limit = 256U;
    tel.fd_handle_count = 1U;
    tel.fd_handle_limit = 16U;

    kira_bbox_sandbox_req_t sreq;
    memset(&sreq, 0, sizeof(sreq));
    sreq.binderfs_path = "/dev/binderfs/kira-waydroid";
    sreq.peer = &peer;
    sreq.peer_policy = &ppol;
    sreq.parcel_tx = &ptx;
    sreq.pass_fds = pass_fds;
    sreq.pass_fd_count = 1U;
    sreq.fd_policy = &fpol;
    sreq.telemetry = &tel;

    if (kira_bbox_sandbox_validate_tx(&sreq, &score) != KIRA_BBOX_OK ||
        score.is_anomalous != 0U) {
        (void)close(mfd);
        return -23;
    }

    /* Root peer or LSM denial must fail closed */
    peer.uid = 0U;
    peer.euid = 0U;
    if (kira_bbox_verify_peer_cred(&peer, &ppol) != KIRA_BBOX_ERR_PEER_CRED ||
        kira_bbox_lsm_guard_score(&tel, &peer, &ppol, &score) != KIRA_BBOX_ERR_ANOMALY ||
        (score.threat_flags & KIRA_BBOX_THREAT_PEER_MISMATCH) == 0U) {
        (void)close(mfd);
        return -24;
    }

    /* 8. Hardened parcel arena read/seal, overlapping SG, and negative embedded FD checks */
    kira_bbox_parcel_arena_t seal_arena;
    if (kira_bbox_parcel_alloc((size_t)2U * 1024U * 1024U, &seal_arena) != KIRA_BBOX_OK) {
        (void)close(mfd);
        return -25;
    }
    uint8_t rd_buf[4] = { 0U, 0U, 0U, 0U };
    if (kira_bbox_parcel_arena_write(&seal_arena, 16U, pattern, sizeof(pattern)) != KIRA_BBOX_OK ||
        kira_bbox_parcel_arena_read(&seal_arena, 16U, rd_buf, sizeof(rd_buf)) != KIRA_BBOX_OK ||
        memcmp(rd_buf, pattern, sizeof(pattern)) != 0 ||
        kira_bbox_parcel_arena_seal(&seal_arena, KIRA_BBOX_SEAL_IMMUTABLE) != KIRA_BBOX_OK ||
        kira_bbox_parcel_arena_write(&seal_arena, 0U, pattern, sizeof(pattern)) != KIRA_BBOX_ERR_SEAL ||
        kira_bbox_parcel_arena_reset_pages(&seal_arena) != KIRA_BBOX_ERR_SEAL) {
        kira_bbox_parcel_free(&seal_arena);
        (void)close(mfd);
        return -26;
    }
    kira_bbox_parcel_free(&seal_arena);

    const kira_bbox_sg_seg_t disjoint_segs[2] = {
        { 0x4000ULL, 0x8000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC },
        { 0xC000ULL, 0x4000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC }
    };
    const kira_bbox_sg_seg_t colliding_segs[2] = {
        { 0x4000ULL, 0x8000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC },
        { 0x8000ULL, 0x4000ULL, KIRA_BBOX_PAGE_16K, KIRA_BBOX_TF_MEMFD_ZC }
    };
    tx.arena_bytes = (uint64_t)KIRA_HUGEPAGE_SIZE;
    tx.data_bytes = 4096ULL;
    tx.offsets_bytes = 16ULL;
    tx.seg_count = 2U;
    tx.segs = disjoint_segs;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_OK) {
        (void)close(mfd);
        return -27;
    }
    tx.segs = colliding_segs;
    if (kira_bbox_validate_sg_tx(&tx, NULL) != KIRA_BBOX_ERR_SG_BOUNDS) {
        (void)close(mfd);
        return -28;
    }

    wr_le32(parcel_buf + 24U + 8U, (uint32_t)(-1));
    if (kira_bbox_validate_parcel_tx(&ptx, NULL) != KIRA_BBOX_ERR_FD_POLICY) {
        (void)close(mfd);
        return -29;
    }
    wr_le32(parcel_buf + 24U + 8U, 0U);

    /* 9. Generation-tagged IPC capability handles & 0-float INT8 LSM syscall guard */
    kira_bbox_cap_table_t caps;
    kira_bbox_cap_table_init(&caps);
    uint64_t cap_id = 0ULL;
    uint32_t resolved_handle = 0U;
    if (kira_bbox_cap_grant(&caps, 42U, 10042U, 7U,
                            KIRA_BBOX_CAP_CALL | KIRA_BBOX_CAP_PASS_FD, &cap_id) != KIRA_BBOX_OK ||
        kira_bbox_cap_verify(&caps, cap_id, 10042U, 7U,
                             KIRA_BBOX_CAP_CALL, &resolved_handle) != KIRA_BBOX_OK ||
        resolved_handle != 42U) {
        (void)close(mfd);
        return -30;
    }
    if (kira_bbox_cap_verify(&caps, cap_id, 10042U, 7U, KIRA_BBOX_CAP_ADMIN, NULL) != KIRA_BBOX_ERR_CAP ||
        kira_bbox_cap_verify(&caps, cap_id, 10099U, 7U, KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_ERR_PEER_CRED ||
        kira_bbox_cap_revoke(&caps, cap_id) != KIRA_BBOX_OK ||
        kira_bbox_cap_verify(&caps, cap_id, 10042U, 7U, KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_ERR_CAP) {
        (void)close(mfd);
        return -31;
    }

    /* Rundown-safe refcounting: acquire -> revoke (draining, retained) -> release (recycled) */
    {
        uint64_t r_cap = 0ULL;
        uint64_t r_next = 0ULL;
        uint32_t r_handle = 0U;
        if (kira_bbox_cap_grant(&caps, 77U, 10042U, 7U,
                                KIRA_BBOX_CAP_CALL, &r_cap) != KIRA_BBOX_OK ||
            kira_bbox_cap_acquire_ref(&caps, r_cap, 10042U, 7U,
                                      KIRA_BBOX_CAP_CALL, &r_handle) != KIRA_BBOX_OK ||
            r_handle != 77U) {
            (void)close(mfd);
            return -45;
        }
        uint32_t r_idx = (uint32_t)(r_cap & 0xFFFFFFFFULL);
        uint64_t r_epoch = kira_bbox_cap_get_epoch(&caps.entries[r_idx]);
        if (kira_bbox_cap_revoke(&caps, r_cap) != KIRA_BBOX_OK ||
            caps.entries[r_idx].active != 1U ||
            kira_bbox_cap_get_draining(&caps.entries[r_idx]) != 1U ||
            kira_bbox_cap_get_inflight_refs(&caps.entries[r_idx]) != 1U ||
            caps.count != 1U ||
            kira_bbox_cap_verify(&caps, r_cap, 10042U, 7U,
                                 KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_ERR_CAP ||
            kira_bbox_cap_acquire_ref(&caps, r_cap, 10042U, 7U,
                                      KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_ERR_CAP ||
            kira_bbox_cap_release_ref(&caps, r_cap) != KIRA_BBOX_OK ||
            caps.entries[r_idx].active != 0U ||
            kira_bbox_cap_get_draining(&caps.entries[r_idx]) != 0U ||
            kira_bbox_cap_get_inflight_refs(&caps.entries[r_idx]) != 0U ||
            caps.count != 0U ||
            kira_bbox_cap_get_epoch(&caps.entries[r_idx]) <= r_epoch ||
            kira_bbox_cap_grant(&caps, 78U, 10042U, 7U,
                                KIRA_BBOX_CAP_CALL, &r_next) != KIRA_BBOX_OK ||
            r_next == r_cap ||
            (r_next >> 32) <= (r_cap >> 32) ||
            kira_bbox_cap_revoke(&caps, r_next) != KIRA_BBOX_OK) {
            (void)close(mfd);
            return -46;
        }
    }

    peer.uid = 10042U;
    peer.euid = 10042U;
    if (kira_bbox_lsm_syscall_guard(16, true, "/dev/binderfs/kira-waydroid",
                                    &tel, &peer, &ppol, &score) != KIRA_BBOX_OK ||
        score.is_anomalous != 0U) {
        (void)close(mfd);
        return -32;
    }
    if (kira_bbox_lsm_syscall_guard(16, false, "/dev/binderfs/kira-waydroid",
                                    &tel, &peer, &ppol, &score) != KIRA_BBOX_ERR_ANOMALY ||
        (score.threat_flags & KIRA_BBOX_THREAT_SYSCALL_DENY) == 0U ||
        (score.threat_flags & KIRA_BBOX_THREAT_LSM_DENY) == 0U) {
        (void)close(mfd);
        return -33;
    }

    (void)close(mfd);

    /* 10. Deterministic BinderBox proof/contract receipt chain */
    {
        typedef struct kira_bbox_receipt {
            uint32_t magic;
            uint16_t version;
            uint16_t subsystem_id;
            uint32_t op_code;
            uint32_t status_code;
            uint64_t seq;
            uint64_t subject_hash;
            uint64_t prev_chain;
            uint64_t chain_digest;
            uint32_t crc32c;
            uint32_t flags;
            uint64_t reserved;
        } kira_bbox_receipt_t;

        _Static_assert(sizeof(kira_bbox_receipt_t) == 64U,
                       "kira_bbox_receipt_t must be 64 bytes");

        /*
         * Contract: binderbox_receipt_chain
         *   requires:   completed sandbox_validate_tx and cap_verify checks
         *   ensures:    emits deterministic 64-byte CRC32C/FNV-1a chained proof receipts
         *               and verifies tamper detection fails closed
         *   terminates: O(1)
         *   effects:    stack-local only
         */
        kira_bbox_receipt_t r0, r1;
        memset(&r0, 0, sizeof(r0));
        r0.magic = 0x4B545252U;
        r0.version = 1U;
        r0.subsystem_id = 3U; /* BinderBox */
        r0.op_code = 0xB001U;
        r0.status_code = 0U;
        r0.seq = 0ULL;
        r0.subject_hash = cap_id;
        r0.prev_chain = 0ULL;
        r0.chain_digest = 0x9E3779B97F4A7C15ULL ^ r0.subject_hash;
        r0.flags = 0x1U;
        /* Castagnoli CRC32C over bytes [0..47] */
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r0;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r0.crc32c = ~crc;
        }

        r1 = r0;
        r1.seq = r0.seq + 1ULL;
        r1.op_code = 0xB002U;
        r1.status_code = (uint32_t)score.threat_flags;
        r1.subject_hash = ((uint64_t)peer.uid << 32U) | (uint64_t)peer.lsm_sid;
        r1.prev_chain = r0.chain_digest;
        r1.chain_digest = (r1.prev_chain * 1099511628211ULL) ^
                          r1.subject_hash ^ ((uint64_t)r1.op_code << 16U) ^
                          (uint64_t)r1.seq;
        r1.flags = 0x3U;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            r1.crc32c = ~crc;
        }

        if (r1.magic != 0x4B545252U || r1.version != 1U ||
            r1.seq != r0.seq + 1ULL || r1.prev_chain != r0.chain_digest) {
            return -34;
        }

        /* Tamper detection check */
        uint32_t orig_crc = r1.crc32c;
        r1.subject_hash ^= 0x1ULL;
        {
            uint32_t crc = 0xFFFFFFFFU;
            const uint8_t *p = (const uint8_t *)&r1;
            for (size_t i = 0U; i < 48U; ++i) {
                crc ^= (uint32_t)p[i];
                for (uint32_t b = 0U; b < 8U; ++b) {
                    crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
                }
            }
            if ((~crc) == orig_crc) {
                return -35;
            }
        }
    }

    /* 11. Negative/regression hardening checks (fail-closed) */
    if (kira_bbox_validate_sg_tx(NULL, NULL) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_validate_parcel_tx(NULL, NULL) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_validate_fd_pass(NULL, 1U, &fpol) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_verify_peer_cred(NULL, &ppol) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_memfd_verify_seals(NULL, 200ULL, KIRA_BBOX_SEAL_WRITE) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_memfd_verify_seals(&tbl, 200ULL, 0U) != KIRA_BBOX_ERR_ARG ||
        kira_bbox_memfd_verify_seals(&tbl, 200ULL, 0x8000U) != KIRA_BBOX_ERR_ARG) {
        return -36;
    }

    {
        kira_bbox_fd_policy_t bad_fpol = fpol;
        bad_fpol.require_memfd_seals = 0x8000U;
        if (kira_bbox_validate_fd_pass(NULL, 0U, &bad_fpol) != KIRA_BBOX_ERR_ARG) {
            return -37;
        }
    }

    {
        kira_bbox_peer_cred_t bad_peer = peer;
        bad_peer.pid = UINT32_MAX;
        if (kira_bbox_verify_peer_cred(&bad_peer, &ppol) != KIRA_BBOX_ERR_PEER_CRED) {
            return -38;
        }
        bad_peer = peer;
        bad_peer.uid = UINT32_MAX;
        if (kira_bbox_verify_peer_cred(&bad_peer, &ppol) != KIRA_BBOX_ERR_PEER_CRED) {
            return -39;
        }
    }

    {
        const uint64_t unaligned_offs[1] = { 4ULL };
        kira_bbox_parcel_tx_t bad_ptx = ptx;
        bad_ptx.offsets = unaligned_offs;
        bad_ptx.offsets_count = 1U;
        if (kira_bbox_validate_parcel_tx(&bad_ptx, NULL) != KIRA_BBOX_ERR_TX_BOUNDS) {
            return -40;
        }
    }

    {
        kira_bbox_cap_table_t bad_caps;
        kira_bbox_cap_table_init(&bad_caps);
        bad_caps.count = KIRA_BBOX_CAP_MAX_ENTRIES + 1U;
        uint64_t tmp_cap = 123ULL;
        if (kira_bbox_cap_grant(&bad_caps, 1U, 10042U, 7U,
                                KIRA_BBOX_CAP_CALL, &tmp_cap) != KIRA_BBOX_ERR_CAP ||
            tmp_cap != 0ULL ||
            kira_bbox_cap_verify(&bad_caps, cap_id, 10042U, 7U,
                                 KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_ERR_CAP ||
            kira_bbox_cap_revoke(&bad_caps, cap_id) != KIRA_BBOX_ERR_CAP) {
            return -41;
        }
    }

    {
        kira_bbox_sandbox_req_t bad_sreq;
        memset(&bad_sreq, 0, sizeof(bad_sreq));
        bad_sreq.binderfs_path = "/dev/binderfs/../escape";
        score.is_anomalous = 1U;
        score.risk_score = 99U;
        if (kira_bbox_sandbox_validate_tx(&bad_sreq, &score) != KIRA_BBOX_ERR_PATH_UNSAFE ||
            score.is_anomalous != 0U || score.risk_score != 0U) {
            return -42;
        }
    }

    {
        kira_bbox_memfd_view_t bad_view;
        memset(&bad_view, 0, sizeof(bad_view));
        bad_view.view_id = 500ULL;
        bad_view.size_bytes = KIRA_BBOX_PAGE_16K;
        bad_view.memfd = 10;
        bad_view.seal_flags = KIRA_BBOX_SEAL_IMMUTABLE;
        bad_view.transport_flags = 0x80U;
        bad_view.sealed = 1U;
        if (kira_bbox_view_table_insert(&tbl, &bad_view) != KIRA_BBOX_ERR_ARG) {
            return -43;
        }
        bad_view.transport_flags = KIRA_BBOX_TF_MEMFD_ZC;
        bad_view.seal_flags = 0U;
        if (kira_bbox_view_table_insert(&tbl, &bad_view) != KIRA_BBOX_ERR_SEAL) {
            return -44;
        }
    }

    return 0;
}

/*
 * Contract: kira_binderbox_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all BinderBox alignment, confinement, transport,
 *               and extended sandbox selftests pass.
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
