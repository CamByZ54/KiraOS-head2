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

#if defined(__AVX2__)
#include <immintrin.h>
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
_Static_assert(sizeof(kira_bbox_ipc_telemetry_t) < 65536U,
               "kira_bbox_ipc_telemetry_t must stay < 64 KiB");
_Static_assert(KIRA_HUGEPAGE_SIZE == ((size_t)2U * 1024U * 1024U),
               "KIRA_HUGEPAGE_SIZE must be 2 MiB");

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
 * Contract: kira_bbox_mul_u64
 *   requires:   out != NULL.
 *   ensures:    returns true and sets *out = a * b iff a * b does not overflow uint64_t.
 *   terminates: O(1).
 *   effects:    writes *out on success (0 B .bss).
 */
static inline bool kira_bbox_mul_u64(uint64_t a, uint64_t b, uint64_t *out) {
    if (!out) {
        return false;
    }
    if (a != 0ULL && b > UINT64_MAX / a) {
        return false;
    }
    *out = a * b;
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
    if (!kira_huge_truss_range_valid(buf, len)) {
        return KIRA_BBOX_ERR_ARG;
    }

    kira_art16_report_t rep;
    memset(&rep, 0, sizeof(rep));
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
    if (parcel_bytes >= KIRA_HUGEPAGE_SIZE &&
        kira_huge_align_up(parcel_bytes, KIRA_HUGEPAGE_SIZE) == 0U) {
        return KIRA_BBOX_ERR_OVERFLOW;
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
        /* kira_huge_alloc already applies MADV_HUGEPAGE for >= 2 MiB mappings;
         * avoid duplicate madvise and synchronous MADV_COLLAPSE latency spikes. */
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
 *               transport_flags and seal_flags contain only allowed bits, and backing buffer
 *               satisfies HugePage buffer postconditions.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_bbox_parcel_arena_valid(const kira_bbox_parcel_arena_t *arena) {
    if (!arena || arena->requested_bytes == 0U ||
        arena->requested_bytes > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return false;
    }
    if ((arena->transport_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U ||
        (arena->seal_flags & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U) {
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
    if (tx->seg_count > 0U) {
        uint64_t segs_bytes = 0ULL;
        if (!kira_bbox_mul_u64((uint64_t)tx->seg_count,
                               (uint64_t)sizeof(kira_bbox_sg_seg_t), &segs_bytes) ||
            segs_bytes > (uint64_t)SIZE_MAX) {
            return KIRA_BBOX_ERR_OVERFLOW;
        }
        if (tx->segs == NULL ||
            !kira_huge_truss_range_valid(tx->segs, (size_t)segs_bytes)) {
            return KIRA_BBOX_ERR_ARG;
        }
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
    if (tx->data_bytes > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES ||
        tx->data_bytes > (uint64_t)SIZE_MAX) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (tx->data_bytes > 0ULL &&
        (tx->data == NULL || !kira_huge_truss_range_valid(tx->data, (size_t)tx->data_bytes))) {
        return KIRA_BBOX_ERR_ARG;
    }
    if ((tx->tx_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (tx->offsets_count > KIRA_BBOX_MAX_OBJECTS) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (tx->offsets_count > 0U) {
        uint64_t offsets_bytes = 0ULL;
        uint64_t min_data_bytes = 0ULL;
        if (!kira_bbox_mul_u64((uint64_t)tx->offsets_count,
                               (uint64_t)sizeof(uint64_t), &offsets_bytes) ||
            offsets_bytes > (uint64_t)SIZE_MAX) {
            return KIRA_BBOX_ERR_OVERFLOW;
        }
        if (tx->offsets == NULL ||
            !kira_huge_truss_range_valid(tx->offsets, (size_t)offsets_bytes)) {
            return KIRA_BBOX_ERR_ARG;
        }
        if (!kira_bbox_mul_u64((uint64_t)tx->offsets_count,
                               (uint64_t)KIRA_BBOX_FLAT_OBJ_SIZE, &min_data_bytes)) {
            return KIRA_BBOX_ERR_OVERFLOW;
        }
        if (min_data_bytes > tx->data_bytes) {
            return KIRA_BBOX_ERR_TX_BOUNDS;
        }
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
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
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
    uint32_t parcel_fd_count = 0U;
    if (req->parcel_tx != NULL) {
        int rc = kira_bbox_validate_parcel_tx(req->parcel_tx, &parcel_fd_count);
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
        uint32_t effective_fd_max = (req->fd_policy->max_fds_per_tx > 0U)
                                        ? req->fd_policy->max_fds_per_tx
                                        : KIRA_BBOX_MAX_PASS_FDS;
        if (parcel_fd_count > effective_fd_max) {
            return KIRA_BBOX_ERR_FD_LIMIT;
        }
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
        int rc = kira_bbox_lsm_syscall_guard(0, true, req->binderfs_path,
                                             req->telemetry, req->peer,
                                             req->peer_policy, dst);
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
    size_t name_len = 0U;
    for (const char *p = name; *p != '\0'; ++p, ++name_len) {
        if (name_len >= 240U) {
            return KIRA_BBOX_ERR_ARG;
        }
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\') {
            return KIRA_BBOX_ERR_PATH_UNSAFE;
        }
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
        required_seals == 0U || (required_seals & ~KIRA_BBOX_SEAL_IMMUTABLE) != 0U ||
        (transport_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U) {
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
    entry.seal_flags = (uint32_t)cur_seals & KIRA_BBOX_SEAL_IMMUTABLE;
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
 * Contract: kira_bbox_crc32c
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns standard Castagnoli CRC32C over data[0..len-1], or 0 when data == NULL.
 *   terminates: O(len).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static uint32_t kira_bbox_crc32c(const void *data, size_t len) {
    if (!data && len > 0U) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (uint32_t b = 0U; b < 8U; ++b) {
            crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
        }
    }
    return ~crc;
}

/*
 * Contract: kira_bbox_sid_hash64
 *   requires:   none (domain may be NULL).
 *   ensures:    returns non-zero deterministic 64-bit FNV-1a hash binding owner_uid,
 *               lsm_sid, and optional domain string (maps 0 to 1).
 *   terminates: O(min(strlen(domain), KIRA_BBOX_MAX_PATH_LEN)) when domain != NULL, else O(1).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static uint64_t kira_bbox_sid_hash64(uint32_t owner_uid,
                                     uint32_t lsm_sid,
                                     const char *domain) {
    uint64_t h = 1469598103934665603ULL;
    const uint64_t prime = 1099511628211ULL;
    uint64_t id_pair = ((uint64_t)owner_uid << 32) | (uint64_t)lsm_sid;
    for (size_t i = 0U; i < sizeof(id_pair); ++i) {
        h ^= (id_pair >> (i * 8U)) & 0xFFULL;
        h *= prime;
    }
    if (domain != NULL) {
        for (size_t i = 0U; i < KIRA_BBOX_MAX_PATH_LEN && domain[i] != '\0'; ++i) {
            h ^= (uint64_t)(unsigned char)domain[i];
            h *= prime;
        }
    }
    return (h == 0ULL) ? 1ULL : h;
}

/*
 * 2 MiB HugePage, 16 KiB-strided IPC arena gated by (sid_hash, granted_mask, gen_epoch).
 * Slot metadata is heap-allocated so struct footprint stays < 128 B on stack while
 * supporting arbitrary 2 MiB-aligned sizes up to KIRA_BBOX_MAX_PARCEL_BYTES (64 MiB).
 */
#define KIRA_BBOX_STRIDE_BYTES      ((size_t)KIRA_BBOX_PAGE_16K)
#define KIRA_BBOX_AUDIT_LOG_CAP     32U
#define KIRA_BBOX_AUDIT_MAGIC       0x4B545252U
#define KIRA_BBOX_AUDIT_SUBSYS_ID   3U
#define KIRA_BBOX_AUDIT_GENESIS_DIGEST 0x9E3779B97F4A7C15ULL

typedef struct {
    uint64_t sid_hash;
    uint64_t gen_epoch;
    uint32_t granted_mask;
    uint32_t reserved;
} kira_bbox_handle_gate_t;

typedef struct {
    uint64_t sid_hash;
    uint64_t gen_epoch;
    uint32_t granted_mask;
    uint8_t  active;
    uint8_t  sealed;
    uint8_t  pad[2];
} kira_bbox_stride_slot_t;

typedef struct {
    kira_huge_buf_t          buf;
    kira_bbox_stride_slot_t *slots;
    size_t                   arena_bytes;
    uint32_t                 slot_count;
    uint32_t                 active_count;
    uint64_t                 next_epoch;
} kira_bbox_stride_arena_t;

typedef struct {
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
} kira_bbox_audit_record_t;

typedef struct {
    uint32_t                 count;
    uint32_t                 head;
    uint64_t                 next_seq;
    uint64_t                 last_digest;
    kira_bbox_audit_record_t records[KIRA_BBOX_AUDIT_LOG_CAP];
} kira_bbox_audit_log_t;

_Static_assert(sizeof(kira_bbox_stride_slot_t) == 24U,
               "kira_bbox_stride_slot_t must remain 24 B");
_Static_assert(sizeof(kira_bbox_stride_arena_t) < 128U,
               "kira_bbox_stride_arena_t must remain < 128 B on stack");
_Static_assert(sizeof(kira_bbox_audit_record_t) == 64U,
               "kira_bbox_audit_record_t must be 64 B");
_Static_assert(offsetof(kira_bbox_audit_record_t, crc32c) == 48U,
               "kira_bbox_audit_record_t.crc32c must sit at offset 48");
_Static_assert(sizeof(kira_bbox_audit_log_t) < 4096U,
               "kira_bbox_audit_log_t must stay < 4 KiB on stack");

/*
 * Contract: kira_bbox_stride_arena_free
 *   requires:   arena == NULL or valid/zeroed kira_bbox_stride_arena_t.
 *   ensures:    releases HugePage mapping and slot metadata array, then zeros *arena.
 *   terminates: O(1).
 *   effects:    frees memory owned by *arena and zeros *arena.
 */
static void kira_bbox_stride_arena_free(kira_bbox_stride_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->buf);
    free(arena->slots);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_bbox_stride_arena_alloc
 *   requires:   out != NULL, 0 < min_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 *   ensures:    rounds arena_bytes up to a multiple of KIRA_HUGEPAGE_SIZE (2 MiB),
 *               allocates a 2 MiB-aligned HugePage backing buffer with MADV_HUGEPAGE
 *               advisory, and allocates 16 KiB-strided slot metadata initialized with
 *               next_epoch = 1.
 *   terminates: O(slot_count).
 *   effects:    allocates caller-owned HugePage buffer and slot array into *out (0 B .bss).
 */
static int kira_bbox_stride_arena_alloc(size_t min_bytes,
                                        kira_bbox_stride_arena_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!out || min_bytes == 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t aligned = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0U || aligned > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    size_t slots_sz = aligned / KIRA_BBOX_STRIDE_BYTES;
    if (slots_sz == 0U || slots_sz > (size_t)UINT32_MAX) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }

    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, &out->buf) ||
        !kira_huge_truss_buf_valid(&out->buf, aligned) ||
        !kira_huge_truss_is_aligned(out->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_bbox_stride_arena_free(out);
        return KIRA_BBOX_ERR_NOMEM;
    }
    /* kira_huge_alloc_tier already applies MADV_HUGEPAGE for >= 2 MiB mappings;
     * avoid duplicate madvise and synchronous MADV_COLLAPSE latency spikes. */

    kira_bbox_stride_slot_t *slots =
        (kira_bbox_stride_slot_t *)calloc(slots_sz, sizeof(*slots));
    if (!slots) {
        kira_bbox_stride_arena_free(out);
        return KIRA_BBOX_ERR_NOMEM;
    }
    out->slots = slots;
    out->arena_bytes = aligned;
    out->slot_count = (uint32_t)slots_sz;
    out->active_count = 0U;
    out->next_epoch = 1ULL;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_stride_slot_grant
 *   requires:   arena != NULL && arena->slots != NULL, sid_hash != 0,
 *               granted_mask != 0 && (granted_mask & ~KIRA_BBOX_CAP_ALL_MASK) == 0,
 *               out_slot != NULL, out_gate != NULL.
 *   ensures:    claims an inactive 16 KiB-strided slot, binds (sid_hash, granted_mask,
 *               gen_epoch) with strictly monotonic non-wrapping 64-bit gen_epoch.
 *   terminates: O(arena->slot_count).
 *   effects:    mutates slot metadata in *arena and writes *out_slot and *out_gate.
 */
static int kira_bbox_stride_slot_grant(kira_bbox_stride_arena_t *arena,
                                       uint64_t sid_hash,
                                       uint32_t granted_mask,
                                       uint32_t *out_slot,
                                       kira_bbox_handle_gate_t *out_gate) {
    if (out_slot != NULL) {
        *out_slot = 0U;
    }
    if (out_gate != NULL) {
        memset(out_gate, 0, sizeof(*out_gate));
    }
    if (!arena || !arena->slots || !arena->buf.ptr || !out_slot || !out_gate ||
        sid_hash == 0ULL || granted_mask == 0U ||
        (granted_mask & ~KIRA_BBOX_CAP_ALL_MASK) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (arena->active_count >= arena->slot_count) {
        return KIRA_BBOX_ERR_FULL;
    }
    for (uint32_t i = 0U; i < arena->slot_count; ++i) {
        kira_bbox_stride_slot_t *s = &arena->slots[i];
        if (s->active == 0U) {
            uint64_t epoch = (arena->next_epoch == 0ULL) ? 1ULL : arena->next_epoch;
            if (s->gen_epoch >= epoch) {
                if (s->gen_epoch == UINT64_MAX) {
                    return KIRA_BBOX_ERR_CAP;
                }
                epoch = s->gen_epoch + 1ULL;
            }
            if (epoch == UINT64_MAX) {
                return KIRA_BBOX_ERR_CAP;
            }
            arena->next_epoch = epoch + 1ULL;
            s->sid_hash = sid_hash;
            s->gen_epoch = epoch;
            s->granted_mask = granted_mask;
            s->active = 1U;
            s->sealed = 0U;
            arena->active_count++;

            *out_slot = i;
            out_gate->sid_hash = sid_hash;
            out_gate->gen_epoch = epoch;
            out_gate->granted_mask = granted_mask;
            out_gate->reserved = 0U;
            return KIRA_BBOX_OK;
        }
    }
    return KIRA_BBOX_ERR_FULL;
}

/*
 * Contract: kira_bbox_stride_slot_verify
 *   requires:   arena != NULL, gate != NULL, required_mask != 0 and valid cap bits.
 *   ensures:    returns KIRA_BBOX_OK iff arena satisfies 2 MiB HugePage buffer invariants,
 *               slot_count fits within arena_bytes / 16 KiB, and slot_idx is active and
 *               matches gate's (sid_hash, gen_epoch) with all required_mask bits granted.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int kira_bbox_stride_slot_verify(const kira_bbox_stride_arena_t *arena,
                                        uint32_t slot_idx,
                                        const kira_bbox_handle_gate_t *gate,
                                        uint32_t required_mask) {
    if (!arena || !arena->slots || !arena->buf.ptr || !gate ||
        arena->arena_bytes < KIRA_HUGEPAGE_SIZE ||
        arena->arena_bytes > KIRA_BBOX_MAX_PARCEL_BYTES ||
        arena->slot_count == 0U ||
        (size_t)arena->slot_count > arena->arena_bytes / KIRA_BBOX_STRIDE_BYTES ||
        slot_idx >= arena->slot_count || required_mask == 0U ||
        (required_mask & ~KIRA_BBOX_CAP_ALL_MASK) != 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (!kira_huge_truss_buf_valid(&arena->buf, arena->arena_bytes) ||
        !kira_huge_truss_is_aligned(arena->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    const kira_bbox_stride_slot_t *s = &arena->slots[slot_idx];
    if (s->active == 0U || gate->gen_epoch == 0ULL || s->gen_epoch != gate->gen_epoch) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (s->sid_hash != gate->sid_hash) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if ((s->granted_mask & required_mask) != required_mask ||
        (gate->granted_mask & required_mask) != required_mask) {
        return KIRA_BBOX_ERR_CAP;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_stride_slot_write
 *   requires:   arena != NULL, gate != NULL, src != NULL when len > 0.
 *   ensures:    verifies (sid_hash, KIRA_BBOX_CAP_CALL, gen_epoch), rejects sealed slots,
 *               checks overflow-safe offset + len <= KIRA_BBOX_STRIDE_BYTES (16 KiB),
 *               and copies bytes into slot_idx * 16 KiB + offset.
 *   terminates: O(len).
 *   effects:    writes slot payload bytes inside arena->buf.ptr.
 */
static int kira_bbox_stride_slot_write(kira_bbox_stride_arena_t *arena,
                                       uint32_t slot_idx,
                                       const kira_bbox_handle_gate_t *gate,
                                       size_t offset,
                                       const void *src,
                                       size_t len) {
    int rc = kira_bbox_stride_slot_verify(arena, slot_idx, gate, KIRA_BBOX_CAP_CALL);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    if (arena->slots[slot_idx].sealed != 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    if (len == 0U) {
        return (offset <= KIRA_BBOX_STRIDE_BYTES) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!src) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t end = 0U;
    if (!kira_bbox_add_sz(offset, len, &end)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end > KIRA_BBOX_STRIDE_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    size_t base_off = (size_t)slot_idx * KIRA_BBOX_STRIDE_BYTES;
    memcpy((uint8_t *)arena->buf.ptr + base_off + offset, src, len);
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_stride_slot_read
 *   requires:   arena != NULL, gate != NULL, dst != NULL when len > 0.
 *   ensures:    verifies (sid_hash, KIRA_BBOX_CAP_CALL, gen_epoch), checks overflow-safe
 *               offset + len <= KIRA_BBOX_STRIDE_BYTES (16 KiB), and copies payload to dst.
 *   terminates: O(len).
 *   effects:    writes dst[0..len-1].
 */
static int kira_bbox_stride_slot_read(const kira_bbox_stride_arena_t *arena,
                                      uint32_t slot_idx,
                                      const kira_bbox_handle_gate_t *gate,
                                      size_t offset,
                                      void *dst,
                                      size_t len) {
    int rc = kira_bbox_stride_slot_verify(arena, slot_idx, gate, KIRA_BBOX_CAP_CALL);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    if (len == 0U) {
        return (offset <= KIRA_BBOX_STRIDE_BYTES) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!dst) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t end = 0U;
    if (!kira_bbox_add_sz(offset, len, &end)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end > KIRA_BBOX_STRIDE_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    size_t base_off = (size_t)slot_idx * KIRA_BBOX_STRIDE_BYTES;
    memcpy(dst, (const uint8_t *)arena->buf.ptr + base_off + offset, len);
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_stride_slot_seal
 *   requires:   arena != NULL, gate != NULL.
 *   ensures:    verifies (sid_hash, KIRA_BBOX_CAP_CALL, gen_epoch) and marks slot immutable.
 *   terminates: O(1).
 *   effects:    sets slot sealed flag to 1.
 */
static int kira_bbox_stride_slot_seal(kira_bbox_stride_arena_t *arena,
                                      uint32_t slot_idx,
                                      const kira_bbox_handle_gate_t *gate) {
    int rc = kira_bbox_stride_slot_verify(arena, slot_idx, gate, KIRA_BBOX_CAP_CALL);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    arena->slots[slot_idx].sealed = 1U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_stride_slot_revoke
 *   requires:   arena != NULL, gate != NULL.
 *   ensures:    verifies (sid_hash, KIRA_BBOX_CAP_CALL, gen_epoch), zeroes the 16 KiB
 *               backing stride, clears active/sealed/sid_hash/granted_mask, and advances
 *               gen_epoch monotonically so stale handles fail closed.
 *   terminates: O(KIRA_BBOX_STRIDE_BYTES).
 *   effects:    zeroes 16 KiB slot payload and mutates slot metadata and active_count.
 */
static int kira_bbox_stride_slot_revoke(kira_bbox_stride_arena_t *arena,
                                        uint32_t slot_idx,
                                        const kira_bbox_handle_gate_t *gate) {
    int rc = kira_bbox_stride_slot_verify(arena, slot_idx, gate, KIRA_BBOX_CAP_CALL);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    size_t base_off = (size_t)slot_idx * KIRA_BBOX_STRIDE_BYTES;
    memset((uint8_t *)arena->buf.ptr + base_off, 0, KIRA_BBOX_STRIDE_BYTES);
    kira_bbox_stride_slot_t *s = &arena->slots[slot_idx];
    s->sid_hash = 0ULL;
    s->granted_mask = 0U;
    s->active = 0U;
    s->sealed = 0U;
    if (s->gen_epoch < UINT64_MAX) {
        s->gen_epoch++;
    }
    if (arena->active_count > 0U) {
        arena->active_count--;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_audit_log_init
 *   requires:   log == NULL or valid writable pointer.
 *   ensures:    zeros *log and seeds initial chain digest to golden-ratio constant.
 *   terminates: O(1).
 *   effects:    zeros *log (0 B .bss).
 */
static void kira_bbox_audit_log_init(kira_bbox_audit_log_t *log) {
    if (!log) {
        return;
    }
    memset(log, 0, sizeof(*log));
    log->last_digest = KIRA_BBOX_AUDIT_GENESIS_DIGEST;
}

/*
 * Contract: kira_bbox_audit_log_append
 *   requires:   log != NULL.
 *   ensures:    appends a 64-byte CRC32C/FNV-1a hash-chained audit record (binding flags,
 *               op_code, status_code, subject_hash, and seq) to the bounded ring buffer
 *               with strictly monotonic seq (failing closed at UINT64_MAX) and updates
 *               log->last_digest.
 *   terminates: O(1).
 *   effects:    mutates *log only (0 B .bss, 0 float).
 */
static int kira_bbox_audit_log_append(kira_bbox_audit_log_t *log,
                                      uint32_t op_code,
                                      uint32_t status_code,
                                      uint64_t subject_hash,
                                      uint32_t flags) {
    if (!log) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (log->head >= KIRA_BBOX_AUDIT_LOG_CAP || log->count > KIRA_BBOX_AUDIT_LOG_CAP) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (log->next_seq == UINT64_MAX) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    kira_bbox_audit_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = KIRA_BBOX_AUDIT_MAGIC;
    rec.version = 1U;
    rec.subsystem_id = KIRA_BBOX_AUDIT_SUBSYS_ID;
    rec.op_code = op_code;
    rec.status_code = status_code;
    rec.seq = log->next_seq;
    rec.subject_hash = subject_hash;
    rec.prev_chain = log->last_digest;
    rec.flags = flags;
    rec.chain_digest = (rec.prev_chain * 1099511628211ULL) ^
                       rec.subject_hash ^
                       ((uint64_t)rec.op_code << 16U) ^
                       (uint64_t)rec.status_code ^
                       ((uint64_t)rec.flags << 32U) ^
                       rec.seq;
    rec.crc32c = kira_bbox_crc32c(&rec, offsetof(kira_bbox_audit_record_t, crc32c));

    log->records[log->head] = rec;
    log->head = (log->head + 1U) % KIRA_BBOX_AUDIT_LOG_CAP;
    if (log->count < KIRA_BBOX_AUDIT_LOG_CAP) {
        log->count++;
    }
    log->next_seq++;
    log->last_digest = rec.chain_digest;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_audit_log_replay_verify
 *   requires:   log != NULL.
 *   ensures:    replays all retained audit records in chronological order, verifying
 *               magic, version, subsystem_id, reserved == 0, genesis anchor when unwrapped,
 *               monotonic seq matching log->next_seq, prev_chain linkage, recomputed FNV-1a
 *               chain_digest (including flags), and Castagnoli CRC32C.
 *   terminates: O(min(log->count, KIRA_BBOX_AUDIT_LOG_CAP)).
 *   effects:    none (pure).
 */
static int kira_bbox_audit_log_replay_verify(const kira_bbox_audit_log_t *log) {
    if (!log) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (log->head >= KIRA_BBOX_AUDIT_LOG_CAP || log->count > KIRA_BBOX_AUDIT_LOG_CAP) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (log->count == 0U) {
        if (log->head != 0U || log->next_seq != 0ULL ||
            log->last_digest != KIRA_BBOX_AUDIT_GENESIS_DIGEST) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        return KIRA_BBOX_OK;
    }
    if (log->count < KIRA_BBOX_AUDIT_LOG_CAP) {
        if (log->head != log->count || log->next_seq != (uint64_t)log->count) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
    } else if (log->next_seq < (uint64_t)KIRA_BBOX_AUDIT_LOG_CAP) {
        return KIRA_BBOX_ERR_ANOMALY;
    }
    uint32_t start = (log->head + KIRA_BBOX_AUDIT_LOG_CAP - log->count) % KIRA_BBOX_AUDIT_LOG_CAP;
    uint64_t expected_prev = KIRA_BBOX_AUDIT_GENESIS_DIGEST;
    uint64_t expected_seq = 0ULL;
    for (uint32_t i = 0U; i < log->count; ++i) {
        uint32_t idx = (start + i) % KIRA_BBOX_AUDIT_LOG_CAP;
        const kira_bbox_audit_record_t *rec = &log->records[idx];
        if (rec->magic != KIRA_BBOX_AUDIT_MAGIC ||
            rec->version != 1U ||
            rec->subsystem_id != KIRA_BBOX_AUDIT_SUBSYS_ID ||
            rec->reserved != 0ULL) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        if (kira_bbox_crc32c(rec, offsetof(kira_bbox_audit_record_t, crc32c)) != rec->crc32c) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        if (i == 0U) {
            if (log->count < KIRA_BBOX_AUDIT_LOG_CAP &&
                (rec->seq != 0ULL || rec->prev_chain != KIRA_BBOX_AUDIT_GENESIS_DIGEST)) {
                return KIRA_BBOX_ERR_ANOMALY;
            }
        } else {
            if (rec->seq != expected_seq || rec->prev_chain != expected_prev) {
                return KIRA_BBOX_ERR_ANOMALY;
            }
        }
        uint64_t recomputed = (rec->prev_chain * 1099511628211ULL) ^
                              rec->subject_hash ^
                              ((uint64_t)rec->op_code << 16U) ^
                              (uint64_t)rec->status_code ^
                              ((uint64_t)rec->flags << 32U) ^
                              rec->seq;
        if (recomputed != rec->chain_digest) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        if (rec->seq == UINT64_MAX) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        expected_prev = rec->chain_digest;
        expected_seq = rec->seq + 1ULL;
    }
    if (expected_prev != log->last_digest || expected_seq != log->next_seq) {
        return KIRA_BBOX_ERR_ANOMALY;
    }
    return KIRA_BBOX_OK;
}

typedef struct {
    kira_huge_buf_t buf;
    size_t          ring_bytes;
    uint32_t        slot_stride;
    uint32_t        slot_count;
    uint32_t        head_idx;
} kira_bbox_tx_ring_t;

_Static_assert(sizeof(kira_bbox_tx_ring_t) < 64U,
               "kira_bbox_tx_ring_t must remain < 64 B on stack");

/*
 * Contract: kira_bbox_tx_ring_stage_free
 *   requires:   ring == NULL or valid/zeroed kira_bbox_tx_ring_t.
 *   ensures:    releases backing HugePage/heap buffer via kira_huge_free and zeros *ring.
 *   terminates: O(1).
 *   effects:    frees memory owned by *ring and zeros *ring (0 B .bss).
 */
static void kira_bbox_tx_ring_stage_free(kira_bbox_tx_ring_t *ring) {
    if (!ring) {
        return;
    }
    kira_huge_free(&ring->buf);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Contract: kira_bbox_tx_ring_stage_alloc
 *   requires:   out != NULL, 0 < min_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *               slot_stride >= KIRA_BBOX_PAGE_4K and slot_stride is a power of two.
 *   ensures:    rounds ring_bytes up to a multiple of KIRA_HUGEPAGE_SIZE (2 MiB) with no
 *               artificial 4 MiB cap, allocates via kira_huge_alloc_tier(KIRA_HUGE_TIER_2M),
 *               and verifies buffer validity and 2 MiB alignment when mapped.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    allocates caller-owned HugePage staging ring into *out (0 B .bss).
 */
static int kira_bbox_tx_ring_stage_alloc(size_t min_bytes,
                                         uint32_t slot_stride,
                                         kira_bbox_tx_ring_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!out || min_bytes == 0U || slot_stride < KIRA_BBOX_PAGE_4K ||
        !kira_huge_truss_is_pow2((size_t)slot_stride)) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t aligned = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0U || aligned > KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    size_t slots = aligned / (size_t)slot_stride;
    if (slots == 0U || slots > (size_t)UINT32_MAX) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, &out->buf) ||
        !kira_huge_truss_buf_valid(&out->buf, aligned) ||
        (out->buf.mapped_len >= KIRA_HUGEPAGE_SIZE &&
         !kira_huge_truss_is_aligned(out->buf.ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_bbox_tx_ring_stage_free(out);
        return KIRA_BBOX_ERR_NOMEM;
    }
    out->ring_bytes = aligned;
    out->slot_stride = slot_stride;
    out->slot_count = (uint32_t)slots;
    out->head_idx = 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_tx_ring_reset_pages
 *   requires:   ring != NULL and ring->buf passes kira_huge_truss_buf_valid.
 *   ensures:    resets head_idx to 0 and releases physical pages via MADV_DONTNEED
 *               when mapped (or zeros heap fallback) to bound Peak RSS.
 *   terminates: O(1) syscall or O(ring_bytes) memset.
 *   effects:    discards/zeros staging ring pages and sets ring->head_idx = 0 (0 B .bss).
 */
static int kira_bbox_tx_ring_reset_pages(kira_bbox_tx_ring_t *ring) {
    if (!ring || ring->ring_bytes == 0U ||
        ring->ring_bytes > KIRA_BBOX_MAX_PARCEL_BYTES ||
        !kira_huge_truss_buf_valid(&ring->buf, ring->ring_bytes)) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (ring->buf.mapped_len > 0U) {
        if (!kira_huge_dontneed(ring->buf.ptr, ring->buf.mapped_len)) {
            memset(ring->buf.ptr, 0, ring->ring_bytes);
        }
    } else {
        memset(ring->buf.ptr, 0, ring->ring_bytes);
    }
    ring->head_idx = 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_ipc_pool_pressure_i8
 *   requires:   none (total_bytes == 0 fails closed to 127).
 *   ensures:    returns pure integer INT8 pressure score in [0..126] when
 *               used_bytes < total_bytes and total_bytes > 0; returns 127
 *               (fail-closed) when total_bytes == 0 or used_bytes >= total_bytes.
 *   terminates: O(1).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static int8_t kira_bbox_ipc_pool_pressure_i8(uint64_t used_bytes,
                                             uint64_t total_bytes) {
    if (total_bytes == 0ULL || used_bytes >= total_bytes) {
        return 127;
    }
    if (used_bytes <= UINT64_MAX / 126ULL) {
        uint64_t scaled = (used_bytes * 126ULL) / total_bytes;
        return (scaled > 126ULL) ? (int8_t)126 : (int8_t)scaled;
    }
    uint64_t denom = total_bytes / 126ULL;
    if (denom == 0ULL) {
        return 127;
    }
    uint64_t scaled = used_bytes / denom;
    return (scaled > 126ULL) ? (int8_t)126 : (int8_t)scaled;
}

/*
 * Contract: kira_bbox_ipc_pool_admit
 *   requires:   none (out_pressure_i8 may be NULL).
 *   ensures:    computes projected IPC pool pressure using overflow-safe integer math;
 *               returns KIRA_BBOX_ERR_OVERFLOW on uint64_t wrap, KIRA_BBOX_ERR_PARCEL_LIMIT
 *               when projected pressure == 127 (fail-closed), else KIRA_BBOX_OK.
 *   terminates: O(1).
 *   effects:    writes *out_pressure_i8 if non-NULL (0 float, 0 B .bss).
 */
static int kira_bbox_ipc_pool_admit(uint64_t used_bytes,
                                    uint64_t add_bytes,
                                    uint64_t total_bytes,
                                    int8_t *out_pressure_i8) {
    uint64_t next_used = 0ULL;
    if (!kira_bbox_add_u64(used_bytes, add_bytes, &next_used)) {
        if (out_pressure_i8 != NULL) {
            *out_pressure_i8 = 127;
        }
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    int8_t pressure = kira_bbox_ipc_pool_pressure_i8(next_used, total_bytes);
    if (out_pressure_i8 != NULL) {
        *out_pressure_i8 = pressure;
    }
    if (pressure == 127) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    return KIRA_BBOX_OK;
}

typedef struct {
    uint32_t txn_flags;
    uint32_t caller_uid;
    uint32_t expected_uid;
    uint32_t caller_pid;
    uint32_t expected_pid;
    uint32_t obj_count;
    uint32_t handle_count;
    uint32_t ipc_rate;
    uint32_t ipc_quota;
    uint8_t  syscall_denied;
} kira_bbox_txn_lsm_sample_t;

_Static_assert(sizeof(kira_bbox_txn_lsm_sample_t) < 64U,
               "kira_bbox_txn_lsm_sample_t must remain < 64 B on stack");

/*
 * Contract: kira_bbox_lsm_txn_anomaly_i8
 *   requires:   none (sample == NULL fails closed to 127).
 *   ensures:    returns pure integer INT8 anomaly score in [0..126] when txn_flags are valid,
 *               caller UID/PID match policy, object/handle counts are within bounds, syscall is
 *               permitted, and ipc_rate < ipc_quota; returns 127 (fail-closed) on any violation.
 *   terminates: O(1).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static int8_t kira_bbox_lsm_txn_anomaly_i8(const kira_bbox_txn_lsm_sample_t *s) {
    if (!s || s->syscall_denied != 0U) {
        return 127;
    }
    if ((s->txn_flags & ~KIRA_BBOX_TF_ALLOWED_MASK) != 0U) {
        return 127;
    }
    if (s->caller_uid != s->expected_uid || s->caller_pid == 0U ||
        (s->expected_pid != 0U && s->caller_pid != s->expected_pid)) {
        return 127;
    }
    if (s->obj_count > KIRA_BBOX_MAX_OBJECTS ||
        s->handle_count > KIRA_BBOX_MAX_OBJECTS) {
        return 127;
    }
    if (s->ipc_quota == 0U || s->ipc_rate >= s->ipc_quota) {
        return 127;
    }

    uint64_t rate_part = ((uint64_t)s->ipc_rate * 64ULL) / (uint64_t)s->ipc_quota;
    uint64_t obj_part = ((uint64_t)s->obj_count * 31ULL) / (uint64_t)KIRA_BBOX_MAX_OBJECTS;
    uint64_t hnd_part = ((uint64_t)s->handle_count * 31ULL) / (uint64_t)KIRA_BBOX_MAX_OBJECTS;
    uint64_t total = rate_part + obj_part + hnd_part;
    return (total > 126ULL) ? (int8_t)126 : (int8_t)total;
}

/*
 * Contract: kira_bbox_lsm_txn_guard_admit
 *   requires:   none (out_score_i8 may be NULL).
 *   ensures:    evaluates kira_bbox_lsm_txn_anomaly_i8(s); writes *out_score_i8 if non-NULL;
 *               returns KIRA_BBOX_ERR_ANOMALY when score == 127 (fail-closed), else KIRA_BBOX_OK.
 *   terminates: O(1).
 *   effects:    writes *out_score_i8 if non-NULL (0 float, 0 B .bss).
 */
static int kira_bbox_lsm_txn_guard_admit(const kira_bbox_txn_lsm_sample_t *s,
                                         int8_t *out_score_i8) {
    int8_t score = kira_bbox_lsm_txn_anomaly_i8(s);
    if (out_score_i8 != NULL) {
        *out_score_i8 = score;
    }
    return (score == 127) ? KIRA_BBOX_ERR_ANOMALY : KIRA_BBOX_OK;
}

typedef struct {
    kira_huge_buf_t buf;
    size_t          arena_bytes;
    size_t          used_bytes;
    uint32_t        seg_align;
    uint32_t        seg_count;
} kira_bbox_reply_arena_t;

_Static_assert(sizeof(kira_bbox_reply_arena_t) < 64U,
               "kira_bbox_reply_arena_t must remain < 64 B on stack");

/*
 * Contract: kira_bbox_reply_arena_free
 *   requires:   arena == NULL or valid/zeroed kira_bbox_reply_arena_t.
 *   ensures:    releases backing HugePage/heap buffer via kira_huge_free and zeros *arena.
 *   terminates: O(1).
 *   effects:    frees memory owned by *arena and zeros *arena (0 B .bss).
 */
static void kira_bbox_reply_arena_free(kira_bbox_reply_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_bbox_reply_arena_alloc
 *   requires:   out != NULL, 0 < min_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES,
 *               seg_align >= KIRA_BBOX_PAGE_4K and seg_align is a power of two.
 *   ensures:    rounds arena_bytes up to a multiple of KIRA_HUGEPAGE_SIZE (2 MiB) with no
 *               artificial 4 MiB cap, allocates via kira_huge_alloc_tier(KIRA_HUGE_TIER_2M),
 *               and verifies buffer validity and 2 MiB alignment when mapped.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    allocates caller-owned HugePage reply/scatter arena into *out (0 B .bss).
 */
static int kira_bbox_reply_arena_alloc(size_t min_bytes,
                                       uint32_t seg_align,
                                       kira_bbox_reply_arena_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!out || min_bytes == 0U || seg_align < KIRA_BBOX_PAGE_4K ||
        !kira_huge_truss_is_pow2((size_t)seg_align)) {
        return KIRA_BBOX_ERR_ARG;
    }
    size_t aligned = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0U || aligned > KIRA_BBOX_MAX_PARCEL_BYTES ||
        (size_t)seg_align > aligned) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, &out->buf) ||
        !kira_huge_truss_buf_valid(&out->buf, aligned) ||
        (out->buf.mapped_len >= KIRA_HUGEPAGE_SIZE &&
         !kira_huge_truss_is_aligned(out->buf.ptr, KIRA_HUGEPAGE_SIZE))) {
        kira_bbox_reply_arena_free(out);
        return KIRA_BBOX_ERR_NOMEM;
    }
    out->arena_bytes = aligned;
    out->used_bytes = 0U;
    out->seg_align = seg_align;
    out->seg_count = 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_reply_arena_reset_pages
 *   requires:   arena != NULL and arena->buf passes kira_huge_truss_buf_valid.
 *   ensures:    resets used_bytes and seg_count to 0 and releases physical pages via
 *               MADV_DONTNEED when mapped (or zeros heap fallback).
 *   terminates: O(1) syscall or O(arena_bytes) memset.
 *   effects:    discards/zeros reply arena pages and resets usage counters (0 B .bss).
 */
static int kira_bbox_reply_arena_reset_pages(kira_bbox_reply_arena_t *arena) {
    if (!arena || arena->arena_bytes == 0U ||
        arena->arena_bytes > KIRA_BBOX_MAX_PARCEL_BYTES ||
        !kira_huge_truss_buf_valid(&arena->buf, arena->arena_bytes)) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (arena->buf.mapped_len > 0U) {
        if (!kira_huge_dontneed(arena->buf.ptr, arena->buf.mapped_len)) {
            memset(arena->buf.ptr, 0, arena->arena_bytes);
        }
    } else {
        memset(arena->buf.ptr, 0, arena->arena_bytes);
    }
    arena->used_bytes = 0U;
    arena->seg_count = 0U;
    return KIRA_BBOX_OK;
}

#define KIRA_BBOX_PORT_MSG_MAGIC         0x4B42504DU
#define KIRA_BBOX_PORT_MSG_VERSION       1U
#define KIRA_BBOX_PORT_MSG_REQUEST       1U
#define KIRA_BBOX_PORT_MSG_REPLY         2U
#define KIRA_BBOX_PORT_MSG_CALLBACK_REQ  3U
#define KIRA_BBOX_PORT_MSG_DATA_INFO     4U
#define KIRA_BBOX_PORT_FLAG_VIEW_PINNED  (1U << 0)
#define KIRA_BBOX_PORT_FLAG_SEALED_RO    (1U << 1)
#define KIRA_BBOX_PORT_FLAG_ALLOWED_MASK 0x03U

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t msg_type;
    uint32_t data_len;
    uint32_t total_len;
    uint64_t msg_id;
    uint64_t callback_id;
    uint32_t caller_uid;
    uint32_t caller_pid;
    uint32_t lsm_sid;
    uint32_t flags;
    uint64_t view_cap_id;
    uint32_t crc32c;
    uint32_t reserved;
} kira_bbox_port_msg_hdr_t;

typedef struct {
    uint64_t cap_id;
    void    *base_ptr;
    size_t   slice_len;
    uint32_t caller_uid;
    uint32_t lsm_sid;
    uint32_t binder_handle;
    uint8_t  ref_pinned;
    uint8_t  mapped;
    uint8_t  sealed_ro;
    uint8_t  reserved;
} kira_bbox_port_view_t;

_Static_assert(sizeof(kira_bbox_port_msg_hdr_t) == 64U,
               "kira_bbox_port_msg_hdr_t must be exactly 64 B");
_Static_assert(offsetof(kira_bbox_port_msg_hdr_t, crc32c) == 56U,
               "kira_bbox_port_msg_hdr_t.crc32c must sit at offset 56");
_Static_assert(offsetof(kira_bbox_port_msg_hdr_t, reserved) == 60U,
               "kira_bbox_port_msg_hdr_t.reserved must sit at offset 60");
_Static_assert(sizeof(kira_bbox_port_view_t) == 40U,
               "kira_bbox_port_view_t must be exactly 40 B");

/*
 * Contract: kira_bbox_port_msg_hdr_seal_crc
 *   requires:   hdr != NULL.
 *   ensures:    clears hdr->reserved and populates hdr->crc32c over bytes [0, 56).
 *   terminates: O(1) (56-byte CRC32C).
 *   effects:    writes hdr->reserved and hdr->crc32c only (0 B .bss).
 */
static int kira_bbox_port_msg_hdr_seal_crc(kira_bbox_port_msg_hdr_t *hdr) {
    if (!hdr) {
        return KIRA_BBOX_ERR_ARG;
    }
    hdr->reserved = 0U;
    hdr->crc32c = kira_bbox_crc32c(hdr, offsetof(kira_bbox_port_msg_hdr_t, crc32c));
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_port_msg_hdr_validate
 *   requires:   hdr != NULL.
 *   ensures:    captures *hdr once onto the stack and returns KIRA_BBOX_OK iff magic, version,
 *               msg_type, non-wrapping 64-bit msg_id/callback_id, peer UID/PID/SID,
 *               overflow-safe data_len + sizeof(*hdr) <= total_len (respecting optional
 *               max_total_len with no artificial 4 MiB cap), view_cap_id flag consistency,
 *               reserved == 0, and CRC32C all verify.
 *   terminates: O(1).
 *   effects:    none (pure read via single stack capture; 0 B .bss).
 */
static int kira_bbox_port_msg_hdr_validate(const kira_bbox_port_msg_hdr_t *hdr,
                                           uint32_t expected_uid,
                                           uint32_t expected_lsm_sid,
                                           uint32_t max_total_len) {
    if (!hdr) {
        return KIRA_BBOX_ERR_ARG;
    }
    kira_bbox_port_msg_hdr_t snap = *hdr;

    if (snap.magic != KIRA_BBOX_PORT_MSG_MAGIC ||
        snap.version != KIRA_BBOX_PORT_MSG_VERSION ||
        snap.reserved != 0U ||
        (snap.flags & ~KIRA_BBOX_PORT_FLAG_ALLOWED_MASK) != 0U) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    switch (snap.msg_type) {
    case KIRA_BBOX_PORT_MSG_REQUEST:
    case KIRA_BBOX_PORT_MSG_REPLY:
    case KIRA_BBOX_PORT_MSG_CALLBACK_REQ:
    case KIRA_BBOX_PORT_MSG_DATA_INFO:
        break;
    default:
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (snap.msg_id == 0ULL || snap.msg_id == UINT64_MAX) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (snap.msg_type == KIRA_BBOX_PORT_MSG_CALLBACK_REQ &&
        (snap.callback_id == 0ULL || snap.callback_id == UINT64_MAX)) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (snap.caller_pid == 0U || snap.caller_pid > (uint32_t)INT32_MAX ||
        snap.caller_uid == UINT32_MAX) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if ((expected_uid != 0U && snap.caller_uid != expected_uid) ||
        (expected_lsm_sid != 0U && snap.lsm_sid != expected_lsm_sid)) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    uint64_t required_total = 0ULL;
    if (!kira_bbox_add_u64((uint64_t)snap.data_len,
                           (uint64_t)sizeof(kira_bbox_port_msg_hdr_t),
                           &required_total) ||
        required_total > (uint64_t)snap.total_len ||
        (uint64_t)snap.total_len > (uint64_t)KIRA_BBOX_MAX_PARCEL_BYTES) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    if (max_total_len != 0U && snap.total_len > max_total_len) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    bool pin_flag = (snap.flags & KIRA_BBOX_PORT_FLAG_VIEW_PINNED) != 0U;
    if (pin_flag != (snap.view_cap_id != 0ULL)) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (kira_bbox_crc32c(&snap, offsetof(kira_bbox_port_msg_hdr_t, crc32c)) != snap.crc32c) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_port_view_pin_and_bind
 *   requires:   caps != NULL, out != NULL, base_ptr != NULL,
 *               0 < slice_len <= KIRA_BBOX_MAX_PARCEL_BYTES, sealed_ro <= 1,
 *               required_rights != 0.
 *   ensures:    acquires a capability reference via kira_bbox_cap_acquire_ref strictly
 *               BEFORE binding base_ptr/slice_len into *out; on failure *out remains zeroed.
 *   terminates: O(1).
 *   effects:    increments capability inflight_refs in *caps and writes *out on success (0 B .bss).
 */
static int kira_bbox_port_view_pin_and_bind(kira_bbox_cap_table_t *caps,
                                            uint64_t cap_id,
                                            uint32_t caller_uid,
                                            uint32_t lsm_sid,
                                            uint32_t required_rights,
                                            void *base_ptr,
                                            size_t slice_len,
                                            uint8_t sealed_ro,
                                            kira_bbox_port_view_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (!caps || !out || !base_ptr || slice_len == 0U ||
        slice_len > KIRA_BBOX_MAX_PARCEL_BYTES || sealed_ro > 1U ||
        !kira_huge_truss_range_valid(base_ptr, slice_len)) {
        return KIRA_BBOX_ERR_ARG;
    }
    uint32_t binder_handle = 0U;
    int rc = kira_bbox_cap_acquire_ref(caps, cap_id, caller_uid, lsm_sid,
                                       required_rights, &binder_handle);
    if (rc != KIRA_BBOX_OK) {
        return rc;
    }
    out->cap_id = cap_id;
    out->base_ptr = base_ptr;
    out->slice_len = slice_len;
    out->caller_uid = caller_uid;
    out->lsm_sid = lsm_sid;
    out->binder_handle = binder_handle;
    out->ref_pinned = 1U;
    out->mapped = 1U;
    out->sealed_ro = sealed_ro;
    out->reserved = 0U;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_port_view_check_use
 *   requires:   view != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff view holds an active pinned reference and mapping,
 *               write_intent does not violate sealed_ro, and [offset, offset + len) fits within
 *               view->slice_len without size_t overflow.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int kira_bbox_port_view_check_use(const kira_bbox_port_view_t *view,
                                         size_t offset,
                                         size_t len,
                                         uint8_t write_intent) {
    if (!view || view->ref_pinned == 0U || view->mapped == 0U ||
        view->cap_id == 0ULL || view->base_ptr == NULL || view->slice_len == 0U ||
        view->slice_len > KIRA_BBOX_MAX_PARCEL_BYTES ||
        !kira_huge_truss_range_valid(view->base_ptr, view->slice_len)) {
        return KIRA_BBOX_ERR_CAP;
    }
    if (write_intent != 0U && view->sealed_ro != 0U) {
        return KIRA_BBOX_ERR_SEAL;
    }
    size_t end = 0U;
    if (!kira_bbox_add_sz(offset, len, &end)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end > view->slice_len) {
        return KIRA_BBOX_ERR_PARCEL_LIMIT;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_port_view_unmap_and_release
 *   requires:   caps != NULL, view != NULL.
 *   ensures:    refuses unmap if view->ref_pinned == 0; otherwise unbinds mapping state
 *               before releasing the capability reference via kira_bbox_cap_release_ref
 *               and zeros *view.
 *   terminates: O(1).
 *   effects:    clears *view and decrements capability inflight_refs in *caps (0 B .bss).
 */
static int kira_bbox_port_view_unmap_and_release(kira_bbox_cap_table_t *caps,
                                                 kira_bbox_port_view_t *view) {
    if (!caps || !view || view->ref_pinned == 0U || view->cap_id == 0ULL) {
        return KIRA_BBOX_ERR_CAP;
    }
    uint64_t cap_id = view->cap_id;
    view->mapped = 0U;
    view->base_ptr = NULL;
    view->slice_len = 0U;
    int rc = kira_bbox_cap_release_ref(caps, cap_id);
    memset(view, 0, sizeof(*view));
    return rc;
}

/*
 * Contract: kira_binderbox_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff HugePage parcel arena (> 4 MiB), 16 KiB-strided gated arena,
 *               sorted view table, real memfd F_SEAL_* creation/registration, parcel/SG bounds,
 *               FD-passing limits, peer credential verification, 0-float INT8 LSM/Binder
 *               anomaly checks, and replayable audit log verification pass.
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
    seal_arena.transport_flags |= 0x80U;
    if (kira_bbox_parcel_arena_valid(&seal_arena) ||
        kira_bbox_parcel_arena_read(&seal_arena, 16U, rd_buf, sizeof(rd_buf)) != KIRA_BBOX_ERR_ARG) {
        kira_bbox_parcel_free(&seal_arena);
        (void)close(mfd);
        return -26;
    }
    seal_arena.transport_flags &= ~0x80U;
    seal_arena.seal_flags |= 0x8000U;
    if (kira_bbox_parcel_arena_valid(&seal_arena) ||
        kira_bbox_parcel_arena_read(&seal_arena, 16U, rd_buf, sizeof(rd_buf)) != KIRA_BBOX_ERR_ARG) {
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

    /* 10. Deterministic BinderBox replayable audit log & tamper detection */
    {
        kira_bbox_audit_log_t audit;
        kira_bbox_audit_log_init(&audit);
        uint64_t sid_hash = kira_bbox_sid_hash64(peer.uid, peer.lsm_sid, "/dev/binderfs/kira-waydroid");
        if (kira_bbox_audit_log_append(&audit, 0xB001U, 0U, cap_id, 0x1U) != KIRA_BBOX_OK ||
            kira_bbox_audit_log_append(&audit, 0xB002U, (uint32_t)score.threat_flags, sid_hash, 0x3U) != KIRA_BBOX_OK ||
            kira_bbox_audit_log_replay_verify(&audit) != KIRA_BBOX_OK) {
            return -34;
        }
        /* Tamper detection check: flip one bit in retained record subject_hash */
        audit.records[1].subject_hash ^= 0x1ULL;
        if (kira_bbox_audit_log_replay_verify(&audit) != KIRA_BBOX_ERR_ANOMALY) {
            return -35;
        }
        /* Tamper detection check: mutate flags or reserved field */
        audit.records[1].subject_hash ^= 0x1ULL;
        audit.records[0].flags ^= 0x4U;
        if (kira_bbox_audit_log_replay_verify(&audit) != KIRA_BBOX_ERR_ANOMALY) {
            return -35;
        }
        audit.records[0].flags ^= 0x4U;
        audit.records[0].reserved = 1ULL;
        if (kira_bbox_audit_log_replay_verify(&audit) != KIRA_BBOX_ERR_ANOMALY) {
            return -35;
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

    /* 12. 2 MiB & 6 MiB 16 KiB-strided HugePage arena gated by (sid_hash, granted_mask, gen_epoch) */
    {
        kira_bbox_stride_arena_t sarena;
        size_t req_6m = (size_t)6U * 1024U * 1024U;
        if (kira_bbox_stride_arena_alloc(req_6m, &sarena) != KIRA_BBOX_OK ||
            sarena.arena_bytes != req_6m ||
            sarena.slot_count != (uint32_t)(req_6m / KIRA_BBOX_PAGE_16K) ||
            !kira_huge_truss_is_aligned(sarena.buf.ptr, KIRA_HUGEPAGE_SIZE)) {
            kira_bbox_stride_arena_free(&sarena);
            return -47;
        }

        uint64_t sid_a = kira_bbox_sid_hash64(10042U, 7U, "/dev/binderfs/kira-waydroid");
        uint64_t sid_b = kira_bbox_sid_hash64(10099U, 8U, "/dev/binderfs/kira-waydroid");
        uint32_t slot = 0U;
        kira_bbox_handle_gate_t gate;
        if (kira_bbox_stride_slot_grant(&sarena, sid_a,
                                        KIRA_BBOX_CAP_CALL | KIRA_BBOX_CAP_PASS_FD,
                                        &slot, &gate) != KIRA_BBOX_OK) {
            kira_bbox_stride_arena_free(&sarena);
            return -48;
        }

        const uint8_t payload[8] = { 'K', 'I', 'R', 'A', '1', '6', 'K', '!' };
        uint8_t out_payload[8] = { 0 };
        if (kira_bbox_stride_slot_write(&sarena, slot, &gate, 0U, payload, sizeof(payload)) != KIRA_BBOX_OK ||
            kira_bbox_stride_slot_read(&sarena, slot, &gate, 0U, out_payload, sizeof(out_payload)) != KIRA_BBOX_OK ||
            memcmp(payload, out_payload, sizeof(payload)) != 0 ||
            kira_bbox_stride_slot_write(&sarena, slot, &gate, KIRA_BBOX_STRIDE_BYTES - 4U,
                                        payload, sizeof(payload)) != KIRA_BBOX_ERR_PARCEL_LIMIT ||
            kira_bbox_stride_slot_write(&sarena, slot, &gate, SIZE_MAX - 2U,
                                        payload, sizeof(payload)) != KIRA_BBOX_ERR_OVERFLOW) {
            kira_bbox_stride_arena_free(&sarena);
            return -49;
        }

        /* Cross-SID and insufficient-rights checks must fail closed */
        kira_bbox_handle_gate_t forged = gate;
        forged.sid_hash = sid_b;
        if (kira_bbox_stride_slot_verify(&sarena, slot, &forged, KIRA_BBOX_CAP_CALL) != KIRA_BBOX_ERR_PEER_CRED ||
            kira_bbox_stride_slot_verify(&sarena, slot, &gate, KIRA_BBOX_CAP_ADMIN) != KIRA_BBOX_ERR_CAP) {
            kira_bbox_stride_arena_free(&sarena);
            return -50;
        }

        /* Seal prevents mutation; revoke zeroes payload and advances epoch monotonically */
        uint64_t old_epoch = gate.gen_epoch;
        if (kira_bbox_stride_slot_seal(&sarena, slot, &gate) != KIRA_BBOX_OK ||
            kira_bbox_stride_slot_write(&sarena, slot, &gate, 0U, payload, sizeof(payload)) != KIRA_BBOX_ERR_SEAL ||
            kira_bbox_stride_slot_revoke(&sarena, slot, &gate) != KIRA_BBOX_OK ||
            kira_bbox_stride_slot_verify(&sarena, slot, &gate, KIRA_BBOX_CAP_CALL) != KIRA_BBOX_ERR_CAP) {
            kira_bbox_stride_arena_free(&sarena);
            return -51;
        }

        uint32_t slot2 = 0U;
        kira_bbox_handle_gate_t gate2;
        if (kira_bbox_stride_slot_grant(&sarena, sid_a, KIRA_BBOX_CAP_CALL,
                                        &slot2, &gate2) != KIRA_BBOX_OK ||
            gate2.gen_epoch <= old_epoch) {
            kira_bbox_stride_arena_free(&sarena);
            return -52;
        }

        /* 0-float INT8 LSM guard must flag capability forgery */
        kira_bbox_ipc_telemetry_t cap_tel;
        memset(&cap_tel, 0, sizeof(cap_tel));
        cap_tel.cap_violations = 1U;
        kira_bbox_anomaly_score_t cap_score;
        if (kira_bbox_lsm_guard_score(&cap_tel, NULL, NULL, &cap_score) != KIRA_BBOX_ERR_ANOMALY ||
            (cap_score.threat_flags & KIRA_BBOX_THREAT_CAP_FORGERY) == 0U) {
            kira_bbox_stride_arena_free(&sarena);
            return -53;
        }

        /* Replayable audit log records lifecycle and verifies cleanly */
        kira_bbox_audit_log_t stride_log;
        kira_bbox_audit_log_init(&stride_log);
        if (kira_bbox_audit_log_append(&stride_log, 0xB101U, 0U, sid_a, 0x1U) != KIRA_BBOX_OK ||
            kira_bbox_audit_log_append(&stride_log, 0xB102U, (uint32_t)cap_score.threat_flags, sid_b, 0x2U) != KIRA_BBOX_OK ||
            kira_bbox_audit_log_replay_verify(&stride_log) != KIRA_BBOX_OK) {
            kira_bbox_stride_arena_free(&sarena);
            return -54;
        }

        kira_bbox_stride_arena_free(&sarena);
        if (sarena.slots != NULL || sarena.buf.ptr != NULL) {
            return -55;
        }
    }

    /* 13. Parcel fast-fail bounds, memfd transport_flags pre-check, and sandbox FD cross-check */
    {
        uint8_t tiny_buf[24];
        memset(tiny_buf, 0, sizeof(tiny_buf));
        const uint64_t two_offs[2] = { 0ULL, 24ULL };
        kira_bbox_parcel_tx_t short_tx;
        memset(&short_tx, 0, sizeof(short_tx));
        short_tx.data = tiny_buf;
        short_tx.data_bytes = sizeof(tiny_buf);
        short_tx.offsets = two_offs;
        short_tx.offsets_count = 2U;
        if (kira_bbox_validate_parcel_tx(&short_tx, NULL) != KIRA_BBOX_ERR_TX_BOUNDS) {
            return -56;
        }

        if (kira_bbox_memfd_view_register(&tbl, 600ULL, 0, KIRA_BBOX_PAGE_16K,
                                          KIRA_BBOX_SEAL_IMMUTABLE, 0x80U) != KIRA_BBOX_ERR_ARG) {
            return -57;
        }

        uint8_t two_fd_buf[48];
        memset(two_fd_buf, 0, sizeof(two_fd_buf));
        wr_le32(two_fd_buf + 0U, KIRA_BBOX_OBJ_FD);
        wr_le32(two_fd_buf + 24U, KIRA_BBOX_OBJ_FD);
        kira_bbox_parcel_tx_t two_fd_tx;
        memset(&two_fd_tx, 0, sizeof(two_fd_tx));
        two_fd_tx.data = two_fd_buf;
        two_fd_tx.data_bytes = sizeof(two_fd_buf);
        two_fd_tx.offsets = two_offs;
        two_fd_tx.offsets_count = 2U;
        two_fd_tx.tx_flags = KIRA_BBOX_TF_ACCEPT_FDS;
        two_fd_tx.fd_limit = 4U;

        kira_bbox_fd_policy_t tight_fpol;
        memset(&tight_fpol, 0, sizeof(tight_fpol));
        tight_fpol.max_fds_per_tx = 1U;

        kira_bbox_sandbox_req_t fd_sreq;
        memset(&fd_sreq, 0, sizeof(fd_sreq));
        fd_sreq.parcel_tx = &two_fd_tx;
        fd_sreq.fd_policy = &tight_fpol;
        if (kira_bbox_sandbox_validate_tx(&fd_sreq, NULL) != KIRA_BBOX_ERR_FD_LIMIT) {
            return -58;
        }
    }

    /* 14. 2 MiB MADV_HUGEPAGE tx ring staging (> 4 MiB) & zero-float INT8 IPC pool pressure guard */
    {
        kira_bbox_tx_ring_t ring;
        size_t req_6m = (size_t)6U * 1024U * 1024U;
        if (kira_bbox_tx_ring_stage_alloc(req_6m, KIRA_BBOX_PAGE_16K, &ring) != KIRA_BBOX_OK ||
            ring.ring_bytes != req_6m ||
            ring.slot_count != (uint32_t)(req_6m / KIRA_BBOX_PAGE_16K) ||
            (ring.buf.mapped_len >= KIRA_HUGEPAGE_SIZE &&
             !kira_huge_truss_is_aligned(ring.buf.ptr, KIRA_HUGEPAGE_SIZE))) {
            kira_bbox_tx_ring_stage_free(&ring);
            return -59;
        }
        ring.head_idx = 3U;
        if (kira_bbox_tx_ring_reset_pages(&ring) != KIRA_BBOX_OK || ring.head_idx != 0U) {
            kira_bbox_tx_ring_stage_free(&ring);
            return -60;
        }
        kira_bbox_tx_ring_stage_free(&ring);
        if (ring.buf.ptr != NULL || ring.ring_bytes != 0U) {
            return -61;
        }

        int8_t p = -1;
        if (kira_bbox_ipc_pool_pressure_i8(0ULL, req_6m) != 0 ||
            kira_bbox_ipc_pool_pressure_i8(req_6m / 2U, req_6m) != 63 ||
            kira_bbox_ipc_pool_pressure_i8(req_6m - 1U, req_6m) > 126 ||
            kira_bbox_ipc_pool_pressure_i8(req_6m, req_6m) != 127 ||
            kira_bbox_ipc_pool_pressure_i8(1ULL, 0ULL) != 127 ||
            kira_bbox_ipc_pool_admit(req_6m / 2U, 4096U, req_6m, &p) != KIRA_BBOX_OK ||
            p < 63 || p > 126 ||
            kira_bbox_ipc_pool_admit(req_6m / 2U, req_6m / 2U, req_6m, &p) != KIRA_BBOX_ERR_PARCEL_LIMIT ||
            p != 127 ||
            kira_bbox_ipc_pool_admit(UINT64_MAX - 10ULL, 32ULL, UINT64_MAX, &p) != KIRA_BBOX_ERR_OVERFLOW ||
            p != 127) {
            return -62;
        }
    }

    /* 15. Zero-float INT8 LSM txn anomaly guard & 2 MiB MADV_HUGEPAGE reply/scatter arena */
    {
        kira_bbox_txn_lsm_sample_t s;
        memset(&s, 0, sizeof(s));
        s.txn_flags = KIRA_BBOX_TF_ACCEPT_FDS;
        s.caller_uid = 10042U;
        s.expected_uid = 10042U;
        s.caller_pid = 4242U;
        s.expected_pid = 4242U;
        s.obj_count = 4U;
        s.handle_count = 2U;
        s.ipc_rate = 16U;
        s.ipc_quota = 128U;

        int8_t lsm_s = -1;
        if (kira_bbox_lsm_txn_guard_admit(&s, &lsm_s) != KIRA_BBOX_OK ||
            lsm_s < 0 || lsm_s > 126) {
            return -63;
        }
        if (kira_bbox_lsm_txn_guard_admit(NULL, &lsm_s) != KIRA_BBOX_ERR_ANOMALY ||
            lsm_s != 127) {
            return -64;
        }

        kira_bbox_txn_lsm_sample_t bad = s;
        bad.txn_flags = 0x80000000U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -65;
        }
        bad = s;
        bad.caller_uid = 10099U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -66;
        }
        bad = s;
        bad.caller_pid = 9999U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -67;
        }
        bad = s;
        bad.obj_count = KIRA_BBOX_MAX_OBJECTS + 1U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -68;
        }
        bad = s;
        bad.handle_count = KIRA_BBOX_MAX_OBJECTS + 1U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -69;
        }
        bad = s;
        bad.ipc_rate = bad.ipc_quota;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -70;
        }
        bad = s;
        bad.ipc_quota = 0U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -71;
        }
        bad = s;
        bad.syscall_denied = 1U;
        if (kira_bbox_lsm_txn_anomaly_i8(&bad) != 127) {
            return -72;
        }

        kira_bbox_reply_arena_t rarena;
        size_t req_6m = (size_t)6U * 1024U * 1024U;
        if (kira_bbox_reply_arena_alloc(req_6m, KIRA_BBOX_PAGE_16K, &rarena) != KIRA_BBOX_OK ||
            rarena.arena_bytes != req_6m ||
            rarena.seg_align != KIRA_BBOX_PAGE_16K ||
            (rarena.buf.mapped_len >= KIRA_HUGEPAGE_SIZE &&
             !kira_huge_truss_is_aligned(rarena.buf.ptr, KIRA_HUGEPAGE_SIZE))) {
            kira_bbox_reply_arena_free(&rarena);
            return -73;
        }
        rarena.used_bytes = 4096U;
        rarena.seg_count = 2U;
        if (kira_bbox_reply_arena_reset_pages(&rarena) != KIRA_BBOX_OK ||
            rarena.used_bytes != 0U || rarena.seg_count != 0U) {
            kira_bbox_reply_arena_free(&rarena);
            return -74;
        }
        kira_bbox_reply_arena_free(&rarena);
        if (rarena.buf.ptr != NULL || rarena.arena_bytes != 0U) {
            return -75;
        }
    }

    /* 16. 64 B port message header validation & pinned ref-before-map view lifecycle */
    {
        kira_bbox_port_msg_hdr_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.magic = KIRA_BBOX_PORT_MSG_MAGIC;
        hdr.version = KIRA_BBOX_PORT_MSG_VERSION;
        hdr.msg_type = KIRA_BBOX_PORT_MSG_REQUEST;
        hdr.data_len = 6U * 1024U * 1024U;
        hdr.total_len = hdr.data_len + (uint32_t)sizeof(hdr);
        hdr.msg_id = 42ULL;
        hdr.caller_uid = 10042U;
        hdr.caller_pid = 4242U;
        hdr.lsm_sid = 7U;
        if (kira_bbox_port_msg_hdr_seal_crc(&hdr) != KIRA_BBOX_OK ||
            kira_bbox_port_msg_hdr_validate(&hdr, 10042U, 7U, 0U) != KIRA_BBOX_OK) {
            return -76;
        }

        /* Bad magic, bad CRC, truncated total_len, mismatched peer, and pin inconsistency fail closed */
        kira_bbox_port_msg_hdr_t bad_hdr = hdr;
        bad_hdr.magic = 0U;
        if (kira_bbox_port_msg_hdr_validate(&bad_hdr, 10042U, 7U, 0U) != KIRA_BBOX_ERR_TX_BOUNDS) {
            return -77;
        }
        bad_hdr = hdr;
        bad_hdr.crc32c ^= 1U;
        if (kira_bbox_port_msg_hdr_validate(&bad_hdr, 10042U, 7U, 0U) != KIRA_BBOX_ERR_TX_BOUNDS) {
            return -78;
        }
        bad_hdr = hdr;
        bad_hdr.total_len = (uint32_t)sizeof(hdr) + 16U;
        if (kira_bbox_port_msg_hdr_seal_crc(&bad_hdr) != KIRA_BBOX_OK ||
            kira_bbox_port_msg_hdr_validate(&bad_hdr, 10042U, 7U, 0U) != KIRA_BBOX_ERR_PARCEL_LIMIT) {
            return -79;
        }
        bad_hdr = hdr;
        bad_hdr.msg_type = KIRA_BBOX_PORT_MSG_CALLBACK_REQ;
        bad_hdr.callback_id = 0ULL;
        if (kira_bbox_port_msg_hdr_seal_crc(&bad_hdr) != KIRA_BBOX_OK ||
            kira_bbox_port_msg_hdr_validate(&bad_hdr, 10042U, 7U, 0U) != KIRA_BBOX_ERR_TX_BOUNDS) {
            return -80;
        }
        bad_hdr = hdr;
        bad_hdr.flags = KIRA_BBOX_PORT_FLAG_VIEW_PINNED;
        bad_hdr.view_cap_id = 0ULL;
        if (kira_bbox_port_msg_hdr_seal_crc(&bad_hdr) != KIRA_BBOX_OK ||
            kira_bbox_port_msg_hdr_validate(&bad_hdr, 10042U, 7U, 0U) != KIRA_BBOX_ERR_CAP) {
            return -81;
        }
        if (kira_bbox_port_msg_hdr_validate(&hdr, 10099U, 7U, 0U) != KIRA_BBOX_ERR_PEER_CRED) {
            return -82;
        }

        /* Pinned ref-before-map view lifecycle */
        uint8_t view_buf[64];
        memset(view_buf, 0, sizeof(view_buf));
        kira_bbox_cap_table_t vcaps;
        kira_bbox_cap_table_init(&vcaps);
        uint64_t vcap = 0ULL;
        if (kira_bbox_cap_grant(&vcaps, 99U, 10042U, 7U, KIRA_BBOX_CAP_CALL, &vcap) != KIRA_BBOX_OK) {
            return -83;
        }
        kira_bbox_port_view_t pview;
        memset(&pview, 0, sizeof(pview));
        if (kira_bbox_port_view_check_use(&pview, 0U, 8U, 0U) != KIRA_BBOX_ERR_CAP ||
            kira_bbox_port_view_unmap_and_release(&vcaps, &pview) != KIRA_BBOX_ERR_CAP) {
            return -84;
        }
        if (kira_bbox_port_view_pin_and_bind(&vcaps, vcap, 10042U, 7U, KIRA_BBOX_CAP_CALL,
                                             view_buf, sizeof(view_buf), 1U, &pview) != KIRA_BBOX_OK) {
            return -85;
        }
        if (kira_bbox_port_view_check_use(&pview, 0U, 32U, 0U) != KIRA_BBOX_OK ||
            kira_bbox_port_view_check_use(&pview, 0U, 8U, 1U) != KIRA_BBOX_ERR_SEAL ||
            kira_bbox_port_view_check_use(&pview, 60U, 8U, 0U) != KIRA_BBOX_ERR_PARCEL_LIMIT ||
            kira_bbox_port_view_check_use(&pview, SIZE_MAX - 2U, 8U, 0U) != KIRA_BBOX_ERR_OVERFLOW) {
            return -86;
        }
        if (kira_bbox_port_view_unmap_and_release(&vcaps, &pview) != KIRA_BBOX_OK ||
            pview.ref_pinned != 0U || pview.mapped != 0U ||
            kira_bbox_port_view_check_use(&pview, 0U, 8U, 0U) != KIRA_BBOX_ERR_CAP ||
            kira_bbox_port_view_unmap_and_release(&vcaps, &pview) != KIRA_BBOX_ERR_CAP) {
            return -87;
        }
    }

    return 0;
}

/*
 * Contract: kira_binderbox_secure_connect_types
 *   Peer identity, port contract, and append-only handshake proof types.
 *   Sized well below 64 KiB for safe stack usage and zero global locking.
 */
#define KIRA_BBOX_SID_MAX_BYTES 64U
#define KIRA_BBOX_PROOF_LOG_CAP 64U

typedef struct kira_sid {
    uint8_t  bytes[KIRA_BBOX_SID_MAX_BYTES];
    uint32_t len;
} kira_sid_t;

typedef struct kira_port_contract {
    uint64_t max_payload_bytes;
    uint32_t max_handles;
    uint32_t required_seals;
    int8_t   lsm_threshold_i8;
} kira_port_contract_t;

typedef struct kira_port {
    kira_sid_t peer_sid;
    uint64_t   port_id;
    uint64_t   payload_bytes;
    uint32_t   handle_count;
    uint32_t   active_seals;
    int8_t     lsm_score_i8;
    bool       connected;
} kira_port_t;

typedef struct kira_proof_entry {
    uint64_t seq;
    uint64_t port_id;
    uint64_t payload_bytes;
    uint32_t handle_count;
    int32_t  status;
    uint64_t digest;
    uint32_t peer_sid_len;
    uint8_t  peer_sid[KIRA_BBOX_SID_MAX_BYTES];
} kira_proof_entry_t;

typedef struct kira_proof_log {
    uint32_t           count;
    uint32_t           overflowed;
    uint64_t           last_digest;
    kira_proof_entry_t entries[KIRA_BBOX_PROOF_LOG_CAP];
} kira_proof_log_t;

_Static_assert(sizeof(kira_proof_log_t) < 65536U,
               "kira_proof_log_t must stay < 64 KiB");

/*
 * Contract: kira_bbox_fnv1a_u64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 64-bit FNV-1a hash folded over data[0..len-1]; returns input hash
 *               unchanged when data == NULL and len > 0.
 *   terminates: O(len).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static uint64_t kira_bbox_fnv1a_u64(uint64_t hash, const void *data, size_t len) {
    if (!data && len > 0U) {
        return hash;
    }
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0U; i < len; ++i) {
        hash ^= (uint64_t)p[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

/*
 * Contract: kira_bbox_ct_sid_equal
 *   requires:   none (NULL or out-of-range lengths return false).
 *   ensures:    returns true iff both SIDs have equal length in [1, KIRA_BBOX_SID_MAX_BYTES]
 *               and identical bytes, using constant-time loop over KIRA_BBOX_SID_MAX_BYTES.
 *   terminates: O(KIRA_BBOX_SID_MAX_BYTES).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static bool kira_bbox_ct_sid_equal(const kira_sid_t *a, const kira_sid_t *b) {
    if (!a || !b) {
        return false;
    }
    if (a->len == 0U || a->len > KIRA_BBOX_SID_MAX_BYTES ||
        b->len == 0U || b->len > KIRA_BBOX_SID_MAX_BYTES) {
        return false;
    }
    uint32_t diff = a->len ^ b->len;
    for (size_t i = 0U; i < KIRA_BBOX_SID_MAX_BYTES; ++i) {
        uint32_t in_a = (i < a->len) ? 1U : 0U;
        uint32_t in_b = (i < b->len) ? 1U : 0U;
        uint32_t ba = (uint32_t)a->bytes[i] & (0U - in_a);
        uint32_t bb = (uint32_t)b->bytes[i] & (0U - in_b);
        diff |= (ba ^ bb);
    }
    return diff == 0U;
}

/*
 * Contract: kira_bbox_proof_append
 *   requires:   proof != NULL, port != NULL.
 *   ensures:    updates proof->last_digest with FNV-1a chain hash over seq, port identity,
 *               payload/handle counts, status, and bounded peer SID; appends entry to
 *               proof->entries if count < KIRA_BBOX_PROOF_LOG_CAP, else increments overflowed
 *               (saturating at UINT32_MAX) and returns KIRA_BBOX_ERR_FULL.
 *   terminates: O(min(port->peer_sid.len, KIRA_BBOX_SID_MAX_BYTES)).
 *   effects:    mutates *proof only (0 float, 0 B .bss).
 */
static int kira_bbox_proof_append(kira_proof_log_t *proof,
                                  const kira_port_t *port,
                                  int32_t status) {
    if (!proof || !port) {
        return KIRA_BBOX_ERR_ARG;
    }
    uint64_t seq = (uint64_t)proof->count + (uint64_t)proof->overflowed + 1ULL;
    uint64_t h = (proof->last_digest != 0ULL) ? proof->last_digest : 14695981039346656037ULL;
    h = kira_bbox_fnv1a_u64(h, &seq, sizeof(seq));
    h = kira_bbox_fnv1a_u64(h, &port->port_id, sizeof(port->port_id));
    h = kira_bbox_fnv1a_u64(h, &port->payload_bytes, sizeof(port->payload_bytes));
    h = kira_bbox_fnv1a_u64(h, &port->handle_count, sizeof(port->handle_count));
    h = kira_bbox_fnv1a_u64(h, &status, sizeof(status));
    if (port->peer_sid.len > 0U && port->peer_sid.len <= KIRA_BBOX_SID_MAX_BYTES) {
        h = kira_bbox_fnv1a_u64(h, port->peer_sid.bytes, (size_t)port->peer_sid.len);
    }

    proof->last_digest = h;
    if (proof->count >= KIRA_BBOX_PROOF_LOG_CAP) {
        if (proof->overflowed < UINT32_MAX) {
            proof->overflowed++;
        }
        return KIRA_BBOX_ERR_FULL;
    }

    kira_proof_entry_t *e = &proof->entries[proof->count];
    e->seq = seq;
    e->port_id = port->port_id;
    e->payload_bytes = port->payload_bytes;
    e->handle_count = port->handle_count;
    e->status = status;
    e->digest = h;
    e->peer_sid_len = 0U;
    memset(e->peer_sid, 0, sizeof(e->peer_sid));
    if (port->peer_sid.len > 0U && port->peer_sid.len <= KIRA_BBOX_SID_MAX_BYTES) {
        e->peer_sid_len = port->peer_sid.len;
        memcpy(e->peer_sid, port->peer_sid.bytes, (size_t)port->peer_sid.len);
    }
    proof->count++;
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_binderbox_secure_connect
 *   requires:   port != NULL, expected_sid != NULL, c != NULL, proof != NULL.
 *   ensures:    performs constant-time peer SID equality verification, enforces
 *               contract payload/handle/seal bounds and 0-float INT8 LSM gate
 *               (threshold and score < 127, fail-closed at 127), rejects mismatches
 *               without setting port->connected, and appends an immutable event
 *               record into proof. No artificial 4 MiB payload cap is applied.
 *   terminates: O(KIRA_BBOX_SID_MAX_BYTES).
 *   effects:    updates port->connected and appends to *proof (0 B .bss).
 */
int kira_binderbox_secure_connect(kira_port_t *port,
                                  const kira_sid_t *expected_sid,
                                  const kira_port_contract_t *c,
                                  kira_proof_log_t *proof) {
    if (!port || !expected_sid || !c || !proof) {
        return KIRA_BBOX_ERR_ARG;
    }

    port->connected = false;
    int32_t rc = KIRA_BBOX_OK;

    if (c->max_payload_bytes == 0ULL) {
        rc = KIRA_BBOX_ERR_ARG;
    } else if (c->lsm_threshold_i8 < 0 || c->lsm_threshold_i8 >= 127 ||
               port->lsm_score_i8 < 0 || port->lsm_score_i8 > c->lsm_threshold_i8 ||
               port->lsm_score_i8 >= 127) {
        rc = KIRA_BBOX_ERR_ANOMALY;
    } else if (!kira_bbox_ct_sid_equal(&port->peer_sid, expected_sid)) {
        rc = KIRA_BBOX_ERR_PEER_CRED;
    } else if (port->payload_bytes > c->max_payload_bytes) {
        rc = KIRA_BBOX_ERR_PARCEL_LIMIT;
    } else if (port->handle_count > c->max_handles) {
        rc = KIRA_BBOX_ERR_FD_LIMIT;
    } else if ((port->active_seals & c->required_seals) != c->required_seals) {
        rc = KIRA_BBOX_ERR_SEAL;
    }

    int log_rc = kira_bbox_proof_append(proof, port, rc);
    if (log_rc != KIRA_BBOX_OK) {
        return log_rc;
    }
    if (rc == KIRA_BBOX_OK) {
        port->connected = true;
    }
    return rc;
}

/*
 * Contract: kira_bbox_port_bind_t
 *   requires:   caller initializes all port identity fields before validation.
 *   ensures:    compact 40-byte descriptor (<= 64 B) for 4-way client port binding
 *               and non-zero reply message ID checks.
 *   terminates: compile-time layout invariant.
 *   effects:    none (0 B .bss).
 */
typedef struct kira_bbox_port_bind {
    uint64_t client_port_id;
    uint64_t server_port_id;
    uint64_t conn_port_id;
    uint64_t client_epoch;
    uint32_t reply_msg_id;
    uint32_t flags;
} kira_bbox_port_bind_t;

_Static_assert(sizeof(kira_bbox_port_bind_t) <= 64U,
               "kira_bbox_port_bind_t must stay <= 64 B");

/*
 * Contract: kira_bbox_validate_client_port
 *   requires:   bound != NULL, msg != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff all 4 port identity fields
 *               (client_port_id, server_port_id, conn_port_id, client_epoch)
 *               are non-zero and match exactly, msg->reply_msg_id != 0, and
 *               matches bound->reply_msg_id when bound->reply_msg_id != 0;
 *               fails closed with KIRA_BBOX_ERR_ARG or KIRA_BBOX_ERR_PEER_CRED.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss).
 */
static int kira_bbox_validate_client_port(const kira_bbox_port_bind_t *bound,
                                          const kira_bbox_port_bind_t *msg) {
    if (!bound || !msg) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (bound->client_port_id == 0ULL || bound->server_port_id == 0ULL ||
        bound->conn_port_id == 0ULL || bound->client_epoch == 0ULL ||
        msg->reply_msg_id == 0U) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (bound->client_port_id != msg->client_port_id ||
        bound->server_port_id != msg->server_port_id ||
        bound->conn_port_id != msg->conn_port_id ||
        bound->client_epoch != msg->client_epoch) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    if (bound->reply_msg_id != 0U && bound->reply_msg_id != msg->reply_msg_id) {
        return KIRA_BBOX_ERR_PEER_CRED;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_validate_data_info
 *   requires:   none (all inputs are unsigned bounds descriptors).
 *   ensures:    returns KIRA_BBOX_OK iff data_info_offset <= total_len and
 *               (when entry_count > 0) entry_stride > 0 and
 *               data_info_offset + entry_count * entry_stride <= total_len
 *               with no uint64_t overflow; returns KIRA_BBOX_ERR_ARG,
 *               KIRA_BBOX_ERR_OVERFLOW, or KIRA_BBOX_ERR_TX_BOUNDS otherwise.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss).
 */
static int kira_bbox_validate_data_info(uint64_t total_len,
                                        uint64_t data_info_offset,
                                        uint32_t entry_count,
                                        uint32_t entry_stride) {
    if (entry_count == 0U) {
        return (data_info_offset <= total_len) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (entry_stride == 0U) {
        return KIRA_BBOX_ERR_ARG;
    }
    uint64_t entries_bytes = 0ULL;
    if (!kira_bbox_mul_u64((uint64_t)entry_count, (uint64_t)entry_stride, &entries_bytes)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    uint64_t end_off = 0ULL;
    if (!kira_bbox_add_u64(data_info_offset, entries_bytes, &end_off)) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (end_off > total_len) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_proof_replay_verify
 *   requires:   proof != NULL.
 *   ensures:    returns KIRA_BBOX_OK iff proof->overflowed == 0,
 *               proof->count <= KIRA_BBOX_PROOF_LOG_CAP, every entry has
 *               strictly monotonic contiguous seq (1..count) and valid
 *               peer_sid_len, every recomputed FNV-1a chain digest equals
 *               entry->digest, and final digest equals proof->last_digest;
 *               fails closed with KIRA_BBOX_ERR_ARG, KIRA_BBOX_ERR_OVERFLOW,
 *               KIRA_BBOX_ERR_TX_BOUNDS, or KIRA_BBOX_ERR_ANOMALY.
 *   terminates: O(proof->count * KIRA_BBOX_SID_MAX_BYTES).
 *   effects:    none (pure read-only verification, 0 B .bss).
 */
static int kira_bbox_proof_replay_verify(const kira_proof_log_t *proof) {
    if (!proof) {
        return KIRA_BBOX_ERR_ARG;
    }
    if (proof->overflowed != 0U) {
        return KIRA_BBOX_ERR_OVERFLOW;
    }
    if (proof->count > KIRA_BBOX_PROOF_LOG_CAP) {
        return KIRA_BBOX_ERR_TX_BOUNDS;
    }
    if (proof->count == 0U) {
        return (proof->last_digest == 0ULL) ? KIRA_BBOX_OK : KIRA_BBOX_ERR_ANOMALY;
    }

    uint64_t prev_digest = 0ULL;
    uint64_t prev_seq = 0ULL;
    for (uint32_t i = 0U; i < proof->count; ++i) {
        const kira_proof_entry_t *e = &proof->entries[i];
        if (e->seq <= prev_seq || e->seq != (uint64_t)i + 1ULL) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        if (e->peer_sid_len > KIRA_BBOX_SID_MAX_BYTES) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        uint64_t h = (prev_digest != 0ULL) ? prev_digest : 14695981039346656037ULL;
        h = kira_bbox_fnv1a_u64(h, &e->seq, sizeof(e->seq));
        h = kira_bbox_fnv1a_u64(h, &e->port_id, sizeof(e->port_id));
        h = kira_bbox_fnv1a_u64(h, &e->payload_bytes, sizeof(e->payload_bytes));
        h = kira_bbox_fnv1a_u64(h, &e->handle_count, sizeof(e->handle_count));
        h = kira_bbox_fnv1a_u64(h, &e->status, sizeof(e->status));
        if (e->peer_sid_len > 0U) {
            h = kira_bbox_fnv1a_u64(h, e->peer_sid, (size_t)e->peer_sid_len);
        }
        if (h != e->digest) {
            return KIRA_BBOX_ERR_ANOMALY;
        }
        prev_digest = h;
        prev_seq = e->seq;
    }
    if (prev_digest != proof->last_digest) {
        return KIRA_BBOX_ERR_ANOMALY;
    }
    return KIRA_BBOX_OK;
}

/*
 * Contract: kira_bbox_dot_i8_x32
 *   requires:   a != NULL and b != NULL, each pointing to 32 readable int8_t values.
 *   ensures:    returns exact 0-float signed INT32 dot product sum_{i=0..31} a[i]*b[i]
 *               (returns 0 if a == NULL or b == NULL); AVX2 path is bit-exact with
 *               the ISO C11 scalar fallback across all [-128, 127] inputs.
 *   terminates: O(1) (fixed 32-element vector).
 *   effects:    none (pure, 0 B .bss).
 */
static int32_t kira_bbox_dot_i8_x32(const int8_t *a, const int8_t *b) {
    if (!a || !b) {
        return 0;
    }
#if defined(__AVX2__)
    __m128i a_lo = _mm_loadu_si128((const __m128i *)(const void *)a);
    __m128i a_hi = _mm_loadu_si128((const __m128i *)(const void *)(a + 16));
    __m128i b_lo = _mm_loadu_si128((const __m128i *)(const void *)b);
    __m128i b_hi = _mm_loadu_si128((const __m128i *)(const void *)(b + 16));

    __m256i p_lo = _mm256_madd_epi16(_mm256_cvtepi8_epi16(a_lo),
                                     _mm256_cvtepi8_epi16(b_lo));
    __m256i p_hi = _mm256_madd_epi16(_mm256_cvtepi8_epi16(a_hi),
                                     _mm256_cvtepi8_epi16(b_hi));
    __m256i sum8 = _mm256_add_epi32(p_lo, p_hi);
    __m128i s_lo = _mm256_castsi256_si128(sum8);
    __m128i s_hi = _mm256_extracti128_si256(sum8, 1);
    __m128i sum4 = _mm_add_epi32(s_lo, s_hi);
    __m128i sum2 = _mm_add_epi32(sum4, _mm_srli_si128(sum4, 8));
    __m128i sum1 = _mm_add_epi32(sum2, _mm_srli_si128(sum2, 4));
    return _mm_cvtsi128_si32(sum1);
#else
    int32_t acc = 0;
    for (size_t i = 0U; i < 32U; ++i) {
        acc += (int32_t)a[i] * (int32_t)b[i];
    }
    return acc;
#endif
}

/*
 * Contract: kira_binderbox_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all BinderBox alignment, confinement, transport,
 *               secure-connect contract, client-port binding, data-info bounds,
 *               proof replay, INT8x32 dot product, and extended sandbox selftests pass.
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

    /* Secure connect: constant-time SID check, >4 MiB contract payload, fail-closed, append-only proof */
    kira_sid_t expected_sid;
    memset(&expected_sid, 0, sizeof(expected_sid));
    const char sid_text[] = "S-1-5-21-1001";
    expected_sid.len = (uint32_t)(sizeof(sid_text) - 1U);
    memcpy(expected_sid.bytes, sid_text, expected_sid.len);

    kira_port_contract_t contract;
    memset(&contract, 0, sizeof(contract));
    contract.max_payload_bytes = (uint64_t)16U * 1024U * 1024U;
    contract.max_handles = 4U;
    contract.required_seals = KIRA_BBOX_SEAL_WRITE;
    contract.lsm_threshold_i8 = 96;

    kira_proof_log_t proof_log;
    memset(&proof_log, 0, sizeof(proof_log));

    kira_port_t port;
    memset(&port, 0, sizeof(port));
    port.peer_sid = expected_sid;
    port.port_id = 42ULL;
    port.payload_bytes = (uint64_t)8U * 1024U * 1024U;
    port.handle_count = 2U;
    port.active_seals = KIRA_BBOX_SEAL_WRITE | KIRA_BBOX_SEAL_SHRINK;
    port.lsm_score_i8 = 32;

    if (kira_binderbox_secure_connect(&port, &expected_sid, &contract, &proof_log) != KIRA_BBOX_OK ||
        !port.connected || proof_log.count != 1U || proof_log.entries[0].status != KIRA_BBOX_OK) {
        return -9;
    }

    /* SID mismatch must fail closed and append proof entry */
    kira_sid_t bad_sid = expected_sid;
    bad_sid.bytes[bad_sid.len - 1U] ^= 1U;
    if (kira_binderbox_secure_connect(&port, &bad_sid, &contract, &proof_log) != KIRA_BBOX_ERR_PEER_CRED ||
        port.connected || proof_log.count != 2U ||
        proof_log.entries[1].status != KIRA_BBOX_ERR_PEER_CRED ||
        proof_log.entries[1].digest == proof_log.entries[0].digest) {
        return -10;
    }

    /* Payload and handle bounds enforcement */
    port.payload_bytes = contract.max_payload_bytes + 1ULL;
    if (kira_binderbox_secure_connect(&port, &expected_sid, &contract, &proof_log) != KIRA_BBOX_ERR_PARCEL_LIMIT ||
        port.connected || proof_log.count != 3U) {
        return -11;
    }
    port.payload_bytes = 1024ULL;
    port.handle_count = contract.max_handles + 1U;
    if (kira_binderbox_secure_connect(&port, &expected_sid, &contract, &proof_log) != KIRA_BBOX_ERR_FD_LIMIT ||
        port.connected || proof_log.count != 4U) {
        return -12;
    }

    /* 4-way client port binding + non-zero reply_msg_id validation */
    kira_bbox_port_bind_t bind_ok = {
        .client_port_id = 101ULL,
        .server_port_id = 202ULL,
        .conn_port_id = 303ULL,
        .client_epoch = 7ULL,
        .reply_msg_id = 19U,
        .flags = 0U
    };
    kira_bbox_port_bind_t bind_msg = bind_ok;
    if (kira_bbox_validate_client_port(&bind_ok, &bind_msg) != KIRA_BBOX_OK) {
        return -13;
    }
    bind_msg.reply_msg_id = 0U;
    if (kira_bbox_validate_client_port(&bind_ok, &bind_msg) != KIRA_BBOX_ERR_PEER_CRED) {
        return -14;
    }
    bind_msg = bind_ok;
    bind_msg.client_epoch = 8ULL;
    if (kira_bbox_validate_client_port(&bind_ok, &bind_msg) != KIRA_BBOX_ERR_PEER_CRED) {
        return -15;
    }

    /* Overflow-safe nested data-info bounds */
    if (kira_bbox_validate_data_info(1024ULL, 64ULL, 8U, 16U) != KIRA_BBOX_OK) {
        return -16;
    }
    if (kira_bbox_validate_data_info(1024ULL, UINT64_MAX - 8ULL, 2U, 16U) != KIRA_BBOX_ERR_OVERFLOW) {
        return -17;
    }
    if (kira_bbox_validate_data_info(128ULL, 64ULL, 5U, 16U) != KIRA_BBOX_ERR_TX_BOUNDS) {
        return -18;
    }

    /* Proof replay verification: valid chain, tampered digest, non-monotonic seq, overflowed */
    if (kira_bbox_proof_replay_verify(&proof_log) != KIRA_BBOX_OK) {
        return -19;
    }
    proof_log.entries[1].digest ^= 1ULL;
    if (kira_bbox_proof_replay_verify(&proof_log) != KIRA_BBOX_ERR_ANOMALY) {
        return -20;
    }
    proof_log.entries[1].digest ^= 1ULL;
    proof_log.entries[2].seq = proof_log.entries[1].seq;
    if (kira_bbox_proof_replay_verify(&proof_log) != KIRA_BBOX_ERR_ANOMALY) {
        return -21;
    }
    proof_log.entries[2].seq = 3ULL;
    proof_log.overflowed = 1U;
    if (kira_bbox_proof_replay_verify(&proof_log) != KIRA_BBOX_ERR_OVERFLOW) {
        return -22;
    }

    /* Exact signed INT8x32 dot product parity */
    int8_t vec_a[32];
    int8_t vec_b[32];
    int32_t expected_dot = 0;
    for (size_t i = 0U; i < 32U; ++i) {
        vec_a[i] = (i == 0U) ? (int8_t)-128 : (int8_t)((int)i - 16);
        vec_b[i] = (i == 0U) ? (int8_t)-128 : (int8_t)(15 - (int)i);
        expected_dot += (int32_t)vec_a[i] * (int32_t)vec_b[i];
    }
    if (kira_bbox_dot_i8_x32(vec_a, vec_b) != expected_dot) {
        return -23;
    }

    return 0;
}
