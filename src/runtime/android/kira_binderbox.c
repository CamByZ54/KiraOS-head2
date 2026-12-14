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
 *               2 MiB HugePage parcel arenas, and F_SEAL_* memfd view invariants.
 *   terminates: bounded slot lookup (O(log N) binary search).
 *   effects:    updates caller-owned binderbox state only (0 B .bss).
 */

int kira_bbox_validate_binderfs_path(const char *dev_path) {
    if (!dev_path || !dev_path[0]) {
        return KIRA_BBOX_ERR_ARG;
    }
    /* Reject path traversal, dot segments, backslashes, double/trailing slashes, or control bytes. */
    size_t len = 0U;
    for (const char *p = dev_path; *p; p++, len++) {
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
    out->requested_bytes = parcel_bytes;
    out->transport_flags = flags;
    out->seal_flags = 0U;
    return KIRA_BBOX_OK;
}

void kira_bbox_parcel_free(kira_bbox_parcel_arena_t *arena) {
    if (!arena) {
        return;
    }
    kira_huge_free(&arena->buf);
    memset(arena, 0, sizeof(*arena));
}

void kira_bbox_view_table_init(kira_bbox_view_table_t *tbl) {
    if (!tbl) {
        return;
    }
    memset(tbl, 0, sizeof(*tbl));
}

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

int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals) {
    if (fd < 0 || seals == 0U) {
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

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFU));
    wr_le32(p + 4U, (uint32_t)(v >> 32));
}

int kira_binderbox_layer3_selftest(void) {
    /* 1. Verify lifted parcel cap (> 1 MiB, > 4 MiB) via 2 MiB HugePage arena */
    uint32_t flags = 0U;
    size_t large_parcel = (size_t)4U * 1024U * 1024U;
    if (kira_bbox_select_transport(large_parcel, &flags) != KIRA_BBOX_OK ||
        flags != KIRA_BBOX_TF_MEMFD_ZC) {
        return -1;
    }

    kira_bbox_parcel_arena_t arena;
    if (kira_bbox_parcel_alloc((size_t)2U * 1024U * 1024U, &arena) != KIRA_BBOX_OK ||
        arena.buf.ptr == NULL || arena.buf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_bbox_parcel_free(&arena);
        return -2;
    }
    kira_bbox_parcel_free(&arena);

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

    return 0;
}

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

    /* Zero-copy threshold */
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
