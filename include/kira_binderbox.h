#ifndef KIRA_BINDERBOX_H
#define KIRA_BINDERBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kira_hugepage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Kira-BinderBox — 16 KiB-Page-Aware Waydroid / binderfs Isolation Profile
 * Pure ISO C11, 0 B .bss, validates ELF PT_LOAD 16 KiB alignment, Binder IPC
 * 2 MiB HugePage parcels, and F_SEAL_* memfd view tracking.
 */

#define KIRA_BBOX_PAGE_4K           4096U
#define KIRA_BBOX_PAGE_16K          16384U
#define KIRA_BBOX_ZC_THRESHOLD      4096U
#define KIRA_BBOX_MAX_PARCEL_BYTES  ((size_t)64U * 1024U * 1024U)
#define KIRA_BBOX_TF_MEMFD_ZC       0x40U

/* Linux memfd F_SEAL_* bitmask constants */
#define KIRA_BBOX_SEAL_SEAL         0x0001U
#define KIRA_BBOX_SEAL_SHRINK       0x0002U
#define KIRA_BBOX_SEAL_GROW         0x0004U
#define KIRA_BBOX_SEAL_WRITE        0x0008U
#define KIRA_BBOX_SEAL_IMMUTABLE    (KIRA_BBOX_SEAL_SEAL | KIRA_BBOX_SEAL_SHRINK | \
                                     KIRA_BBOX_SEAL_GROW | KIRA_BBOX_SEAL_WRITE)

#define KIRA_BBOX_VIEW_MAX_ENTRIES  63U

typedef enum {
    KIRA_BBOX_OK = 0,
    KIRA_BBOX_ERR_ARG = -1,
    KIRA_BBOX_ERR_BAD_ELF = -2,
    KIRA_BBOX_ERR_ALIGN_4K_ONLY = -3,
    KIRA_BBOX_ERR_PATH_UNSAFE = -4,
    KIRA_BBOX_ERR_PARCEL_LIMIT = -5,
    KIRA_BBOX_ERR_FULL = -6,
    KIRA_BBOX_ERR_NOT_FOUND = -7,
    KIRA_BBOX_ERR_SEAL = -8,
    KIRA_BBOX_ERR_NOMEM = -9
} kira_bbox_rc_t;

typedef struct {
    uint32_t host_page_size;
    uint32_t min_load_align;
    uint32_t load_segments;
    bool     page16k_ready;
    bool     use_memfd_zc;
    bool     binderfs_confined;
} kira_bbox_profile_t;

/* 2 MiB HugePage-backed parcel staging arena */
typedef struct {
    kira_huge_buf_t buf;
    size_t          requested_bytes;
    uint32_t        transport_flags;
    uint32_t        seal_flags;
} kira_bbox_parcel_arena_t;

/* Single tracked memfd parcel view (32 B) */
typedef struct {
    uint64_t view_id;
    uint64_t size_bytes;
    int32_t  memfd;
    uint32_t seal_flags;
    uint32_t transport_flags;
    uint8_t  sealed;
    uint8_t  reserved[3];
} kira_bbox_memfd_view_t;

/* Non-mutating sorted memfd view table (~2 KiB: 2024 B) */
typedef struct {
    uint32_t               count;
    uint32_t               reserved;
    kira_bbox_memfd_view_t entries[KIRA_BBOX_VIEW_MAX_ENTRIES];
} kira_bbox_view_table_t;

/* Audit an in-memory ELF64 shared library (Android JNI .so) for 16 KiB PT_LOAD alignment. */
int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out);

/* Audit an APK-embedded .so ZIP data offset for 16 KiB direct mmap compliance. */
int kira_bbox_audit_apk_zip_so(uint64_t zip_data_offset,
                               uint32_t compression_method,
                               uint32_t page_size);

/* Validate a binderfs device node path (must stay strictly under /dev/binderfs/ or /dev/anbox-binder). */
int kira_bbox_validate_binderfs_path(const char *dev_path);

/* Decide Binder IPC transport mode (inline vs KIRA_BBOX_TF_MEMFD_ZC zero-copy memfd) for parcel size. */
int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags);

/* Allocate/free a parcel buffer backed by 2 MiB HugePages when >= 2 MiB. */
int kira_bbox_parcel_alloc(size_t parcel_bytes, kira_bbox_parcel_arena_t *out);
void kira_bbox_parcel_free(kira_bbox_parcel_arena_t *arena);

/* Sorted non-mutating memfd view table & F_SEAL_* tracking API */
void kira_bbox_view_table_init(kira_bbox_view_table_t *tbl);
int kira_bbox_view_table_insert(kira_bbox_view_table_t *tbl,
                                const kira_bbox_memfd_view_t *entry);
const kira_bbox_memfd_view_t *kira_bbox_view_table_find(const kira_bbox_view_table_t *tbl,
                                                        uint64_t view_id);
int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals);
int kira_bbox_memfd_verify_seals(const kira_bbox_view_table_t *tbl,
                                 uint64_t view_id,
                                 uint32_t required_seals);

/* Built-in selftests (0 on pass). */
int kira_binderbox_selftest(void);
int kira_binderbox_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDERBOX_H */
