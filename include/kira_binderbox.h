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
 * 2 MiB HugePage parcels, zero-copy scatter-gather bounds, F_SEAL_* memfd view
 * tracking, and 0-float INT8 Binder IPC anomaly scoring.
 */

#define KIRA_BBOX_PAGE_4K           4096U
#define KIRA_BBOX_PAGE_16K          16384U
#define KIRA_BBOX_ZC_THRESHOLD      4096U
#define KIRA_BBOX_MAX_PARCEL_BYTES  ((size_t)64U * 1024U * 1024U)
#define KIRA_BBOX_TF_MEMFD_ZC       0x40U

#define KIRA_BBOX_MAX_SG_IOVS       256U
#define KIRA_BBOX_MAX_OBJECTS       1024U
#define KIRA_BBOX_MAX_PATH_LEN      256U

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
    KIRA_BBOX_ERR_NOMEM = -9,
    KIRA_BBOX_ERR_SG_BOUNDS = -10,
    KIRA_BBOX_ERR_ANOMALY = -11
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

/* Zero-copy scatter-gather segment descriptor */
typedef struct {
    uint64_t offset;
    uint64_t length;
    uint32_t align;
    uint32_t flags;
} kira_bbox_sg_seg_t;

/* Zero-copy scatter-gather transaction descriptor */
typedef struct {
    uint64_t                  arena_bytes;
    uint64_t                  data_bytes;
    uint64_t                  offsets_bytes;
    uint32_t                  seg_count;
    uint32_t                  fd_count;
    const kira_bbox_sg_seg_t *segs;
} kira_bbox_sg_tx_t;

/* Binder IPC anomaly threat flags */
typedef enum {
    KIRA_BBOX_THREAT_NONE         = 0U,
    KIRA_BBOX_THREAT_TX_FLOOD     = 1U << 0,
    KIRA_BBOX_THREAT_HANDLE_SPRAY = 1U << 1,
    KIRA_BBOX_THREAT_FS_ESCAPE    = 1U << 2
} kira_bbox_threat_flags_t;

/* Caller-owned Binder IPC telemetry snapshot for 0-float INT8 anomaly scoring */
typedef struct {
    uint32_t tx_per_window;
    uint32_t tx_window_limit;
    uint32_t invalid_obj_count;
    uint32_t fd_handle_count;
    uint32_t fd_handle_limit;
    uint32_t binderfs_violations;
    uint32_t sg_bounds_failures;
} kira_bbox_ipc_telemetry_t;

/* 0-float INT8 Binder IPC anomaly score output */
typedef struct {
    int8_t   features[6];
    int32_t  raw_logit;
    uint8_t  risk_score;
    uint8_t  is_anomalous;
    uint16_t reserved;
    uint32_t threat_flags;
} kira_bbox_anomaly_score_t;

/*
 * Audit an in-memory ELF64 shared library (Android JNI .so) for 16 KiB PT_LOAD alignment.
 * requires:   buf != NULL, out != NULL, host_page_size >= KIRA_BBOX_PAGE_4K.
 * ensures:    out is populated; returns KIRA_BBOX_OK if compliant, KIRA_BBOX_ERR_ALIGN_4K_ONLY
 *             if 4 KiB-only on >= 16 KiB host, or KIRA_BBOX_ERR_BAD_ELF/ARG on invalid input.
 * terminates: bounded by ELF phnum (<= KIRA_ART16_MAX_PHNUM).
 * effects:    writes *out only (0 B .bss).
 */
int kira_bbox_audit_elf64_align(const uint8_t *buf, size_t len,
                                uint32_t host_page_size,
                                kira_bbox_profile_t *out);

/*
 * Audit an APK-embedded .so ZIP data offset for 16 KiB direct mmap compliance.
 * requires:   page_size is a non-zero power of two.
 * ensures:    returns KIRA_BBOX_OK iff STORED (method 0) and offset % page_size == 0.
 * terminates: O(1).
 * effects:    none (pure).
 */
int kira_bbox_audit_apk_zip_so(uint64_t zip_data_offset,
                               uint32_t compression_method,
                               uint32_t page_size);

/*
 * Validate a binderfs device node path (must stay strictly under /dev/binderfs/,
 * /dev/anbox-binder, or /dev/binder).
 * requires:   dev_path != NULL and NUL-terminated within KIRA_BBOX_MAX_PATH_LEN.
 * ensures:    returns KIRA_BBOX_OK iff confined without traversal, control bytes, or slashes.
 * terminates: O(min(strlen(dev_path), KIRA_BBOX_MAX_PATH_LEN)).
 * effects:    none (pure).
 */
int kira_bbox_validate_binderfs_path(const char *dev_path);

/*
 * Decide Binder IPC transport mode (inline vs KIRA_BBOX_TF_MEMFD_ZC zero-copy memfd)
 * for parcel size.
 * requires:   out_flags != NULL.
 * ensures:    returns KIRA_BBOX_ERR_PARCEL_LIMIT if parcel_bytes > KIRA_BBOX_MAX_PARCEL_BYTES;
 *             otherwise sets *out_flags and returns KIRA_BBOX_OK.
 * terminates: O(1).
 * effects:    writes *out_flags only (0 B .bss).
 */
int kira_bbox_select_transport(size_t parcel_bytes, uint32_t *out_flags);

/*
 * Allocate a parcel buffer backed by 2 MiB HugePages (MADV_HUGEPAGE) when >= 2 MiB.
 * requires:   out != NULL, 0 < parcel_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES.
 * ensures:    on KIRA_BBOX_OK, out->buf satisfies kira_huge_truss_buf_valid(&out->buf, parcel_bytes)
 *             and 2 MiB alignment when >= KIRA_HUGEPAGE_SIZE.
 * terminates: O(1) syscall/allocator bound.
 * effects:    allocates caller-owned memory/mapping into *out (0 B .bss).
 */
int kira_bbox_parcel_alloc(size_t parcel_bytes, kira_bbox_parcel_arena_t *out);

/*
 * Verify invariants of an allocated parcel arena.
 * requires:   none (NULL returns false).
 * ensures:    returns true iff arena is non-NULL, requested_bytes in (0, KIRA_BBOX_MAX_PARCEL_BYTES],
 *             and backing buffer passes HugePage truss postconditions.
 * terminates: O(1).
 * effects:    none (pure).
 */
bool kira_bbox_parcel_arena_valid(const kira_bbox_parcel_arena_t *arena);

/*
 * Free a parcel arena and zero its descriptor.
 * requires:   arena == NULL or points to a valid/zeroed kira_bbox_parcel_arena_t.
 * ensures:    releases backing memory/mapping and zeros *arena.
 * terminates: O(1).
 * effects:    frees memory in *arena and zeros *arena.
 */
void kira_bbox_parcel_free(kira_bbox_parcel_arena_t *arena);

/*
 * Validate zero-copy scatter-gather transaction bounds without overflow.
 * requires:   tx != NULL.
 * ensures:    returns KIRA_BBOX_OK iff data, offsets, FD count, and all scatter-gather
 *             segments lie within tx->arena_bytes <= KIRA_BBOX_MAX_PARCEL_BYTES with valid
 *             alignment and no integer wrap; writes total bytes to *out_total_bytes if non-NULL.
 * terminates: O(min(tx->seg_count, KIRA_BBOX_MAX_SG_IOVS)).
 * effects:    writes *out_total_bytes if non-NULL (0 B .bss).
 */
int kira_bbox_validate_sg_tx(const kira_bbox_sg_tx_t *tx, uint64_t *out_total_bytes);

/*
 * Score Binder IPC telemetry for anomalies using a 0-float INT8 linear model.
 * requires:   tel != NULL, out != NULL.
 * ensures:    populates *out with quantized INT8 features, raw_logit, risk_score in [0, 100],
 *             is_anomalous flag, and threat_flags bitmask; returns KIRA_BBOX_OK.
 * terminates: O(1) (fixed 6-feature dot product).
 * effects:    writes *out only (0 B .bss, 0 float).
 */
int kira_bbox_score_ipc_anomaly(const kira_bbox_ipc_telemetry_t *tel,
                                kira_bbox_anomaly_score_t *out);

/*
 * Initialize a sorted non-mutating memfd view table.
 * requires:   tbl == NULL or valid writable pointer.
 * ensures:    tbl->count == 0 and all entries zeroed when tbl != NULL.
 * terminates: O(1).
 * effects:    zeros *tbl.
 */
void kira_bbox_view_table_init(kira_bbox_view_table_t *tbl);

/*
 * Insert a memfd view entry into the sorted table by view_id.
 * requires:   tbl != NULL, entry != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 * ensures:    preserves strictly ascending view_id order; rejects duplicates and full tables.
 * terminates: O(log N + N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    mutates *tbl only.
 */
int kira_bbox_view_table_insert(kira_bbox_view_table_t *tbl,
                                const kira_bbox_memfd_view_t *entry);

/*
 * Binary-search a memfd view entry by view_id.
 * requires:   tbl != NULL, tbl->count <= KIRA_BBOX_VIEW_MAX_ENTRIES.
 * ensures:    returns pointer to matching entry or NULL if absent/invalid.
 * terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    none (pure).
 */
const kira_bbox_memfd_view_t *kira_bbox_view_table_find(const kira_bbox_view_table_t *tbl,
                                                        uint64_t view_id);

/*
 * Apply Linux F_SEAL_* seals to an open memfd descriptor.
 * requires:   fd >= 0, seals != 0.
 * ensures:    applies requested seals via fcntl(F_ADD_SEALS), verifies via F_GET_SEALS,
 *             and stores resulting seals in *out_seals if non-NULL.
 * terminates: O(1) syscalls.
 * effects:    modifies kernel memfd seal state for fd; writes *out_seals if non-NULL.
 */
int kira_bbox_memfd_apply_seals(int fd, uint32_t seals, uint32_t *out_seals);

/*
 * Verify recorded F_SEAL_* flags for a tracked view_id.
 * requires:   tbl != NULL.
 * ensures:    returns KIRA_BBOX_OK iff view_id exists, is sealed, and has all required_seals.
 * terminates: O(log N) bounded by KIRA_BBOX_VIEW_MAX_ENTRIES.
 * effects:    none (pure).
 */
int kira_bbox_memfd_verify_seals(const kira_bbox_view_table_t *tbl,
                                 uint64_t view_id,
                                 uint32_t required_seals);

/*
 * Run built-in BinderBox selftest suite.
 * requires:   none.
 * ensures:    returns 0 iff all BinderBox alignment, confinement, arena, scatter-gather,
 *             view table, and INT8 anomaly scorer checks pass.
 * terminates: O(1) bounded test vectors.
 * effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_selftest(void);

/*
 * Run Layer-3 BinderBox selftest suite.
 * requires:   none.
 * ensures:    returns 0 iff HugePage parcel arena, sorted view table, F_SEAL_* tracking,
 *             scatter-gather bounds, and INT8 anomaly scorer checks pass.
 * terminates: O(1) bounded test vectors.
 * effects:    temporary stack/heap/mmap allocations freed before return (0 B .bss).
 */
int kira_binderbox_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BINDERBOX_H */
