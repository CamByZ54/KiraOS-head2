/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-ART16Gate
 * Android 15-17 16 KiB ELF/RELRO + APK .so + .dm/.vdex/.odex + gbm_gralloc Gate
 *
 * Pure ISO C11, 0 B static .bss, 2 MiB MADV_HUGEPAGE arenas for scan tables
 * and large payloads, no 4 MiB cap, overflow-checked.
 */

#ifndef KIRA_ART16_GATE_H
#define KIRA_ART16_GATE_H

#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 16 KiB Android 15-17 page alignment constants */
#define KIRA_ART16_PAGE_SIZE         16384U
#define KIRA_ART16_PAGE_MASK         (KIRA_ART16_PAGE_SIZE - 1U)
#define KIRA_ART16_MAX_PHNUM         128U
#define KIRA_ART16_DM_MAX_ENTRIES    1024U
#define KIRA_ART16_DM_MAX_UNCOMP     (64ULL * 1024ULL * 1024ULL)
#define KIRA_ART16_APK_MAX_ENTRIES   1048576U
#define KIRA_ART16_VDEX_MAX_SECTIONS 32U
#define KIRA_ART16_VDEX_HEADER_SIZE  12U
#define KIRA_ART16_VDEX_SECTION_SIZE 12U
#define KIRA_ART16_OAT_HEADER_SIZE   64U
#define KIRA_ART16_SCAN_MIN_ENTRIES  65536U /* 65536 * 32 B = 2 MiB hugepage arena */
#define KIRA_ART16_MAX_STACK_BYTES   (64ULL * 1024ULL * 1024ULL)
#define KIRA_ART16_MAX_USER_VA       (1ULL << 48)
#define KIRA_ART16_STACK_FRAME_LIMIT 65536U
#define KIRA_ART16_LSM_DEFAULT_THRESH 48

/* Protection bitmask constants for LSM syscall anomaly guard */
#define KIRA_ART16_PROT_READ         1U
#define KIRA_ART16_PROT_WRITE        2U
#define KIRA_ART16_PROT_EXEC         4U

/* Verification status codes */
typedef enum {
    KIRA_ART16_OK                 =  0,
    KIRA_ART16_ERR_INVAL          = -1,
    KIRA_ART16_ERR_ALIGN_LOAD     = -2,
    KIRA_ART16_ERR_ALIGN_RELRO    = -3,
    KIRA_ART16_ERR_ZIP_OFFSET     = -4,
    KIRA_ART16_ERR_DM_CORRUPT     = -5,
    KIRA_ART16_ERR_GRALLOC_STRIDE = -6,
    KIRA_ART16_ERR_VDEX_CORRUPT   = -7,
    KIRA_ART16_ERR_ODEX_CORRUPT   = -8,
    KIRA_ART16_ERR_WX_VIOLATION   = -9,
    KIRA_ART16_ERR_BOUNDS         = -10,
    KIRA_ART16_ERR_ANOMALY        = -11
} kira_art16_status_t;

/* Caller-owned verification report (0 B static .bss) */
typedef struct {
    uint32_t            pt_load_count;
    uint64_t            min_load_align;
    bool                relro_aligned;
    bool                zip_offset_aligned;
    bool                dm_valid;
    bool                gralloc_stride_ok;
    bool                cross_segment_overlap;
    bool                p_align_congruent;
    kira_art16_status_t status;
    uint32_t            apk_so_count;
    bool                hugepage_backed;
    bool                wx_compliant;
    bool                stack_heap_bounds_ok;
} kira_art16_report_t;

/* Parsed VDEX header summary */
typedef struct {
    uint32_t            verifier_version;
    uint32_t            num_sections;
    bool                has_checksum_section;
    bool                has_dex_section;
    kira_art16_status_t status;
} kira_art16_vdex_info_t;

/* Parsed .odex (OAT / ELF64-OAT) header summary */
typedef struct {
    uint32_t            oat_version;
    uint32_t            isa;
    uint32_t            dex_file_count;
    uint32_t            executable_offset;
    uint32_t            key_value_store_size;
    bool                elf_container;
    bool                exec_16k_aligned;
    kira_art16_status_t status;
} kira_art16_odex_info_t;

/* Scan table entry kind */
typedef enum {
    KIRA_ART16_ENTRY_OTHER = 0,
    KIRA_ART16_ENTRY_SO    = 1,
    KIRA_ART16_ENTRY_DM    = 2,
    KIRA_ART16_ENTRY_VDEX  = 3,
    KIRA_ART16_ENTRY_ODEX  = 4
} kira_art16_entry_kind_t;

/* Single verification record stored in a 2 MiB MADV_HUGEPAGE scan table */
typedef struct {
    uint64_t            data_offset;
    uint64_t            uncomp_size;
    uint32_t            comp_size;
    uint16_t            method;
    uint8_t             kind;
    uint8_t             aligned_16k;
    kira_art16_status_t status;
} kira_art16_scan_entry_t;

/* Hugepage-backed scan/verification table (no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t          arena;
    kira_art16_scan_entry_t *entries;
    size_t                   count;
    size_t                   capacity;
    bool                     hugepage_backed;
} kira_art16_scan_table_t;

/* LSM syscall telemetry event for 0-float INT8 anomaly guard */
typedef struct {
    uint32_t syscall_nr;
    uint32_t prot_flags;
    uint64_t addr;
    uint64_t len;
    uint32_t uid;
    bool     is_untrusted_domain;
    bool     wx_transition;
    bool     high_risk_syscall;
} kira_art16_lsm_event_t;

/* 0-float INT8 LSM syscall anomaly guard verdict */
typedef struct {
    int8_t              anomaly_score;
    bool                allow;
    kira_art16_status_t status;
} kira_art16_lsm_verdict_t;

_Static_assert(sizeof(kira_art16_scan_entry_t) == 32U,
               "kira_art16_scan_entry_t must remain 32 bytes for 2 MiB arena sizing");
_Static_assert(sizeof(kira_art16_report_t) < KIRA_ART16_STACK_FRAME_LIMIT,
               "kira_art16_report_t must fit well under 64 KiB stack frame limit");

/*
 * Contract: kira_art16_verify_elf64
 *   requires:   elf != NULL (returns ERR_INVAL otherwise), len >= 64, out may be NULL.
 *   ensures:    validates ELF64 LE magic, phdr table bounds, PT_LOAD >= 16 KiB
 *               alignment, 16 KiB congruence, cross-segment 16 KiB non-overlap,
 *               W^X on PT_LOAD and PT_GNU_STACK, user VA/stack bounds, and
 *               PT_GNU_RELRO containment/boundary/file-offset invariants.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_elf64(const uint8_t *elf,
                                            size_t len,
                                            kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_elf64_strict
 *   requires:   elf != NULL, len >= 64, out may be NULL.
 *   ensures:    runs kira_art16_verify_elf64 and additionally requires full
 *               p_align congruence ((p_offset % p_align) == (p_vaddr % p_align))
 *               on every PT_LOAD segment.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_elf64_strict(const uint8_t *elf,
                                                   size_t len,
                                                   kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_apk_so_offset
 *   requires:   page_size > 0 and exact power of two (returns ERR_INVAL otherwise).
 *   ensures:    returns KIRA_ART16_OK iff compression_method == 0 (STORED) and
 *               (zip_data_offset % page_size) == 0.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_apk_so_offset(uint64_t zip_data_offset,
                                                    uint32_t compression_method,
                                                    uint32_t page_size);

/*
 * Contract: kira_art16_verify_apk
 *   requires:   apk != NULL, len >= 30, out may be NULL.
 *   ensures:    walks ZIP Local File Headers without a 4 MiB size cap, rejects
 *               path traversal and truncated/Zip64-streaming entries, and verifies
 *               every .so entry is STORED, 16 KiB-aligned, and passes
 *               kira_art16_verify_elf64_strict.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_apk(const uint8_t *apk,
                                          size_t len,
                                          kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_apk_with_table
 *   requires:   apk != NULL, len >= 30, table may be NULL, out may be NULL.
 *   ensures:    performs full APK/ELF64 16 KiB verification without a 4 MiB cap
 *               and records verified entries into *table when table != NULL.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    appends entries to *table if non-NULL and writes *out if non-NULL.
 */
kira_art16_status_t kira_art16_verify_apk_with_table(const uint8_t *apk,
                                                     size_t len,
                                                     kira_art16_scan_table_t *table,
                                                     kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_dm_header
 *   requires:   dm != NULL, len > 0.
 *   ensures:    bounds-checks ZIP Local File Headers, rejects path traversal and
 *               uncompressed totals > KIRA_ART16_DM_MAX_UNCOMP, validates ART
 *               profile magic ("pro\0" + 009/010/015) and IEEE 802.3 CRC32.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_dm_header(const uint8_t *dm,
                                                size_t len,
                                                uint32_t expected_dex_crc32);

/*
 * Contract: kira_art16_verify_vdex_header
 *   requires:   vdex != NULL, len > 0, out may be NULL.
 *   ensures:    validates "vdex" magic, 4-byte ASCII version, section count <=
 *               KIRA_ART16_VDEX_MAX_SECTIONS, and overflow-safe section bounds.
 *   terminates: O(num_sections), bounded by KIRA_ART16_VDEX_MAX_SECTIONS.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_vdex_header(const uint8_t *vdex,
                                                  size_t len,
                                                  kira_art16_vdex_info_t *out);

/*
 * Contract: kira_art16_verify_odex_header
 *   requires:   odex != NULL, len > 0, out may be NULL.
 *   ensures:    validates raw "oat\n" OAT header (ISA, key-value store bounds,
 *               16 KiB executable_offset alignment) or ELF64-wrapped .odex
 *               via kira_art16_verify_elf64_strict.
 *   terminates: O(phnum^2) for ELF64 .odex or O(1) for raw OAT header.
 *   effects:    writes *out if out != NULL; no static state or heap mutation.
 */
kira_art16_status_t kira_art16_verify_odex_header(const uint8_t *odex,
                                                  size_t len,
                                                  kira_art16_odex_info_t *out);

/*
 * Contract: kira_art16_verify_gralloc_stride
 *   requires:   width > 0, height > 0, bpp > 0 (returns ERR_INVAL otherwise).
 *   ensures:    verifies overflow-safe stride >= width * bpp, stride % bpp == 0,
 *               and 16 KiB-aligned alloc_size >= align_up_16k(stride * height).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_gralloc_stride(uint32_t width,
                                                     uint32_t height,
                                                     uint32_t bpp,
                                                     uint32_t stride_bytes,
                                                     uint64_t alloc_size);

/*
 * Contract: kira_art16_crc32
 *   requires:   data != NULL when len > 0 (returns 0 if data == NULL).
 *   ensures:    returns standard IEEE 802.3 CRC32 over data[0..len).
 *   terminates: O(len).
 *   effects:    none (pure, 0 B .bss).
 */
uint32_t kira_art16_crc32(const uint8_t *data, size_t len);

/*
 * Contract: kira_art16_scan_table_init
 *   requires:   table != NULL, min_entries > 0.
 *   ensures:    allocates a 2 MiB MADV_HUGEPAGE-tiered arena for at least
 *               max(min_entries, KIRA_ART16_SCAN_MIN_ENTRIES) scan records
 *               with no 4 MiB cap.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    initializes *table and maps/allocates table->arena.
 */
bool kira_art16_scan_table_init(kira_art16_scan_table_t *table,
                                size_t min_entries);

/*
 * Contract: kira_art16_scan_table_free
 *   requires:   table may be NULL or initialized by kira_art16_scan_table_init.
 *   ensures:    releases arena backing and zeroes *table.
 *   terminates: O(1).
 *   effects:    unmaps or frees arena memory and resets *table.
 */
void kira_art16_scan_table_free(kira_art16_scan_table_t *table);

/*
 * Contract: kira_art16_alloc_huge_buffer
 *   requires:   len > 0, out != NULL.
 *   ensures:    allocates a buffer via kira_huge_alloc (2 MiB MADV_HUGEPAGE mmap
 *               when len >= KIRA_HUGEPAGE_SIZE, no 4 MiB cap) and satisfies
 *               kira_huge_truss_buf_valid(out, len) on success.
 *   terminates: O(1) syscall/allocator bound.
 *   effects:    populates *out with mapped or heap buffer metadata.
 */
bool kira_art16_alloc_huge_buffer(size_t len,
                                  bool zero_init,
                                  kira_huge_buf_t *out);

/*
 * Contract: kira_art16_free_huge_buffer
 *   requires:   buf may be NULL or initialized by kira_art16_alloc_huge_buffer.
 *   ensures:    releases mapping/heap backing and zeroes *buf.
 *   terminates: O(1).
 *   effects:    unmaps or frees buffer memory and resets *buf fields.
 */
void kira_art16_free_huge_buffer(kira_huge_buf_t *buf);

/*
 * Contract: kira_art16_verify_apk_huge
 *   requires:   buf != NULL, len >= 30, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    verifies APK/ELF64-in-APK inside hugepage-backed buffer and
 *               records hugepage_backed status in *out when out != NULL.
 *   terminates: bounded by min(KIRA_ART16_APK_MAX_ENTRIES, len / 30) and phnum^2.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_apk_huge(const kira_huge_buf_t *buf,
                                               size_t len,
                                               kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_elf64_huge
 *   requires:   buf != NULL, len >= 64, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_elf64_strict on hugepage-backed buffer
 *               and records hugepage_backed status in *out when out != NULL.
 *   terminates: O(phnum^2), bounded by KIRA_ART16_MAX_PHNUM.
 *   effects:    writes *out if out != NULL.
 */
kira_art16_status_t kira_art16_verify_elf64_huge(const kira_huge_buf_t *buf,
                                                 size_t len,
                                                 kira_art16_report_t *out);

/*
 * Contract: kira_art16_verify_dm_huge
 *   requires:   buf != NULL, len > 0, kira_huge_truss_buf_valid(buf, len).
 *   ensures:    runs kira_art16_verify_dm_header on hugepage-backed buffer.
 *   terminates: bounded by KIRA_ART16_DM_MAX_ENTRIES and len.
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_dm_huge(const kira_huge_buf_t *buf,
                                              size_t len,
                                              uint32_t expected_dex_crc32);

/*
 * Contract: kira_art16_verify_stack_heap_bounds
 *   requires:   stack_size > 0, heap_size > 0.
 *   ensures:    enforces 16 KiB alignment on stack/heap bases and sizes,
 *               stack_size <= KIRA_ART16_MAX_STACK_BYTES, user VA upper bound,
 *               overflow-safe range arithmetic, and non-overlap with guard_bytes.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art16_status_t kira_art16_verify_stack_heap_bounds(uint64_t stack_base,
                                                        uint64_t stack_size,
                                                        uint64_t heap_base,
                                                        uint64_t heap_size,
                                                        uint64_t guard_bytes);

/*
 * Contract: kira_art16_score_anomaly_i8
 *   requires:   none (NULL rep fails closed with 127).
 *   ensures:    returns 0-float INT8 anomaly score in [0, 127] evaluating 16 KiB
 *               p_align congruence, cross-segment overlap, RELRO, W^X, bounds,
 *               and verification status.
 *   terminates: O(1).
 *   effects:    none (pure, 0 B .bss, 0 float).
 */
int8_t kira_art16_score_anomaly_i8(const kira_art16_report_t *rep);

/*
 * Contract: kira_art16_lsm_syscall_guard
 *   requires:   ev != NULL (NULL fails closed with 127 and ERR_INVAL),
 *               threshold in [1, 127], rep and out may be NULL.
 *   ensures:    evaluates 0-float INT8 LSM syscall anomaly score over syscall
 *               prot/W^X, 16 KiB alignment, domain risk, and optional ELF/APK
 *               report; blocks if W^X violated or score >= threshold.
 *   terminates: O(1).
 *   effects:    writes *out if out != NULL; 0 B .bss, 0 float.
 */
kira_art16_status_t kira_art16_lsm_syscall_guard(const kira_art16_lsm_event_t *ev,
                                                 const kira_art16_report_t *rep,
                                                 int8_t threshold,
                                                 kira_art16_lsm_verdict_t *out);

/*
 * Contract: kira_art16_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff all ELF64, RELRO, W^X, stack/heap bounds, APK .so,
 *               .dm, .vdex, .odex, gralloc, hugepage, scan-table, and LSM guard
 *               self-tests pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
int kira_art16_selftest(void);

/*
 * Contract: kira_art16_layer3_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff cross-segment overlap, p_align congruence,
 *               hardened RELRO, .vdex/.odex, and >4 MiB hugepage arena checks pass.
 *   terminates: O(1) fixed test suite.
 *   effects:    temporary stack and hugepage test allocations (freed before return).
 */
int kira_art16_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ART16_GATE_H */
