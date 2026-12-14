/* SPDX-License-Identifier: MIT
 * KiraOS v0.1.0-alpha — Kira-ART16Gate
 * Android 15-17 16 KiB ELF/RELRO + .dm DexMetadata + gbm_gralloc Page-Alignment Gate
 *
 * Pure ISO C11, 0 B static .bss, 0 heap allocations, overflow-checked.
 */

#ifndef KIRA_ART16_GATE_H
#define KIRA_ART16_GATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 16 KiB Android 15-17 page alignment constants */
#define KIRA_ART16_PAGE_SIZE      16384U
#define KIRA_ART16_PAGE_MASK      (KIRA_ART16_PAGE_SIZE - 1U)
#define KIRA_ART16_MAX_PHNUM      128U
#define KIRA_ART16_DM_MAX_ENTRIES 256U
#define KIRA_ART16_DM_MAX_UNCOMP  (16U * 1024U * 1024U)

/* Verification status codes */
typedef enum {
    KIRA_ART16_OK                 =  0,
    KIRA_ART16_ERR_INVAL          = -1,
    KIRA_ART16_ERR_ALIGN_LOAD     = -2,
    KIRA_ART16_ERR_ALIGN_RELRO    = -3,
    KIRA_ART16_ERR_ZIP_OFFSET     = -4,
    KIRA_ART16_ERR_DM_CORRUPT     = -5,
    KIRA_ART16_ERR_GRALLOC_STRIDE = -6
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
} kira_art16_report_t;

/*
 * Verifies an ELF64 little-endian binary for Android 15-17 16 KiB page-size compliance:
 *   - ELF64 magic (\x7fELF, ELFCLASS64, ELFDATA2LSB, EV_CURRENT) and bounds-checked phdr table
 *   - Every PT_LOAD segment has p_align >= 16384 (power of two),
 *     (p_offset % 16384) == (p_vaddr % 16384), and full (p_offset % p_align) == (p_vaddr % p_align)
 *   - No two non-empty PT_LOAD segments share a 16 KiB virtual page
 *   - Any PT_GNU_RELRO segment lies within a valid PT_LOAD segment and either
 *     ends on a 16 KiB boundary or occupies the full remainder of its writable PT_LOAD
 */
kira_art16_status_t kira_art16_verify_elf64(const uint8_t *elf,
                                            size_t len,
                                            kira_art16_report_t *out);

/*
 * Strict Layer-3 ELF64 verifier: runs kira_art16_verify_elf64 and additionally
 * enforces full p_align congruence ((p_offset % p_align) == (p_vaddr % p_align))
 * on every PT_LOAD segment.
 */
kira_art16_status_t kira_art16_verify_elf64_strict(const uint8_t *elf,
                                                   size_t len,
                                                   kira_art16_report_t *out);

/*
 * Verifies that an APK-embedded native shared library (.so) can be mmap()'d directly:
 *   - page_size must be a non-zero power of two
 *   - compression_method must be 0 (STORED / uncompressed)
 *   - zip_data_offset % page_size == 0
 */
kira_art16_status_t kira_art16_verify_apk_so_offset(uint64_t zip_data_offset,
                                                    uint32_t compression_method,
                                                    uint32_t page_size);

/*
 * Validates an Android ART .dm (DexMetadata) ZIP container header:
 *   - Bounds-checked ZIP Local File Header walk (rejects path traversal and zip bombs)
 *   - Locates primary.prof or baseline.prof and checks ART binary profile magic
 *     ("pro\0" + version "009\0" / "010\0" / "015\0") when stored uncompressed
 *   - Verifies IEEE 802.3 CRC32 integrity of stored payload and matches expected_dex_crc32
 *     when expected_dex_crc32 != 0
 */
kira_art16_status_t kira_art16_verify_dm_header(const uint8_t *dm,
                                                size_t len,
                                                uint32_t expected_dex_crc32);

/*
 * Validates gbm_gralloc / minigbm buffer stride and 16 KiB allocation alignment
 * using 64-bit overflow-safe arithmetic:
 *   - width, height, bpp > 0
 *   - stride_bytes >= (uint64_t)width * bpp and stride_bytes % bpp == 0
 *   - alloc_size > 0, 16 KiB aligned, and >= align_up_16k((uint64_t)stride_bytes * height)
 */
kira_art16_status_t kira_art16_verify_gralloc_stride(uint32_t width,
                                                     uint32_t height,
                                                     uint32_t bpp,
                                                     uint32_t stride_bytes,
                                                     uint64_t alloc_size);

/*
 * Computes standard IEEE 802.3 CRC32 (table-free, 0 B .bss) for .dm verification.
 */
uint32_t kira_art16_crc32(const uint8_t *data, size_t len);

/*
 * Runs built-in self-tests covering ELF64 16 KiB alignment, RELRO bounds,
 * APK .so ZIP offsets, .dm headers, and gralloc stride checks.
 * Returns 0 on success, non-zero on failure.
 */
int kira_art16_selftest(void);

/*
 * Runs Layer-3 self-tests for cross-segment 16 KiB page overlap and full
 * p_align congruence. Returns 0 on success, non-zero on failure.
 */
int kira_art16_layer3_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ART16_GATE_H */
