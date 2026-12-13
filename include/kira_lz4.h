#ifndef KIRA_LZ4_H
#define KIRA_LZ4_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.9.0 Clean-Room LZ4 Block Compressor & Decompressor
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements the standard LZ4 block format:
 *   - Fast hash-table LZ4 block compression with acceleration on
 *     incompressible runs and full compliance with LZ4 end-of-block rules
 *     (MINMATCH = 4, LASTLITERALS = 5, MFLIMIT = 12, MAX_OFFSET = 65535).
 *   - Strictly bounds-checked LZ4 block decompression supporting arbitrary
 *     overlapping back-references and rejecting truncated, out-of-bounds,
 *     malformed, or decompression-bomb streams.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_LZ4_OK                 0
#define KIRA_LZ4_ERR_ARGS          -1
#define KIRA_LZ4_ERR_DST_TOO_SMALL -2
#define KIRA_LZ4_ERR_CORRUPT       -3
#define KIRA_LZ4_ERR_OVERFLOW      -4
#define KIRA_LZ4_ERR_BOMB          -5

/* LZ4 block format constants */
#define KIRA_LZ4_MIN_MATCH         4U
#define KIRA_LZ4_LAST_LITERALS     5U
#define KIRA_LZ4_MF_LIMIT          12U
#define KIRA_LZ4_MAX_OFFSET        65535U
#define KIRA_LZ4_MAX_INPUT_SIZE    0x7E000000U
#define KIRA_LZ4_DEFAULT_MAX_RATIO 100U

/*
 * Return the worst-case compressed output size in bytes for an input block
 * of `src_len` bytes, or 0 if `src_len` is 0 or exceeds KIRA_LZ4_MAX_INPUT_SIZE.
 */
size_t kira_lz4_compress_bound(size_t src_len);

/*
 * Compress a raw byte block into standard LZ4 block format.
 *
 * Parameters:
 *   src     - Input buffer (may be NULL only when src_len == 0).
 *   src_len - Input length in bytes (0..KIRA_LZ4_MAX_INPUT_SIZE).
 *   dst     - Output buffer (may be NULL only when src_len == 0).
 *   dst_cap - Capacity of `dst` in bytes.
 *   out_len - Receives the compressed size in bytes on success (non-NULL).
 *
 * Returns KIRA_LZ4_OK (0) on success, or a negative KIRA_LZ4_ERR_* code.
 */
int kira_lz4_compress(const uint8_t *src, size_t src_len,
                      uint8_t *dst, size_t dst_cap,
                      size_t *out_len);

/*
 * Decompress a standard LZ4 block with full input and output bounds checking.
 *
 * Parameters:
 *   src     - Compressed LZ4 block (may be NULL only when src_len == 0).
 *   src_len - Compressed length in bytes.
 *   dst     - Output buffer (may be NULL only when src_len == 0).
 *   dst_cap - Capacity of `dst` in bytes.
 *   out_len - Receives the decompressed size in bytes on success (non-NULL).
 *
 * Returns KIRA_LZ4_OK (0) on success, or a negative KIRA_LZ4_ERR_* code.
 */
int kira_lz4_decompress(const uint8_t *src, size_t src_len,
                        uint8_t *dst, size_t dst_cap,
                        size_t *out_len);

/*
 * Decompress a standard LZ4 block with decompression-bomb protection.
 *
 * Enforces both an absolute output ceiling (`max_output_bytes`) and a maximum
 * expansion ratio (`max_ratio` = max decompressed_bytes / src_len).
 *
 * Parameters:
 *   src              - Compressed LZ4 block (may be NULL only when src_len == 0).
 *   src_len          - Compressed length in bytes.
 *   dst              - Output buffer (may be NULL only when src_len == 0).
 *   dst_cap          - Capacity of `dst` in bytes.
 *   max_output_bytes - Hard upper bound on decompressed bytes (0 disables this cap).
 *   max_ratio        - Max allowed expansion ratio vs. `src_len` (0 disables ratio cap).
 *   out_len          - Receives the decompressed size in bytes on success (non-NULL).
 *
 * Returns KIRA_LZ4_OK (0) on success, KIRA_LZ4_ERR_BOMB if either limit would
 * be exceeded, or another negative KIRA_LZ4_ERR_* code.
 */
int kira_lz4_decompress_bounded(const uint8_t *src, size_t src_len,
                                uint8_t *dst, size_t dst_cap,
                                size_t max_output_bytes,
                                uint32_t max_ratio,
                                size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_LZ4_H */
