#ifndef KIRA_PNG_H
#define KIRA_PNG_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.8.0 Native Pure-C11 PNG Screenshot Encoder
 * 100% self-contained, zero external libraries (no libpng/zlib).
 *
 * Encodes 32-bit ARGB (0xAARRGGBB) pixel buffers into standards-compliant
 * 8-bit truecolour RGB PNG files using RFC 1950/1951 zlib stored blocks
 * (65535-byte block chunking), Adler-32 checksums, and ISO 3309 CRC-32.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_PNG_OK            0
#define KIRA_PNG_ERR_ARGS     -1
#define KIRA_PNG_ERR_OVERFLOW -2
#define KIRA_PNG_ERR_IO       -3

/* PNG specification constants */
#define KIRA_PNG_SIG_LEN         8U
#define KIRA_PNG_IHDR_LEN        13U
#define KIRA_PNG_MAX_DIM         0x7FFFFFFFU
#define KIRA_PNG_STORED_MAX_BLK  65535U

/*
 * Compute IEEE 802.3 / ISO 3309 CRC-32 (polynomial 0xEDB88320 reflected).
 * Pass crc = 0xFFFFFFFFU initially (or previous intermediate value before
 * final XOR), and XOR with 0xFFFFFFFFU when finished; or use kira_png_crc32()
 * for one-shot computation.
 */
uint32_t kira_png_crc32_update(uint32_t crc, const uint8_t *data, size_t len);
uint32_t kira_png_crc32(const uint8_t *data, size_t len);

/*
 * Compute RFC 1950 Adler-32 checksum.
 * Pass adler = 1U initially for incremental updates, or use kira_png_adler32()
 * for one-shot computation.
 */
uint32_t kira_png_adler32_update(uint32_t adler, const uint8_t *data, size_t len);
uint32_t kira_png_adler32(const uint8_t *data, size_t len);

/*
 * Encode an ARGB32 (0xAARRGGBB) framebuffer of dimensions (w x h) to a
 * standards-compliant 8-bit RGB PNG file at `path`.
 *
 * Returns KIRA_PNG_OK (0) on success, or a negative KIRA_PNG_ERR_* code.
 */
int kira_png_write_argb32(const char *path, const uint32_t *argb,
                          uint32_t w, uint32_t h);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PNG_H */
