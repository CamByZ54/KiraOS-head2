#ifndef KIRA_MIME_H
#define KIRA_MIME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.6.0 Magic-Byte File Type & MIME Sniffer
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Identifies file types, canonical MIME strings, and high-level categories
 * directly from raw header bytes without trusting file extensions:
 *   - Executables : ELF64, ELF32 (\x7fELF), Windows PE (MZ / PE\0\0)
 *   - Images      : PNG, JPEG
 *   - Documents   : PDF (%PDF-)
 *   - Archives    : ZIP (PK\x03\x04), USTAR TAR (ustar @ offset 257)
 *   - Packages    : Android APK (ZIP with AndroidManifest.xml / classes.dex)
 *   - AI Models   : GGUF (GGUF)
 *   - Filesystems : SquashFS (hsqs / sqsh)
 *   - Audio       : WAV (RIFF....WAVE)
 *   - Text/Binary : Strict RFC 3629 UTF-8 text vs generic application/octet-stream
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MIME_OK            0
#define KIRA_MIME_ERR_ARGS     -1
#define KIRA_MIME_ERR_IO       -2

/* Default maximum header bytes read by kira_mime_sniff_file() */
#define KIRA_MIME_SNIFF_READ_MAX 4096U

/* High-level file categories */
typedef enum kira_mime_category {
    KIRA_MIME_CAT_UNKNOWN = 0,
    KIRA_MIME_CAT_EXECUTABLE,
    KIRA_MIME_CAT_IMAGE,
    KIRA_MIME_CAT_DOCUMENT,
    KIRA_MIME_CAT_ARCHIVE,
    KIRA_MIME_CAT_PACKAGE,
    KIRA_MIME_CAT_AI_MODEL,
    KIRA_MIME_CAT_FILESYSTEM,
    KIRA_MIME_CAT_AUDIO,
    KIRA_MIME_CAT_TEXT,
    KIRA_MIME_CAT_BINARY
} kira_mime_category_t;

/* Detected concrete file types */
typedef enum kira_mime_type {
    KIRA_MIME_BINARY = 0,
    KIRA_MIME_ELF64,
    KIRA_MIME_ELF32,
    KIRA_MIME_PE,
    KIRA_MIME_PNG,
    KIRA_MIME_JPEG,
    KIRA_MIME_PDF,
    KIRA_MIME_ZIP,
    KIRA_MIME_APK,
    KIRA_MIME_GGUF,
    KIRA_MIME_SQUASHFS,
    KIRA_MIME_WAV,
    KIRA_MIME_TAR,
    KIRA_MIME_TEXT_UTF8,
    KIRA_MIME_TYPE_COUNT
} kira_mime_type_t;

/* Result of magic-byte sniffing */
typedef struct kira_mime_result {
    kira_mime_type_t     type;
    kira_mime_category_t category;
    const char          *mime;
    const char          *extension;
    const char          *description;
    uint8_t              confidence;     /* 0..100 */
    uint32_t             matched_offset; /* byte offset of matched signature */
    bool                 is_text;
    bool                 has_utf8_bom;
} kira_mime_result_t;

/*
 * Sniff MIME type and category from raw header bytes.
 *
 * Parameters:
 *   data - pointer to raw bytes (may be NULL only when len == 0)
 *   len  - number of bytes available in data
 *   out  - destination result struct (must be non-NULL)
 *
 * Returns KIRA_MIME_OK on success, or KIRA_MIME_ERR_ARGS on invalid arguments.
 * An empty buffer (len == 0) succeeds and yields KIRA_MIME_BINARY
 * ("application/octet-stream") with confidence 0.
 */
int kira_mime_sniff(const uint8_t *data, size_t len, kira_mime_result_t *out);

/*
 * Sniff MIME type and category by reading up to KIRA_MIME_SNIFF_READ_MAX bytes
 * from the beginning of the file at `path`.
 *
 * Returns KIRA_MIME_OK on success, KIRA_MIME_ERR_ARGS on invalid arguments,
 * or KIRA_MIME_ERR_IO if the file cannot be opened or read.
 */
int kira_mime_sniff_file(const char *path, kira_mime_result_t *out);

/*
 * Validate whether `data[0..len)` is valid plain UTF-8 text:
 *   - Strictly conforms to RFC 3629 (rejects overlong encodings, UTF-16
 *     surrogates U+D800..U+DFFF, and code points > U+10FFFF).
 *   - Rejects NUL bytes and non-whitespace control characters (allows \t, \n, \r).
 *   - Optionally reports presence of a leading UTF-8 BOM (EF BB BF) via `has_bom`.
 *
 * Returns false for empty buffers (len == 0) or invalid/binary data.
 */
bool kira_mime_is_valid_utf8(const uint8_t *data, size_t len, bool *has_bom);

/* Human-readable enum name helpers (always return non-NULL static strings). */
const char *kira_mime_type_name(kira_mime_type_t type);
const char *kira_mime_category_name(kira_mime_category_t category);
const char *kira_mime_default_string(kira_mime_type_t type);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MIME_H */
