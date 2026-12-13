#ifndef KIRA_ZIP_H
#define KIRA_ZIP_H

#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.1.0-alpha Pure-C11 ZIP Archive Builder & Reader
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Stored-method (method 0) ZIP archive creation & parsing
 *     (Local File Headers 0x04034b50, Central Directory 0x02014b50, EOCD 0x06054b50)
 *   - IEEE 802.3 CRC-32 calculation and verification on extract
 *   - Strict path-traversal ("..", absolute paths, drive letters) rejection
 *   - LFH-vs-CD consistency validation and bounds-checked parsing
 *   - RFC-W18-T4-A: overlapping-LFH bomb rejection, duplicate normalized name
 *     rejection, DATA_DESC/encrypted flag parity, and bounded resource limits
 */

#ifdef __cplusplus
extern "C" {
#endif

/* ZIP structure signatures (little-endian) */
#define KIRA_ZIP_SIG_LFH        0x04034b50U
#define KIRA_ZIP_SIG_CDFH       0x02014b50U
#define KIRA_ZIP_SIG_EOCD       0x06054b50U

/* Fixed header sizes in bytes */
#define KIRA_ZIP_LFH_SIZE       30U
#define KIRA_ZIP_CDFH_SIZE      46U
#define KIRA_ZIP_EOCD_SIZE      22U

/* Compression method */
#define KIRA_ZIP_METHOD_STORE   0U

/* Default resource limits for bounded ZIP parsing (RFC-W18-T4-A) */
#define KIRA_ZIP_DEFAULT_MAX_ENTRIES          4096U
#define KIRA_ZIP_DEFAULT_MAX_TOTAL_UNCOMP     (256ULL * 1024ULL * 1024ULL)
#define KIRA_ZIP_DEFAULT_MAX_FILE_BYTES       (256ULL * 1024ULL * 1024ULL)

/* Status / error codes */
#define KIRA_ZIP_OK               0
#define KIRA_ZIP_ERR_ARGS        -1
#define KIRA_ZIP_ERR_NOMEM       -2
#define KIRA_ZIP_ERR_FORMAT      -3
#define KIRA_ZIP_ERR_CORRUPT     -4
#define KIRA_ZIP_ERR_CRC         -5
#define KIRA_ZIP_ERR_UNSUPPORTED -6
#define KIRA_ZIP_ERR_UNSAFE_PATH -7
#define KIRA_ZIP_ERR_NOT_FOUND   -8
#define KIRA_ZIP_ERR_BUFSIZE     -9
#define KIRA_ZIP_ERR_IO          -10
#define KIRA_ZIP_ERR_STATE       -11
#define KIRA_ZIP_ERR_BOMB        -12
#define KIRA_ZIP_ERR_DUPLICATE   -13

/* Bounded reader resource limits (0 in any field uses the safe default) */
typedef struct {
    size_t   max_entries;
    uint64_t max_total_uncompressed;
    size_t   max_archive_bytes;
} kira_zip_limits_t;

/* Parsed ZIP entry metadata */
typedef struct {
    char    *name;                /* NUL-terminated entry path */
    uint16_t name_len;
    uint16_t method;
    uint16_t flags;
    uint16_t dos_time;
    uint16_t dos_date;
    uint32_t crc32;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
    uint32_t local_header_offset;
    size_t   data_offset;         /* Offset of stored payload within archive */
} kira_zip_entry_t;

/* Internal writer entry record */
typedef struct {
    char    *name;
    uint16_t name_len;
    uint16_t dos_time;
    uint16_t dos_date;
    uint32_t crc32;
    uint32_t size;
    uint32_t local_header_offset;
} kira_zip_writer_entry_t;

/* In-memory ZIP archive builder context */
typedef struct {
    uint8_t                 *buf;
    size_t                   len;
    size_t                   cap;
    kira_zip_writer_entry_t *entries;
    size_t                   entry_count;
    size_t                   entry_cap;
    int                      finished;
} kira_zip_writer_t;

/* In-memory / file-backed ZIP archive reader context */
typedef struct {
    const uint8_t    *buf;
    size_t            size;
    int               owns_buf;
    kira_zip_entry_t *entries;
    size_t            entry_count;
    char             *comment;
    uint16_t          comment_len;
} kira_zip_reader_t;

/* ---- Utilities ---- */

/*
 * Incremental IEEE 802.3 CRC-32 update.
 * Pass crc = 0 for the first chunk, or the previous return value for subsequent chunks.
 */
uint32_t kira_zip_crc32_update(uint32_t crc, const uint8_t *data, size_t len);

/*
 * One-shot IEEE 802.3 CRC-32 over a buffer.
 */
uint32_t kira_zip_crc32(const uint8_t *data, size_t len);

/*
 * Validate that an archive entry path is safe against path traversal.
 * Rejects empty paths, NUL bytes, leading '/' or '\', Windows drive prefixes
 * (e.g., "C:..."), and any ".." path component separated by '/' or '\'.
 * Returns 1 if safe, 0 if unsafe.
 */
int kira_zip_path_is_safe(const char *path, size_t len);

/*
 * Encode a calendar date/time into MS-DOS date and time fields.
 * Year is clamped to [1980, 2107].
 */
void kira_zip_dos_datetime(int year, int month, int day,
                           int hour, int minute, int second,
                           uint16_t *dos_date, uint16_t *dos_time);

/*
 * Return a human-readable string for a KIRA_ZIP_* status code.
 */
const char *kira_zip_strerror(int err);

/* ---- Archive Builder (Writer) ---- */

/*
 * Initialize a ZIP writer context.
 */
int kira_zip_writer_init(kira_zip_writer_t *w);

/*
 * Add a stored (method 0) entry with explicit MS-DOS date/time.
 * Rejects unsafe paths with KIRA_ZIP_ERR_UNSAFE_PATH.
 * If len == 0, data may be NULL.
 */
int kira_zip_writer_add_ex(kira_zip_writer_t *w,
                           const char *name,
                           const uint8_t *data,
                           size_t len,
                           uint16_t dos_date,
                           uint16_t dos_time);

/*
 * Add a stored (method 0) entry with default timestamp (2026-12-06 00:00:00).
 */
int kira_zip_writer_add(kira_zip_writer_t *w,
                        const char *name,
                        const uint8_t *data,
                        size_t len);

/*
 * Finalize the ZIP archive by writing the Central Directory and EOCD record.
 * `comment` is optional (may be NULL).
 */
int kira_zip_writer_finish(kira_zip_writer_t *w, const char *comment);

/*
 * Retrieve pointer and byte length of the finalized archive buffer.
 * Returns NULL if the writer is NULL or not yet finished.
 */
const uint8_t *kira_zip_writer_data(const kira_zip_writer_t *w, size_t *out_len);

/*
 * Write a finalized archive buffer to a file on disk.
 */
int kira_zip_writer_write_file(const kira_zip_writer_t *w, const char *filepath);

/*
 * Release all memory owned by a ZIP writer.
 */
void kira_zip_writer_free(kira_zip_writer_t *w);

/* ---- Archive Reader (Parser & Extractor) ---- */

/*
 * Parse and validate a stored-method ZIP archive from a memory buffer with
 * explicit resource bounds. If `limits` is NULL, safe defaults are enforced.
 * Rejects overlapping Local File Header byte ranges (KIRA_ZIP_ERR_BOMB),
 * duplicate normalized entry names (KIRA_ZIP_ERR_DUPLICATE), LFH/CD flag
 * mismatches (encrypted / data-descriptor), and archives exceeding bounds.
 */
int kira_zip_reader_open_bounded(kira_zip_reader_t *r,
                                 const uint8_t *buf,
                                 size_t size,
                                 const kira_zip_limits_t *limits);

/*
 * Parse and validate a stored-method ZIP archive from a memory buffer using
 * default safe resource limits.
 * The caller must keep `buf` alive until kira_zip_reader_close() is called.
 * Validates EOCD, Central Directory, Local File Headers, LFH/CD consistency,
 * overlapping LFH ranges, duplicate names, and rejects unsafe/traversal paths.
 */
int kira_zip_reader_open_mem(kira_zip_reader_t *r, const uint8_t *buf, size_t size);

/*
 * Load a ZIP file from disk into memory (capped at KIRA_ZIP_DEFAULT_MAX_FILE_BYTES)
 * and parse it using default safe resource limits.
 */
int kira_zip_reader_open_file(kira_zip_reader_t *r, const char *filepath);

/*
 * Return the number of entries in the opened archive.
 */
size_t kira_zip_reader_count(const kira_zip_reader_t *r);

/*
 * Get entry metadata by index (0 <= index < count), or NULL if out of bounds.
 */
const kira_zip_entry_t *kira_zip_reader_entry(const kira_zip_reader_t *r, size_t index);

/*
 * Find an entry by exact path name. Sets *out_index on success.
 * Returns KIRA_ZIP_OK if found, or KIRA_ZIP_ERR_NOT_FOUND.
 */
int kira_zip_reader_find(const kira_zip_reader_t *r, const char *name, size_t *out_index);

/*
 * Extract entry at `index` into `out_buf` (capacity `out_cap`) and verify its
 * IEEE CRC-32 checksum. Sets *out_len (if non-NULL) to uncompressed_size.
 * Returns KIRA_ZIP_ERR_CRC if CRC-32 verification fails.
 */
int kira_zip_reader_extract(const kira_zip_reader_t *r,
                            size_t index,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

/*
 * Convenience wrapper to find an entry by name and extract it with CRC-32 check.
 */
int kira_zip_reader_extract_by_name(const kira_zip_reader_t *r,
                                    const char *name,
                                    uint8_t *out_buf,
                                    size_t out_cap,
                                    size_t *out_len);

/*
 * Verify IEEE CRC-32 and path safety for every entry in the archive.
 */
int kira_zip_reader_verify_all(const kira_zip_reader_t *r);

/*
 * Release all resources owned by a ZIP reader.
 */
void kira_zip_reader_close(kira_zip_reader_t *r);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ZIP_H */
