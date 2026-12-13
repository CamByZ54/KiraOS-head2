#ifndef KIRA_TAR_H
#define KIRA_TAR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * KiraOS v1.3.0 POSIX USTAR (.tar) Archive Reader & Writer
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements POSIX.1-1988 USTAR 512-byte header blocks:
 *   - Octal field encoding/decoding with overflow and syntax checks
 *   - Unsigned 512-byte header checksum generation and verification
 *   - Regular files ('0' / '\0') and directories ('5')
 *   - USTAR prefix+name splitting for paths up to 255 bytes
 *   - Strict path traversal protection (rejects leading '/' and '..' segments)
 *   - Pinned dir-FD / O_NOFOLLOW / fchmod TOCTOU-hardened extraction
 *   - Bounded extraction limits (max entries, max file bytes, max total bytes)
 *   - Both in-memory buffer and file-backed streaming / filesystem extraction
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Format constants */
#define KIRA_TAR_BLOCK_SIZE   512U
#define KIRA_TAR_NAME_SIZE    100U
#define KIRA_TAR_PREFIX_SIZE  155U
#define KIRA_TAR_MAX_PATH     255U

/* Default safe upper bounds for extraction (RFC-W18-T4-A) */
#define KIRA_TAR_DEFAULT_MAX_ENTRIES     16384U
#define KIRA_TAR_DEFAULT_MAX_FILE_BYTES  (64ULL * 1024ULL * 1024ULL)   /* 64 MiB */
#define KIRA_TAR_DEFAULT_MAX_TOTAL_BYTES (256ULL * 1024ULL * 1024ULL)  /* 256 MiB */

/* Status / error codes */
#define KIRA_TAR_OK                  0
#define KIRA_TAR_ERR_ARGS           -1
#define KIRA_TAR_ERR_NOMEM          -2
#define KIRA_TAR_ERR_IO             -3
#define KIRA_TAR_ERR_FORMAT         -4
#define KIRA_TAR_ERR_CHECKSUM       -5
#define KIRA_TAR_ERR_UNSAFE_PATH    -6
#define KIRA_TAR_ERR_PATH_TOO_LONG  -7
#define KIRA_TAR_ERR_UNSUPPORTED    -8
#define KIRA_TAR_ERR_TRUNCATED      -9
#define KIRA_TAR_ERR_OVERFLOW      -10
#define KIRA_TAR_ERR_BUF_TOO_SMALL -11
#define KIRA_TAR_ERR_LIMIT         -12
#define KIRA_TAR_ERR_SYMLINK       -13

/* Supported USTAR entry types */
typedef enum {
    KIRA_TAR_TYPE_FILE = '0',
    KIRA_TAR_TYPE_DIR  = '5'
} kira_tar_type_t;

/* Decoded archive entry metadata */
typedef struct {
    char            path[KIRA_TAR_MAX_PATH + 1];
    kira_tar_type_t type;
    uint32_t        mode;
    uint32_t        uid;
    uint32_t        gid;
    uint64_t        size;
    uint64_t        mtime;
    char            uname[33];
    char            gname[33];
    uint64_t        data_offset; /* Byte offset of file payload in archive */
} kira_tar_entry_t;

/* Bounded extraction limits (0 in any field uses KIRA_TAR_DEFAULT_*) */
typedef struct {
    size_t   max_entries;
    uint64_t max_file_bytes;
    uint64_t max_total_bytes;
} kira_tar_extract_limits_t;

/* Archive writer handle (memory-backed or file-backed) */
typedef struct {
    FILE    *fp;
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    bool     is_mem;
    bool     finished;
    bool     open;
} kira_tar_writer_t;

/* Archive reader handle (memory-backed or file-backed) */
typedef struct {
    FILE          *fp;
    const uint8_t *buf;
    size_t         len;
    uint64_t       pos;
    bool           is_mem;
    bool           eof;
    bool           open;
} kira_tar_reader_t;

/* Callback for listing archive entries; return non-zero to stop early */
typedef int (*kira_tar_list_cb)(const kira_tar_entry_t *entry, void *userdata);

/* --- Validation & utility helpers --- */

/*
 * Validate an archive member path.
 * Rejects NULL/empty paths, leading '/', backslashes, control chars,
 * any ".." path component, and paths exceeding KIRA_TAR_MAX_PATH.
 * Returns KIRA_TAR_OK if safe, or a negative KIRA_TAR_ERR_* code.
 */
int kira_tar_validate_path(const char *path);

/*
 * Compute the unsigned POSIX USTAR checksum over a 512-byte header block
 * (treating the 8-byte checksum field at offset 148..155 as ASCII spaces).
 */
uint32_t kira_tar_header_checksum(const uint8_t header[KIRA_TAR_BLOCK_SIZE]);

/* Return a human-readable description for a KIRA_TAR_* status code. */
const char *kira_tar_strerror(int err);

/* --- Writer API --- */

int kira_tar_writer_open_mem(kira_tar_writer_t *w, size_t initial_cap);
int kira_tar_writer_open_file(kira_tar_writer_t *w, const char *filepath);

int kira_tar_writer_add_file(kira_tar_writer_t *w,
                             const char *path,
                             const uint8_t *data,
                             size_t size,
                             uint32_t mode,
                             uint64_t mtime);

int kira_tar_writer_add_file_ex(kira_tar_writer_t *w,
                                const kira_tar_entry_t *meta,
                                const uint8_t *data);

int kira_tar_writer_add_dir(kira_tar_writer_t *w,
                            const char *path,
                            uint32_t mode,
                            uint64_t mtime);

/* Write the two 512-byte zero EOF blocks and finalize the archive. */
int kira_tar_writer_finish(kira_tar_writer_t *w);

/* Access the in-memory archive buffer (valid until kira_tar_writer_close). */
const uint8_t *kira_tar_writer_data(const kira_tar_writer_t *w, size_t *out_size);

/* Release resources (closes file or frees memory buffer). */
void kira_tar_writer_close(kira_tar_writer_t *w);

/* --- Reader API --- */

int kira_tar_reader_open_mem(kira_tar_reader_t *r, const uint8_t *buf, size_t len);
int kira_tar_reader_open_file(kira_tar_reader_t *r, const char *filepath);

/*
 * Advance to the next archive entry.
 * Returns:
 *    1  if an entry was decoded into `out_entry`
 *    0  on clean end-of-archive
 *   <0  on error (KIRA_TAR_ERR_*)
 */
int kira_tar_reader_next(kira_tar_reader_t *r, kira_tar_entry_t *out_entry);

/*
 * Read the full payload of a previously returned regular-file entry into `dst`.
 * `dst_cap` must be >= `entry->size`.
 */
int kira_tar_reader_read_data(kira_tar_reader_t *r,
                              const kira_tar_entry_t *entry,
                              uint8_t *dst,
                              size_t dst_cap);

/* Reset reader position to the beginning of the archive. */
int kira_tar_reader_rewind(kira_tar_reader_t *r);

void kira_tar_reader_close(kira_tar_reader_t *r);

/* --- High-level list & extract helpers --- */

int kira_tar_list_mem(const uint8_t *buf, size_t len,
                      kira_tar_list_cb cb, void *userdata);

int kira_tar_list_file(const char *tar_path,
                       kira_tar_list_cb cb, void *userdata);

/*
 * Extract from an open reader into `dest_dir` using pinned directory FDs,
 * O_NOFOLLOW / O_EXCL / fchmod, and bounded limits.
 * Passing `limits == NULL` (or 0 for individual fields) enforces the
 * KIRA_TAR_DEFAULT_MAX_* safe upper bounds.
 */
int kira_tar_extract_bounded(kira_tar_reader_t *r,
                             const char *dest_dir,
                             const kira_tar_extract_limits_t *limits);

int kira_tar_extract_mem_bounded(const uint8_t *buf, size_t len,
                                 const char *dest_dir,
                                 const kira_tar_extract_limits_t *limits);

int kira_tar_extract_file_bounded(const char *tar_path,
                                  const char *dest_dir,
                                  const kira_tar_extract_limits_t *limits);

int kira_tar_extract_mem(const uint8_t *buf, size_t len, const char *dest_dir);

int kira_tar_extract_file(const char *tar_path, const char *dest_dir);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TAR_H */
