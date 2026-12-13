#ifndef KIRA_CPIO_H
#define KIRA_CPIO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.7.0 Linux Initramfs CPIO (SVR4 newc "070701") Builder & Parser
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Builds and parses standard Linux kernel initramfs CPIO archives using the
 * SVR4 portable format without CRC ("070701"):
 *   - 110-byte ASCII hexadecimal header
 *   - NUL-terminated pathname padded with NUL bytes to a 4-byte boundary
 *   - File/symlink payload padded with NUL bytes to a 4-byte boundary
 *   - Standard "TRAILER!!!" end-of-archive marker
 *   - Regular files, directories, symlinks, and strict path-traversal rejection
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status and error codes */
#define KIRA_CPIO_OK                  0
#define KIRA_CPIO_EOF                 1
#define KIRA_CPIO_ERR_ARGS           -1
#define KIRA_CPIO_ERR_TRUNCATED      -2
#define KIRA_CPIO_ERR_MAGIC          -3
#define KIRA_CPIO_ERR_HEX            -4
#define KIRA_CPIO_ERR_NAME           -5
#define KIRA_CPIO_ERR_PATH_TRAVERSAL -6
#define KIRA_CPIO_ERR_OVERFLOW       -7
#define KIRA_CPIO_ERR_BUFFER_SMALL   -8
#define KIRA_CPIO_ERR_NO_TRAILER     -9
#define KIRA_CPIO_ERR_FINALIZED     -10
#define KIRA_CPIO_ERR_BAD_DATA      -11
#define KIRA_CPIO_ERR_PADDING       -12
#define KIRA_CPIO_ERR_NOT_FOUND     -13
#define KIRA_CPIO_ERR_MAX_ENTRIES   -14
#define KIRA_CPIO_ERR_UNSUPPORTED   -15

/* Format constants */
#define KIRA_CPIO_MAGIC             "070701"
#define KIRA_CPIO_MAGIC_LEN         6U
#define KIRA_CPIO_HEADER_SIZE       110U
#define KIRA_CPIO_TRAILER_NAME      "TRAILER!!!"
#define KIRA_CPIO_TRAILER_NAMESIZE  11U /* strlen("TRAILER!!!") + 1 */
#define KIRA_CPIO_ALIGN             4U
#define KIRA_CPIO_MAX_PATH          512U

/* POSIX file type / mode masks (portable, zero <sys/stat.h> dependency) */
#define KIRA_CPIO_S_IFMT            0170000U
#define KIRA_CPIO_S_IFIFO           0010000U
#define KIRA_CPIO_S_IFCHR           0020000U
#define KIRA_CPIO_S_IFDIR           0040000U
#define KIRA_CPIO_S_IFBLK           0060000U
#define KIRA_CPIO_S_IFREG           0100000U
#define KIRA_CPIO_S_IFLNK           0120000U
#define KIRA_CPIO_S_IFSOCK          0140000U
#define KIRA_CPIO_PERM_MASK         0007777U

/* Entry type classification */
typedef enum {
    KIRA_CPIO_TYPE_UNKNOWN = 0,
    KIRA_CPIO_TYPE_REG     = 1,
    KIRA_CPIO_TYPE_DIR     = 2,
    KIRA_CPIO_TYPE_SYMLINK = 3,
    KIRA_CPIO_TYPE_OTHER   = 4
} kira_cpio_type_t;

/* Decoded 110-byte SVR4 newc header fields */
typedef struct {
    uint32_t ino;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    uint32_t mtime;
    uint32_t filesize;
    uint32_t devmajor;
    uint32_t devminor;
    uint32_t rdevmajor;
    uint32_t rdevminor;
    uint32_t namesize;
    uint32_t check;
} kira_cpio_header_t;

/* Parsed CPIO entry view (data points directly into the archive buffer) */
typedef struct {
    kira_cpio_header_t hdr;
    kira_cpio_type_t   type;
    char               path[KIRA_CPIO_MAX_PATH];
    const uint8_t     *data;
    uint32_t           data_len;
    size_t             header_offset;
    size_t             next_offset;
} kira_cpio_entry_t;

/* Caller-buffered streaming CPIO archive builder */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    uint32_t next_ino;
    uint32_t entry_count;
    uint32_t default_mtime;
    bool     finalized;
} kira_cpio_builder_t;

/* Streaming CPIO archive parser */
typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         offset;
    uint32_t       entry_count;
    bool           reached_trailer;
    bool           strict_padding;
} kira_cpio_parser_t;

/* --- Path & Mode Validation --- */

/*
 * Validates an initramfs relative path. Rejects NULL, empty paths, leading '/',
 * backslashes, control characters, paths >= KIRA_CPIO_MAX_PATH, and any ".."
 * traversal segment. Returns KIRA_CPIO_OK or KIRA_CPIO_ERR_PATH_TRAVERSAL.
 */
int kira_cpio_validate_path(const char *path);

/*
 * Returns true if a symlink at `entry_path` pointing to `target` would escape
 * the initramfs root directory (e.g., absolute target or excessive "../").
 */
bool kira_cpio_symlink_escapes_root(const char *entry_path, const char *target);

/* Maps c_mode file-type bits to kira_cpio_type_t */
kira_cpio_type_t kira_cpio_mode_to_type(uint32_t mode);

/* Human-readable type and error names */
const char *kira_cpio_type_name(kira_cpio_type_t type);
const char *kira_cpio_strerror(int err);

/* --- Size Calculation Helpers --- */

/* Exact byte size of a single CPIO entry (header + name + pad + data + pad) */
size_t kira_cpio_calc_entry_size(size_t path_len, size_t data_len);

/* Exact byte size of the "TRAILER!!!" terminator entry (124 bytes) */
size_t kira_cpio_calc_trailer_size(void);

/* --- Builder API --- */

int kira_cpio_builder_init(kira_cpio_builder_t *b, uint8_t *buf, size_t cap);

int kira_cpio_builder_add_raw(kira_cpio_builder_t *b,
                              const char *path,
                              uint32_t mode,
                              uint32_t uid,
                              uint32_t gid,
                              uint32_t mtime,
                              const uint8_t *data,
                              uint32_t data_len);

int kira_cpio_builder_add_file(kira_cpio_builder_t *b,
                               const char *path,
                               uint32_t perm,
                               const uint8_t *data,
                               uint32_t data_len);

int kira_cpio_builder_add_dir(kira_cpio_builder_t *b,
                              const char *path,
                              uint32_t perm);

int kira_cpio_builder_add_symlink(kira_cpio_builder_t *b,
                                  const char *path,
                                  const char *target);

int kira_cpio_builder_finalize(kira_cpio_builder_t *b);

size_t kira_cpio_builder_size(const kira_cpio_builder_t *b);

/* --- Parser API --- */

int kira_cpio_parser_init(kira_cpio_parser_t *p, const uint8_t *buf, size_t len);

/*
 * Parses the next entry from the archive.
 *   Returns KIRA_CPIO_OK  (0) if an entry was parsed into `out`.
 *   Returns KIRA_CPIO_EOF (1) when "TRAILER!!!" is reached.
 *   Returns negative KIRA_CPIO_ERR_* on any malformed or unsafe archive.
 */
int kira_cpio_parser_next(kira_cpio_parser_t *p, kira_cpio_entry_t *out);

/* Parses all entries into caller array until "TRAILER!!!" */
int kira_cpio_parse_all(const uint8_t *buf,
                        size_t len,
                        kira_cpio_entry_t *entries,
                        size_t max_entries,
                        size_t *out_count);

/* Finds a specific entry by exact path */
int kira_cpio_find(const uint8_t *buf,
                   size_t len,
                   const char *path,
                   kira_cpio_entry_t *out);

/* Validates an entire CPIO archive and optionally reports entry count & bytes */
int kira_cpio_validate(const uint8_t *buf,
                       size_t len,
                       size_t *out_entry_count,
                       size_t *out_archive_bytes);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CPIO_H */
