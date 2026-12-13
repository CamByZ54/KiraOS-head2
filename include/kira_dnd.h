#ifndef KIRA_DND_H
#define KIRA_DND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ==========================================================================
 * KiraOS v1.8.0 — Drag-and-Drop RFC 2483 URI-List & RFC 3986 Percent Codec
 *
 * Pure C11, 100% self-contained parser and formatter for text/uri-list
 * payloads used by Wayland/X11 drag-and-drop and clipboard transfers.
 * ========================================================================== */

#define KIRA_DND_VERSION        "1.8.0"
#define KIRA_DND_MIME_URI_LIST  "text/uri-list"

#define KIRA_DND_MAX_URIS       128
#define KIRA_DND_URI_MAX        2048
#define KIRA_DND_PATH_MAX       1024
#define KIRA_DND_SCHEME_MAX     32
#define KIRA_DND_HOST_MAX       256

/* --------------------------------------------------------------------------
 * Status Codes & Flags
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_DND_OK                 =  0,
    KIRA_DND_ERR_INVALID        = -1,  /* NULL argument or invalid parameter */
    KIRA_DND_ERR_BAD_ENCODING   = -2,  /* Malformed %XX percent-encoding */
    KIRA_DND_ERR_NUL_INJECTION  = -3,  /* Rejected %00 or embedded NUL byte */
    KIRA_DND_ERR_NOT_FILE       = -4,  /* URI scheme is not file:// */
    KIRA_DND_ERR_REMOTE_HOST    = -5,  /* file:// URI targets a non-local host */
    KIRA_DND_ERR_INVALID_URI    = -6,  /* Malformed URI syntax or C0 control byte */
    KIRA_DND_ERR_INVALID_PATH   = -7,  /* Outgoing path is empty or not absolute */
    KIRA_DND_ERR_OVERFLOW       = -8,  /* Output buffer or list capacity exceeded */
    KIRA_DND_ERR_PATH_TRAVERSAL = -9   /* Path traversal (.., %2e%2e%2f, %2e%2e%5c) rejected */
} kira_dnd_err_t;

typedef enum {
    KIRA_DND_SCHEME_UNKNOWN     = 0,
    KIRA_DND_SCHEME_FILE_LOCAL  = 1,  /* file:///... or file://localhost/... */
    KIRA_DND_SCHEME_FILE_REMOTE = 2,  /* file://<remote-host>/... */
    KIRA_DND_SCHEME_HTTP        = 3,
    KIRA_DND_SCHEME_HTTPS       = 4,
    KIRA_DND_SCHEME_OTHER       = 5
} kira_dnd_scheme_kind_t;

/* Parser option flags (bitmask). */
typedef enum {
    KIRA_DND_PARSE_DEFAULT      = 0u,
    KIRA_DND_PARSE_LOCAL_ONLY   = 1u << 0, /* Store only local file:// entries */
    KIRA_DND_PARSE_SKIP_INVALID = 1u << 1, /* Skip malformed/non-NUL-safe lines? Note: %00 is still rejected unless explicitly allowed? No: %00 is ALWAYS rejected for security */
    KIRA_DND_PARSE_STRICT_CRLF  = 1u << 2  /* Require RFC 2483 CRLF line endings */
} kira_dnd_parse_flags_t;

/* Formatter option flags (bitmask). */
typedef enum {
    KIRA_DND_FMT_DEFAULT        = 0u,      /* RFC 2483 CRLF (\r\n) line endings */
    KIRA_DND_FMT_LF_ONLY        = 1u << 0  /* Unix LF (\n) line endings */
} kira_dnd_fmt_flags_t;

/* --------------------------------------------------------------------------
 * Data Structures
 * -------------------------------------------------------------------------- */

typedef struct {
    char                   uri[KIRA_DND_URI_MAX];       /* Raw URI line */
    char                   scheme[KIRA_DND_SCHEME_MAX]; /* Lowercased scheme */
    char                   host[KIRA_DND_HOST_MAX];     /* Host for file:// URIs */
    char                   path[KIRA_DND_PATH_MAX];     /* Decoded local POSIX path */
    kira_dnd_scheme_kind_t kind;
    bool                   is_file_uri;
    bool                   is_local_file;
} kira_dnd_entry_t;

typedef struct {
    kira_dnd_entry_t entries[KIRA_DND_MAX_URIS];
    size_t           count;            /* Number of entries stored */
    size_t           local_file_count; /* Number of local file:// entries stored */
    size_t           comment_count;    /* Number of '#' comment lines skipped */
    size_t           skipped_count;    /* Non-comment lines filtered/skipped */
} kira_dnd_list_t;

/* --------------------------------------------------------------------------
 * RFC 3986 Percent-Encoding / Decoding API
 * -------------------------------------------------------------------------- */

/* Decode an RFC 3986 percent-encoded byte sequence.
 * Strictly rejects %00 and raw embedded NUL bytes (KIRA_DND_ERR_NUL_INJECTION)
 * as well as incomplete or non-hex %XX sequences (KIRA_DND_ERR_BAD_ENCODING).
 * Always NUL-terminates dst on success. out_len may be NULL. */
kira_dnd_err_t kira_dnd_percent_decode(const char *src,
                                       size_t src_len,
                                       char *dst,
                                       size_t dst_cap,
                                       size_t *out_len);

/* Percent-encode a POSIX filesystem path for use in a file:// URI.
 * Preserves RFC 3986 unreserved characters [A-Za-z0-9._~-] and '/' separators;
 * encodes all other octets as uppercase %XX. Rejects embedded NUL bytes.
 * Always NUL-terminates dst on success. out_len may be NULL. */
kira_dnd_err_t kira_dnd_percent_encode_path(const char *path,
                                            size_t path_len,
                                            char *dst,
                                            size_t dst_cap,
                                            size_t *out_len);

/* --------------------------------------------------------------------------
 * Single file:// URI <-> Local POSIX Path Conversion
 * -------------------------------------------------------------------------- */

/* Extract and percent-decode a local POSIX path from a file:// URI.
 * Supports empty authority (file:///...) and localhost (file://localhost/...,
 * case-insensitive). Rejects non-file schemes, remote hosts, malformed %XX,
 * %00 NUL injection, C0 control bytes, and raw or percent-encoded path
 * traversal segments (.., %2e%2e%2f, %2e%2e%5c). out_len may be NULL. */
kira_dnd_err_t kira_dnd_file_uri_to_path(const char *uri,
                                         size_t uri_len,
                                         char *path_out,
                                         size_t path_cap,
                                         size_t *out_len);

/* Format a single absolute POSIX path into a canonical file:// URI with
 * RFC 3986 percent-encoding. out_len may be NULL. */
kira_dnd_err_t kira_dnd_path_to_file_uri(const char *path,
                                         char *uri_out,
                                         size_t uri_cap,
                                         size_t *out_len);

/* --------------------------------------------------------------------------
 * RFC 2483 text/uri-list Parsing & Formatting API
 * -------------------------------------------------------------------------- */

/* Parse an RFC 2483 text/uri-list payload (\r\n or \n line endings), skipping
 * '#' comment lines and blank lines. Populates decoded local paths for local
 * file:// URIs. Rejects %00 NUL injection, embedded NUL bytes, and file://
 * path traversal unconditionally. */
kira_dnd_err_t kira_dnd_parse_uri_list(const char *payload,
                                       size_t payload_len,
                                       kira_dnd_list_t *out,
                                       uint32_t flags);

/* Convenience helper: parse a text/uri-list payload and copy only decoded
 * local file:// paths into paths_out[0..max_paths-1]. */
kira_dnd_err_t kira_dnd_extract_local_paths(const char *payload,
                                            size_t payload_len,
                                            char (*paths_out)[KIRA_DND_PATH_MAX],
                                            size_t max_paths,
                                            size_t *out_count);

/* Format an array of absolute POSIX paths into an outgoing RFC 2483
 * text/uri-list payload with proper percent-encoding. out_len may be NULL. */
kira_dnd_err_t kira_dnd_format_uri_list(const char *const *paths,
                                        size_t path_count,
                                        char *out_buf,
                                        size_t out_cap,
                                        size_t *out_len,
                                        uint32_t flags);

/* Format an outgoing text/uri-list with an optional leading '#' comment line
 * (header_comment may be NULL; if non-NULL, it is prefixed with "# "). */
kira_dnd_err_t kira_dnd_format_uri_list_ex(const char *const *paths,
                                           size_t path_count,
                                           const char *header_comment,
                                           char *out_buf,
                                           size_t out_cap,
                                           size_t *out_len,
                                           uint32_t flags);

/* --------------------------------------------------------------------------
 * Utilities
 * -------------------------------------------------------------------------- */

/* Returns true if mime_type matches "text/uri-list" (case-insensitive,
 * ignoring optional MIME parameters such as ";charset=utf-8"). */
bool kira_dnd_mime_is_uri_list(const char *mime_type);

/* Return a human-readable static string for a kira_dnd_err_t code. */
const char *kira_dnd_err_str(kira_dnd_err_t err);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DND_H */
