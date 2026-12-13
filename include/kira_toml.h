#ifndef KIRA_TOML_H
#define KIRA_TOML_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.6.0 Zero-Dependency TOML Config Parser
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - [section] and dotted [section.sub] headers
 *   - Bare keys, quoted keys, and dotted key paths
 *   - Basic double-quoted strings with TOML escapes (\", \\, \b, \f, \n, \r, \t, \uXXXX, \UXXXXXXXX)
 *   - Literal single-quoted strings ('...')
 *   - Signed 64-bit integers (decimal with +/-, 0x hex, 0o octal, 0b binary, '_' digit separators)
 *   - Booleans (true / false)
 *   - Full-line and inline '#' comments
 *   - Strict syntax, control-char, depth/length, duplicate-key/section, escape, and int64 overflow rejection
 *   - Queryable key-value table (kira_toml_get_str, kira_toml_get_i64, kira_toml_get_bool)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_TOML_OK              0
#define KIRA_TOML_ERR_ARGS       -1
#define KIRA_TOML_ERR_NOMEM      -2
#define KIRA_TOML_ERR_SYNTAX     -3
#define KIRA_TOML_ERR_ESCAPE     -4
#define KIRA_TOML_ERR_OVERFLOW   -5
#define KIRA_TOML_ERR_DUPLICATE  -6
#define KIRA_TOML_ERR_NOT_FOUND  -7
#define KIRA_TOML_ERR_TYPE       -8
#define KIRA_TOML_ERR_IO         -9
#define KIRA_TOML_ERR_DEPTH     -10

/* Security hardening limits for keys, dotted paths, and section brackets */
#define KIRA_TOML_MAX_KEY_DEPTH      16U
#define KIRA_TOML_MAX_KEY_LEN       256U
#define KIRA_TOML_MAX_PATH_LEN     1024U
#define KIRA_TOML_MAX_BRACKET_DEPTH   1U
#define KIRA_TOML_MAX_FILE_BYTES   (1024U * 1024U)

/* Value types */
typedef enum {
    KIRA_TOML_TYPE_STR  = 1,
    KIRA_TOML_TYPE_I64  = 2,
    KIRA_TOML_TYPE_BOOL = 3
} kira_toml_type_t;

/* Single parsed key-value entry */
typedef struct {
    char             *section;   /* "" for root-level entries, or "net", "net.dns", etc. */
    char             *key;       /* Entry key name */
    kira_toml_type_t  type;
    union {
        struct {
            char   *ptr;         /* NUL-terminated UTF-8 string */
            size_t  len;         /* Byte length excluding NUL */
        } str;
        int64_t i64;
        bool    boolean;
    } val;
} kira_toml_entry_t;

/* Parse diagnostic information */
typedef struct {
    int    code;
    size_t line;                 /* 1-based line number (0 if not applicable) */
    size_t col;                  /* 1-based column number (0 if not applicable) */
    char   msg[128];
} kira_toml_error_t;

/* Parsed TOML configuration table */
typedef struct {
    kira_toml_entry_t *entries;
    size_t             count;
    size_t             cap;
    char             **sections;
    size_t             section_count;
    size_t             section_cap;
    kira_toml_error_t  err;
} kira_toml_table_t;

/* ---- Lifecycle ---- */

/* Initialize an empty TOML table (must be called before first parse). */
void kira_toml_init(kira_toml_table_t *tbl);

/* Free all memory owned by the table and reset it to empty. */
void kira_toml_free(kira_toml_table_t *tbl);

/* ---- Parsing ---- */

/*
 * Parse TOML text from a byte buffer of length `len`.
 * Any previously parsed entries in `tbl` are freed first.
 * On failure, partial entries are freed and `tbl->err` is populated.
 */
int kira_toml_parse(kira_toml_table_t *tbl, const char *src, size_t len);

/* Convenience wrapper for a NUL-terminated TOML string. */
int kira_toml_parse_str(kira_toml_table_t *tbl, const char *src);

/*
 * Read and parse a regular TOML file from disk (O_NOFOLLOW | O_CLOEXEC,
 * regular-file check, bounded to KIRA_TOML_MAX_FILE_BYTES).
 */
int kira_toml_parse_file(kira_toml_table_t *tbl, const char *path);

/*
 * Load a layered TOML configuration: parses `lower_path` (required) and, if
 * `upper_path` is non-NULL and exists on disk, merges/overrides keys from
 * `upper_path` on top of `out`. If `upper_path` is missing (ENOENT), succeeds
 * with the lower-layer defaults.
 */
int kira_toml_load_layered(kira_toml_table_t *out,
                           const char *lower_path,
                           const char *upper_path);

/* ---- Querying ---- */

/*
 * Retrieve a string value. Pass NULL or "" for `section` to query root-level keys.
 * `*out_val` points to internal NUL-terminated storage valid until `kira_toml_free(tbl)`.
 * Returns KIRA_TOML_OK, KIRA_TOML_ERR_NOT_FOUND, KIRA_TOML_ERR_TYPE, or KIRA_TOML_ERR_ARGS.
 */
int kira_toml_get_str(const kira_toml_table_t *tbl,
                      const char *section,
                      const char *key,
                      const char **out_val);

/*
 * Retrieve a signed 64-bit integer value.
 * Pass NULL or "" for `section` to query root-level keys.
 */
int kira_toml_get_i64(const kira_toml_table_t *tbl,
                      const char *section,
                      const char *key,
                      int64_t *out_val);

/*
 * Retrieve a boolean value.
 * Pass NULL or "" for `section` to query root-level keys.
 */
int kira_toml_get_bool(const kira_toml_table_t *tbl,
                       const char *section,
                       const char *key,
                       bool *out_val);

/* Check whether a (section, key) entry exists. */
bool kira_toml_has_key(const kira_toml_table_t *tbl,
                       const char *section,
                       const char *key);

/* Lookup raw entry pointer (NULL if not found). */
const kira_toml_entry_t *kira_toml_find(const kira_toml_table_t *tbl,
                                        const char *section,
                                        const char *key);

/* Return total number of parsed entries. */
size_t kira_toml_count(const kira_toml_table_t *tbl);

/* Return entry at index `idx` (NULL if out of range). */
const kira_toml_entry_t *kira_toml_entry_at(const kira_toml_table_t *tbl,
                                            size_t idx);

/* Human-readable error string for a KIRA_TOML_* status code. */
const char *kira_toml_strerror(int code);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_TOML_H */
