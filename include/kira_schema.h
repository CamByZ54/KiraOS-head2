#ifndef KIRA_SCHEMA_H
#define KIRA_SCHEMA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.9.0 — KiraMCP v2 Tool-Call JSON Argument Schema Validator
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Declarative tool parameter schemas (STRING, INT, BOOL)
 *   - Required/optional parameter enforcement
 *   - Signed 64-bit integer min/max bounds checking (with INT64_MIN..INT64_MAX)
 *   - String min/max decoded UTF-8 byte length validation
 *   - Strict RFC 8259 flat JSON object argument parser (with full \uXXXX &
 *     UTF-16 surrogate pair decoding, NUL-byte rejection, and duplicate-key rejection)
 *   - Strict unknown-field rejection (enabled by default; optional opt-out)
 *   - Structured diagnostic error messages with offending field name & byte offset
 *   - Typed value extraction for validated tool-call arguments
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity limits */
#define KIRA_SCHEMA_MAX_PARAMS     64U
#define KIRA_SCHEMA_MAX_NAME_LEN   64U
#define KIRA_SCHEMA_MAX_TOOL_LEN   64U
#define KIRA_SCHEMA_MAX_DESC_LEN   128U
#define KIRA_SCHEMA_MAX_ERR_LEN    256U

/* Parameter value types */
typedef enum {
    KIRA_SCHEMA_TYPE_INVALID = 0,
    KIRA_SCHEMA_STRING       = 1,
    KIRA_SCHEMA_INT          = 2,
    KIRA_SCHEMA_BOOL         = 3
} kira_schema_type_t;

/* Validation & API status codes */
typedef enum {
    KIRA_SCHEMA_OK                     =  0,
    KIRA_SCHEMA_ERR_ARGS               = -1,  /* NULL pointer or invalid API argument */
    KIRA_SCHEMA_ERR_INVALID_SCHEMA     = -2,  /* Malformed schema (dup param, min > max, etc.) */
    KIRA_SCHEMA_ERR_CAPACITY           = -3,  /* Exceeded KIRA_SCHEMA_MAX_PARAMS or buffer limit */
    KIRA_SCHEMA_ERR_NOMEM              = -4,  /* Heap allocation failed */
    KIRA_SCHEMA_ERR_SYNTAX             = -5,  /* Malformed JSON syntax */
    KIRA_SCHEMA_ERR_NOT_OBJECT         = -6,  /* Root JSON value is not an object */
    KIRA_SCHEMA_ERR_DUPLICATE_KEY      = -7,  /* Duplicate key in JSON argument object */
    KIRA_SCHEMA_ERR_UNKNOWN_FIELD      = -8,  /* Field not present in tool schema */
    KIRA_SCHEMA_ERR_MISSING_REQUIRED   = -9,  /* Required schema parameter missing */
    KIRA_SCHEMA_ERR_TYPE_MISMATCH      = -10, /* JSON value type does not match schema type */
    KIRA_SCHEMA_ERR_INT_OVERFLOW       = -11, /* Integer literal overflows int64_t */
    KIRA_SCHEMA_ERR_INT_RANGE          = -12, /* Integer violates min_val or max_val bound */
    KIRA_SCHEMA_ERR_STRING_TOO_LONG    = -13, /* String exceeds max_len */
    KIRA_SCHEMA_ERR_STRING_TOO_SHORT   = -14, /* String shorter than min_len */
    KIRA_SCHEMA_ERR_NESTED_UNSUPPORTED = -15  /* Nested object/array not allowed in flat schema */
} kira_schema_status_t;

/* Single tool parameter definition */
typedef struct {
    char               name[KIRA_SCHEMA_MAX_NAME_LEN];
    kira_schema_type_t type;
    bool               required;

    /* Integer bounds (used when type == KIRA_SCHEMA_INT) */
    bool               has_min;
    int64_t            min_val;
    bool               has_max;
    int64_t            max_val;

    /* String length bounds in decoded UTF-8 bytes (used when type == KIRA_SCHEMA_STRING) */
    size_t             min_len; /* 0 = no minimum length */
    size_t             max_len; /* 0 = no maximum length */
} kira_schema_param_t;

/* Tool argument schema definition */
typedef struct {
    char                tool_name[KIRA_SCHEMA_MAX_TOOL_LEN];
    char                description[KIRA_SCHEMA_MAX_DESC_LEN];
    kira_schema_param_t params[KIRA_SCHEMA_MAX_PARAMS];
    size_t              param_count;
    bool                allow_unknown; /* false (default) => reject unknown fields */
} kira_schema_t;

/* Validation diagnostic result */
typedef struct {
    kira_schema_status_t status;
    size_t               error_offset; /* Byte offset in JSON input (0 if N/A) */
    char                 error_field[KIRA_SCHEMA_MAX_NAME_LEN];
    char                 error_msg[KIRA_SCHEMA_MAX_ERR_LEN];
} kira_schema_result_t;

/* Single parsed & validated argument value */
typedef struct {
    char               name[KIRA_SCHEMA_MAX_NAME_LEN];
    kira_schema_type_t type;
    bool               present;
    union {
        struct {
            char  *data; /* Heap-allocated NUL-terminated decoded UTF-8 string */
            size_t len;
        } str_val;
        int64_t int_val;
        bool    bool_val;
    } v;
} kira_schema_value_t;

/* Collection of parsed & validated argument values */
typedef struct {
    kira_schema_value_t entries[KIRA_SCHEMA_MAX_PARAMS];
    size_t              count;
} kira_schema_values_t;

/* -------------------------------------------------------------------------
 * Utilities
 * ------------------------------------------------------------------------- */

/* Return a human-readable static string for a kira_schema_status_t code. */
const char *kira_schema_status_str(kira_schema_status_t status);

/* Return a human-readable static string for a kira_schema_type_t ("string", "integer", "boolean"). */
const char *kira_schema_type_str(kira_schema_type_t type);

/* -------------------------------------------------------------------------
 * Schema Construction & Verification
 * ------------------------------------------------------------------------- */

/* Initialize a tool schema (strict unknown-field rejection enabled by default). */
kira_schema_status_t kira_schema_init(kira_schema_t *schema,
                                      const char *tool_name,
                                      const char *description);

/* Add a pre-populated parameter definition to a schema. */
kira_schema_status_t kira_schema_add_param(kira_schema_t *schema,
                                           const kira_schema_param_t *param);

/* Convenience helper: add a STRING parameter (max_len == 0 means unbounded). */
kira_schema_status_t kira_schema_add_string(kira_schema_t *schema,
                                            const char *name,
                                            bool required,
                                            size_t max_len);

/* Convenience helper: add a STRING parameter with both min_len and max_len bounds. */
kira_schema_status_t kira_schema_add_string_bounded(kira_schema_t *schema,
                                                    const char *name,
                                                    bool required,
                                                    size_t min_len,
                                                    size_t max_len);

/* Convenience helper: add an INT parameter with optional min/max bounds. */
kira_schema_status_t kira_schema_add_int(kira_schema_t *schema,
                                         const char *name,
                                         bool required,
                                         bool has_min,
                                         int64_t min_val,
                                         bool has_max,
                                         int64_t max_val);

/* Convenience helper: add a BOOL parameter. */
kira_schema_status_t kira_schema_add_bool(kira_schema_t *schema,
                                          const char *name,
                                          bool required);

/* Verify internal consistency of a schema (valid types, unique names, min <= max). */
kira_schema_status_t kira_schema_check(const kira_schema_t *schema,
                                       kira_schema_result_t *result);

/* -------------------------------------------------------------------------
 * JSON Argument Parsing & Validation
 * ------------------------------------------------------------------------- */

/*
 * Parse a flat JSON object of length `json_len` and validate it against `schema`.
 *
 * - `values_out`: optional; if non-NULL, populated with validated values on success
 *                 (caller must release with kira_schema_values_free()).
 *                 Always zeroed/cleaned up on failure.
 * - `result_out`: optional; if non-NULL, populated with status, error_offset,
 *                 error_field, and a clear human-readable error_msg.
 *
 * Returns KIRA_SCHEMA_OK on success or a negative KIRA_SCHEMA_ERR_* code.
 */
kira_schema_status_t kira_schema_validate(const kira_schema_t *schema,
                                          const char *json,
                                          size_t json_len,
                                          kira_schema_values_t *values_out,
                                          kira_schema_result_t *result_out);

/* Convenience wrapper for NUL-terminated JSON C-strings. */
kira_schema_status_t kira_schema_validate_cstr(const kira_schema_t *schema,
                                               const char *json_cstr,
                                               kira_schema_values_t *values_out,
                                               kira_schema_result_t *result_out);

/* -------------------------------------------------------------------------
 * Validated Value Accessors & Cleanup
 * ------------------------------------------------------------------------- */

/* Free any heap-allocated strings inside `values` and reset it to empty. */
void kira_schema_values_free(kira_schema_values_t *values);

/* Return true if parameter `name` was supplied in the validated JSON object. */
bool kira_schema_has_value(const kira_schema_values_t *values, const char *name);

/* Retrieve a validated STRING value; returns true if present and of type STRING. */
bool kira_schema_get_string(const kira_schema_values_t *values,
                            const char *name,
                            const char **out_str,
                            size_t *out_len);

/* Retrieve a validated INT value; returns true if present and of type INT. */
bool kira_schema_get_int(const kira_schema_values_t *values,
                         const char *name,
                         int64_t *out_val);

/* Retrieve a validated BOOL value; returns true if present and of type BOOL. */
bool kira_schema_get_bool(const kira_schema_values_t *values,
                          const char *name,
                          bool *out_val);

/* -------------------------------------------------------------------------
 * GaaD 1-Choice Compile-Time Static Schema Span Detector (Study 34 A4)
 * ------------------------------------------------------------------------- */

/* Compile-time static JSON syntax span eligible for LM-head skip. */
typedef struct {
    char   bytes[32];
    size_t len;
    bool   is_static_syntax;
} kira_schema_forced_span_t;

/*
 * Identify a strictly compile-time static JSON punctuation/key framing span
 * (e.g. "{\"", "\":", ",\"", "}", or static key framing) starting at
 * `offset` in `schema_template`.
 *
 * Explicitly returns false (zeroing `out` with `is_static_syntax = false`) on
 * any dynamic/value slot ('$' or untrusted/literal value data) so safety logits
 * are never bypassed.
 */
bool kira_schema_next_static_span(const char *schema_template,
                                  size_t offset,
                                  kira_schema_forced_span_t *out);

/* -------------------------------------------------------------------------
 * E7 Pure-C11 Flat DFA Decode-Time Logit Bitmask Cache (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

#define KIRA_GRAMMAR_MAX_STATES  64U
#define KIRA_GRAMMAR_MAX_VOCAB   65536U
#define KIRA_GRAMMAR_MASK_WORDS  (KIRA_GRAMMAR_MAX_VOCAB / 64U)

/* Flat DFA bitmask cache: up to 64 states x 65536-token bitset, zero C++ deps. */
typedef struct {
    uint32_t num_states;
    size_t   vocab_size;
    uint32_t special_trigger_token_id;
    bool     initialized;
    uint64_t allowed_bits[KIRA_GRAMMAR_MAX_STATES][KIRA_GRAMMAR_MASK_WORDS];
} kira_grammar_mask_cache_t;

/*
 * Initialize a flat DFA grammar bitmask cache for `num_states` (1..64) and
 * `vocab_size` (1..65536), triggered only when `special_trigger_token_id`
 * (< vocab_size) is active. All state bitmasks start cleared.
 */
kira_schema_status_t kira_grammar_mask_init(kira_grammar_mask_cache_t *cache,
                                            uint32_t num_states,
                                            size_t vocab_size,
                                            uint32_t special_trigger_token_id);

/*
 * Mark `token_id` as allowed in DFA `state`.
 * Rejects NULL/uninitialized cache and out-of-bounds `state` or `token_id`.
 */
kira_schema_status_t kira_grammar_mask_set_allowed(kira_grammar_mask_cache_t *cache,
                                                   uint32_t state,
                                                   uint32_t token_id);

/*
 * Apply the flat DFA bitmask for `state` to `logits[0..vocab_size)`.
 * - When `trigger_active == false`: zero-overhead passthrough (logits untouched).
 * - When `trigger_active == true`: sets every disallowed logit to `-INFINITY`
 *   while leaving allowed logits unchanged.
 * Rejects NULL/uninitialized cache, NULL logits, and OOB `state` or `vocab_size`.
 */
kira_schema_status_t kira_grammar_mask_apply_logits(const kira_grammar_mask_cache_t *cache,
                                                    uint32_t state,
                                                    bool trigger_active,
                                                    float *logits,
                                                    size_t vocab_size);

/* Return true iff `cache` is initialized and `token_id` matches `special_trigger_token_id`. */
bool kira_grammar_mask_is_trigger(const kira_grammar_mask_cache_t *cache,
                                  uint32_t token_id);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SCHEMA_H */
