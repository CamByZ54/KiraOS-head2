#include "kira_oci_image.h"

#include <limits.h>
#include <string.h>

/* Maximum JSON nesting depth to guard against hostile inputs */
#define KIRA_OCI_MAX_JSON_DEPTH 32

typedef struct {
    const char *p;
    int         depth;
} kira_oci_json_t;

/* ------------------------------------------------------------------------- */
/* Digest validation & safe blob relative path                               */
/* ------------------------------------------------------------------------- */

/*
 * Check whether c is a lowercase ASCII hexadecimal digit ('0'-'9' or 'a'-'f').
 *
 * Contract:
 *   requires:   Any char value c.
 *   ensures:    Returns 1 iff c is in ['0'..'9'] or ['a'..'f'], else 0.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static int kira_oci_is_lower_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/*
 * Validate an OCI content digest ("sha256:<64hex>" or "sha512:<128hex>").
 *
 * Contract:
 *   requires:   digest == NULL || NUL-terminated; hex_out writable if non-NULL.
 *   ensures:    Sets *hex_out = NULL initially; returns SHA256/SHA512 and sets
 *               *hex_out to the lowercase hex suffix iff format and exact length match;
 *               otherwise returns KIRA_OCI_ALG_UNKNOWN.
 *   terminates: Always terminates in O(1) bounded time (<= 136 chars checked).
 *   effects:    Writes *hex_out if non-NULL; no heap allocation or I/O.
 */
kira_oci_digest_alg_t kira_oci_digest_algorithm(const char *digest,
                                                const char **hex_out) {
    kira_oci_digest_alg_t alg = KIRA_OCI_ALG_UNKNOWN;
    size_t expected_hex_len = 0U;
    const char *hex = NULL;

    if (hex_out != NULL) {
        *hex_out = NULL;
    }
    if (digest == NULL) {
        return KIRA_OCI_ALG_UNKNOWN;
    }

    if (strncmp(digest, "sha256:", 7U) == 0) {
        alg = KIRA_OCI_ALG_SHA256;
        expected_hex_len = 64U;
        hex = digest + 7U;
    } else if (strncmp(digest, "sha512:", 7U) == 0) {
        alg = KIRA_OCI_ALG_SHA512;
        expected_hex_len = 128U;
        hex = digest + 7U;
    } else {
        return KIRA_OCI_ALG_UNKNOWN;
    }

    for (size_t i = 0U; i < expected_hex_len; i++) {
        if (!kira_oci_is_lower_hex(hex[i])) {
            return KIRA_OCI_ALG_UNKNOWN;
        }
    }

    if (hex[expected_hex_len] != '\0') {
        return KIRA_OCI_ALG_UNKNOWN;
    }

    if (hex_out != NULL) {
        *hex_out = hex;
    }
    return alg;
}

/*
 * Return 1 if digest is a valid OCI sha256/sha512 lowercase hex digest, else 0.
 *
 * Contract:
 *   requires:   digest == NULL || NUL-terminated.
 *   ensures:    Returns 1 iff kira_oci_digest_algorithm(digest, NULL) != KIRA_OCI_ALG_UNKNOWN.
 *   terminates: Always terminates in O(1) bounded time.
 *   effects:    Pure read-only validation; no memory mutations or I/O.
 */
int kira_oci_validate_digest(const char *digest) {
    return kira_oci_digest_algorithm(digest, NULL) != KIRA_OCI_ALG_UNKNOWN ? 1 : 0;
}

/*
 * Format a traversal-safe OCI layout relative blob path "blobs/<alg>/<hex>".
 *
 * Contract:
 *   requires:   digest == NULL || NUL-terminated; out_buf == NULL || out_buf[0..out_cap-1] writable.
 *   ensures:    Returns KIRA_OCI_OK and writes NUL-terminated "blobs/<alg>/<hex>"
 *               iff digest is valid and out_cap suffices; else KIRA_OCI_ERR_*.
 *   terminates: Always terminates in O(1) bounded time.
 *   effects:    Writes out_buf; no heap allocation or I/O.
 */
int kira_oci_blob_relpath(const char *digest, char *out_buf, size_t out_cap) {
    const char *hex = NULL;
    const char *alg_name = NULL;
    size_t alg_len = 0U;
    size_t hex_len = 0U;
    size_t needed = 0U;
    kira_oci_digest_alg_t alg;

    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }
    if (digest == NULL || out_buf == NULL || out_cap == 0U) {
        return KIRA_OCI_ERR_ARGS;
    }

    alg = kira_oci_digest_algorithm(digest, &hex);
    if (alg == KIRA_OCI_ALG_SHA256 && hex != NULL) {
        alg_name = "sha256";
        alg_len = 6U;
        hex_len = 64U;
    } else if (alg == KIRA_OCI_ALG_SHA512 && hex != NULL) {
        alg_name = "sha512";
        alg_len = 6U;
        hex_len = 128U;
    } else {
        return KIRA_OCI_ERR_BAD_DIGEST;
    }

    /* "blobs/" (6) + alg_len + "/" (1) + hex_len + NUL (1) */
    needed = 6U + alg_len + 1U + hex_len + 1U;
    if (out_cap < needed) {
        return KIRA_OCI_ERR_STR_TOO_LONG;
    }

    memcpy(out_buf, "blobs/", 6U);
    memcpy(out_buf + 6U, alg_name, alg_len);
    out_buf[6U + alg_len] = '/';
    memcpy(out_buf + 6U + alg_len + 1U, hex, hex_len);
    out_buf[6U + alg_len + 1U + hex_len] = '\0';
    return KIRA_OCI_OK;
}

/* ------------------------------------------------------------------------- */
/* Minimal strict RFC 8259 JSON cursor                                       */
/* ------------------------------------------------------------------------- */

/*
 * Advance JSON cursor past RFC 8259 whitespace characters.
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL (NUL-terminated).
 *   ensures:    j->p points to the first non-whitespace byte or '\0'.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p only.
 */
static void json_skip_ws(kira_oci_json_t *j) {
    while (*j->p == ' ' || *j->p == '\t' || *j->p == '\r' || *j->p == '\n') {
        j->p++;
    }
}

/*
 * Decode a single ASCII hexadecimal digit into [0, 15], or -1 if invalid.
 *
 * Contract:
 *   requires:   Any char value c.
 *   ensures:    Returns 0..15 for [0-9a-fA-F], else -1.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure function; no side effects.
 */
static int json_hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/*
 * Parse a JSON string into `dst` (up to `cap - 1` bytes + NUL).
 * If `dst == NULL`, validates the string syntax without storing it.
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL; dst == NULL || dst[0..cap-1] writable.
 *   ensures:    Advances j->p past closing '"' and NUL-terminates dst on KIRA_OCI_OK;
 *               rejects unescaped control chars, invalid escapes, lone surrogates, and \u0000.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p; writes dst if non-NULL.
 */
static int json_parse_string(kira_oci_json_t *j, char *dst, size_t cap) {
    size_t len = 0U;

    json_skip_ws(j);
    if (*j->p != '"') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    j->p++;

    while (*j->p != '\0' && *j->p != '"') {
        unsigned char c = (unsigned char)*j->p++;
        char out_ch = (char)c;

        /* RFC 8259 forbids unescaped control characters U+0000..U+001F */
        if (c < 0x20U) {
            return KIRA_OCI_ERR_SYNTAX;
        }

        if (c == '\\') {
            if (*j->p == '\0') {
                return KIRA_OCI_ERR_SYNTAX;
            }
            char esc = *j->p++;
            switch (esc) {
                case '"':  out_ch = '"';  break;
                case '\\': out_ch = '\\'; break;
                case '/':  out_ch = '/';  break;
                case 'b':  out_ch = '\b'; break;
                case 'f':  out_ch = '\f'; break;
                case 'n':  out_ch = '\n'; break;
                case 'r':  out_ch = '\r'; break;
                case 't':  out_ch = '\t'; break;
                case 'u': {
                    uint32_t cp = 0U;
                    for (int k = 0; k < 4; k++) {
                        int nib = json_hex_nibble(*j->p);
                        if (nib < 0) {
                            return KIRA_OCI_ERR_SYNTAX;
                        }
                        cp = (cp << 4) | (uint32_t)nib;
                        j->p++;
                    }
                    if (cp == 0U) {
                        /* Embedded NUL cannot be stored safely in C strings */
                        return KIRA_OCI_ERR_SYNTAX;
                    }
                    /* Reject lone low UTF-16 surrogates (U+DC00..U+DFFF) */
                    if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                        return KIRA_OCI_ERR_SYNTAX;
                    }
                    /* High UTF-16 surrogate (U+D800..U+DBFF) must pair with low surrogate */
                    if (cp >= 0xD800U && cp <= 0xDBFFU) {
                        uint32_t low = 0U;
                        if (j->p[0] != '\\' || j->p[1] != 'u') {
                            return KIRA_OCI_ERR_SYNTAX;
                        }
                        j->p += 2;
                        for (int k = 0; k < 4; k++) {
                            int nib = json_hex_nibble(*j->p);
                            if (nib < 0) {
                                return KIRA_OCI_ERR_SYNTAX;
                            }
                            low = (low << 4) | (uint32_t)nib;
                            j->p++;
                        }
                        if (low < 0xDC00U || low > 0xDFFFU) {
                            return KIRA_OCI_ERR_SYNTAX;
                        }
                        cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                    }
                    if (cp < 0x80U) {
                        out_ch = (char)cp;
                    } else if (cp < 0x800U) {
                        if (dst != NULL) {
                            if (len >= cap || (cap - len) <= 2U) {
                                return KIRA_OCI_ERR_STR_TOO_LONG;
                            }
                            dst[len++] = (char)(0xC0U | (cp >> 6));
                            dst[len++] = (char)(0x80U | (cp & 0x3FU));
                        }
                        continue;
                    } else if (cp < 0x10000U) {
                        if (dst != NULL) {
                            if (len >= cap || (cap - len) <= 3U) {
                                return KIRA_OCI_ERR_STR_TOO_LONG;
                            }
                            dst[len++] = (char)(0xE0U | (cp >> 12));
                            dst[len++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
                            dst[len++] = (char)(0x80U | (cp & 0x3FU));
                        }
                        continue;
                    } else {
                        if (dst != NULL) {
                            if (len >= cap || (cap - len) <= 4U) {
                                return KIRA_OCI_ERR_STR_TOO_LONG;
                            }
                            dst[len++] = (char)(0xF0U | (cp >> 18));
                            dst[len++] = (char)(0x80U | ((cp >> 12) & 0x3FU));
                            dst[len++] = (char)(0x80U | ((cp >> 6) & 0x3FU));
                            dst[len++] = (char)(0x80U | (cp & 0x3FU));
                        }
                        continue;
                    }
                    break;
                }
                default:
                    return KIRA_OCI_ERR_SYNTAX;
            }
        }

        if (dst != NULL) {
            if (len >= cap || (cap - len) <= 1U) {
                return KIRA_OCI_ERR_STR_TOO_LONG;
            }
            dst[len++] = out_ch;
        }
    }

    if (*j->p != '"') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    j->p++;

    if (dst != NULL) {
        if (cap == 0U) {
            return KIRA_OCI_ERR_STR_TOO_LONG;
        }
        dst[len] = '\0';
    }
    return KIRA_OCI_OK;
}

/*
 * Parse a non-negative base-10 integer into uint64_t (strict RFC 8259 integer).
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL && out != NULL.
 *   ensures:    Rejects negative numbers, leading zeros, fractions/exponents, and uint64 overflow;
 *               writes *out on KIRA_OCI_OK.
 *   terminates: Always terminates in O(digits).
 *   effects:    Advances j->p; writes *out on KIRA_OCI_OK.
 */
static int json_parse_uint64(kira_oci_json_t *j, uint64_t *out) {
    uint64_t val = 0U;

    json_skip_ws(j);
    if (*j->p == '-') {
        return KIRA_OCI_ERR_BAD_SIZE;
    }
    if (*j->p < '0' || *j->p > '9') {
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (*j->p == '0') {
        j->p++;
        /* Leading zeros like 01 are forbidden in RFC 8259 */
        if (*j->p >= '0' && *j->p <= '9') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        /* Reject fractional/exponent notation for integer fields */
        if (*j->p == '.' || *j->p == 'e' || *j->p == 'E') {
            return KIRA_OCI_ERR_BAD_SIZE;
        }
        *out = 0ULL;
        return KIRA_OCI_OK;
    }

    while (*j->p >= '0' && *j->p <= '9') {
        uint64_t digit = (uint64_t)(*j->p - '0');
        if (val > (UINT64_MAX - digit) / 10ULL) {
            return KIRA_OCI_ERR_OVERFLOW;
        }
        val = val * 10ULL + digit;
        j->p++;
    }

    if (*j->p == '.' || *j->p == 'e' || *j->p == 'E') {
        return KIRA_OCI_ERR_BAD_SIZE;
    }

    *out = val;
    return KIRA_OCI_OK;
}

static int json_skip_value(kira_oci_json_t *j);

/*
 * Skip a valid RFC 8259 JSON number token, advancing j->p.
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL.
 *   ensures:    Returns KIRA_OCI_OK iff valid JSON number syntax; advances j->p past it.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p only.
 */
static int json_skip_number(kira_oci_json_t *j) {
    if (*j->p == '-') {
        j->p++;
    }
    if (*j->p == '0') {
        j->p++;
        if (*j->p >= '0' && *j->p <= '9') {
            return KIRA_OCI_ERR_SYNTAX;
        }
    } else if (*j->p >= '1' && *j->p <= '9') {
        while (*j->p >= '0' && *j->p <= '9') {
            j->p++;
        }
    } else {
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (*j->p == '.') {
        j->p++;
        if (*j->p < '0' || *j->p > '9') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        while (*j->p >= '0' && *j->p <= '9') {
            j->p++;
        }
    }

    if (*j->p == 'e' || *j->p == 'E') {
        j->p++;
        if (*j->p == '+' || *j->p == '-') {
            j->p++;
        }
        if (*j->p < '0' || *j->p > '9') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        while (*j->p >= '0' && *j->p <= '9') {
            j->p++;
        }
    }
    return KIRA_OCI_OK;
}

/*
 * Skip an arbitrary JSON object while enforcing KIRA_OCI_MAX_JSON_DEPTH.
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL && *j->p == '{'.
 *   ensures:    Returns KIRA_OCI_OK iff syntactically valid object within depth limit.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and temporarily adjusts j->depth.
 */
static int json_skip_object(kira_oci_json_t *j) {
    int rc;

    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++; /* consume '{' */
    json_skip_ws(j);
    if (*j->p == '}') {
        j->p++;
        j->depth--;
        return KIRA_OCI_OK;
    }

    for (;;) {
        rc = json_parse_string(j, NULL, 0U);
        if (rc != KIRA_OCI_OK) {
            return rc;
        }
        json_skip_ws(j);
        if (*j->p != ':') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        j->p++;

        rc = json_skip_value(j);
        if (rc != KIRA_OCI_OK) {
            return rc;
        }

        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            json_skip_ws(j);
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            j->depth--;
            return KIRA_OCI_OK;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }
}

/*
 * Skip an arbitrary JSON array while enforcing KIRA_OCI_MAX_JSON_DEPTH.
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL && *j->p == '['.
 *   ensures:    Returns KIRA_OCI_OK iff syntactically valid array within depth limit.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and temporarily adjusts j->depth.
 */
static int json_skip_array(kira_oci_json_t *j) {
    int rc;

    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++; /* consume '[' */
    json_skip_ws(j);
    if (*j->p == ']') {
        j->p++;
        j->depth--;
        return KIRA_OCI_OK;
    }

    for (;;) {
        rc = json_skip_value(j);
        if (rc != KIRA_OCI_OK) {
            return rc;
        }
        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == ']') {
            j->p++;
            j->depth--;
            return KIRA_OCI_OK;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }
}

/*
 * Skip any RFC 8259 JSON value (string, object, array, literal, or number).
 *
 * Contract:
 *   requires:   j != NULL && j->p != NULL.
 *   ensures:    Returns KIRA_OCI_OK iff a valid JSON value is consumed within depth limit.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and temporarily adjusts j->depth.
 */
static int json_skip_value(kira_oci_json_t *j) {
    json_skip_ws(j);
    switch (*j->p) {
        case '"':
            return json_parse_string(j, NULL, 0U);
        case '{':
            return json_skip_object(j);
        case '[':
            return json_skip_array(j);
        case 't':
            if (strncmp(j->p, "true", 4U) == 0) {
                j->p += 4U;
                return KIRA_OCI_OK;
            }
            return KIRA_OCI_ERR_SYNTAX;
        case 'f':
            if (strncmp(j->p, "false", 5U) == 0) {
                j->p += 5U;
                return KIRA_OCI_OK;
            }
            return KIRA_OCI_ERR_SYNTAX;
        case 'n':
            if (strncmp(j->p, "null", 4U) == 0) {
                j->p += 4U;
                return KIRA_OCI_OK;
            }
            return KIRA_OCI_ERR_SYNTAX;
        default:
            if (*j->p == '-' || (*j->p >= '0' && *j->p <= '9')) {
                return json_skip_number(j);
            }
            return KIRA_OCI_ERR_SYNTAX;
    }
}

/* ------------------------------------------------------------------------- */
/* OCI object parsers                                                        */
/* ------------------------------------------------------------------------- */

/*
 * Check whether str contains ASCII control characters (< 0x20 or 0x7F).
 *
 * Contract:
 *   requires:   str == NULL || str is NUL-terminated.
 *   ensures:    Returns 1 iff str != NULL and contains any control byte; else 0.
 *   terminates: Always terminates in O(strlen(str)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static int has_ctrl_chars(const char *str) {
    if (str == NULL) {
        return 0;
    }
    for (size_t i = 0U; str[i] != '\0'; i++) {
        unsigned char c = (unsigned char)str[i];
        if (c < 0x20U || c == 0x7FU) {
            return 1;
        }
    }
    return 0;
}

/*
 * Validate an OCI org.opencontainers.image.ref.name against path traversal.
 *
 * Contract:
 *   requires:   ref == NULL || ref is NUL-terminated.
 *   ensures:    Returns 1 iff ref != NULL, non-absolute, free of control chars,
 *               backslashes, ".." traversal sequences, and standalone "." path segments.
 *   terminates: Always terminates in O(strlen(ref)) time.
 *   effects:    Pure read-only inspection; no side effects.
 */
static int validate_ref_name(const char *ref) {
    if (ref == NULL || ref[0] == '/' || has_ctrl_chars(ref)) {
        return 0;
    }
    for (size_t i = 0U; ref[i] != '\0'; i++) {
        if (ref[i] == '\\' || (ref[i] == '.' && ref[i + 1U] == '.')) {
            return 0;
        }
        if (ref[i] == '.' &&
            (i == 0U || ref[i - 1U] == '/') &&
            (ref[i + 1U] == '\0' || ref[i + 1U] == '/')) {
            return 0;
        }
    }
    return 1;
}

/*
 * Contract:
 *   requires:   j != NULL && plat != NULL.
 *   ensures:    Parses OCI platform object requiring non-empty os and architecture
 *               without control chars, enforcing KIRA_OCI_MAX_JSON_DEPTH.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and writes *plat.
 */
static int parse_platform_obj(kira_oci_json_t *j, kira_oci_platform_t *plat) {
    int rc;
    int has_os = 0;
    int has_arch = 0;
    int has_os_version = 0;
    int has_variant = 0;
    char key[64];

    memset(plat, 0, sizeof(*plat));
    json_skip_ws(j);
    if (*j->p != '{') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++;

    json_skip_ws(j);
    if (*j->p == '}') {
        j->p++;
        j->depth--;
        return KIRA_OCI_ERR_MISSING_FIELD;
    }

    for (;;) {
        const char *key_start = j->p;
        rc = json_parse_string(j, key, sizeof(key));
        if (rc == KIRA_OCI_ERR_STR_TOO_LONG) {
            j->p = key_start;
            rc = json_parse_string(j, NULL, 0U);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            key[0] = '\0';
        } else if (rc != KIRA_OCI_OK) {
            return rc;
        }
        json_skip_ws(j);
        if (*j->p != ':') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        j->p++;

        if (strcmp(key, "os") == 0) {
            if (has_os) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, plat->os, sizeof(plat->os));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (has_ctrl_chars(plat->os)) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_os = 1;
        } else if (strcmp(key, "architecture") == 0) {
            if (has_arch) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, plat->architecture, sizeof(plat->architecture));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (has_ctrl_chars(plat->architecture)) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_arch = 1;
        } else if (strcmp(key, "os.version") == 0) {
            if (has_os_version) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, plat->os_version, sizeof(plat->os_version));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (has_ctrl_chars(plat->os_version)) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_os_version = 1;
        } else if (strcmp(key, "variant") == 0) {
            if (has_variant) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, plat->variant, sizeof(plat->variant));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (has_ctrl_chars(plat->variant)) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_variant = 1;
        } else {
            rc = json_skip_value(j);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
        }

        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            j->depth--;
            break;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (!has_os || !has_arch || plat->os[0] == '\0' || plat->architecture[0] == '\0') {
        return KIRA_OCI_ERR_MISSING_FIELD;
    }
    return KIRA_OCI_OK;
}

/*
 * Contract:
 *   requires:   j != NULL; ref_out == NULL || ref_out[0..ref_cap-1] writable.
 *   ensures:    Validates annotations object and extracts safe org.opencontainers.image.ref.name.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and writes ref_out if present.
 */
static int parse_annotations_for_ref(kira_oci_json_t *j, char *ref_out, size_t ref_cap) {
    int rc;
    int is_ref_key = 0;
    int has_ref = 0;
    char key[128];

    json_skip_ws(j);
    if (*j->p != '{') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++;

    json_skip_ws(j);
    if (*j->p == '}') {
        j->p++;
        j->depth--;
        return KIRA_OCI_OK;
    }

    for (;;) {
        const char *key_start = j->p;
        is_ref_key = 0;

        rc = json_parse_string(j, key, sizeof(key));
        if (rc == KIRA_OCI_ERR_STR_TOO_LONG) {
            /* Arbitrarily long unknown annotation key: rewind and validate/skip cleanly */
            j->p = key_start;
            rc = json_parse_string(j, NULL, 0U);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
        } else if (rc != KIRA_OCI_OK) {
            return rc;
        } else if (strcmp(key, "org.opencontainers.image.ref.name") == 0) {
            if (has_ref) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            is_ref_key = 1;
            has_ref = 1;
        }

        json_skip_ws(j);
        if (*j->p != ':') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        j->p++;

        if (ref_out != NULL && is_ref_key) {
            rc = json_parse_string(j, ref_out, ref_cap);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (!validate_ref_name(ref_out)) {
                if (ref_cap > 0U) {
                    ref_out[0] = '\0';
                }
                return KIRA_OCI_ERR_SYNTAX;
            }
        } else {
            rc = json_skip_value(j);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
        }

        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            j->depth--;
            return KIRA_OCI_OK;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }
}

/*
 * Contract:
 *   requires:   j != NULL && desc != NULL.
 *   ensures:    Parses OCI descriptor requiring mediaType, valid sha256/sha512 digest,
 *               and non-negative uint64 size, enforcing depth and control-char checks.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p and writes *desc.
 */
static int parse_descriptor_obj(kira_oci_json_t *j, kira_oci_descriptor_t *desc) {
    int rc;
    int has_mt = 0;
    int has_digest = 0;
    int has_size = 0;
    int has_annotations = 0;
    char key[64];

    memset(desc, 0, sizeof(*desc));
    json_skip_ws(j);
    if (*j->p != '{') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++;

    json_skip_ws(j);
    if (*j->p == '}') {
        j->p++;
        j->depth--;
        return KIRA_OCI_ERR_MISSING_FIELD;
    }

    for (;;) {
        const char *key_start = j->p;
        rc = json_parse_string(j, key, sizeof(key));
        if (rc == KIRA_OCI_ERR_STR_TOO_LONG) {
            j->p = key_start;
            rc = json_parse_string(j, NULL, 0U);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            key[0] = '\0';
        } else if (rc != KIRA_OCI_OK) {
            return rc;
        }
        json_skip_ws(j);
        if (*j->p != ':') {
            return KIRA_OCI_ERR_SYNTAX;
        }
        j->p++;

        if (strcmp(key, "mediaType") == 0) {
            if (has_mt) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, desc->media_type, sizeof(desc->media_type));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            if (has_ctrl_chars(desc->media_type)) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_mt = 1;
        } else if (strcmp(key, "digest") == 0) {
            if (has_digest) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(j, desc->digest, sizeof(desc->digest));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            has_digest = 1;
        } else if (strcmp(key, "size") == 0) {
            if (has_size) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_uint64(j, &desc->size);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            has_size = 1;
        } else if (strcmp(key, "platform") == 0) {
            if (desc->has_platform) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = parse_platform_obj(j, &desc->platform);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            desc->has_platform = 1U;
        } else if (strcmp(key, "annotations") == 0) {
            if (has_annotations) {
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = parse_annotations_for_ref(j, desc->ref_name, sizeof(desc->ref_name));
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
            has_annotations = 1;
        } else {
            rc = json_skip_value(j);
            if (rc != KIRA_OCI_OK) {
                return rc;
            }
        }

        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            j->depth--;
            break;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (!has_mt || !has_digest || !has_size || desc->media_type[0] == '\0') {
        return KIRA_OCI_ERR_MISSING_FIELD;
    }
    if (!kira_oci_validate_digest(desc->digest)) {
        return KIRA_OCI_ERR_BAD_DIGEST;
    }
    return KIRA_OCI_OK;
}

/*
 * Contract:
 *   requires:   j != NULL && arr != NULL && count_out != NULL.
 *   ensures:    Parses up to max_items validated OCI descriptors; returns TOO_MANY if exceeded.
 *   terminates: Always terminates in O(strlen(j->p)).
 *   effects:    Advances j->p, writes arr[0..*count_out-1] and *count_out.
 */
static int parse_descriptor_array(kira_oci_json_t *j,
                                  kira_oci_descriptor_t *arr,
                                  size_t max_items,
                                  size_t *count_out) {
    int rc;
    size_t count = 0U;

    json_skip_ws(j);
    if (*j->p != '[') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    if (++j->depth > KIRA_OCI_MAX_JSON_DEPTH) {
        return KIRA_OCI_ERR_DEPTH;
    }
    j->p++;

    json_skip_ws(j);
    if (*j->p == ']') {
        j->p++;
        j->depth--;
        *count_out = 0U;
        return KIRA_OCI_OK;
    }

    for (;;) {
        if (count >= max_items) {
            return KIRA_OCI_ERR_TOO_MANY;
        }
        rc = parse_descriptor_obj(j, &arr[count]);
        if (rc != KIRA_OCI_OK) {
            return rc;
        }
        count++;

        json_skip_ws(j);
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == ']') {
            j->p++;
            j->depth--;
            *count_out = count;
            return KIRA_OCI_OK;
        }
        return KIRA_OCI_ERR_SYNTAX;
    }
}

/* ------------------------------------------------------------------------- */
/* Public OCI Manifest & Index parsers                                       */
/* ------------------------------------------------------------------------- */

/*
 * Parse and validate an OCI v2 image manifest JSON document.
 *
 * Contract:
 *   requires:   json == NULL || NUL-terminated; out == NULL || *out writable.
 *   ensures:    Enforces schemaVersion==2, required config/layers descriptors, depth limit,
 *               unique layer digests, KIRA_OCI_MAX_LAYER_BYTES, and uint64 total-byte
 *               non-overflow; returns KIRA_OCI_OK or KIRA_OCI_ERR_*.
 *   terminates: Always terminates in O(strlen(json) + layer_count^2) time.
 *   effects:    Writes *out; no heap allocation or I/O.
 */
int kira_oci_parse_manifest(const char *json, kira_oci_manifest_t *out) {
    kira_oci_json_t j;
    int rc;
    int has_schema = 0;
    int has_media_type = 0;
    int has_artifact_type = 0;
    int has_config = 0;
    int has_layers = 0;
    uint64_t schema_val = 0ULL;
    char key[64];

    if (json == NULL || out == NULL) {
        return KIRA_OCI_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    j.p = json;
    j.depth = 0;

    json_skip_ws(&j);
    if (*j.p != '{') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    j.depth = 1;
    j.p++;

    json_skip_ws(&j);
    if (*j.p == '}') {
        return KIRA_OCI_ERR_MISSING_FIELD;
    }

    for (;;) {
        const char *key_start = j.p;
        rc = json_parse_string(&j, key, sizeof(key));
        if (rc == KIRA_OCI_ERR_STR_TOO_LONG) {
            j.p = key_start;
            rc = json_parse_string(&j, NULL, 0U);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            key[0] = '\0';
        } else if (rc != KIRA_OCI_OK) {
            memset(out, 0, sizeof(*out));
            return rc;
        }
        json_skip_ws(&j);
        if (*j.p != ':') {
            memset(out, 0, sizeof(*out));
            return KIRA_OCI_ERR_SYNTAX;
        }
        j.p++;

        if (strcmp(key, "schemaVersion") == 0) {
            if (has_schema) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_uint64(&j, &schema_val);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (schema_val != 2ULL) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SCHEMA;
            }
            out->schema_version = (int)schema_val;
            has_schema = 1;
        } else if (strcmp(key, "mediaType") == 0) {
            if (has_media_type) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(&j, out->media_type, sizeof(out->media_type));
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (has_ctrl_chars(out->media_type)) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_media_type = 1;
        } else if (strcmp(key, "artifactType") == 0) {
            if (has_artifact_type) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(&j, out->artifact_type, sizeof(out->artifact_type));
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (has_ctrl_chars(out->artifact_type)) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_artifact_type = 1;
        } else if (strcmp(key, "config") == 0) {
            if (has_config) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = parse_descriptor_obj(&j, &out->config);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            has_config = 1;
        } else if (strcmp(key, "layers") == 0) {
            if (has_layers) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = parse_descriptor_array(&j, out->layers, KIRA_OCI_MAX_LAYERS, &out->layer_count);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            has_layers = 1;
        } else {
            rc = json_skip_value(&j);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
        }

        json_skip_ws(&j);
        if (*j.p == ',') {
            j.p++;
            continue;
        }
        if (*j.p == '}') {
            j.p++;
            break;
        }
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_SYNTAX;
    }

    json_skip_ws(&j);
    if (*j.p != '\0') {
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (!has_schema || !has_config || !has_layers) {
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_MISSING_FIELD;
    }

    /* Validate unique layer digests, 4 GiB per-layer cap, and total byte overflow */
    uint64_t total = 0ULL;
    for (size_t i = 0U; i < out->layer_count; i++) {
        for (size_t k = 0U; k < i; k++) {
            if (strcmp(out->layers[i].digest, out->layers[k].digest) == 0) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_DUP_LAYER;
            }
        }
        if (out->layers[i].size > KIRA_OCI_MAX_LAYER_BYTES) {
            memset(out, 0, sizeof(*out));
            return KIRA_OCI_ERR_OVERFLOW;
        }
        if (total > UINT64_MAX - out->layers[i].size) {
            memset(out, 0, sizeof(*out));
            return KIRA_OCI_ERR_OVERFLOW;
        }
        total += out->layers[i].size;
    }
    out->total_layer_bytes = total;
    return KIRA_OCI_OK;
}

/*
 * Parse and validate an OCI v2 image index JSON document.
 *
 * Contract:
 *   requires:   json == NULL || NUL-terminated; out == NULL || *out writable.
 *   ensures:    Enforces schemaVersion==2, required manifests array, depth limit, and
 *               descriptor validity; returns KIRA_OCI_OK or KIRA_OCI_ERR_*.
 *   terminates: Always terminates in O(strlen(json)) time.
 *   effects:    Writes *out; no heap allocation or I/O.
 */
int kira_oci_parse_index(const char *json, kira_oci_index_t *out) {
    kira_oci_json_t j;
    int rc;
    int has_schema = 0;
    int has_media_type = 0;
    int has_artifact_type = 0;
    int has_manifests = 0;
    uint64_t schema_val = 0ULL;
    char key[64];

    if (json == NULL || out == NULL) {
        return KIRA_OCI_ERR_ARGS;
    }

    memset(out, 0, sizeof(*out));
    j.p = json;
    j.depth = 0;

    json_skip_ws(&j);
    if (*j.p != '{') {
        return KIRA_OCI_ERR_SYNTAX;
    }
    j.depth = 1;
    j.p++;

    json_skip_ws(&j);
    if (*j.p == '}') {
        return KIRA_OCI_ERR_MISSING_FIELD;
    }

    for (;;) {
        const char *key_start = j.p;
        rc = json_parse_string(&j, key, sizeof(key));
        if (rc == KIRA_OCI_ERR_STR_TOO_LONG) {
            j.p = key_start;
            rc = json_parse_string(&j, NULL, 0U);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            key[0] = '\0';
        } else if (rc != KIRA_OCI_OK) {
            memset(out, 0, sizeof(*out));
            return rc;
        }
        json_skip_ws(&j);
        if (*j.p != ':') {
            memset(out, 0, sizeof(*out));
            return KIRA_OCI_ERR_SYNTAX;
        }
        j.p++;

        if (strcmp(key, "schemaVersion") == 0) {
            if (has_schema) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_uint64(&j, &schema_val);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (schema_val != 2ULL) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SCHEMA;
            }
            out->schema_version = (int)schema_val;
            has_schema = 1;
        } else if (strcmp(key, "mediaType") == 0) {
            if (has_media_type) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(&j, out->media_type, sizeof(out->media_type));
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (has_ctrl_chars(out->media_type)) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_media_type = 1;
        } else if (strcmp(key, "artifactType") == 0) {
            if (has_artifact_type) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = json_parse_string(&j, out->artifact_type, sizeof(out->artifact_type));
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            if (has_ctrl_chars(out->artifact_type)) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            has_artifact_type = 1;
        } else if (strcmp(key, "manifests") == 0) {
            if (has_manifests) {
                memset(out, 0, sizeof(*out));
                return KIRA_OCI_ERR_SYNTAX;
            }
            rc = parse_descriptor_array(&j, out->manifests, KIRA_OCI_MAX_MANIFESTS,
                                        &out->manifest_count);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
            has_manifests = 1;
        } else {
            rc = json_skip_value(&j);
            if (rc != KIRA_OCI_OK) {
                memset(out, 0, sizeof(*out));
                return rc;
            }
        }

        json_skip_ws(&j);
        if (*j.p == ',') {
            j.p++;
            continue;
        }
        if (*j.p == '}') {
            j.p++;
            break;
        }
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_SYNTAX;
    }

    json_skip_ws(&j);
    if (*j.p != '\0') {
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_SYNTAX;
    }

    if (!has_schema || !has_manifests) {
        memset(out, 0, sizeof(*out));
        return KIRA_OCI_ERR_MISSING_FIELD;
    }
    return KIRA_OCI_OK;
}

/* ------------------------------------------------------------------------- */
/* Platform selection                                                        */
/* ------------------------------------------------------------------------- */

/*
 * Select the first manifest descriptor in index matching os, arch, and optional variant.
 *
 * Contract:
 *   requires:   index == NULL || *index readable; os/arch/variant NUL-terminated if non-NULL.
 *   ensures:    Returns pointer into index->manifests on match, or NULL on invalid
 *               arguments or no matching descriptor.
 *   terminates: Always terminates in O(manifest_count) time (<= KIRA_OCI_MAX_MANIFESTS).
 *   effects:    Pure read-only search; no memory mutations or I/O.
 */
const kira_oci_descriptor_t *kira_oci_select_platform_variant(const kira_oci_index_t *index,
                                                              const char *os,
                                                              const char *arch,
                                                              const char *variant) {
    if (index == NULL || os == NULL || arch == NULL || os[0] == '\0' || arch[0] == '\0') {
        return NULL;
    }

    size_t count = index->manifest_count;
    if (count > KIRA_OCI_MAX_MANIFESTS) {
        count = KIRA_OCI_MAX_MANIFESTS;
    }

    for (size_t i = 0U; i < count; i++) {
        const kira_oci_descriptor_t *desc = &index->manifests[i];
        if (!desc->has_platform) {
            continue;
        }
        if (memchr(desc->platform.os, '\0', sizeof(desc->platform.os)) == NULL ||
            memchr(desc->platform.architecture, '\0', sizeof(desc->platform.architecture)) == NULL ||
            memchr(desc->platform.variant, '\0', sizeof(desc->platform.variant)) == NULL) {
            continue;
        }
        if (strcmp(desc->platform.os, os) == 0 &&
            strcmp(desc->platform.architecture, arch) == 0) {
            if (variant == NULL || variant[0] == '\0' ||
                strcmp(desc->platform.variant, variant) == 0) {
                return desc;
            }
        }
    }
    return NULL;
}

/*
 * Select the first manifest descriptor in index matching os and arch (any variant).
 *
 * Contract:
 *   requires:   index == NULL || *index readable; os/arch NUL-terminated if non-NULL.
 *   ensures:    Equivalent to kira_oci_select_platform_variant(index, os, arch, NULL).
 *   terminates: Always terminates in O(manifest_count) time.
 *   effects:    Pure read-only search; no memory mutations or I/O.
 */
const kira_oci_descriptor_t *kira_oci_select_platform(const kira_oci_index_t *index,
                                                      const char *os,
                                                      const char *arch) {
    return kira_oci_select_platform_variant(index, os, arch, NULL);
}

/* ------------------------------------------------------------------------- */
/* Error descriptions                                                        */
/* ------------------------------------------------------------------------- */

/*
 * Map a KIRA_OCI_* status code to a static human-readable description.
 *
 * Contract:
 *   requires:   Any integer status code.
 *   ensures:    Returns a non-NULL static NUL-terminated string.
 *   terminates: Always terminates in O(1) time.
 *   effects:    Pure read-only lookup; no memory mutations or I/O.
 */
const char *kira_oci_strerror(int err) {
    switch (err) {
        case KIRA_OCI_OK:                return "ok";
        case KIRA_OCI_ERR_ARGS:          return "invalid arguments";
        case KIRA_OCI_ERR_SYNTAX:        return "malformed JSON syntax";
        case KIRA_OCI_ERR_SCHEMA:        return "unsupported OCI schemaVersion";
        case KIRA_OCI_ERR_MISSING_FIELD: return "missing required OCI field";
        case KIRA_OCI_ERR_BAD_DIGEST:    return "invalid OCI content digest";
        case KIRA_OCI_ERR_BAD_SIZE:      return "invalid descriptor size";
        case KIRA_OCI_ERR_OVERFLOW:      return "64-bit integer overflow";
        case KIRA_OCI_ERR_TOO_MANY:      return "descriptor array exceeds limit";
        case KIRA_OCI_ERR_STR_TOO_LONG:  return "string exceeds buffer capacity";
        case KIRA_OCI_ERR_DEPTH:         return "JSON nesting depth exceeded";
        case KIRA_OCI_ERR_DUP_LAYER:     return "duplicate layer digest in manifest";
        default:                         return "unknown OCI error";
    }
}
