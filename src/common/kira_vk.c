/*
 * KiraOS v2.2.0 - Vulkan ICD Manifest Parser & GPU Preference Scorer
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_vk.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_VK_MAX_JSON_DEPTH 64
#define KIRA_VK_MAX_FILE_BYTES (256u * 1024u)

/* ============================================================================
 * Internal string & helper utilities
 * ============================================================================ */

static bool ci_contains(const char *haystack, const char *needle) {
    if (!haystack || !needle || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool has_json_suffix(const char *name) {
    if (!name) {
        return false;
    }
    size_t len = strlen(name);
    return len > 5 && strcmp(name + len - 5, ".json") == 0;
}

static bool str_has_control_chars(const char *s) {
    if (!s) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        if (*p < 0x20u || *p == 0x7Fu) {
            return true;
        }
    }
    return false;
}

static void safe_copy_str(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_size) {
        n = dst_size - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* ============================================================================
 * Version parsing & comparison
 * ============================================================================ */

uint32_t kira_vk_version_pack(uint32_t major, uint32_t minor, uint32_t patch) {
    return ((major & 0x7Fu) << 22) | ((minor & 0x3FFu) << 12) | (patch & 0xFFFu);
}

static bool parse_u32_component(const char **p, uint32_t *out, uint32_t max_val) {
    const char *s = *p;
    if (!s || !isdigit((unsigned char)*s)) {
        return false;
    }
    uint64_t val = 0;
    while (isdigit((unsigned char)*s)) {
        val = val * 10u + (uint64_t)(*s - '0');
        if (val > max_val) {
            return false;
        }
        s++;
    }
    *out = (uint32_t)val;
    *p = s;
    return true;
}

kira_vk_status_t kira_vk_parse_version(const char *str, kira_vk_version_t *out) {
    if (!str || !out || str[0] == '\0') {
        return KIRA_VK_ERR_INVALID_ARG;
    }

    const char *p = str;
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t patch = 0;

    if (!parse_u32_component(&p, &major, 127u) || *p != '.') {
        return KIRA_VK_ERR_VERSION;
    }
    p++;
    if (!parse_u32_component(&p, &minor, 1023u) || *p != '.') {
        return KIRA_VK_ERR_VERSION;
    }
    p++;
    if (!parse_u32_component(&p, &patch, 4095u) || *p != '\0') {
        return KIRA_VK_ERR_VERSION;
    }

    out->major = major;
    out->minor = minor;
    out->patch = patch;
    out->packed = kira_vk_version_pack(major, minor, patch);
    return KIRA_VK_OK;
}

int kira_vk_version_compare(kira_vk_version_t a, kira_vk_version_t b) {
    if (a.packed < b.packed) {
        return -1;
    }
    if (a.packed > b.packed) {
        return 1;
    }
    return 0;
}

/* ============================================================================
 * Vendor classification & metadata strings
 * ============================================================================ */

static kira_vk_vendor_t classify_single(const char *s) {
    if (!s || s[0] == '\0') {
        return KIRA_VK_VENDOR_UNKNOWN;
    }
    /* Check software rasterizers first */
    if (ci_contains(s, "lvp") || ci_contains(s, "lavapipe") ||
        ci_contains(s, "llvmpipe") || ci_contains(s, "swrast") ||
        ci_contains(s, "swiftshader")) {
        return KIRA_VK_VENDOR_MESA_LVPIPE;
    }
    /* NVIDIA proprietary / ICD */
    if (ci_contains(s, "nvidia") || ci_contains(s, "nv_icd")) {
        return KIRA_VK_VENDOR_NVIDIA;
    }
    /* AMD RADV / Radeon */
    if (ci_contains(s, "radeon") || ci_contains(s, "radv") ||
        ci_contains(s, "amdvlk") || ci_contains(s, "amd_icd")) {
        return KIRA_VK_VENDOR_AMD_RADV;
    }
    /* Intel ANV / HasVK */
    if (ci_contains(s, "intel") || ci_contains(s, "hasvk") ||
        ci_contains(s, "_anv")) {
        return KIRA_VK_VENDOR_INTEL_ANV;
    }
    return KIRA_VK_VENDOR_UNKNOWN;
}

kira_vk_vendor_t kira_vk_vendor_classify(const char *library_path,
                                         const char *manifest_path) {
    kira_vk_vendor_t v = classify_single(library_path);
    if (v != KIRA_VK_VENDOR_UNKNOWN) {
        return v;
    }
    return classify_single(manifest_path);
}

const char *kira_vk_vendor_name(kira_vk_vendor_t vendor) {
    switch (vendor) {
        case KIRA_VK_VENDOR_NVIDIA:      return "NVIDIA";
        case KIRA_VK_VENDOR_AMD_RADV:    return "AMD_RADV";
        case KIRA_VK_VENDOR_INTEL_ANV:   return "INTEL_ANV";
        case KIRA_VK_VENDOR_MESA_LVPIPE: return "MESA_LVPIPE";
        case KIRA_VK_VENDOR_UNKNOWN:
        default:                         return "UNKNOWN";
    }
}

kira_vk_gpu_class_t kira_vk_vendor_gpu_class(kira_vk_vendor_t vendor) {
    switch (vendor) {
        case KIRA_VK_VENDOR_NVIDIA:
        case KIRA_VK_VENDOR_AMD_RADV:
            return KIRA_VK_GPU_CLASS_DISCRETE;
        case KIRA_VK_VENDOR_INTEL_ANV:
            return KIRA_VK_GPU_CLASS_INTEGRATED;
        case KIRA_VK_VENDOR_MESA_LVPIPE:
            return KIRA_VK_GPU_CLASS_SOFTWARE;
        case KIRA_VK_VENDOR_UNKNOWN:
        default:
            return KIRA_VK_GPU_CLASS_UNKNOWN;
    }
}

const char *kira_vk_gpu_class_name(kira_vk_gpu_class_t gpu_class) {
    switch (gpu_class) {
        case KIRA_VK_GPU_CLASS_DISCRETE:   return "DISCRETE";
        case KIRA_VK_GPU_CLASS_INTEGRATED: return "INTEGRATED";
        case KIRA_VK_GPU_CLASS_SOFTWARE:   return "SOFTWARE";
        case KIRA_VK_GPU_CLASS_UNKNOWN:
        default:                           return "UNKNOWN";
    }
}

bool kira_vk_is_software_driver(kira_vk_vendor_t vendor) {
    return vendor == KIRA_VK_VENDOR_MESA_LVPIPE;
}

const char *kira_vk_status_str(kira_vk_status_t status) {
    switch (status) {
        case KIRA_VK_OK:              return "OK";
        case KIRA_VK_ERR_INVALID_ARG: return "INVALID_ARG";
        case KIRA_VK_ERR_IO:          return "IO_ERROR";
        case KIRA_VK_ERR_JSON_SYNTAX: return "JSON_SYNTAX_ERROR";
        case KIRA_VK_ERR_SCHEMA:      return "SCHEMA_ERROR";
        case KIRA_VK_ERR_VERSION:     return "INVALID_VERSION";
        case KIRA_VK_ERR_OOM:         return "OUT_OF_MEMORY";
        case KIRA_VK_ERR_OVERFLOW:    return "BUFFER_OVERFLOW";
        default:                      return "UNKNOWN_ERROR";
    }
}

/* ============================================================================
 * Strict RFC 8259 recursive-descent JSON parser
 * ============================================================================ */

typedef struct {
    const char *buf;
    size_t len;
    size_t pos;
    int depth;
} json_cursor_t;

static void json_skip_ws(json_cursor_t *c) {
    while (c->pos < c->len) {
        char ch = c->buf[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
            c->pos++;
        } else {
            break;
        }
    }
}

static bool json_peek(const json_cursor_t *c, char *out) {
    if (c->pos >= c->len) {
        return false;
    }
    *out = c->buf[c->pos];
    return true;
}

static int hex_val(char ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

static bool append_utf8(char *out, size_t out_cap, size_t *out_len, uint32_t cp) {
    if (!out) {
        return true;
    }
    if (cp <= 0x7Fu) {
        if (*out_len + 1 >= out_cap) return false;
        out[(*out_len)++] = (char)cp;
    } else if (cp <= 0x7FFu) {
        if (*out_len + 2 >= out_cap) return false;
        out[(*out_len)++] = (char)(0xC0u | (cp >> 6));
        out[(*out_len)++] = (char)(0x80u | (cp & 0x3Fu));
    } else {
        if (*out_len + 3 >= out_cap) return false;
        out[(*out_len)++] = (char)(0xE0u | (cp >> 12));
        out[(*out_len)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[(*out_len)++] = (char)(0x80u | (cp & 0x3Fu));
    }
    return true;
}

/* Parse a JSON string; if out == NULL, validates without storing. */
static kira_vk_status_t json_parse_string(json_cursor_t *c,
                                          char *out,
                                          size_t out_cap) {
    json_skip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != '"') {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    c->pos++;

    size_t w = 0;
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->buf[c->pos++];
        if (ch == '"') {
            if (out && out_cap > 0) {
                out[w] = '\0';
            }
            return KIRA_VK_OK;
        }
        if (ch < 0x20u) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        if (ch == '\\') {
            if (c->pos >= c->len) {
                return KIRA_VK_ERR_JSON_SYNTAX;
            }
            char esc = c->buf[c->pos++];
            char decoded = 0;
            switch (esc) {
                case '"':  decoded = '"';  break;
                case '\\': decoded = '\\'; break;
                case '/':  decoded = '/';  break;
                case 'b':  decoded = '\b'; break;
                case 'f':  decoded = '\f'; break;
                case 'n':  decoded = '\n'; break;
                case 'r':  decoded = '\r'; break;
                case 't':  decoded = '\t'; break;
                case 'u': {
                    if (c->pos + 4 > c->len) {
                        return KIRA_VK_ERR_JSON_SYNTAX;
                    }
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; i++) {
                        int hv = hex_val(c->buf[c->pos++]);
                        if (hv < 0) {
                            return KIRA_VK_ERR_JSON_SYNTAX;
                        }
                        cp = (cp << 4) | (uint32_t)hv;
                    }
                    if (out && cp == 0u) {
                        return KIRA_VK_ERR_JSON_SYNTAX;
                    }
                    if (!append_utf8(out, out_cap, &w, cp)) {
                        return KIRA_VK_ERR_OVERFLOW;
                    }
                    continue;
                }
                default:
                    return KIRA_VK_ERR_JSON_SYNTAX;
            }
            if (out) {
                if (w + 1 >= out_cap) {
                    return KIRA_VK_ERR_OVERFLOW;
                }
                out[w++] = decoded;
            }
        } else {
            if (out) {
                if (w + 1 >= out_cap) {
                    return KIRA_VK_ERR_OVERFLOW;
                }
                out[w++] = (char)ch;
            }
        }
    }
    return KIRA_VK_ERR_JSON_SYNTAX;
}

static kira_vk_status_t json_parse_bool(json_cursor_t *c, bool *out) {
    json_skip_ws(c);
    if (c->pos + 4 <= c->len && memcmp(c->buf + c->pos, "true", 4) == 0) {
        c->pos += 4;
        if (out) *out = true;
        return KIRA_VK_OK;
    }
    if (c->pos + 5 <= c->len && memcmp(c->buf + c->pos, "false", 5) == 0) {
        c->pos += 5;
        if (out) *out = false;
        return KIRA_VK_OK;
    }
    return KIRA_VK_ERR_JSON_SYNTAX;
}

static kira_vk_status_t json_skip_number(json_cursor_t *c) {
    json_skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == '-') {
        c->pos++;
    }
    if (c->pos >= c->len) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (c->buf[c->pos] == '0') {
        c->pos++;
        if (c->pos < c->len && isdigit((unsigned char)c->buf[c->pos])) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
    } else if (c->buf[c->pos] >= '1' && c->buf[c->pos] <= '9') {
        while (c->pos < c->len && isdigit((unsigned char)c->buf[c->pos])) {
            c->pos++;
        }
    } else {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (c->pos < c->len && c->buf[c->pos] == '.') {
        c->pos++;
        if (c->pos >= c->len || !isdigit((unsigned char)c->buf[c->pos])) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        while (c->pos < c->len && isdigit((unsigned char)c->buf[c->pos])) {
            c->pos++;
        }
    }
    if (c->pos < c->len && (c->buf[c->pos] == 'e' || c->buf[c->pos] == 'E')) {
        c->pos++;
        if (c->pos < c->len && (c->buf[c->pos] == '+' || c->buf[c->pos] == '-')) {
            c->pos++;
        }
        if (c->pos >= c->len || !isdigit((unsigned char)c->buf[c->pos])) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        while (c->pos < c->len && isdigit((unsigned char)c->buf[c->pos])) {
            c->pos++;
        }
    }
    return KIRA_VK_OK;
}

static kira_vk_status_t json_skip_value(json_cursor_t *c);

static kira_vk_status_t json_skip_array(json_cursor_t *c) {
    if (c->depth >= KIRA_VK_MAX_JSON_DEPTH) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    c->depth++;
    c->pos++; /* consume '[' */
    json_skip_ws(c);

    char ch = 0;
    if (!json_peek(c, &ch)) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == ']') {
        c->pos++;
        c->depth--;
        return KIRA_VK_OK;
    }
    for (;;) {
        kira_vk_status_t st = json_skip_value(c);
        if (st != KIRA_VK_OK) {
            return st;
        }
        json_skip_ws(c);
        if (!json_peek(c, &ch)) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        if (ch == ',') {
            c->pos++;
            continue;
        }
        if (ch == ']') {
            c->pos++;
            c->depth--;
            return KIRA_VK_OK;
        }
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
}

static kira_vk_status_t json_skip_object(json_cursor_t *c) {
    if (c->depth >= KIRA_VK_MAX_JSON_DEPTH) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    c->depth++;
    c->pos++; /* consume '{' */
    json_skip_ws(c);

    char ch = 0;
    if (!json_peek(c, &ch)) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == '}') {
        c->pos++;
        c->depth--;
        return KIRA_VK_OK;
    }
    for (;;) {
        kira_vk_status_t st = json_parse_string(c, NULL, 0);
        if (st != KIRA_VK_OK) {
            return st;
        }
        json_skip_ws(c);
        if (!json_peek(c, &ch) || ch != ':') {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        c->pos++;
        st = json_skip_value(c);
        if (st != KIRA_VK_OK) {
            return st;
        }
        json_skip_ws(c);
        if (!json_peek(c, &ch)) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        if (ch == ',') {
            c->pos++;
            continue;
        }
        if (ch == '}') {
            c->pos++;
            c->depth--;
            return KIRA_VK_OK;
        }
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
}

static kira_vk_status_t json_skip_value(json_cursor_t *c) {
    json_skip_ws(c);
    char ch = 0;
    if (!json_peek(c, &ch)) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == '"') {
        return json_parse_string(c, NULL, 0);
    }
    if (ch == '{') {
        return json_skip_object(c);
    }
    if (ch == '[') {
        return json_skip_array(c);
    }
    if (ch == 't' || ch == 'f') {
        return json_parse_bool(c, NULL);
    }
    if (ch == 'n') {
        if (c->pos + 4 <= c->len && memcmp(c->buf + c->pos, "null", 4) == 0) {
            c->pos += 4;
            return KIRA_VK_OK;
        }
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == '-' || isdigit((unsigned char)ch)) {
        return json_skip_number(c);
    }
    return KIRA_VK_ERR_JSON_SYNTAX;
}

/* ============================================================================
 * Khronos Vulkan ICD JSON manifest parser
 * ============================================================================ */

static kira_vk_status_t parse_icd_object(json_cursor_t *c,
                                         kira_vk_icd_t *icd,
                                         bool *has_library_path,
                                         bool *has_api_version) {
    if (c->depth >= KIRA_VK_MAX_JSON_DEPTH) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    json_skip_ws(c);
    char ch = 0;
    if (!json_peek(c, &ch) || ch != '{') {
        return KIRA_VK_ERR_SCHEMA;
    }
    c->depth++;
    c->pos++;
    json_skip_ws(c);

    if (!json_peek(c, &ch)) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == '}') {
        c->pos++;
        c->depth--;
        return KIRA_VK_OK;
    }

    for (;;) {
        char key[128];
        kira_vk_status_t st = json_parse_string(c, key, sizeof(key));
        if (st != KIRA_VK_OK) {
            return st;
        }
        json_skip_ws(c);
        if (!json_peek(c, &ch) || ch != ':') {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        c->pos++;
        json_skip_ws(c);

        if (strcmp(key, "library_path") == 0) {
            if (!json_peek(c, &ch) || ch != '"') {
                return KIRA_VK_ERR_SCHEMA;
            }
            st = json_parse_string(c, icd->library_path, sizeof(icd->library_path));
            if (st != KIRA_VK_OK) {
                return st;
            }
            *has_library_path = true;
        } else if (strcmp(key, "api_version") == 0) {
            if (!json_peek(c, &ch) || ch != '"') {
                return KIRA_VK_ERR_SCHEMA;
            }
            st = json_parse_string(c, icd->api_version_str, sizeof(icd->api_version_str));
            if (st != KIRA_VK_OK) {
                return st;
            }
            *has_api_version = true;
        } else if (strcmp(key, "is_portability_driver") == 0) {
            if (!json_peek(c, &ch) || (ch != 't' && ch != 'f')) {
                return KIRA_VK_ERR_SCHEMA;
            }
            st = json_parse_bool(c, &icd->is_portability_driver);
            if (st != KIRA_VK_OK) {
                return st;
            }
        } else if (strcmp(key, "library_arch") == 0) {
            if (!json_peek(c, &ch) || ch != '"') {
                return KIRA_VK_ERR_SCHEMA;
            }
            st = json_parse_string(c, icd->library_arch, sizeof(icd->library_arch));
            if (st != KIRA_VK_OK) {
                return st;
            }
        } else {
            st = json_skip_value(c);
            if (st != KIRA_VK_OK) {
                return st;
            }
        }

        json_skip_ws(c);
        if (!json_peek(c, &ch)) {
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
        if (ch == ',') {
            c->pos++;
            continue;
        }
        if (ch == '}') {
            c->pos++;
            c->depth--;
            return KIRA_VK_OK;
        }
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
}

kira_vk_status_t kira_vk_parse_manifest(const char *json_buf,
                                        size_t json_len,
                                        const char *manifest_path,
                                        kira_vk_icd_t *out_icd) {
    if (!json_buf || json_len == 0 || !out_icd) {
        return KIRA_VK_ERR_INVALID_ARG;
    }
    if (manifest_path && str_has_control_chars(manifest_path)) {
        return KIRA_VK_ERR_INVALID_ARG;
    }

    kira_vk_icd_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    safe_copy_str(tmp.manifest_path, sizeof(tmp.manifest_path),
                  manifest_path ? manifest_path : "");

    json_cursor_t c = {
        .buf = json_buf,
        .len = json_len,
        .pos = 0,
        .depth = 0
    };

    json_skip_ws(&c);
    char ch = 0;
    if (!json_peek(&c, &ch) || ch != '{') {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    c.pos++;
    json_skip_ws(&c);

    bool has_file_format = false;
    bool has_icd_obj = false;
    bool has_library_path = false;
    bool has_api_version = false;

    if (!json_peek(&c, &ch)) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }
    if (ch == '}') {
        c.pos++;
    } else {
        for (;;) {
            char key[128];
            kira_vk_status_t st = json_parse_string(&c, key, sizeof(key));
            if (st != KIRA_VK_OK) {
                return st;
            }
            json_skip_ws(&c);
            if (!json_peek(&c, &ch) || ch != ':') {
                return KIRA_VK_ERR_JSON_SYNTAX;
            }
            c.pos++;
            json_skip_ws(&c);

            if (strcmp(key, "file_format_version") == 0) {
                if (!json_peek(&c, &ch) || ch != '"') {
                    return KIRA_VK_ERR_SCHEMA;
                }
                st = json_parse_string(&c, tmp.file_format_version_str,
                                       sizeof(tmp.file_format_version_str));
                if (st != KIRA_VK_OK) {
                    return st;
                }
                has_file_format = true;
            } else if (strcmp(key, "ICD") == 0) {
                st = parse_icd_object(&c, &tmp, &has_library_path, &has_api_version);
                if (st != KIRA_VK_OK) {
                    return st;
                }
                has_icd_obj = true;
            } else {
                st = json_skip_value(&c);
                if (st != KIRA_VK_OK) {
                    return st;
                }
            }

            json_skip_ws(&c);
            if (!json_peek(&c, &ch)) {
                return KIRA_VK_ERR_JSON_SYNTAX;
            }
            if (ch == ',') {
                c.pos++;
                continue;
            }
            if (ch == '}') {
                c.pos++;
                break;
            }
            return KIRA_VK_ERR_JSON_SYNTAX;
        }
    }

    /* Reject trailing non-whitespace tokens */
    json_skip_ws(&c);
    if (c.pos != c.len) {
        return KIRA_VK_ERR_JSON_SYNTAX;
    }

    /* Validate required Khronos ICD fields & reject control characters */
    if (!has_file_format || !has_icd_obj || !has_library_path || !has_api_version ||
        tmp.library_path[0] == '\0' ||
        str_has_control_chars(tmp.library_path) ||
        str_has_control_chars(tmp.library_arch)) {
        return KIRA_VK_ERR_SCHEMA;
    }

    kira_vk_status_t st = kira_vk_parse_version(tmp.file_format_version_str,
                                                &tmp.file_format_version);
    if (st != KIRA_VK_OK) {
        return st;
    }

    st = kira_vk_parse_version(tmp.api_version_str, &tmp.api_version);
    if (st != KIRA_VK_OK) {
        return st;
    }

    tmp.vendor = kira_vk_vendor_classify(tmp.library_path, tmp.manifest_path);
    tmp.gpu_class = kira_vk_vendor_gpu_class(tmp.vendor);
    tmp.library_exists = false;
    if (tmp.library_path[0] == '/') {
        int lfd = open(tmp.library_path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (lfd >= 0) {
            struct stat lst;
            if (fstat(lfd, &lst) == 0 && S_ISREG(lst.st_mode)) {
                tmp.library_exists = true;
            }
            close(lfd);
        }
    }
    tmp.score = kira_vk_score_icd(&tmp);

    *out_icd = tmp;
    return KIRA_VK_OK;
}

static kira_vk_status_t parse_icd_fd(int fd,
                                     const char *manifest_path,
                                     kira_vk_icd_t *out_icd) {
    struct stat st_buf;
    if (fstat(fd, &st_buf) != 0 || !S_ISREG(st_buf.st_mode)) {
        close(fd);
        return KIRA_VK_ERR_IO;
    }

    if (st_buf.st_size <= 0 || (uint64_t)st_buf.st_size > KIRA_VK_MAX_FILE_BYTES) {
        close(fd);
        return st_buf.st_size == 0 ? KIRA_VK_ERR_JSON_SYNTAX : KIRA_VK_ERR_OVERFLOW;
    }

    size_t sz = (size_t)st_buf.st_size;
    char *buf = (char *)malloc(sz + 1u);
    if (!buf) {
        close(fd);
        return KIRA_VK_ERR_OOM;
    }

    size_t total_read = 0u;
    while (total_read < sz) {
        ssize_t r = read(fd, buf + total_read, sz - total_read);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return KIRA_VK_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        total_read += (size_t)r;
    }

    /* Probe for unexpected concurrent growth beyond stat size / cap */
    char extra = 0;
    ssize_t probe = 0;
    do {
        probe = read(fd, &extra, 1u);
    } while (probe < 0 && errno == EINTR);
    close(fd);

    if (total_read != sz || probe > 0) {
        free(buf);
        return (probe > 0) ? KIRA_VK_ERR_OVERFLOW : KIRA_VK_ERR_IO;
    }
    buf[sz] = '\0';

    kira_vk_status_t st = kira_vk_parse_manifest(buf, sz, manifest_path, out_icd);
    free(buf);
    return st;
}

kira_vk_status_t kira_vk_parse_file(const char *file_path,
                                    kira_vk_icd_t *out_icd) {
    if (!file_path || file_path[0] == '\0' || !out_icd ||
        str_has_control_chars(file_path)) {
        return KIRA_VK_ERR_INVALID_ARG;
    }

    int fd = open(file_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return KIRA_VK_ERR_IO;
    }

    return parse_icd_fd(fd, file_path, out_icd);
}

/* ============================================================================
 * GPU preference scoring, ranking & selection
 * ============================================================================ */

int32_t kira_vk_score_icd(const kira_vk_icd_t *icd) {
    if (!icd) {
        return 0;
    }

    int32_t score = 0;
    switch (icd->vendor) {
        case KIRA_VK_VENDOR_NVIDIA:
        case KIRA_VK_VENDOR_AMD_RADV:
            score += 100000;
            break;
        case KIRA_VK_VENDOR_INTEL_ANV:
            score += 60000;
            /* Prefer modern Intel ANV over legacy Haswell/Broadwell HasVK */
            if (ci_contains(icd->library_path, "hasvk") ||
                ci_contains(icd->manifest_path, "hasvk")) {
                score -= 2000;
            }
            break;
        case KIRA_VK_VENDOR_UNKNOWN:
            score += 30000;
            break;
        case KIRA_VK_VENDOR_MESA_LVPIPE:
            score += 5000;
            break;
    }

    uint32_t clamped_major = icd->api_version.major > 127u ? 127u : icd->api_version.major;
    uint32_t clamped_minor = icd->api_version.minor > 1023u ? 1023u : icd->api_version.minor;
    uint32_t clamped_patch = icd->api_version.patch > 999u ? 999u : icd->api_version.patch;
    score += (int32_t)(clamped_major * 10000u +
                       clamped_minor * 1000u +
                       clamped_patch);

    if (icd->is_portability_driver) {
        score -= 10000;
    }

    if (icd->library_exists) {
        score += 50;
    }

    return score;
}

static int compare_icd_desc(const void *lhs, const void *rhs) {
    const kira_vk_icd_t *a = (const kira_vk_icd_t *)lhs;
    const kira_vk_icd_t *b = (const kira_vk_icd_t *)rhs;

    if (a->score != b->score) {
        return (a->score > b->score) ? -1 : 1;
    }
    int vcmp = kira_vk_version_compare(a->api_version, b->api_version);
    if (vcmp != 0) {
        return -vcmp;
    }
    if (a->library_exists != b->library_exists) {
        return a->library_exists ? -1 : 1;
    }
    return strcmp(a->manifest_path, b->manifest_path);
}

void kira_vk_rank_list(kira_vk_icd_list_t *list) {
    if (!list || !list->items || list->count == 0) {
        return;
    }
    for (size_t i = 0; i < list->count; i++) {
        list->items[i].score = kira_vk_score_icd(&list->items[i]);
    }
    if (list->count > 1) {
        qsort(list->items, list->count, sizeof(kira_vk_icd_t), compare_icd_desc);
    }
}

const kira_vk_icd_t *kira_vk_select_best(const kira_vk_icd_list_t *list,
                                         bool allow_software) {
    if (!list || !list->items || list->count == 0) {
        return NULL;
    }

    const kira_vk_icd_t *best = NULL;
    for (size_t i = 0; i < list->count; i++) {
        const kira_vk_icd_t *cand = &list->items[i];
        if (!allow_software && kira_vk_is_software_driver(cand->vendor)) {
            continue;
        }
        if (!best || compare_icd_desc(cand, best) < 0) {
            best = cand;
        }
    }
    return best;
}

/* ============================================================================
 * List lifecycle & directory scanner
 * ============================================================================ */

void kira_vk_list_init(kira_vk_icd_list_t *list) {
    if (!list) {
        return;
    }
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
    list->rejected_count = 0;
}

void kira_vk_list_free(kira_vk_icd_list_t *list) {
    if (!list) {
        return;
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
    list->rejected_count = 0;
}

static kira_vk_status_t list_push(kira_vk_icd_list_t *list,
                                  const kira_vk_icd_t *icd) {
    if (list->count == list->capacity) {
        if (list->capacity > (SIZE_MAX / 2u) / sizeof(kira_vk_icd_t)) {
            return KIRA_VK_ERR_OVERFLOW;
        }
        size_t new_cap = list->capacity == 0 ? 8 : list->capacity * 2;
        kira_vk_icd_t *new_items = (kira_vk_icd_t *)realloc(
            list->items, new_cap * sizeof(kira_vk_icd_t));
        if (!new_items) {
            return KIRA_VK_ERR_OOM;
        }
        list->items = new_items;
        list->capacity = new_cap;
    }
    list->items[list->count++] = *icd;
    return KIRA_VK_OK;
}

kira_vk_status_t kira_vk_scan_dir(const char *dir_path,
                                  kira_vk_icd_list_t *out_list) {
    if (!out_list) {
        return KIRA_VK_ERR_INVALID_ARG;
    }
    if (dir_path && str_has_control_chars(dir_path)) {
        return KIRA_VK_ERR_INVALID_ARG;
    }

    const char *target = (dir_path && dir_path[0] != '\0')
                             ? dir_path
                             : KIRA_VK_DEFAULT_ICD_DIR;

    int dfd = open(target, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        return KIRA_VK_ERR_IO;
    }

    DIR *dir = fdopendir(dfd);
    if (!dir) {
        close(dfd);
        return KIRA_VK_ERR_IO;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (!has_json_suffix(ent->d_name)) {
            continue;
        }
        if (str_has_control_chars(ent->d_name)) {
            out_list->rejected_count++;
            continue;
        }

        char full_path[KIRA_VK_PATH_MAX];
        int n = snprintf(full_path, sizeof(full_path), "%s/%s",
                         target, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(full_path)) {
            out_list->rejected_count++;
            continue;
        }

        int fd = openat(dfd, ent->d_name,
                        O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) {
            if (errno == ELOOP) {
                out_list->rejected_count++;
            }
            continue;
        }

        struct stat st_buf;
        if (fstat(fd, &st_buf) != 0) {
            close(fd);
            out_list->rejected_count++;
            continue;
        }
        if (!S_ISREG(st_buf.st_mode)) {
            bool is_dir = S_ISDIR(st_buf.st_mode);
            close(fd);
            if (!is_dir) {
                out_list->rejected_count++;
            }
            continue;
        }

        kira_vk_icd_t icd;
        kira_vk_status_t st = parse_icd_fd(fd, full_path, &icd);
        if (st == KIRA_VK_OK) {
            st = list_push(out_list, &icd);
            if (st != KIRA_VK_OK) {
                closedir(dir);
                return st;
            }
        } else {
            out_list->rejected_count++;
        }
    }

    closedir(dir);
    kira_vk_rank_list(out_list);
    return KIRA_VK_OK;
}
