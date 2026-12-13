#include "kira_dnd.h"

#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Internal ASCII & RFC 3986 Helpers (Locale-Independent, Pure C11)
 * -------------------------------------------------------------------------- */

static int hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return (int)(c - 'a' + 10);
    }
    if (c >= 'A' && c <= 'F') {
        return (int)(c - 'A' + 10);
    }
    return -1;
}

static unsigned char ascii_tolower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (unsigned char)(c - 'A' + 'a');
    }
    return c;
}

static bool ascii_isalpha(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static bool ascii_isdigit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

static bool is_scheme_char(unsigned char c) {
    return ascii_isalpha(c) || ascii_isdigit(c) || c == '+' || c == '-' || c == '.';
}

/* RFC 3986 unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~", plus '/' for POSIX paths. */
static bool is_unreserved_or_slash(unsigned char c) {
    return ascii_isalpha(c) || ascii_isdigit(c) ||
           c == '-' || c == '.' || c == '_' || c == '~' || c == '/';
}

static bool str_ieq_n(const char *a, size_t a_len, const char *b) {
    size_t i = 0;
    while (i < a_len && b[i] != '\0') {
        if (ascii_tolower((unsigned char)a[i]) != ascii_tolower((unsigned char)b[i])) {
            return false;
        }
        i++;
    }
    return i == a_len && b[i] == '\0';
}

static bool contains_raw_nul(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (buf[i] == '\0') {
            return true;
        }
    }
    return false;
}

static bool contains_pct_nul(const char *buf, size_t len) {
    for (size_t i = 0; i + 2 < len; i++) {
        if (buf[i] == '%' && buf[i + 1] == '0' && buf[i + 2] == '0') {
            return true;
        }
    }
    return false;
}

static bool contains_c0_control(const char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c > 0x00u && c < 0x20u) {
            return true;
        }
    }
    return false;
}

static bool path_has_traversal_segment(const char *path, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (path[i] == '/' || path[i] == '\\')) {
            i++;
        }
        size_t seg_start = i;
        while (i < len && path[i] != '/' && path[i] != '\\') {
            i++;
        }
        size_t seg_len = i - seg_start;
        if (seg_len == 2u && path[seg_start] == '.' && path[seg_start + 1] == '.') {
            return true;
        }
    }
    return false;
}

static kira_dnd_err_t parse_scheme(const char *uri,
                                   size_t uri_len,
                                   char *scheme_out,
                                   size_t scheme_cap,
                                   size_t *colon_pos_out) {
    if (uri_len == 0 || !ascii_isalpha((unsigned char)uri[0])) {
        return KIRA_DND_ERR_INVALID_URI;
    }

    size_t colon = 0;
    while (colon < uri_len && uri[colon] != ':') {
        if (!is_scheme_char((unsigned char)uri[colon])) {
            return KIRA_DND_ERR_INVALID_URI;
        }
        colon++;
    }

    if (colon == 0 || colon >= uri_len || uri[colon] != ':') {
        return KIRA_DND_ERR_INVALID_URI;
    }
    if (colon + 1 > scheme_cap) {
        return KIRA_DND_ERR_OVERFLOW;
    }

    for (size_t i = 0; i < colon; i++) {
        scheme_out[i] = (char)ascii_tolower((unsigned char)uri[i]);
    }
    scheme_out[colon] = '\0';

    if (colon_pos_out != NULL) {
        *colon_pos_out = colon;
    }
    return KIRA_DND_OK;
}

static kira_dnd_err_t append_bytes(char *dst,
                                   size_t dst_cap,
                                   size_t *pos,
                                   const char *src,
                                   size_t src_len) {
    if (*pos + src_len >= dst_cap) {
        return KIRA_DND_ERR_OVERFLOW;
    }
    if (src_len > 0) {
        memcpy(dst + *pos, src, src_len);
        *pos += src_len;
    }
    return KIRA_DND_OK;
}

/* --------------------------------------------------------------------------
 * RFC 3986 Percent-Encoding / Decoding API
 * -------------------------------------------------------------------------- */

kira_dnd_err_t kira_dnd_percent_decode(const char *src,
                                       size_t src_len,
                                       char *dst,
                                       size_t dst_cap,
                                       size_t *out_len) {
    if (dst == NULL || dst_cap == 0 || (src == NULL && src_len > 0)) {
        return KIRA_DND_ERR_INVALID;
    }

    size_t written = 0;
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\0') {
            return KIRA_DND_ERR_NUL_INJECTION;
        }

        unsigned char out_byte;
        if (c == '%') {
            if (i + 2 >= src_len) {
                return KIRA_DND_ERR_BAD_ENCODING;
            }
            int hi = hex_val((unsigned char)src[i + 1]);
            int lo = hex_val((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0) {
                return KIRA_DND_ERR_BAD_ENCODING;
            }
            out_byte = (unsigned char)((hi << 4) | lo);
            if (out_byte == '\0') {
                return KIRA_DND_ERR_NUL_INJECTION;
            }
            i += 2;
        } else {
            out_byte = c;
        }

        if (written + 1 >= dst_cap) {
            return KIRA_DND_ERR_OVERFLOW;
        }
        dst[written++] = (char)out_byte;
    }

    dst[written] = '\0';
    if (out_len != NULL) {
        *out_len = written;
    }
    return KIRA_DND_OK;
}

kira_dnd_err_t kira_dnd_percent_encode_path(const char *path,
                                            size_t path_len,
                                            char *dst,
                                            size_t dst_cap,
                                            size_t *out_len) {
    static const char k_hex_upper[17] = "0123456789ABCDEF";

    if (dst == NULL || dst_cap == 0 || (path == NULL && path_len > 0)) {
        return KIRA_DND_ERR_INVALID;
    }

    size_t written = 0;
    for (size_t i = 0; i < path_len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c == '\0') {
            return KIRA_DND_ERR_NUL_INJECTION;
        }

        if (is_unreserved_or_slash(c)) {
            if (written + 1 >= dst_cap) {
                return KIRA_DND_ERR_OVERFLOW;
            }
            dst[written++] = (char)c;
        } else {
            if (written + 3 >= dst_cap) {
                return KIRA_DND_ERR_OVERFLOW;
            }
            dst[written++] = '%';
            dst[written++] = k_hex_upper[(c >> 4) & 0x0Fu];
            dst[written++] = k_hex_upper[c & 0x0Fu];
        }
    }

    dst[written] = '\0';
    if (out_len != NULL) {
        *out_len = written;
    }
    return KIRA_DND_OK;
}

/* --------------------------------------------------------------------------
 * Single file:// URI <-> Local POSIX Path Conversion
 * -------------------------------------------------------------------------- */

static kira_dnd_err_t parse_file_uri_parts(const char *uri,
                                           size_t uri_len,
                                           char *host_out,
                                           size_t host_cap,
                                           char *path_out,
                                           size_t path_cap,
                                           size_t *path_len_out,
                                           bool *is_local_out) {
    if (contains_raw_nul(uri, uri_len)) {
        return KIRA_DND_ERR_NUL_INJECTION;
    }
    if (contains_pct_nul(uri, uri_len)) {
        return KIRA_DND_ERR_NUL_INJECTION;
    }
    if (contains_c0_control(uri, uri_len)) {
        return KIRA_DND_ERR_INVALID_URI;
    }

    char scheme[KIRA_DND_SCHEME_MAX];
    size_t colon = 0;
    kira_dnd_err_t err = parse_scheme(uri, uri_len, scheme, sizeof(scheme), &colon);
    if (err != KIRA_DND_OK) {
        return err;
    }
    if (strcmp(scheme, "file") != 0) {
        return KIRA_DND_ERR_NOT_FILE;
    }

    /* Require "file://" authority prefix. */
    if (uri_len < colon + 3 || uri[colon + 1] != '/' || uri[colon + 2] != '/') {
        return KIRA_DND_ERR_INVALID_URI;
    }

    size_t auth_start = colon + 3;
    size_t path_start = auth_start;
    while (path_start < uri_len &&
           uri[path_start] != '/' &&
           uri[path_start] != '?' &&
           uri[path_start] != '#') {
        path_start++;
    }

    /* Must have an absolute path starting with '/'. */
    if (path_start >= uri_len || uri[path_start] != '/') {
        return KIRA_DND_ERR_INVALID_URI;
    }

    size_t host_len = path_start - auth_start;
    if (host_out != NULL) {
        if (host_len + 1 > host_cap) {
            return KIRA_DND_ERR_OVERFLOW;
        }
        if (host_len > 0) {
            memcpy(host_out, uri + auth_start, host_len);
        }
        host_out[host_len] = '\0';
    }

    bool is_local = (host_len == 0) ||
                    str_ieq_n(uri + auth_start, host_len, "localhost");
    if (is_local_out != NULL) {
        *is_local_out = is_local;
    }

    /* Path terminates at '?' (query) or '#' (fragment) per RFC 3986. */
    size_t path_end = path_start;
    while (path_end < uri_len && uri[path_end] != '?' && uri[path_end] != '#') {
        path_end++;
    }
    size_t raw_path_len = path_end - path_start;

    if (!is_local) {
        /* Still reject %00 injection even on remote file:// URIs. */
        if (contains_pct_nul(uri + path_start, raw_path_len)) {
            return KIRA_DND_ERR_NUL_INJECTION;
        }
        if (path_out != NULL && path_cap > 0) {
            path_out[0] = '\0';
        }
        if (path_len_out != NULL) {
            *path_len_out = 0;
        }
        return KIRA_DND_ERR_REMOTE_HOST;
    }

    size_t decoded_len = 0;
    err = kira_dnd_percent_decode(uri + path_start,
                                  raw_path_len,
                                  path_out,
                                  path_cap,
                                  &decoded_len);
    if (err != KIRA_DND_OK) {
        return err;
    }

    if (contains_c0_control(path_out, decoded_len)) {
        path_out[0] = '\0';
        if (path_len_out != NULL) {
            *path_len_out = 0;
        }
        return KIRA_DND_ERR_INVALID_URI;
    }

    if (path_has_traversal_segment(path_out, decoded_len)) {
        path_out[0] = '\0';
        if (path_len_out != NULL) {
            *path_len_out = 0;
        }
        return KIRA_DND_ERR_PATH_TRAVERSAL;
    }

    if (path_len_out != NULL) {
        *path_len_out = decoded_len;
    }
    return KIRA_DND_OK;
}

kira_dnd_err_t kira_dnd_file_uri_to_path(const char *uri,
                                         size_t uri_len,
                                         char *path_out,
                                         size_t path_cap,
                                         size_t *out_len) {
    if (uri == NULL || path_out == NULL || path_cap == 0) {
        return KIRA_DND_ERR_INVALID;
    }

    bool is_local = false;
    return parse_file_uri_parts(uri,
                                uri_len,
                                NULL,
                                0,
                                path_out,
                                path_cap,
                                out_len,
                                &is_local);
}

kira_dnd_err_t kira_dnd_path_to_file_uri(const char *path,
                                         char *uri_out,
                                         size_t uri_cap,
                                         size_t *out_len) {
    static const char k_prefix[] = "file://";
    const size_t prefix_len = sizeof(k_prefix) - 1;

    if (path == NULL || uri_out == NULL || uri_cap == 0) {
        return KIRA_DND_ERR_INVALID;
    }

    size_t path_len = strlen(path);
    if (path_len == 0 || path[0] != '/') {
        return KIRA_DND_ERR_INVALID_PATH;
    }

    if (uri_cap <= prefix_len) {
        return KIRA_DND_ERR_OVERFLOW;
    }

    memcpy(uri_out, k_prefix, prefix_len);
    size_t encoded_len = 0;
    kira_dnd_err_t err = kira_dnd_percent_encode_path(path,
                                                      path_len,
                                                      uri_out + prefix_len,
                                                      uri_cap - prefix_len,
                                                      &encoded_len);
    if (err != KIRA_DND_OK) {
        return err;
    }

    if (out_len != NULL) {
        *out_len = prefix_len + encoded_len;
    }
    return KIRA_DND_OK;
}

/* --------------------------------------------------------------------------
 * RFC 2483 text/uri-list Parsing & Formatting API
 * -------------------------------------------------------------------------- */

kira_dnd_err_t kira_dnd_parse_uri_list(const char *payload,
                                       size_t payload_len,
                                       kira_dnd_list_t *out,
                                       uint32_t flags) {
    if (out == NULL || (payload == NULL && payload_len > 0)) {
        return KIRA_DND_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));

    if (payload_len == 0) {
        return KIRA_DND_OK;
    }

    /* Reject raw embedded NUL bytes anywhere in payload. */
    if (contains_raw_nul(payload, payload_len)) {
        return KIRA_DND_ERR_NUL_INJECTION;
    }

    const bool local_only   = (flags & KIRA_DND_PARSE_LOCAL_ONLY) != 0u;
    const bool skip_invalid = (flags & KIRA_DND_PARSE_SKIP_INVALID) != 0u;
    const bool strict_crlf  = (flags & KIRA_DND_PARSE_STRICT_CRLF) != 0u;

    size_t pos = 0;
    while (pos < payload_len) {
        size_t line_start = pos;
        while (pos < payload_len && payload[pos] != '\n') {
            pos++;
        }

        size_t line_end = pos;
        bool had_lf = (pos < payload_len && payload[pos] == '\n');
        if (had_lf) {
            pos++; /* Advance past '\n'. */
        }

        bool had_cr = (line_end > line_start && payload[line_end - 1] == '\r');
        if (strict_crlf && had_lf && !had_cr) {
            return KIRA_DND_ERR_INVALID_URI;
        }
        if (had_cr) {
            line_end--;
        }

        const char *line = payload + line_start;
        size_t line_len = line_end - line_start;

        /* Skip empty lines. */
        if (line_len == 0) {
            continue;
        }

        /* Skip RFC 2483 '#' comment lines. */
        if (line[0] == '#') {
            out->comment_count++;
            continue;
        }

        /* Reject stray CR inside URI line. */
        bool has_stray_cr = false;
        for (size_t i = 0; i < line_len; i++) {
            if (line[i] == '\r') {
                has_stray_cr = true;
                break;
            }
        }
        if (has_stray_cr) {
            if (skip_invalid) {
                out->skipped_count++;
                continue;
            }
            return KIRA_DND_ERR_INVALID_URI;
        }

        if (line_len >= KIRA_DND_URI_MAX) {
            return KIRA_DND_ERR_OVERFLOW;
        }

        kira_dnd_entry_t entry;
        memset(&entry, 0, sizeof(entry));
        memcpy(entry.uri, line, line_len);
        entry.uri[line_len] = '\0';

        kira_dnd_err_t err = parse_scheme(line,
                                          line_len,
                                          entry.scheme,
                                          sizeof(entry.scheme),
                                          NULL);
        if (err != KIRA_DND_OK) {
            if (skip_invalid && err != KIRA_DND_ERR_OVERFLOW) {
                out->skipped_count++;
                continue;
            }
            return err;
        }

        if (strcmp(entry.scheme, "file") == 0) {
            entry.is_file_uri = true;
            bool is_local = false;
            err = parse_file_uri_parts(line,
                                       line_len,
                                       entry.host,
                                       sizeof(entry.host),
                                       entry.path,
                                       sizeof(entry.path),
                                       NULL,
                                       &is_local);

            if (err == KIRA_DND_ERR_NUL_INJECTION ||
                err == KIRA_DND_ERR_PATH_TRAVERSAL) {
                /* Unconditionally reject NUL injection and path traversal. */
                return err;
            } else if (err == KIRA_DND_ERR_REMOTE_HOST) {
                entry.is_local_file = false;
                entry.kind = KIRA_DND_SCHEME_FILE_REMOTE;
                if (local_only) {
                    out->skipped_count++;
                    continue;
                }
            } else if (err != KIRA_DND_OK) {
                if (skip_invalid && err != KIRA_DND_ERR_OVERFLOW) {
                    out->skipped_count++;
                    continue;
                }
                return err;
            } else {
                entry.is_local_file = true;
                entry.kind = KIRA_DND_SCHEME_FILE_LOCAL;
            }
        } else {
            /* Reject %00 NUL injection even in non-file URIs. */
            if (contains_pct_nul(line, line_len)) {
                return KIRA_DND_ERR_NUL_INJECTION;
            }
            if (local_only) {
                out->skipped_count++;
                continue;
            }
            entry.is_file_uri = false;
            entry.is_local_file = false;
            if (strcmp(entry.scheme, "http") == 0) {
                entry.kind = KIRA_DND_SCHEME_HTTP;
            } else if (strcmp(entry.scheme, "https") == 0) {
                entry.kind = KIRA_DND_SCHEME_HTTPS;
            } else {
                entry.kind = KIRA_DND_SCHEME_OTHER;
            }
        }

        if (out->count >= KIRA_DND_MAX_URIS) {
            return KIRA_DND_ERR_OVERFLOW;
        }

        out->entries[out->count++] = entry;
        if (entry.is_local_file) {
            out->local_file_count++;
        }
    }

    return KIRA_DND_OK;
}

kira_dnd_err_t kira_dnd_extract_local_paths(const char *payload,
                                            size_t payload_len,
                                            char (*paths_out)[KIRA_DND_PATH_MAX],
                                            size_t max_paths,
                                            size_t *out_count) {
    if (out_count == NULL || (paths_out == NULL && max_paths > 0)) {
        return KIRA_DND_ERR_INVALID;
    }

    *out_count = 0;

    kira_dnd_list_t *list = (kira_dnd_list_t *)calloc(1U, sizeof(*list));
    if (list == NULL) {
        return KIRA_DND_ERR_OVERFLOW;
    }
    kira_dnd_err_t err = kira_dnd_parse_uri_list(payload,
                                                 payload_len,
                                                 list,
                                                 KIRA_DND_PARSE_LOCAL_ONLY);
    if (err != KIRA_DND_OK) {
        free(list);
        return err;
    }

    if (list->count > max_paths) {
        free(list);
        return KIRA_DND_ERR_OVERFLOW;
    }

    for (size_t i = 0; i < list->count; i++) {
        memcpy(paths_out[i], list->entries[i].path, KIRA_DND_PATH_MAX);
    }

    *out_count = list->count;
    free(list);
    return KIRA_DND_OK;
}

kira_dnd_err_t kira_dnd_format_uri_list_ex(const char *const *paths,
                                           size_t path_count,
                                           const char *header_comment,
                                           char *out_buf,
                                           size_t out_cap,
                                           size_t *out_len,
                                           uint32_t flags) {
    if (out_buf == NULL || out_cap == 0 || (paths == NULL && path_count > 0)) {
        return KIRA_DND_ERR_INVALID;
    }

    const bool lf_only = (flags & KIRA_DND_FMT_LF_ONLY) != 0u;
    const char *eol = lf_only ? "\n" : "\r\n";
    const size_t eol_len = lf_only ? 1u : 2u;

    size_t pos = 0;

    if (header_comment != NULL) {
        size_t comment_len = strlen(header_comment);
        for (size_t i = 0; i < comment_len; i++) {
            if (header_comment[i] == '\r' || header_comment[i] == '\n') {
                return KIRA_DND_ERR_INVALID;
            }
        }
        kira_dnd_err_t err = append_bytes(out_buf, out_cap, &pos, "# ", 2u);
        if (err != KIRA_DND_OK) {
            return err;
        }
        err = append_bytes(out_buf, out_cap, &pos, header_comment, comment_len);
        if (err != KIRA_DND_OK) {
            return err;
        }
        err = append_bytes(out_buf, out_cap, &pos, eol, eol_len);
        if (err != KIRA_DND_OK) {
            return err;
        }
    }

    for (size_t i = 0; i < path_count; i++) {
        if (paths[i] == NULL) {
            return KIRA_DND_ERR_INVALID_PATH;
        }

        size_t uri_len = 0;
        kira_dnd_err_t err = kira_dnd_path_to_file_uri(paths[i],
                                                       out_buf + pos,
                                                       out_cap - pos,
                                                       &uri_len);
        if (err != KIRA_DND_OK) {
            return err;
        }
        pos += uri_len;

        err = append_bytes(out_buf, out_cap, &pos, eol, eol_len);
        if (err != KIRA_DND_OK) {
            return err;
        }
    }

    out_buf[pos] = '\0';
    if (out_len != NULL) {
        *out_len = pos;
    }
    return KIRA_DND_OK;
}

kira_dnd_err_t kira_dnd_format_uri_list(const char *const *paths,
                                        size_t path_count,
                                        char *out_buf,
                                        size_t out_cap,
                                        size_t *out_len,
                                        uint32_t flags) {
    return kira_dnd_format_uri_list_ex(paths,
                                       path_count,
                                       NULL,
                                       out_buf,
                                       out_cap,
                                       out_len,
                                       flags);
}

/* --------------------------------------------------------------------------
 * Utilities
 * -------------------------------------------------------------------------- */

bool kira_dnd_mime_is_uri_list(const char *mime_type) {
    if (mime_type == NULL) {
        return false;
    }

    /* Skip leading ASCII whitespace. */
    while (*mime_type == ' ' || *mime_type == '\t') {
        mime_type++;
    }

    /* Measure MIME essence up to ';' parameter separator or trailing whitespace. */
    size_t len = 0;
    while (mime_type[len] != '\0' && mime_type[len] != ';') {
        len++;
    }
    while (len > 0 && (mime_type[len - 1] == ' ' || mime_type[len - 1] == '\t')) {
        len--;
    }

    return str_ieq_n(mime_type, len, KIRA_DND_MIME_URI_LIST);
}

const char *kira_dnd_err_str(kira_dnd_err_t err) {
    switch (err) {
        case KIRA_DND_OK:                return "OK";
        case KIRA_DND_ERR_INVALID:       return "invalid argument";
        case KIRA_DND_ERR_BAD_ENCODING:  return "malformed percent-encoding";
        case KIRA_DND_ERR_NUL_INJECTION: return "NUL byte injection rejected";
        case KIRA_DND_ERR_NOT_FILE:      return "URI scheme is not file://";
        case KIRA_DND_ERR_REMOTE_HOST:   return "remote file:// host rejected";
        case KIRA_DND_ERR_INVALID_URI:   return "invalid URI syntax";
        case KIRA_DND_ERR_INVALID_PATH:  return "invalid or non-absolute path";
        case KIRA_DND_ERR_OVERFLOW:       return "buffer or capacity overflow";
        case KIRA_DND_ERR_PATH_TRAVERSAL: return "path traversal rejected";
        default:                          return "unknown error";
    }
}
