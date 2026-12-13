#define _POSIX_C_SOURCE 200809L

#include "kira_fstab.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int copy_str(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst == NULL || dst_cap == 0 || src == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    if (src_len >= dst_cap) {
        return KIRA_FSTAB_ERR_OVERFLOW;
    }
    if (src_len > 0) {
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return KIRA_FSTAB_OK;
}

static void set_table_error(kira_fstab_table_t *table,
                            uint32_t line_no,
                            const char *msg) {
    if (table == NULL) {
        return;
    }
    table->error_line = line_no;
    if (msg != NULL) {
        snprintf(table->error_msg, sizeof(table->error_msg), "%s", msg);
    } else {
        table->error_msg[0] = '\0';
    }
}

static bool is_octal_digit(char c) {
    return (c >= '0' && c <= '7');
}

/* Unescapes fstab(5) octal escape sequences such as \040 (space) and \134
 * (backslash), while rejecting all ASCII control characters (< 0x20 or 0x7F),
 * including injected escapes like \012 (newline). */
static int unescape_fstab_field(const char *src,
                                size_t src_len,
                                char *dst,
                                size_t dst_cap) {
    size_t i = 0;
    size_t out = 0;

    if (src == NULL || dst == NULL || dst_cap == 0) {
        return KIRA_FSTAB_ERR_INVALID;
    }

    while (i < src_len) {
        unsigned char uch = (unsigned char)src[i];
        if (uch == '\\' && (i + 3) < src_len &&
            is_octal_digit(src[i + 1]) &&
            is_octal_digit(src[i + 2]) &&
            is_octal_digit(src[i + 3])) {
            unsigned int val =
                (unsigned int)(src[i + 1] - '0') * 64U +
                (unsigned int)(src[i + 2] - '0') * 8U +
                (unsigned int)(src[i + 3] - '0');
            if (val <= 255U) {
                if (val < 0x20U || val == 0x7FU) {
                    return KIRA_FSTAB_ERR_SYNTAX;
                }
                uch = (unsigned char)val;
                i += 4;
            } else {
                i++;
            }
        } else {
            if (uch < 0x20U || uch == 0x7FU) {
                return KIRA_FSTAB_ERR_SYNTAX;
            }
            i++;
        }
        if (out + 1 >= dst_cap) {
            return KIRA_FSTAB_ERR_OVERFLOW;
        }
        dst[out++] = (char)uch;
    }
    dst[out] = '\0';
    return KIRA_FSTAB_OK;
}

static bool path_has_dot_component(const char *path) {
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg);
        if ((seg_len == 1 && seg[0] == '.') ||
            (seg_len == 2 && seg[0] == '.' && seg[1] == '.')) {
            return true;
        }
    }
    return false;
}

/* Normalizes a mountpoint path (collapses duplicate '/', strips trailing '/'
 * unless the path is "/"). Special targets "none" and "swap" are preserved.
 * Rejects '.' and '..' path components to prevent mountpoint traversal. */
static int normalize_mountpoint(const char *in, char *out, size_t out_cap) {
    size_t len;
    size_t w = 0;
    bool prev_slash = false;

    if (in == NULL || out == NULL || out_cap == 0) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    len = strlen(in);
    if (len == 0) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    if (strcmp(in, "none") == 0 || strcmp(in, "swap") == 0) {
        return copy_str(out, out_cap, in, len);
    }
    if (path_has_dot_component(in)) {
        return KIRA_FSTAB_ERR_INVALID;
    }

    for (size_t i = 0; i < len; i++) {
        char c = in[i];
        if (c == '/') {
            if (prev_slash) {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        if (w + 1 >= out_cap) {
            return KIRA_FSTAB_ERR_OVERFLOW;
        }
        out[w++] = c;
    }

    while (w > 1 && out[w - 1] == '/') {
        w--;
    }
    out[w] = '\0';
    return KIRA_FSTAB_OK;
}

static bool is_swap_entry(const kira_fstab_entry_t *entry) {
    if (entry == NULL) {
        return false;
    }
    return (strcmp(entry->fstype, "swap") == 0 ||
            strcmp(entry->mountpoint, "swap") == 0);
}

static bool is_pseudo_fstype(const char *fs) {
    static const char *const k_pseudo[] = {
        "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2",
        "overlay", "securityfs", "debugfs", "tracefs", "efivarfs", "hugetlbfs",
        "mqueue", "pstore", "bpf", "ramfs", "configfs", "fusectl", "autofs",
        "none"
    };
    if (fs == NULL) {
        return false;
    }
    for (size_t i = 0; i < sizeof(k_pseudo) / sizeof(k_pseudo[0]); i++) {
        if (strcmp(fs, k_pseudo[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool is_network_fstype(const char *fs) {
    static const char *const k_net[] = {
        "nfs", "nfs4", "cifs", "smb3", "smbfs", "glusterfs", "ceph", "ncpfs"
    };
    if (fs == NULL) {
        return false;
    }
    for (size_t i = 0; i < sizeof(k_net) / sizeof(k_net[0]); i++) {
        if (strcmp(fs, k_net[i]) == 0) {
            return true;
        }
    }
    return false;
}

static void extract_tagged_value(const char *raw, char *out, size_t cap) {
    size_t len;
    if (out == NULL || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (raw == NULL) {
        return;
    }
    len = strlen(raw);
    if (len >= 2 && ((raw[0] == '"' && raw[len - 1] == '"') ||
                     (raw[0] == '\'' && raw[len - 1] == '\''))) {
        raw++;
        len -= 2;
    }
    if (len >= cap) {
        len = cap - 1;
    }
    if (len > 0) {
        memcpy(out, raw, len);
    }
    out[len] = '\0';
}

kira_fstab_spec_type_t kira_fstab_classify_spec(const char *spec,
                                                char *value_out,
                                                size_t value_cap) {
    if (value_out != NULL && value_cap > 0) {
        value_out[0] = '\0';
    }
    if (spec == NULL || spec[0] == '\0') {
        return KIRA_FSTAB_SPEC_UNKNOWN;
    }

    if (strncmp(spec, "UUID=", 5) == 0 && spec[5] != '\0') {
        extract_tagged_value(spec + 5, value_out, value_cap);
        return KIRA_FSTAB_SPEC_UUID;
    }
    if (strncmp(spec, "PARTUUID=", 9) == 0 && spec[9] != '\0') {
        extract_tagged_value(spec + 9, value_out, value_cap);
        return KIRA_FSTAB_SPEC_PARTUUID;
    }
    if (strncmp(spec, "LABEL=", 6) == 0 && spec[6] != '\0') {
        extract_tagged_value(spec + 6, value_out, value_cap);
        return KIRA_FSTAB_SPEC_LABEL;
    }
    if (strncmp(spec, "PARTLABEL=", 10) == 0 && spec[10] != '\0') {
        extract_tagged_value(spec + 10, value_out, value_cap);
        return KIRA_FSTAB_SPEC_PARTLABEL;
    }

    /* SMB/CIFS share: //server/share */
    if (spec[0] == '/' && spec[1] == '/') {
        extract_tagged_value(spec, value_out, value_cap);
        return KIRA_FSTAB_SPEC_NETWORK;
    }
    /* Local device or path: /dev/..., /swapfile, etc. */
    if (spec[0] == '/') {
        extract_tagged_value(spec, value_out, value_cap);
        return KIRA_FSTAB_SPEC_DEVICE;
    }
    /* NFS export: host:/export/path */
    const char *colon = strchr(spec, ':');
    if (colon != NULL && colon > spec && colon[1] == '/') {
        extract_tagged_value(spec, value_out, value_cap);
        return KIRA_FSTAB_SPEC_NETWORK;
    }
    if (is_pseudo_fstype(spec)) {
        extract_tagged_value(spec, value_out, value_cap);
        return KIRA_FSTAB_SPEC_PSEUDO;
    }

    extract_tagged_value(spec, value_out, value_cap);
    return KIRA_FSTAB_SPEC_UNKNOWN;
}

const char *kira_fstab_spec_type_name(kira_fstab_spec_type_t type) {
    switch (type) {
        case KIRA_FSTAB_SPEC_DEVICE:    return "DEVICE";
        case KIRA_FSTAB_SPEC_UUID:      return "UUID";
        case KIRA_FSTAB_SPEC_PARTUUID:  return "PARTUUID";
        case KIRA_FSTAB_SPEC_LABEL:     return "LABEL";
        case KIRA_FSTAB_SPEC_PARTLABEL: return "PARTLABEL";
        case KIRA_FSTAB_SPEC_NETWORK:   return "NETWORK";
        case KIRA_FSTAB_SPEC_PSEUDO:    return "PSEUDO";
        case KIRA_FSTAB_SPEC_UNKNOWN:
        default:                        return "UNKNOWN";
    }
}

const char *kira_fstab_action_name(kira_fstab_action_t action) {
    switch (action) {
        case KIRA_FSTAB_ACTION_MOUNT:  return "MOUNT";
        case KIRA_FSTAB_ACTION_BIND:   return "BIND";
        case KIRA_FSTAB_ACTION_SWAPON: return "SWAPON";
        default:                       return "UNKNOWN";
    }
}

static bool token_eq(const char *tok, size_t len, const char *lit) {
    return (strlen(lit) == len && memcmp(tok, lit, len) == 0);
}

uint32_t kira_fstab_parse_options(const char *options) {
    uint32_t flags = KIRA_FSTAB_OPT_NONE;
    const char *p = options;

    if (options == NULL) {
        return KIRA_FSTAB_OPT_NONE;
    }

    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len > 0) {
            if (token_eq(start, len, "defaults")) {
                flags |= KIRA_FSTAB_OPT_DEFAULTS;
                if ((flags & KIRA_FSTAB_OPT_RO) == 0U) {
                    flags |= KIRA_FSTAB_OPT_RW;
                }
            } else if (token_eq(start, len, "ro")) {
                flags &= ~KIRA_FSTAB_OPT_RW;
                flags |= KIRA_FSTAB_OPT_RO;
            } else if (token_eq(start, len, "rw")) {
                flags &= ~KIRA_FSTAB_OPT_RO;
                flags |= KIRA_FSTAB_OPT_RW;
            } else if (token_eq(start, len, "noatime")) {
                flags &= ~KIRA_FSTAB_OPT_RELATIME;
                flags |= KIRA_FSTAB_OPT_NOATIME;
            } else if (token_eq(start, len, "relatime")) {
                flags &= ~KIRA_FSTAB_OPT_NOATIME;
                flags |= KIRA_FSTAB_OPT_RELATIME;
            } else if (token_eq(start, len, "noexec")) {
                flags |= KIRA_FSTAB_OPT_NOEXEC;
            } else if (token_eq(start, len, "exec")) {
                flags &= ~KIRA_FSTAB_OPT_NOEXEC;
            } else if (token_eq(start, len, "nosuid")) {
                flags |= KIRA_FSTAB_OPT_NOSUID;
            } else if (token_eq(start, len, "suid")) {
                flags &= ~KIRA_FSTAB_OPT_NOSUID;
            } else if (token_eq(start, len, "nodev")) {
                flags |= KIRA_FSTAB_OPT_NODEV;
            } else if (token_eq(start, len, "dev")) {
                flags &= ~KIRA_FSTAB_OPT_NODEV;
            } else if (token_eq(start, len, "sync")) {
                flags &= ~KIRA_FSTAB_OPT_ASYNC;
                flags |= KIRA_FSTAB_OPT_SYNC;
            } else if (token_eq(start, len, "async")) {
                flags &= ~KIRA_FSTAB_OPT_SYNC;
                flags |= KIRA_FSTAB_OPT_ASYNC;
            } else if (token_eq(start, len, "noauto")) {
                flags |= KIRA_FSTAB_OPT_NOAUTO;
            } else if (token_eq(start, len, "auto")) {
                flags &= ~KIRA_FSTAB_OPT_NOAUTO;
            } else if (token_eq(start, len, "nofail")) {
                flags |= KIRA_FSTAB_OPT_NOFAIL;
            } else if (token_eq(start, len, "bind") || token_eq(start, len, "rbind")) {
                flags |= KIRA_FSTAB_OPT_BIND;
            } else if (token_eq(start, len, "discard") ||
                       (len > 8 && memcmp(start, "discard=", 8) == 0)) {
                flags |= KIRA_FSTAB_OPT_DISCARD;
            } else if (token_eq(start, len, "user") || token_eq(start, len, "users")) {
                flags |= KIRA_FSTAB_OPT_USER;
            } else if (token_eq(start, len, "_netdev")) {
                flags |= KIRA_FSTAB_OPT_NETDEV;
            }
        }
        if (*p == ',') {
            p++;
        }
    }

    return flags;
}

bool kira_fstab_entry_has_option(const kira_fstab_entry_t *entry, const char *key) {
    const char *p;
    size_t key_len;

    if (entry == NULL || key == NULL || key[0] == '\0') {
        return false;
    }
    key_len = strlen(key);
    p = entry->options;
    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == key_len && memcmp(start, key, key_len) == 0) {
            return true;
        }
        if (len > key_len && start[key_len] == '=' &&
            memcmp(start, key, key_len) == 0) {
            return true;
        }
        if (*p == ',') {
            p++;
        }
    }
    return false;
}

int kira_fstab_entry_get_option(const kira_fstab_entry_t *entry,
                                const char *key,
                                char *val_out,
                                size_t val_cap) {
    const char *p;
    size_t key_len;

    if (entry == NULL || key == NULL || key[0] == '\0' ||
        val_out == NULL || val_cap == 0) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    key_len = strlen(key);
    p = entry->options;
    while (*p != '\0') {
        const char *start = p;
        while (*p != '\0' && *p != ',') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len > key_len && start[key_len] == '=' &&
            memcmp(start, key, key_len) == 0) {
            const char *v = start + key_len + 1;
            size_t v_len = len - key_len - 1;
            return copy_str(val_out, val_cap, v, v_len);
        }
        if (*p == ',') {
            p++;
        }
    }
    return KIRA_FSTAB_ERR_NOT_FOUND;
}

static bool parse_uint32_strict(const char *tok, size_t len, uint32_t *out) {
    uint64_t acc = 0;
    if (tok == NULL || len == 0 || out == NULL) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (tok[i] < '0' || tok[i] > '9') {
            return false;
        }
        acc = acc * 10ULL + (uint64_t)(tok[i] - '0');
        if (acc > (uint64_t)UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)acc;
    return true;
}

static int parse_fstab_line(const char *line,
                            size_t line_len,
                            uint32_t line_no,
                            kira_fstab_table_t *table) {
    const char *fields[7];
    size_t lens[7];
    size_t nfields = 0;
    size_t i = 0;

    while (i < line_len) {
        while (i < line_len && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) {
            i++;
        }
        if (i >= line_len || line[i] == '#') {
            break;
        }
        if (nfields >= 7) {
            set_table_error(table, line_no, "too many fields in fstab entry");
            return KIRA_FSTAB_ERR_SYNTAX;
        }
        size_t start = i;
        while (i < line_len && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') {
            i++;
        }
        fields[nfields] = line + start;
        lens[nfields] = i - start;
        nfields++;
    }

    if (nfields == 0) {
        return KIRA_FSTAB_OK; /* blank or comment line */
    }
    if (nfields < 4 || nfields > 6) {
        set_table_error(table, line_no, "expected 4 to 6 whitespace-separated fields");
        return KIRA_FSTAB_ERR_SYNTAX;
    }
    if (table->count >= KIRA_FSTAB_MAX_ENTRIES) {
        set_table_error(table, line_no, "maximum fstab entry limit exceeded");
        return KIRA_FSTAB_ERR_OVERFLOW;
    }

    kira_fstab_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    entry.line_number = line_no;

    int rc = unescape_fstab_field(fields[0], lens[0], entry.spec, sizeof(entry.spec));
    if (rc != KIRA_FSTAB_OK) {
        set_table_error(table, line_no,
                        (rc == KIRA_FSTAB_ERR_SYNTAX)
                            ? "spec field contains forbidden control character"
                            : "spec field exceeds buffer capacity");
        return rc;
    }

    char raw_mount[KIRA_FSTAB_MOUNT_MAX];
    rc = unescape_fstab_field(fields[1], lens[1], raw_mount, sizeof(raw_mount));
    if (rc != KIRA_FSTAB_OK) {
        set_table_error(table, line_no,
                        (rc == KIRA_FSTAB_ERR_SYNTAX)
                            ? "mountpoint field contains forbidden control character"
                            : "mountpoint field exceeds buffer capacity");
        return rc;
    }
    rc = normalize_mountpoint(raw_mount, entry.mountpoint, sizeof(entry.mountpoint));
    if (rc != KIRA_FSTAB_OK) {
        set_table_error(table, line_no, "invalid mountpoint path");
        return rc;
    }

    rc = copy_str(entry.fstype, sizeof(entry.fstype), fields[2], lens[2]);
    if (rc != KIRA_FSTAB_OK) {
        set_table_error(table, line_no, "fstype field exceeds buffer capacity");
        return rc;
    }

    rc = copy_str(entry.options, sizeof(entry.options), fields[3], lens[3]);
    if (rc != KIRA_FSTAB_OK) {
        set_table_error(table, line_no, "options field exceeds buffer capacity");
        return rc;
    }

    entry.dump = 0;
    entry.pass = 0;
    if (nfields >= 5) {
        if (!parse_uint32_strict(fields[4], lens[4], &entry.dump)) {
            set_table_error(table, line_no, "invalid dump field (expected unsigned integer)");
            return KIRA_FSTAB_ERR_SYNTAX;
        }
    }
    if (nfields == 6) {
        if (!parse_uint32_strict(fields[5], lens[5], &entry.pass)) {
            set_table_error(table, line_no, "invalid fsck pass field (expected unsigned integer)");
            return KIRA_FSTAB_ERR_SYNTAX;
        }
    }

    entry.spec_type = kira_fstab_classify_spec(entry.spec,
                                               entry.spec_value,
                                               sizeof(entry.spec_value));
    entry.flags = kira_fstab_parse_options(entry.options);

    table->entries[table->count++] = entry;
    return KIRA_FSTAB_OK;
}

int kira_fstab_parse_string(const char *text, kira_fstab_table_t *out) {
    const char *p;
    uint32_t line_no = 1;

    if (text == NULL || out == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    p = text;
    while (*p != '\0') {
        const char *line_start = p;
        while (*p != '\0' && *p != '\n') {
            p++;
        }
        size_t line_len = (size_t)(p - line_start);
        int rc = parse_fstab_line(line_start, line_len, line_no, out);
        if (rc != KIRA_FSTAB_OK) {
            return rc;
        }
        if (*p == '\n') {
            p++;
        }
        line_no++;
    }

    return KIRA_FSTAB_OK;
}

int kira_fstab_parse_file(const char *path, kira_fstab_table_t *out) {
    int fd;
    struct stat st;
    FILE *fp;
    char line_buf[2048];
    uint32_t line_no = 1;
    size_t total_read = 0;

    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ELOOP) {
            set_table_error(out, 0, "refusing to follow symlink for fstab file");
        } else {
            set_table_error(out, 0, "failed to open fstab file");
        }
        return KIRA_FSTAB_ERR_IO;
    }

    if (fstat(fd, &st) != 0) {
        close(fd);
        set_table_error(out, 0, "failed to stat fstab file");
        return KIRA_FSTAB_ERR_IO;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        set_table_error(out, 0, "fstab path is not a regular file");
        return KIRA_FSTAB_ERR_IO;
    }

    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)KIRA_FSTAB_MAX_FILE_BYTES) {
        close(fd);
        set_table_error(out, 0, "fstab file exceeds maximum 256 KiB size limit");
        return KIRA_FSTAB_ERR_OVERFLOW;
    }

    fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        set_table_error(out, 0, "failed to open stream for fstab file");
        return KIRA_FSTAB_ERR_IO;
    }

    while (fgets(line_buf, (int)sizeof(line_buf), fp) != NULL) {
        size_t len = strlen(line_buf);
        total_read += len;
        if (total_read > (size_t)KIRA_FSTAB_MAX_FILE_BYTES) {
            fclose(fp);
            set_table_error(out, line_no, "fstab file exceeds maximum 256 KiB size limit");
            return KIRA_FSTAB_ERR_OVERFLOW;
        }
        if (len > 0 && line_buf[len - 1] == '\n') {
            line_buf[--len] = '\0';
        } else if (!feof(fp)) {
            fclose(fp);
            set_table_error(out, line_no, "line exceeds maximum supported length");
            return KIRA_FSTAB_ERR_OVERFLOW;
        }
        int rc = parse_fstab_line(line_buf, len, line_no, out);
        if (rc != KIRA_FSTAB_OK) {
            fclose(fp);
            return rc;
        }
        line_no++;
    }

    if (ferror(fp)) {
        fclose(fp);
        set_table_error(out, line_no, "I/O error while reading fstab file");
        return KIRA_FSTAB_ERR_IO;
    }

    fclose(fp);
    return KIRA_FSTAB_OK;
}

int kira_fstab_parse_default(kira_fstab_table_t *out) {
    return kira_fstab_parse_file(KIRA_FSTAB_DEFAULT_PATH, out);
}

static bool mountpoint_allows_duplicates(const kira_fstab_entry_t *entry) {
    if (entry == NULL) {
        return false;
    }
    return (strcmp(entry->mountpoint, "none") == 0 ||
            strcmp(entry->mountpoint, "swap") == 0 ||
            strcmp(entry->fstype, "swap") == 0);
}

bool kira_fstab_has_duplicate_mountpoints(const kira_fstab_table_t *table,
                                          size_t *first_idx,
                                          size_t *second_idx) {
    if (table == NULL) {
        return false;
    }
    for (size_t i = 0; i < table->count; i++) {
        if (mountpoint_allows_duplicates(&table->entries[i])) {
            continue;
        }
        for (size_t j = i + 1; j < table->count; j++) {
            if (mountpoint_allows_duplicates(&table->entries[j])) {
                continue;
            }
            if (strcmp(table->entries[i].mountpoint, table->entries[j].mountpoint) == 0) {
                if (first_idx != NULL) {
                    *first_idx = i;
                }
                if (second_idx != NULL) {
                    *second_idx = j;
                }
                return true;
            }
        }
    }
    return false;
}

int kira_fstab_validate(kira_fstab_table_t *table) {
    if (table == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    set_table_error(table, 0, NULL);

    for (size_t i = 0; i < table->count; i++) {
        const kira_fstab_entry_t *e = &table->entries[i];
        if (e->spec[0] == '\0' || e->mountpoint[0] == '\0' ||
            e->fstype[0] == '\0' || e->options[0] == '\0') {
            set_table_error(table, e->line_number, "entry has empty required field");
            return KIRA_FSTAB_ERR_INVALID;
        }
        if (!is_swap_entry(e) &&
            strcmp(e->mountpoint, "none") != 0 &&
            e->mountpoint[0] != '/') {
            set_table_error(table, e->line_number, "mountpoint must be absolute path, 'none', or 'swap'");
            return KIRA_FSTAB_ERR_INVALID;
        }
    }

    size_t first_idx = 0;
    size_t second_idx = 0;
    if (kira_fstab_has_duplicate_mountpoints(table, &first_idx, &second_idx)) {
        char msg[KIRA_FSTAB_ERRMSG_MAX];
        snprintf(msg, sizeof(msg),
                 "duplicate mountpoint '%s' (first at line %u)",
                 table->entries[second_idx].mountpoint,
                 table->entries[first_idx].line_number);
        set_table_error(table, table->entries[second_idx].line_number, msg);
        return KIRA_FSTAB_ERR_DUPLICATE;
    }

    return KIRA_FSTAB_OK;
}

static bool slice_contains_dotdot(const char *s, size_t len) {
    if (s == NULL || len < 2) {
        return false;
    }
    for (size_t i = 0; i + 1 < len; i++) {
        if (s[i] == '.' && s[i + 1] == '.') {
            return true;
        }
    }
    return false;
}

int kira_fstab_validate_security_policy(const kira_fstab_table_t *table,
                                        char *err_buf,
                                        size_t err_cap) {
    if (err_buf != NULL && err_cap > 0) {
        err_buf[0] = '\0';
    }
    if (table == NULL) {
        if (err_buf != NULL && err_cap > 0) {
            snprintf(err_buf, err_cap, "fstab table is NULL");
        }
        return KIRA_FSTAB_ERR_INVALID;
    }

    for (size_t i = 0; i < table->count; i++) {
        const kira_fstab_entry_t *e = &table->entries[i];

        /* Policy 1: Block overlayfs lowerdir=/upperdir=/workdir= containing '..' */
        if (strcmp(e->fstype, "overlay") == 0) {
            const char *p = e->options;
            while (*p != '\0') {
                const char *start = p;
                while (*p != '\0' && *p != ',') {
                    p++;
                }
                size_t tok_len = (size_t)(p - start);
                const char *opt_name = NULL;
                size_t prefix_len = 0;

                if (tok_len > 9 && memcmp(start, "lowerdir=", 9) == 0) {
                    opt_name = "lowerdir";
                    prefix_len = 9;
                } else if (tok_len > 9 && memcmp(start, "upperdir=", 9) == 0) {
                    opt_name = "upperdir";
                    prefix_len = 9;
                } else if (tok_len > 8 && memcmp(start, "workdir=", 8) == 0) {
                    opt_name = "workdir";
                    prefix_len = 8;
                }

                if (opt_name != NULL &&
                    slice_contains_dotdot(start + prefix_len, tok_len - prefix_len)) {
                    if (err_buf != NULL && err_cap > 0) {
                        snprintf(err_buf, err_cap,
                                 "line %u: overlay option '%s' contains path traversal '..'",
                                 e->line_number, opt_name);
                    }
                    return KIRA_FSTAB_ERR_POLICY;
                }

                if (*p == ',') {
                    p++;
                }
            }
        }

        /* Policy 2: /tmp must enforce nosuid, nodev, and noexec (blocking suid/dev/exec) */
        if (strcmp(e->mountpoint, "/tmp") == 0) {
            uint32_t opts = kira_fstab_parse_options(e->options);
            const uint32_t required =
                KIRA_FSTAB_OPT_NOSUID | KIRA_FSTAB_OPT_NODEV | KIRA_FSTAB_OPT_NOEXEC;
            if ((opts & required) != required) {
                if (err_buf != NULL && err_cap > 0) {
                    snprintf(err_buf, err_cap,
                             "line %u: /tmp mount requires nosuid, nodev, and noexec",
                             e->line_number);
                }
                return KIRA_FSTAB_ERR_POLICY;
            }
        }
    }

    return KIRA_FSTAB_OK;
}

const kira_fstab_entry_t *kira_fstab_find_by_mountpoint(const kira_fstab_table_t *table,
                                                        const char *mountpoint) {
    char norm[KIRA_FSTAB_MOUNT_MAX];
    if (table == NULL || mountpoint == NULL) {
        return NULL;
    }
    if (normalize_mountpoint(mountpoint, norm, sizeof(norm)) != KIRA_FSTAB_OK) {
        return NULL;
    }
    for (size_t i = 0; i < table->count; i++) {
        if (strcmp(table->entries[i].mountpoint, norm) == 0) {
            return &table->entries[i];
        }
    }
    return NULL;
}

static size_t mountpoint_depth(const char *mp) {
    if (mp == NULL || mp[0] == '\0') {
        return 0;
    }
    if (strcmp(mp, "/") == 0) {
        return 0;
    }
    if (mp[0] != '/') {
        return SIZE_MAX;
    }
    size_t depth = 0;
    for (const char *p = mp; *p != '\0'; p++) {
        if (*p == '/') {
            depth++;
        }
    }
    return depth;
}

static bool is_strict_parent_path(const char *parent, const char *child) {
    if (parent == NULL || child == NULL) {
        return false;
    }
    if (parent[0] != '/' || child[0] != '/') {
        return false;
    }
    if (strcmp(parent, child) == 0) {
        return false;
    }
    if (strcmp(parent, "/") == 0) {
        return true;
    }
    size_t plen = strlen(parent);
    return (strncmp(child, parent, plen) == 0 && child[plen] == '/');
}

static int compare_mount_order(const void *lhs, const void *rhs) {
    const kira_fstab_entry_t *a = (const kira_fstab_entry_t *)lhs;
    const kira_fstab_entry_t *b = (const kira_fstab_entry_t *)rhs;

    bool a_root = (strcmp(a->mountpoint, "/") == 0);
    bool b_root = (strcmp(b->mountpoint, "/") == 0);
    if (a_root != b_root) {
        return a_root ? -1 : 1;
    }

    if (a->pass != b->pass) {
        return (a->pass < b->pass) ? -1 : 1;
    }

    size_t da = mountpoint_depth(a->mountpoint);
    size_t db = mountpoint_depth(b->mountpoint);
    if (da != db) {
        return (da < db) ? -1 : 1;
    }

    int cmp = strcmp(a->mountpoint, b->mountpoint);
    if (cmp != 0) {
        return cmp;
    }

    if (a->line_number != b->line_number) {
        return (a->line_number < b->line_number) ? -1 : 1;
    }
    return 0;
}

int kira_fstab_sort_mount_order(kira_fstab_table_t *table) {
    if (table == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    if (table->count > 1) {
        qsort(table->entries, table->count, sizeof(table->entries[0]), compare_mount_order);
    }
    return KIRA_FSTAB_OK;
}

int kira_fstab_plan_mounts(const kira_fstab_table_t *table,
                           bool include_noauto,
                           kira_fstab_plan_t *out_plan) {
    kira_fstab_table_t *working = NULL;
    int rc;

    if (table == NULL || out_plan == NULL) {
        return KIRA_FSTAB_ERR_INVALID;
    }
    memset(out_plan, 0, sizeof(*out_plan));

    working = (kira_fstab_table_t *)calloc(1U, sizeof(*working));
    if (working == NULL) {
        return KIRA_FSTAB_ERR_OVERFLOW;
    }
    *working = *table;
    rc = kira_fstab_validate(working);
    if (rc != KIRA_FSTAB_OK) {
        free(working);
        return rc;
    }

    rc = kira_fstab_sort_mount_order(working);
    if (rc != KIRA_FSTAB_OK) {
        free(working);
        return rc;
    }

    /* Enforce parent-before-child invariant across differing fsck passes
     * (e.g. /var [pass=2] must be mounted before /var/tmp [pass=0]). */
    bool changed = true;
    size_t guard = working->count * working->count + 1;
    while (changed && guard-- > 0) {
        changed = false;
        for (size_t i = 0; i < working->count; i++) {
            for (size_t j = i + 1; j < working->count; j++) {
                if (is_strict_parent_path(working->entries[j].mountpoint,
                                          working->entries[i].mountpoint)) {
                    kira_fstab_entry_t parent = working->entries[j];
                    memmove(&working->entries[i + 1],
                            &working->entries[i],
                            (j - i) * sizeof(working->entries[0]));
                    working->entries[i] = parent;
                    changed = true;
                    break;
                }
            }
            if (changed) {
                break;
            }
        }
    }

    for (size_t i = 0; i < working->count; i++) {
        const kira_fstab_entry_t *e = &working->entries[i];
        if (!include_noauto && (e->flags & KIRA_FSTAB_OPT_NOAUTO) != 0U) {
            out_plan->skipped_noauto++;
            continue;
        }

        kira_fstab_plan_step_t *step = &out_plan->steps[out_plan->count];
        memset(step, 0, sizeof(*step));
        step->entry = *e;
        step->order_index = (uint32_t)out_plan->count;
        step->is_root = (strcmp(e->mountpoint, "/") == 0);
        step->allow_fail = ((e->flags & KIRA_FSTAB_OPT_NOFAIL) != 0U);
        step->is_network = ((e->flags & KIRA_FSTAB_OPT_NETDEV) != 0U ||
                            e->spec_type == KIRA_FSTAB_SPEC_NETWORK ||
                            is_network_fstype(e->fstype));

        if (is_swap_entry(e)) {
            step->action = KIRA_FSTAB_ACTION_SWAPON;
            step->fsck_required = false;
            out_plan->swap_count++;
        } else if ((e->flags & KIRA_FSTAB_OPT_BIND) != 0U) {
            step->action = KIRA_FSTAB_ACTION_BIND;
            step->fsck_required = false;
            out_plan->bind_count++;
        } else {
            step->action = KIRA_FSTAB_ACTION_MOUNT;
            step->fsck_required = (e->pass > 0U && !is_pseudo_fstype(e->fstype));
            out_plan->mount_count++;
        }

        if (step->fsck_required) {
            out_plan->fsck_count++;
        }
        out_plan->count++;
    }

    free(working);
    return KIRA_FSTAB_OK;
}

int kira_fstab_format_plan(const kira_fstab_plan_t *plan,
                           char *buf,
                           size_t buf_cap) {
    size_t used = 0;
    int n;

    if (plan == NULL || buf == NULL || buf_cap == 0) {
        return KIRA_FSTAB_ERR_INVALID;
    }

    n = snprintf(buf, buf_cap,
                 "KiraOS Mount Plan: %zu steps (mount=%zu bind=%zu swap=%zu fsck=%zu skipped_noauto=%zu)\n",
                 plan->count,
                 plan->mount_count,
                 plan->bind_count,
                 plan->swap_count,
                 plan->fsck_count,
                 plan->skipped_noauto);
    if (n < 0 || (size_t)n >= buf_cap) {
        return KIRA_FSTAB_ERR_OVERFLOW;
    }
    used = (size_t)n;

    for (size_t i = 0; i < plan->count; i++) {
        const kira_fstab_plan_step_t *s = &plan->steps[i];
        n = snprintf(buf + used, buf_cap - used,
                     "  [%u] %-6s %-16s -> %-16s (%s, pass=%u%s%s)\n",
                     s->order_index,
                     kira_fstab_action_name(s->action),
                     s->entry.spec,
                     s->entry.mountpoint,
                     s->entry.fstype,
                     s->entry.pass,
                     s->fsck_required ? ", fsck" : "",
                     s->allow_fail ? ", nofail" : "");
        if (n < 0 || (size_t)n >= buf_cap - used) {
            return KIRA_FSTAB_ERR_OVERFLOW;
        }
        used += (size_t)n;
    }

    return (int)used;
}
