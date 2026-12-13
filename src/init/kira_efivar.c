#define _POSIX_C_SOURCE 200809L

#include "kira_efivar.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Little-endian readers (strictly alignment- and endianness-safe) */
static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static bool is_hex_char(char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static const char *resolve_dir(const char *efivarfs_dir) {
    if (efivarfs_dir == NULL || efivarfs_dir[0] == '\0') {
        return KIRA_EFIVAR_DEFAULT_DIR;
    }
    return efivarfs_dir;
}

static bool is_safe_var_name_n(const char *name, size_t len) {
    if (name == NULL || len == 0u || len >= KIRA_EFIVAR_NAME_MAX) {
        return false;
    }
    if ((len == 1u && name[0] == '.') ||
        (len == 2u && name[0] == '.' && name[1] == '.')) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '\0' || c == '/' || c == '\\' || c < 0x20u || c == 0x7fu) {
            return false;
        }
        if (c == '.' && (i + 1u) < len && name[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

static bool is_safe_var_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    size_t len = strnlen(name, KIRA_EFIVAR_NAME_MAX);
    return is_safe_var_name_n(name, len);
}

static void lowercase_guid(const char *src, char out[KIRA_EFIVAR_GUID_STR_LEN]) {
    for (size_t i = 0; i < 36u; i++) {
        out[i] = (char)tolower((unsigned char)src[i]);
    }
    out[36] = '\0';
}

bool kira_efivar_is_valid_guid(const char *guid) {
    if (guid == NULL) {
        return false;
    }
    for (size_t i = 0; i < 36u; i++) {
        char c = guid[i];
        if (c == '\0') {
            return false;
        }
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (c != '-') {
                return false;
            }
        } else {
            if (!is_hex_char(c)) {
                return false;
            }
        }
    }
    return guid[36] == '\0';
}

int kira_efivar_parse_filename(const char *filename,
                               char *out_name, size_t name_cap,
                               char *out_guid, size_t guid_cap) {
    if (filename == NULL || out_name == NULL || out_guid == NULL ||
        name_cap == 0u || guid_cap < KIRA_EFIVAR_GUID_STR_LEN) {
        return KIRA_EFIVAR_ERR_INVALID;
    }

    const size_t max_fname = (KIRA_EFIVAR_NAME_MAX - 1u) + 1u + 36u;
    size_t len = strnlen(filename, max_fname + 1u);
    /* Need at least 1 char name + '-' + 36-char GUID = 38 chars */
    if (len < 38u || len > max_fname) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    size_t dash_pos = len - 37u;
    if (filename[dash_pos] != '-') {
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    const char *guid_part = filename + dash_pos + 1u;
    if (!kira_efivar_is_valid_guid(guid_part)) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    if (!is_safe_var_name_n(filename, dash_pos)) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    if (dash_pos >= name_cap) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    memcpy(out_name, filename, dash_pos);
    out_name[dash_pos] = '\0';

    lowercase_guid(guid_part, out_guid);
    return KIRA_EFIVAR_OK;
}

int kira_efivar_parse_buffer(const uint8_t *buf, size_t buf_len,
                             uint32_t *out_attrs,
                             uint8_t *out_payload, size_t payload_cap,
                             size_t *out_payload_len) {
    if (buf == NULL || out_attrs == NULL || out_payload_len == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    if (buf_len < KIRA_EFIVAR_HEADER_SIZE) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    size_t plen = buf_len - KIRA_EFIVAR_HEADER_SIZE;
    if (plen > KIRA_EFIVAR_MAX_PAYLOAD) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    if (plen > 0u) {
        if (out_payload == NULL) {
            return KIRA_EFIVAR_ERR_INVALID;
        }
        if (plen > payload_cap) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
    }

    *out_attrs = read_le32(buf);
    *out_payload_len = plen;
    if (plen > 0u) {
        memcpy(out_payload, buf + KIRA_EFIVAR_HEADER_SIZE, plen);
    }

    return KIRA_EFIVAR_OK;
}

int kira_efivar_parse_bool_u8(const uint8_t *payload, size_t payload_len,
                              bool *out_val) {
    if (payload == NULL || out_val == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    if (payload_len != 1u) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }
    if (payload[0] > 1u) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }
    *out_val = (payload[0] == 1u);
    return KIRA_EFIVAR_OK;
}

int kira_efivar_parse_u16(const uint8_t *payload, size_t payload_len,
                          uint16_t *out_val) {
    if (payload == NULL || out_val == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    if (payload_len != 2u) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }
    *out_val = read_le16(payload);
    return KIRA_EFIVAR_OK;
}

int kira_efivar_parse_boot_order(const uint8_t *payload, size_t payload_len,
                                 uint16_t *out_order, size_t max_entries,
                                 size_t *out_count) {
    if (out_count == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    if ((payload_len % 2u) != 0u) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }
    if (payload_len > KIRA_EFIVAR_MAX_PAYLOAD) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    size_t n = payload_len / 2u;
    if (n == 0u) {
        *out_count = 0u;
        return KIRA_EFIVAR_OK;
    }
    if (payload == NULL || out_order == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    if (n > max_entries) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    for (size_t i = 0; i < n; i++) {
        out_order[i] = read_le16(payload + (i * 2u));
    }
    *out_count = n;
    return KIRA_EFIVAR_OK;
}

/* Append a BMP UTF-16 code unit as UTF-8 into dst, respecting dst_cap. */
static void append_utf8_bmp(char *dst, size_t dst_cap, size_t *pos, uint16_t cp) {
    if (dst_cap == 0u || *pos >= dst_cap) {
        return;
    }
    if (cp >= 0xD800u && cp <= 0xDFFFu) {
        cp = '?'; /* Unpaired surrogate fallback */
    }
    size_t rem = dst_cap - *pos;
    if (cp < 0x80u) {
        if (rem > 1u) {
            dst[(*pos)++] = (char)cp;
        }
    } else if (cp < 0x800u) {
        if (rem > 2u) {
            dst[(*pos)++] = (char)(0xC0u | (cp >> 6));
            dst[(*pos)++] = (char)(0x80u | (cp & 0x3Fu));
        }
    } else {
        if (rem > 3u) {
            dst[(*pos)++] = (char)(0xE0u | (cp >> 12));
            dst[(*pos)++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            dst[(*pos)++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }
}

int kira_efivar_parse_load_option(uint16_t boot_num,
                                  const uint8_t *payload, size_t payload_len,
                                  kira_efivar_boot_entry_t *out_entry) {
    if (payload == NULL || out_entry == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    /* Minimum EFI_LOAD_OPTION: 4-byte attrs + 2-byte fp_len + 2-byte NUL UTF-16LE desc */
    if (payload_len < 8u) {
        return KIRA_EFIVAR_ERR_FORMAT;
    }
    if (payload_len > KIRA_EFIVAR_MAX_PAYLOAD) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    memset(out_entry, 0, sizeof(*out_entry));
    out_entry->boot_num      = boot_num;
    out_entry->attributes    = read_le32(payload);
    out_entry->active        = (out_entry->attributes & KIRA_EFIVAR_LOAD_OPT_ACTIVE) != 0u;
    out_entry->hidden        = (out_entry->attributes & KIRA_EFIVAR_LOAD_OPT_HIDDEN) != 0u;
    out_entry->file_path_len = read_le16(payload + 4u);

    size_t offset = 6u;
    size_t out_pos = 0u;
    bool found_nul = false;

    while (payload_len - offset >= 2u) {
        uint16_t ch = read_le16(payload + offset);
        offset += 2u;
        if (ch == 0u) {
            found_nul = true;
            break;
        }
        append_utf8_bmp(out_entry->description, sizeof(out_entry->description),
                        &out_pos, ch);
    }
    out_entry->description[out_pos] = '\0';

    if (!found_nul) {
        memset(out_entry, 0, sizeof(*out_entry));
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    if ((size_t)out_entry->file_path_len > payload_len - offset) {
        memset(out_entry, 0, sizeof(*out_entry));
        return KIRA_EFIVAR_ERR_FORMAT;
    }

    out_entry->present = true;
    return KIRA_EFIVAR_OK;
}

int kira_efivar_read_raw(const char *efivarfs_dir,
                         const char *name,
                         const char *guid,
                         kira_efivar_raw_t *out_var) {
    if (!is_safe_var_name(name) || !kira_efivar_is_valid_guid(guid) || out_var == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }

    const char *dir = resolve_dir(efivarfs_dir);
    char norm_guid[KIRA_EFIVAR_GUID_STR_LEN];
    lowercase_guid(guid, norm_guid);

    char filename[KIRA_EFIVAR_NAME_MAX + KIRA_EFIVAR_GUID_STR_LEN + 2u];
    int fn = snprintf(filename, sizeof(filename), "%s-%s", name, norm_guid);
    if (fn < 0 || (size_t)fn >= sizeof(filename)) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return KIRA_EFIVAR_ERR_NOT_FOUND;
        }
        return KIRA_EFIVAR_ERR_IO;
    }

    int fd = openat(dirfd, filename, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int saved_errno = errno;
    close(dirfd);
    if (fd < 0) {
        if (saved_errno == ENOENT || saved_errno == ENOTDIR) {
            return KIRA_EFIVAR_ERR_NOT_FOUND;
        }
        return KIRA_EFIVAR_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return KIRA_EFIVAR_ERR_IO;
    }

    const size_t max_file_size = KIRA_EFIVAR_HEADER_SIZE + KIRA_EFIVAR_MAX_PAYLOAD;
    if (st.st_size < 0) {
        close(fd);
        return KIRA_EFIVAR_ERR_IO;
    }
    if ((uintmax_t)st.st_size > (uintmax_t)max_file_size) {
        close(fd);
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    /* Read up to header + max payload + 1 sentinel byte to detect overflow/growth */
    uint8_t raw_buf[KIRA_EFIVAR_HEADER_SIZE + KIRA_EFIVAR_MAX_PAYLOAD + 1u];
    size_t total_read = 0u;
    while (total_read < sizeof(raw_buf)) {
        ssize_t r = read(fd, raw_buf + total_read, sizeof(raw_buf) - total_read);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return KIRA_EFIVAR_ERR_IO;
        }
        if (r == 0) {
            break;
        }
        total_read += (size_t)r;
    }
    close(fd);

    if (total_read > max_file_size) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }

    memset(out_var, 0, sizeof(*out_var));
    int rc = kira_efivar_parse_buffer(raw_buf, total_read,
                                      &out_var->attributes,
                                      out_var->payload, sizeof(out_var->payload),
                                      &out_var->payload_len);
    if (rc != KIRA_EFIVAR_OK) {
        return rc;
    }

    snprintf(out_var->name, sizeof(out_var->name), "%s", name);
    memcpy(out_var->guid, norm_guid, sizeof(norm_guid));
    return KIRA_EFIVAR_OK;
}

int kira_efivar_list_vars(const char *efivarfs_dir,
                          kira_efivar_list_t *out_list) {
    if (out_list == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }
    memset(out_list, 0, sizeof(*out_list));

    const char *dir = resolve_dir(efivarfs_dir);
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return KIRA_EFIVAR_ERR_NOT_FOUND;
        }
        return KIRA_EFIVAR_ERR_IO;
    }

    DIR *dp = fdopendir(dirfd);
    if (dp == NULL) {
        close(dirfd);
        return KIRA_EFIVAR_ERR_IO;
    }

    struct dirent *ent = NULL;
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }

        char vname[KIRA_EFIVAR_NAME_MAX];
        char vguid[KIRA_EFIVAR_GUID_STR_LEN];
        if (kira_efivar_parse_filename(ent->d_name,
                                       vname, sizeof(vname),
                                       vguid, sizeof(vguid)) != KIRA_EFIVAR_OK) {
            continue;
        }

        struct stat st;
        if (fstatat(dirfd, ent->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode)) {
            continue;
        }

        out_list->total_seen++;
        if (out_list->count < KIRA_EFIVAR_MAX_LIST) {
            kira_efivar_list_entry_t *dst = &out_list->entries[out_list->count++];
            snprintf(dst->name, sizeof(dst->name), "%s", vname);
            memcpy(dst->guid, vguid, sizeof(vguid));
            dst->file_size = (st.st_size > 0) ? (size_t)st.st_size : 0u;
        }
    }

    closedir(dp);
    return KIRA_EFIVAR_OK;
}

bool kira_efivar_is_uefi_dir(const char *efivarfs_dir) {
    kira_efivar_list_t list;
    if (kira_efivar_list_vars(efivarfs_dir, &list) != KIRA_EFIVAR_OK) {
        return false;
    }
    return list.total_seen > 0u;
}

static void inspect_boot_entry(const char *dir,
                               uint16_t boot_num,
                               kira_efivar_boot_entry_t *out_entry) {
    memset(out_entry, 0, sizeof(*out_entry));
    out_entry->boot_num = boot_num;

    char var_name[16];
    snprintf(var_name, sizeof(var_name), "Boot%04X", (unsigned)boot_num);

    kira_efivar_raw_t raw;
    if (kira_efivar_read_raw(dir, var_name, KIRA_EFIVAR_GLOBAL_GUID, &raw) != KIRA_EFIVAR_OK) {
        return;
    }

    (void)kira_efivar_parse_load_option(boot_num, raw.payload, raw.payload_len, out_entry);
}

static kira_efivar_sb_state_t derive_sb_state(const kira_efivar_report_t *r) {
    if (r->firmware_mode != KIRA_EFIVAR_FW_UEFI || !r->has_secure_boot) {
        return KIRA_EFIVAR_SB_UNAVAILABLE;
    }
    if (r->has_setup_mode && r->setup_mode) {
        if (r->secure_boot) {
            return KIRA_EFIVAR_SB_INCONSISTENT;
        }
        return KIRA_EFIVAR_SB_SETUP_MODE;
    }
    if (r->secure_boot) {
        return KIRA_EFIVAR_SB_ENABLED;
    }
    if (r->has_audit_mode && r->audit_mode) {
        return KIRA_EFIVAR_SB_AUDIT_MODE;
    }
    return KIRA_EFIVAR_SB_DISABLED;
}

int kira_efivar_inspect(const char *efivarfs_dir,
                        kira_efivar_report_t *out_report) {
    if (out_report == NULL) {
        return KIRA_EFIVAR_ERR_INVALID;
    }

    memset(out_report, 0, sizeof(*out_report));
    const char *dir = resolve_dir(efivarfs_dir);
    snprintf(out_report->efivarfs_dir, sizeof(out_report->efivarfs_dir), "%s", dir);

    struct stat st;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        out_report->firmware_mode       = KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM;
        out_report->efivarfs_accessible = false;
        out_report->sb_state            = KIRA_EFIVAR_SB_UNAVAILABLE;
        snprintf(out_report->fallback_reason, sizeof(out_report->fallback_reason),
                 "efivarfs absent (%s not found; legacy BIOS, container, or non-UEFI VM)",
                 dir);
        return KIRA_EFIVAR_OK;
    }

    kira_efivar_list_t list;
    int lrc = kira_efivar_list_vars(dir, &list);
    if (lrc != KIRA_EFIVAR_OK) {
        out_report->firmware_mode       = KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM;
        out_report->efivarfs_accessible = false;
        out_report->sb_state            = KIRA_EFIVAR_SB_UNAVAILABLE;
        snprintf(out_report->fallback_reason, sizeof(out_report->fallback_reason),
                 "efivarfs inaccessible (%s unreadable; falling back to BIOS/VM mode)",
                 dir);
        return KIRA_EFIVAR_OK;
    }

    out_report->efivarfs_accessible = true;
    out_report->total_efivars       = list.total_seen;

    if (list.total_seen == 0u) {
        out_report->firmware_mode = KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM;
        out_report->sb_state      = KIRA_EFIVAR_SB_UNAVAILABLE;
        snprintf(out_report->fallback_reason, sizeof(out_report->fallback_reason),
                 "efivarfs empty (no UEFI variables exposed; BIOS/VM fallback)");
        return KIRA_EFIVAR_OK;
    }

    out_report->firmware_mode = KIRA_EFIVAR_FW_UEFI;

    kira_efivar_raw_t raw;

    /* 1. SecureBoot */
    if (kira_efivar_read_raw(dir, "SecureBoot", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        bool val = false;
        if (kira_efivar_parse_bool_u8(raw.payload, raw.payload_len, &val) == KIRA_EFIVAR_OK) {
            out_report->has_secure_boot   = true;
            out_report->secure_boot       = val;
            out_report->secure_boot_attrs = raw.attributes;
        }
    }

    /* 2. SetupMode */
    if (kira_efivar_read_raw(dir, "SetupMode", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        bool val = false;
        if (kira_efivar_parse_bool_u8(raw.payload, raw.payload_len, &val) == KIRA_EFIVAR_OK) {
            out_report->has_setup_mode   = true;
            out_report->setup_mode       = val;
            out_report->setup_mode_attrs = raw.attributes;
        }
    }

    /* 3. Optional AuditMode */
    if (kira_efivar_read_raw(dir, "AuditMode", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        bool val = false;
        if (kira_efivar_parse_bool_u8(raw.payload, raw.payload_len, &val) == KIRA_EFIVAR_OK) {
            out_report->has_audit_mode   = true;
            out_report->audit_mode       = val;
            out_report->audit_mode_attrs = raw.attributes;
        }
    }

    /* 4. Optional DeployedMode */
    if (kira_efivar_read_raw(dir, "DeployedMode", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        bool val = false;
        if (kira_efivar_parse_bool_u8(raw.payload, raw.payload_len, &val) == KIRA_EFIVAR_OK) {
            out_report->has_deployed_mode   = true;
            out_report->deployed_mode       = val;
            out_report->deployed_mode_attrs = raw.attributes;
        }
    }

    /* 5. BootCurrent */
    if (kira_efivar_read_raw(dir, "BootCurrent", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        uint16_t cur = 0u;
        if (kira_efivar_parse_u16(raw.payload, raw.payload_len, &cur) == KIRA_EFIVAR_OK) {
            out_report->has_boot_current   = true;
            out_report->boot_current       = cur;
            out_report->boot_current_attrs = raw.attributes;
            inspect_boot_entry(dir, cur, &out_report->boot_current_entry);
        }
    }

    /* 6. BootOrder */
    if (kira_efivar_read_raw(dir, "BootOrder", KIRA_EFIVAR_GLOBAL_GUID, &raw) == KIRA_EFIVAR_OK) {
        size_t count = 0u;
        if (kira_efivar_parse_boot_order(raw.payload, raw.payload_len,
                                         out_report->boot_order,
                                         KIRA_EFIVAR_MAX_BOOT_ORDER,
                                         &count) == KIRA_EFIVAR_OK) {
            out_report->has_boot_order   = true;
            out_report->boot_order_count = count;
            out_report->boot_order_attrs = raw.attributes;
            for (size_t i = 0; i < count; i++) {
                inspect_boot_entry(dir, out_report->boot_order[i],
                                   &out_report->boot_order_entries[i]);
            }
        }
    }

    out_report->sb_state = derive_sb_state(out_report);
    return KIRA_EFIVAR_OK;
}

const char *kira_efivar_fw_mode_str(kira_efivar_fw_mode_t mode) {
    switch (mode) {
        case KIRA_EFIVAR_FW_UEFI:              return "UEFI";
        case KIRA_EFIVAR_FW_LEGACY_BIOS_OR_VM: return "BIOS/VM (non-UEFI)";
        default:                               return "Unknown";
    }
}

const char *kira_efivar_sb_state_str(kira_efivar_sb_state_t state) {
    switch (state) {
        case KIRA_EFIVAR_SB_UNAVAILABLE:  return "Unavailable";
        case KIRA_EFIVAR_SB_ENABLED:      return "Enabled (User Mode)";
        case KIRA_EFIVAR_SB_DISABLED:     return "Disabled (User Mode)";
        case KIRA_EFIVAR_SB_SETUP_MODE:   return "Setup Mode (Unenrolled)";
        case KIRA_EFIVAR_SB_AUDIT_MODE:   return "Audit Mode";
        case KIRA_EFIVAR_SB_INCONSISTENT: return "Inconsistent (SecureBoot+SetupMode)";
        default:                          return "Unknown";
    }
}

int kira_efivar_format_attrs(uint32_t attrs, char *buf, size_t buf_cap) {
    if (buf == NULL || buf_cap == 0u) {
        return KIRA_EFIVAR_ERR_INVALID;
    }

    struct {
        uint32_t    bit;
        const char *tag;
    } flags[] = {
        { KIRA_EFIVAR_ATTR_NON_VOLATILE,                  "NV"  },
        { KIRA_EFIVAR_ATTR_BOOTSERVICE_ACCESS,            "BS"  },
        { KIRA_EFIVAR_ATTR_RUNTIME_ACCESS,                "RT"  },
        { KIRA_EFIVAR_ATTR_HARDWARE_ERROR_RECORD,         "HR"  },
        { KIRA_EFIVAR_ATTR_AUTHENTICATED_WRITE_ACCESS,    "AW"  },
        { KIRA_EFIVAR_ATTR_TIME_BASED_AUTH_WRITE_ACCESS,  "TAW" },
        { KIRA_EFIVAR_ATTR_APPEND_WRITE,                  "AP"  },
        { KIRA_EFIVAR_ATTR_ENHANCED_AUTHENTICATED_ACCESS, "EAA" }
    };

    size_t pos = 0u;
    buf[0] = '\0';

    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
        if ((attrs & flags[i].bit) != 0u) {
            int written = snprintf(buf + pos, buf_cap - pos, "%s%s",
                                   (pos > 0u) ? "|" : "", flags[i].tag);
            if (written < 0 || (size_t)written >= buf_cap - pos) {
                return KIRA_EFIVAR_ERR_OVERFLOW;
            }
            pos += (size_t)written;
        }
    }

    if (pos == 0u) {
        int written = snprintf(buf, buf_cap, "NONE");
        if (written < 0 || (size_t)written >= buf_cap) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
    }

    return KIRA_EFIVAR_OK;
}

int kira_efivar_format_report(const kira_efivar_report_t *report,
                              char *buf, size_t buf_cap) {
    if (report == NULL || buf == NULL || buf_cap == 0u) {
        return KIRA_EFIVAR_ERR_INVALID;
    }

    size_t pos = 0u;
    int w = 0;

    w = snprintf(buf + pos, buf_cap - pos,
                 "Firmware Mode : %s\n"
                 "Efivarfs Dir  : %s\n"
                 "Secure Boot   : %s\n",
                 kira_efivar_fw_mode_str(report->firmware_mode),
                 report->efivarfs_dir,
                 kira_efivar_sb_state_str(report->sb_state));
    if (w < 0 || (size_t)w >= buf_cap - pos) {
        return KIRA_EFIVAR_ERR_OVERFLOW;
    }
    pos += (size_t)w;

    if (report->firmware_mode != KIRA_EFIVAR_FW_UEFI) {
        w = snprintf(buf + pos, buf_cap - pos,
                     "Fallback Note : %s\n",
                     report->fallback_reason);
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
        return KIRA_EFIVAR_OK;
    }

    char attr_str[64];

    if (report->has_secure_boot) {
        (void)kira_efivar_format_attrs(report->secure_boot_attrs, attr_str, sizeof(attr_str));
        w = snprintf(buf + pos, buf_cap - pos,
                     "  SecureBoot  : %u [%s]\n",
                     report->secure_boot ? 1u : 0u, attr_str);
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
        pos += (size_t)w;
    }

    if (report->has_setup_mode) {
        (void)kira_efivar_format_attrs(report->setup_mode_attrs, attr_str, sizeof(attr_str));
        w = snprintf(buf + pos, buf_cap - pos,
                     "  SetupMode   : %u [%s]\n",
                     report->setup_mode ? 1u : 0u, attr_str);
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
        pos += (size_t)w;
    }

    if (report->has_boot_current) {
        (void)kira_efivar_format_attrs(report->boot_current_attrs, attr_str, sizeof(attr_str));
        if (report->boot_current_entry.present && report->boot_current_entry.description[0] != '\0') {
            w = snprintf(buf + pos, buf_cap - pos,
                         "BootCurrent   : Boot%04X (%s) [%s]\n",
                         (unsigned)report->boot_current,
                         report->boot_current_entry.description,
                         attr_str);
        } else {
            w = snprintf(buf + pos, buf_cap - pos,
                         "BootCurrent   : Boot%04X [%s]\n",
                         (unsigned)report->boot_current, attr_str);
        }
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
        pos += (size_t)w;
    }

    if (report->has_boot_order) {
        if (report->boot_order_count > KIRA_EFIVAR_MAX_BOOT_ORDER) {
            return KIRA_EFIVAR_ERR_INVALID;
        }
        (void)kira_efivar_format_attrs(report->boot_order_attrs, attr_str, sizeof(attr_str));
        w = snprintf(buf + pos, buf_cap - pos,
                     "BootOrder (%zu) [%s]:",
                     report->boot_order_count, attr_str);
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
        pos += (size_t)w;

        for (size_t i = 0; i < report->boot_order_count; i++) {
            const kira_efivar_boot_entry_t *e = &report->boot_order_entries[i];
            if (e->present && e->description[0] != '\0') {
                w = snprintf(buf + pos, buf_cap - pos, " Boot%04X(%s)",
                             (unsigned)report->boot_order[i], e->description);
            } else {
                w = snprintf(buf + pos, buf_cap - pos, " Boot%04X",
                             (unsigned)report->boot_order[i]);
            }
            if (w < 0 || (size_t)w >= buf_cap - pos) {
                return KIRA_EFIVAR_ERR_OVERFLOW;
            }
            pos += (size_t)w;
        }

        w = snprintf(buf + pos, buf_cap - pos, "\n");
        if (w < 0 || (size_t)w >= buf_cap - pos) {
            return KIRA_EFIVAR_ERR_OVERFLOW;
        }
    }

    return KIRA_EFIVAR_OK;
}
