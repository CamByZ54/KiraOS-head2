#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_xattr.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/xattr.h>

/* ---- Internal little-endian serialization helpers ---- */

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint16_t get_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint32_t ns_to_allow_bit(kira_xattr_ns_t ns) {
    switch (ns) {
        case KIRA_XATTR_NS_USER:     return KIRA_XATTR_ALLOW_USER;
        case KIRA_XATTR_NS_SECURITY: return KIRA_XATTR_ALLOW_SECURITY;
        case KIRA_XATTR_NS_TRUSTED:  return KIRA_XATTR_ALLOW_TRUSTED;
        case KIRA_XATTR_NS_SYSTEM:   return KIRA_XATTR_ALLOW_SYSTEM;
        default:                     return 0U;
    }
}

static bool is_valid_key_suffix(const char *suffix, size_t len) {
    if (suffix == NULL || len == 0U) {
        return false;
    }
    /* Reject leading/trailing dot or consecutive dots in suffix */
    if (suffix[0] == '.' || suffix[len - 1U] == '.') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)suffix[i];
        /* Require printable non-whitespace ASCII, disallowing '/' */
        if (c <= 0x20U || c >= 0x7FU || c == '/') {
            return false;
        }
        if (c == '.' && i + 1U < len && suffix[i + 1U] == '.') {
            return false;
        }
    }
    return true;
}

/* ---- Namespace classification & policy validation ---- */

kira_xattr_ns_t kira_xattr_classify_ns(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return KIRA_XATTR_NS_INVALID;
    }

    size_t len = strnlen(name, KIRA_XATTR_NAME_MAX + 1U);
    if (len == 0U || len > KIRA_XATTR_NAME_MAX) {
        return KIRA_XATTR_NS_INVALID;
    }

    kira_xattr_ns_t ns = KIRA_XATTR_NS_INVALID;
    size_t pfx_len = 0U;

    if (strncmp(name, "user.", 5U) == 0) {
        ns = KIRA_XATTR_NS_USER;
        pfx_len = 5U;
    } else if (strncmp(name, "security.", 9U) == 0) {
        ns = KIRA_XATTR_NS_SECURITY;
        pfx_len = 9U;
    } else if (strncmp(name, "trusted.", 8U) == 0) {
        ns = KIRA_XATTR_NS_TRUSTED;
        pfx_len = 8U;
    } else if (strncmp(name, "system.", 7U) == 0) {
        ns = KIRA_XATTR_NS_SYSTEM;
        pfx_len = 7U;
    } else {
        return KIRA_XATTR_NS_INVALID;
    }

    if (!is_valid_key_suffix(name + pfx_len, len - pfx_len)) {
        return KIRA_XATTR_NS_INVALID;
    }

    return ns;
}

const char *kira_xattr_ns_name(kira_xattr_ns_t ns) {
    switch (ns) {
        case KIRA_XATTR_NS_USER:     return "user";
        case KIRA_XATTR_NS_SECURITY: return "security";
        case KIRA_XATTR_NS_TRUSTED:  return "trusted";
        case KIRA_XATTR_NS_SYSTEM:   return "system";
        default:                     return "invalid";
    }
}

void kira_xattr_default_policy(kira_xattr_policy_t *policy) {
    if (policy == NULL) {
        return;
    }
    policy->allowed_ns_mask       = KIRA_XATTR_ALLOW_USER | KIRA_XATTR_ALLOW_SECURITY;
    policy->max_value_len         = KIRA_XATTR_VALUE_MAX;
    policy->max_entries           = 64U;
    policy->require_kira_sig      = true;
    policy->require_kira_sandbox  = true;
    policy->restrict_security_pfx = true;
}

void kira_xattr_permissive_policy(kira_xattr_policy_t *policy) {
    if (policy == NULL) {
        return;
    }
    policy->allowed_ns_mask       = KIRA_XATTR_ALLOW_ALL;
    policy->max_value_len         = KIRA_XATTR_VALUE_MAX;
    policy->max_entries           = KIRA_XATTR_MAX_ENTRIES;
    policy->require_kira_sig      = false;
    policy->require_kira_sandbox  = false;
    policy->restrict_security_pfx = false;
}

int kira_xattr_validate_entry(const char *name,
                              const uint8_t *value,
                              size_t value_len,
                              const kira_xattr_policy_t *policy) {
    if (name == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    if (value_len > 0U && value == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    if (value_len > KIRA_XATTR_VALUE_MAX) {
        return KIRA_XATTR_ERR_TOO_LARGE;
    }

    kira_xattr_ns_t ns = kira_xattr_classify_ns(name);
    if (ns == KIRA_XATTR_NS_INVALID) {
        return KIRA_XATTR_ERR_NS;
    }

    if (policy != NULL) {
        size_t max_val = policy->max_value_len;
        if (max_val == 0U || max_val > KIRA_XATTR_VALUE_MAX) {
            max_val = KIRA_XATTR_VALUE_MAX;
        }
        if (value_len > max_val) {
            return KIRA_XATTR_ERR_TOO_LARGE;
        }
        if ((policy->allowed_ns_mask & ns_to_allow_bit(ns)) == 0U) {
            return KIRA_XATTR_ERR_POLICY;
        }
        if (policy->restrict_security_pfx && ns == KIRA_XATTR_NS_SECURITY) {
            if (strncmp(name, "security.kira.", 14U) != 0) {
                return KIRA_XATTR_ERR_POLICY;
            }
        }
    }

    return KIRA_XATTR_OK;
}

int kira_xattr_validate_manifest(const kira_xattr_manifest_t *manifest,
                                 const kira_xattr_policy_t *policy) {
    if (manifest == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    if (manifest->count > 0U && manifest->entries == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }

    size_t max_entries = KIRA_XATTR_MAX_ENTRIES;
    if (policy != NULL && policy->max_entries > 0U && policy->max_entries < max_entries) {
        max_entries = policy->max_entries;
    }
    if (manifest->count > max_entries) {
        return KIRA_XATTR_ERR_POLICY;
    }

    bool has_sig = false;
    bool has_sandbox = false;

    for (size_t i = 0; i < manifest->count; i++) {
        const kira_xattr_entry_t *e = &manifest->entries[i];
        int rc = kira_xattr_validate_entry(e->name, e->value, e->value_len, policy);
        if (rc != KIRA_XATTR_OK) {
            return rc;
        }
        if (e->ns != kira_xattr_classify_ns(e->name)) {
            return KIRA_XATTR_ERR_NS;
        }

        /* Duplicate check */
        for (size_t j = 0; j < i; j++) {
            if (strcmp(manifest->entries[j].name, e->name) == 0) {
                return KIRA_XATTR_ERR_DUPLICATE;
            }
        }

        if (strcmp(e->name, KIRA_XATTR_KEY_SIG) == 0 && e->value_len > 0U) {
            has_sig = true;
        } else if (strcmp(e->name, KIRA_XATTR_KEY_SANDBOX) == 0 && e->value_len > 0U) {
            has_sandbox = true;
        }
    }

    if (policy != NULL) {
        if (policy->require_kira_sig && !has_sig) {
            return KIRA_XATTR_ERR_POLICY;
        }
        if (policy->require_kira_sandbox && !has_sandbox) {
            return KIRA_XATTR_ERR_POLICY;
        }
    }

    return KIRA_XATTR_OK;
}

/* ---- Manifest container lifecycle ---- */

void kira_xattr_manifest_init(kira_xattr_manifest_t *manifest) {
    if (manifest == NULL) {
        return;
    }
    manifest->flags    = KIRA_XATTR_FLAG_NONE;
    manifest->entries  = NULL;
    manifest->count    = 0U;
    manifest->capacity = 0U;
}

void kira_xattr_manifest_free(kira_xattr_manifest_t *manifest) {
    if (manifest == NULL) {
        return;
    }
    for (size_t i = 0; i < manifest->count; i++) {
        free(manifest->entries[i].name);
        free(manifest->entries[i].value);
    }
    free(manifest->entries);
    manifest->entries  = NULL;
    manifest->count    = 0U;
    manifest->capacity = 0U;
    manifest->flags    = KIRA_XATTR_FLAG_NONE;
}

int kira_xattr_manifest_set(kira_xattr_manifest_t *manifest,
                            const char *name,
                            const uint8_t *value,
                            size_t value_len) {
    if (manifest == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    int rc = kira_xattr_validate_entry(name, value, value_len, NULL);
    if (rc != KIRA_XATTR_OK) {
        return rc;
    }

    kira_xattr_ns_t ns = kira_xattr_classify_ns(name);
    uint8_t *val_copy = NULL;
    if (value_len > 0U) {
        val_copy = (uint8_t *)malloc(value_len);
        if (val_copy == NULL) {
            return KIRA_XATTR_ERR_NOMEM;
        }
        memcpy(val_copy, value, value_len);
    }

    /* Update existing entry if present */
    for (size_t i = 0; i < manifest->count; i++) {
        if (strcmp(manifest->entries[i].name, name) == 0) {
            free(manifest->entries[i].value);
            manifest->entries[i].value     = val_copy;
            manifest->entries[i].value_len = value_len;
            manifest->entries[i].ns        = ns;
            return KIRA_XATTR_OK;
        }
    }

    if (manifest->count >= KIRA_XATTR_MAX_ENTRIES) {
        free(val_copy);
        return KIRA_XATTR_ERR_POLICY;
    }

    if (manifest->count == manifest->capacity) {
        size_t new_cap = (manifest->capacity == 0U) ? 8U : manifest->capacity * 2U;
        if (new_cap > KIRA_XATTR_MAX_ENTRIES) {
            new_cap = KIRA_XATTR_MAX_ENTRIES;
        }
        kira_xattr_entry_t *grown = (kira_xattr_entry_t *)realloc(
            manifest->entries, new_cap * sizeof(kira_xattr_entry_t));
        if (grown == NULL) {
            free(val_copy);
            return KIRA_XATTR_ERR_NOMEM;
        }
        manifest->entries  = grown;
        manifest->capacity = new_cap;
    }

    size_t name_len = strlen(name);
    char *name_copy = (char *)malloc(name_len + 1U);
    if (name_copy == NULL) {
        free(val_copy);
        return KIRA_XATTR_ERR_NOMEM;
    }
    memcpy(name_copy, name, name_len + 1U);

    manifest->entries[manifest->count].ns        = ns;
    manifest->entries[manifest->count].name      = name_copy;
    manifest->entries[manifest->count].value     = val_copy;
    manifest->entries[manifest->count].value_len = value_len;
    manifest->count++;
    return KIRA_XATTR_OK;
}

int kira_xattr_manifest_set_str(kira_xattr_manifest_t *manifest,
                                const char *name,
                                const char *value_str) {
    if (value_str == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    return kira_xattr_manifest_set(manifest, name,
                                   (const uint8_t *)value_str,
                                   strlen(value_str));
}

const kira_xattr_entry_t *kira_xattr_manifest_get(const kira_xattr_manifest_t *manifest,
                                                  const char *name) {
    if (manifest == NULL || name == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < manifest->count; i++) {
        if (strcmp(manifest->entries[i].name, name) == 0) {
            return &manifest->entries[i];
        }
    }
    return NULL;
}

int kira_xattr_manifest_remove(kira_xattr_manifest_t *manifest, const char *name) {
    if (manifest == NULL || name == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    for (size_t i = 0; i < manifest->count; i++) {
        if (strcmp(manifest->entries[i].name, name) == 0) {
            free(manifest->entries[i].name);
            free(manifest->entries[i].value);
            if (i + 1U < manifest->count) {
                memmove(&manifest->entries[i],
                        &manifest->entries[i + 1U],
                        (manifest->count - i - 1U) * sizeof(kira_xattr_entry_t));
            }
            manifest->count--;
            return KIRA_XATTR_OK;
        }
    }
    return KIRA_XATTR_ERR_INVALID;
}

/* ---- IEEE 802.3 CRC-32 ---- */

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return crc;
}

uint32_t kira_xattr_crc32(const uint8_t *data, size_t len) {
    if (data == NULL && len > 0U) {
        return 0U;
    }
    return ~crc32_update(0xFFFFFFFFU, data, len);
}

/* ---- Portable Binary "KXAT" Manifest Codec ---- */

int kira_xattr_pack(const kira_xattr_manifest_t *manifest,
                    uint8_t *out_buf,
                    size_t out_cap,
                    size_t *out_len) {
    if (manifest == NULL || out_len == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }

    int rc = kira_xattr_validate_manifest(manifest, NULL);
    if (rc != KIRA_XATTR_OK) {
        return rc;
    }

    size_t payload_len = 0U;
    for (size_t i = 0; i < manifest->count; i++) {
        size_t nlen = strlen(manifest->entries[i].name);
        size_t vlen = manifest->entries[i].value_len;
        size_t rec_len = KIRA_XATTR_ENTRY_HDR + nlen + vlen;
        if (payload_len > UINT32_MAX - rec_len) {
            return KIRA_XATTR_ERR_TOO_LARGE;
        }
        payload_len += rec_len;
    }

    size_t total_len = KIRA_XATTR_HEADER_SIZE + payload_len;
    *out_len = total_len;

    if (out_buf == NULL) {
        return KIRA_XATTR_OK;
    }
    if (out_cap < total_len) {
        return KIRA_XATTR_ERR_NOBUF;
    }

    /* Header bytes [0..15] */
    out_buf[0] = (uint8_t)KIRA_XATTR_MAGIC_0;
    out_buf[1] = (uint8_t)KIRA_XATTR_MAGIC_1;
    out_buf[2] = (uint8_t)KIRA_XATTR_MAGIC_2;
    out_buf[3] = (uint8_t)KIRA_XATTR_MAGIC_3;
    put_u16_le(out_buf + 4, (uint16_t)KIRA_XATTR_VERSION);
    put_u16_le(out_buf + 6, manifest->flags);
    put_u32_le(out_buf + 8, (uint32_t)manifest->count);
    put_u32_le(out_buf + 12, (uint32_t)payload_len);

    /* Payload bytes [20 .. 20 + payload_len - 1] */
    size_t off = KIRA_XATTR_HEADER_SIZE;
    for (size_t i = 0; i < manifest->count; i++) {
        const kira_xattr_entry_t *e = &manifest->entries[i];
        size_t nlen = strlen(e->name);

        out_buf[off]     = (uint8_t)e->ns;
        out_buf[off + 1] = 0U;
        put_u16_le(out_buf + off + 2, (uint16_t)nlen);
        put_u32_le(out_buf + off + 4, (uint32_t)e->value_len);
        off += KIRA_XATTR_ENTRY_HDR;

        memcpy(out_buf + off, e->name, nlen);
        off += nlen;

        if (e->value_len > 0U) {
            memcpy(out_buf + off, e->value, e->value_len);
            off += e->value_len;
        }
    }

    /* CRC32 covers header[0..15] + payload[20..end] */
    uint32_t crc = 0xFFFFFFFFU;
    crc = crc32_update(crc, out_buf, 16U);
    if (payload_len > 0U) {
        crc = crc32_update(crc, out_buf + KIRA_XATTR_HEADER_SIZE, payload_len);
    }
    put_u32_le(out_buf + 16, ~crc);

    return KIRA_XATTR_OK;
}

int kira_xattr_unpack(const uint8_t *buf,
                      size_t len,
                      kira_xattr_manifest_t *out_manifest) {
    if (buf == NULL || out_manifest == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }
    kira_xattr_manifest_init(out_manifest);

    if (len < KIRA_XATTR_HEADER_SIZE) {
        return KIRA_XATTR_ERR_FORMAT;
    }

    if (buf[0] != (uint8_t)KIRA_XATTR_MAGIC_0 ||
        buf[1] != (uint8_t)KIRA_XATTR_MAGIC_1 ||
        buf[2] != (uint8_t)KIRA_XATTR_MAGIC_2 ||
        buf[3] != (uint8_t)KIRA_XATTR_MAGIC_3) {
        return KIRA_XATTR_ERR_FORMAT;
    }

    uint16_t version     = get_u16_le(buf + 4);
    uint16_t flags       = get_u16_le(buf + 6);
    uint32_t entry_count = get_u32_le(buf + 8);
    uint32_t payload_len = get_u32_le(buf + 12);
    uint32_t stored_crc  = get_u32_le(buf + 16);

    if (version != KIRA_XATTR_VERSION) {
        return KIRA_XATTR_ERR_FORMAT;
    }
    if (entry_count > KIRA_XATTR_MAX_ENTRIES) {
        return KIRA_XATTR_ERR_FORMAT;
    }
    if ((size_t)payload_len != len - KIRA_XATTR_HEADER_SIZE) {
        return KIRA_XATTR_ERR_FORMAT;
    }

    /* Verify CRC32 over header[0..15] + payload */
    uint32_t calc_crc = 0xFFFFFFFFU;
    calc_crc = crc32_update(calc_crc, buf, 16U);
    if (payload_len > 0U) {
        calc_crc = crc32_update(calc_crc, buf + KIRA_XATTR_HEADER_SIZE, payload_len);
    }
    if ((~calc_crc) != stored_crc) {
        return KIRA_XATTR_ERR_CRC;
    }

    kira_xattr_manifest_t tmp;
    kira_xattr_manifest_init(&tmp);
    tmp.flags = flags;

    size_t off = KIRA_XATTR_HEADER_SIZE;
    for (uint32_t i = 0; i < entry_count; i++) {
        if (len - off < KIRA_XATTR_ENTRY_HDR) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_FORMAT;
        }

        uint8_t  wire_ns    = buf[off];
        uint16_t name_len   = get_u16_le(buf + off + 2);
        uint32_t value_len  = get_u32_le(buf + off + 4);
        off += KIRA_XATTR_ENTRY_HDR;

        if (name_len == 0U || name_len > KIRA_XATTR_NAME_MAX) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_FORMAT;
        }
        if (value_len > KIRA_XATTR_VALUE_MAX) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_TOO_LARGE;
        }
        if (len - off < (size_t)name_len + (size_t)value_len) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_FORMAT;
        }

        char name_buf[KIRA_XATTR_NAME_MAX + 1U];
        memcpy(name_buf, buf + off, name_len);
        name_buf[name_len] = '\0';
        off += name_len;

        /* Reject embedded NUL in wire name */
        if (strlen(name_buf) != name_len) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_FORMAT;
        }

        kira_xattr_ns_t classified = kira_xattr_classify_ns(name_buf);
        if (classified == KIRA_XATTR_NS_INVALID || (uint8_t)classified != wire_ns) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_NS;
        }

        /* Reject duplicate keys in wire stream */
        if (kira_xattr_manifest_get(&tmp, name_buf) != NULL) {
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_DUPLICATE;
        }

        const uint8_t *val_ptr = (value_len > 0U) ? (buf + off) : NULL;
        int rc = kira_xattr_manifest_set(&tmp, name_buf, val_ptr, value_len);
        if (rc != KIRA_XATTR_OK) {
            kira_xattr_manifest_free(&tmp);
            return rc;
        }
        off += value_len;
    }

    if (off != len) {
        kira_xattr_manifest_free(&tmp);
        return KIRA_XATTR_ERR_FORMAT;
    }

    *out_manifest = tmp;
    return KIRA_XATTR_OK;
}

/* ---- Live Linux Filesystem xattr Probe ---- */

static ssize_t sys_listxattr(const char *path, char *list, size_t size, bool follow_symlinks) {
    return follow_symlinks ? listxattr(path, list, size) : llistxattr(path, list, size);
}

static ssize_t sys_getxattr(const char *path, const char *name, void *value, size_t size, bool follow_symlinks) {
    return follow_symlinks ? getxattr(path, name, value, size) : lgetxattr(path, name, value, size);
}

int kira_xattr_probe_file(const char *path,
                          kira_xattr_manifest_t *out_manifest,
                          bool follow_symlinks) {
    if (path == NULL || path[0] == '\0' || out_manifest == NULL) {
        return KIRA_XATTR_ERR_INVALID;
    }

    kira_xattr_manifest_init(out_manifest);

    char *list_buf = NULL;
    ssize_t list_len = 0;

    /* Query & read xattr name list with ERANGE retry */
    for (int attempt = 0; attempt < 4; attempt++) {
        ssize_t needed = sys_listxattr(path, NULL, 0U, follow_symlinks);
        if (needed < 0) {
            int err = errno;
            free(list_buf);
            if (err == ENOTSUP || err == EOPNOTSUPP || err == ENOSYS) {
                return -ENOTSUP;
            }
            if (err == ENOENT) {
                return -ENOENT;
            }
            return KIRA_XATTR_ERR_IO;
        }
        if (needed == 0) {
            free(list_buf);
            return KIRA_XATTR_OK;
        }

        char *new_buf = (char *)realloc(list_buf, (size_t)needed + 1U);
        if (new_buf == NULL) {
            free(list_buf);
            return KIRA_XATTR_ERR_NOMEM;
        }
        list_buf = new_buf;

        list_len = sys_listxattr(path, list_buf, (size_t)needed, follow_symlinks);
        if (list_len >= 0) {
            list_buf[list_len] = '\0';
            break;
        }
        int err = errno;
        if (err == ERANGE) {
            continue;
        }
        free(list_buf);
        if (err == ENOTSUP || err == EOPNOTSUPP || err == ENOSYS) {
            return -ENOTSUP;
        }
        if (err == ENOENT) {
            return -ENOENT;
        }
        return KIRA_XATTR_ERR_IO;
    }

    if (list_len <= 0 || list_buf == NULL) {
        free(list_buf);
        return KIRA_XATTR_OK;
    }

    kira_xattr_manifest_t tmp;
    kira_xattr_manifest_init(&tmp);

    size_t pos = 0U;
    while (pos < (size_t)list_len) {
        const char *attr_name = list_buf + pos;
        size_t name_len = strnlen(attr_name, (size_t)list_len - pos);
        pos += name_len + 1U;

        if (name_len == 0U || kira_xattr_classify_ns(attr_name) == KIRA_XATTR_NS_INVALID) {
            continue;
        }

        ssize_t vlen = sys_getxattr(path, attr_name, NULL, 0U, follow_symlinks);
        if (vlen < 0) {
            int err = errno;
            if (err == ENODATA || err == EACCES || err == EPERM) {
                /* Attribute vanished or privileged namespace unreadable by current UID */
                continue;
            }
            if (err == ENOTSUP || err == EOPNOTSUPP || err == ENOSYS) {
                free(list_buf);
                kira_xattr_manifest_free(&tmp);
                return -ENOTSUP;
            }
            free(list_buf);
            kira_xattr_manifest_free(&tmp);
            return KIRA_XATTR_ERR_IO;
        }

        if ((size_t)vlen > KIRA_XATTR_VALUE_MAX) {
            continue;
        }

        uint8_t *vbuf = NULL;
        ssize_t got = 0;
        if (vlen > 0) {
            vbuf = (uint8_t *)malloc((size_t)vlen);
            if (vbuf == NULL) {
                free(list_buf);
                kira_xattr_manifest_free(&tmp);
                return KIRA_XATTR_ERR_NOMEM;
            }
            got = sys_getxattr(path, attr_name, vbuf, (size_t)vlen, follow_symlinks);
            if (got < 0) {
                int err = errno;
                free(vbuf);
                if (err == ENODATA || err == ERANGE || err == EACCES || err == EPERM) {
                    continue;
                }
                free(list_buf);
                kira_xattr_manifest_free(&tmp);
                return (err == ENOTSUP || err == EOPNOTSUPP) ? -ENOTSUP : KIRA_XATTR_ERR_IO;
            }
        }

        int rc = kira_xattr_manifest_set(&tmp, attr_name, vbuf, (size_t)got);
        free(vbuf);
        if (rc != KIRA_XATTR_OK) {
            free(list_buf);
            kira_xattr_manifest_free(&tmp);
            return rc;
        }
    }

    free(list_buf);
    *out_manifest = tmp;
    return KIRA_XATTR_OK;
}
