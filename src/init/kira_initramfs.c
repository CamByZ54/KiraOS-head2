#include "kira_initramfs.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static void safe_copy(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void safe_append(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0U || src == NULL || src[0] == '\0') {
        return;
    }
    size_t cur = strlen(dst);
    if (cur + 1U >= dst_size) {
        return;
    }
    size_t avail = dst_size - cur - 1U;
    size_t slen = strlen(src);
    if (slen > avail) {
        slen = avail;
    }
    memcpy(dst + cur, src, slen);
    dst[cur + slen] = '\0';
}

/* Normalize a POSIX path into a canonical absolute path (e.g. "/a/b"). */
static int normalize_path(const char *raw, char *out, size_t out_size) {
    if (raw == NULL || out == NULL || out_size < 2U || raw[0] == '\0') {
        return KIRA_INITRD_ERR_INVALID;
    }

    const char *segs[64];
    size_t seg_lens[64];
    size_t seg_count = 0U;

    const char *p = raw;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t len = (size_t)(p - start);
        if (len == 1U && start[0] == '.') {
            continue;
        }
        if (len == 2U && start[0] == '.' && start[1] == '.') {
            if (seg_count > 0U) {
                seg_count--;
            }
            continue;
        }
        if (seg_count >= 64U) {
            return KIRA_INITRD_ERR_OVERFLOW;
        }
        segs[seg_count] = start;
        seg_lens[seg_count] = len;
        seg_count++;
    }

    if (seg_count == 0U) {
        out[0] = '/';
        out[1] = '\0';
        return KIRA_INITRD_OK;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < seg_count; i++) {
        if (pos + 1U + seg_lens[i] >= out_size) {
            return KIRA_INITRD_ERR_OVERFLOW;
        }
        out[pos++] = '/';
        memcpy(out + pos, segs[i], seg_lens[i]);
        pos += seg_lens[i];
    }
    out[pos] = '\0';
    return KIRA_INITRD_OK;
}

/* Normalize kernel module name: strip .ko[.zst|.xz|.gz] and convert '-' -> '_'. */
static int normalize_module_name(const char *raw, char *out, size_t out_size) {
    if (raw == NULL || out == NULL || out_size < 2U || raw[0] == '\0') {
        return KIRA_INITRD_ERR_INVALID;
    }

    const char *base = strrchr(raw, '/');
    base = (base != NULL) ? (base + 1) : raw;
    if (base[0] == '\0') {
        return KIRA_INITRD_ERR_INVALID;
    }

    size_t len = strlen(base);
    if (len >= 7U && strcmp(base + len - 7U, ".ko.zst") == 0) {
        len -= 7U;
    } else if (len >= 6U && strcmp(base + len - 6U, ".ko.xz") == 0) {
        len -= 6U;
    } else if (len >= 6U && strcmp(base + len - 6U, ".ko.gz") == 0) {
        len -= 6U;
    } else if (len >= 3U && strcmp(base + len - 3U, ".ko") == 0) {
        len -= 3U;
    }

    if (len == 0U || len >= out_size) {
        return KIRA_INITRD_ERR_OVERFLOW;
    }

    for (size_t i = 0U; i < len; i++) {
        char c = base[i];
        out[i] = (c == '-') ? '_' : c;
    }
    out[len] = '\0';
    return KIRA_INITRD_OK;
}

static bool path_is_kernel_module(const char *path) {
    if (path == NULL) {
        return false;
    }
    bool under_modules = (strncmp(path, "/lib/modules/", 13U) == 0) ||
                         (strncmp(path, "/usr/lib/modules/", 17U) == 0);
    if (!under_modules) {
        return false;
    }
    size_t len = strlen(path);
    if (len >= 7U && strcmp(path + len - 7U, ".ko.zst") == 0) {
        return true;
    }
    if (len >= 6U && strcmp(path + len - 6U, ".ko.xz") == 0) {
        return true;
    }
    if (len >= 6U && strcmp(path + len - 6U, ".ko.gz") == 0) {
        return true;
    }
    if (len >= 3U && strcmp(path + len - 3U, ".ko") == 0) {
        return true;
    }
    return false;
}

static bool manifest_has_module(const kira_initrd_manifest_t *manifest,
                                const char *module_name) {
    char want[KIRA_INITRD_MODNAME_MAX];
    if (normalize_module_name(module_name, want, sizeof(want)) != KIRA_INITRD_OK) {
        return false;
    }

    for (size_t i = 0U; i < manifest->entry_count; i++) {
        const kira_initrd_entry_t *e = &manifest->entries[i];
        uint32_t ftype = e->mode & KIRA_INITRD_IFMT;
        if (ftype != KIRA_INITRD_IFREG && ftype != KIRA_INITRD_IFLNK) {
            continue;
        }
        if (!path_is_kernel_module(e->path)) {
            continue;
        }
        char have[KIRA_INITRD_MODNAME_MAX];
        if (normalize_module_name(e->path, have, sizeof(have)) == KIRA_INITRD_OK &&
            strcmp(have, want) == 0) {
            if (ftype == KIRA_INITRD_IFREG) {
                return true;
            }
            char resolved[KIRA_INITRD_PATH_MAX];
            if (kira_initrd_manifest_resolve_symlink(manifest, e->path,
                                                     resolved, sizeof(resolved)) == KIRA_INITRD_OK) {
                const kira_initrd_entry_t *target = kira_initrd_manifest_find(manifest, resolved);
                if (target != NULL && (target->mode & KIRA_INITRD_IFMT) == KIRA_INITRD_IFREG) {
                    return true;
                }
            }
        }
    }
    return false;
}

static void report_add_finding(kira_initrd_audit_report_t *report,
                               kira_initrd_severity_t severity,
                               uint32_t code,
                               const char *path,
                               const char *message) {
    if (report->finding_count >= KIRA_INITRD_MAX_FINDINGS) {
        return;
    }
    kira_initrd_audit_finding_t *f = &report->findings[report->finding_count++];
    f->severity = severity;
    f->code = code;
    safe_copy(f->path, sizeof(f->path), path != NULL ? path : "");
    safe_copy(f->message, sizeof(f->message), message != NULL ? message : "");
}

int kira_initrd_manifest_init(kira_initrd_manifest_t *manifest,
                              uint64_t memory_budget_bytes) {
    if (manifest == NULL) {
        return KIRA_INITRD_ERR_INVALID;
    }
    memset(manifest, 0, sizeof(*manifest));
    manifest->memory_budget_bytes =
        (memory_budget_bytes > 0U) ? memory_budget_bytes : KIRA_INITRD_DEFAULT_BUDGET_BYTES;
    return KIRA_INITRD_OK;
}

const kira_initrd_entry_t *kira_initrd_manifest_find(
    const kira_initrd_manifest_t *manifest,
    const char *path) {
    if (manifest == NULL || path == NULL) {
        return NULL;
    }
    char norm[KIRA_INITRD_PATH_MAX];
    if (normalize_path(path, norm, sizeof(norm)) != KIRA_INITRD_OK) {
        return NULL;
    }
    for (size_t i = 0U; i < manifest->entry_count; i++) {
        if (strcmp(manifest->entries[i].path, norm) == 0) {
            return &manifest->entries[i];
        }
    }
    return NULL;
}

int kira_initrd_manifest_add_entry(kira_initrd_manifest_t *manifest,
                                   const char *path,
                                   uint32_t mode,
                                   uint32_t uid,
                                   uint32_t gid,
                                   uint64_t size,
                                   const char *link_target) {
    if (manifest == NULL || path == NULL || path[0] == '\0') {
        return KIRA_INITRD_ERR_INVALID;
    }
    if (manifest->entry_count >= KIRA_INITRD_MAX_ENTRIES) {
        return KIRA_INITRD_ERR_OVERFLOW;
    }

    char norm[KIRA_INITRD_PATH_MAX];
    int rc = normalize_path(path, norm, sizeof(norm));
    if (rc != KIRA_INITRD_OK) {
        return rc;
    }

    if (kira_initrd_manifest_find(manifest, norm) != NULL) {
        return KIRA_INITRD_ERR_DUPLICATE;
    }

    uint32_t ftype = mode & KIRA_INITRD_IFMT;
    if (ftype == 0U) {
        return KIRA_INITRD_ERR_INVALID;
    }

    if (ftype == KIRA_INITRD_IFLNK) {
        if (link_target == NULL || link_target[0] == '\0') {
            return KIRA_INITRD_ERR_INVALID;
        }
        if (strlen(link_target) >= KIRA_INITRD_LINK_MAX) {
            return KIRA_INITRD_ERR_OVERFLOW;
        }
    }

    kira_initrd_entry_t *entry = &manifest->entries[manifest->entry_count];
    memset(entry, 0, sizeof(*entry));
    safe_copy(entry->path, sizeof(entry->path), norm);
    entry->mode = mode;
    entry->uid = uid;
    entry->gid = gid;
    entry->size = size;
    if (ftype == KIRA_INITRD_IFLNK) {
        safe_copy(entry->link_target, sizeof(entry->link_target), link_target);
    }
    entry->is_executable =
        (ftype == KIRA_INITRD_IFREG) && ((mode & KIRA_INITRD_EXEC_MASK) != 0U);

    if (UINT64_MAX - manifest->total_uncompressed_bytes < size) {
        manifest->total_uncompressed_bytes = UINT64_MAX;
    } else {
        manifest->total_uncompressed_bytes += size;
    }

    manifest->entry_count++;
    return KIRA_INITRD_OK;
}

int kira_initrd_manifest_add_required_module(kira_initrd_manifest_t *manifest,
                                             const char *module_name) {
    if (manifest == NULL || module_name == NULL || module_name[0] == '\0') {
        return KIRA_INITRD_ERR_INVALID;
    }
    char norm[KIRA_INITRD_MODNAME_MAX];
    int rc = normalize_module_name(module_name, norm, sizeof(norm));
    if (rc != KIRA_INITRD_OK) {
        return rc;
    }

    for (size_t i = 0U; i < manifest->required_module_count; i++) {
        if (strcmp(manifest->required_modules[i], norm) == 0) {
            return KIRA_INITRD_ERR_DUPLICATE;
        }
    }
    if (manifest->required_module_count >= KIRA_INITRD_MAX_REQ_MODULES) {
        return KIRA_INITRD_ERR_OVERFLOW;
    }
    safe_copy(manifest->required_modules[manifest->required_module_count],
              KIRA_INITRD_MODNAME_MAX, norm);
    manifest->required_module_count++;
    return KIRA_INITRD_OK;
}

int kira_initrd_manifest_resolve_symlink(const kira_initrd_manifest_t *manifest,
                                         const char *symlink_path,
                                         char *resolved_out,
                                         size_t resolved_out_size) {
    if (manifest == NULL || symlink_path == NULL ||
        resolved_out == NULL || resolved_out_size < 2U) {
        return KIRA_INITRD_ERR_INVALID;
    }

    char current[KIRA_INITRD_PATH_MAX];
    int rc = normalize_path(symlink_path, current, sizeof(current));
    if (rc != KIRA_INITRD_OK) {
        return rc;
    }

    const kira_initrd_entry_t *entry = kira_initrd_manifest_find(manifest, current);
    if (entry == NULL) {
        return KIRA_INITRD_ERR_NOT_FOUND;
    }

    for (unsigned int depth = 0U; depth <= KIRA_INITRD_SYMLINK_MAX_DEPTH; depth++) {
        if ((entry->mode & KIRA_INITRD_IFMT) != KIRA_INITRD_IFLNK) {
            if (strlen(entry->path) >= resolved_out_size) {
                return KIRA_INITRD_ERR_OVERFLOW;
            }
            safe_copy(resolved_out, resolved_out_size, entry->path);
            return KIRA_INITRD_OK;
        }

        if (depth == KIRA_INITRD_SYMLINK_MAX_DEPTH) {
            return KIRA_INITRD_ERR_LOOP;
        }

        char combined[KIRA_INITRD_PATH_MAX * 2];
        if (entry->link_target[0] == '/') {
            safe_copy(combined, sizeof(combined), entry->link_target);
        } else {
            const char *last_slash = strrchr(entry->path, '/');
            size_t dir_len = (last_slash != NULL && last_slash != entry->path)
                                 ? (size_t)(last_slash - entry->path)
                                 : 1U;
            size_t target_len = strlen(entry->link_target);
            if (dir_len + 1U + target_len >= sizeof(combined)) {
                return KIRA_INITRD_ERR_OVERFLOW;
            }
            memcpy(combined, entry->path, dir_len);
            if (dir_len == 1U && combined[0] == '/') {
                memcpy(combined + 1U, entry->link_target, target_len + 1U);
            } else {
                combined[dir_len] = '/';
                memcpy(combined + dir_len + 1U, entry->link_target, target_len + 1U);
            }
        }

        char next_path[KIRA_INITRD_PATH_MAX];
        rc = normalize_path(combined, next_path, sizeof(next_path));
        if (rc != KIRA_INITRD_OK) {
            return rc;
        }

        entry = kira_initrd_manifest_find(manifest, next_path);
        if (entry == NULL) {
            return KIRA_INITRD_ERR_NOT_FOUND;
        }
    }

    return KIRA_INITRD_ERR_LOOP;
}

static void check_mandatory_dir(const kira_initrd_manifest_t *manifest,
                                kira_initrd_audit_report_t *report,
                                const char *dir_path,
                                uint32_t err_flag) {
    const kira_initrd_entry_t *e = kira_initrd_manifest_find(manifest, dir_path);
    if (e == NULL) {
        report->error_flags |= err_flag;
        report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR, err_flag,
                           dir_path, "Mandatory early-boot mountpoint directory missing");
    } else if ((e->mode & KIRA_INITRD_IFMT) != KIRA_INITRD_IFDIR) {
        report->error_flags |= err_flag;
        report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR, err_flag,
                           dir_path, "Mandatory early-boot path is not a directory");
    }
}

int kira_initrd_audit(const kira_initrd_manifest_t *manifest,
                      kira_initrd_audit_report_t *report) {
    if (manifest == NULL || report == NULL) {
        return KIRA_INITRD_ERR_INVALID;
    }

    memset(report, 0, sizeof(*report));
    report->total_entries = manifest->entry_count;
    report->total_uncompressed_bytes = manifest->total_uncompressed_bytes;
    report->memory_budget_bytes = manifest->memory_budget_bytes;

    for (size_t i = 0U; i < manifest->entry_count; i++) {
        uint32_t ftype = manifest->entries[i].mode & KIRA_INITRD_IFMT;
        if (ftype == KIRA_INITRD_IFREG) {
            report->file_count++;
        } else if (ftype == KIRA_INITRD_IFDIR) {
            report->dir_count++;
        } else if (ftype == KIRA_INITRD_IFLNK) {
            report->symlink_count++;
        }
    }

    /* 1. Verify /init exists, is regular file (S_ISREG, rejecting symlinks), is executable, and has mode 0755 */
    const kira_initrd_entry_t *init_entry = kira_initrd_manifest_find(manifest, "/init");
    if (init_entry == NULL) {
        report->error_flags |= KIRA_INITRD_AUDIT_ERR_MISSING_INIT;
        report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                           KIRA_INITRD_AUDIT_ERR_MISSING_INIT,
                           "/init", "Mandatory /init entry is missing from initramfs");
    } else {
        uint32_t ftype = init_entry->mode & KIRA_INITRD_IFMT;
        uint32_t perms = init_entry->mode & KIRA_INITRD_PERM_MASK;
        if (ftype != KIRA_INITRD_IFREG) {
            report->error_flags |= KIRA_INITRD_AUDIT_ERR_INIT_NOT_REG;
            report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                               KIRA_INITRD_AUDIT_ERR_INIT_NOT_REG,
                               "/init", "/init must be a regular executable file (symlinks rejected)");
        } else if (!init_entry->is_executable || perms != KIRA_INITRD_INIT_MODE) {
            report->error_flags |= KIRA_INITRD_AUDIT_ERR_INIT_PERM;
            report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                               KIRA_INITRD_AUDIT_ERR_INIT_PERM,
                               "/init", "/init must be executable with exact mode 0755");
        }
        if (init_entry->uid != 0U) {
            report->warning_flags |= KIRA_INITRD_AUDIT_WARN_INIT_NONROOT_UID;
            report_add_finding(report, KIRA_INITRD_SEVERITY_WARN,
                               KIRA_INITRD_AUDIT_WARN_INIT_NONROOT_UID,
                               "/init", "/init is not owned by uid 0 (root)");
        }
    }

    /* 2. Verify mandatory directories: /dev, /proc, /sys, /run, /newroot */
    check_mandatory_dir(manifest, report, "/dev", KIRA_INITRD_AUDIT_ERR_MISSING_DEV);
    check_mandatory_dir(manifest, report, "/proc", KIRA_INITRD_AUDIT_ERR_MISSING_PROC);
    check_mandatory_dir(manifest, report, "/sys", KIRA_INITRD_AUDIT_ERR_MISSING_SYS);
    check_mandatory_dir(manifest, report, "/run", KIRA_INITRD_AUDIT_ERR_MISSING_RUN);
    check_mandatory_dir(manifest, report, "/newroot", KIRA_INITRD_AUDIT_ERR_MISSING_NEWROOT);

    /* Advisory warnings for early console & null device nodes */
    if (kira_initrd_manifest_find(manifest, "/dev/console") == NULL) {
        report->warning_flags |= KIRA_INITRD_AUDIT_WARN_NO_DEV_CONSOLE;
        report_add_finding(report, KIRA_INITRD_SEVERITY_WARN,
                           KIRA_INITRD_AUDIT_WARN_NO_DEV_CONSOLE,
                           "/dev/console", "Static /dev/console node absent (relying on devtmpfs)");
    }
    if (kira_initrd_manifest_find(manifest, "/dev/null") == NULL) {
        report->warning_flags |= KIRA_INITRD_AUDIT_WARN_NO_DEV_NULL;
        report_add_finding(report, KIRA_INITRD_SEVERITY_WARN,
                           KIRA_INITRD_AUDIT_WARN_NO_DEV_NULL,
                           "/dev/null", "Static /dev/null node absent (relying on devtmpfs)");
    }

    /* 3. Verify zero broken symlink targets and zero symlink loops */
    for (size_t i = 0U; i < manifest->entry_count; i++) {
        const kira_initrd_entry_t *e = &manifest->entries[i];
        if ((e->mode & KIRA_INITRD_IFMT) != KIRA_INITRD_IFLNK) {
            continue;
        }
        char resolved[KIRA_INITRD_PATH_MAX];
        int rc = kira_initrd_manifest_resolve_symlink(manifest, e->path,
                                                      resolved, sizeof(resolved));
        if (rc == KIRA_INITRD_ERR_LOOP) {
            report->broken_symlink_count++;
            report->error_flags |= KIRA_INITRD_AUDIT_ERR_SYMLINK_LOOP;
            report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                               KIRA_INITRD_AUDIT_ERR_SYMLINK_LOOP,
                               e->path, "Symlink resolution exceeded max depth (cycle detected)");
        } else if (rc != KIRA_INITRD_OK) {
            report->broken_symlink_count++;
            report->error_flags |= KIRA_INITRD_AUDIT_ERR_BROKEN_SYMLINK;
            char msg[KIRA_INITRD_MSG_MAX];
            safe_copy(msg, sizeof(msg), "Broken symlink target: ");
            safe_append(msg, sizeof(msg), e->link_target);
            report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                               KIRA_INITRD_AUDIT_ERR_BROKEN_SYMLINK,
                               e->path, msg);
        }
    }

    /* 4. Verify total uncompressed size within memory budget */
    if (manifest->memory_budget_bytes > 0U &&
        manifest->total_uncompressed_bytes > manifest->memory_budget_bytes) {
        report->error_flags |= KIRA_INITRD_AUDIT_ERR_BUDGET_EXCEEDED;
        char msg[KIRA_INITRD_MSG_MAX];
        snprintf(msg, sizeof(msg),
                 "Uncompressed size (%llu bytes) exceeds memory budget (%llu bytes)",
                 (unsigned long long)manifest->total_uncompressed_bytes,
                 (unsigned long long)manifest->memory_budget_bytes);
        report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                           KIRA_INITRD_AUDIT_ERR_BUDGET_EXCEEDED,
                           "/", msg);
    }

    /* 5. Verify required kernel modules / drivers are present */
    for (size_t i = 0U; i < manifest->required_module_count; i++) {
        const char *mod = manifest->required_modules[i];
        if (!manifest_has_module(manifest, mod)) {
            report->missing_module_count++;
            report->error_flags |= KIRA_INITRD_AUDIT_ERR_MISSING_MODULE;
            char msg[KIRA_INITRD_MSG_MAX];
            snprintf(msg, sizeof(msg),
                     "Required kernel module/driver '%s' not found under /lib/modules/",
                     mod);
            report_add_finding(report, KIRA_INITRD_SEVERITY_ERROR,
                               KIRA_INITRD_AUDIT_ERR_MISSING_MODULE,
                               mod, msg);
        }
    }

    report->boot_ready = (report->error_flags == KIRA_INITRD_AUDIT_OK);
    return KIRA_INITRD_OK;
}

static bool parse_bool_token(const char *val, bool *out) {
    if (val == NULL || out == NULL) {
        return false;
    }
    if (strcmp(val, "1") == 0 || strcmp(val, "true") == 0 ||
        strcmp(val, "yes") == 0 || strcmp(val, "enforce") == 0) {
        *out = true;
        return true;
    }
    if (strcmp(val, "0") == 0 || strcmp(val, "false") == 0 ||
        strcmp(val, "no") == 0 || strcmp(val, "off") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool parse_u32(const char *s, uint32_t *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return false;
    }
    uint64_t acc = 0U;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
        acc = acc * 10U + (uint64_t)(s[i] - '0');
        if (acc > UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)acc;
    return true;
}

/* Strictly validate dm-verity SHA-256 root hash: exactly 64 hex characters. */
static bool is_valid_sha256_hex(const char *s) {
    if (s == NULL) {
        return false;
    }
    size_t len = 0U;
    for (; s[len] != '\0'; len++) {
        if (len >= KIRA_INITRD_ROOTHASH_LEN) {
            return false;
        }
        if (!isxdigit((unsigned char)s[len])) {
            return false;
        }
    }
    return len == KIRA_INITRD_ROOTHASH_LEN;
}

static int plan_append_step(kira_initrd_switch_root_plan_t *plan,
                            kira_initrd_step_action_t action,
                            const char *source,
                            const char *target,
                            const char *fstype,
                            const char *options,
                            uint32_t timeout_sec) {
    if (plan->step_count >= KIRA_INITRD_MAX_PLAN_STEPS) {
        return KIRA_INITRD_ERR_OVERFLOW;
    }
    kira_initrd_plan_step_t *st = &plan->steps[plan->step_count];
    memset(st, 0, sizeof(*st));
    st->order = (uint32_t)(plan->step_count + 1U);
    st->action = action;
    safe_copy(st->source, sizeof(st->source), source);
    safe_copy(st->target, sizeof(st->target), target);
    safe_copy(st->fstype, sizeof(st->fstype), fstype);
    safe_copy(st->options, sizeof(st->options), options);
    st->timeout_sec = timeout_sec;
    plan->step_count++;
    return KIRA_INITRD_OK;
}

static bool flags_contain_key(const char *flags, const char *key) {
    if (flags == NULL || key == NULL || flags[0] == '\0') {
        return false;
    }
    size_t klen = strlen(key);
    const char *p = flags;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);
        if (len >= klen && strncmp(p, key, klen) == 0 &&
            (len == klen || p[klen] == '=')) {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }
    return false;
}

int kira_initrd_parse_cmdline(const char *cmdline,
                              kira_initrd_switch_root_plan_t *plan) {
    if (cmdline == NULL || plan == NULL) {
        return KIRA_INITRD_ERR_INVALID;
    }

    memset(plan, 0, sizeof(*plan));
    plan->cmdline.read_only = true;
    safe_copy(plan->cmdline.init_path, sizeof(plan->cmdline.init_path),
              KIRA_INITRD_DEFAULT_INIT);
    safe_copy(plan->newroot_path, sizeof(plan->newroot_path), "/newroot");
    safe_copy(plan->target_init, sizeof(plan->target_init),
              KIRA_INITRD_DEFAULT_INIT);

    const char *p = cmdline;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        char tok[KIRA_INITRD_FLAGS_MAX + 64];
        size_t tlen = 0U;
        bool in_quotes = false;

        while (*p != '\0') {
            if (*p == '"') {
                in_quotes = !in_quotes;
                p++;
                continue;
            }
            if (!in_quotes && isspace((unsigned char)*p)) {
                break;
            }
            if (tlen + 1U >= sizeof(tok)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Kernel cmdline token exceeds maximum length");
                return KIRA_INITRD_ERR_OVERFLOW;
            }
            tok[tlen++] = *p++;
        }

        if (in_quotes) {
            safe_copy(plan->error_msg, sizeof(plan->error_msg),
                      "Unterminated double quote in kernel cmdline");
            return KIRA_INITRD_ERR_SYNTAX;
        }
        tok[tlen] = '\0';
        plan->cmdline.token_count++;

        if (strcmp(tok, "ro") == 0) {
            plan->cmdline.read_only = true;
            continue;
        }
        if (strcmp(tok, "rw") == 0) {
            plan->cmdline.read_only = false;
            continue;
        }
        if (strcmp(tok, "quiet") == 0) {
            plan->cmdline.quiet = true;
            continue;
        }
        if (strcmp(tok, "debug") == 0) {
            plan->cmdline.debug = true;
            continue;
        }
        if (strcmp(tok, "rd.debug") == 0) {
            plan->cmdline.rd_debug = true;
            continue;
        }
        if (strcmp(tok, "rd.shell") == 0) {
            plan->cmdline.rd_shell = true;
            continue;
        }
        if (strcmp(tok, "rootwait") == 0) {
            plan->cmdline.rootwait = true;
            continue;
        }

        char *eq = strchr(tok, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        const char *key = tok;
        const char *val = eq + 1;

        if (strcmp(key, "root") == 0) {
            if (val[0] == '\0') {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Empty root= parameter on kernel cmdline");
                return KIRA_INITRD_ERR_SYNTAX;
            }
            safe_copy(plan->cmdline.root_raw, sizeof(plan->cmdline.root_raw), val);
            if (strncmp(val, "UUID=", 5U) == 0 && val[5] != '\0') {
                plan->cmdline.root_kind = KIRA_INITRD_ROOT_UUID;
                safe_copy(plan->cmdline.root_value, sizeof(plan->cmdline.root_value), val + 5);
            } else if (strncmp(val, "PARTUUID=", 9U) == 0 && val[9] != '\0') {
                plan->cmdline.root_kind = KIRA_INITRD_ROOT_PARTUUID;
                safe_copy(plan->cmdline.root_value, sizeof(plan->cmdline.root_value), val + 9);
            } else if (strncmp(val, "LABEL=", 6U) == 0 && val[6] != '\0') {
                plan->cmdline.root_kind = KIRA_INITRD_ROOT_LABEL;
                safe_copy(plan->cmdline.root_value, sizeof(plan->cmdline.root_value), val + 6);
            } else if (strncmp(val, "PARTLABEL=", 10U) == 0 && val[10] != '\0') {
                plan->cmdline.root_kind = KIRA_INITRD_ROOT_PARTLABEL;
                safe_copy(plan->cmdline.root_value, sizeof(plan->cmdline.root_value), val + 10);
            } else if (val[0] == '/') {
                plan->cmdline.root_kind = KIRA_INITRD_ROOT_DEVICE;
                safe_copy(plan->cmdline.root_value, sizeof(plan->cmdline.root_value), val);
            } else {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Unsupported root= specifier");
                return KIRA_INITRD_ERR_SYNTAX;
            }
        } else if (strcmp(key, "rootfstype") == 0) {
            if (val[0] == '\0') {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Empty rootfstype= parameter");
                return KIRA_INITRD_ERR_SYNTAX;
            }
            safe_copy(plan->cmdline.rootfstype, sizeof(plan->cmdline.rootfstype), val);
        } else if (strcmp(key, "rootflags") == 0) {
            safe_copy(plan->cmdline.rootflags, sizeof(plan->cmdline.rootflags), val);
        } else if (strcmp(key, "roothash") == 0) {
            if (!is_valid_sha256_hex(val)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid roothash= value (expected strictly 64 hex characters)");
                return KIRA_INITRD_ERR_SYNTAX;
            }
            safe_copy(plan->cmdline.roothash, sizeof(plan->cmdline.roothash), val);
            plan->cmdline.has_roothash = true;
            plan->cmdline.kira_verity = true;
        } else if (strcmp(key, "init") == 0) {
            if (val[0] != '/') {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "init= path must be an absolute path");
                return KIRA_INITRD_ERR_SYNTAX;
            }
            safe_copy(plan->cmdline.init_path, sizeof(plan->cmdline.init_path), val);
            safe_copy(plan->target_init, sizeof(plan->target_init), val);
        } else if (strcmp(key, "console") == 0) {
            safe_copy(plan->cmdline.console, sizeof(plan->cmdline.console), val);
        } else if (strcmp(key, "rootdelay") == 0) {
            uint32_t delay = 0U;
            if (!parse_u32(val, &delay)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid rootdelay= integer value");
                return KIRA_INITRD_ERR_SYNTAX;
            }
            plan->cmdline.rootdelay_sec = delay;
        } else if (strcmp(key, "kira.slot") == 0) {
            if (strcmp(val, "A") == 0 || strcmp(val, "a") == 0) {
                plan->cmdline.slot = KIRA_INITRD_SLOT_A;
            } else if (strcmp(val, "B") == 0 || strcmp(val, "b") == 0) {
                plan->cmdline.slot = KIRA_INITRD_SLOT_B;
            } else {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid kira.slot= value (expected A or B)");
                return KIRA_INITRD_ERR_SYNTAX;
            }
        } else if (strcmp(key, "kira.verity") == 0) {
            if (!parse_bool_token(val, &plan->cmdline.kira_verity)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid kira.verity= boolean value");
                return KIRA_INITRD_ERR_SYNTAX;
            }
        } else if (strcmp(key, "kira.recovery") == 0) {
            if (!parse_bool_token(val, &plan->cmdline.kira_recovery)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid kira.recovery= boolean value");
                return KIRA_INITRD_ERR_SYNTAX;
            }
        } else if (strcmp(key, "kira.overlay") == 0) {
            if (!parse_bool_token(val, &plan->cmdline.kira_overlay)) {
                safe_copy(plan->error_msg, sizeof(plan->error_msg),
                          "Invalid kira.overlay= boolean value");
                return KIRA_INITRD_ERR_SYNTAX;
            }
        }
    }

    if (plan->cmdline.root_kind == KIRA_INITRD_ROOT_NONE) {
        safe_copy(plan->error_msg, sizeof(plan->error_msg),
                  "Missing required root= parameter on kernel cmdline");
        return KIRA_INITRD_ERR_SYNTAX;
    }

    /* Fail closed: kira.verity enforcement requires a valid 64-hex roothash= */
    if (plan->cmdline.kira_verity &&
        (!plan->cmdline.has_roothash || !is_valid_sha256_hex(plan->cmdline.roothash))) {
        plan->valid = false;
        safe_copy(plan->error_msg, sizeof(plan->error_msg),
                  "kira.verity enabled without a valid 64-hex roothash=");
        return KIRA_INITRD_ERR_SYNTAX;
    }

    /* Fail closed: dm-verity verified root cannot be combined with rw */
    if (plan->cmdline.kira_verity &&
        (!plan->cmdline.read_only || flags_contain_key(plan->cmdline.rootflags, "rw"))) {
        plan->valid = false;
        safe_copy(plan->error_msg, sizeof(plan->error_msg),
                  "kira.verity cannot be combined with rw root mount");
        return KIRA_INITRD_ERR_SYNTAX;
    }

    int rc = KIRA_INITRD_OK;

    /* Build deterministic early-boot & switch_root mount plan */
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOUNT_PSEUDO,
                          "devtmpfs", "/dev", "devtmpfs", "mode=0755,nosuid", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOUNT_PSEUDO,
                          "proc", "/proc", "proc", "nosuid,noexec,nodev", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOUNT_PSEUDO,
                          "sysfs", "/sys", "sysfs", "nosuid,noexec,nodev", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOUNT_PSEUDO,
                          "tmpfs", "/run", "tmpfs", "mode=0755,nosuid,nodev", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }

    if (plan->cmdline.rootfstype[0] != '\0') {
        rc = plan_append_step(plan, KIRA_INITRD_STEP_MODPROBE,
                              plan->cmdline.rootfstype, "/lib/modules",
                              plan->cmdline.rootfstype, "required", 0U);
        if (rc != KIRA_INITRD_OK) {
            goto step_overflow;
        }
    }

    if (plan->cmdline.rootwait || plan->cmdline.rootdelay_sec > 0U) {
        rc = plan_append_step(plan, KIRA_INITRD_STEP_WAIT_ROOT,
                              plan->cmdline.root_raw, "/dev",
                              "",
                              plan->cmdline.rootwait ? "rootwait" : "rootdelay",
                              plan->cmdline.rootdelay_sec);
        if (rc != KIRA_INITRD_OK) {
            goto step_overflow;
        }
    }

    /* Compose deterministic root mount options */
    char root_opts[KIRA_INITRD_FLAGS_MAX];
    safe_copy(root_opts, sizeof(root_opts), plan->cmdline.read_only ? "ro" : "rw");

    if (plan->cmdline.rootflags[0] != '\0') {
        safe_append(root_opts, sizeof(root_opts), ",");
        safe_append(root_opts, sizeof(root_opts), plan->cmdline.rootflags);
    }

    /* For Btrfs A/B slots, bind deterministic slot subvolume if not overridden */
    if (strcmp(plan->cmdline.rootfstype, "btrfs") == 0 &&
        plan->cmdline.slot != KIRA_INITRD_SLOT_UNSPECIFIED &&
        !flags_contain_key(plan->cmdline.rootflags, "subvol")) {
        safe_append(root_opts, sizeof(root_opts),
                    (plan->cmdline.slot == KIRA_INITRD_SLOT_A)
                        ? ",subvol=@slot_a"
                        : ",subvol=@slot_b");
    }

    const char *fstype = (plan->cmdline.rootfstype[0] != '\0')
                             ? plan->cmdline.rootfstype
                             : "auto";

    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOUNT_ROOT,
                          plan->cmdline.root_raw, plan->newroot_path,
                          fstype, root_opts, 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }

    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOVE_MOUNT,
                          "/dev", "/newroot/dev", "", "MS_MOVE", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOVE_MOUNT,
                          "/proc", "/newroot/proc", "", "MS_MOVE", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOVE_MOUNT,
                          "/sys", "/newroot/sys", "", "MS_MOVE", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }
    rc = plan_append_step(plan, KIRA_INITRD_STEP_MOVE_MOUNT,
                          "/run", "/newroot/run", "", "MS_MOVE", 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }

    char switch_opts[KIRA_INITRD_FLAGS_MAX];
    snprintf(switch_opts, sizeof(switch_opts),
             "slot=%s,quiet=%u,verity=%u,roothash=%u,recovery=%u",
             kira_initrd_slot_str(plan->cmdline.slot),
             plan->cmdline.quiet ? 1U : 0U,
             plan->cmdline.kira_verity ? 1U : 0U,
             plan->cmdline.has_roothash ? 1U : 0U,
             plan->cmdline.kira_recovery ? 1U : 0U);

    rc = plan_append_step(plan, KIRA_INITRD_STEP_SWITCH_ROOT,
                          plan->newroot_path, plan->target_init,
                          "", switch_opts, 0U);
    if (rc != KIRA_INITRD_OK) {
        goto step_overflow;
    }

    plan->valid = true;
    return KIRA_INITRD_OK;

step_overflow:
    plan->valid = false;
    safe_copy(plan->error_msg, sizeof(plan->error_msg),
              "switch_root plan exceeds maximum step capacity");
    return rc;
}

int kira_initrd_validate_plan(const kira_initrd_manifest_t *manifest,
                              const kira_initrd_switch_root_plan_t *plan,
                              char *err_buf,
                              size_t err_buf_size) {
    if (manifest == NULL || plan == NULL) {
        return KIRA_INITRD_ERR_INVALID;
    }
    if (err_buf != NULL && err_buf_size > 0U) {
        err_buf[0] = '\0';
    }
    if (!plan->valid) {
        safe_copy(err_buf, err_buf_size, "switch_root plan is not valid");
        return KIRA_INITRD_ERR_INVALID;
    }

    if (plan->cmdline.kira_verity &&
        (!plan->cmdline.has_roothash || !is_valid_sha256_hex(plan->cmdline.roothash))) {
        safe_copy(err_buf, err_buf_size,
                  "kira.verity enabled without a valid 64-hex roothash=");
        return KIRA_INITRD_ERR_INVALID;
    }

    if (plan->cmdline.kira_verity &&
        (!plan->cmdline.read_only || flags_contain_key(plan->cmdline.rootflags, "rw"))) {
        safe_copy(err_buf, err_buf_size,
                  "kira.verity cannot be combined with rw root mount");
        return KIRA_INITRD_ERR_INVALID;
    }

    kira_initrd_audit_report_t report;
    kira_initrd_audit(manifest, &report);
    if (!report.boot_ready) {
        safe_copy(err_buf, err_buf_size,
                  "initramfs manifest failed boot-readiness audit");
        return KIRA_INITRD_ERR_AUDIT_FAIL;
    }

    if (plan->cmdline.rootfstype[0] != '\0' &&
        strcmp(plan->cmdline.rootfstype, "auto") != 0) {
        if (!manifest_has_module(manifest, plan->cmdline.rootfstype)) {
            if (err_buf != NULL && err_buf_size > 0U) {
                snprintf(err_buf, err_buf_size,
                         "rootfstype '%s' kernel module missing from initramfs",
                         plan->cmdline.rootfstype);
            }
            return KIRA_INITRD_ERR_NOT_FOUND;
        }
    }

    if (plan->cmdline.kira_verity) {
        if (!manifest_has_module(manifest, "dm_verity")) {
            if (err_buf != NULL && err_buf_size > 0U) {
                snprintf(err_buf, err_buf_size,
                         "verified boot requires 'dm_verity' kernel module in initramfs");
            }
            return KIRA_INITRD_ERR_NOT_FOUND;
        }
        if (!manifest_has_module(manifest, "overlay")) {
            if (err_buf != NULL && err_buf_size > 0U) {
                snprintf(err_buf, err_buf_size,
                         "verified boot requires 'overlay' kernel module in initramfs");
            }
            return KIRA_INITRD_ERR_NOT_FOUND;
        }
    }

    return KIRA_INITRD_OK;
}

int kira_initrd_format_plan(const kira_initrd_switch_root_plan_t *plan,
                            char *out_buf,
                            size_t out_buf_size) {
    if (plan == NULL || out_buf == NULL || out_buf_size == 0U) {
        return KIRA_INITRD_ERR_INVALID;
    }
    if (!plan->valid) {
        safe_copy(out_buf, out_buf_size, "INVALID PLAN");
        return KIRA_INITRD_ERR_INVALID;
    }

    size_t pos = 0U;
    int n;
    if (plan->cmdline.has_roothash) {
        n = snprintf(out_buf + pos, out_buf_size - pos,
                     "switch_root plan (root=%s [%s], fstype=%s, slot=%s, mode=%s, roothash=%s):\n",
                     plan->cmdline.root_raw,
                     kira_initrd_root_kind_str(plan->cmdline.root_kind),
                     plan->cmdline.rootfstype[0] ? plan->cmdline.rootfstype : "auto",
                     kira_initrd_slot_str(plan->cmdline.slot),
                     plan->cmdline.read_only ? "ro" : "rw",
                     plan->cmdline.roothash);
    } else {
        n = snprintf(out_buf + pos, out_buf_size - pos,
                     "switch_root plan (root=%s [%s], fstype=%s, slot=%s, mode=%s):\n",
                     plan->cmdline.root_raw,
                     kira_initrd_root_kind_str(plan->cmdline.root_kind),
                     plan->cmdline.rootfstype[0] ? plan->cmdline.rootfstype : "auto",
                     kira_initrd_slot_str(plan->cmdline.slot),
                     plan->cmdline.read_only ? "ro" : "rw");
    }
    if (n < 0 || (size_t)n >= out_buf_size - pos) {
        return KIRA_INITRD_ERR_OVERFLOW;
    }
    pos += (size_t)n;

    for (size_t i = 0U; i < plan->step_count; i++) {
        const kira_initrd_plan_step_t *st = &plan->steps[i];
        n = snprintf(out_buf + pos, out_buf_size - pos,
                     "  %u. [%s] %s -> %s (fstype=%s, opts=%s)\n",
                     st->order,
                     kira_initrd_step_action_str(st->action),
                     st->source,
                     st->target,
                     st->fstype[0] ? st->fstype : "-",
                     st->options[0] ? st->options : "-");
        if (n < 0 || (size_t)n >= out_buf_size - pos) {
            return KIRA_INITRD_ERR_OVERFLOW;
        }
        pos += (size_t)n;
    }

    return KIRA_INITRD_OK;
}

const char *kira_initrd_root_kind_str(kira_initrd_root_kind_t kind) {
    switch (kind) {
        case KIRA_INITRD_ROOT_DEVICE:    return "DEVICE";
        case KIRA_INITRD_ROOT_UUID:      return "UUID";
        case KIRA_INITRD_ROOT_PARTUUID:  return "PARTUUID";
        case KIRA_INITRD_ROOT_LABEL:     return "LABEL";
        case KIRA_INITRD_ROOT_PARTLABEL: return "PARTLABEL";
        case KIRA_INITRD_ROOT_NONE:
        default:                         return "NONE";
    }
}

const char *kira_initrd_slot_str(kira_initrd_slot_t slot) {
    switch (slot) {
        case KIRA_INITRD_SLOT_A:           return "A";
        case KIRA_INITRD_SLOT_B:           return "B";
        case KIRA_INITRD_SLOT_UNSPECIFIED:
        default:                           return "UNSPECIFIED";
    }
}

const char *kira_initrd_step_action_str(kira_initrd_step_action_t action) {
    switch (action) {
        case KIRA_INITRD_STEP_MOUNT_PSEUDO: return "MOUNT_PSEUDO";
        case KIRA_INITRD_STEP_MODPROBE:     return "MODPROBE";
        case KIRA_INITRD_STEP_WAIT_ROOT:    return "WAIT_ROOT";
        case KIRA_INITRD_STEP_MOUNT_ROOT:   return "MOUNT_ROOT";
        case KIRA_INITRD_STEP_MOVE_MOUNT:   return "MOVE_MOUNT";
        case KIRA_INITRD_STEP_SWITCH_ROOT:  return "SWITCH_ROOT";
        default:                            return "UNKNOWN";
    }
}
