#define _POSIX_C_SOURCE 200809L

#include "kira_apps.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char ascii_tolower(char c) {
    return (char)tolower((unsigned char)c);
}

static bool is_word_sep(char c) {
    return c == ' ' || c == '-' || c == '_' || c == '.' || c == '/' || c == ';';
}

static int ci_strcmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = (unsigned char)ascii_tolower(*a);
        unsigned char cb = (unsigned char)ascii_tolower(*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)ascii_tolower(*a) - (int)(unsigned char)ascii_tolower(*b);
}

static int ci_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)ascii_tolower(a[i]);
        unsigned char cb = (unsigned char)ascii_tolower(b[i]);
        if (ca != cb || a[i] == '\0' || b[i] == '\0') {
            return (int)ca - (int)cb;
        }
    }
    return 0;
}

static const char *ci_strstr(const char *haystack, const char *needle) {
    if (needle[0] == '\0') {
        return haystack;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p != '\0'; p++) {
        if (ci_strncmp(p, needle, nlen) == 0) {
            return p;
        }
    }
    return NULL;
}

static void copy_trimmed_slice(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst_cap == 0) {
        return;
    }
    size_t start = 0;
    while (start < src_len && (src[start] == ' ' || src[start] == '\t')) {
        start++;
    }
    size_t end = src_len;
    while (end > start && (src[end - 1] == ' ' || src[end - 1] == '\t' ||
                           src[end - 1] == '\r' || src[end - 1] == '\n')) {
        end--;
    }
    size_t len = end - start;
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    if (len > 0) {
        memcpy(dst, src + start, len);
    }
    dst[len] = '\0';
}

static void copy_cstr(char *dst, size_t dst_cap, const char *src) {
    if (dst_cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    copy_trimmed_slice(dst, dst_cap, src, strlen(src));
}

static bool parse_bool_value(const char *val) {
    if (val == NULL) {
        return false;
    }
    return ci_strcmp(val, "true") == 0 ||
           strcmp(val, "1") == 0 ||
           ci_strcmp(val, "yes") == 0;
}

static bool has_suffix(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t suflen = strlen(suffix);
    if (slen < suflen) {
        return false;
    }
    return strcmp(str + (slen - suflen), suffix) == 0;
}

static void slugify_id(char *dst, size_t dst_cap, const char *src) {
    if (dst_cap == 0) {
        return;
    }
    size_t out = 0;
    bool prev_dash = true;
    for (size_t i = 0; src[i] != '\0' && out + 1 < dst_cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isalnum(c)) {
            dst[out++] = (char)tolower(c);
            prev_dash = false;
        } else if (!prev_dash && (c == ' ' || c == '-' || c == '_' || c == '.')) {
            dst[out++] = '-';
            prev_dash = true;
        }
    }
    while (out > 0 && dst[out - 1] == '-') {
        out--;
    }
    dst[out] = '\0';
}

void kira_apps_registry_init(kira_app_registry_t *reg) {
    if (reg == NULL) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
}

void kira_apps_entry_init(kira_app_entry_t *entry) {
    if (entry == NULL) {
        return;
    }
    memset(entry, 0, sizeof(*entry));
    entry->source = KIRA_APP_SOURCE_DESKTOP;
}

int kira_apps_parse_desktop_buffer(const char *buf,
                                   size_t buf_len,
                                   const char *fallback_id,
                                   kira_app_entry_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    kira_apps_entry_init(out);

    size_t pos = 0;
    /* Strip UTF-8 BOM if present. */
    if (buf_len >= 3 &&
        (unsigned char)buf[0] == 0xEF &&
        (unsigned char)buf[1] == 0xBB &&
        (unsigned char)buf[2] == 0xBF) {
        pos = 3;
    }

    bool seen_entry_section = false;
    bool in_entry_section = false;
    bool is_kira_section = false;
    bool has_type = false;
    bool type_is_application = true;

    while (pos < buf_len) {
        size_t line_start = pos;
        while (pos < buf_len && buf[pos] != '\n') {
            pos++;
        }
        size_t line_end = pos;
        if (pos < buf_len && buf[pos] == '\n') {
            pos++;
        }

        /* Trim leading/trailing whitespace on the line. */
        while (line_start < line_end &&
               (buf[line_start] == ' ' || buf[line_start] == '\t')) {
            line_start++;
        }
        while (line_end > line_start &&
               (buf[line_end - 1] == ' ' || buf[line_end - 1] == '\t' ||
                buf[line_end - 1] == '\r')) {
            line_end--;
        }

        if (line_start == line_end || buf[line_start] == '#') {
            continue;
        }

        /* Section header: [Section Name] */
        if (buf[line_start] == '[' && buf[line_end - 1] == ']') {
            char section[64];
            copy_trimmed_slice(section, sizeof(section),
                               buf + line_start + 1,
                               (line_end - line_start) - 2);
            if (strcmp(section, "Desktop Entry") == 0) {
                seen_entry_section = true;
                in_entry_section = true;
            } else if (strcmp(section, "Kira App") == 0) {
                seen_entry_section = true;
                in_entry_section = true;
                is_kira_section = true;
            } else {
                in_entry_section = false;
            }
            continue;
        }

        if (!in_entry_section) {
            continue;
        }

        /* Find '=' separator. */
        const char *eq = memchr(buf + line_start, '=', line_end - line_start);
        if (eq == NULL) {
            continue;
        }

        size_t key_len = (size_t)(eq - (buf + line_start));
        const char *val_ptr = eq + 1;
        size_t val_len = (size_t)((buf + line_end) - val_ptr);

        char key[64];
        copy_trimmed_slice(key, sizeof(key), buf + line_start, key_len);

        char val[KIRA_APPS_EXEC_MAX];
        copy_trimmed_slice(val, sizeof(val), val_ptr, val_len);

        if (strcmp(key, "Name") == 0) {
            copy_cstr(out->name, sizeof(out->name), val);
        } else if (strcmp(key, "Exec") == 0) {
            copy_cstr(out->exec_cmd, sizeof(out->exec_cmd), val);
        } else if (strcmp(key, "Icon") == 0) {
            copy_cstr(out->icon, sizeof(out->icon), val);
        } else if (strcmp(key, "Categories") == 0) {
            copy_cstr(out->categories, sizeof(out->categories), val);
        } else if (strcmp(key, "Comment") == 0) {
            copy_cstr(out->comment, sizeof(out->comment), val);
        } else if (strcmp(key, "NoDisplay") == 0) {
            out->no_display = parse_bool_value(val);
        } else if (strcmp(key, "Hidden") == 0) {
            out->hidden = parse_bool_value(val);
        } else if (strcmp(key, "Terminal") == 0) {
            out->terminal = parse_bool_value(val);
        } else if (strcmp(key, "Type") == 0) {
            has_type = true;
            type_is_application = (strcmp(val, "Application") == 0);
        } else if (strcmp(key, "Id") == 0) {
            copy_cstr(out->id, sizeof(out->id), val);
        }
    }

    if (!seen_entry_section) {
        return KIRA_APPS_ERR_PARSE;
    }
    if (has_type && !type_is_application) {
        return KIRA_APPS_ERR_PARSE;
    }
    if (out->name[0] == '\0' || out->exec_cmd[0] == '\0') {
        return KIRA_APPS_ERR_PARSE;
    }

    if (out->id[0] == '\0') {
        if (fallback_id != NULL && fallback_id[0] != '\0') {
            copy_cstr(out->id, sizeof(out->id), fallback_id);
        } else {
            slugify_id(out->id, sizeof(out->id), out->name);
        }
    }

    out->source = is_kira_section ? KIRA_APP_SOURCE_KIRA : KIRA_APP_SOURCE_DESKTOP;
    return KIRA_APPS_OK;
}

int kira_apps_parse_desktop_file(const char *path, kira_app_entry_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return KIRA_APPS_ERR_IO;
    }
    if (st.st_size < 0 || (size_t)st.st_size > KIRA_APPS_MAX_FILE_SIZE) {
        return KIRA_APPS_ERR_OVERFLOW;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_APPS_ERR_IO;
    }

    size_t file_size = (size_t)st.st_size;
    char *buf = (char *)malloc(file_size + 1);
    if (buf == NULL) {
        fclose(fp);
        return KIRA_APPS_ERR_IO;
    }

    size_t nread = fread(buf, 1, file_size, fp);
    fclose(fp);
    buf[nread] = '\0';

    /* Derive fallback id from basename without .desktop or .kira extension. */
    const char *base = strrchr(path, '/');
    base = (base != NULL) ? base + 1 : path;

    char fallback_id[KIRA_APPS_ID_MAX];
    size_t blen = strlen(base);
    bool is_kira_file = false;
    if (has_suffix(base, ".desktop")) {
        blen -= strlen(".desktop");
    } else if (has_suffix(base, ".kira")) {
        blen -= strlen(".kira");
        is_kira_file = true;
    }
    copy_trimmed_slice(fallback_id, sizeof(fallback_id), base, blen);

    int rc = kira_apps_parse_desktop_buffer(buf, nread, fallback_id, out);
    free(buf);
    if (rc != KIRA_APPS_OK) {
        return rc;
    }

    copy_cstr(out->source_path, sizeof(out->source_path), path);
    if (is_kira_file) {
        out->source = KIRA_APP_SOURCE_KIRA;
    }
    return KIRA_APPS_OK;
}

int kira_apps_register(kira_app_registry_t *reg, const kira_app_entry_t *entry) {
    if (reg == NULL || entry == NULL ||
        entry->name[0] == '\0' || entry->exec_cmd[0] == '\0') {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    kira_app_entry_t copy = *entry;
    if (copy.id[0] == '\0') {
        slugify_id(copy.id, sizeof(copy.id), copy.name);
        if (copy.id[0] == '\0') {
            return KIRA_APPS_ERR_INVALID_ARG;
        }
    }

    /* Update in place if an entry with the same id already exists. */
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->entries[i].id, copy.id) == 0) {
            uint32_t prev_launches = reg->entries[i].launch_count;
            reg->entries[i] = copy;
            if (copy.launch_count == 0) {
                reg->entries[i].launch_count = prev_launches;
            }
            return KIRA_APPS_OK;
        }
    }

    if (reg->count >= KIRA_APPS_MAX_ENTRIES) {
        return KIRA_APPS_ERR_FULL;
    }

    reg->entries[reg->count++] = copy;
    return KIRA_APPS_OK;
}

int kira_apps_register_builtin(kira_app_registry_t *reg,
                               const char *id,
                               const char *name,
                               const char *exec_cmd,
                               const char *icon,
                               const char *categories,
                               const char *comment,
                               bool no_display) {
    if (reg == NULL || name == NULL || exec_cmd == NULL) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    kira_app_entry_t entry;
    kira_apps_entry_init(&entry);
    copy_cstr(entry.id, sizeof(entry.id), id);
    copy_cstr(entry.name, sizeof(entry.name), name);
    copy_cstr(entry.exec_cmd, sizeof(entry.exec_cmd), exec_cmd);
    copy_cstr(entry.icon, sizeof(entry.icon), icon);
    copy_cstr(entry.categories, sizeof(entry.categories), categories);
    copy_cstr(entry.comment, sizeof(entry.comment), comment);
    copy_cstr(entry.source_path, sizeof(entry.source_path), "builtin://kira");
    entry.source = KIRA_APP_SOURCE_KIRA;
    entry.no_display = no_display;

    return kira_apps_register(reg, &entry);
}

int kira_apps_register_defaults(kira_app_registry_t *reg) {
    if (reg == NULL) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    static const struct {
        const char *id;
        const char *name;
        const char *exec_cmd;
        const char *icon;
        const char *categories;
        const char *comment;
    } builtins[] = {
        { "kira-terminal", "Kira Terminal", "/usr/bin/kira-pty", "utilities-terminal",
          "System;TerminalEmulator;", "GPU-accelerated KiraOS terminal emulator" },
        { "kira-files", "Kira Files", "/usr/bin/kira-files", "system-file-manager",
          "System;FileManager;Utility;", "Browse local and cloud files" },
        { "kira-settings", "Kira Settings", "/usr/bin/kira-settings", "preferences-system",
          "Settings;System;", "Configure KiraOS display, audio, network, and power" },
        { "kira-browser", "Kira Browser", "/usr/bin/kira-browser", "web-browser",
          "Network;WebBrowser;", "Fast sandboxed web and PWA browser" },
        { "kira-ai", "Kira AI", "/usr/bin/kira-ai", "kira-ai",
          "Utility;Office;AI;", "On-device KiraOS AI assistant" },
        { "kira-store", "Kira Store", "/usr/bin/kira-pkg --gui", "system-software-install",
          "System;PackageManager;", "Install native .kira, Linux, PWA, and Android apps" },
        { "kira-monitor", "Kira System Monitor", "/usr/bin/kira-monitor", "utilities-system-monitor",
          "System;Monitor;", "Real-time CPU, GPU, thermal, and network telemetry" }
    };

    for (size_t i = 0; i < sizeof(builtins) / sizeof(builtins[0]); i++) {
        int rc = kira_apps_register_builtin(reg,
                                            builtins[i].id,
                                            builtins[i].name,
                                            builtins[i].exec_cmd,
                                            builtins[i].icon,
                                            builtins[i].categories,
                                            builtins[i].comment,
                                            false);
        if (rc != KIRA_APPS_OK) {
            return rc;
        }
    }
    return KIRA_APPS_OK;
}

int kira_apps_scan_dir(kira_app_registry_t *reg, const char *dir_path, size_t *out_loaded) {
    if (reg == NULL || dir_path == NULL || dir_path[0] == '\0') {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    if (out_loaded != NULL) {
        *out_loaded = 0;
    }

    DIR *dir = opendir(dir_path);
    if (dir == NULL) {
        return KIRA_APPS_ERR_IO;
    }

    size_t loaded = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        const char *fname = ent->d_name;
        if (fname[0] == '.') {
            continue;
        }
        if (!has_suffix(fname, ".desktop") && !has_suffix(fname, ".kira")) {
            continue;
        }

        char full_path[KIRA_APPS_PATH_MAX];
        int written = snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, fname);
        if (written < 0 || (size_t)written >= sizeof(full_path)) {
            continue;
        }

        kira_app_entry_t parsed;
        if (kira_apps_parse_desktop_file(full_path, &parsed) != KIRA_APPS_OK) {
            continue;
        }

        int rc = kira_apps_register(reg, &parsed);
        if (rc == KIRA_APPS_ERR_FULL) {
            closedir(dir);
            if (out_loaded != NULL) {
                *out_loaded = loaded;
            }
            return KIRA_APPS_ERR_FULL;
        }
        if (rc == KIRA_APPS_OK) {
            loaded++;
        }
    }

    closedir(dir);
    if (out_loaded != NULL) {
        *out_loaded = loaded;
    }
    return KIRA_APPS_OK;
}

const kira_app_entry_t *kira_apps_find_by_id(const kira_app_registry_t *reg, const char *id) {
    if (reg == NULL || id == NULL || id[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->entries[i].id, id) == 0) {
            return &reg->entries[i];
        }
    }
    return NULL;
}

int kira_apps_record_launch(kira_app_registry_t *reg, const char *id) {
    if (reg == NULL || id == NULL || id[0] == '\0') {
        return KIRA_APPS_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < reg->count; i++) {
        if (strcmp(reg->entries[i].id, id) == 0) {
            if (reg->entries[i].launch_count < UINT32_MAX) {
                reg->entries[i].launch_count++;
            }
            return KIRA_APPS_OK;
        }
    }
    return KIRA_APPS_ERR_NOT_FOUND;
}

/* Evaluates fuzzy subsequence match of query inside text (case-insensitive).
 * Returns > 0 if all characters of query appear in order in text, else 0. */
static int32_t score_fuzzy_name(const char *text, const char *query) {
    size_t tlen = strlen(text);
    size_t qlen = strlen(query);
    if (qlen == 0 || qlen > tlen) {
        return 0;
    }

    /* Check acronym match (query matches word-start initials in order). */
    size_t aq = 0;
    for (size_t i = 0; i < tlen && aq < qlen; i++) {
        bool is_initial = (i == 0) || is_word_sep(text[i - 1]) ||
                          (islower((unsigned char)text[i - 1]) &&
                           isupper((unsigned char)text[i]));
        if (is_initial && ascii_tolower(text[i]) == ascii_tolower(query[aq])) {
            aq++;
        }
    }
    bool acronym_match = (aq == qlen);

    /* Greedy forward subsequence scan with word-boundary & streak scoring. */
    size_t qi = 0;
    int32_t bonus = 0;
    size_t prev_match = 0;
    bool has_prev = false;

    for (size_t ti = 0; ti < tlen && qi < qlen; ti++) {
        if (ascii_tolower(text[ti]) == ascii_tolower(query[qi])) {
            bool is_boundary = (ti == 0) || is_word_sep(text[ti - 1]) ||
                               (islower((unsigned char)text[ti - 1]) &&
                                isupper((unsigned char)text[ti]));
            if (is_boundary) {
                bonus += 120;
            }
            if (has_prev) {
                if (ti == prev_match + 1) {
                    bonus += 80;
                } else {
                    size_t gap = ti - prev_match - 1;
                    bonus -= (int32_t)(gap * 8);
                }
            }
            prev_match = ti;
            has_prev = true;
            qi++;
        }
    }

    if (qi < qlen) {
        return 0;
    }

    int32_t score = 2000 + bonus - (int32_t)((tlen - qlen) * 2);
    if (acronym_match) {
        score += 800;
    }
    if (score < 1500) {
        score = 1500;
    }
    if (score > 3900) {
        score = 3900;
    }
    return score;
}

static int32_t score_entry(const kira_app_entry_t *entry, const char *query) {
    size_t qlen = strlen(query);
    if (qlen == 0) {
        uint32_t boost = entry->launch_count * 10U;
        if (boost > 500U) {
            boost = 500U;
        }
        return 100 + (int32_t)boost;
    }

    const char *name = entry->name;
    size_t nlen = strlen(name);
    int32_t score = 0;

    if (ci_strcmp(name, query) == 0) {
        /* Tier 1: Exact name match */
        score = 10000;
    } else if (nlen >= qlen && ci_strncmp(name, query, qlen) == 0) {
        /* Tier 2: Name prefix match */
        int32_t penalty = (int32_t)((nlen - qlen) * 2);
        score = 8000 - penalty;
        if (score < 7000) {
            score = 7000;
        }
    } else {
        /* Tier 3 / 4: Substring match in name (prefer word-boundary hit) */
        const char *best_sub = NULL;
        bool best_boundary = false;

        for (const char *p = name; *p != '\0'; p++) {
            if (ci_strncmp(p, query, qlen) == 0) {
                size_t offset = (size_t)(p - name);
                bool boundary = (offset == 0) || is_word_sep(name[offset - 1]) ||
                                (islower((unsigned char)name[offset - 1]) &&
                                 isupper((unsigned char)name[offset]));
                if (best_sub == NULL || (boundary && !best_boundary)) {
                    best_sub = p;
                    best_boundary = boundary;
                    if (boundary) {
                        break;
                    }
                }
            }
        }

        if (best_sub != NULL) {
            int32_t pos_pen = (int32_t)((size_t)(best_sub - name) * 5);
            int32_t len_pen = (int32_t)(nlen - qlen);
            if (best_boundary) {
                score = 6500 - pos_pen - len_pen;
                if (score < 5500) {
                    score = 5500;
                }
            } else {
                score = 5000 - pos_pen - len_pen;
                if (score < 4000) {
                    score = 4000;
                }
            }
        } else {
            /* Tier 5: Fuzzy subsequence match in name */
            score = score_fuzzy_name(name, query);
        }
    }

    /* Tier 6: Metadata fallback (id, categories, comment, exec_cmd) */
    if (score == 0) {
        if (ci_strcmp(entry->id, query) == 0 ||
            (strlen(entry->id) >= qlen && ci_strncmp(entry->id, query, qlen) == 0)) {
            score = 1200;
        } else if (entry->categories[0] != '\0' && ci_strstr(entry->categories, query) != NULL) {
            score = 1000;
        } else if (entry->comment[0] != '\0' && ci_strstr(entry->comment, query) != NULL) {
            score = 800;
        } else if (ci_strstr(entry->exec_cmd, query) != NULL ||
                   ci_strstr(entry->id, query) != NULL) {
            score = 700;
        }
    }

    if (score > 0 && entry->launch_count > 0) {
        uint32_t boost = entry->launch_count * 25U;
        if (boost > 500U) {
            boost = 500U;
        }
        score += (int32_t)boost;
    }

    return score;
}

static int compare_hits(const void *lhs, const void *rhs) {
    const kira_app_search_hit_t *a = (const kira_app_search_hit_t *)lhs;
    const kira_app_search_hit_t *b = (const kira_app_search_hit_t *)rhs;

    if (a->score != b->score) {
        return (b->score > a->score) ? 1 : -1;
    }
    if (a->entry->launch_count != b->entry->launch_count) {
        return (b->entry->launch_count > a->entry->launch_count) ? 1 : -1;
    }
    int name_cmp = ci_strcmp(a->entry->name, b->entry->name);
    if (name_cmp != 0) {
        return name_cmp;
    }
    return strcmp(a->entry->id, b->entry->id);
}

int kira_apps_search(const kira_app_registry_t *reg,
                     const char *query,
                     const kira_app_search_opts_t *opts,
                     kira_app_search_hit_t *out_hits,
                     size_t max_hits) {
    if (reg == NULL || (max_hits > 0 && out_hits == NULL)) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    bool include_no_display = (opts != NULL) ? opts->include_no_display : false;

    char trimmed_query[KIRA_APPS_NAME_MAX];
    copy_cstr(trimmed_query, sizeof(trimmed_query), query != NULL ? query : "");

    kira_app_search_hit_t hits[KIRA_APPS_MAX_ENTRIES];
    size_t hit_count = 0;

    for (size_t i = 0; i < reg->count; i++) {
        const kira_app_entry_t *e = &reg->entries[i];
        if (!include_no_display && (e->no_display || e->hidden)) {
            continue;
        }
        int32_t sc = score_entry(e, trimmed_query);
        if (sc > 0) {
            hits[hit_count].index = i;
            hits[hit_count].entry = e;
            hits[hit_count].score = sc;
            hit_count++;
        }
    }

    if (hit_count > 1) {
        qsort(hits, hit_count, sizeof(hits[0]), compare_hits);
    }

    size_t to_copy = (hit_count < max_hits) ? hit_count : max_hits;
    for (size_t i = 0; i < to_copy; i++) {
        out_hits[i] = hits[i];
    }

    return (int)to_copy;
}

int kira_apps_filter_category(const kira_app_registry_t *reg,
                              const char *category,
                              kira_app_search_hit_t *out_hits,
                              size_t max_hits) {
    if (reg == NULL || category == NULL || category[0] == '\0' ||
        (max_hits > 0 && out_hits == NULL)) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    char target[64];
    copy_cstr(target, sizeof(target), category);
    if (target[0] == '\0') {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    kira_app_search_hit_t hits[KIRA_APPS_MAX_ENTRIES];
    size_t hit_count = 0;

    for (size_t i = 0; i < reg->count; i++) {
        const kira_app_entry_t *e = &reg->entries[i];
        if (e->no_display || e->hidden || e->categories[0] == '\0') {
            continue;
        }

        /* Tokenize semicolon-separated FreeDesktop Categories= list. */
        const char *p = e->categories;
        bool matched = false;
        while (*p != '\0') {
            const char *semi = strchr(p, ';');
            size_t tok_len = (semi != NULL) ? (size_t)(semi - p) : strlen(p);
            char tok[64];
            copy_trimmed_slice(tok, sizeof(tok), p, tok_len);
            if (tok[0] != '\0' && ci_strcmp(tok, target) == 0) {
                matched = true;
                break;
            }
            if (semi == NULL) {
                break;
            }
            p = semi + 1;
        }

        if (matched) {
            hits[hit_count].index = i;
            hits[hit_count].entry = e;
            hits[hit_count].score = 1000;
            hit_count++;
        }
    }

    if (hit_count > 1) {
        qsort(hits, hit_count, sizeof(hits[0]), compare_hits);
    }

    size_t to_copy = (hit_count < max_hits) ? hit_count : max_hits;
    for (size_t i = 0; i < to_copy; i++) {
        out_hits[i] = hits[i];
    }

    return (int)to_copy;
}

static bool is_desktop_field_code(char c) {
    switch (c) {
        case 'f': case 'F': case 'u': case 'U':
        case 'd': case 'D': case 'n': case 'N':
        case 'i': case 'c': case 'k': case 'v': case 'm':
            return true;
        default:
            return false;
    }
}

int kira_apps_format_exec(const char *exec_raw, char *out_cmd, size_t out_cap) {
    if (exec_raw == NULL || out_cmd == NULL || out_cap == 0) {
        return KIRA_APPS_ERR_INVALID_ARG;
    }

    size_t out = 0;
    bool prev_space = true; /* Strips leading whitespace */

    for (size_t i = 0; exec_raw[i] != '\0'; i++) {
        char c = exec_raw[i];
        if (c == '%' && exec_raw[i + 1] != '\0') {
            char next = exec_raw[i + 1];
            if (next == '%') {
                if (out + 1 >= out_cap) {
                    return KIRA_APPS_ERR_OVERFLOW;
                }
                out_cmd[out++] = '%';
                prev_space = false;
                i++;
                continue;
            }
            if (is_desktop_field_code(next)) {
                i++;
                continue;
            }
        }

        if (c == ' ' || c == '\t') {
            if (!prev_space) {
                if (out + 1 >= out_cap) {
                    return KIRA_APPS_ERR_OVERFLOW;
                }
                out_cmd[out++] = ' ';
                prev_space = true;
            }
            continue;
        }

        if (out + 1 >= out_cap) {
            return KIRA_APPS_ERR_OVERFLOW;
        }
        out_cmd[out++] = c;
        prev_space = false;
    }

    while (out > 0 && out_cmd[out - 1] == ' ') {
        out--;
    }
    out_cmd[out] = '\0';
    return KIRA_APPS_OK;
}

const char *kira_apps_strerror(int err) {
    switch (err) {
        case KIRA_APPS_OK:              return "OK";
        case KIRA_APPS_ERR_INVALID_ARG: return "Invalid argument";
        case KIRA_APPS_ERR_IO:          return "I/O error";
        case KIRA_APPS_ERR_PARSE:       return "Malformed or unsupported desktop entry";
        case KIRA_APPS_ERR_FULL:        return "App registry is full";
        case KIRA_APPS_ERR_NOT_FOUND:   return "App not found";
        case KIRA_APPS_ERR_OVERFLOW:    return "Buffer or file size overflow";
        default:                        return "Unknown error";
    }
}
