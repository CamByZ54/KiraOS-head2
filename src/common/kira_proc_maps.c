#include "kira_proc_maps.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool kira_pmaps_parse_hex_u64(const char **p, uint64_t *out) {
    const char *s = *p;
    if (!isxdigit((unsigned char)*s)) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 16);
    if (errno == ERANGE || end == s) {
        return false;
    }
    *out = (uint64_t)val;
    *p = end;
    return true;
}

static bool kira_pmaps_parse_hex_u32(const char **p, uint32_t *out) {
    uint64_t tmp = 0;
    if (!kira_pmaps_parse_hex_u64(p, &tmp) || tmp > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)tmp;
    return true;
}

static bool kira_pmaps_parse_dec_u64(const char **p, uint64_t *out) {
    const char *s = *p;
    if (!isdigit((unsigned char)*s)) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno == ERANGE || end == s) {
        return false;
    }
    *out = (uint64_t)val;
    *p = end;
    return true;
}

static const char *kira_pmaps_skip_hspaces(const char *p) {
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return p;
}

static kira_pmaps_kind_t kira_pmaps_classify_path(const char *path) {
    if (path[0] == '\0') {
        return KIRA_PMAPS_KIND_ANONYMOUS;
    }
    if (strcmp(path, "[heap]") == 0) {
        return KIRA_PMAPS_KIND_HEAP;
    }
    if (strcmp(path, "[stack]") == 0 || strncmp(path, "[stack:", 7) == 0) {
        return KIRA_PMAPS_KIND_STACK;
    }
    if (strcmp(path, "[vdso]") == 0) {
        return KIRA_PMAPS_KIND_VDSO;
    }
    if (strcmp(path, "[vvar]") == 0 || strcmp(path, "[vvar_vclock]") == 0) {
        return KIRA_PMAPS_KIND_VVAR;
    }
    if (strcmp(path, "[vsyscall]") == 0) {
        return KIRA_PMAPS_KIND_VSYSCALL;
    }
    if (path[0] == '[') {
        return KIRA_PMAPS_KIND_SPECIAL;
    }
    return KIRA_PMAPS_KIND_FILE;
}

static bool kira_pmaps_ends_with(const char *str, const char *suffix) {
    size_t str_len = strlen(str);
    size_t suf_len = strlen(suffix);
    if (str_len < suf_len) {
        return false;
    }
    return memcmp(str + (str_len - suf_len), suffix, suf_len) == 0;
}

static bool kira_pmaps_parse_line(const char *line,
                                  size_t line_len,
                                  kira_pmaps_region_t *region) {
    if (line_len == 0) {
        return false;
    }

    /* Copy line to a NUL-terminated working buffer so strtoull is bounded. */
    char stack_buf[512];
    char *heap_buf = NULL;
    char *buf = stack_buf;

    if (line_len >= sizeof(stack_buf)) {
        heap_buf = (char *)malloc(line_len + 1);
        if (heap_buf == NULL) {
            return false;
        }
        buf = heap_buf;
    }
    memcpy(buf, line, line_len);
    buf[line_len] = '\0';

    /* Trim trailing CR/LF */
    while (line_len > 0 && (buf[line_len - 1] == '\r' || buf[line_len - 1] == '\n')) {
        buf[--line_len] = '\0';
    }

    const char *p = kira_pmaps_skip_hspaces(buf);
    if (*p == '\0') {
        free(heap_buf);
        return false;
    }

    kira_pmaps_region_t r;
    memset(&r, 0, sizeof(r));

    /* 1. start-end */
    if (!kira_pmaps_parse_hex_u64(&p, &r.start) || *p != '-') {
        free(heap_buf);
        return false;
    }
    p++; /* skip '-' */
    if (!kira_pmaps_parse_hex_u64(&p, &r.end) || r.end < r.start) {
        free(heap_buf);
        return false;
    }
    if (*p != ' ' && *p != '\t') {
        free(heap_buf);
        return false;
    }
    r.size = r.end - r.start;
    p = kira_pmaps_skip_hspaces(p);

    /* 2. perms (4 chars: r/- w/- x/- p/s) */
    if (p[0] == '\0' || p[1] == '\0' || p[2] == '\0' || p[3] == '\0') {
        free(heap_buf);
        return false;
    }
    if ((p[0] != 'r' && p[0] != '-') ||
        (p[1] != 'w' && p[1] != '-') ||
        (p[2] != 'x' && p[2] != '-') ||
        (p[3] != 'p' && p[3] != 's')) {
        free(heap_buf);
        return false;
    }
    memcpy(r.perms_str, p, 4);
    r.perms_str[4] = '\0';

    if (p[0] == 'r') {
        r.perms |= KIRA_PMAPS_PERM_READ;
    }
    if (p[1] == 'w') {
        r.perms |= KIRA_PMAPS_PERM_WRITE;
    }
    if (p[2] == 'x') {
        r.perms |= KIRA_PMAPS_PERM_EXEC;
    }
    if (p[3] == 's') {
        r.perms |= KIRA_PMAPS_PERM_SHARED;
    } else {
        r.perms |= KIRA_PMAPS_PERM_PRIVATE;
    }
    r.is_wx_violation = ((r.perms & KIRA_PMAPS_PERM_WRITE) != 0u) &&
                        ((r.perms & KIRA_PMAPS_PERM_EXEC) != 0u);

    p += 4;
    if (*p != ' ' && *p != '\t') {
        free(heap_buf);
        return false;
    }
    p = kira_pmaps_skip_hspaces(p);

    /* 3. offset (hex) */
    if (!kira_pmaps_parse_hex_u64(&p, &r.offset)) {
        free(heap_buf);
        return false;
    }
    if (*p != ' ' && *p != '\t') {
        free(heap_buf);
        return false;
    }
    p = kira_pmaps_skip_hspaces(p);

    /* 4. dev_maj:dev_min (hex:hex) */
    if (!kira_pmaps_parse_hex_u32(&p, &r.dev_major) || *p != ':') {
        free(heap_buf);
        return false;
    }
    p++; /* skip ':' */
    if (!kira_pmaps_parse_hex_u32(&p, &r.dev_minor)) {
        free(heap_buf);
        return false;
    }
    if (*p != ' ' && *p != '\t') {
        free(heap_buf);
        return false;
    }
    p = kira_pmaps_skip_hspaces(p);

    /* 5. inode (decimal) */
    if (!kira_pmaps_parse_dec_u64(&p, &r.inode)) {
        free(heap_buf);
        return false;
    }

    /* 6. optional pathname */
    if (*p != '\0') {
        if (*p != ' ' && *p != '\t') {
            free(heap_buf);
            return false;
        }
        p = kira_pmaps_skip_hspaces(p);
        if (*p != '\0') {
            size_t path_len = strlen(p);
            while (path_len > 0 && (p[path_len - 1] == ' ' || p[path_len - 1] == '\t')) {
                path_len--;
            }
            if (path_len >= KIRA_PMAPS_PATH_MAX) {
                path_len = KIRA_PMAPS_PATH_MAX - 1;
            }
            memcpy(r.pathname, p, path_len);
            r.pathname[path_len] = '\0';
        }
    }

    r.kind = kira_pmaps_classify_path(r.pathname);
    r.is_anonymous = (r.kind == KIRA_PMAPS_KIND_ANONYMOUS);
    r.is_deleted = kira_pmaps_ends_with(r.pathname, " (deleted)");

    *region = r;
    free(heap_buf);
    return true;
}

size_t kira_pmaps_parse(const char *maps_text,
                        kira_pmaps_region_t *out,
                        size_t max_regions) {
    if (maps_text == NULL || out == NULL || max_regions == 0) {
        return 0;
    }

    size_t count = 0;
    const char *cursor = maps_text;

    while (*cursor != '\0' && count < max_regions) {
        const char *nl = strchr(cursor, '\n');
        size_t line_len = (nl != NULL) ? (size_t)(nl - cursor) : strlen(cursor);

        kira_pmaps_region_t parsed;
        if (kira_pmaps_parse_line(cursor, line_len, &parsed)) {
            out[count++] = parsed;
        }

        if (nl == NULL) {
            break;
        }
        cursor = nl + 1;
    }

    return count;
}

int kira_pmaps_read_file(const char *path,
                         kira_pmaps_region_t *out,
                         size_t max_regions,
                         size_t *out_count) {
    if (path == NULL || out == NULL || max_regions == 0) {
        return -1;
    }

    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    size_t cap = 16384;
    size_t len = 0;
    char *buf = (char *)malloc(cap);
    if (buf == NULL) {
        fclose(fp);
        return -1;
    }

    for (;;) {
        if (len + 4096 + 1 > cap) {
            size_t new_cap = cap * 2;
            if (new_cap < cap) {
                free(buf);
                fclose(fp);
                return -1;
            }
            char *next = (char *)realloc(buf, new_cap);
            if (next == NULL) {
                free(buf);
                fclose(fp);
                return -1;
            }
            buf = next;
            cap = new_cap;
        }

        size_t n = fread(buf + len, 1, 4096, fp);
        len += n;
        if (n < 4096) {
            if (ferror(fp)) {
                free(buf);
                fclose(fp);
                return -1;
            }
            break;
        }
    }

    fclose(fp);
    buf[len] = '\0';

    size_t parsed = kira_pmaps_parse(buf, out, max_regions);
    free(buf);

    if (out_count != NULL) {
        *out_count = parsed;
    }
    return 0;
}

size_t kira_pmaps_read_self(kira_pmaps_region_t *out, size_t max_regions) {
    size_t count = 0;
    if (kira_pmaps_read_file("/proc/self/maps", out, max_regions, &count) != 0) {
        return 0;
    }
    return count;
}

int kira_pmaps_audit(const kira_pmaps_region_t *regions,
                     size_t count,
                     kira_pmaps_audit_summary_t *summary) {
    if (summary == NULL || (regions == NULL && count > 0)) {
        return -1;
    }

    memset(summary, 0, sizeof(*summary));
    summary->region_count = count;

    for (size_t i = 0; i < count; i++) {
        const kira_pmaps_region_t *r = &regions[i];
        uint64_t rsize = (r->end >= r->start) ? (r->end - r->start) : 0;

        summary->total_virtual_bytes += rsize;

        if ((r->perms & KIRA_PMAPS_PERM_EXEC) != 0u) {
            summary->executable_bytes += rsize;
        }
        if ((r->perms & KIRA_PMAPS_PERM_WRITE) != 0u) {
            summary->writable_bytes += rsize;
        }

        if (r->is_anonymous || r->kind == KIRA_PMAPS_KIND_ANONYMOUS) {
            summary->anonymous_bytes += rsize;
            summary->anonymous_region_count++;
        }

        if (r->kind == KIRA_PMAPS_KIND_FILE) {
            summary->mapped_file_count++;
            bool seen = false;
            for (size_t j = 0; j < i; j++) {
                if (regions[j].kind == KIRA_PMAPS_KIND_FILE &&
                    strcmp(regions[j].pathname, r->pathname) == 0) {
                    seen = true;
                    break;
                }
            }
            if (!seen) {
                summary->distinct_file_count++;
            }
        } else if (r->kind == KIRA_PMAPS_KIND_HEAP) {
            summary->has_heap = true;
        } else if (r->kind == KIRA_PMAPS_KIND_STACK) {
            summary->has_stack = true;
        } else if (r->kind == KIRA_PMAPS_KIND_VDSO) {
            summary->has_vdso = true;
        }

        bool is_wx = r->is_wx_violation ||
                     (((r->perms & KIRA_PMAPS_PERM_WRITE) != 0u) &&
                      ((r->perms & KIRA_PMAPS_PERM_EXEC) != 0u));
        bool is_deleted = r->is_deleted ||
                          kira_pmaps_ends_with(r->pathname, " (deleted)");

        if (is_deleted) {
            summary->deleted_region_count++;
        }
        if (is_wx) {
            if (summary->wx_violation_count < KIRA_PMAPS_MAX_WX_VIOLATIONS) {
                summary->wx_violation_indices[summary->wx_violation_count] = i;
            }
            summary->wx_violation_count++;
            if (is_deleted) {
                summary->deleted_wx_count++;
            }
        }
    }

    summary->wx_clean = (summary->wx_violation_count == 0);
    summary->policy_clean = summary->wx_clean;
    return 0;
}

int kira_pmaps_audit_tiered(const kira_pmaps_region_t *regions,
                            size_t count,
                            kira_pmaps_policy_tier_t tier,
                            kira_pmaps_audit_summary_t *summary) {
    if (tier != KIRA_PMAPS_TIER_STRICT && tier != KIRA_PMAPS_TIER_JIT_COMPAT) {
        return -1;
    }
    if (kira_pmaps_audit(regions, count, summary) != 0) {
        return -1;
    }

    if (tier == KIRA_PMAPS_TIER_STRICT) {
        summary->policy_clean =
            (summary->wx_violation_count == 0 && summary->deleted_wx_count == 0);
    } else {
        summary->policy_clean = (summary->deleted_wx_count == 0);
    }
    return 0;
}

const kira_pmaps_region_t *kira_pmaps_find_by_addr(
    const kira_pmaps_region_t *regions,
    size_t count,
    uint64_t addr) {
    if (regions == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        if (addr >= regions[i].start && addr < regions[i].end) {
            return &regions[i];
        }
    }
    return NULL;
}

const kira_pmaps_region_t *kira_pmaps_find_by_kind(
    const kira_pmaps_region_t *regions,
    size_t count,
    kira_pmaps_kind_t kind) {
    if (regions == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        if (regions[i].kind == kind) {
            return &regions[i];
        }
    }
    return NULL;
}

const char *kira_pmaps_kind_name(kira_pmaps_kind_t kind) {
    switch (kind) {
        case KIRA_PMAPS_KIND_ANONYMOUS: return "anonymous";
        case KIRA_PMAPS_KIND_FILE:      return "file";
        case KIRA_PMAPS_KIND_HEAP:      return "heap";
        case KIRA_PMAPS_KIND_STACK:     return "stack";
        case KIRA_PMAPS_KIND_VDSO:      return "vdso";
        case KIRA_PMAPS_KIND_VVAR:      return "vvar";
        case KIRA_PMAPS_KIND_VSYSCALL:  return "vsyscall";
        case KIRA_PMAPS_KIND_SPECIAL:   return "special";
        default:                        return "unknown";
    }
}
