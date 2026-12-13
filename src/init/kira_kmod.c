#include "kira_kmod.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Normalize '-' to '_' for Linux kernel module name comparisons */
static bool kmod_name_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    while (*a != '\0' && *b != '\0') {
        char ca = (*a == '-') ? '_' : *a;
        char cb = (*b == '-') ? '_' : *b;
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return (*a == '\0' && *b == '\0');
}

static bool kmod_name_in_list(const char *name, const char *const *list,
                              size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (kmod_name_eq(name, list[i])) {
            return true;
        }
    }
    return false;
}

void kira_kmod_init(kira_kmod_inventory_t *inv) {
    if (inv == NULL) {
        return;
    }
    memset(inv, 0, sizeof(*inv));
}

kira_kmod_class_t kira_kmod_classify(const char *module_name) {
    if (module_name == NULL || module_name[0] == '\0') {
        return KIRA_KMOD_CLASS_OTHER;
    }

    static const char *const gpu_drivers[] = {
        "nvidia",
        "nvidia_drm",
        "nvidia_modeset",
        "nvidia_uvm",
        "amdgpu",
        "i915",
        "xe",
        "radeon",
        "nouveau",
        "virtio_gpu"
    };

    static const char *const storage_drivers[] = {
        "nvme",
        "nvme_core",
        "nvme_tcp",
        "nvme_rdma",
        "nvme_fc",
        "ahci",
        "libahci",
        "sd_mod",
        "virtio_blk",
        "virtio_scsi",
        "uas",
        "usb_storage"
    };

    static const char *const wifi_drivers[] = {
        "iwlwifi",
        "iwlmvm",
        "iwldvm",
        "ath11k",
        "ath11k_pci",
        "ath11k_ahb",
        "ath10k_core",
        "ath10k_pci",
        "ath12k",
        "ath9k",
        "rtw88_core",
        "rtw89_core",
        "mt7921e",
        "brcmfmac"
    };

    if (kmod_name_in_list(module_name, gpu_drivers,
                          sizeof(gpu_drivers) / sizeof(gpu_drivers[0]))) {
        return KIRA_KMOD_CLASS_GPU;
    }
    if (kmod_name_in_list(module_name, storage_drivers,
                          sizeof(storage_drivers) / sizeof(storage_drivers[0]))) {
        return KIRA_KMOD_CLASS_STORAGE;
    }
    if (kmod_name_in_list(module_name, wifi_drivers,
                          sizeof(wifi_drivers) / sizeof(wifi_drivers[0]))) {
        return KIRA_KMOD_CLASS_WIFI;
    }

    return KIRA_KMOD_CLASS_OTHER;
}

const char *kira_kmod_state_str(kira_kmod_state_t state) {
    switch (state) {
        case KIRA_KMOD_STATE_LIVE:      return "Live";
        case KIRA_KMOD_STATE_LOADING:   return "Loading";
        case KIRA_KMOD_STATE_UNLOADING: return "Unloading";
        default:                        return "Unknown";
    }
}

const char *kira_kmod_class_str(kira_kmod_class_t cls) {
    switch (cls) {
        case KIRA_KMOD_CLASS_GPU:     return "gpu";
        case KIRA_KMOD_CLASS_STORAGE: return "storage";
        case KIRA_KMOD_CLASS_WIFI:    return "wifi";
        default:                      return "other";
    }
}

/* Extract next whitespace-delimited token; returns false if none remain */
static bool next_token(const char **cursor, const char **tok_start,
                       size_t *tok_len) {
    const char *p = *cursor;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        p++;
    }
    if (*p == '\0') {
        *cursor = p;
        return false;
    }
    const char *start = p;
    while (*p != '\0' && !isspace((unsigned char)*p)) {
        p++;
    }
    *tok_start = start;
    *tok_len = (size_t)(p - start);
    *cursor = p;
    return true;
}

static bool parse_u64_base(const char *s, size_t len, int base, uint64_t *out) {
    if (s == NULL || len == 0 || len >= 64 || out == NULL) {
        return false;
    }
    /* Reject leading sign or whitespace */
    if (s[0] == '-' || s[0] == '+' || isspace((unsigned char)s[0])) {
        return false;
    }

    char tmp[64];
    memcpy(tmp, s, len);
    tmp[len] = '\0';

    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(tmp, &end, base);
    if (errno == ERANGE || end == tmp || *end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool parse_i32_nonneg(const char *s, size_t len, int32_t *out) {
    if (s == NULL || len == 0 || len >= 32 || out == NULL) {
        return false;
    }
    if (len == 1 && s[0] == '-') {
        *out = -1;
        return true;
    }
    uint64_t uval = 0;
    if (!parse_u64_base(s, len, 10, &uval) || uval > (uint64_t)INT32_MAX) {
        return false;
    }
    *out = (int32_t)uval;
    return true;
}

static kira_kmod_state_t parse_state_token(const char *s, size_t len) {
    if (len == 4 && memcmp(s, "Live", 4) == 0) {
        return KIRA_KMOD_STATE_LIVE;
    }
    if (len == 7 && memcmp(s, "Loading", 7) == 0) {
        return KIRA_KMOD_STATE_LOADING;
    }
    if (len == 9 && memcmp(s, "Unloading", 9) == 0) {
        return KIRA_KMOD_STATE_UNLOADING;
    }
    return KIRA_KMOD_STATE_UNKNOWN;
}

static void parse_holders(const char *s, size_t len,
                          char *dst, size_t dst_size,
                          uint32_t *out_count) {
    dst[0] = '\0';
    *out_count = 0;

    if (len == 0 || (len == 1 && s[0] == '-')) {
        return;
    }

    /* Strip trailing comma if present (standard /proc/modules formatting) */
    while (len > 0 && s[len - 1] == ',') {
        len--;
    }
    if (len == 0) {
        return;
    }

    size_t copy_len = (len < dst_size - 1) ? len : (dst_size - 1);
    memcpy(dst, s, copy_len);
    dst[copy_len] = '\0';

    /* Count non-empty comma-separated holder tokens (ignoring [permanent]/[unsafe]) */
    uint32_t count = 0;
    const char *p = s;
    const char *end = s + len;
    while (p < end) {
        const char *comma = memchr(p, ',', (size_t)(end - p));
        const char *seg_end = (comma != NULL) ? comma : end;
        size_t seg_len = (size_t)(seg_end - p);
        if (seg_len > 0 && p[0] != '[') {
            count++;
        }
        p = (comma != NULL) ? (comma + 1) : end;
    }
    *out_count = count;
}

static void parse_taint(const char *s, size_t len,
                        char *dst, size_t dst_size,
                        uint32_t *out_flags) {
    dst[0] = '\0';
    *out_flags = KIRA_KMOD_TAINT_NONE;

    if (len < 3 || s[0] != '(' || s[len - 1] != ')') {
        return;
    }

    const char *inner = s + 1;
    size_t inner_len = len - 2;
    size_t copy_len = (inner_len < dst_size - 1) ? inner_len : (dst_size - 1);
    memcpy(dst, inner, copy_len);
    dst[copy_len] = '\0';

    uint32_t flags = KIRA_KMOD_TAINT_NONE;
    for (size_t i = 0; i < inner_len; i++) {
        switch (inner[i]) {
            case 'P': flags |= KIRA_KMOD_TAINT_PROPRIETARY; break;
            case 'F': flags |= KIRA_KMOD_TAINT_FORCED;      break;
            case 'C': flags |= KIRA_KMOD_TAINT_STAGING;     break;
            case 'O': flags |= KIRA_KMOD_TAINT_OUT_OF_TREE; break;
            case 'E': flags |= KIRA_KMOD_TAINT_UNSIGNED;    break;
            case 'K': flags |= KIRA_KMOD_TAINT_LIVEPATCH;   break;
            default: break;
        }
    }
    *out_flags = flags;
}

int kira_kmod_parse_line(const char *line, uint32_t line_number,
                         kira_kmod_entry_t *out) {
    if (line == NULL || out == NULL) {
        return KIRA_KMOD_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    out->line_number = line_number;

    const char *cursor = line;
    const char *tok_name = NULL, *tok_size = NULL, *tok_ref = NULL;
    const char *tok_holders = NULL, *tok_state = NULL, *tok_addr = NULL;
    const char *tok_extra = NULL;
    size_t len_name = 0, len_size = 0, len_ref = 0;
    size_t len_holders = 0, len_state = 0, len_addr = 0, len_extra = 0;

    if (!next_token(&cursor, &tok_name, &len_name) ||
        !next_token(&cursor, &tok_size, &len_size) ||
        !next_token(&cursor, &tok_ref, &len_ref) ||
        !next_token(&cursor, &tok_holders, &len_holders) ||
        !next_token(&cursor, &tok_state, &len_state) ||
        !next_token(&cursor, &tok_addr, &len_addr)) {
        return KIRA_KMOD_ERR_SYNTAX;
    }

    if (len_name == 0 || len_name >= KIRA_KMOD_NAME_MAX) {
        return KIRA_KMOD_ERR_OVERFLOW;
    }

    /* Validate name characters (alphanumeric, '_', '-', '.') */
    for (size_t i = 0; i < len_name; i++) {
        unsigned char c = (unsigned char)tok_name[i];
        if (!isalnum(c) && c != '_' && c != '-' && c != '.') {
            return KIRA_KMOD_ERR_SYNTAX;
        }
    }

    uint64_t size_bytes = 0;
    if (!parse_u64_base(tok_size, len_size, 10, &size_bytes)) {
        return KIRA_KMOD_ERR_SYNTAX;
    }

    int32_t refcount = 0;
    if (!parse_i32_nonneg(tok_ref, len_ref, &refcount)) {
        return KIRA_KMOD_ERR_SYNTAX;
    }

    /* Sometimes /proc/modules has "[permanent]" or "[unsafe]" as a separate token
     * right after holders and before state (e.g. "foo 16384 0 - [permanent] Live 0x0"). */
    kira_kmod_state_t state = parse_state_token(tok_state, len_state);
    if (state == KIRA_KMOD_STATE_UNKNOWN && len_state >= 2 &&
        tok_state[0] == '[' && tok_state[len_state - 1] == ']') {
        tok_state = tok_addr;
        len_state = len_addr;
        state = parse_state_token(tok_state, len_state);
        if (!next_token(&cursor, &tok_addr, &len_addr)) {
            return KIRA_KMOD_ERR_SYNTAX;
        }
    }

    if (state == KIRA_KMOD_STATE_UNKNOWN) {
        return KIRA_KMOD_ERR_SYNTAX;
    }

    uint64_t load_addr = 0;
    if (len_addr < 3 || tok_addr[0] != '0' ||
        (tok_addr[1] != 'x' && tok_addr[1] != 'X') ||
        !parse_u64_base(tok_addr + 2, len_addr - 2, 16, &load_addr)) {
        return KIRA_KMOD_ERR_SYNTAX;
    }

    memcpy(out->name, tok_name, len_name);
    out->name[len_name] = '\0';
    out->size_bytes = size_bytes;
    out->refcount = refcount;
    parse_holders(tok_holders, len_holders, out->holders,
                  sizeof(out->holders), &out->holder_count);
    out->state = state;
    out->load_addr = load_addr;
    out->driver_class = kira_kmod_classify(out->name);

    /* Optional trailing taint flags token such as (O) or (POE) */
    if (next_token(&cursor, &tok_extra, &len_extra)) {
        parse_taint(tok_extra, len_extra, out->taint, sizeof(out->taint),
                    &out->taint_flags);
    }

    return KIRA_KMOD_OK;
}

static void record_entry_stats(kira_kmod_stats_t *st,
                               const kira_kmod_entry_t *e) {
    st->total_modules++;
    st->total_memory_bytes += e->size_bytes;

    switch (e->state) {
        case KIRA_KMOD_STATE_LIVE:      st->live_count++;      break;
        case KIRA_KMOD_STATE_LOADING:   st->loading_count++;   break;
        case KIRA_KMOD_STATE_UNLOADING: st->unloading_count++; break;
        default: break;
    }

    switch (e->driver_class) {
        case KIRA_KMOD_CLASS_GPU:
            st->gpu_count++;
            st->gpu_memory_bytes += e->size_bytes;
            break;
        case KIRA_KMOD_CLASS_STORAGE:
            st->storage_count++;
            st->storage_memory_bytes += e->size_bytes;
            break;
        case KIRA_KMOD_CLASS_WIFI:
            st->wifi_count++;
            st->wifi_memory_bytes += e->size_bytes;
            break;
        default:
            st->other_count++;
            break;
    }

    if (e->taint[0] != '\0') {
        st->tainted_count++;
    }
}

static bool is_blank_line(const char *s, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (!isspace((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

int kira_kmod_parse_buffer(const char *buf, size_t len,
                           kira_kmod_inventory_t *inv) {
    if (inv == NULL || (buf == NULL && len > 0)) {
        return KIRA_KMOD_ERR_INVALID;
    }

    kira_kmod_init(inv);
    if (buf == NULL || len == 0) {
        return KIRA_KMOD_OK;
    }

    char line_buf[1024];
    size_t pos = 0;
    uint32_t line_no = 0;

    while (pos < len) {
        line_no++;
        size_t start = pos;
        while (pos < len && buf[pos] != '\n') {
            pos++;
        }
        size_t line_len = pos - start;
        if (pos < len && buf[pos] == '\n') {
            pos++;
        }
        if (line_len > 0 && buf[start + line_len - 1] == '\r') {
            line_len--;
        }

        if (is_blank_line(buf + start, line_len)) {
            continue;
        }

        if (line_len >= sizeof(line_buf)) {
            inv->skipped_malformed++;
            continue;
        }

        memcpy(line_buf, buf + start, line_len);
        line_buf[line_len] = '\0';

        kira_kmod_entry_t entry;
        int rc = kira_kmod_parse_line(line_buf, line_no, &entry);
        if (rc != KIRA_KMOD_OK) {
            inv->skipped_malformed++;
            continue;
        }

        if (inv->count >= KIRA_KMOD_MAX_MODULES) {
            inv->truncated = true;
            continue;
        }

        inv->entries[inv->count++] = entry;
        record_entry_stats(&inv->stats, &entry);
    }

    return KIRA_KMOD_OK;
}

int kira_kmod_load_file(const char *path, kira_kmod_inventory_t *inv) {
    if (inv == NULL) {
        return KIRA_KMOD_ERR_INVALID;
    }

    const char *target = (path != NULL && path[0] != '\0')
                             ? path
                             : KIRA_KMOD_DEFAULT_PATH;

    FILE *fp = fopen(target, "r");
    if (fp == NULL) {
        return KIRA_KMOD_ERR_IO;
    }

    kira_kmod_init(inv);

    char line[1024];
    uint32_t line_no = 0;
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        line_no++;
        size_t n = strlen(line);

        /* Discard remainder of overly long lines */
        if (n > 0 && line[n - 1] != '\n' && !feof(fp)) {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
            }
            inv->skipped_malformed++;
            continue;
        }

        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }

        if (is_blank_line(line, n)) {
            continue;
        }

        kira_kmod_entry_t entry;
        int rc = kira_kmod_parse_line(line, line_no, &entry);
        if (rc != KIRA_KMOD_OK) {
            inv->skipped_malformed++;
            continue;
        }

        if (inv->count >= KIRA_KMOD_MAX_MODULES) {
            inv->truncated = true;
            continue;
        }

        inv->entries[inv->count++] = entry;
        record_entry_stats(&inv->stats, &entry);
    }

    if (ferror(fp)) {
        fclose(fp);
        return KIRA_KMOD_ERR_IO;
    }

    fclose(fp);
    return KIRA_KMOD_OK;
}

const kira_kmod_entry_t *kira_kmod_find(const kira_kmod_inventory_t *inv,
                                        const char *name) {
    if (inv == NULL || name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < inv->count; i++) {
        if (kmod_name_eq(inv->entries[i].name, name)) {
            return &inv->entries[i];
        }
    }
    return NULL;
}

size_t kira_kmod_filter_by_class(const kira_kmod_inventory_t *inv,
                                 kira_kmod_class_t cls,
                                 const kira_kmod_entry_t **out_ptrs,
                                 size_t max_out) {
    if (inv == NULL) {
        return 0;
    }
    size_t matched = 0;
    for (size_t i = 0; i < inv->count; i++) {
        if (inv->entries[i].driver_class == cls) {
            if (out_ptrs != NULL && matched < max_out) {
                out_ptrs[matched] = &inv->entries[i];
            }
            matched++;
        }
    }
    return (out_ptrs != NULL && matched > max_out) ? max_out : matched;
}

size_t kira_kmod_filter_by_state(const kira_kmod_inventory_t *inv,
                                 kira_kmod_state_t state,
                                 const kira_kmod_entry_t **out_ptrs,
                                 size_t max_out) {
    if (inv == NULL) {
        return 0;
    }
    size_t matched = 0;
    for (size_t i = 0; i < inv->count; i++) {
        if (inv->entries[i].state == state) {
            if (out_ptrs != NULL && matched < max_out) {
                out_ptrs[matched] = &inv->entries[i];
            }
            matched++;
        }
    }
    return (out_ptrs != NULL && matched > max_out) ? max_out : matched;
}

static int cmp_entry_mem_desc(const void *pa, const void *pb) {
    const kira_kmod_entry_t *a = (const kira_kmod_entry_t *)pa;
    const kira_kmod_entry_t *b = (const kira_kmod_entry_t *)pb;
    if (a->size_bytes > b->size_bytes) {
        return -1;
    }
    if (a->size_bytes < b->size_bytes) {
        return 1;
    }
    return strcmp(a->name, b->name);
}

int kira_kmod_sort_by_memory_desc(kira_kmod_inventory_t *inv) {
    if (inv == NULL) {
        return KIRA_KMOD_ERR_INVALID;
    }
    if (inv->count > 1) {
        qsort(inv->entries, inv->count, sizeof(inv->entries[0]),
              cmp_entry_mem_desc);
    }
    return KIRA_KMOD_OK;
}

int kira_kmod_format_summary(const kira_kmod_inventory_t *inv,
                             char *buf, size_t buf_size) {
    if (inv == NULL || buf == NULL || buf_size == 0) {
        return KIRA_KMOD_ERR_INVALID;
    }

    int written = snprintf(
        buf, buf_size,
        "modules=%zu total_bytes=%llu live=%zu loading=%zu unloading=%zu "
        "gpu=%zu storage=%zu wifi=%zu other=%zu tainted=%zu",
        inv->stats.total_modules,
        (unsigned long long)inv->stats.total_memory_bytes,
        inv->stats.live_count,
        inv->stats.loading_count,
        inv->stats.unloading_count,
        inv->stats.gpu_count,
        inv->stats.storage_count,
        inv->stats.wifi_count,
        inv->stats.other_count,
        inv->stats.tainted_count);

    if (written < 0) {
        return KIRA_KMOD_ERR_IO;
    }
    if ((size_t)written >= buf_size) {
        return KIRA_KMOD_ERR_OVERFLOW;
    }
    return written;
}

/* ============================================================================
 * Kira-DriverKit: Userspace Driver Lifecycle & Hardware-Class Binding Controller
 * ============================================================================ */

static bool dk_is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0U;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return (acc == 0U);
}

static bool dk_is_valid_sandbox_tier(kira_dk_sandbox_tier_t tier) {
    return (tier == KIRA_DK_SANDBOX_STRICT_USERSPACE ||
            tier == KIRA_DK_SANDBOX_MEDIATED_DMA ||
            tier == KIRA_DK_SANDBOX_KERNEL_PRIVILEGED);
}

static bool dk_is_valid_bus(kira_dk_bus_t bus) {
    return (bus == KIRA_DK_BUS_PCI ||
            bus == KIRA_DK_BUS_USB ||
            bus == KIRA_DK_BUS_VIRTUAL);
}

static bool dk_is_revoked(const kira_driverkit_reg_t *reg,
                          const kira_dk_manifest_t *m) {
    if (reg == NULL || m == NULL) {
        return false;
    }
    for (size_t i = 0; i < reg->revocation_count; i++) {
        const kira_dk_revocation_t *r = &reg->revocations[i];
        if (r->by_hash) {
            if (memcmp(r->sha256, m->image_sha256, KIRA_DK_HASH_LEN) == 0) {
                return true;
            }
        } else {
            if (r->signer[0] != '\0' && strcmp(r->signer, m->signer) == 0) {
                return true;
            }
        }
    }
    return false;
}

static void dk_recount_states(kira_driverkit_reg_t *reg) {
    size_t running = 0;
    size_t faulted = 0;
    size_t quarantined = 0;
    for (size_t i = 0; i < reg->driver_count; i++) {
        switch (reg->drivers[i].state) {
            case KIRA_DK_STATE_RUNNING:     running++;     break;
            case KIRA_DK_STATE_FAULTED:     faulted++;     break;
            case KIRA_DK_STATE_QUARANTINED: quarantined++; break;
            default: break;
        }
    }
    reg->stats.running_count = running;
    reg->stats.faulted_count = faulted;
    reg->stats.quarantined_count = quarantined;
}

static void dk_quarantine_driver(kira_driverkit_reg_t *reg,
                                 kira_dk_driver_t *drv,
                                 uint64_t now_ms) {
    drv->state = KIRA_DK_STATE_QUARANTINED;
    drv->last_transition_ms = now_ms;
    if (drv->manifest.has_fallback_gen && !drv->rollback_active) {
        drv->rollback_active = true;
        reg->stats.rollbacks_triggered++;
    }
}

void kira_driverkit_init(kira_driverkit_reg_t *reg, uint32_t policy_flags) {
    if (reg == NULL) {
        return;
    }
    memset(reg, 0, sizeof(*reg));
    reg->policy_flags = policy_flags;
}

const char *kira_driverkit_state_str(kira_dk_state_t state) {
    switch (state) {
        case KIRA_DK_STATE_UNBOUND:     return "UNBOUND";
        case KIRA_DK_STATE_MATCHED:     return "MATCHED";
        case KIRA_DK_STATE_PROBING:     return "PROBING";
        case KIRA_DK_STATE_RUNNING:     return "RUNNING";
        case KIRA_DK_STATE_FAULTED:     return "FAULTED";
        case KIRA_DK_STATE_QUARANTINED: return "QUARANTINED";
        default:                        return "UNKNOWN";
    }
}

const char *kira_driverkit_bus_str(kira_dk_bus_t bus) {
    switch (bus) {
        case KIRA_DK_BUS_PCI:     return "pci";
        case KIRA_DK_BUS_USB:     return "usb";
        case KIRA_DK_BUS_VIRTUAL: return "virtual";
        default:                  return "none";
    }
}

const char *kira_driverkit_sandbox_str(kira_dk_sandbox_tier_t tier) {
    switch (tier) {
        case KIRA_DK_SANDBOX_STRICT_USERSPACE:  return "strict-userspace";
        case KIRA_DK_SANDBOX_MEDIATED_DMA:      return "mediated-dma";
        case KIRA_DK_SANDBOX_KERNEL_PRIVILEGED: return "kernel-privileged";
        default:                                return "invalid";
    }
}

const char *kira_driverkit_gpu_tier_str(kira_dk_gpu_tier_t tier) {
    switch (tier) {
        case KIRA_DK_GPU_TIER1_MODERN: return "tier1-modern";
        case KIRA_DK_GPU_TIER2_LEGACY: return "tier2-legacy";
        default:                       return "unknown";
    }
}

int kira_driverkit_verify_manifest(const kira_driverkit_reg_t *reg,
                                   const kira_dk_manifest_t *manifest) {
    if (reg == NULL || manifest == NULL) {
        return KIRA_DK_ERR_INVALID;
    }
    if (manifest->name[0] == '\0' || !dk_is_valid_bus(manifest->match_rule.bus) ||
        !dk_is_valid_sandbox_tier(manifest->sandbox_tier)) {
        return KIRA_DK_ERR_INVALID;
    }

    /* Fail-closed signature verification */
    if (!manifest->manifest_signed ||
        manifest->signer[0] == '\0' ||
        dk_is_all_zero(manifest->image_sha256, KIRA_DK_HASH_LEN) ||
        dk_is_all_zero(manifest->ed25519_sig, KIRA_DK_SIG_LEN)) {
        return KIRA_DK_ERR_UNSIGNED;
    }

    /* BYOVD binary hash & signer revocation gate */
    if (dk_is_revoked(reg, manifest)) {
        return KIRA_DK_ERR_REVOKED;
    }

    /* Fail-closed forbidden host privilege check */
    if ((manifest->requested_privs & KIRA_DK_PRIV_FORBIDDEN_MASK) != 0U) {
        return KIRA_DK_ERR_FORBIDDEN_PRIV;
    }

    /* Strict userspace sandbox cannot request direct IOMMU DMA */
    if (manifest->sandbox_tier == KIRA_DK_SANDBOX_STRICT_USERSPACE &&
        (manifest->requested_privs & KIRA_DK_PRIV_IOMMU_DMA) != 0U) {
        return KIRA_DK_ERR_FORBIDDEN_PRIV;
    }

    /* Kernel-privileged tier requires explicit registry policy opt-in */
    if (manifest->sandbox_tier == KIRA_DK_SANDBOX_KERNEL_PRIVILEGED &&
        (reg->policy_flags & KIRA_DK_POLICY_ALLOW_KERNEL_TIER) == 0U) {
        return KIRA_DK_ERR_FORBIDDEN_PRIV;
    }

    return KIRA_DK_OK;
}

int kira_driverkit_register(kira_driverkit_reg_t *reg,
                            const kira_dk_manifest_t *manifest,
                            size_t *out_idx) {
    if (reg == NULL || manifest == NULL) {
        return KIRA_DK_ERR_INVALID;
    }

    int vrc = kira_driverkit_verify_manifest(reg, manifest);
    if (vrc != KIRA_DK_OK) {
        if (vrc == KIRA_DK_ERR_UNSIGNED) {
            reg->stats.rejected_unsigned++;
        } else if (vrc == KIRA_DK_ERR_REVOKED) {
            reg->stats.rejected_revoked++;
        } else if (vrc == KIRA_DK_ERR_FORBIDDEN_PRIV) {
            reg->stats.rejected_priv++;
        }
        return vrc;
    }

    for (size_t i = 0; i < reg->driver_count; i++) {
        if (strcmp(reg->drivers[i].manifest.name, manifest->name) == 0) {
            return KIRA_DK_ERR_DUPLICATE;
        }
    }

    if (reg->driver_count >= KIRA_DK_MAX_DRIVERS) {
        return KIRA_DK_ERR_FULL;
    }

    size_t idx = reg->driver_count++;
    kira_dk_driver_t *drv = &reg->drivers[idx];
    memset(drv, 0, sizeof(*drv));
    drv->manifest = *manifest;
    drv->manifest.name[KIRA_DK_NAME_MAX - 1] = '\0';
    drv->manifest.signer[KIRA_DK_SIGNER_MAX - 1] = '\0';
    if (drv->manifest.restart_budget == 0U) {
        drv->manifest.restart_budget = KIRA_DK_DEFAULT_RESTART_BUDGET;
    }
    if (drv->manifest.watchdog_timeout_ms == 0ULL) {
        drv->manifest.watchdog_timeout_ms = KIRA_DK_DEFAULT_WATCHDOG_MS;
    }
    drv->state = KIRA_DK_STATE_UNBOUND;

    reg->stats.registered_count = reg->driver_count;
    dk_recount_states(reg);

    if (out_idx != NULL) {
        *out_idx = idx;
    }
    return KIRA_DK_OK;
}

int kira_driverkit_revoke_hash(kira_driverkit_reg_t *reg,
                               const uint8_t sha256[KIRA_DK_HASH_LEN]) {
    if (reg == NULL || sha256 == NULL || dk_is_all_zero(sha256, KIRA_DK_HASH_LEN)) {
        return KIRA_DK_ERR_INVALID;
    }
    if (reg->revocation_count >= KIRA_DK_MAX_REVOKED) {
        return KIRA_DK_ERR_FULL;
    }

    kira_dk_revocation_t *r = &reg->revocations[reg->revocation_count++];
    memset(r, 0, sizeof(*r));
    r->by_hash = true;
    memcpy(r->sha256, sha256, KIRA_DK_HASH_LEN);

    for (size_t i = 0; i < reg->driver_count; i++) {
        if (memcmp(reg->drivers[i].manifest.image_sha256, sha256,
                   KIRA_DK_HASH_LEN) == 0) {
            dk_quarantine_driver(reg, &reg->drivers[i],
                                 reg->drivers[i].last_transition_ms);
        }
    }
    dk_recount_states(reg);
    return KIRA_DK_OK;
}

int kira_driverkit_revoke_signer(kira_driverkit_reg_t *reg,
                                 const char *signer) {
    if (reg == NULL || signer == NULL || signer[0] == '\0') {
        return KIRA_DK_ERR_INVALID;
    }
    if (reg->revocation_count >= KIRA_DK_MAX_REVOKED) {
        return KIRA_DK_ERR_FULL;
    }

    kira_dk_revocation_t *r = &reg->revocations[reg->revocation_count++];
    memset(r, 0, sizeof(*r));
    r->by_hash = false;
    snprintf(r->signer, sizeof(r->signer), "%s", signer);

    for (size_t i = 0; i < reg->driver_count; i++) {
        if (strcmp(reg->drivers[i].manifest.signer, r->signer) == 0) {
            dk_quarantine_driver(reg, &reg->drivers[i],
                                 reg->drivers[i].last_transition_ms);
        }
    }
    dk_recount_states(reg);
    return KIRA_DK_OK;
}

int kira_driverkit_pin_legacy_fw(kira_driverkit_reg_t *reg,
                                 const kira_dk_device_id_t *dev,
                                 const uint8_t fw_sha256[KIRA_DK_HASH_LEN]) {
    if (reg == NULL || dev == NULL || fw_sha256 == NULL ||
        !dk_is_valid_bus(dev->bus) || dev->vendor_id == 0U ||
        dev->device_id == 0U || dk_is_all_zero(fw_sha256, KIRA_DK_HASH_LEN)) {
        return KIRA_DK_ERR_INVALID;
    }
    if ((reg->policy_flags & KIRA_DK_POLICY_ALLOW_TOFU_FW) == 0U) {
        return KIRA_DK_ERR_FORBIDDEN_PRIV;
    }
    if (reg->tofu_pin_count >= KIRA_DK_MAX_TOFU_PINS) {
        return KIRA_DK_ERR_FULL;
    }

    kira_dk_tofu_pin_t *pin = &reg->tofu_pins[reg->tofu_pin_count++];
    memset(pin, 0, sizeof(*pin));
    pin->device = *dev;
    memcpy(pin->fw_sha256, fw_sha256, KIRA_DK_HASH_LEN);
    pin->audit_logged = true;
    return KIRA_DK_OK;
}

bool kira_driverkit_verify_legacy_fw(const kira_driverkit_reg_t *reg,
                                     const kira_dk_device_id_t *dev,
                                     const uint8_t fw_sha256[KIRA_DK_HASH_LEN],
                                     bool signed_bundle) {
    if (reg == NULL || dev == NULL || fw_sha256 == NULL ||
        dk_is_all_zero(fw_sha256, KIRA_DK_HASH_LEN)) {
        return false;
    }
    if (signed_bundle) {
        return true;
    }
    if ((reg->policy_flags & KIRA_DK_POLICY_ALLOW_TOFU_FW) == 0U) {
        return false;
    }
    for (size_t i = 0; i < reg->tofu_pin_count; i++) {
        const kira_dk_tofu_pin_t *p = &reg->tofu_pins[i];
        if (p->device.bus == dev->bus &&
            p->device.vendor_id == dev->vendor_id &&
            p->device.device_id == dev->device_id &&
            memcmp(p->fw_sha256, fw_sha256, KIRA_DK_HASH_LEN) == 0) {
            return true;
        }
    }
    return false;
}

uint32_t kira_driverkit_match_rank(const kira_dk_device_id_t *rule,
                                   const kira_dk_device_id_t *dev) {
    if (rule == NULL || dev == NULL || !dk_is_valid_bus(rule->bus) ||
        rule->bus != dev->bus) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->vendor_id != 0U && rule->vendor_id != dev->vendor_id) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->device_id != 0U && rule->device_id != dev->device_id) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->subvendor_id != 0U && rule->subvendor_id != dev->subvendor_id) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->subdevice_id != 0U && rule->subdevice_id != dev->subdevice_id) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->class_code != 0U && rule->class_code != dev->class_code) {
        return KIRA_DK_RANK_NO_MATCH;
    }
    if (rule->hw_class != KIRA_DK_CLASS_OTHER &&
        rule->hw_class != dev->hw_class) {
        return KIRA_DK_RANK_NO_MATCH;
    }

    if (rule->vendor_id != 0U && rule->device_id != 0U &&
        rule->subvendor_id != 0U && rule->subdevice_id != 0U) {
        return KIRA_DK_RANK_EXACT_SUBSYS;
    }
    if (rule->vendor_id != 0U && rule->device_id != 0U) {
        return KIRA_DK_RANK_EXACT_VENDEV;
    }
    if (rule->vendor_id != 0U &&
        (rule->class_code != 0U || rule->hw_class != KIRA_DK_CLASS_OTHER)) {
        return KIRA_DK_RANK_VENDOR_CLASS;
    }
    if (rule->class_code != 0U || rule->hw_class != KIRA_DK_CLASS_OTHER) {
        return KIRA_DK_RANK_CLASS_GENERIC;
    }

    return KIRA_DK_RANK_NO_MATCH;
}

static bool dk_driver_beats(const kira_dk_driver_t *cand, uint32_t cand_rank,
                            const kira_dk_driver_t *best, uint32_t best_rank) {
    if (cand_rank != best_rank) {
        return (cand_rank < best_rank);
    }
    if (cand->manifest.version_major != best->manifest.version_major) {
        return (cand->manifest.version_major > best->manifest.version_major);
    }
    if (cand->manifest.version_minor != best->manifest.version_minor) {
        return (cand->manifest.version_minor > best->manifest.version_minor);
    }
    if (cand->manifest.sandbox_tier != best->manifest.sandbox_tier) {
        return (cand->manifest.sandbox_tier < best->manifest.sandbox_tier);
    }
    return (strcmp(cand->manifest.name, best->manifest.name) < 0);
}

int kira_driverkit_find_best_driver(const kira_driverkit_reg_t *reg,
                                    const kira_dk_device_id_t *dev,
                                    size_t *out_idx,
                                    uint32_t *out_rank) {
    if (reg == NULL || dev == NULL || out_idx == NULL) {
        return KIRA_DK_ERR_INVALID;
    }

    bool found = false;
    size_t best_idx = 0;
    uint32_t best_rank = KIRA_DK_RANK_NO_MATCH;

    for (size_t i = 0; i < reg->driver_count; i++) {
        const kira_dk_driver_t *drv = &reg->drivers[i];
        if (drv->state == KIRA_DK_STATE_QUARANTINED ||
            dk_is_revoked(reg, &drv->manifest)) {
            continue;
        }
        uint32_t rank = kira_driverkit_match_rank(&drv->manifest.match_rule, dev);
        if (rank == KIRA_DK_RANK_NO_MATCH) {
            continue;
        }
        if (!found || dk_driver_beats(drv, rank, &reg->drivers[best_idx], best_rank)) {
            found = true;
            best_idx = i;
            best_rank = rank;
        }
    }

    if (!found) {
        if (out_rank != NULL) {
            *out_rank = KIRA_DK_RANK_NO_MATCH;
        }
        return KIRA_DK_ERR_NOT_FOUND;
    }

    *out_idx = best_idx;
    if (out_rank != NULL) {
        *out_rank = best_rank;
    }
    return KIRA_DK_OK;
}

int kira_driverkit_bind_device(kira_driverkit_reg_t *reg,
                               const kira_dk_device_id_t *dev,
                               size_t *out_idx,
                               uint32_t *out_rank) {
    if (reg == NULL || dev == NULL || out_idx == NULL) {
        return KIRA_DK_ERR_INVALID;
    }

    size_t idx = 0;
    uint32_t rank = KIRA_DK_RANK_NO_MATCH;
    int rc = kira_driverkit_find_best_driver(reg, dev, &idx, &rank);
    if (rc != KIRA_DK_OK) {
        if (out_rank != NULL) {
            *out_rank = KIRA_DK_RANK_NO_MATCH;
        }
        return rc;
    }

    kira_dk_driver_t *drv = &reg->drivers[idx];
    if (drv->state != KIRA_DK_STATE_UNBOUND) {
        return KIRA_DK_ERR_BAD_STATE;
    }

    drv->bound_device = *dev;
    drv->has_bound_device = true;
    drv->state = KIRA_DK_STATE_MATCHED;
    dk_recount_states(reg);

    *out_idx = idx;
    if (out_rank != NULL) {
        *out_rank = rank;
    }
    return KIRA_DK_OK;
}

int kira_driverkit_transition(kira_driverkit_reg_t *reg,
                              size_t driver_idx,
                              kira_dk_state_t next_state,
                              uint64_t now_ms) {
    if (reg == NULL || driver_idx >= reg->driver_count) {
        return KIRA_DK_ERR_INVALID;
    }

    kira_dk_driver_t *drv = &reg->drivers[driver_idx];
    if (drv->state == KIRA_DK_STATE_QUARANTINED) {
        return KIRA_DK_ERR_QUARANTINED;
    }

    bool allowed = false;
    switch (drv->state) {
        case KIRA_DK_STATE_UNBOUND:
            allowed = (next_state == KIRA_DK_STATE_MATCHED);
            break;
        case KIRA_DK_STATE_MATCHED:
            allowed = (next_state == KIRA_DK_STATE_PROBING ||
                       next_state == KIRA_DK_STATE_UNBOUND);
            break;
        case KIRA_DK_STATE_PROBING:
            allowed = (next_state == KIRA_DK_STATE_RUNNING ||
                       next_state == KIRA_DK_STATE_FAULTED);
            break;
        case KIRA_DK_STATE_RUNNING:
            allowed = (next_state == KIRA_DK_STATE_FAULTED ||
                       next_state == KIRA_DK_STATE_UNBOUND);
            break;
        case KIRA_DK_STATE_FAULTED:
            if (next_state == KIRA_DK_STATE_PROBING) {
                return kira_driverkit_attempt_restart(reg, driver_idx, now_ms);
            }
            allowed = (next_state == KIRA_DK_STATE_QUARANTINED ||
                       next_state == KIRA_DK_STATE_UNBOUND);
            break;
        default:
            allowed = false;
            break;
    }

    if (!allowed) {
        return KIRA_DK_ERR_BAD_STATE;
    }

    if (next_state == KIRA_DK_STATE_QUARANTINED) {
        dk_quarantine_driver(reg, drv, now_ms);
    } else {
        drv->state = next_state;
        drv->last_transition_ms = now_ms;
        if (next_state == KIRA_DK_STATE_PROBING) {
            drv->probe_start_ms = now_ms;
        } else if (next_state == KIRA_DK_STATE_UNBOUND) {
            drv->has_bound_device = false;
            memset(&drv->bound_device, 0, sizeof(drv->bound_device));
        }
    }

    dk_recount_states(reg);
    return KIRA_DK_OK;
}

int kira_driverkit_report_fault(kira_driverkit_reg_t *reg,
                                size_t driver_idx,
                                int fault_code,
                                uint64_t now_ms) {
    if (reg == NULL || driver_idx >= reg->driver_count) {
        return KIRA_DK_ERR_INVALID;
    }

    kira_dk_driver_t *drv = &reg->drivers[driver_idx];
    if (drv->state == KIRA_DK_STATE_QUARANTINED) {
        return KIRA_DK_ERR_QUARANTINED;
    }
    if (drv->state != KIRA_DK_STATE_PROBING &&
        drv->state != KIRA_DK_STATE_RUNNING &&
        drv->state != KIRA_DK_STATE_FAULTED) {
        return KIRA_DK_ERR_BAD_STATE;
    }

    drv->total_faults++;
    drv->last_fault_code = fault_code;
    drv->last_transition_ms = now_ms;

    if (drv->restart_count >= drv->manifest.restart_budget) {
        dk_quarantine_driver(reg, drv, now_ms);
        dk_recount_states(reg);
        return KIRA_DK_ERR_QUARANTINED;
    }

    drv->state = KIRA_DK_STATE_FAULTED;
    dk_recount_states(reg);
    return KIRA_DK_OK;
}

int kira_driverkit_attempt_restart(kira_driverkit_reg_t *reg,
                                   size_t driver_idx,
                                   uint64_t now_ms) {
    if (reg == NULL || driver_idx >= reg->driver_count) {
        return KIRA_DK_ERR_INVALID;
    }

    kira_dk_driver_t *drv = &reg->drivers[driver_idx];
    if (drv->state == KIRA_DK_STATE_QUARANTINED) {
        return KIRA_DK_ERR_QUARANTINED;
    }
    if (drv->state != KIRA_DK_STATE_FAULTED) {
        return KIRA_DK_ERR_BAD_STATE;
    }
    if (dk_is_revoked(reg, &drv->manifest)) {
        dk_quarantine_driver(reg, drv, now_ms);
        dk_recount_states(reg);
        return KIRA_DK_ERR_REVOKED;
    }
    if (drv->restart_count >= drv->manifest.restart_budget) {
        dk_quarantine_driver(reg, drv, now_ms);
        dk_recount_states(reg);
        return KIRA_DK_ERR_QUARANTINED;
    }

    drv->restart_count++;
    drv->probe_start_ms = now_ms;
    drv->last_transition_ms = now_ms;
    drv->state = KIRA_DK_STATE_PROBING;
    dk_recount_states(reg);
    return KIRA_DK_OK;
}

int kira_driverkit_check_watchdog(kira_driverkit_reg_t *reg,
                                  size_t driver_idx,
                                  uint64_t now_ms) {
    if (reg == NULL || driver_idx >= reg->driver_count) {
        return KIRA_DK_ERR_INVALID;
    }

    kira_dk_driver_t *drv = &reg->drivers[driver_idx];
    if (drv->state != KIRA_DK_STATE_PROBING) {
        return KIRA_DK_OK;
    }
    if (now_ms >= drv->probe_start_ms &&
        (now_ms - drv->probe_start_ms) >= drv->manifest.watchdog_timeout_ms) {
        return kira_driverkit_report_fault(reg, driver_idx, -110, now_ms);
    }
    return KIRA_DK_OK;
}

int kira_driverkit_admin_reset(kira_driverkit_reg_t *reg, size_t driver_idx) {
    if (reg == NULL || driver_idx >= reg->driver_count) {
        return KIRA_DK_ERR_INVALID;
    }

    kira_dk_driver_t *drv = &reg->drivers[driver_idx];
    if (dk_is_revoked(reg, &drv->manifest)) {
        return KIRA_DK_ERR_REVOKED;
    }

    drv->state = KIRA_DK_STATE_UNBOUND;
    drv->has_bound_device = false;
    memset(&drv->bound_device, 0, sizeof(drv->bound_device));
    drv->restart_count = 0U;
    drv->last_fault_code = 0;
    drv->rollback_active = false;
    dk_recount_states(reg);
    return KIRA_DK_OK;
}

static bool dk_is_intel_haswell_or_gen7(uint16_t dev_id) {
    /* Intel Sandy Bridge (Gen6), Ivy Bridge (Gen7), and Haswell (Gen7.5) PCI IDs */
    if ((dev_id >= 0x0102U && dev_id <= 0x0126U) ||
        (dev_id >= 0x0152U && dev_id <= 0x016AU) ||
        (dev_id >= 0x0402U && dev_id <= 0x042EU) ||
        (dev_id >= 0x0A02U && dev_id <= 0x0A2EU) ||
        (dev_id >= 0x0C02U && dev_id <= 0x0C2EU) ||
        (dev_id >= 0x0D02U && dev_id <= 0x0D2EU)) {
        return true;
    }
    return false;
}

static bool dk_is_intel_modern_gen12_plus(uint16_t dev_id) {
    /* Intel Tiger Lake / Alder Lake / Raptor Lake / Meteor Lake / Arc Xe GPUs */
    if ((dev_id >= 0x4680U && dev_id <= 0x46D2U) ||
        (dev_id >= 0x5690U && dev_id <= 0x56C1U) ||
        (dev_id >= 0x7D40U && dev_id <= 0x7DD5U) ||
        (dev_id >= 0x9A40U && dev_id <= 0x9A78U) ||
        (dev_id >= 0xA780U && dev_id <= 0xA7ABU) ||
        (dev_id >= 0xE202U && dev_id <= 0xE216U)) {
        return true;
    }
    return false;
}

int kira_driverkit_select_gpu_profile(const kira_dk_device_id_t *dev,
                                      kira_dk_gpu_profile_t *out_profile) {
    if (dev == NULL || out_profile == NULL || dev->bus != KIRA_DK_BUS_PCI ||
        dev->hw_class != KIRA_DK_CLASS_GPU || dev->vendor_id == 0U) {
        return KIRA_DK_ERR_INVALID;
    }

    memset(out_profile, 0, sizeof(*out_profile));

    switch (dev->vendor_id) {
        case 0x8086U: /* Intel */
            if (dk_is_intel_haswell_or_gen7(dev->device_id)) {
                out_profile->tier = KIRA_DK_GPU_TIER2_LEGACY;
                out_profile->kernel_driver = "i915";
                out_profile->mesa_driver = "crocus";
                out_profile->vulkan_supported = false;
                out_profile->prefer_gl_fallback = true;
                out_profile->requires_signed_fw_bundle = false;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            } else if (dk_is_intel_modern_gen12_plus(dev->device_id)) {
                out_profile->tier = KIRA_DK_GPU_TIER1_MODERN;
                out_profile->kernel_driver = "xe";
                out_profile->mesa_driver = "iris";
                out_profile->vulkan_supported = true;
                out_profile->prefer_gl_fallback = false;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            } else {
                /* Intel Gen8-Gen11 (Broadwell through Ice Lake) */
                out_profile->tier = KIRA_DK_GPU_TIER2_LEGACY;
                out_profile->kernel_driver = "i915";
                out_profile->mesa_driver = "iris";
                out_profile->vulkan_supported = true;
                out_profile->prefer_gl_fallback = true;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            }
            break;

        case 0x1002U: /* AMD */
            if (dev->device_id >= 0x6600U) {
                out_profile->tier = KIRA_DK_GPU_TIER1_MODERN;
                out_profile->kernel_driver = "amdgpu";
                out_profile->mesa_driver = "radv";
                out_profile->vulkan_supported = true;
                out_profile->prefer_gl_fallback = false;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            } else {
                out_profile->tier = KIRA_DK_GPU_TIER2_LEGACY;
                out_profile->kernel_driver = "radeon";
                out_profile->mesa_driver = "r600";
                out_profile->vulkan_supported = false;
                out_profile->prefer_gl_fallback = true;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            }
            break;

        case 0x10DEU: /* NVIDIA */
            if (dev->device_id >= 0x1E00U) {
                out_profile->tier = KIRA_DK_GPU_TIER1_MODERN;
                out_profile->kernel_driver = "nvidia-open";
                out_profile->mesa_driver = "nvk";
                out_profile->vulkan_supported = true;
                out_profile->prefer_gl_fallback = false;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            } else {
                out_profile->tier = KIRA_DK_GPU_TIER2_LEGACY;
                out_profile->kernel_driver = "nouveau";
                out_profile->mesa_driver = "nvk-legacy";
                out_profile->vulkan_supported = false;
                out_profile->prefer_gl_fallback = true;
                out_profile->requires_signed_fw_bundle = true;
                out_profile->recommended_sandbox = KIRA_DK_SANDBOX_MEDIATED_DMA;
            }
            break;

        case 0x1AF4U: /* VirtIO */
            out_profile->tier = KIRA_DK_GPU_TIER1_MODERN;
            out_profile->kernel_driver = "virtio_gpu";
            out_profile->mesa_driver = "venus";
            out_profile->vulkan_supported = true;
            out_profile->prefer_gl_fallback = false;
            out_profile->requires_signed_fw_bundle = false;
            out_profile->recommended_sandbox = KIRA_DK_SANDBOX_STRICT_USERSPACE;
            break;

        default:
            out_profile->tier = KIRA_DK_GPU_TIER2_LEGACY;
            out_profile->kernel_driver = "simpledrm";
            out_profile->mesa_driver = "llvmpipe";
            out_profile->vulkan_supported = false;
            out_profile->prefer_gl_fallback = true;
            out_profile->requires_signed_fw_bundle = false;
            out_profile->recommended_sandbox = KIRA_DK_SANDBOX_STRICT_USERSPACE;
            break;
    }

    return KIRA_DK_OK;
}

int kira_driverkit_format_summary(const kira_driverkit_reg_t *reg,
                                  char *buf, size_t buf_size) {
    if (reg == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_DK_ERR_INVALID;
    }

    int written = snprintf(
        buf, buf_size,
        "drivers=%zu running=%zu faulted=%zu quarantined=%zu "
        "rej_unsigned=%zu rej_revoked=%zu rej_priv=%zu rollbacks=%zu",
        reg->stats.registered_count,
        reg->stats.running_count,
        reg->stats.faulted_count,
        reg->stats.quarantined_count,
        reg->stats.rejected_unsigned,
        reg->stats.rejected_revoked,
        reg->stats.rejected_priv,
        reg->stats.rollbacks_triggered);

    if (written < 0) {
        return KIRA_DK_ERR_INVALID;
    }
    if ((size_t)written >= buf_size) {
        return KIRA_DK_ERR_OVERFLOW;
    }
    return written;
}
