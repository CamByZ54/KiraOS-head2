#define _POSIX_C_SOURCE 200809L

#include "kira_zram.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Internal Helpers
 * -------------------------------------------------------------------------- */

static bool read_file_to_buf(const char *path, char *buf, size_t buf_size, kira_zram_err_t *out_err) {
    if (path == NULL || buf == NULL || buf_size == 0) {
        if (out_err != NULL) {
            *out_err = KIRA_ZRAM_ERR_INVALID;
        }
        return false;
    }

    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        if (out_err != NULL) {
            *out_err = (errno == ENOENT) ? KIRA_ZRAM_ERR_NOT_FOUND : KIRA_ZRAM_ERR_IO;
        }
        return false;
    }

    size_t total = 0;
    while (total + 1 < buf_size) {
        size_t n = fread(buf + total, 1, buf_size - 1 - total, fp);
        total += n;
        if (n == 0) {
            break;
        }
    }

    if (ferror(fp)) {
        fclose(fp);
        if (out_err != NULL) {
            *out_err = KIRA_ZRAM_ERR_IO;
        }
        return false;
    }

    /* Check if file exceeded buffer size */
    if (total + 1 == buf_size && fgetc(fp) != EOF) {
        fclose(fp);
        if (out_err != NULL) {
            *out_err = KIRA_ZRAM_ERR_OVERFLOW;
        }
        return false;
    }

    fclose(fp);
    buf[total] = '\0';
    if (out_err != NULL) {
        *out_err = KIRA_ZRAM_OK;
    }
    return true;
}

static bool parse_u64_token(const char *tok, uint64_t *out_val) {
    if (tok == NULL || *tok == '\0' || out_val == NULL) {
        return false;
    }
    if (*tok == '-' || *tok == '+') {
        return false;
    }
    for (const char *p = tok; *p != '\0'; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(tok, &end, 10);
    if (errno == ERANGE || end == tok || *end != '\0') {
        return false;
    }
    *out_val = (uint64_t)val;
    return true;
}

static bool parse_i32_token(const char *tok, int32_t *out_val) {
    if (tok == NULL || *tok == '\0' || out_val == NULL) {
        return false;
    }
    const char *p = tok;
    if (*p == '-' || *p == '+') {
        ++p;
    }
    if (*p == '\0') {
        return false;
    }
    for (; *p != '\0'; ++p) {
        if (!isdigit((unsigned char)*p)) {
            return false;
        }
    }
    errno = 0;
    char *end = NULL;
    long long val = strtoll(tok, &end, 10);
    if (errno == ERANGE || end == tok || *end != '\0') {
        return false;
    }
    if (val < INT32_MIN || val > INT32_MAX) {
        return false;
    }
    *out_val = (int32_t)val;
    return true;
}

static bool is_zram_swap_path(const char *filename) {
    if (filename == NULL) {
        return false;
    }
    const char *base = strrchr(filename, '/');
    base = (base != NULL) ? (base + 1) : filename;
    if (strncmp(base, "zram", 4) != 0) {
        return false;
    }
    return isdigit((unsigned char)base[4]) != 0;
}

static bool parse_zram_dir_name(const char *name, uint32_t *out_index) {
    if (name == NULL || strncmp(name, "zram", 4) != 0) {
        return false;
    }
    const char *digits = name + 4;
    if (*digits == '\0') {
        return false;
    }
    uint64_t idx = 0;
    if (!parse_u64_token(digits, &idx) || idx > UINT32_MAX) {
        return false;
    }
    if (out_index != NULL) {
        *out_index = (uint32_t)idx;
    }
    return true;
}

static int compare_zram_devices(const void *a, const void *b) {
    const kira_zram_device_t *da = (const kira_zram_device_t *)a;
    const kira_zram_device_t *db = (const kira_zram_device_t *)b;
    if (da->index < db->index) {
        return -1;
    }
    if (da->index > db->index) {
        return 1;
    }
    return 0;
}

static double clamp_pct(double v) {
    if (v < 0.0) {
        return 0.0;
    }
    if (v > 100.0) {
        return 100.0;
    }
    return v;
}

static bool validate_config(const kira_zram_config_t *cfg) {
    if (cfg == NULL) {
        return false;
    }
    if (cfg->moderate_swap_pct < 0.0 || cfg->moderate_swap_pct > 100.0) {
        return false;
    }
    if (cfg->critical_swap_pct < 0.0 || cfg->critical_swap_pct > 100.0) {
        return false;
    }
    if (cfg->critical_swap_pct < cfg->moderate_swap_pct) {
        return false;
    }
    if (cfg->moderate_zram_mem_pct < 0.0 || cfg->moderate_zram_mem_pct > 100.0) {
        return false;
    }
    if (cfg->critical_zram_mem_pct < 0.0 || cfg->critical_zram_mem_pct > 100.0) {
        return false;
    }
    if (cfg->critical_zram_mem_pct < cfg->moderate_zram_mem_pct) {
        return false;
    }
    return true;
}

/* --------------------------------------------------------------------------
 * Configuration & String Helpers
 * -------------------------------------------------------------------------- */

void kira_zram_config_default(kira_zram_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    cfg->proc_swaps_path       = KIRA_ZRAM_DEFAULT_SWAPS;
    cfg->sys_block_dir         = KIRA_ZRAM_DEFAULT_SYSBLOCK;
    cfg->moderate_swap_pct     = KIRA_ZRAM_DEFAULT_MODERATE_SWAP_PCT;
    cfg->critical_swap_pct     = KIRA_ZRAM_DEFAULT_CRITICAL_SWAP_PCT;
    cfg->moderate_zram_mem_pct = KIRA_ZRAM_DEFAULT_MODERATE_MEM_PCT;
    cfg->critical_zram_mem_pct = KIRA_ZRAM_DEFAULT_CRITICAL_MEM_PCT;
}

const char *kira_zram_pressure_str(kira_mem_pressure_t level) {
    switch (level) {
        case KIRA_MEM_PRESSURE_OK:       return "OK";
        case KIRA_MEM_PRESSURE_MODERATE: return "MODERATE";
        case KIRA_MEM_PRESSURE_CRITICAL: return "CRITICAL";
        default:                         return "UNKNOWN";
    }
}

const char *kira_zram_swap_type_str(kira_swap_type_t type) {
    switch (type) {
        case KIRA_SWAP_TYPE_PARTITION: return "partition";
        case KIRA_SWAP_TYPE_FILE:      return "file";
        case KIRA_SWAP_TYPE_UNKNOWN:
        default:                       return "unknown";
    }
}

const char *kira_zram_err_str(kira_zram_err_t err) {
    switch (err) {
        case KIRA_ZRAM_OK:            return "OK";
        case KIRA_ZRAM_ERR_INVALID:   return "invalid argument";
        case KIRA_ZRAM_ERR_IO:        return "I/O error";
        case KIRA_ZRAM_ERR_PARSE:     return "parse error";
        case KIRA_ZRAM_ERR_NOT_FOUND: return "not found";
        case KIRA_ZRAM_ERR_OVERFLOW:  return "buffer overflow";
        default:                      return "unknown error";
    }
}

/* --------------------------------------------------------------------------
 * Parsing APIs
 * -------------------------------------------------------------------------- */

kira_zram_err_t kira_zram_parse_swaps_buf(const char *buf,
                                          kira_swap_entry_t *out_entries,
                                          size_t max_entries,
                                          size_t *out_count) {
    if (buf == NULL || out_entries == NULL || out_count == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    *out_count = 0;
    const char *cursor = buf;
    size_t count = 0;

    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - cursor) : strlen(cursor);

        /* Trim trailing CR */
        if (line_len > 0 && cursor[line_len - 1] == '\r') {
            line_len--;
        }

        /* Skip leading whitespace */
        size_t start = 0;
        while (start < line_len && isspace((unsigned char)cursor[start])) {
            start++;
        }

        if (start < line_len) {
            /* Copy line into local working buffer */
            char line[512];
            size_t trimmed_len = line_len - start;
            if (trimmed_len >= sizeof(line)) {
                return KIRA_ZRAM_ERR_OVERFLOW;
            }
            memcpy(line, cursor + start, trimmed_len);
            line[trimmed_len] = '\0';

            /* Tokenize into 5 fields: Filename Type Size Used Priority */
            char *tokens[6];
            int ntok = 0;
            char *p = line;
            while (*p != '\0' && ntok < 6) {
                while (*p != '\0' && isspace((unsigned char)*p)) {
                    ++p;
                }
                if (*p == '\0') {
                    break;
                }
                tokens[ntok++] = p;
                while (*p != '\0' && !isspace((unsigned char)*p)) {
                    ++p;
                }
                if (*p != '\0') {
                    *p = '\0';
                    ++p;
                }
            }

            /* Skip standard /proc/swaps header line */
            if (ntok >= 1 && strcmp(tokens[0], "Filename") == 0) {
                cursor = (line_end != NULL) ? (line_end + 1) : (cursor + strlen(cursor));
                continue;
            }

            if (ntok != 5) {
                return KIRA_ZRAM_ERR_PARSE;
            }

            if (count >= max_entries) {
                return KIRA_ZRAM_ERR_OVERFLOW;
            }

            kira_swap_entry_t entry;
            memset(&entry, 0, sizeof(entry));

            size_t fname_len = strlen(tokens[0]);
            if (fname_len >= sizeof(entry.filename)) {
                return KIRA_ZRAM_ERR_OVERFLOW;
            }
            memcpy(entry.filename, tokens[0], fname_len + 1);

            if (strcmp(tokens[1], "partition") == 0) {
                entry.type = KIRA_SWAP_TYPE_PARTITION;
            } else if (strcmp(tokens[1], "file") == 0) {
                entry.type = KIRA_SWAP_TYPE_FILE;
            } else {
                entry.type = KIRA_SWAP_TYPE_UNKNOWN;
            }

            if (!parse_u64_token(tokens[2], &entry.size_kb) ||
                !parse_u64_token(tokens[3], &entry.used_kb) ||
                !parse_i32_token(tokens[4], &entry.priority)) {
                return KIRA_ZRAM_ERR_PARSE;
            }

            entry.is_zram = is_zram_swap_path(entry.filename);
            if (entry.size_kb > 0) {
                entry.utilization_pct = clamp_pct(((double)entry.used_kb * 100.0) / (double)entry.size_kb);
            } else {
                entry.utilization_pct = 0.0;
            }

            out_entries[count++] = entry;
        }

        if (line_end == NULL) {
            break;
        }
        cursor = line_end + 1;
    }

    *out_count = count;
    return KIRA_ZRAM_OK;
}

kira_zram_err_t kira_zram_parse_swaps_file(const char *path,
                                           kira_swap_entry_t *out_entries,
                                           size_t max_entries,
                                           size_t *out_count) {
    if (path == NULL || out_entries == NULL || out_count == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    char buf[16384];
    kira_zram_err_t io_err = KIRA_ZRAM_OK;
    if (!read_file_to_buf(path, buf, sizeof(buf), &io_err)) {
        return io_err;
    }

    return kira_zram_parse_swaps_buf(buf, out_entries, max_entries, out_count);
}

void kira_zram_compute_device_metrics(kira_zram_device_t *dev) {
    if (dev == NULL) {
        return;
    }

    if (dev->compr_data_size > 0) {
        dev->compression_ratio = (double)dev->orig_data_size / (double)dev->compr_data_size;
    } else {
        dev->compression_ratio = 0.0;
    }

    if (dev->mem_used_total > 0) {
        dev->mem_efficiency_ratio = (double)dev->orig_data_size / (double)dev->mem_used_total;
    } else {
        dev->mem_efficiency_ratio = 0.0;
    }

    if (dev->orig_data_size > 0) {
        double raw = (1.0 - ((double)dev->compr_data_size / (double)dev->orig_data_size)) * 100.0;
        dev->space_savings_pct = raw;
    } else {
        dev->space_savings_pct = 0.0;
    }

    if (dev->mem_limit > 0) {
        dev->mem_limit_utilization_pct = clamp_pct(((double)dev->mem_used_total * 100.0) / (double)dev->mem_limit);
    } else {
        dev->mem_limit_utilization_pct = 0.0;
    }

    if (dev->orig_data_size > dev->mem_used_total) {
        dev->memory_saved_bytes = dev->orig_data_size - dev->mem_used_total;
    } else {
        dev->memory_saved_bytes = 0;
    }
}

kira_zram_err_t kira_zram_parse_mm_stat_buf(const char *buf,
                                            kira_zram_device_t *out_dev) {
    if (buf == NULL || out_dev == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    uint64_t vals[9];
    memset(vals, 0, sizeof(vals));

    char copy[512];
    size_t len = strlen(buf);
    if (len >= sizeof(copy)) {
        return KIRA_ZRAM_ERR_OVERFLOW;
    }
    memcpy(copy, buf, len + 1);

    int nvals = 0;
    char *p = copy;
    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        if (nvals >= 9) {
            return KIRA_ZRAM_ERR_PARSE;
        }
        char *tok = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            ++p;
        }
        if (*p != '\0') {
            *p = '\0';
            ++p;
        }
        if (!parse_u64_token(tok, &vals[nvals])) {
            return KIRA_ZRAM_ERR_PARSE;
        }
        nvals++;
    }

    /* Linux mm_stat has 7 (pre-4.18), 8 (4.18+), or 9 (5.15+) columns. */
    if (nvals < 7) {
        return KIRA_ZRAM_ERR_PARSE;
    }

    out_dev->orig_data_size   = vals[0];
    out_dev->compr_data_size  = vals[1];
    out_dev->mem_used_total   = vals[2];
    out_dev->mem_limit        = vals[3];
    out_dev->mem_used_max     = vals[4];
    out_dev->same_pages       = vals[5];
    out_dev->pages_compacted  = vals[6];
    out_dev->huge_pages       = (nvals >= 8) ? vals[7] : 0;
    out_dev->huge_pages_since = (nvals >= 9) ? vals[8] : 0;

    kira_zram_compute_device_metrics(out_dev);
    return KIRA_ZRAM_OK;
}

kira_zram_err_t kira_zram_parse_mm_stat_file(const char *path,
                                             kira_zram_device_t *out_dev) {
    if (path == NULL || out_dev == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    char buf[512];
    kira_zram_err_t io_err = KIRA_ZRAM_OK;
    if (!read_file_to_buf(path, buf, sizeof(buf), &io_err)) {
        return io_err;
    }

    return kira_zram_parse_mm_stat_buf(buf, out_dev);
}

bool kira_zram_parse_comp_algorithm(const char *buf,
                                    char *out_algo,
                                    size_t out_size) {
    if (buf == NULL || out_algo == NULL || out_size == 0) {
        return false;
    }
    out_algo[0] = '\0';

    const char *lb = strchr(buf, '[');
    if (lb != NULL) {
        const char *rb = strchr(lb + 1, ']');
        if (rb != NULL && rb > lb + 1) {
            size_t len = (size_t)(rb - (lb + 1));
            if (len >= out_size) {
                len = out_size - 1;
            }
            memcpy(out_algo, lb + 1, len);
            out_algo[len] = '\0';
            return true;
        }
    }

    /* Fallback: single bare algorithm token (e.g. "zstd\n") */
    const char *p = buf;
    while (*p != '\0' && isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '\0') {
        return false;
    }
    const char *start = p;
    while (*p != '\0' && !isspace((unsigned char)*p)) {
        ++p;
    }
    size_t len = (size_t)(p - start);
    if (len == 0) {
        return false;
    }
    if (len >= out_size) {
        len = out_size - 1;
    }
    memcpy(out_algo, start, len);
    out_algo[len] = '\0';
    return true;
}

kira_zram_err_t kira_zram_scan_devices(const char *sys_block_dir,
                                       kira_zram_device_t *out_devices,
                                       size_t max_devices,
                                       size_t *out_count) {
    if (sys_block_dir == NULL || out_devices == NULL || out_count == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    *out_count = 0;

    DIR *dir = opendir(sys_block_dir);
    if (dir == NULL) {
        return (errno == ENOENT) ? KIRA_ZRAM_ERR_NOT_FOUND : KIRA_ZRAM_ERR_IO;
    }

    size_t count = 0;
    struct dirent *ent = NULL;

    while ((ent = readdir(dir)) != NULL) {
        uint32_t idx = 0;
        if (!parse_zram_dir_name(ent->d_name, &idx)) {
            continue;
        }

        char mm_path[512];
        int n = snprintf(mm_path, sizeof(mm_path), "%s/%s/mm_stat", sys_block_dir, ent->d_name);
        if (n < 0 || (size_t)n >= sizeof(mm_path)) {
            closedir(dir);
            return KIRA_ZRAM_ERR_OVERFLOW;
        }

        kira_zram_device_t dev;
        memset(&dev, 0, sizeof(dev));
        size_t name_len = strlen(ent->d_name);
        if (name_len >= sizeof(dev.name)) {
            closedir(dir);
            return KIRA_ZRAM_ERR_OVERFLOW;
        }
        memcpy(dev.name, ent->d_name, name_len + 1);
        dev.index = idx;

        kira_zram_err_t err = kira_zram_parse_mm_stat_file(mm_path, &dev);
        if (err == KIRA_ZRAM_ERR_NOT_FOUND) {
            /* Ignore zram entry without mm_stat */
            continue;
        }
        if (err != KIRA_ZRAM_OK) {
            closedir(dir);
            return err;
        }

        /* Optional: read disksize */
        char opt_path[512];
        char opt_buf[256];
        n = snprintf(opt_path, sizeof(opt_path), "%s/%s/disksize", sys_block_dir, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(opt_path) &&
            read_file_to_buf(opt_path, opt_buf, sizeof(opt_buf), NULL)) {
            /* Strip trailing whitespace */
            size_t olen = strlen(opt_buf);
            while (olen > 0 && isspace((unsigned char)opt_buf[olen - 1])) {
                opt_buf[--olen] = '\0';
            }
            uint64_t ds = 0;
            if (parse_u64_token(opt_buf, &ds)) {
                dev.disksize = ds;
            }
        }

        /* Optional: read comp_algorithm */
        n = snprintf(opt_path, sizeof(opt_path), "%s/%s/comp_algorithm", sys_block_dir, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(opt_path) &&
            read_file_to_buf(opt_path, opt_buf, sizeof(opt_buf), NULL)) {
            (void)kira_zram_parse_comp_algorithm(opt_buf, dev.comp_algorithm, sizeof(dev.comp_algorithm));
        }

        if (count >= max_devices) {
            closedir(dir);
            return KIRA_ZRAM_ERR_OVERFLOW;
        }

        out_devices[count++] = dev;
    }

    closedir(dir);

    if (count > 1) {
        qsort(out_devices, count, sizeof(kira_zram_device_t), compare_zram_devices);
    }

    *out_count = count;
    return KIRA_ZRAM_OK;
}

/* --------------------------------------------------------------------------
 * Analytics, Pressure Evaluation & Full Snapshot
 * -------------------------------------------------------------------------- */

kira_zram_err_t kira_zram_evaluate(kira_zram_snapshot_t *snap,
                                   const kira_zram_config_t *cfg) {
    if (snap == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    kira_zram_config_t local_cfg;
    if (cfg != NULL) {
        local_cfg = *cfg;
    } else {
        kira_zram_config_default(&local_cfg);
    }

    if (!validate_config(&local_cfg)) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    /* Aggregate swap totals */
    snap->total_swap_kb = 0;
    snap->used_swap_kb  = 0;
    for (size_t i = 0; i < snap->swap_count && i < KIRA_ZRAM_MAX_SWAPS; ++i) {
        snap->total_swap_kb += snap->swaps[i].size_kb;
        snap->used_swap_kb  += snap->swaps[i].used_kb;
    }
    snap->free_swap_kb = (snap->total_swap_kb > snap->used_swap_kb)
                             ? (snap->total_swap_kb - snap->used_swap_kb)
                             : 0;
    if (snap->total_swap_kb > 0) {
        snap->total_swap_utilization_pct =
            clamp_pct(((double)snap->used_swap_kb * 100.0) / (double)snap->total_swap_kb);
    } else {
        snap->total_swap_utilization_pct = 0.0;
    }

    /* Aggregate ZRAM totals and track worst mem_limit utilization */
    snap->total_orig_data_bytes    = 0;
    snap->total_compr_data_bytes   = 0;
    snap->total_mem_used_bytes     = 0;
    snap->total_mem_limit_bytes    = 0;
    snap->total_memory_saved_bytes = 0;

    double max_zram_mem_pct = 0.0;
    const char *max_zram_mem_dev = NULL;

    for (size_t i = 0; i < snap->device_count && i < KIRA_ZRAM_MAX_DEVICES; ++i) {
        kira_zram_device_t *d = &snap->devices[i];
        kira_zram_compute_device_metrics(d);

        snap->total_orig_data_bytes  += d->orig_data_size;
        snap->total_compr_data_bytes += d->compr_data_size;
        snap->total_mem_used_bytes   += d->mem_used_total;
        snap->total_mem_limit_bytes  += d->mem_limit;

        if (d->mem_limit > 0 && d->mem_limit_utilization_pct > max_zram_mem_pct) {
            max_zram_mem_pct = d->mem_limit_utilization_pct;
            max_zram_mem_dev = d->name[0] != '\0' ? d->name : "zram";
        }
    }

    if (snap->total_orig_data_bytes > snap->total_mem_used_bytes) {
        snap->total_memory_saved_bytes = snap->total_orig_data_bytes - snap->total_mem_used_bytes;
    } else {
        snap->total_memory_saved_bytes = 0;
    }

    if (snap->total_compr_data_bytes > 0) {
        snap->aggregate_compression_ratio =
            (double)snap->total_orig_data_bytes / (double)snap->total_compr_data_bytes;
    } else {
        snap->aggregate_compression_ratio = 0.0;
    }

    if (snap->total_mem_used_bytes > 0) {
        snap->aggregate_mem_efficiency_ratio =
            (double)snap->total_orig_data_bytes / (double)snap->total_mem_used_bytes;
    } else {
        snap->aggregate_mem_efficiency_ratio = 0.0;
    }

    /* Evaluate memory pressure level */
    if (snap->total_swap_utilization_pct >= local_cfg.critical_swap_pct) {
        snap->pressure = KIRA_MEM_PRESSURE_CRITICAL;
        snprintf(snap->pressure_reason, sizeof(snap->pressure_reason),
                 "swap utilization %.1f%% >= critical %.1f%%",
                 snap->total_swap_utilization_pct, local_cfg.critical_swap_pct);
    } else if (max_zram_mem_dev != NULL && max_zram_mem_pct >= local_cfg.critical_zram_mem_pct) {
        snap->pressure = KIRA_MEM_PRESSURE_CRITICAL;
        snprintf(snap->pressure_reason, sizeof(snap->pressure_reason),
                 "%s mem_limit utilization %.1f%% >= critical %.1f%%",
                 max_zram_mem_dev, max_zram_mem_pct, local_cfg.critical_zram_mem_pct);
    } else if (snap->total_swap_utilization_pct >= local_cfg.moderate_swap_pct) {
        snap->pressure = KIRA_MEM_PRESSURE_MODERATE;
        snprintf(snap->pressure_reason, sizeof(snap->pressure_reason),
                 "swap utilization %.1f%% >= moderate %.1f%%",
                 snap->total_swap_utilization_pct, local_cfg.moderate_swap_pct);
    } else if (max_zram_mem_dev != NULL && max_zram_mem_pct >= local_cfg.moderate_zram_mem_pct) {
        snap->pressure = KIRA_MEM_PRESSURE_MODERATE;
        snprintf(snap->pressure_reason, sizeof(snap->pressure_reason),
                 "%s mem_limit utilization %.1f%% >= moderate %.1f%%",
                 max_zram_mem_dev, max_zram_mem_pct, local_cfg.moderate_zram_mem_pct);
    } else {
        snap->pressure = KIRA_MEM_PRESSURE_OK;
        snprintf(snap->pressure_reason, sizeof(snap->pressure_reason),
                 "swap utilization %.1f%% within normal limits",
                 snap->total_swap_utilization_pct);
    }

    return KIRA_ZRAM_OK;
}

kira_zram_err_t kira_zram_collect(const kira_zram_config_t *cfg,
                                  kira_zram_snapshot_t *out_snap) {
    if (out_snap == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    kira_zram_config_t local_cfg;
    if (cfg != NULL) {
        local_cfg = *cfg;
    } else {
        kira_zram_config_default(&local_cfg);
    }

    if (local_cfg.proc_swaps_path == NULL) {
        local_cfg.proc_swaps_path = KIRA_ZRAM_DEFAULT_SWAPS;
    }
    if (local_cfg.sys_block_dir == NULL) {
        local_cfg.sys_block_dir = KIRA_ZRAM_DEFAULT_SYSBLOCK;
    }
    if (!validate_config(&local_cfg)) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    memset(out_snap, 0, sizeof(*out_snap));

    kira_zram_err_t err = kira_zram_parse_swaps_file(local_cfg.proc_swaps_path,
                                                     out_snap->swaps,
                                                     KIRA_ZRAM_MAX_SWAPS,
                                                     &out_snap->swap_count);
    if (err != KIRA_ZRAM_OK) {
        return err;
    }

    err = kira_zram_scan_devices(local_cfg.sys_block_dir,
                                 out_snap->devices,
                                 KIRA_ZRAM_MAX_DEVICES,
                                 &out_snap->device_count);
    if (err != KIRA_ZRAM_OK) {
        return err;
    }

    return kira_zram_evaluate(out_snap, &local_cfg);
}

int kira_zram_format_summary(const kira_zram_snapshot_t *snap,
                             char *buf,
                             size_t buf_size) {
    if (snap == NULL || buf == NULL || buf_size == 0) {
        return -1;
    }

    int n = snprintf(buf, buf_size,
                     "Pressure=%s | Swap=%llu/%llu KiB (%.1f%%) | ZRAM=%zu dev(s) ratio=%.2fx eff=%.2fx saved=%llu B (%s)",
                     kira_zram_pressure_str(snap->pressure),
                     (unsigned long long)snap->used_swap_kb,
                     (unsigned long long)snap->total_swap_kb,
                     snap->total_swap_utilization_pct,
                     snap->device_count,
                     snap->aggregate_compression_ratio,
                     snap->aggregate_mem_efficiency_ratio,
                     (unsigned long long)snap->total_memory_saved_bytes,
                     snap->pressure_reason);
    if (n < 0) {
        return -1;
    }
    return n;
}

/* --------------------------------------------------------------------------
 * RFC-W11 Extended Memory Pressure & ZRAM Compression-Collapse Telemetry
 * -------------------------------------------------------------------------- */

static ssize_t read_proc_file_safe(const char *path, char *buf, size_t buf_size) {
    if (path == NULL || buf == NULL || buf_size < 2) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    size_t total = 0;
    while (total + 1 < buf_size) {
        ssize_t n = read(fd, buf + total, buf_size - 1 - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }

    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

static bool parse_proc_u64_kv(const char *buf, const char *key, uint64_t *out_val) {
    if (buf == NULL || key == NULL || out_val == NULL) {
        return false;
    }

    size_t key_len = strlen(key);
    if (key_len == 0) {
        return false;
    }
    bool key_has_colon = (key[key_len - 1] == ':');

    const char *cursor = buf;
    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - cursor) : strlen(cursor);

        size_t pos = 0;
        while (pos < line_len && (cursor[pos] == ' ' || cursor[pos] == '\t')) {
            pos++;
        }

        if (line_len - pos >= key_len && strncmp(cursor + pos, key, key_len) == 0) {
            size_t after = pos + key_len;
            if (key_has_colon || after == line_len ||
                cursor[after] == ' ' || cursor[after] == '\t') {
                while (after < line_len && (cursor[after] == ' ' || cursor[after] == '\t')) {
                    after++;
                }
                size_t tok_start = after;
                while (after < line_len && !isspace((unsigned char)cursor[after])) {
                    after++;
                }
                size_t tok_len = after - tok_start;
                if (tok_len > 0 && tok_len < 32) {
                    char tok[32];
                    memcpy(tok, cursor + tok_start, tok_len);
                    tok[tok_len] = '\0';
                    uint64_t val = 0;
                    if (parse_u64_token(tok, &val)) {
                        *out_val = val;
                        return true;
                    }
                }
            }
        }

        if (line_end == NULL) {
            break;
        }
        cursor = line_end + 1;
    }

    return false;
}

static bool parse_psi_avg10_line(const char *line, size_t line_len, double *out_val) {
    if (line == NULL || out_val == NULL) {
        return false;
    }

    char copy[256];
    if (line_len >= sizeof(copy)) {
        line_len = sizeof(copy) - 1;
    }
    memcpy(copy, line, line_len);
    copy[line_len] = '\0';

    const char *p = strstr(copy, "avg10=");
    if (p == NULL) {
        return false;
    }
    p += 6;
    if (*p == '\0' || isspace((unsigned char)*p) || *p == '-') {
        return false;
    }

    errno = 0;
    char *end = NULL;
    double val = strtod(p, &end);
    if (errno == ERANGE || end == p) {
        return false;
    }
    if (*end != '\0' && !isspace((unsigned char)*end)) {
        return false;
    }
    if (!(val == val) || val < 0.0 || val > 100.0) {
        return false;
    }

    *out_val = val;
    return true;
}

int kira_zram_parse_psi_mem(const char *buf, double *some_avg10, double *full_avg10) {
    if (buf == NULL) {
        return -1;
    }

    double some_val = 0.0;
    double full_val = 0.0;
    bool found_some = false;
    bool found_full = false;

    const char *cursor = buf;
    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - cursor) : strlen(cursor);

        if (line_len > 0 && cursor[line_len - 1] == '\r') {
            line_len--;
        }

        size_t start = 0;
        while (start < line_len && (cursor[start] == ' ' || cursor[start] == '\t')) {
            start++;
        }

        size_t rem = line_len - start;
        const char *line = cursor + start;

        if (rem > 5 && strncmp(line, "some", 4) == 0 && isspace((unsigned char)line[4])) {
            double v = 0.0;
            if (parse_psi_avg10_line(line + 5, rem - 5, &v)) {
                some_val = v;
                found_some = true;
            }
        } else if (rem > 5 && strncmp(line, "full", 4) == 0 && isspace((unsigned char)line[4])) {
            double v = 0.0;
            if (parse_psi_avg10_line(line + 5, rem - 5, &v)) {
                full_val = v;
                found_full = true;
            }
        }

        if (line_end == NULL) {
            break;
        }
        cursor = line_end + 1;
    }

    if (!found_some && !found_full) {
        return -1;
    }

    if (some_avg10 != NULL) {
        *some_avg10 = some_val;
    }
    if (full_avg10 != NULL) {
        *full_avg10 = full_val;
    }
    return 0;
}

bool kira_zram_parse_proc_u64_file(const char *path, const char *key, uint64_t *out_val) {
    if (path == NULL || key == NULL || key[0] == '\0' || out_val == NULL) {
        return false;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }

    FILE *fp = fdopen(fd, "r");
    if (fp == NULL) {
        close(fd);
        return false;
    }

    char line[512];
    bool at_line_start = true;
    bool found = false;

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        if (at_line_start && parse_proc_u64_kv(line, key, out_val)) {
            found = true;
            break;
        }
        at_line_start = (len > 0 && line[len - 1] == '\n');
    }

    fclose(fp);
    return found;
}

kira_zram_err_t kira_zram_collect_ext(const kira_zram_config_t *cfg,
                                      kira_zram_snapshot_t *out_snap,
                                      kira_mem_pressure_ext_t *out_ext) {
    if (out_ext == NULL) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    memset(out_ext, 0, sizeof(*out_ext));

    kira_zram_snapshot_t local_snap;
    kira_zram_snapshot_t *snap = (out_snap != NULL) ? out_snap : &local_snap;

    kira_zram_config_t local_cfg;
    if (cfg != NULL) {
        local_cfg = *cfg;
    } else {
        kira_zram_config_default(&local_cfg);
    }
    if (!validate_config(&local_cfg)) {
        return KIRA_ZRAM_ERR_INVALID;
    }

    kira_zram_err_t err = kira_zram_collect(cfg, snap);
    if (err == KIRA_ZRAM_ERR_INVALID) {
        return err;
    }
    if (err != KIRA_ZRAM_OK) {
        /* Fail-soft cleanly if /sys/block/zram* or /proc/swaps is absent */
        (void)kira_zram_evaluate(snap, &local_cfg);
    }

    char psi_buf[1024];
    if (read_proc_file_safe("/proc/pressure/memory", psi_buf, sizeof(psi_buf)) > 0) {
        double some10 = 0.0;
        double full10 = 0.0;
        if (kira_zram_parse_psi_mem(psi_buf, &some10, &full10) == 0) {
            out_ext->psi_available  = true;
            out_ext->psi_some_avg10 = some10;
            out_ext->psi_full_avg10 = full10;
        }
    }

    char meminfo_buf[16384];
    if (read_proc_file_safe("/proc/meminfo", meminfo_buf, sizeof(meminfo_buf)) > 0) {
        (void)parse_proc_u64_kv(meminfo_buf, "Committed_AS:", &out_ext->committed_as_kb);
        (void)parse_proc_u64_kv(meminfo_buf, "CommitLimit:", &out_ext->commit_limit_kb);
    }

    (void)kira_zram_parse_proc_u64_file("/proc/vmstat", "pgmajfault", &out_ext->pgmajfault);

    uint64_t total_huge_pages = 0;
    uint64_t total_orig_bytes = 0;
    for (size_t i = 0; i < snap->device_count && i < KIRA_ZRAM_MAX_DEVICES; ++i) {
        total_huge_pages += snap->devices[i].huge_pages;
        total_orig_bytes += snap->devices[i].orig_data_size;
    }

    long page_sz = sysconf(_SC_PAGESIZE);
    double page_bytes = (page_sz > 0) ? (double)page_sz : 4096.0;
    if (total_orig_bytes > 0) {
        out_ext->huge_pages_pct =
            clamp_pct(((double)total_huge_pages * page_bytes * 100.0) / (double)total_orig_bytes);
    } else {
        out_ext->huge_pages_pct = 0.0;
    }

    double eff = snap->aggregate_mem_efficiency_ratio;
    out_ext->compression_collapse =
        (out_ext->huge_pages_pct > 25.0 || (eff > 0.0 && eff < 1.3));

    return KIRA_ZRAM_OK;
}

int kira_zram_format_ext_kv(const kira_zram_snapshot_t *snap,
                            const kira_mem_pressure_ext_t *ext,
                            char *buf,
                            size_t cap) {
    if (snap == NULL || ext == NULL || buf == NULL || cap == 0) {
        return -1;
    }

    char psi_some_s[32];
    char psi_full_s[32];
    if (ext->psi_available) {
        snprintf(psi_some_s, sizeof(psi_some_s), "%.2f", ext->psi_some_avg10);
        snprintf(psi_full_s, sizeof(psi_full_s), "%.2f", ext->psi_full_avg10);
    } else {
        snprintf(psi_some_s, sizeof(psi_some_s), "n/a");
        snprintf(psi_full_s, sizeof(psi_full_s), "n/a");
    }

    int n = snprintf(buf, cap,
                     "psi_some10=%s psi_full10=%s zram_devs=%zu zram_pressure=%s zram_eff=%.2f huge_pages_pct=%.2f compression_collapse=%d",
                     psi_some_s,
                     psi_full_s,
                     snap->device_count,
                     kira_zram_pressure_str(snap->pressure),
                     snap->aggregate_mem_efficiency_ratio,
                     ext->huge_pages_pct,
                     ext->compression_collapse ? 1 : 0);
    if (n < 0) {
        return -1;
    }
    return n;
}

/* --------------------------------------------------------------------------
 * Wave 12 N16 KiraMemBudget — zram0 Zstd + MGLRU Anti-Thrash Policy
 * -------------------------------------------------------------------------- */

int kira_zram_compute_mem_budget(uint64_t total_ram_bytes, kira_zram_budget_t *out) {
    if (out == NULL || total_ram_bytes < KIRA_ZRAM_BUDGET_MIN_RAM_BYTES) {
        return -1;
    }

    uint64_t disksize = total_ram_bytes / 2ULL;
    if (disksize < KIRA_ZRAM_BUDGET_MIN_DISK_BYTES) {
        disksize = KIRA_ZRAM_BUDGET_MIN_DISK_BYTES;
    } else if (disksize > KIRA_ZRAM_BUDGET_MAX_DISK_BYTES) {
        disksize = KIRA_ZRAM_BUDGET_MAX_DISK_BYTES;
    }

    uint8_t swappiness = KIRA_ZRAM_BUDGET_SWAPPINESS;
    if (swappiness > KIRA_ZRAM_BUDGET_SWAPPINESS_MAX) {
        swappiness = KIRA_ZRAM_BUDGET_SWAPPINESS_MAX;
    }

    memset(out, 0, sizeof(*out));
    out->total_ram_bytes     = total_ram_bytes;
    out->zram_disksize_bytes = disksize;
    out->mglru_min_ttl_ms    = KIRA_ZRAM_BUDGET_MGLRU_MIN_TTL;
    out->swappiness          = swappiness;
    memcpy(out->comp_algo, KIRA_ZRAM_BUDGET_COMP_ALGO, sizeof(KIRA_ZRAM_BUDGET_COMP_ALGO));

    return 0;
}

int kira_zram_validate_sysfs_name(const char *dev_name) {
    if (dev_name == NULL) {
        return -1;
    }

    if (dev_name[0] != 'z' || dev_name[1] != 'r' ||
        dev_name[2] != 'a' || dev_name[3] != 'm') {
        return -1;
    }

    unsigned char d0 = (unsigned char)dev_name[4];
    if (d0 < '0' || d0 > '9') {
        return -1;
    }

    if (dev_name[5] == '\0') {
        return 0;
    }

    unsigned char d1 = (unsigned char)dev_name[5];
    if (d1 < '0' || d1 > '9') {
        return -1;
    }

    if (dev_name[6] != '\0') {
        return -1;
    }

    return 0;
}

/* --------------------------------------------------------------------------
 * RFC-W23-T1 N22 KiraCryptSwap Part 1 — RAM-Only Zstd & /proc/swaps Auditor
 * -------------------------------------------------------------------------- */

int kira_zram_enforce_ram_only_policy(int writeback_enabled, const char *comp_algo) {
    if (writeback_enabled != 0 || comp_algo == NULL) {
        return -1;
    }
    if (strcmp(comp_algo, "zstd") != 0) {
        return -1;
    }
    return 0;
}

static bool swap_token_has_dotdot(const char *tok, size_t len) {
    for (size_t i = 0; i + 1 < len; ++i) {
        if (tok[i] == '.' && tok[i + 1] == '.') {
            return true;
        }
    }
    return false;
}

static bool swap_device_is_allowed(const char *tok, size_t len) {
    static const char k_zram[] = "/dev/zram";
    static const char k_dm[]   = "/dev/dm-";
    static const char k_crypt[] = "/dev/mapper/crypt";

    if (len == 0 || swap_token_has_dotdot(tok, len)) {
        return false;
    }

    if (len >= sizeof(k_zram) - 1 && memcmp(tok, k_zram, sizeof(k_zram) - 1) == 0) {
        return true;
    }
    if (len >= sizeof(k_dm) - 1 && memcmp(tok, k_dm, sizeof(k_dm) - 1) == 0) {
        return true;
    }
    if (len >= sizeof(k_crypt) - 1 && memcmp(tok, k_crypt, sizeof(k_crypt) - 1) == 0) {
        return true;
    }
    return false;
}

int kira_swap_audit_swaps_text(const char *proc_swaps_text) {
    if (proc_swaps_text == NULL) {
        return -1;
    }

    const char *cursor = proc_swaps_text;
    while (*cursor != '\0') {
        const char *line_end = strchr(cursor, '\n');
        size_t line_len = (line_end != NULL) ? (size_t)(line_end - cursor) : strlen(cursor);

        if (line_len > 0 && cursor[line_len - 1] == '\r') {
            line_len--;
        }

        size_t start = 0;
        while (start < line_len && isspace((unsigned char)cursor[start])) {
            start++;
        }

        if (start < line_len) {
            size_t tok_end = start;
            while (tok_end < line_len && !isspace((unsigned char)cursor[tok_end])) {
                tok_end++;
            }

            const char *tok = cursor + start;
            size_t tok_len = tok_end - start;

            if (!(tok_len == 8 && memcmp(tok, "Filename", 8) == 0)) {
                if (!swap_device_is_allowed(tok, tok_len)) {
                    return -1;
                }
            }
        }

        if (line_end == NULL) {
            break;
        }
        cursor = line_end + 1;
    }

    return 0;
}
