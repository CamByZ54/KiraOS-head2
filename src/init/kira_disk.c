#include "kira_disk.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool is_valid_dev_name(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return false;
    }
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
        return false;
    }
    for (size_t i = 0; name[i] != '\0'; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\' || isspace(c) || iscntrl(c)) {
            return false;
        }
    }
    if (strstr(name, "..") != NULL) {
        return false;
    }
    return true;
}

static bool copy_str(char *dst, size_t dst_cap, const char *src) {
    if (dst == NULL || dst_cap == 0 || src == NULL) {
        return false;
    }
    size_t len = strlen(src);
    if (len >= dst_cap) {
        memcpy(dst, src, dst_cap - 1);
        dst[dst_cap - 1] = '\0';
        return false;
    }
    memcpy(dst, src, len + 1);
    return true;
}

static void trim_whitespace(char *s) {
    if (s == NULL) {
        return;
    }
    size_t len = strlen(s);
    size_t start = 0;
    while (start < len && isspace((unsigned char)s[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && isspace((unsigned char)s[end - 1])) {
        end--;
    }
    size_t out_len = end - start;
    if (start > 0 && out_len > 0) {
        memmove(s, s + start, out_len);
    }
    s[out_len] = '\0';
}

static uint64_t safe_mul_u64(uint64_t a, uint64_t b) {
    if (a == 0 || b == 0) {
        return 0;
    }
    if (a > UINT64_MAX / b) {
        return UINT64_MAX;
    }
    return a * b;
}

static uint64_t safe_add_u64(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) {
        return UINT64_MAX;
    }
    return a + b;
}

static bool all_digits(const char *s) {
    if (s == NULL || s[0] == '\0') {
        return false;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (s == NULL || out == NULL) {
        return false;
    }
    while (isspace((unsigned char)*s)) {
        s++;
    }
    if (*s == '\0' || *s == '-' || *s == '+') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno == ERANGE || end == s) {
        return false;
    }
    while (isspace((unsigned char)*end)) {
        end++;
    }
    if (*end != '\0') {
        return false;
    }
    *out = (uint64_t)val;
    return true;
}

static bool read_file_line(const char *path, char *buf, size_t buf_cap) {
    if (path == NULL || buf == NULL || buf_cap == 0) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return false;
    }
    bool ok = (fgets(buf, (int)buf_cap, fp) != NULL);
    fclose(fp);
    if (!ok) {
        buf[0] = '\0';
        return false;
    }
    trim_whitespace(buf);
    return true;
}

static int join_path(char *out, size_t out_cap, const char *base, const char *rel) {
    if (out == NULL || out_cap == 0 || base == NULL || rel == NULL) {
        return KIRA_DISK_ERR_INVALID;
    }
    size_t blen = strlen(base);
    while (blen > 1 && base[blen - 1] == '/') {
        blen--;
    }
    int n;
    if (blen == 1 && base[0] == '/') {
        n = snprintf(out, out_cap, "/%s", rel);
    } else {
        n = snprintf(out, out_cap, "%.*s/%s", (int)blen, base, rel);
    }
    if (n < 0 || (size_t)n >= out_cap) {
        return KIRA_DISK_ERR_OVERFLOW;
    }
    return KIRA_DISK_OK;
}

kira_disk_type_t kira_disk_classify(const char *dev_name) {
    if (!is_valid_dev_name(dev_name)) {
        return KIRA_DISK_TYPE_UNKNOWN;
    }

    /* NVMe: nvme<ctrl>n<ns>[p<part>] */
    if (strncmp(dev_name, "nvme", 4) == 0 && isdigit((unsigned char)dev_name[4])) {
        return KIRA_DISK_TYPE_NVME;
    }

    /* MMC / eMMC / SD: mmcblk<N>[p<part>|boot<M>|rpmb] */
    if (strncmp(dev_name, "mmcblk", 6) == 0 && isdigit((unsigned char)dev_name[6])) {
        return KIRA_DISK_TYPE_MMC;
    }

    /* Loop: loop<N>[p<part>] */
    if (strncmp(dev_name, "loop", 4) == 0 && isdigit((unsigned char)dev_name[4])) {
        return KIRA_DISK_TYPE_LOOP;
    }

    /* VirtIO: vd<letters>[<digits>] */
    if (dev_name[0] == 'v' && dev_name[1] == 'd' &&
        islower((unsigned char)dev_name[2])) {
        size_t i = 2;
        while (islower((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == '\0' || all_digits(dev_name + i)) {
            return KIRA_DISK_TYPE_VIRTIO;
        }
    }

    /* SATA / SCSI / USB mass storage: sd<letters>[<digits>] */
    if (dev_name[0] == 's' && dev_name[1] == 'd' &&
        islower((unsigned char)dev_name[2])) {
        size_t i = 2;
        while (islower((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == '\0' || all_digits(dev_name + i)) {
            return KIRA_DISK_TYPE_SATA;
        }
    }

    return KIRA_DISK_TYPE_UNKNOWN;
}

const char *kira_disk_type_name(kira_disk_type_t type) {
    switch (type) {
        case KIRA_DISK_TYPE_NVME:   return "NVMe";
        case KIRA_DISK_TYPE_SATA:   return "SATA";
        case KIRA_DISK_TYPE_VIRTIO: return "VirtIO";
        case KIRA_DISK_TYPE_LOOP:   return "Loop";
        case KIRA_DISK_TYPE_MMC:    return "MMC";
        case KIRA_DISK_TYPE_UNKNOWN:
        default:                    return "Unknown";
    }
}

bool kira_disk_is_partition(const char *dev_name,
                            char *parent_out,
                            size_t parent_cap) {
    if (!is_valid_dev_name(dev_name)) {
        return false;
    }

    size_t parent_len = 0;
    bool is_part = false;

    /* NVMe: nvme<ctrl>n<ns>p<part> */
    if (strncmp(dev_name, "nvme", 4) == 0 && isdigit((unsigned char)dev_name[4])) {
        size_t i = 4;
        while (isdigit((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == 'n' && isdigit((unsigned char)dev_name[i + 1])) {
            i++;
            while (isdigit((unsigned char)dev_name[i])) {
                i++;
            }
            if (dev_name[i] == 'p' && all_digits(dev_name + i + 1)) {
                parent_len = i;
                is_part = true;
            }
        }
    }
    /* MMC: mmcblk<N>p<part>, mmcblk<N>boot<M>, mmcblk<N>rpmb */
    else if (strncmp(dev_name, "mmcblk", 6) == 0 && isdigit((unsigned char)dev_name[6])) {
        size_t i = 6;
        while (isdigit((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == 'p' && all_digits(dev_name + i + 1)) {
            parent_len = i;
            is_part = true;
        } else if (strncmp(dev_name + i, "boot", 4) == 0 &&
                   all_digits(dev_name + i + 4)) {
            parent_len = i;
            is_part = true;
        } else if (strcmp(dev_name + i, "rpmb") == 0) {
            parent_len = i;
            is_part = true;
        }
    }
    /* Loop: loop<N>p<part> */
    else if (strncmp(dev_name, "loop", 4) == 0 && isdigit((unsigned char)dev_name[4])) {
        size_t i = 4;
        while (isdigit((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == 'p' && all_digits(dev_name + i + 1)) {
            parent_len = i;
            is_part = true;
        }
    }
    /* SATA (sd*), VirtIO (vd*), Xen (xvd*), IDE (hd*): <prefix><letters><digits> */
    else if ((dev_name[0] == 's' && dev_name[1] == 'd') ||
             (dev_name[0] == 'v' && dev_name[1] == 'd') ||
             (dev_name[0] == 'h' && dev_name[1] == 'd') ||
             (dev_name[0] == 'x' && dev_name[1] == 'v' && dev_name[2] == 'd')) {
        size_t prefix = (dev_name[0] == 'x') ? 3 : 2;
        if (islower((unsigned char)dev_name[prefix])) {
            size_t i = prefix;
            while (islower((unsigned char)dev_name[i])) {
                i++;
            }
            if (dev_name[i] != '\0' && all_digits(dev_name + i)) {
                parent_len = i;
                is_part = true;
            }
        }
    }
    /* Generic <name>p<digits> for md/nbd devices (e.g. md0p1, nbd0p1) */
    else if ((strncmp(dev_name, "md", 2) == 0 && isdigit((unsigned char)dev_name[2])) ||
             (strncmp(dev_name, "nbd", 3) == 0 && isdigit((unsigned char)dev_name[3]))) {
        size_t i = (dev_name[0] == 'm') ? 2 : 3;
        while (isdigit((unsigned char)dev_name[i])) {
            i++;
        }
        if (dev_name[i] == 'p' && all_digits(dev_name + i + 1)) {
            parent_len = i;
            is_part = true;
        }
    }

    if (is_part && parent_out != NULL && parent_cap > 0) {
        if (parent_len >= parent_cap) {
            parent_len = parent_cap - 1;
        }
        memcpy(parent_out, dev_name, parent_len);
        parent_out[parent_len] = '\0';
    }
    return is_part;
}

double kira_disk_bytes_to_mb(uint64_t bytes) {
    return (double)bytes / (double)KIRA_DISK_BYTES_PER_MB;
}

int kira_disk_read_sysfs(const char *sys_block_dir,
                         const char *dev_name,
                         kira_disk_sysfs_t *out) {
    if (out == NULL || !is_valid_dev_name(dev_name)) {
        return KIRA_DISK_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    const char *base_dir = (sys_block_dir != NULL && sys_block_dir[0] != '\0')
                               ? sys_block_dir
                               : KIRA_DISK_DEFAULT_SYS_BLOCK;

    char dev_dir[KIRA_DISK_PATH_MAX];
    if (join_path(dev_dir, sizeof(dev_dir), base_dir, dev_name) != KIRA_DISK_OK) {
        return KIRA_DISK_ERR_OVERFLOW;
    }

    char attr_path[KIRA_DISK_PATH_MAX];
    char line[256];
    int attrs_read = 0;

    /* 1. /sys/block/<dev>/size (512-byte sectors) */
    if (join_path(attr_path, sizeof(attr_path), dev_dir, "size") == KIRA_DISK_OK &&
        read_file_line(attr_path, line, sizeof(line))) {
        uint64_t sectors = 0;
        if (parse_u64_strict(line, &sectors)) {
            out->sectors = sectors;
            out->size_bytes = safe_mul_u64(sectors, KIRA_DISK_SECTOR_BYTES);
            out->size_mb = kira_disk_bytes_to_mb(out->size_bytes);
            out->has_size = true;
            attrs_read++;
        }
    }

    /* 2. /sys/block/<dev>/removable (0 or 1) */
    if (join_path(attr_path, sizeof(attr_path), dev_dir, "removable") == KIRA_DISK_OK &&
        read_file_line(attr_path, line, sizeof(line))) {
        uint64_t rem = 0;
        if (parse_u64_strict(line, &rem)) {
            out->removable = (rem != 0);
            out->has_removable = true;
            attrs_read++;
        }
    }

    /* 3. /sys/block/<dev>/device/model */
    if (join_path(attr_path, sizeof(attr_path), dev_dir, "device/model") == KIRA_DISK_OK &&
        read_file_line(attr_path, line, sizeof(line))) {
        if (line[0] != '\0') {
            copy_str(out->model, sizeof(out->model), line);
            out->has_model = true;
            attrs_read++;
        }
    }

    return (attrs_read > 0) ? KIRA_DISK_OK : KIRA_DISK_ERR_NOT_FOUND;
}

static kira_disk_device_t *find_or_create_device(kira_disk_inventory_t *inv,
                                                 const char *dev_name) {
    for (size_t i = 0; i < inv->device_count; i++) {
        if (strcmp(inv->devices[i].name, dev_name) == 0) {
            return &inv->devices[i];
        }
    }
    if (inv->device_count >= KIRA_DISK_MAX_DEVICES) {
        return NULL;
    }
    kira_disk_device_t *dev = &inv->devices[inv->device_count++];
    memset(dev, 0, sizeof(*dev));
    copy_str(dev->name, sizeof(dev->name), dev_name);
    dev->type = kira_disk_classify(dev_name);
    return dev;
}

static bool read_partition_sysfs_sectors(const char *sys_block_dir,
                                         const char *parent_name,
                                         const char *part_name,
                                         uint64_t *sectors_out) {
    if (sys_block_dir == NULL || parent_name == NULL || part_name == NULL ||
        sectors_out == NULL) {
        return false;
    }
    char rel[KIRA_DISK_PATH_MAX];
    int n = snprintf(rel, sizeof(rel), "%s/%s/size", parent_name, part_name);
    if (n < 0 || (size_t)n >= sizeof(rel)) {
        return false;
    }
    char path[KIRA_DISK_PATH_MAX];
    if (join_path(path, sizeof(path), sys_block_dir, rel) != KIRA_DISK_OK) {
        return false;
    }
    char line[128];
    if (!read_file_line(path, line, sizeof(line))) {
        return false;
    }
    return parse_u64_strict(line, sectors_out);
}

int kira_disk_scan_from(const char *proc_partitions_path,
                        const char *sys_block_dir,
                        kira_disk_inventory_t *out) {
    if (out == NULL) {
        return KIRA_DISK_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));

    const char *proc_path = (proc_partitions_path != NULL && proc_partitions_path[0] != '\0')
                                ? proc_partitions_path
                                : KIRA_DISK_DEFAULT_PROC_PARTITIONS;
    const char *sys_dir = (sys_block_dir != NULL && sys_block_dir[0] != '\0')
                              ? sys_block_dir
                              : KIRA_DISK_DEFAULT_SYS_BLOCK;

    FILE *fp = fopen(proc_path, "r");
    if (fp == NULL) {
        return KIRA_DISK_ERR_IO;
    }
    out->proc_available = true;

    char line[512];
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        trim_whitespace(line);
        if (line[0] == '\0') {
            continue;
        }
        /* Skip header line: "major minor  #blocks  name" */
        if (!isdigit((unsigned char)line[0])) {
            continue;
        }

        unsigned long major_ul = 0;
        unsigned long minor_ul = 0;
        unsigned long long blocks_ull = 0;
        char name_buf[KIRA_DISK_NAME_MAX];

        int matched = sscanf(line, "%lu %lu %llu %63s",
                             &major_ul, &minor_ul, &blocks_ull, name_buf);
        if (matched != 4 || !is_valid_dev_name(name_buf)) {
            continue;
        }

        char parent_name[KIRA_DISK_NAME_MAX];
        if (kira_disk_is_partition(name_buf, parent_name, sizeof(parent_name))) {
            kira_disk_device_t *parent = find_or_create_device(out, parent_name);
            if (parent == NULL || parent->partition_count >= KIRA_DISK_MAX_PARTITIONS) {
                continue;
            }
            kira_disk_partition_t *part = &parent->partitions[parent->partition_count++];
            memset(part, 0, sizeof(*part));
            copy_str(part->name, sizeof(part->name), name_buf);
            copy_str(part->parent, sizeof(part->parent), parent_name);
            part->major = (uint32_t)major_ul;
            part->minor = (uint32_t)minor_ul;
            part->proc_blocks = (uint64_t)blocks_ull;

            uint64_t part_sectors = 0;
            if (read_partition_sysfs_sectors(sys_dir, parent_name, name_buf, &part_sectors)) {
                part->sectors = part_sectors;
                part->size_bytes = safe_mul_u64(part_sectors, KIRA_DISK_SECTOR_BYTES);
            } else {
                part->size_bytes = safe_mul_u64(part->proc_blocks, KIRA_DISK_PROC_BLOCK_BYTES);
                part->sectors = part->size_bytes / KIRA_DISK_SECTOR_BYTES;
            }
            part->size_mb = kira_disk_bytes_to_mb(part->size_bytes);
            out->total_partitions++;
        } else {
            kira_disk_device_t *dev = find_or_create_device(out, name_buf);
            if (dev == NULL) {
                continue;
            }
            dev->major = (uint32_t)major_ul;
            dev->minor = (uint32_t)minor_ul;
            dev->proc_blocks = (uint64_t)blocks_ull;
            dev->present_in_proc = true;
            dev->size_bytes = safe_mul_u64(dev->proc_blocks, KIRA_DISK_PROC_BLOCK_BYTES);
            dev->sectors = dev->size_bytes / KIRA_DISK_SECTOR_BYTES;
            dev->size_mb = kira_disk_bytes_to_mb(dev->size_bytes);
        }
    }
    fclose(fp);

    /* Enrich every discovered whole disk from /sys/block/<dev>/... and aggregate totals */
    for (size_t i = 0; i < out->device_count; i++) {
        kira_disk_device_t *dev = &out->devices[i];
        kira_disk_sysfs_t sysfs;
        if (kira_disk_read_sysfs(sys_dir, dev->name, &sysfs) == KIRA_DISK_OK) {
            dev->sysfs_available = true;
            if (sysfs.has_size) {
                dev->sectors = sysfs.sectors;
                dev->size_bytes = sysfs.size_bytes;
                dev->size_mb = sysfs.size_mb;
            }
            if (sysfs.has_removable) {
                dev->removable = sysfs.removable;
            }
            if (sysfs.has_model) {
                copy_str(dev->model, sizeof(dev->model), sysfs.model);
            }
        }

        if ((size_t)dev->type < KIRA_DISK_TYPE_COUNT) {
            out->count_by_type[dev->type]++;
        }

        out->total_bytes = safe_add_u64(out->total_bytes, dev->size_bytes);
        if (dev->type != KIRA_DISK_TYPE_LOOP) {
            out->physical_bytes = safe_add_u64(out->physical_bytes, dev->size_bytes);
        }
    }

    out->total_mb = kira_disk_bytes_to_mb(out->total_bytes);
    out->physical_mb = kira_disk_bytes_to_mb(out->physical_bytes);
    return KIRA_DISK_OK;
}

int kira_disk_scan(kira_disk_inventory_t *out) {
    return kira_disk_scan_from(KIRA_DISK_DEFAULT_PROC_PARTITIONS,
                               KIRA_DISK_DEFAULT_SYS_BLOCK,
                               out);
}

int kira_disk_scan_root(const char *root_dir, kira_disk_inventory_t *out) {
    if (out == NULL) {
        return KIRA_DISK_ERR_INVALID;
    }
    if (root_dir == NULL || root_dir[0] == '\0' || strcmp(root_dir, "/") == 0) {
        return kira_disk_scan(out);
    }

    char proc_path[KIRA_DISK_PATH_MAX];
    char sys_path[KIRA_DISK_PATH_MAX];
    if (join_path(proc_path, sizeof(proc_path), root_dir, "proc/partitions") != KIRA_DISK_OK) {
        return KIRA_DISK_ERR_OVERFLOW;
    }
    if (join_path(sys_path, sizeof(sys_path), root_dir, "sys/block") != KIRA_DISK_OK) {
        return KIRA_DISK_ERR_OVERFLOW;
    }
    return kira_disk_scan_from(proc_path, sys_path, out);
}

const kira_disk_device_t *kira_disk_find_device(const kira_disk_inventory_t *inv,
                                                const char *dev_name) {
    if (inv == NULL || dev_name == NULL || dev_name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < inv->device_count; i++) {
        if (strcmp(inv->devices[i].name, dev_name) == 0) {
            return &inv->devices[i];
        }
    }
    return NULL;
}

const kira_disk_partition_t *kira_disk_find_partition(const kira_disk_inventory_t *inv,
                                                      const char *part_name) {
    if (inv == NULL || part_name == NULL || part_name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < inv->device_count; i++) {
        const kira_disk_device_t *dev = &inv->devices[i];
        for (size_t j = 0; j < dev->partition_count; j++) {
            if (strcmp(dev->partitions[j].name, part_name) == 0) {
                return &dev->partitions[j];
            }
        }
    }
    return NULL;
}

int kira_disk_format_size(uint64_t bytes, char *buf, size_t buf_cap) {
    static const char *const k_units[] = { "B", "KB", "MB", "GB", "TB", "PB" };
    if (buf == NULL || buf_cap == 0) {
        return KIRA_DISK_ERR_INVALID;
    }
    if (bytes < 1024ULL) {
        int n = snprintf(buf, buf_cap, "%" PRIu64 " B", bytes);
        return (n >= 0 && (size_t)n < buf_cap) ? n : KIRA_DISK_ERR_OVERFLOW;
    }

    double val = (double)bytes;
    size_t unit = 0;
    while (val >= 1024.0 && unit + 1 < (sizeof(k_units) / sizeof(k_units[0]))) {
        val /= 1024.0;
        unit++;
    }
    int n = snprintf(buf, buf_cap, "%.1f %s", val, k_units[unit]);
    return (n >= 0 && (size_t)n < buf_cap) ? n : KIRA_DISK_ERR_OVERFLOW;
}

static bool append_fmt(char *buf, size_t buf_cap, size_t *pos, const char *fmt, ...) {
    if (*pos >= buf_cap) {
        return false;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *pos, buf_cap - *pos, fmt, args);
    va_end(args);
    if (n < 0 || (size_t)n >= buf_cap - *pos) {
        return false;
    }
    *pos += (size_t)n;
    return true;
}

int kira_disk_format_summary(const kira_disk_inventory_t *inv,
                             char *buf,
                             size_t buf_cap) {
    if (inv == NULL || buf == NULL || buf_cap == 0) {
        return KIRA_DISK_ERR_INVALID;
    }
    buf[0] = '\0';
    size_t pos = 0;

    char total_str[32];
    char phys_str[32];
    if (kira_disk_format_size(inv->total_bytes, total_str, sizeof(total_str)) < 0 ||
        kira_disk_format_size(inv->physical_bytes, phys_str, sizeof(phys_str)) < 0) {
        return KIRA_DISK_ERR_OVERFLOW;
    }

    if (!append_fmt(buf, buf_cap, &pos,
                    "KiraOS Block Disk Inventory\n"
                    "Devices: %zu | Partitions: %zu | Total: %s (%.1f MB) | Physical: %s (%.1f MB)\n",
                    inv->device_count,
                    inv->total_partitions,
                    total_str,
                    inv->total_mb,
                    phys_str,
                    inv->physical_mb)) {
        return KIRA_DISK_ERR_OVERFLOW;
    }

    if (!append_fmt(buf, buf_cap, &pos,
                    "Types: NVMe=%zu SATA=%zu VirtIO=%zu MMC=%zu Loop=%zu Unknown=%zu\n",
                    inv->count_by_type[KIRA_DISK_TYPE_NVME],
                    inv->count_by_type[KIRA_DISK_TYPE_SATA],
                    inv->count_by_type[KIRA_DISK_TYPE_VIRTIO],
                    inv->count_by_type[KIRA_DISK_TYPE_MMC],
                    inv->count_by_type[KIRA_DISK_TYPE_LOOP],
                    inv->count_by_type[KIRA_DISK_TYPE_UNKNOWN])) {
        return KIRA_DISK_ERR_OVERFLOW;
    }

    if (inv->device_count == 0) {
        if (!append_fmt(buf, buf_cap, &pos, "  (no block devices found)\n")) {
            return KIRA_DISK_ERR_OVERFLOW;
        }
        return (int)pos;
    }

    for (size_t i = 0; i < inv->device_count; i++) {
        const kira_disk_device_t *dev = &inv->devices[i];
        char sz_str[32];
        if (kira_disk_format_size(dev->size_bytes, sz_str, sizeof(sz_str)) < 0) {
            return KIRA_DISK_ERR_OVERFLOW;
        }

        const char *model = (dev->model[0] != '\0') ? dev->model : "Generic Block Device";
        const char *rem_label = dev->removable ? "removable" : "fixed";

        if (!append_fmt(buf, buf_cap, &pos,
                        "- /dev/%s [%s] (%u:%u) %s (%.1f MB, %" PRIu64 " B) | %s | %s\n",
                        dev->name,
                        kira_disk_type_name(dev->type),
                        dev->major,
                        dev->minor,
                        sz_str,
                        dev->size_mb,
                        dev->size_bytes,
                        rem_label,
                        model)) {
            return KIRA_DISK_ERR_OVERFLOW;
        }

        for (size_t j = 0; j < dev->partition_count; j++) {
            const kira_disk_partition_t *part = &dev->partitions[j];
            char psz_str[32];
            if (kira_disk_format_size(part->size_bytes, psz_str, sizeof(psz_str)) < 0) {
                return KIRA_DISK_ERR_OVERFLOW;
            }
            if (!append_fmt(buf, buf_cap, &pos,
                            "    |- /dev/%s (%u:%u) %s (%.1f MB, %" PRIu64 " B)\n",
                            part->name,
                            part->major,
                            part->minor,
                            psz_str,
                            part->size_mb,
                            part->size_bytes)) {
                return KIRA_DISK_ERR_OVERFLOW;
            }
        }
    }

    return (int)pos;
}
