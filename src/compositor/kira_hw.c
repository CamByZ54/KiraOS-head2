#define _POSIX_C_SOURCE 200809L

#include "kira_hw.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void hw_strlcpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static char *hw_trim_inplace(char *s) {
    if (!s) {
        return s;
    }
    while (*s && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static bool hw_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

static bool hw_has_word(const char *line, const char *word) {
    if (!line || !word || !*word) {
        return false;
    }
    size_t wlen = strlen(word);
    const char *p = line;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) {
            p++;
        }
        size_t tok_len = (size_t)(p - start);
        if (tok_len == wlen && strncmp(start, word, wlen) == 0) {
            return true;
        }
    }
    return false;
}

static bool hw_read_sysfs_line(const char *dir,
                               const char *file,
                               char *out,
                               size_t out_size) {
    if (!dir || !file || !out || out_size == 0) {
        return false;
    }
    out[0] = '\0';

    char path[512];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, file);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return false;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }

    char line[256];
    bool ok = false;
    if (fgets(line, sizeof(line), fp) != NULL) {
        char *trimmed = hw_trim_inplace(line);
        if (trimmed[0] != '\0') {
            hw_strlcpy(out, trimmed, out_size);
            ok = true;
        }
    }
    fclose(fp);
    return ok;
}

static bool hw_is_virtual_dmi_string(const char *s) {
    static const char *const k_vm_tokens[] = {
        "cloud hypervisor",
        "cloud-hypervisor",
        "qemu",
        "kvm",
        "vmware",
        "virtualbox",
        "innotek",
        "xen",
        "bochs",
        "hyper-v",
        "virtual machine",
        "amazon ec2",
        "google compute engine",
        "firecracker",
        "crosvm",
        "bhyve",
        "parallels",
        "openstack"
    };
    if (!s || !*s) {
        return false;
    }
    for (size_t i = 0; i < sizeof(k_vm_tokens) / sizeof(k_vm_tokens[0]); i++) {
        if (hw_contains_ci(s, k_vm_tokens[i])) {
            return true;
        }
    }
    return false;
}

int kira_hw_read_cpu_from(const char *cpuinfo_path, kira_hw_cpu_t *out) {
    if (!cpuinfo_path || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(cpuinfo_path, "r");
    if (!fp) {
        return -1;
    }

    char line[1024];
    double mhz_sum = 0.0;
    uint32_t mhz_samples = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        char *colon = strchr(line, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';
        char *key = hw_trim_inplace(line);
        char *val = hw_trim_inplace(colon + 1);

        if (strcmp(key, "processor") == 0) {
            out->logical_cores++;
        } else if (strcmp(key, "vendor_id") == 0 && out->vendor_id[0] == '\0') {
            hw_strlcpy(out->vendor_id, val, sizeof(out->vendor_id));
        } else if ((strcmp(key, "model name") == 0 ||
                    strcmp(key, "Model") == 0 ||
                    strcmp(key, "Hardware") == 0) &&
                   out->model_name[0] == '\0') {
            hw_strlcpy(out->model_name, val, sizeof(out->model_name));
        } else if (strcmp(key, "cpu MHz") == 0) {
            char *endp = NULL;
            double mhz = strtod(val, &endp);
            if (endp != val && mhz > 0.0) {
                mhz_sum += mhz;
                if (mhz_samples == 0 || mhz < out->min_mhz) {
                    out->min_mhz = mhz;
                }
                if (mhz_samples == 0 || mhz > out->max_mhz) {
                    out->max_mhz = mhz;
                }
                mhz_samples++;
            }
        } else if (strcmp(key, "cpu cores") == 0 && out->physical_cores == 0) {
            unsigned long cores = strtoul(val, NULL, 10);
            if (cores > 0 && cores <= 65535UL) {
                out->physical_cores = (uint32_t)cores;
            }
        } else if (strcmp(key, "cache size") == 0 && out->cache_size_kb == 0) {
            unsigned long kb = strtoul(val, NULL, 10);
            if (kb > 0) {
                out->cache_size_kb = (uint32_t)kb;
            }
        } else if (strcmp(key, "flags") == 0 || strcmp(key, "Features") == 0) {
            if (hw_has_word(val, "hypervisor")) {
                out->is_hypervisor = true;
            }
        }
    }

    fclose(fp);

    if (mhz_samples > 0) {
        out->mhz = mhz_sum / (double)mhz_samples;
    }
    if (out->physical_cores == 0 && out->logical_cores > 0) {
        out->physical_cores = out->logical_cores;
    }
    if (out->model_name[0] == '\0') {
        hw_strlcpy(out->model_name, "Unknown Linux Processor", sizeof(out->model_name));
    }
    if (out->vendor_id[0] == '\0') {
        hw_strlcpy(out->vendor_id, "Unknown", sizeof(out->vendor_id));
    }

    return 0;
}

int kira_hw_read_cpu(kira_hw_cpu_t *out) {
    return kira_hw_read_cpu_from(KIRA_HW_DEFAULT_CPUINFO_PATH, out);
}

int kira_hw_read_dmi_from(const char *dmi_dir, kira_hw_dmi_t *out) {
    if (!dmi_dir || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    DIR *dir = opendir(dmi_dir);
    if (!dir) {
        /* Graceful VM / container fallback when DMI sysfs is absent */
        out->dmi_available = false;
        out->is_virtual = true;
        hw_strlcpy(out->sys_vendor, "Virtual Machine (DMI Unavailable)", sizeof(out->sys_vendor));
        hw_strlcpy(out->product_name, "Generic Linux Virtual Host", sizeof(out->product_name));
        hw_strlcpy(out->product_version, "N/A", sizeof(out->product_version));
        hw_strlcpy(out->bios_vendor, "Virtual Firmware", sizeof(out->bios_vendor));
        hw_strlcpy(out->bios_version, "N/A (Virtual)", sizeof(out->bios_version));
        hw_strlcpy(out->bios_date, "N/A", sizeof(out->bios_date));
        return 0;
    }
    closedir(dir);

    bool got_vendor = hw_read_sysfs_line(dmi_dir, "sys_vendor",
                                         out->sys_vendor, sizeof(out->sys_vendor));
    bool got_product = hw_read_sysfs_line(dmi_dir, "product_name",
                                          out->product_name, sizeof(out->product_name));
    bool got_prod_ver = hw_read_sysfs_line(dmi_dir, "product_version",
                                           out->product_version, sizeof(out->product_version));
    bool got_bios_vendor = hw_read_sysfs_line(dmi_dir, "bios_vendor",
                                              out->bios_vendor, sizeof(out->bios_vendor));
    bool got_bios_ver = hw_read_sysfs_line(dmi_dir, "bios_version",
                                           out->bios_version, sizeof(out->bios_version));
    bool got_bios_date = hw_read_sysfs_line(dmi_dir, "bios_date",
                                            out->bios_date, sizeof(out->bios_date));

    out->dmi_available = got_vendor || got_product || got_bios_ver || got_bios_vendor;

    if (!got_vendor) {
        hw_strlcpy(out->sys_vendor,
                   out->dmi_available ? "Unknown Vendor" : "Virtual Machine (DMI Unavailable)",
                   sizeof(out->sys_vendor));
    }
    if (!got_product) {
        hw_strlcpy(out->product_name,
                   out->dmi_available ? "Unknown Product" : "Generic Linux Virtual Host",
                   sizeof(out->product_name));
    }
    if (!got_prod_ver) {
        hw_strlcpy(out->product_version, "N/A", sizeof(out->product_version));
    }
    if (!got_bios_vendor) {
        hw_strlcpy(out->bios_vendor, "Unknown", sizeof(out->bios_vendor));
    }
    if (!got_bios_ver) {
        hw_strlcpy(out->bios_version, "N/A", sizeof(out->bios_version));
    }
    if (!got_bios_date) {
        hw_strlcpy(out->bios_date, "N/A", sizeof(out->bios_date));
    }

    out->is_virtual = !out->dmi_available ||
                      hw_is_virtual_dmi_string(out->sys_vendor) ||
                      hw_is_virtual_dmi_string(out->product_name) ||
                      hw_is_virtual_dmi_string(out->bios_vendor);

    return 0;
}

int kira_hw_read_dmi(kira_hw_dmi_t *out) {
    return kira_hw_read_dmi_from(KIRA_HW_DEFAULT_DMI_DIR, out);
}

static int hw_usb_cmp(const void *a, const void *b) {
    const kira_hw_usb_device_t *da = (const kira_hw_usb_device_t *)a;
    const kira_hw_usb_device_t *db = (const kira_hw_usb_device_t *)b;
    return strcmp(da->bus_id, db->bus_id);
}

int kira_hw_read_usb_from(const char *usb_dir, kira_hw_usb_list_t *out) {
    if (!usb_dir || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    DIR *dir = opendir(usb_dir);
    if (!dir) {
        /* Graceful fallback when USB sysfs bus is absent in VMs/containers */
        if (errno == ENOENT || errno == ENOTDIR || errno == EACCES) {
            out->usb_bus_available = false;
            out->count = 0;
            return 0;
        }
        return -1;
    }

    out->usb_bus_available = true;

    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (out->count >= KIRA_HW_USB_MAX_DEVICES) {
            break;
        }
        const char *name = ent->d_name;
        if (name[0] == '.') {
            continue;
        }
        /* USB interface entries contain ':' (e.g., "1-1:1.0"); skip them */
        if (strchr(name, ':') != NULL) {
            continue;
        }

        char dev_dir[512];
        int n = snprintf(dev_dir, sizeof(dev_dir), "%s/%s", usb_dir, name);
        if (n < 0 || (size_t)n >= sizeof(dev_dir)) {
            continue;
        }

        char vid_str[16];
        char pid_str[16];
        if (!hw_read_sysfs_line(dev_dir, "idVendor", vid_str, sizeof(vid_str)) ||
            !hw_read_sysfs_line(dev_dir, "idProduct", pid_str, sizeof(pid_str))) {
            continue;
        }

        char *end_v = NULL;
        char *end_p = NULL;
        unsigned long vid = strtoul(vid_str, &end_v, 16);
        unsigned long pid = strtoul(pid_str, &end_p, 16);
        if (end_v == vid_str || end_p == pid_str || vid > 0xFFFFUL || pid > 0xFFFFUL) {
            continue;
        }

        kira_hw_usb_device_t *dev = &out->devices[out->count];
        memset(dev, 0, sizeof(*dev));

        hw_strlcpy(dev->bus_id, name, sizeof(dev->bus_id));
        dev->vendor_id = (uint16_t)vid;
        dev->product_id = (uint16_t)pid;
        snprintf(dev->id_vendor_hex, sizeof(dev->id_vendor_hex), "%04x", dev->vendor_id);
        snprintf(dev->id_product_hex, sizeof(dev->id_product_hex), "%04x", dev->product_id);

        if (!hw_read_sysfs_line(dev_dir, "product", dev->product, sizeof(dev->product))) {
            hw_strlcpy(dev->product, "USB Device", sizeof(dev->product));
        }
        if (!hw_read_sysfs_line(dev_dir, "manufacturer",
                                dev->manufacturer, sizeof(dev->manufacturer))) {
            hw_strlcpy(dev->manufacturer, "Unknown", sizeof(dev->manufacturer));
        }

        char num_str[16];
        if (hw_read_sysfs_line(dev_dir, "busnum", num_str, sizeof(num_str))) {
            dev->bus_num = (uint8_t)strtoul(num_str, NULL, 10);
        }
        if (hw_read_sysfs_line(dev_dir, "devnum", num_str, sizeof(num_str))) {
            dev->dev_num = (uint8_t)strtoul(num_str, NULL, 10);
        }

        out->count++;
    }

    closedir(dir);

    if (out->count > 1) {
        qsort(out->devices, out->count, sizeof(out->devices[0]), hw_usb_cmp);
    }

    return 0;
}

int kira_hw_read_usb(kira_hw_usb_list_t *out) {
    return kira_hw_read_usb_from(KIRA_HW_DEFAULT_USB_DIR, out);
}

int kira_hw_collect_from(const char *cpuinfo_path,
                         const char *dmi_dir,
                         const char *usb_dir,
                         kira_hw_inventory_t *out) {
    if (!out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    if (kira_hw_read_cpu_from(cpuinfo_path, &out->cpu) != 0) {
        return -1;
    }
    if (kira_hw_read_dmi_from(dmi_dir, &out->dmi) != 0) {
        return -1;
    }
    if (kira_hw_read_usb_from(usb_dir, &out->usb) != 0) {
        return -1;
    }

    if (out->cpu.is_hypervisor) {
        out->dmi.is_virtual = true;
    }
    return 0;
}

int kira_hw_collect(kira_hw_inventory_t *out) {
    return kira_hw_collect_from(KIRA_HW_DEFAULT_CPUINFO_PATH,
                                KIRA_HW_DEFAULT_DMI_DIR,
                                KIRA_HW_DEFAULT_USB_DIR,
                                out);
}

static int hw_appendf(char *buf, size_t buf_size, size_t *pos, const char *fmt, ...) {
    if (*pos >= buf_size) {
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, buf_size - *pos, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return -1;
    }
    if ((size_t)n >= buf_size - *pos) {
        *pos = buf_size - 1;
        return -1;
    }
    *pos += (size_t)n;
    return 0;
}

int kira_hw_format_about(const kira_hw_inventory_t *inv,
                         char *buf,
                         size_t buf_size) {
    if (!inv || !buf || buf_size < 64) {
        return -1;
    }

    size_t pos = 0;
    buf[0] = '\0';

    const char *env_label = (inv->dmi.is_virtual || inv->cpu.is_hypervisor)
                                ? "Virtual Machine"
                                : "Bare Metal";

    if (hw_appendf(buf, buf_size, &pos,
                   "=== About This Device (KiraOS v0.7.0) ===\n"
                   "System Vendor : %s\n"
                   "Product Name  : %s\n"
                   "BIOS Version  : %s\n"
                   "Environment   : %s%s\n"
                   "Processor     : %s\n"
                   "CPU Cores     : %u logical (%u physical)\n",
                   inv->dmi.sys_vendor[0] ? inv->dmi.sys_vendor : "Unknown",
                   inv->dmi.product_name[0] ? inv->dmi.product_name : "Unknown",
                   inv->dmi.bios_version[0] ? inv->dmi.bios_version : "N/A",
                   env_label,
                   inv->dmi.dmi_available ? "" : " (DMI fallback)",
                   inv->cpu.model_name[0] ? inv->cpu.model_name : "Unknown",
                   inv->cpu.logical_cores,
                   inv->cpu.physical_cores) != 0) {
        return -1;
    }

    if (inv->cpu.mhz > 0.0) {
        if (hw_appendf(buf, buf_size, &pos,
                       "CPU Frequency : %.2f MHz (%.2f GHz)\n",
                       inv->cpu.mhz,
                       inv->cpu.mhz / 1000.0) != 0) {
            return -1;
        }
    } else {
        if (hw_appendf(buf, buf_size, &pos, "CPU Frequency : Unavailable\n") != 0) {
            return -1;
        }
    }

    if (inv->cpu.cache_size_kb > 0) {
        if (hw_appendf(buf, buf_size, &pos,
                       "CPU Cache     : %u KB\n",
                       inv->cpu.cache_size_kb) != 0) {
            return -1;
        }
    }

    if (!inv->usb.usb_bus_available) {
        if (hw_appendf(buf, buf_size, &pos,
                       "USB Devices   : 0 (USB sysfs bus unavailable)\n") != 0) {
            return -1;
        }
    } else if (inv->usb.count == 0) {
        if (hw_appendf(buf, buf_size, &pos,
                       "USB Devices   : 0 connected\n") != 0) {
            return -1;
        }
    } else {
        if (hw_appendf(buf, buf_size, &pos,
                       "USB Devices   : %zu connected\n",
                       inv->usb.count) != 0) {
            return -1;
        }
        for (size_t i = 0; i < inv->usb.count; i++) {
            const kira_hw_usb_device_t *d = &inv->usb.devices[i];
            if (hw_appendf(buf, buf_size, &pos,
                           "  [%s] %s:%s  %s (%s)\n",
                           d->bus_id,
                           d->id_vendor_hex,
                           d->id_product_hex,
                           d->product,
                           d->manufacturer) != 0) {
                return -1;
            }
        }
    }

    return (int)pos;
}
