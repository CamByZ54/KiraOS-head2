#ifndef KIRA_HW_H
#define KIRA_HW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_HW_STR_LEN         128
#define KIRA_HW_SHORT_STR_LEN   64
#define KIRA_HW_USB_MAX_DEVICES 64
#define KIRA_HW_SUMMARY_MAX_LEN 4096

#define KIRA_HW_DEFAULT_CPUINFO_PATH "/proc/cpuinfo"
#define KIRA_HW_DEFAULT_DMI_DIR      "/sys/devices/virtual/dmi/id"
#define KIRA_HW_DEFAULT_USB_DIR      "/sys/bus/usb/devices"

typedef struct {
    char     vendor_id[KIRA_HW_SHORT_STR_LEN];
    char     model_name[KIRA_HW_STR_LEN];
    uint32_t logical_cores;
    uint32_t physical_cores;
    double   mhz;
    double   min_mhz;
    double   max_mhz;
    uint32_t cache_size_kb;
    bool     is_hypervisor;
} kira_hw_cpu_t;

typedef struct {
    char sys_vendor[KIRA_HW_STR_LEN];
    char product_name[KIRA_HW_STR_LEN];
    char product_version[KIRA_HW_SHORT_STR_LEN];
    char bios_vendor[KIRA_HW_STR_LEN];
    char bios_version[KIRA_HW_SHORT_STR_LEN];
    char bios_date[KIRA_HW_SHORT_STR_LEN];
    bool dmi_available;
    bool is_virtual;
} kira_hw_dmi_t;

typedef struct {
    char     bus_id[KIRA_HW_SHORT_STR_LEN];
    uint16_t vendor_id;
    uint16_t product_id;
    char     id_vendor_hex[8];
    char     id_product_hex[8];
    char     manufacturer[KIRA_HW_STR_LEN];
    char     product[KIRA_HW_STR_LEN];
    uint8_t  bus_num;
    uint8_t  dev_num;
} kira_hw_usb_device_t;

typedef struct {
    kira_hw_usb_device_t devices[KIRA_HW_USB_MAX_DEVICES];
    size_t               count;
    bool                 usb_bus_available;
} kira_hw_usb_list_t;

typedef struct {
    kira_hw_cpu_t      cpu;
    kira_hw_dmi_t      dmi;
    kira_hw_usb_list_t usb;
} kira_hw_inventory_t;

/* Live host readers using standard Linux /proc and /sys paths */
int kira_hw_read_cpu(kira_hw_cpu_t *out);
int kira_hw_read_dmi(kira_hw_dmi_t *out);
int kira_hw_read_usb(kira_hw_usb_list_t *out);
int kira_hw_collect(kira_hw_inventory_t *out);

/* Path-configurable readers for custom roots and unit testing */
int kira_hw_read_cpu_from(const char *cpuinfo_path, kira_hw_cpu_t *out);
int kira_hw_read_dmi_from(const char *dmi_dir, kira_hw_dmi_t *out);
int kira_hw_read_usb_from(const char *usb_dir, kira_hw_usb_list_t *out);
int kira_hw_collect_from(const char *cpuinfo_path,
                         const char *dmi_dir,
                         const char *usb_dir,
                         kira_hw_inventory_t *out);

/* Formats a human-readable "About This Device" summary into buf.
 * Returns the number of characters written (excluding NUL), or -1 on error. */
int kira_hw_format_about(const kira_hw_inventory_t *inv,
                         char *buf,
                         size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HW_H */
