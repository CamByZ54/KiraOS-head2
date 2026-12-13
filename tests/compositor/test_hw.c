#define _POSIX_C_SOURCE 200809L

#include "kira_hw.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                   \
    do {                                                                   \
        if (cond) {                                                        \
            g_passed++;                                                    \
        } else {                                                           \
            g_failed++;                                                    \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);\
        }                                                                  \
    } while (0)

static double dabs(double v) {
    return v < 0.0 ? -v : v;
}

static int write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    fputs(content, fp);
    fclose(fp);
    return 0;
}

static void test_live_host_inventory(void) {
    kira_hw_inventory_t inv;
    int rc = kira_hw_collect(&inv);
    CHECK(rc == 0, "kira_hw_collect() succeeds on live Linux host");

    /* Live CPU checks */
    CHECK(inv.cpu.logical_cores >= 1, "live host has >= 1 logical CPU core");
    CHECK(inv.cpu.physical_cores >= 1, "live host has >= 1 physical CPU core");
    CHECK(inv.cpu.model_name[0] != '\0', "live host CPU model_name is non-empty");
    CHECK(inv.cpu.mhz >= 0.0, "live host CPU MHz is non-negative");

    /* Live DMI checks (either real sysfs or graceful VM fallback) */
    CHECK(inv.dmi.sys_vendor[0] != '\0', "live DMI sys_vendor is non-empty");
    CHECK(inv.dmi.product_name[0] != '\0', "live DMI product_name is non-empty");
    CHECK(inv.dmi.bios_version[0] != '\0', "live DMI bios_version is non-empty");

    /* Live USB checks (either real devices or graceful unavailable/empty) */
    CHECK(inv.usb.count <= KIRA_HW_USB_MAX_DEVICES, "live USB count within bounds");

    /* Format "About This Device" summary */
    char about[KIRA_HW_SUMMARY_MAX_LEN];
    int n = kira_hw_format_about(&inv, about, sizeof(about));
    CHECK(n > 0, "kira_hw_format_about() returns positive byte count");
    CHECK(strstr(about, "About This Device") != NULL, "summary includes About header");
    CHECK(strstr(about, "System Vendor") != NULL, "summary includes System Vendor");
    CHECK(strstr(about, "Processor") != NULL, "summary includes Processor");
    CHECK(strstr(about, "USB Devices") != NULL, "summary includes USB Devices");
    CHECK(strstr(about, inv.cpu.model_name) != NULL, "summary contains live CPU model");

    printf("%s\n", about);
}

static void test_synthetic_cpu_dmi_usb(void) {
    char base_dir[128];
    snprintf(base_dir, sizeof(base_dir), "/tmp/kira_hw_test_%ld", (long)getpid());
    mkdir(base_dir, 0755);

    /* 1. Synthetic /proc/cpuinfo */
    char cpu_path[256];
    snprintf(cpu_path, sizeof(cpu_path), "%s/cpuinfo", base_dir);
    const char *fake_cpuinfo =
        "processor\t: 0\n"
        "vendor_id\t: AuthenticAMD\n"
        "model name\t: AMD Ryzen 9 7950X 16-Core Processor\n"
        "cpu MHz\t\t: 4500.000\n"
        "cache size\t: 1024 KB\n"
        "cpu cores\t: 2\n"
        "flags\t\t: fpu vme de pse avx2\n"
        "\n"
        "processor\t: 1\n"
        "vendor_id\t: AuthenticAMD\n"
        "model name\t: AMD Ryzen 9 7950X 16-Core Processor\n"
        "cpu MHz\t\t: 4700.000\n"
        "cache size\t: 1024 KB\n"
        "cpu cores\t: 2\n"
        "flags\t\t: fpu vme de pse avx2\n";
    CHECK(write_text_file(cpu_path, fake_cpuinfo) == 0, "wrote synthetic cpuinfo");

    /* 2. Synthetic bare-metal DMI directory */
    char dmi_dir[256];
    snprintf(dmi_dir, sizeof(dmi_dir), "%s/dmi", base_dir);
    mkdir(dmi_dir, 0755);

    char p[512];
    snprintf(p, sizeof(p), "%s/sys_vendor", dmi_dir);
    write_text_file(p, "Framework\n");
    snprintf(p, sizeof(p), "%s/product_name", dmi_dir);
    write_text_file(p, "Laptop 13 (AMD Ryzen 7040Series)\n");
    snprintf(p, sizeof(p), "%s/bios_version", dmi_dir);
    write_text_file(p, "03.05\n");
    snprintf(p, sizeof(p), "%s/bios_vendor", dmi_dir);
    write_text_file(p, "INSYDE Corp.\n");

    /* 3. Synthetic USB sysfs directory */
    char usb_dir[256];
    snprintf(usb_dir, sizeof(usb_dir), "%s/usb", base_dir);
    mkdir(usb_dir, 0755);

    char dev1[320], dev2[320], iface[320];
    snprintf(dev1, sizeof(dev1), "%s/1-1", usb_dir);
    snprintf(dev2, sizeof(dev2), "%s/2-3", usb_dir);
    snprintf(iface, sizeof(iface), "%s/1-1:1.0", usb_dir);
    mkdir(dev1, 0755);
    mkdir(dev2, 0755);
    mkdir(iface, 0755);

    snprintf(p, sizeof(p), "%s/idVendor", dev1);
    write_text_file(p, "046d\n");
    snprintf(p, sizeof(p), "%s/idProduct", dev1);
    write_text_file(p, "c52b\n");
    snprintf(p, sizeof(p), "%s/product", dev1);
    write_text_file(p, "USB Receiver\n");
    snprintf(p, sizeof(p), "%s/manufacturer", dev1);
    write_text_file(p, "Logitech\n");
    snprintf(p, sizeof(p), "%s/busnum", dev1);
    write_text_file(p, "1\n");
    snprintf(p, sizeof(p), "%s/devnum", dev1);
    write_text_file(p, "2\n");

    snprintf(p, sizeof(p), "%s/idVendor", dev2);
    write_text_file(p, "1d6b\n");
    snprintf(p, sizeof(p), "%s/idProduct", dev2);
    write_text_file(p, "0003\n");
    /* Omit product file on dev2 to verify default fallback */

    /* Put bogus files in interface dir to verify ':' entries are skipped */
    snprintf(p, sizeof(p), "%s/idVendor", iface);
    write_text_file(p, "ffff\n");
    snprintf(p, sizeof(p), "%s/idProduct", iface);
    write_text_file(p, "ffff\n");

    kira_hw_inventory_t inv;
    int rc = kira_hw_collect_from(cpu_path, dmi_dir, usb_dir, &inv);
    CHECK(rc == 0, "kira_hw_collect_from() succeeds on synthetic fixtures");

    CHECK(inv.cpu.logical_cores == 2, "synthetic CPU logical_cores == 2");
    CHECK(inv.cpu.physical_cores == 2, "synthetic CPU physical_cores == 2");
    CHECK(strcmp(inv.cpu.vendor_id, "AuthenticAMD") == 0, "synthetic CPU vendor_id matches");
    CHECK(strcmp(inv.cpu.model_name, "AMD Ryzen 9 7950X 16-Core Processor") == 0,
          "synthetic CPU model_name matches");
    CHECK(dabs(inv.cpu.mhz - 4600.0) < 0.01, "synthetic CPU average MHz == 4600.0");
    CHECK(dabs(inv.cpu.min_mhz - 4500.0) < 0.01, "synthetic CPU min MHz == 4500.0");
    CHECK(dabs(inv.cpu.max_mhz - 4700.0) < 0.01, "synthetic CPU max MHz == 4700.0");
    CHECK(inv.cpu.cache_size_kb == 1024, "synthetic CPU cache == 1024 KB");
    CHECK(!inv.cpu.is_hypervisor, "synthetic bare-metal CPU has is_hypervisor == false");

    CHECK(inv.dmi.dmi_available, "synthetic DMI is available");
    CHECK(!inv.dmi.is_virtual, "synthetic bare-metal DMI is not virtual");
    CHECK(strcmp(inv.dmi.sys_vendor, "Framework") == 0, "synthetic DMI sys_vendor matches");
    CHECK(strcmp(inv.dmi.bios_version, "03.05") == 0, "synthetic DMI bios_version matches");

    CHECK(inv.usb.usb_bus_available, "synthetic USB bus is available");
    CHECK(inv.usb.count == 2, "synthetic USB skips interface dir and finds 2 devices");
    if (inv.usb.count == 2) {
        CHECK(strcmp(inv.usb.devices[0].bus_id, "1-1") == 0, "first sorted USB device is 1-1");
        CHECK(inv.usb.devices[0].vendor_id == 0x046d, "dev1 vendor_id == 0x046d");
        CHECK(inv.usb.devices[0].product_id == 0xc52b, "dev1 product_id == 0xc52b");
        CHECK(strcmp(inv.usb.devices[0].product, "USB Receiver") == 0, "dev1 product matches");
        CHECK(strcmp(inv.usb.devices[0].manufacturer, "Logitech") == 0, "dev1 manufacturer matches");

        CHECK(strcmp(inv.usb.devices[1].bus_id, "2-3") == 0, "second sorted USB device is 2-3");
        CHECK(inv.usb.devices[1].vendor_id == 0x1d6b, "dev2 vendor_id == 0x1d6b");
        CHECK(inv.usb.devices[1].product_id == 0x0003, "dev2 product_id == 0x0003");
        CHECK(strcmp(inv.usb.devices[1].product, "USB Device") == 0, "dev2 fallback product name");
    }

    char about[KIRA_HW_SUMMARY_MAX_LEN];
    int n = kira_hw_format_about(&inv, about, sizeof(about));
    CHECK(n > 0, "synthetic summary formatted");
    CHECK(strstr(about, "Bare Metal") != NULL, "synthetic summary reports Bare Metal");
    CHECK(strstr(about, "046d:c52b") != NULL, "synthetic summary includes Logitech VID:PID");
    CHECK(strstr(about, "USB Receiver") != NULL, "synthetic summary includes USB product name");

    /* Cleanup synthetic fixtures */
    char cmd[256];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", base_dir);
    int sys_rc = system(cmd);
    (void)sys_rc;
}

static void test_dmi_and_usb_graceful_fallbacks(void) {
    kira_hw_dmi_t dmi;
    int rc = kira_hw_read_dmi_from("/nonexistent/kiraos/dmi/id", &dmi);
    CHECK(rc == 0, "missing DMI path succeeds with graceful VM fallback");
    CHECK(!dmi.dmi_available, "missing DMI sets dmi_available == false");
    CHECK(dmi.is_virtual, "missing DMI sets is_virtual == true");
    CHECK(strstr(dmi.sys_vendor, "Virtual") != NULL, "fallback sys_vendor mentions Virtual");
    CHECK(dmi.product_name[0] != '\0', "fallback product_name is non-empty");
    CHECK(dmi.bios_version[0] != '\0', "fallback bios_version is non-empty");

    kira_hw_usb_list_t usb;
    rc = kira_hw_read_usb_from("/nonexistent/kiraos/usb/devices", &usb);
    CHECK(rc == 0, "missing USB path succeeds gracefully");
    CHECK(!usb.usb_bus_available, "missing USB sets usb_bus_available == false");
    CHECK(usb.count == 0, "missing USB sets count == 0");
}

static void test_error_handling(void) {
    kira_hw_inventory_t inv;
    memset(&inv, 0, sizeof(inv));
    char small_buf[16];

    CHECK(kira_hw_read_cpu(NULL) == -1, "read_cpu(NULL) returns -1");
    CHECK(kira_hw_read_dmi(NULL) == -1, "read_dmi(NULL) returns -1");
    CHECK(kira_hw_read_usb(NULL) == -1, "read_usb(NULL) returns -1");
    CHECK(kira_hw_collect(NULL) == -1, "collect(NULL) returns -1");
    CHECK(kira_hw_read_cpu_from("/nonexistent/cpuinfo", &inv.cpu) == -1,
          "read_cpu_from(nonexistent) returns -1");
    CHECK(kira_hw_format_about(NULL, small_buf, sizeof(small_buf)) == -1,
          "format_about(NULL, ...) returns -1");
    CHECK(kira_hw_format_about(&inv, small_buf, sizeof(small_buf)) == -1,
          "format_about with undersized buffer returns -1");
}

int main(void) {
    test_live_host_inventory();
    test_synthetic_cpu_dmi_usb();
    test_dmi_and_usb_graceful_fallbacks();
    test_error_handling();

    printf("test_hw summary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
