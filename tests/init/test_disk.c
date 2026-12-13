#define _POSIX_C_SOURCE 200809L

#include "kira_disk.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U64(a, b) do { \
    unsigned long long _va = (unsigned long long)(a); \
    unsigned long long _vb = (unsigned long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    const char *_sa = (a); \
    const char *_sb = (b); \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_NEAR(a, b, eps) do { \
    double _da = (double)(a); \
    double _db = (double)(b); \
    double _diff = (_da > _db) ? (_da - _db) : (_db - _da); \
    if (_diff > (eps)) { \
        fprintf(stderr, "FAIL %s:%d: %.6f !~ %.6f (eps=%.6f)\n", \
                __FILE__, __LINE__, _da, _db, (double)(eps)); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

static bool mkdir_p(const char *path) {
    char tmp[512];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                return false;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        return false;
    }
    return true;
}

static bool write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return false;
    }
    fputs(content, fp);
    fclose(fp);
    return true;
}

static void create_sysfs_device(const char *root,
                                const char *dev,
                                const char *size_str,
                                const char *rem_str,
                                const char *model_str) {
    char dir[512];
    char path[512];

    snprintf(dir, sizeof(dir), "%s/sys/block/%s/device", root, dev);
    mkdir_p(dir);

    if (size_str != NULL) {
        snprintf(path, sizeof(path), "%s/sys/block/%s/size", root, dev);
        write_text_file(path, size_str);
    }
    if (rem_str != NULL) {
        snprintf(path, sizeof(path), "%s/sys/block/%s/removable", root, dev);
        write_text_file(path, rem_str);
    }
    if (model_str != NULL) {
        snprintf(path, sizeof(path), "%s/sys/block/%s/device/model", root, dev);
        write_text_file(path, model_str);
    }
}

static void create_sysfs_part_size(const char *root,
                                   const char *parent,
                                   const char *part,
                                   const char *size_str) {
    char dir[512];
    char path[512];
    snprintf(dir, sizeof(dir), "%s/sys/block/%s/%s", root, parent, part);
    mkdir_p(dir);
    snprintf(path, sizeof(path), "%s/sys/block/%s/%s/size", root, parent, part);
    write_text_file(path, size_str);
}

static void test_classification_and_type_names(void) {
    ASSERT_EQ_INT(kira_disk_classify("nvme0n1"), KIRA_DISK_TYPE_NVME);
    ASSERT_EQ_INT(kira_disk_classify("nvme0n1p1"), KIRA_DISK_TYPE_NVME);
    ASSERT_EQ_INT(kira_disk_classify("nvme12n3p4"), KIRA_DISK_TYPE_NVME);

    ASSERT_EQ_INT(kira_disk_classify("sda"), KIRA_DISK_TYPE_SATA);
    ASSERT_EQ_INT(kira_disk_classify("sda1"), KIRA_DISK_TYPE_SATA);
    ASSERT_EQ_INT(kira_disk_classify("sdaa12"), KIRA_DISK_TYPE_SATA);

    ASSERT_EQ_INT(kira_disk_classify("vda"), KIRA_DISK_TYPE_VIRTIO);
    ASSERT_EQ_INT(kira_disk_classify("vdb2"), KIRA_DISK_TYPE_VIRTIO);

    ASSERT_EQ_INT(kira_disk_classify("loop0"), KIRA_DISK_TYPE_LOOP);
    ASSERT_EQ_INT(kira_disk_classify("loop7p1"), KIRA_DISK_TYPE_LOOP);

    ASSERT_EQ_INT(kira_disk_classify("mmcblk0"), KIRA_DISK_TYPE_MMC);
    ASSERT_EQ_INT(kira_disk_classify("mmcblk0p1"), KIRA_DISK_TYPE_MMC);
    ASSERT_EQ_INT(kira_disk_classify("mmcblk1boot0"), KIRA_DISK_TYPE_MMC);

    ASSERT_EQ_INT(kira_disk_classify("dm-0"), KIRA_DISK_TYPE_UNKNOWN);
    ASSERT_EQ_INT(kira_disk_classify("zram0"), KIRA_DISK_TYPE_UNKNOWN);
    ASSERT_EQ_INT(kira_disk_classify("../etc/passwd"), KIRA_DISK_TYPE_UNKNOWN);
    ASSERT_EQ_INT(kira_disk_classify(""), KIRA_DISK_TYPE_UNKNOWN);
    ASSERT_EQ_INT(kira_disk_classify(NULL), KIRA_DISK_TYPE_UNKNOWN);

    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_NVME), "NVMe");
    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_SATA), "SATA");
    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_VIRTIO), "VirtIO");
    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_LOOP), "Loop");
    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_MMC), "MMC");
    ASSERT_STR_EQ(kira_disk_type_name(KIRA_DISK_TYPE_UNKNOWN), "Unknown");
}

static void test_partition_detection(void) {
    char parent[KIRA_DISK_NAME_MAX];

    ASSERT_TRUE(!kira_disk_is_partition("nvme0n1", parent, sizeof(parent)));
    ASSERT_TRUE(kira_disk_is_partition("nvme0n1p1", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "nvme0n1");
    ASSERT_TRUE(kira_disk_is_partition("nvme2n10p15", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "nvme2n10");

    ASSERT_TRUE(!kira_disk_is_partition("sda", parent, sizeof(parent)));
    ASSERT_TRUE(kira_disk_is_partition("sda1", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "sda");
    ASSERT_TRUE(kira_disk_is_partition("sdab3", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "sdab");

    ASSERT_TRUE(!kira_disk_is_partition("vda", parent, sizeof(parent)));
    ASSERT_TRUE(kira_disk_is_partition("vda2", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "vda");

    ASSERT_TRUE(!kira_disk_is_partition("loop0", parent, sizeof(parent)));
    ASSERT_TRUE(kira_disk_is_partition("loop0p1", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "loop0");

    ASSERT_TRUE(!kira_disk_is_partition("mmcblk0", parent, sizeof(parent)));
    ASSERT_TRUE(kira_disk_is_partition("mmcblk0p2", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "mmcblk0");
    ASSERT_TRUE(kira_disk_is_partition("mmcblk0boot0", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "mmcblk0");
    ASSERT_TRUE(kira_disk_is_partition("mmcblk0rpmb", parent, sizeof(parent)));
    ASSERT_STR_EQ(parent, "mmcblk0");

    ASSERT_TRUE(!kira_disk_is_partition("dm-0", parent, sizeof(parent)));
    ASSERT_TRUE(!kira_disk_is_partition("..//sda1", parent, sizeof(parent)));
}

static void test_size_math_and_formatting(void) {
    ASSERT_NEAR(kira_disk_bytes_to_mb(0ULL), 0.0, 1e-9);
    ASSERT_NEAR(kira_disk_bytes_to_mb(1048576ULL), 1.0, 1e-9);
    ASSERT_NEAR(kira_disk_bytes_to_mb(512ULL * 1048576ULL), 512.0, 1e-9);

    char buf[64];
    ASSERT_TRUE(kira_disk_format_size(512ULL, buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ(buf, "512 B");

    ASSERT_TRUE(kira_disk_format_size(2048ULL, buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ(buf, "2.0 KB");

    ASSERT_TRUE(kira_disk_format_size(256ULL * 1024ULL * 1024ULL, buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ(buf, "256.0 MB");

    ASSERT_TRUE(kira_disk_format_size(1024ULL * 1024ULL * 1024ULL * 512ULL, buf, sizeof(buf)) > 0);
    ASSERT_STR_EQ(buf, "512.0 GB");

    ASSERT_EQ_INT(kira_disk_format_size(1024ULL, NULL, 32), KIRA_DISK_ERR_INVALID);
    ASSERT_EQ_INT(kira_disk_format_size(1024ULL, buf, 0), KIRA_DISK_ERR_INVALID);
    ASSERT_EQ_INT(kira_disk_format_size(1024ULL, buf, 3), KIRA_DISK_ERR_OVERFLOW);
}

static void test_full_mock_root_scan_and_summary(void) {
    char root[256];
    snprintf(root, sizeof(root), "/tmp/kira_disk_test_%ld", (long)getpid());

    char proc_dir[320];
    snprintf(proc_dir, sizeof(proc_dir), "%s/proc", root);
    ASSERT_TRUE(mkdir_p(proc_dir));

    /* Build deterministic /proc/partitions fixture covering NVMe, SATA, VirtIO, MMC, Loop, Unknown */
    char proc_file[384];
    snprintf(proc_file, sizeof(proc_file), "%s/proc/partitions", root);
    const char *proc_content =
        "major minor  #blocks  name\n"
        "\n"
        " 259        0  500107608 nvme0n1\n"
        " 259        1     524288 nvme0n1p1\n"
        " 259        2  499582272 nvme0n1p2\n"
        "   8        0   31250000 sda\n"
        "   8        1   31248976 sda1\n"
        " 253        0   20971520 vda\n"
        " 253        1   20970496 vda1\n"
        " 179        0   15558144 mmcblk0\n"
        " 179        1     131072 mmcblk0p1\n"
        "   7        0     131072 loop0\n"
        "   7        1      65536 loop0p1\n"
        " 252        0    1048576 dm-0\n";
    ASSERT_TRUE(write_text_file(proc_file, proc_content));

    /* Populate /sys/block/<dev>/{size,removable,device/model} */
    /* nvme0n1: odd sector count to verify sysfs 512B sector precision overrides /proc 1KiB rounding */
    create_sysfs_device(root, "nvme0n1", "1000215217\n", "0\n", "  Samsung SSD 990 PRO 512GB   \n");
    create_sysfs_part_size(root, "nvme0n1", "nvme0n1p1", "1048576\n");
    create_sysfs_device(root, "sda", "62500000\n", "1\n", "SanDisk Extreme USB   \n");
    create_sysfs_device(root, "vda", "41943040\n", "0\n", "VirtIO Block Disk\n");
    create_sysfs_device(root, "mmcblk0", "31116288\n", "1\n", "KIRA_EMMC_16G\n");
    create_sysfs_device(root, "loop0", "262144\n", "0\n", NULL);

    kira_disk_inventory_t inv;
    ASSERT_EQ_INT(kira_disk_scan_root(root, &inv), KIRA_DISK_OK);
    ASSERT_TRUE(inv.proc_available);
    ASSERT_EQ_INT(inv.device_count, 6);
    ASSERT_EQ_INT(inv.total_partitions, 6);

    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_NVME], 1);
    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_SATA], 1);
    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_VIRTIO], 1);
    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_MMC], 1);
    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_LOOP], 1);
    ASSERT_EQ_INT(inv.count_by_type[KIRA_DISK_TYPE_UNKNOWN], 1);

    /* Verify NVMe device */
    const kira_disk_device_t *nvme = kira_disk_find_device(&inv, "nvme0n1");
    ASSERT_TRUE(nvme != NULL);
    ASSERT_EQ_INT(nvme->type, KIRA_DISK_TYPE_NVME);
    ASSERT_EQ_INT(nvme->major, 259);
    ASSERT_EQ_INT(nvme->minor, 0);
    ASSERT_TRUE(nvme->sysfs_available);
    ASSERT_TRUE(!nvme->removable);
    ASSERT_STR_EQ(nvme->model, "Samsung SSD 990 PRO 512GB");
    ASSERT_EQ_U64(nvme->sectors, 1000215217ULL);
    ASSERT_EQ_U64(nvme->size_bytes, 1000215217ULL * 512ULL);
    ASSERT_NEAR(nvme->size_mb, (double)(1000215217ULL * 512ULL) / (1024.0 * 1024.0), 1e-6);
    ASSERT_EQ_INT(nvme->partition_count, 2);

    const kira_disk_partition_t *p1 = kira_disk_find_partition(&inv, "nvme0n1p1");
    ASSERT_TRUE(p1 != NULL);
    ASSERT_STR_EQ(p1->parent, "nvme0n1");
    ASSERT_EQ_U64(p1->sectors, 1048576ULL);
    ASSERT_EQ_U64(p1->size_bytes, 512ULL * 1024ULL * 1024ULL);
    ASSERT_NEAR(p1->size_mb, 512.0, 1e-6);

    /* Verify SATA removable USB */
    const kira_disk_device_t *sda = kira_disk_find_device(&inv, "sda");
    ASSERT_TRUE(sda != NULL);
    ASSERT_EQ_INT(sda->type, KIRA_DISK_TYPE_SATA);
    ASSERT_TRUE(sda->removable);
    ASSERT_STR_EQ(sda->model, "SanDisk Extreme USB");
    ASSERT_EQ_U64(sda->size_bytes, 62500000ULL * 512ULL);
    ASSERT_EQ_INT(sda->partition_count, 1);

    /* Verify VirtIO */
    const kira_disk_device_t *vda = kira_disk_find_device(&inv, "vda");
    ASSERT_TRUE(vda != NULL);
    ASSERT_EQ_INT(vda->type, KIRA_DISK_TYPE_VIRTIO);
    ASSERT_STR_EQ(vda->model, "VirtIO Block Disk");
    ASSERT_EQ_U64(vda->size_bytes, 20ULL * 1024ULL * 1024ULL * 1024ULL);
    ASSERT_NEAR(vda->size_mb, 20480.0, 1e-6);

    /* Verify MMC */
    const kira_disk_device_t *mmc = kira_disk_find_device(&inv, "mmcblk0");
    ASSERT_TRUE(mmc != NULL);
    ASSERT_EQ_INT(mmc->type, KIRA_DISK_TYPE_MMC);
    ASSERT_TRUE(mmc->removable);
    ASSERT_STR_EQ(mmc->model, "KIRA_EMMC_16G");
    ASSERT_EQ_INT(mmc->partition_count, 1);

    /* Verify Loop */
    const kira_disk_device_t *loop0 = kira_disk_find_device(&inv, "loop0");
    ASSERT_TRUE(loop0 != NULL);
    ASSERT_EQ_INT(loop0->type, KIRA_DISK_TYPE_LOOP);
    ASSERT_EQ_U64(loop0->size_bytes, 128ULL * 1024ULL * 1024ULL);
    ASSERT_NEAR(loop0->size_mb, 128.0, 1e-6);
    ASSERT_EQ_INT(loop0->partition_count, 1);

    /* Verify Unknown fallback to /proc/partitions blocks when sysfs is missing */
    const kira_disk_device_t *dm0 = kira_disk_find_device(&inv, "dm-0");
    ASSERT_TRUE(dm0 != NULL);
    ASSERT_EQ_INT(dm0->type, KIRA_DISK_TYPE_UNKNOWN);
    ASSERT_TRUE(!dm0->sysfs_available);
    ASSERT_EQ_U64(dm0->size_bytes, 1024ULL * 1024ULL * 1024ULL);
    ASSERT_NEAR(dm0->size_mb, 1024.0, 1e-6);

    /* Verify total vs physical bytes (physical excludes Loop) */
    ASSERT_EQ_U64(inv.total_bytes - inv.physical_bytes, loop0->size_bytes);

    /* Format summary and check key contents */
    char summary[KIRA_DISK_SUMMARY_MAX_LEN];
    int written = kira_disk_format_summary(&inv, summary, sizeof(summary));
    ASSERT_TRUE(written > 0);
    ASSERT_TRUE(strstr(summary, "KiraOS Block Disk Inventory") != NULL);
    ASSERT_TRUE(strstr(summary, "Devices: 6 | Partitions: 6") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/nvme0n1 [NVMe]") != NULL);
    ASSERT_TRUE(strstr(summary, "Samsung SSD 990 PRO 512GB") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/nvme0n1p1") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/sda [SATA]") != NULL);
    ASSERT_TRUE(strstr(summary, "removable") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/vda [VirtIO]") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/mmcblk0 [MMC]") != NULL);
    ASSERT_TRUE(strstr(summary, "/dev/loop0 [Loop]") != NULL);

    /* Test summary overflow handling */
    char tiny[32];
    ASSERT_EQ_INT(kira_disk_format_summary(&inv, tiny, sizeof(tiny)), KIRA_DISK_ERR_OVERFLOW);
}

static void test_out_of_order_and_error_cases(void) {
    char root[256];
    snprintf(root, sizeof(root), "/tmp/kira_disk_ooo_%ld", (long)getpid());
    char proc_dir[320];
    snprintf(proc_dir, sizeof(proc_dir), "%s/proc", root);
    ASSERT_TRUE(mkdir_p(proc_dir));

    /* Partition listed before parent disk + malformed lines */
    char proc_file[384];
    snprintf(proc_file, sizeof(proc_file), "%s/proc/partitions", root);
    const char *proc_content =
        "major minor  #blocks  name\n"
        "   8        1    102400 sdb1\n"
        "bad line ignored\n"
        "   8        0    204800 sdb\n"
        "   8        2    102400 ../bad\n";
    ASSERT_TRUE(write_text_file(proc_file, proc_content));

    kira_disk_inventory_t inv;
    ASSERT_EQ_INT(kira_disk_scan_root(root, &inv), KIRA_DISK_OK);
    ASSERT_EQ_INT(inv.device_count, 1);
    ASSERT_EQ_INT(inv.total_partitions, 1);

    const kira_disk_device_t *sdb = kira_disk_find_device(&inv, "sdb");
    ASSERT_TRUE(sdb != NULL);
    ASSERT_TRUE(sdb->present_in_proc);
    ASSERT_EQ_U64(sdb->size_bytes, 200ULL * 1024ULL * 1024ULL);
    ASSERT_EQ_INT(sdb->partition_count, 1);
    ASSERT_STR_EQ(sdb->partitions[0].name, "sdb1");

    /* Missing proc file */
    ASSERT_EQ_INT(kira_disk_scan_from("/nonexistent/proc/partitions", NULL, &inv),
                  KIRA_DISK_ERR_IO);
    ASSERT_EQ_INT(kira_disk_scan(NULL), KIRA_DISK_ERR_INVALID);
    ASSERT_EQ_INT(kira_disk_scan_root(root, NULL), KIRA_DISK_ERR_INVALID);

    /* Direct sysfs error checks */
    kira_disk_sysfs_t sysfs;
    ASSERT_EQ_INT(kira_disk_read_sysfs("/nonexistent/sys/block", "sda", &sysfs),
                  KIRA_DISK_ERR_NOT_FOUND);
    ASSERT_EQ_INT(kira_disk_read_sysfs("/sys/block", "../etc", &sysfs),
                  KIRA_DISK_ERR_INVALID);
    ASSERT_EQ_INT(kira_disk_read_sysfs("/sys/block", "sda", NULL),
                  KIRA_DISK_ERR_INVALID);

    /* Empty inventory formatting */
    kira_disk_inventory_t empty;
    memset(&empty, 0, sizeof(empty));
    char summary[512];
    ASSERT_TRUE(kira_disk_format_summary(&empty, summary, sizeof(summary)) > 0);
    ASSERT_TRUE(strstr(summary, "(no block devices found)") != NULL);
}

static void test_live_host_smoke(void) {
    kira_disk_inventory_t inv;
    int rc = kira_disk_scan(&inv);
    /* In Linux containers /proc/partitions may exist or be restricted; both are valid */
    if (rc == KIRA_DISK_OK) {
        char summary[KIRA_DISK_SUMMARY_MAX_LEN];
        int written = kira_disk_format_summary(&inv, summary, sizeof(summary));
        ASSERT_TRUE(written > 0);
        ASSERT_TRUE(strstr(summary, "KiraOS Block Disk Inventory") != NULL);
    } else {
        ASSERT_EQ_INT(rc, KIRA_DISK_ERR_IO);
    }
}

int main(void) {
    RUN_TEST(test_classification_and_type_names);
    RUN_TEST(test_partition_detection);
    RUN_TEST(test_size_math_and_formatting);
    RUN_TEST(test_full_mock_root_scan_and_summary);
    RUN_TEST(test_out_of_order_and_error_cases);
    RUN_TEST(test_live_host_smoke);

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
