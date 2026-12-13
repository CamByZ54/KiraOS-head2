#ifndef KIRA_DISK_H
#define KIRA_DISK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_DISK_OK             0
#define KIRA_DISK_ERR_INVALID   -1
#define KIRA_DISK_ERR_IO        -2
#define KIRA_DISK_ERR_OVERFLOW  -3
#define KIRA_DISK_ERR_NOT_FOUND -4

#define KIRA_DISK_NAME_MAX           64
#define KIRA_DISK_MODEL_MAX          128
#define KIRA_DISK_PATH_MAX           512
#define KIRA_DISK_MAX_DEVICES        64
#define KIRA_DISK_MAX_PARTITIONS     32
#define KIRA_DISK_SUMMARY_MAX_LEN    8192

#define KIRA_DISK_SECTOR_BYTES       512ULL
#define KIRA_DISK_PROC_BLOCK_BYTES   1024ULL
#define KIRA_DISK_BYTES_PER_MB       (1024ULL * 1024ULL)

#define KIRA_DISK_DEFAULT_PROC_PARTITIONS "/proc/partitions"
#define KIRA_DISK_DEFAULT_SYS_BLOCK       "/sys/block"

typedef enum {
    KIRA_DISK_TYPE_UNKNOWN = 0,
    KIRA_DISK_TYPE_NVME    = 1,
    KIRA_DISK_TYPE_SATA    = 2,
    KIRA_DISK_TYPE_VIRTIO  = 3,
    KIRA_DISK_TYPE_LOOP    = 4,
    KIRA_DISK_TYPE_MMC     = 5,
    KIRA_DISK_TYPE_COUNT   = 6
} kira_disk_type_t;

typedef struct {
    uint64_t sectors;
    uint64_t size_bytes;
    double   size_mb;
    bool     removable;
    bool     has_size;
    bool     has_removable;
    bool     has_model;
    char     model[KIRA_DISK_MODEL_MAX];
} kira_disk_sysfs_t;

typedef struct {
    char     name[KIRA_DISK_NAME_MAX];
    char     parent[KIRA_DISK_NAME_MAX];
    uint32_t major;
    uint32_t minor;
    uint64_t proc_blocks;
    uint64_t sectors;
    uint64_t size_bytes;
    double   size_mb;
} kira_disk_partition_t;

typedef struct {
    char                  name[KIRA_DISK_NAME_MAX];
    char                  model[KIRA_DISK_MODEL_MAX];
    kira_disk_type_t      type;
    uint32_t              major;
    uint32_t              minor;
    uint64_t              proc_blocks;
    uint64_t              sectors;
    uint64_t              size_bytes;
    double                size_mb;
    bool                  removable;
    bool                  sysfs_available;
    bool                  present_in_proc;
    kira_disk_partition_t partitions[KIRA_DISK_MAX_PARTITIONS];
    size_t                partition_count;
} kira_disk_device_t;

typedef struct {
    kira_disk_device_t devices[KIRA_DISK_MAX_DEVICES];
    size_t             device_count;
    size_t             total_partitions;
    uint64_t           total_bytes;
    double             total_mb;
    uint64_t           physical_bytes;
    double             physical_mb;
    size_t             count_by_type[KIRA_DISK_TYPE_COUNT];
    bool               proc_available;
} kira_disk_inventory_t;

/* Classifies a Linux block device or partition name (e.g., nvme0n1, sda1, vda, loop0, mmcblk0p1). */
kira_disk_type_t kira_disk_classify(const char *dev_name);

/* Returns a human-readable type label ("NVMe", "SATA", "VirtIO", "Loop", "MMC", "Unknown"). */
const char *kira_disk_type_name(kira_disk_type_t type);

/* Determines whether dev_name refers to a partition/subdevice of a whole block disk.
 * If true and parent_out is non-NULL, writes the parent disk name to parent_out. */
bool kira_disk_is_partition(const char *dev_name,
                            char *parent_out,
                            size_t parent_cap);

/* Converts a byte count to megabytes (1024 * 1024 bytes = 1.0 MB). */
double kira_disk_bytes_to_mb(uint64_t bytes);

/* Reads /sys/block/<dev>/{size,removable,device/model} from sys_block_dir.
 * Returns KIRA_DISK_OK if at least one attribute was read, KIRA_DISK_ERR_NOT_FOUND
 * if no sysfs attributes exist for dev_name, or KIRA_DISK_ERR_INVALID on bad args. */
int kira_disk_read_sysfs(const char *sys_block_dir,
                         const char *dev_name,
                         kira_disk_sysfs_t *out);

/* Scans live host /proc/partitions and /sys/block into out. */
int kira_disk_scan(kira_disk_inventory_t *out);

/* Scans custom proc_partitions_path and sys_block_dir into out.
 * If proc_partitions_path is NULL, defaults to "/proc/partitions".
 * If sys_block_dir is NULL, defaults to "/sys/block". */
int kira_disk_scan_from(const char *proc_partitions_path,
                        const char *sys_block_dir,
                        kira_disk_inventory_t *out);

/* Convenience scanner that resolves <root_dir>/proc/partitions and <root_dir>/sys/block.
 * If root_dir is NULL or "/", scans the default host paths. */
int kira_disk_scan_root(const char *root_dir, kira_disk_inventory_t *out);

/* Looks up a whole disk device by name in an inventory (returns NULL if not found). */
const kira_disk_device_t *kira_disk_find_device(const kira_disk_inventory_t *inv,
                                                const char *dev_name);

/* Looks up a partition by name across all devices in an inventory (returns NULL if not found). */
const kira_disk_partition_t *kira_disk_find_partition(const kira_disk_inventory_t *inv,
                                                      const char *part_name);

/* Formats a byte count into a human-readable size string (e.g., "476.9 GB").
 * Returns characters written (excluding NUL), or negative KIRA_DISK_ERR_* on error. */
int kira_disk_format_size(uint64_t bytes, char *buf, size_t buf_cap);

/* Formats a complete human-readable disk and partition inventory summary into buf.
 * Returns characters written (excluding NUL), or negative KIRA_DISK_ERR_* on error. */
int kira_disk_format_summary(const kira_disk_inventory_t *inv,
                             char *buf,
                             size_t buf_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DISK_H */
