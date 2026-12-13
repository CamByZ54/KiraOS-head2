#ifndef KIRA_CAM_H
#define KIRA_CAM_H

/*
 * KiraOS v1.2.0 — Linux V4L2 Camera Scanner & YUYV-to-ARGB32 Converter
 *
 * Pure C11, 100% self-contained (zero external library dependencies).
 * Provides:
 *   - Linux sysfs V4L2 device enumeration (<sysfs_root>/class/video4linux/video*)
 *     with numeric sorting, metadata-node detection, driver/bus/USB ID probing,
 *     and graceful VM/headless fallback
 *   - Fast integer ITU-R BT.601 YUYV (4:2:2) to ARGB32 (0xAARRGGBB) conversion
 *   - Hardware/software privacy-shutter blanking override (zero camera leakage)
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_CAM_VERSION            "1.2.0"
#define KIRA_CAM_DEFAULT_SYSFS_ROOT "/sys"
#define KIRA_CAM_V4L2_SUBDIR        "class/video4linux"

#define KIRA_CAM_MAX_DEVICES        32U
#define KIRA_CAM_NODE_LEN           32U
#define KIRA_CAM_NAME_LEN           128U
#define KIRA_CAM_PATH_LEN           256U
#define KIRA_CAM_DRIVER_LEN         64U
#define KIRA_CAM_BUS_LEN            32U

#define KIRA_CAM_MAX_DIM            16384U
#define KIRA_CAM_PRIVACY_BLANK_ARGB 0xFF000000U

typedef enum {
    KIRA_CAM_STATE_UNAVAILABLE = 0,
    KIRA_CAM_STATE_READY,
    KIRA_CAM_STATE_PRIVACY_BLANKED
} kira_cam_state_t;

typedef struct {
    int32_t  video_index;                  /* Numeric index (e.g. 0 for video0) */
    int32_t  stream_index;                 /* Value from sysfs "index", or -1 if absent */
    uint32_t dev_major;                    /* Character device major (typically 81) */
    uint32_t dev_minor;                    /* Character device minor */
    bool     has_dev_numbers;              /* True if MAJOR:MINOR was parsed from "dev" */
    bool     is_metadata_node;             /* True if stream_index > 0 (e.g. UVC metadata) */
    bool     has_usb_ids;                  /* True if USB vendor_id/product_id were found */
    uint16_t vendor_id;                    /* USB/PCI vendor ID if available */
    uint16_t product_id;                   /* USB/PCI product ID if available */
    char     node_name[KIRA_CAM_NODE_LEN]; /* Sysfs node name (e.g. "video0") */
    char     dev_path[KIRA_CAM_PATH_LEN];  /* Device path (e.g. "/dev/video0") */
    char     name[KIRA_CAM_NAME_LEN];      /* Friendly camera name or node_name fallback */
    char     driver[KIRA_CAM_DRIVER_LEN];  /* Kernel driver (e.g. "uvcvideo") if available */
    char     bus[KIRA_CAM_BUS_LEN];        /* Bus type ("USB", "PCI", "PLATFORM", "UNKNOWN") */
} kira_cam_device_t;

typedef struct {
    char              sysfs_root[KIRA_CAM_PATH_LEN];
    bool              sysfs_present;       /* True if <sysfs_root>/class/video4linux exists */
    bool              fallback_mode;       /* True when no V4L2 video* devices exist */
    bool              privacy_shutter;     /* Global privacy-shutter blanking override */
    kira_cam_state_t  state;
    kira_cam_device_t devices[KIRA_CAM_MAX_DEVICES];
    size_t            count;               /* Total enumerated video* nodes */
    size_t            capture_count;       /* Nodes where !is_metadata_node */
    int               primary_index;       /* Index into devices[], or -1 if none */
} kira_cam_snapshot_t;

/* Scans live Linux V4L2 camera devices under "/sys/class/video4linux/video*".
 * Returns 0 on success (including graceful VM fallback), -1 on invalid arguments. */
int kira_cam_scan(kira_cam_snapshot_t *out);

/* Scans V4L2 camera devices under "<sysfs_root>/class/video4linux/video*".
 * If sysfs_root is NULL or empty, defaults to "/sys".
 * Devices are sorted ascending by numeric video_index.
 * Returns 0 on success (including graceful VM fallback), -1 on invalid arguments. */
int kira_cam_scan_from(const char *sysfs_root, kira_cam_snapshot_t *out);

/* Enables or disables the privacy-shutter blanking override on a snapshot and
 * updates snap->state accordingly. */
void kira_cam_set_privacy_shutter(kira_cam_snapshot_t *snap, bool enabled);

/* Returns the primary capture camera in a snapshot, or NULL if none exist. */
const kira_cam_device_t *kira_cam_primary(const kira_cam_snapshot_t *snap);

/* Returns a human-readable label for a kira_cam_state_t value. */
const char *kira_cam_state_name(kira_cam_state_t state);

/* Formats a single-line camera status summary for the KiraOS Control Center.
 * Returns the number of characters written (excluding NUL), or -1 on error. */
int kira_cam_format_status(const kira_cam_snapshot_t *snap,
                           char *buf,
                           size_t buf_cap);

/* Converts a tightly packed YUYV (4:2:2, 2 bytes/pixel) frame to ARGB32 (0xAARRGGBB)
 * using fast integer ITU-R BT.601 coefficients.
 *
 * When privacy_shutter is true, src_yuyv is ignored (may be NULL) and the entire
 * destination frame is blanked to KIRA_CAM_PRIVACY_BLANK_ARGB (0xFF000000).
 *
 * width must be > 0, even, and <= KIRA_CAM_MAX_DIM; height must be > 0 and <= KIRA_CAM_MAX_DIM.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_cam_yuyv_to_argb32(const uint8_t *src_yuyv,
                            uint32_t *dst_argb,
                            uint32_t width,
                            uint32_t height,
                            bool privacy_shutter);

/* Strided variant of kira_cam_yuyv_to_argb32 with configurable privacy-shutter
 * blanking color (blank_argb).
 *
 * src_stride_bytes must be >= (size_t)width * 2 when !privacy_shutter.
 * dst_stride_pixels must be >= (size_t)width.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_cam_yuyv_to_argb32_strided(const uint8_t *src_yuyv,
                                    size_t src_stride_bytes,
                                    uint32_t *dst_argb,
                                    size_t dst_stride_pixels,
                                    uint32_t width,
                                    uint32_t height,
                                    bool privacy_shutter,
                                    uint32_t blank_argb);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_CAM_H */
