#ifndef KIRA_EDID_H
#define KIRA_EDID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.7.0 VESA EDID 1.4 Monitor Parser & DRM Output Scanner
 * Pure C11, zero external libraries.
 *
 * Parses standard 128-byte VESA EDID 1.4 base blocks (plus optional 128-byte
 * DisplayID 1.3 and CTA-861 extension blocks for high-bandwidth modes such as
 * 3840x2160@120Hz), validates header and modulo-256 checksums, decodes PNP
 * manufacturer IDs, product codes, physical dimensions, preferred Detailed
 * Timing Descriptors, and DPI, and scans /sys/class/drm/<connector>/edid.
 */

#define KIRA_EDID_BLOCK_SIZE      128U
#define KIRA_EDID_MAX_EXTENSIONS  8U
#define KIRA_EDID_MAX_RAW_SIZE    (KIRA_EDID_BLOCK_SIZE * (1U + KIRA_EDID_MAX_EXTENSIONS))
#define KIRA_EDID_NAME_MAX        64U
#define KIRA_EDID_CONNECTOR_MAX   64U
#define KIRA_EDID_MAX_TIMINGS     16U
#define KIRA_EDID_SYSFS_DRM_DIR   "/sys/class/drm"

/* Status / error codes */
#define KIRA_EDID_OK              0
#define KIRA_EDID_ERR_ARGS       -1
#define KIRA_EDID_ERR_SIZE       -2
#define KIRA_EDID_ERR_HEADER     -3
#define KIRA_EDID_ERR_CHECKSUM   -4
#define KIRA_EDID_ERR_VERSION    -5
#define KIRA_EDID_ERR_IO         -6
#define KIRA_EDID_ERR_NO_TIMING  -7

typedef struct {
    uint32_t width;           /* Horizontal active pixels */
    uint32_t height;          /* Vertical active lines */
    uint32_t h_blank;         /* Horizontal blanking pixels */
    uint32_t v_blank;         /* Vertical blanking lines */
    uint32_t pixel_clock_khz; /* Pixel clock in kHz */
    double   refresh_hz;      /* Calculated vertical refresh rate in Hz */
    uint32_t h_size_mm;       /* Active image width in mm (0 if unavailable) */
    uint32_t v_size_mm;       /* Active image height in mm (0 if unavailable) */
    bool     interlaced;
    bool     preferred;
} kira_edid_timing_t;

typedef struct {
    char               manufacturer_id[4];             /* 3-letter PNP ID + NUL */
    uint16_t           product_code;                   /* Little-endian product ID */
    uint32_t           serial_number;                  /* 32-bit numeric serial */
    uint8_t            mfg_week;                       /* Manufacture week (0..54, 0xFF=model year) */
    uint16_t           mfg_year;                       /* Manufacture year (1990 + raw[17]) */
    uint8_t            version;                        /* EDID major version (e.g. 1) */
    uint8_t            revision;                       /* EDID minor revision (e.g. 4) */
    bool               digital_input;                  /* True for digital video input */
    uint8_t            width_cm;                       /* Physical screen width in cm */
    uint8_t            height_cm;                      /* Physical screen height in cm */
    double             gamma;                          /* Display gamma (0.0 if unspecified) */
    uint8_t            extension_count;                /* Number of 128-byte extension blocks */
    char               monitor_name[KIRA_EDID_NAME_MAX];  /* From 0xFC descriptor */
    char               serial_string[KIRA_EDID_NAME_MAX]; /* From 0xFF descriptor */
    bool               has_preferred;
    kira_edid_timing_t preferred;                      /* Preferred detailed timing */
    kira_edid_timing_t timings[KIRA_EDID_MAX_TIMINGS]; /* All parsed timings */
    size_t             timing_count;
    double             dpi_x;                          /* Horizontal DPI (0.0 if width_cm == 0) */
    double             dpi_y;                          /* Vertical DPI (0.0 if height_cm == 0) */
    double             dpi;                            /* Mean effective DPI */
} kira_edid_info_t;

typedef struct {
    char             connector[KIRA_EDID_CONNECTOR_MAX]; /* e.g. "card0-DP-1" */
    char             status[32];                         /* e.g. "connected", "disconnected" */
    bool             connected;
    bool             has_edid;
    kira_edid_info_t edid;
} kira_edid_output_t;

/* Validation & low-level helpers */
bool    kira_edid_verify_header(const uint8_t *raw, size_t len);
bool    kira_edid_verify_checksum(const uint8_t *block128);
uint8_t kira_edid_compute_checksum(const uint8_t *block128);
int     kira_edid_decode_pnp_id(uint16_t raw_be, char out_pnp[4]);
double  kira_edid_calc_dpi(uint32_t pixels, uint8_t size_cm);

/* Parsing */
int kira_edid_parse(const uint8_t *raw, size_t len, kira_edid_info_t *out);
int kira_edid_parse_file(const char *path, kira_edid_info_t *out);

/* DRM sysfs scanning (/sys/class/drm/<connector>/edid) */
int kira_edid_scan_drm_dir(const char *drm_dir,
                           kira_edid_output_t *out_list,
                           size_t max_outputs,
                           size_t *out_count);
int kira_edid_scan_drm(kira_edid_output_t *out_list,
                       size_t max_outputs,
                       size_t *out_count);

/* Diagnostics */
const char *kira_edid_strerror(int err);

#endif /* KIRA_EDID_H */
