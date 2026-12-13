#ifndef KIRA_WL_H
#define KIRA_WL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v0.8.0 Wayland Wire-Format Protocol Framing & Registry Engine
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Implements:
 *   - Standard Wayland wire message header (obj_id + packed size/opcode)
 *   - 4-byte aligned/padded string & byte-array encoder and decoder
 *   - Bounds-checked single-packet and multi-packet stream parser
 *   - Core object table & global interface registry supporting:
 *       wl_display, wl_callback, wl_registry, wl_compositor,
 *       wl_surface, wl_region, xdg_wm_base, xdg_surface
 */

/* Protocol framing limits */
#define KIRA_WL_HEADER_SIZE          8U
#define KIRA_WL_MAX_MSG_SIZE         65532U /* Max 4-byte aligned uint16_t */
#define KIRA_WL_INTERFACE_MAX        64U
#define KIRA_WL_MAX_GLOBALS          32U
#define KIRA_WL_MAX_OBJECTS          128U
#define KIRA_WL_ERROR_MSG_MAX        128U

/* Reserved / well-known object IDs */
#define KIRA_WL_NULL_ID              0U
#define KIRA_WL_DISPLAY_ID           1U

/* Standard Wayland interface names */
#define KIRA_WL_IFACE_DISPLAY        "wl_display"
#define KIRA_WL_IFACE_CALLBACK       "wl_callback"
#define KIRA_WL_IFACE_REGISTRY       "wl_registry"
#define KIRA_WL_IFACE_COMPOSITOR     "wl_compositor"
#define KIRA_WL_IFACE_SURFACE        "wl_surface"
#define KIRA_WL_IFACE_REGION         "wl_region"
#define KIRA_WL_IFACE_XDG_WM_BASE    "xdg_wm_base"
#define KIRA_WL_IFACE_XDG_SURFACE    "xdg_surface"

/* Default advertised protocol versions */
#define KIRA_WL_VER_DISPLAY          1U
#define KIRA_WL_VER_REGISTRY         1U
#define KIRA_WL_VER_COMPOSITOR       6U
#define KIRA_WL_VER_XDG_WM_BASE      6U

/* wl_display request opcodes */
#define KIRA_WL_DISPLAY_REQ_SYNC          0U
#define KIRA_WL_DISPLAY_REQ_GET_REGISTRY  1U

/* wl_display event opcodes */
#define KIRA_WL_DISPLAY_EVT_ERROR         0U
#define KIRA_WL_DISPLAY_EVT_DELETE_ID     1U

/* wl_display::error codes (Wayland core specification) */
#define KIRA_WL_DISPLAY_ERR_INVALID_OBJECT 0U
#define KIRA_WL_DISPLAY_ERR_INVALID_METHOD 1U
#define KIRA_WL_DISPLAY_ERR_NO_MEMORY      2U
#define KIRA_WL_DISPLAY_ERR_IMPLEMENTATION 3U

/* wl_callback event opcodes */
#define KIRA_WL_CALLBACK_EVT_DONE         0U

/* wl_registry request & event opcodes */
#define KIRA_WL_REGISTRY_REQ_BIND         0U
#define KIRA_WL_REGISTRY_EVT_GLOBAL       0U
#define KIRA_WL_REGISTRY_EVT_GLOBAL_REMOVE 1U

/* wl_compositor request opcodes */
#define KIRA_WL_COMPOSITOR_REQ_CREATE_SURFACE 0U
#define KIRA_WL_COMPOSITOR_REQ_CREATE_REGION  1U

/* wl_surface request opcodes */
#define KIRA_WL_SURFACE_REQ_DESTROY       0U
#define KIRA_WL_SURFACE_REQ_ATTACH        1U
#define KIRA_WL_SURFACE_REQ_DAMAGE        2U
#define KIRA_WL_SURFACE_REQ_COMMIT        6U

/* xdg_wm_base request & event opcodes */
#define KIRA_WL_XDG_WM_BASE_REQ_DESTROY           0U
#define KIRA_WL_XDG_WM_BASE_REQ_CREATE_POSITIONER 1U
#define KIRA_WL_XDG_WM_BASE_REQ_GET_XDG_SURFACE   2U
#define KIRA_WL_XDG_WM_BASE_REQ_PONG              3U
#define KIRA_WL_XDG_WM_BASE_EVT_PING              0U

/* API status / error codes */
#define KIRA_WL_OK                   0
#define KIRA_WL_ERR_ARGS            -1
#define KIRA_WL_ERR_BUFFER_SMALL    -2
#define KIRA_WL_ERR_INCOMPLETE      -3
#define KIRA_WL_ERR_MALFORMED       -4
#define KIRA_WL_ERR_BOUNDS          -5
#define KIRA_WL_ERR_OVERFLOW        -6
#define KIRA_WL_ERR_NO_OBJECT       -7
#define KIRA_WL_ERR_DUPLICATE_ID    -8
#define KIRA_WL_ERR_NO_GLOBAL       -9
#define KIRA_WL_ERR_VERSION        -10
#define KIRA_WL_ERR_METHOD         -11
#define KIRA_WL_ERR_FULL           -12

/*
 * Standard 8-byte Wayland wire message header:
 *   word 0: obj_id      (target object ID, non-zero)
 *   word 1: size_opcode (upper 16 bits = total byte size; lower 16 bits = opcode)
 */
typedef struct {
    uint32_t obj_id;
    uint32_t size_opcode;
} kira_wl_header_t;

/* Wayland 24.8 signed fixed-point scalar */
typedef int32_t kira_wl_fixed_t;

/* Parsed packet view over an existing byte buffer */
typedef struct {
    kira_wl_header_t header;
    uint16_t         size;        /* Total packet size in bytes (including 8-byte header) */
    uint16_t         opcode;      /* Interface-scoped request/event opcode */
    const uint8_t   *raw;         /* Pointer to start of packet (header) */
    const uint8_t   *payload;     /* Pointer to payload bytes (raw + 8) */
    size_t           payload_len; /* size - 8 */
} kira_wl_packet_t;

/* Wire message encoder / writer */
typedef struct {
    uint8_t  *buf;
    size_t    cap;
    size_t    offset;
    uint32_t  obj_id;
    uint16_t  opcode;
    bool      failed;
    int       err;
} kira_wl_writer_t;

/* Bounds-checked wire message decoder / reader */
typedef struct {
    const uint8_t *buf;
    size_t         len;    /* Packet end (validated msg size) */
    size_t         offset; /* Current read cursor (starts at 8) */
    uint32_t       obj_id;
    uint16_t       opcode;
} kira_wl_reader_t;

/* Advertised global interface entry in wl_registry */
typedef struct {
    uint32_t name;                             /* Monotonic global numeric name (1..N) */
    char     interface[KIRA_WL_INTERFACE_MAX]; /* e.g. "wl_compositor", "xdg_wm_base" */
    uint32_t version;                          /* Max supported interface version */
    bool     active;
} kira_wl_global_t;

/* Live bound Wayland protocol object */
typedef struct {
    uint32_t id;                               /* Client-assigned object ID */
    char     interface[KIRA_WL_INTERFACE_MAX]; /* Bound interface name */
    uint32_t version;                          /* Negotiated version */
    uint32_t global_name;                      /* Source global name (0 if non-global) */
    uint32_t parent_id;                        /* Associated parent/surface ID if any */
    bool     active;
} kira_wl_object_t;

/* Wayland protocol registry & dispatch engine state */
typedef struct {
    kira_wl_global_t globals[KIRA_WL_MAX_GLOBALS];
    size_t           global_count;
    uint32_t         next_global_name;

    kira_wl_object_t objects[KIRA_WL_MAX_OBJECTS];
    size_t           object_count;

    uint32_t         serial;
    uint32_t         last_ping_serial;
    uint32_t         last_pong_serial;
    uint32_t         surface_commit_count;
    uint32_t         error_count;
} kira_wl_server_t;

/* Header bit-packing & alignment helpers */
static inline uint32_t kira_wl_pack_size_opcode(uint16_t size, uint16_t opcode) {
    return (((uint32_t)size) << 16) | ((uint32_t)opcode);
}

static inline uint16_t kira_wl_header_size(uint32_t size_opcode) {
    return (uint16_t)(size_opcode >> 16);
}

static inline uint16_t kira_wl_header_opcode(uint32_t size_opcode) {
    return (uint16_t)(size_opcode & 0xFFFFU);
}

static inline size_t kira_wl_align4(size_t n) {
    return (n + 3U) & ~(size_t)3U;
}

/* Fixed-point (24.8) helpers */
static inline kira_wl_fixed_t kira_wl_fixed_from_int(int32_t v) {
    return (kira_wl_fixed_t)(v * 256);
}

static inline int32_t kira_wl_fixed_to_int(kira_wl_fixed_t f) {
    return (int32_t)(f / 256);
}

static inline kira_wl_fixed_t kira_wl_fixed_from_double(double d) {
    return (kira_wl_fixed_t)(d * 256.0);
}

static inline double kira_wl_fixed_to_double(kira_wl_fixed_t f) {
    return ((double)f) / 256.0;
}

/* Wire header & packet framing */
int kira_wl_parse_header(const uint8_t *buf,
                         size_t len,
                         kira_wl_header_t *out_hdr,
                         uint16_t *out_size,
                         uint16_t *out_opcode);

int kira_wl_next_packet(const uint8_t *stream,
                        size_t stream_len,
                        size_t *offset,
                        kira_wl_packet_t *out_pkt);

/* Wire message writer */
int kira_wl_writer_init(kira_wl_writer_t *w,
                        uint8_t *buf,
                        size_t cap,
                        uint32_t obj_id,
                        uint16_t opcode);
int kira_wl_write_u32(kira_wl_writer_t *w, uint32_t v);
int kira_wl_write_i32(kira_wl_writer_t *w, int32_t v);
int kira_wl_write_fixed(kira_wl_writer_t *w, kira_wl_fixed_t f);
int kira_wl_write_string(kira_wl_writer_t *w, const char *str);
int kira_wl_write_array(kira_wl_writer_t *w, const void *data, size_t len);
int kira_wl_writer_finish(kira_wl_writer_t *w, size_t *out_len);

/* Bounds-checked wire message reader */
int    kira_wl_reader_init(kira_wl_reader_t *r, const uint8_t *packet, size_t packet_len);
size_t kira_wl_reader_remaining(const kira_wl_reader_t *r);
int    kira_wl_read_u32(kira_wl_reader_t *r, uint32_t *out);
int    kira_wl_read_i32(kira_wl_reader_t *r, int32_t *out);
int    kira_wl_read_fixed(kira_wl_reader_t *r, kira_wl_fixed_t *out);
int    kira_wl_read_string(kira_wl_reader_t *r,
                           char *out_buf,
                           size_t out_cap,
                           bool *out_is_null,
                           size_t *out_str_len);
int    kira_wl_read_array(kira_wl_reader_t *r,
                          uint8_t *out_buf,
                          size_t out_cap,
                          size_t *out_len);

/* Global registry & object management */
int kira_wl_server_init(kira_wl_server_t *srv);
int kira_wl_server_add_global(kira_wl_server_t *srv,
                              const char *interface,
                              uint32_t version,
                              uint32_t *out_name);
int kira_wl_server_remove_global(kira_wl_server_t *srv, uint32_t name);

const kira_wl_global_t *kira_wl_server_find_global(const kira_wl_server_t *srv,
                                                   const char *interface);
const kira_wl_global_t *kira_wl_server_find_global_by_name(const kira_wl_server_t *srv,
                                                           uint32_t name);
const kira_wl_object_t *kira_wl_server_find_object(const kira_wl_server_t *srv,
                                                   uint32_t obj_id);

/* Server protocol dispatch (single packet & multi-packet stream) */
int kira_wl_server_dispatch(kira_wl_server_t *srv,
                            const uint8_t *in_pkt,
                            size_t in_len,
                            uint8_t *out_buf,
                            size_t out_cap,
                            size_t *out_len);

int kira_wl_server_process_stream(kira_wl_server_t *srv,
                                  const uint8_t *stream,
                                  size_t stream_len,
                                  size_t *consumed,
                                  uint8_t *out_buf,
                                  size_t out_cap,
                                  size_t *out_len);

/* Convenience request/event encoders */
int kira_wl_encode_display_sync(uint8_t *buf, size_t cap, uint32_t callback_id, size_t *out_len);
int kira_wl_encode_display_get_registry(uint8_t *buf, size_t cap, uint32_t registry_id, size_t *out_len);
int kira_wl_encode_registry_bind(uint8_t *buf,
                                 size_t cap,
                                 uint32_t registry_id,
                                 uint32_t global_name,
                                 const char *interface,
                                 uint32_t version,
                                 uint32_t new_id,
                                 size_t *out_len);
int kira_wl_encode_compositor_create_surface(uint8_t *buf,
                                             size_t cap,
                                             uint32_t compositor_id,
                                             uint32_t surface_id,
                                             size_t *out_len);
int kira_wl_encode_xdg_get_surface(uint8_t *buf,
                                   size_t cap,
                                   uint32_t xdg_wm_base_id,
                                   uint32_t xdg_surface_id,
                                   uint32_t wl_surface_id,
                                   size_t *out_len);
int kira_wl_encode_xdg_pong(uint8_t *buf,
                            size_t cap,
                            uint32_t xdg_wm_base_id,
                            uint32_t serial,
                            size_t *out_len);
int kira_wl_encode_xdg_ping(uint8_t *buf,
                            size_t cap,
                            uint32_t xdg_wm_base_id,
                            uint32_t serial,
                            size_t *out_len);

/* Diagnostics */
const char *kira_wl_strerror(int err);

#endif /* KIRA_WL_H */
