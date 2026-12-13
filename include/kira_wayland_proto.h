/*
 * KiraOS v2.1.0 - Wayland Wire Protocol Binary Framing Encoder/Decoder & Object Registry
 *
 * Implements the standard Wayland binary wire protocol:
 *   - 8-byte message header: object_id (uint32) + ((size << 16) | (opcode & 0xFFFF))
 *   - 4-byte aligned argument marshaling/unmarshaling: uint32, int32, wl_fixed_t (24.8),
 *     NUL-terminated 4-byte padded string, and 4-byte padded byte array.
 *   - Protocol helpers for wl_display::get_registry, wl_registry::global,
 *     wl_compositor::create_surface, and xdg_toplevel::set_title.
 *   - Lightweight object registry mapping object_id -> (interface_name, version).
 *
 * All public symbols are prefixed with kira_wlp_ / KIRA_WLP_ to avoid collisions
 * with kira_wl.
 */

#ifndef KIRA_WAYLAND_PROTO_H
#define KIRA_WAYLAND_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wire protocol constants */
#define KIRA_WLP_HEADER_SIZE        8u
#define KIRA_WLP_MAX_MSG_SIZE       4096u
#define KIRA_WLP_MAX_OBJECTS        256u
#define KIRA_WLP_MAX_IFACE_NAME     64u

/* Client-allocated new_id bounds per Wayland wire specification */
#define KIRA_WLP_CLIENT_ID_MIN      2u
#define KIRA_WLP_CLIENT_ID_MAX      0xFEFFFFFFu

/* 24.8 signed fixed-point integer bounds */
#define KIRA_WLP_FIXED_INT_MIN      (-8388608)
#define KIRA_WLP_FIXED_INT_MAX      8388607

/* Well-known Wayland object IDs and opcodes */
#define KIRA_WLP_DISPLAY_ID                     1u
#define KIRA_WLP_WL_DISPLAY_SYNC                0u
#define KIRA_WLP_WL_DISPLAY_GET_REGISTRY        1u
#define KIRA_WLP_WL_REGISTRY_GLOBAL             0u
#define KIRA_WLP_WL_COMPOSITOR_CREATE_SURFACE   0u
#define KIRA_WLP_XDG_TOPLEVEL_SET_TITLE         2u

/* Signed 24.8 fixed-point type matching Wayland wl_fixed_t */
typedef int32_t kira_wlp_fixed_t;

/* Status / error codes */
typedef enum {
    KIRA_WLP_OK             =  0,
    KIRA_WLP_ERR_INVALID    = -1,
    KIRA_WLP_ERR_OVERFLOW   = -2,
    KIRA_WLP_ERR_TRUNCATED  = -3,
    KIRA_WLP_ERR_MALFORMED  = -4,
    KIRA_WLP_ERR_OVERSIZED  = -5,
    KIRA_WLP_ERR_OPCODE     = -6,
    KIRA_WLP_ERR_EXISTS     = -7,
    KIRA_WLP_ERR_NOT_FOUND  = -8,
    KIRA_WLP_ERR_FULL       = -9
} kira_wlp_error_t;

/* Decoded 8-byte Wayland message header */
typedef struct {
    uint32_t object_id;
    uint16_t opcode;
    uint16_t size;
} kira_wlp_header_t;

/* Streaming wire message writer */
typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   len;
    uint32_t object_id;
    uint16_t opcode;
    int      error;
} kira_wlp_writer_t;

/* Streaming wire message reader */
typedef struct {
    const uint8_t    *buf;
    size_t            msg_len;
    size_t            pos;
    kira_wlp_header_t header;
} kira_wlp_reader_t;

/* Registry object entry */
typedef struct {
    uint32_t object_id;
    char     interface_name[KIRA_WLP_MAX_IFACE_NAME];
    uint32_t version;
    bool     active;
} kira_wlp_object_t;

/* Lightweight object registry: object_id -> interface_name + version */
typedef struct {
    kira_wlp_object_t entries[KIRA_WLP_MAX_OBJECTS];
    size_t            count;
} kira_wlp_registry_t;

/* Header bit-packing helpers */
static inline uint32_t kira_wlp_pack_size_opcode(uint16_t size, uint16_t opcode) {
    return ((uint32_t)size << 16) | ((uint32_t)opcode & 0xFFFFu);
}

static inline uint16_t kira_wlp_unpack_size(uint32_t size_and_opcode) {
    return (uint16_t)(size_and_opcode >> 16);
}

static inline uint16_t kira_wlp_unpack_opcode(uint32_t size_and_opcode) {
    return (uint16_t)(size_and_opcode & 0xFFFFu);
}

static inline size_t kira_wlp_align4(size_t n) {
    return (n + 3u) & ~(size_t)3u;
}

/* Human-readable error description */
const char *kira_wlp_strerror(int err);

/* 24.8 signed fixed-point (wl_fixed_t) conversions */
kira_wlp_fixed_t kira_wlp_fixed_from_double(double d);
double           kira_wlp_fixed_to_double(kira_wlp_fixed_t f);
kira_wlp_fixed_t kira_wlp_fixed_from_int(int32_t i);
int32_t          kira_wlp_fixed_to_int(kira_wlp_fixed_t f);

/* Wire framing encoder (writer) */
int kira_wlp_writer_begin(kira_wlp_writer_t *w, uint8_t *buf, size_t cap,
                          uint32_t object_id, uint16_t opcode);
int kira_wlp_writer_put_uint32(kira_wlp_writer_t *w, uint32_t val);
int kira_wlp_writer_put_int32(kira_wlp_writer_t *w, int32_t val);
int kira_wlp_writer_put_fixed(kira_wlp_writer_t *w, kira_wlp_fixed_t val);
int kira_wlp_writer_put_string(kira_wlp_writer_t *w, const char *str);
int kira_wlp_writer_put_array(kira_wlp_writer_t *w, const void *data, size_t len);
int kira_wlp_writer_finish(kira_wlp_writer_t *w, size_t *out_len);

/* Wire framing decoder (reader) */
int    kira_wlp_reader_init(kira_wlp_reader_t *r, const uint8_t *buf, size_t buf_len);
int    kira_wlp_reader_get_uint32(kira_wlp_reader_t *r, uint32_t *out);
int    kira_wlp_reader_get_int32(kira_wlp_reader_t *r, int32_t *out);
int    kira_wlp_reader_get_fixed(kira_wlp_reader_t *r, kira_wlp_fixed_t *out);
int    kira_wlp_reader_get_string(kira_wlp_reader_t *r, char *out_buf, size_t out_cap,
                                  bool *out_is_null);
int    kira_wlp_reader_get_array(kira_wlp_reader_t *r, void *out_buf, size_t out_cap,
                                 size_t *out_len);
size_t kira_wlp_reader_remaining(const kira_wlp_reader_t *r);
int    kira_wlp_reader_expect_eof(const kira_wlp_reader_t *r);

/* Protocol message helper encoders / decoders */
int kira_wlp_encode_get_registry(uint8_t *buf, size_t cap, uint32_t display_id,
                                 uint32_t new_registry_id, size_t *out_len);
int kira_wlp_decode_get_registry(const uint8_t *buf, size_t len,
                                 uint32_t *out_display_id, uint32_t *out_registry_id);

int kira_wlp_encode_registry_global(uint8_t *buf, size_t cap, uint32_t registry_id,
                                    uint32_t name, const char *interface_name,
                                    uint32_t version, size_t *out_len);
int kira_wlp_decode_registry_global(const uint8_t *buf, size_t len,
                                    uint32_t *out_registry_id, uint32_t *out_name,
                                    char *out_interface, size_t iface_cap,
                                    uint32_t *out_version);

int kira_wlp_encode_create_surface(uint8_t *buf, size_t cap, uint32_t compositor_id,
                                   uint32_t new_surface_id, size_t *out_len);
int kira_wlp_decode_create_surface(const uint8_t *buf, size_t len,
                                   uint32_t *out_compositor_id, uint32_t *out_surface_id);

int kira_wlp_encode_xdg_set_title(uint8_t *buf, size_t cap, uint32_t toplevel_id,
                                  const char *title, size_t *out_len);
int kira_wlp_decode_xdg_set_title(const uint8_t *buf, size_t len,
                                  uint32_t *out_toplevel_id,
                                  char *out_title, size_t title_cap);

/* Object registry API */
void                     kira_wlp_registry_init(kira_wlp_registry_t *reg);
int                      kira_wlp_registry_bind(kira_wlp_registry_t *reg, uint32_t object_id,
                                                const char *interface_name, uint32_t version);
const kira_wlp_object_t *kira_wlp_registry_lookup(const kira_wlp_registry_t *reg,
                                                  uint32_t object_id);
const kira_wlp_object_t *kira_wlp_registry_find_by_interface(const kira_wlp_registry_t *reg,
                                                             const char *interface_name);
int                      kira_wlp_registry_unbind(kira_wlp_registry_t *reg, uint32_t object_id);
size_t                   kira_wlp_registry_count(const kira_wlp_registry_t *reg);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_PROTO_H */
