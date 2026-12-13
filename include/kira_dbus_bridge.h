#ifndef KIRA_DBUS_BRIDGE_H
#define KIRA_DBUS_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * KiraOS v0.1.0-alpha Zero-D-Bus Compatibility Shim (RFC-W19-T3-A Hardened)
 * D-Bus Wire-Protocol Header Parser/Builder -> Native KiraBus Portal Router
 * ========================================================================= */

/* D-Bus wire protocol constants */
#define KIRA_DBUSB_FIXED_HEADER_LEN     12U
#define KIRA_DBUSB_MIN_HEADER_LEN       16U
#define KIRA_DBUSB_PROTOCOL_VERSION     1U
#define KIRA_DBUSB_ENDIAN_LITTLE        ((uint8_t)'l')
#define KIRA_DBUSB_ENDIAN_BIG           ((uint8_t)'B')

/* D-Bus message types */
#define KIRA_DBUSB_MSG_INVALID          0U
#define KIRA_DBUSB_MSG_METHOD_CALL      1U
#define KIRA_DBUSB_MSG_METHOD_RETURN    2U
#define KIRA_DBUSB_MSG_ERROR            3U
#define KIRA_DBUSB_MSG_SIGNAL           4U

/* D-Bus header flags */
#define KIRA_DBUSB_FLAG_NO_REPLY_EXPECTED               0x01U
#define KIRA_DBUSB_FLAG_NO_AUTO_START                   0x02U
#define KIRA_DBUSB_FLAG_ALLOW_INTERACTIVE_AUTHORIZATION 0x04U
#define KIRA_DBUSB_VALID_FLAGS_MASK                     (0x07U)

/* D-Bus header field codes (a(yv)) */
#define KIRA_DBUSB_FIELD_INVALID        0U
#define KIRA_DBUSB_FIELD_PATH           1U /* 'o' OBJECT_PATH */
#define KIRA_DBUSB_FIELD_INTERFACE      2U /* 's' STRING      */
#define KIRA_DBUSB_FIELD_MEMBER         3U /* 's' STRING      */
#define KIRA_DBUSB_FIELD_ERROR_NAME     4U /* 's' STRING      */
#define KIRA_DBUSB_FIELD_REPLY_SERIAL   5U /* 'u' UINT32      */
#define KIRA_DBUSB_FIELD_DESTINATION    6U /* 's' STRING      */
#define KIRA_DBUSB_FIELD_SENDER         7U /* 's' STRING      */
#define KIRA_DBUSB_FIELD_SIGNATURE      8U /* 'g' SIGNATURE   */
#define KIRA_DBUSB_FIELD_UNIX_FDS       9U /* 'u' UINT32      */

/* Field presence bitmask flags in kira_dbusb_header_t.present_mask */
#define KIRA_DBUSB_HAS_PATH             (1U << 1)
#define KIRA_DBUSB_HAS_INTERFACE        (1U << 2)
#define KIRA_DBUSB_HAS_MEMBER           (1U << 3)
#define KIRA_DBUSB_HAS_ERROR_NAME       (1U << 4)
#define KIRA_DBUSB_HAS_REPLY_SERIAL     (1U << 5)
#define KIRA_DBUSB_HAS_DESTINATION      (1U << 6)
#define KIRA_DBUSB_HAS_SENDER           (1U << 7)
#define KIRA_DBUSB_HAS_SIGNATURE        (1U << 8)
#define KIRA_DBUSB_HAS_UNIX_FDS         (1U << 9)

/* Bounded string and framing capacities (including NUL terminator) */
#define KIRA_DBUSB_MAX_FIELD_LEN        256U
#define KIRA_DBUSB_MAX_SIG_LEN          256U
#define KIRA_DBUSB_MAX_SIG_DEPTH        32U
#define KIRA_DBUSB_MAX_TOPIC_LEN        64U
#define KIRA_DBUSB_MAX_ACTION_LEN       48U
#define KIRA_DBUSB_MAX_HEADER_BYTES     65536U
#define KIRA_DBUSB_MAX_BODY_BYTES       (65536U)
#define KIRA_DBUSB_MAX_UNIX_FDS         (16U)

typedef enum {
    KIRA_DBUSB_OK                      =  0,
    KIRA_DBUSB_ERR_INVALID_ARG         = -1,
    KIRA_DBUSB_ERR_TRUNCATED           = -2,
    KIRA_DBUSB_ERR_BAD_ENDIAN          = -3,
    KIRA_DBUSB_ERR_BAD_TYPE            = -4,
    KIRA_DBUSB_ERR_BAD_VERSION         = -5,
    KIRA_DBUSB_ERR_ZERO_SERIAL         = -6,
    KIRA_DBUSB_ERR_BAD_PADDING         = -7,
    KIRA_DBUSB_ERR_BAD_FIELD           = -8,
    KIRA_DBUSB_ERR_BAD_VARIANT_SIG     = -9,
    KIRA_DBUSB_ERR_BAD_STRING          = -10,
    KIRA_DBUSB_ERR_FIELD_TOO_LONG      = -11,
    KIRA_DBUSB_ERR_BUFFER_TOO_SMALL    = -12,
    KIRA_DBUSB_ERR_UNSUPPORTED_PORTAL  = -13,
    KIRA_DBUSB_ERR_MISSING_FIELD       = -14,
    KIRA_DBUSB_ERR_BAD_FLAGS           = -15,
    KIRA_DBUSB_ERR_BODY_TOO_LARGE      = -16,
    KIRA_DBUSB_ERR_DUPLICATE_FIELD     = -17,
    KIRA_DBUSB_ERR_TOO_MANY_FDS        = -18,
    KIRA_DBUSB_ERR_BAD_PATH            = -19,
    KIRA_DBUSB_ERR_BAD_SIGNATURE       = -20
} kira_dbusb_status_t;

typedef enum {
    KIRA_DBUSB_PORTAL_UNKNOWN          = 0,
    KIRA_DBUSB_PORTAL_FILE_CHOOSER     = 1,
    KIRA_DBUSB_PORTAL_NOTIFICATIONS    = 2,
    KIRA_DBUSB_PORTAL_SCREENSHOT       = 3,
    KIRA_DBUSB_PORTAL_OPEN_URI         = 4
} kira_dbusb_portal_t;

/* Parsed or to-be-serialized D-Bus message header */
typedef struct {
    /* Fixed 12-byte wire header */
    uint8_t  endian;                              /* 'l' or 'B' */
    uint8_t  msg_type;                            /* 1..4 */
    uint8_t  flags;                               /* KIRA_DBUSB_FLAG_* */
    uint8_t  protocol_version;                    /* 1 */
    uint32_t body_len;                            /* Body byte length */
    uint32_t serial;                              /* Non-zero message serial */

    /* Header array framing metadata (populated by parser & builder) */
    uint32_t fields_array_len;                    /* Byte length of a(yv) data */
    size_t   header_total_len;                    /* 8-byte padded total header size */
    uint32_t present_mask;                        /* KIRA_DBUSB_HAS_* bitmask */

    /* Parsed a(yv) header fields */
    char     path[KIRA_DBUSB_MAX_FIELD_LEN];
    char     interface_name[KIRA_DBUSB_MAX_FIELD_LEN];
    char     member[KIRA_DBUSB_MAX_FIELD_LEN];
    char     error_name[KIRA_DBUSB_MAX_FIELD_LEN];
    uint32_t reply_serial;
    char     destination[KIRA_DBUSB_MAX_FIELD_LEN];
    char     sender[KIRA_DBUSB_MAX_FIELD_LEN];
    char     signature[KIRA_DBUSB_MAX_SIG_LEN];
    uint32_t unix_fds;
} kira_dbusb_header_t;

/* Translated native KiraBus portal route */
typedef struct {
    kira_dbusb_portal_t portal;
    char     topic[KIRA_DBUSB_MAX_TOPIC_LEN];       /* e.g. "portal.file_chooser" */
    char     action[KIRA_DBUSB_MAX_ACTION_LEN];     /* e.g. "open_file" */
    char     full_topic[KIRA_DBUSB_MAX_TOPIC_LEN];  /* e.g. "portal.file_chooser.open_file" */
    uint32_t serial;
    uint32_t body_len;
    uint8_t  msg_type;
    uint8_t  flags;
    bool     expects_reply;
} kira_dbusb_kirabus_route_t;

/* Initialize a header struct with defaults (little-endian, protocol v1) */
void kira_dbusb_header_init(kira_dbusb_header_t *hdr);

/* Validate a D-Bus object path (starts with '/', no "//", no trailing '/', [A-Za-z0-9_]) */
bool kira_dbusb_validate_object_path(const char *path);

/* Validate a D-Bus type signature (valid codes, balanced ()/{}, max nesting depth 32) */
bool kira_dbusb_validate_signature(const char *sig);

/* Overwrite header sender with an authoritative kernel SO_PEERCRED identity */
void kira_dbusb_stamp_peer_sender(kira_dbusb_header_t *hdr,
                                  uint32_t pid,
                                  uint32_t uid);

/* Parse a D-Bus binary wire header (fixed 12 bytes + a(yv) + 8-byte pad) */
kira_dbusb_status_t kira_dbusb_parse_header(const uint8_t *buf,
                                            size_t buf_len,
                                            kira_dbusb_header_t *out_hdr);

/* Build a D-Bus binary wire header from a header struct (for tests & replies) */
kira_dbusb_status_t kira_dbusb_build_header(const kira_dbusb_header_t *hdr,
                                            uint8_t *out_buf,
                                            size_t out_cap,
                                            size_t *out_len);

/* Translate an XDG Desktop Portal D-Bus header into a native KiraBus route */
kira_dbusb_status_t kira_dbusb_translate_to_kirabus(const kira_dbusb_header_t *hdr,
                                                    kira_dbusb_kirabus_route_t *out_route);

/* Human-readable diagnostic helpers */
const char *kira_dbusb_status_str(kira_dbusb_status_t status);
const char *kira_dbusb_msg_type_str(uint8_t msg_type);
const char *kira_dbusb_portal_str(kira_dbusb_portal_t portal);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DBUS_BRIDGE_H */
