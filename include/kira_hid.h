#ifndef KIRA_HID_H
#define KIRA_HID_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Capacity Limits
 * ------------------------------------------------------------------------- */
#define KIRA_HID_MAX_DESC_BYTES       4096U
#define KIRA_HID_MAX_REPORT_SIZE_BITS  256U
#define KIRA_HID_MAX_FIELDS           128U
#define KIRA_HID_MAX_REPORTS           32U
#define KIRA_HID_MAX_LOCAL_USAGES      32U
#define KIRA_HID_GLOBAL_STACK_MAX       8U
#define KIRA_HID_MAX_COLLECTION_DEPTH  16U

/* -------------------------------------------------------------------------
 * USB HID 1.11 Item Types (bType, bits 3..2 of prefix byte)
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_HID_TYPE_MAIN     = 0,
    KIRA_HID_TYPE_GLOBAL   = 1,
    KIRA_HID_TYPE_LOCAL    = 2,
    KIRA_HID_TYPE_RESERVED = 3
} kira_hid_item_type_t;

/* -------------------------------------------------------------------------
 * USB HID 1.11 Main Item Tags (bTag, bits 7..4 when bType == MAIN)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_MAIN_INPUT           0x08U
#define KIRA_HID_MAIN_OUTPUT          0x09U
#define KIRA_HID_MAIN_COLLECTION      0x0AU
#define KIRA_HID_MAIN_FEATURE         0x0BU
#define KIRA_HID_MAIN_END_COLLECTION  0x0CU

/* -------------------------------------------------------------------------
 * USB HID 1.11 Global Item Tags (bTag, bits 7..4 when bType == GLOBAL)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_GLOBAL_USAGE_PAGE    0x00U
#define KIRA_HID_GLOBAL_LOGICAL_MIN   0x01U
#define KIRA_HID_GLOBAL_LOGICAL_MAX   0x02U
#define KIRA_HID_GLOBAL_PHYSICAL_MIN  0x03U
#define KIRA_HID_GLOBAL_PHYSICAL_MAX  0x04U
#define KIRA_HID_GLOBAL_UNIT_EXP      0x05U
#define KIRA_HID_GLOBAL_UNIT          0x06U
#define KIRA_HID_GLOBAL_REPORT_SIZE   0x07U
#define KIRA_HID_GLOBAL_REPORT_ID     0x08U
#define KIRA_HID_GLOBAL_REPORT_COUNT  0x09U
#define KIRA_HID_GLOBAL_PUSH          0x0AU
#define KIRA_HID_GLOBAL_POP           0x0BU

/* -------------------------------------------------------------------------
 * USB HID 1.11 Local Item Tags (bTag, bits 7..4 when bType == LOCAL)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_LOCAL_USAGE          0x00U
#define KIRA_HID_LOCAL_USAGE_MIN      0x01U
#define KIRA_HID_LOCAL_USAGE_MAX      0x02U
#define KIRA_HID_LOCAL_DESIGNATOR_IDX 0x03U
#define KIRA_HID_LOCAL_DESIGNATOR_MIN 0x04U
#define KIRA_HID_LOCAL_DESIGNATOR_MAX 0x05U
#define KIRA_HID_LOCAL_STRING_IDX     0x07U
#define KIRA_HID_LOCAL_STRING_MIN     0x08U
#define KIRA_HID_LOCAL_STRING_MAX     0x09U
#define KIRA_HID_LOCAL_DELIMITER      0x0AU

/* Long item sentinel prefix (HID 1.11 Section 6.2.2.3) */
#define KIRA_HID_LONG_ITEM_PREFIX     0xFEU

/* -------------------------------------------------------------------------
 * Collection Types (payload of Main Collection item)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_COLL_PHYSICAL        0x00U
#define KIRA_HID_COLL_APPLICATION     0x01U
#define KIRA_HID_COLL_LOGICAL         0x02U
#define KIRA_HID_COLL_REPORT          0x03U
#define KIRA_HID_COLL_NAMED_ARRAY     0x04U
#define KIRA_HID_COLL_USAGE_SWITCH    0x05U
#define KIRA_HID_COLL_USAGE_MODIFIER  0x06U

/* -------------------------------------------------------------------------
 * Main Item Data Flags (Input / Output / Feature bitfield)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_FLAG_CONSTANT        (1U << 0) /* 0=Data, 1=Constant */
#define KIRA_HID_FLAG_VARIABLE        (1U << 1) /* 0=Array, 1=Variable */
#define KIRA_HID_FLAG_RELATIVE        (1U << 2) /* 0=Absolute, 1=Relative */
#define KIRA_HID_FLAG_WRAP            (1U << 3) /* 0=No Wrap, 1=Wrap */
#define KIRA_HID_FLAG_NONLINEAR       (1U << 4) /* 0=Linear, 1=Non Linear */
#define KIRA_HID_FLAG_NO_PREFERRED    (1U << 5) /* 0=Preferred State, 1=No Preferred */
#define KIRA_HID_FLAG_NULL_STATE      (1U << 6) /* 0=No Null, 1=Null State */
#define KIRA_HID_FLAG_VOLATILE        (1U << 7) /* Output/Feature only: 1=Volatile */
#define KIRA_HID_FLAG_BUFFERED_BYTES  (1U << 8) /* 0=Bit Field, 1=Buffered Bytes */

/* -------------------------------------------------------------------------
 * Standard USB HID Usage Pages (HID Usage Tables 1.12+)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_UP_GENERIC_DESKTOP   0x0001U
#define KIRA_HID_UP_SIMULATION        0x0002U
#define KIRA_HID_UP_KEYBOARD          0x0007U
#define KIRA_HID_UP_LEDS              0x0008U
#define KIRA_HID_UP_BUTTON            0x0009U
#define KIRA_HID_UP_CONSUMER          0x000CU
#define KIRA_HID_UP_DIGITIZER         0x000DU
#define KIRA_HID_UP_VENDOR_MIN        0xFF00U

/* -------------------------------------------------------------------------
 * Standard Usages (Generic Desktop Page 0x01 & Consumer Page 0x0C)
 * ------------------------------------------------------------------------- */
#define KIRA_HID_USAGE_GD_POINTER     0x0001U
#define KIRA_HID_USAGE_GD_MOUSE       0x0002U
#define KIRA_HID_USAGE_GD_JOYSTICK    0x0004U
#define KIRA_HID_USAGE_GD_GAMEPAD     0x0005U
#define KIRA_HID_USAGE_GD_KEYBOARD    0x0006U
#define KIRA_HID_USAGE_GD_KEYPAD      0x0007U
#define KIRA_HID_USAGE_GD_MULTIAXIS   0x0008U
#define KIRA_HID_USAGE_GD_X           0x0030U
#define KIRA_HID_USAGE_GD_Y           0x0031U
#define KIRA_HID_USAGE_GD_Z           0x0032U
#define KIRA_HID_USAGE_GD_RX          0x0033U
#define KIRA_HID_USAGE_GD_RY          0x0034U
#define KIRA_HID_USAGE_GD_RZ          0x0035U
#define KIRA_HID_USAGE_GD_SLIDER      0x0036U
#define KIRA_HID_USAGE_GD_DIAL        0x0037U
#define KIRA_HID_USAGE_GD_WHEEL       0x0038U
#define KIRA_HID_USAGE_GD_HAT_SWITCH  0x0039U

#define KIRA_HID_USAGE_CONSUMER_CTRL  0x0001U

/* -------------------------------------------------------------------------
 * Status Codes
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_HID_OK                        = 0,
    KIRA_HID_EOF                       = 1,
    KIRA_HID_ERR_INVALID_ARG           = -1,
    KIRA_HID_ERR_EMPTY                 = -2,
    KIRA_HID_ERR_TRUNCATED             = -3,
    KIRA_HID_ERR_UNBALANCED_COLLECTION = -4,
    KIRA_HID_ERR_STACK_OVERFLOW        = -5,
    KIRA_HID_ERR_STACK_UNDERFLOW       = -6,
    KIRA_HID_ERR_OVERFLOW              = -7,
    KIRA_HID_ERR_INVALID_REPORT_ID     = -8,
    KIRA_HID_ERR_LIMIT_EXCEEDED        = -9
} kira_hid_status_t;

/* -------------------------------------------------------------------------
 * Device Classification & Bitmask
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_HID_DEV_UNKNOWN   = 0,
    KIRA_HID_DEV_MOUSE     = 1,
    KIRA_HID_DEV_GAMEPAD   = 2,
    KIRA_HID_DEV_KEYBOARD  = 3,
    KIRA_HID_DEV_JOYSTICK  = 4,
    KIRA_HID_DEV_KEYPAD    = 5,
    KIRA_HID_DEV_CONSUMER  = 6,
    KIRA_HID_DEV_DIGITIZER = 7,
    KIRA_HID_DEV_VENDOR    = 8
} kira_hid_device_class_t;

#define KIRA_HID_CLASS_BIT(cls) (1U << (unsigned)(cls))

/* -------------------------------------------------------------------------
 * Report Field Kind
 * ------------------------------------------------------------------------- */
typedef enum {
    KIRA_HID_REPORT_INPUT   = 0,
    KIRA_HID_REPORT_OUTPUT  = 1,
    KIRA_HID_REPORT_FEATURE = 2
} kira_hid_report_kind_t;

/* -------------------------------------------------------------------------
 * Low-Level Decoded Item & Stream Cursor
 * ------------------------------------------------------------------------- */
typedef struct {
    size_t               offset;      /* Byte offset in descriptor buffer */
    uint8_t              prefix;      /* Raw prefix byte */
    kira_hid_item_type_t type;        /* Main / Global / Local / Reserved */
    uint8_t              tag;         /* 4-bit short tag, or long item tag */
    uint8_t              data_len;    /* Payload byte count (0, 1, 2, 4, or long len) */
    bool                 is_long;     /* True if prefix == 0xFE long item */
    uint32_t             uval;        /* Unsigned little-endian payload (short items) */
    int32_t              sval;        /* Sign-extended two's complement payload */
} kira_hid_item_t;

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         pos;
} kira_hid_cursor_t;

/* -------------------------------------------------------------------------
 * Decoded Report Field, Per-ID Report Summary, and Full Descriptor Summary
 * ------------------------------------------------------------------------- */
typedef struct {
    kira_hid_report_kind_t kind;
    uint8_t                report_id;    /* 0 if descriptor has no Report IDs */
    uint16_t               usage_page;
    uint16_t               usage;        /* First explicit usage or usage_min */
    uint16_t               usage_min;
    uint16_t               usage_max;
    bool                   has_usage_range;
    int32_t                logical_min;
    int32_t                logical_max;
    uint32_t               report_size;  /* Bits per field */
    uint32_t               report_count; /* Number of fields */
    uint32_t               total_bits;   /* report_size * report_count */
    uint32_t               bit_offset;   /* Bit offset within (report_id, kind) */
    uint32_t               flags;        /* Raw Input/Output/Feature flags */
    bool                   is_constant;
    bool                   is_variable;
    bool                   is_relative;
} kira_hid_field_t;

typedef struct {
    uint8_t  report_id;
    uint32_t input_bits;
    uint32_t output_bits;
    uint32_t feature_bits;
    uint32_t input_bytes;
    uint32_t output_bytes;
    uint32_t feature_bytes;
} kira_hid_report_t;

typedef struct {
    kira_hid_device_class_t device_class;       /* Primary Application Collection class */
    uint32_t                device_classes_mask;/* Bitmask of KIRA_HID_CLASS_BIT(...) */
    bool                    is_composite;       /* True if >1 distinct App Collection class */
    uint16_t                primary_usage_page; /* Usage Page of primary App Collection */
    uint16_t                primary_usage;      /* Usage of primary App Collection */

    bool                    uses_report_ids;    /* True if any Report ID item appeared */
    bool                    has_buttons;        /* True if Button page (0x09) input found */
    uint32_t                button_count;       /* Total non-constant Button input fields */
    bool                    has_consumer;       /* True if Consumer page (0x0C) seen */

    bool                    fields_truncated;   /* True if Main fields exceeded KIRA_HID_MAX_FIELDS */
    bool                    usages_truncated;   /* True if Local usages exceeded KIRA_HID_MAX_LOCAL_USAGES */

    uint32_t                item_count;         /* Total HID items walked */
    uint32_t                app_collection_count;

    uint32_t                input_bits;         /* Sum of all Input report bits */
    uint32_t                output_bits;        /* Sum of all Output report bits */
    uint32_t                feature_bits;       /* Sum of all Feature report bits */
    uint32_t                total_report_bits;  /* input_bits + output_bits + feature_bits */

    uint32_t                input_bytes;        /* Ceil(input_bits / 8) */
    uint32_t                output_bytes;       /* Ceil(output_bits / 8) */
    uint32_t                feature_bytes;      /* Ceil(feature_bits / 8) */

    size_t                  report_count;
    kira_hid_report_t       reports[KIRA_HID_MAX_REPORTS];

    size_t                  field_count;
    kira_hid_field_t        fields[KIRA_HID_MAX_FIELDS];
} kira_hid_descriptor_t;

/* -------------------------------------------------------------------------
 * Public API
 * ------------------------------------------------------------------------- */

/* Initialize a streaming cursor over a raw USB HID report descriptor buffer. */
kira_hid_status_t kira_hid_cursor_init(kira_hid_cursor_t *cur,
                                       const uint8_t     *buf,
                                       size_t             len);

/* Decode the next short (or long) item from the descriptor cursor.
 * Returns KIRA_HID_OK on item, KIRA_HID_EOF at end, or negative error code. */
kira_hid_status_t kira_hid_next_item(kira_hid_cursor_t *cur,
                                     kira_hid_item_t   *out_item);

/* Parse a complete USB HID 1.11 report descriptor, classifying the device,
 * extracting all Input/Output/Feature fields, and computing bit/byte sizes. */
kira_hid_status_t kira_hid_parse(const uint8_t         *buf,
                                 size_t                 len,
                                 kira_hid_descriptor_t *out_desc);

/* Look up per-Report-ID bit/byte totals (use report_id = 0 when no IDs used). */
const kira_hid_report_t *kira_hid_find_report(const kira_hid_descriptor_t *desc,
                                              uint8_t                      report_id);

/* Convert a bit count to whole bytes (ceil(bits / 8)). */
uint32_t kira_hid_bits_to_bytes(uint32_t bits);

/* Human-readable string helpers (never return NULL). */
const char *kira_hid_device_class_name(kira_hid_device_class_t cls);
const char *kira_hid_usage_page_name(uint16_t usage_page);
const char *kira_hid_usage_name(uint16_t usage_page, uint16_t usage);
const char *kira_hid_status_name(kira_hid_status_t status);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_HID_H */
