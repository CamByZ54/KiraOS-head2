#ifndef KIRA_INPUT_H
#define KIRA_INPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIRA_INPUT_DEFAULT_PROC_PATH "/proc/bus/input/devices"
#define KIRA_INPUT_MAX_DEVICES       128
#define KIRA_INPUT_NAME_LEN          128
#define KIRA_INPUT_PHYS_LEN          128
#define KIRA_INPUT_HANDLERS_LEN      128
#define KIRA_INPUT_PATH_LEN          64
#define KIRA_INPUT_KEY_WORDS         12 /* 768 bits: covers Linux KEY_MAX (0x2ff) */

/* Standard Linux input event types (EV_*) */
#define KIRA_EV_SYN 0x00U
#define KIRA_EV_KEY 0x01U
#define KIRA_EV_REL 0x02U
#define KIRA_EV_ABS 0x03U
#define KIRA_EV_MSC 0x04U
#define KIRA_EV_SW  0x05U
#define KIRA_EV_LED 0x11U
#define KIRA_EV_FF  0x15U

/* Standard Linux input bus types (BUS_*) */
#define KIRA_BUS_PCI       0x0001U
#define KIRA_BUS_USB       0x0003U
#define KIRA_BUS_HIL       0x0004U
#define KIRA_BUS_BLUETOOTH 0x0005U
#define KIRA_BUS_VIRTUAL   0x0006U
#define KIRA_BUS_ISA       0x0010U
#define KIRA_BUS_I8042     0x0011U
#define KIRA_BUS_HOST      0x0019U
#define KIRA_BUS_I2C       0x0018U
#define KIRA_BUS_SPI       0x001CU

/* Standard Linux input device classes */
typedef enum {
    KIRA_INPUT_OTHER = 0,
    KIRA_INPUT_KEYBOARD,
    KIRA_INPUT_MOUSE,
    KIRA_INPUT_TOUCHPAD,
    KIRA_INPUT_GAMEPAD
} kira_input_type_t;

/* Recognized gamepad families for controller mapping */
typedef enum {
    KIRA_GAMEPAD_NONE = 0,
    KIRA_GAMEPAD_GENERIC,
    KIRA_GAMEPAD_XBOX,
    KIRA_GAMEPAD_DUALSENSE,
    KIRA_GAMEPAD_DUALSHOCK,
    KIRA_GAMEPAD_NINTENDO,
    KIRA_GAMEPAD_STEAM
} kira_input_gamepad_family_t;

typedef struct {
    uint16_t                    bus;
    uint16_t                    vendor;
    uint16_t                    product;
    uint16_t                    version;
    char                        name[KIRA_INPUT_NAME_LEN];
    char                        phys[KIRA_INPUT_PHYS_LEN];
    char                        handlers[KIRA_INPUT_HANDLERS_LEN];
    char                        event_path[KIRA_INPUT_PATH_LEN];
    int32_t                     event_num;
    int32_t                     js_num;
    uint64_t                    prop_bits;
    uint64_t                    ev_bits;
    uint64_t                    rel_bits;
    uint64_t                    abs_bits;
    uint64_t                    key_bits[KIRA_INPUT_KEY_WORDS];
    bool                        has_kbd_handler;
    bool                        has_mouse_handler;
    bool                        has_js_handler;
    kira_input_type_t           type;
    kira_input_gamepad_family_t gamepad_family;
} kira_input_device_t;

typedef struct {
    kira_input_device_t devices[KIRA_INPUT_MAX_DEVICES];
    size_t              count;
    size_t              total_found;
} kira_input_list_t;

/* Discovers and classifies input devices from /proc/bus/input/devices.
 * Returns 0 on success (including if the file is empty), -1 on error. */
int kira_input_discover(kira_input_list_t *out);

/* Discovers and classifies input devices from a configurable proc file path.
 * Returns 0 on success (including if the file is empty), -1 on error. */
int kira_input_discover_from(const char *proc_devices_path, kira_input_list_t *out);

/* Parses a /proc/bus/input/devices text buffer in memory.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_input_parse_buffer(const char *data, size_t len, kira_input_list_t *out);

/* Tests whether a given bit index is set in a 64-bit word bitmap array. */
bool kira_input_bitmap_test(const uint64_t *words, size_t word_count, uint32_t bit);

/* Classifies a parsed input device into KEYBOARD, MOUSE, TOUCHPAD, GAMEPAD, or OTHER. */
kira_input_type_t kira_input_classify(const kira_input_device_t *dev);

/* Identifies the gamepad family (Xbox, DualSense, DualShock, Nintendo, Steam, Generic)
 * for a KIRA_INPUT_GAMEPAD device; returns KIRA_GAMEPAD_NONE for non-gamepads. */
kira_input_gamepad_family_t kira_input_classify_gamepad(const kira_input_device_t *dev);

/* Counts devices of a specific class in a discovery list. */
size_t kira_input_count_by_type(const kira_input_list_t *list, kira_input_type_t type);

/* Returns the first device matching `type`, or NULL if none exist. */
const kira_input_device_t *kira_input_find_first(const kira_input_list_t *list,
                                                 kira_input_type_t type);

/* Returns the device matching `event_num` (e.g. 0 for event0), or NULL if absent. */
const kira_input_device_t *kira_input_find_by_event(const kira_input_list_t *list,
                                                    int32_t event_num);

/* Human-readable string names for enums and bus types. */
const char *kira_input_type_name(kira_input_type_t type);
const char *kira_input_gamepad_family_name(kira_input_gamepad_family_t family);
const char *kira_input_bus_name(uint16_t bus);

/* Formats a compact one-line summary of discovered devices into `buf`.
 * Returns bytes written (excluding NUL), or -1 on error. */
int kira_input_format_summary(const kira_input_list_t *list, char *buf, size_t buf_size);

#endif /* KIRA_INPUT_H */
