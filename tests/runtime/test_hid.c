#include "kira_hid.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                  \
    do {                                                                        \
        if (!(cond)) {                                                          \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
            return 1;                                                           \
        }                                                                       \
    } while (0)

#define RUN_TEST(fn)                              \
    do {                                          \
        g_tests_run++;                            \
        if ((fn)() == 0) {                        \
            g_tests_passed++;                     \
            printf("  [PASS] %s\n", #fn);         \
        } else {                                  \
            printf("  [FAIL] %s\n", #fn);         \
        }                                         \
    } while (0)

/* -------------------------------------------------------------------------
 * Test 1: Standard 3-Button USB Boot Mouse (HID 1.11 Appendix E.10)
 * ------------------------------------------------------------------------- */
static int test_boot_mouse_descriptor(void) {
    static const uint8_t mouse_desc[] = {
        0x05, 0x01,       /* Usage Page (Generic Desktop) */
        0x09, 0x02,       /* Usage (Mouse) */
        0xA1, 0x01,       /* Collection (Application) */
        0x09, 0x01,       /*   Usage (Pointer) */
        0xA1, 0x00,       /*   Collection (Physical) */
        0x05, 0x09,       /*     Usage Page (Button) */
        0x19, 0x01,       /*     Usage Minimum (1) */
        0x29, 0x03,       /*     Usage Maximum (3) */
        0x15, 0x00,       /*     Logical Minimum (0) */
        0x25, 0x01,       /*     Logical Maximum (1) */
        0x95, 0x03,       /*     Report Count (3) */
        0x75, 0x01,       /*     Report Size (1) */
        0x81, 0x02,       /*     Input (Data, Var, Abs) -> 3 bits */
        0x95, 0x01,       /*     Report Count (1) */
        0x75, 0x05,       /*     Report Size (5) */
        0x81, 0x01,       /*     Input (Const) -> 5 bits padding */
        0x05, 0x01,       /*     Usage Page (Generic Desktop) */
        0x09, 0x30,       /*     Usage (X) */
        0x09, 0x31,       /*     Usage (Y) */
        0x09, 0x38,       /*     Usage (Wheel) */
        0x15, 0x81,       /*     Logical Minimum (-127) */
        0x25, 0x7F,       /*     Logical Maximum (127) */
        0x75, 0x08,       /*     Report Size (8) */
        0x95, 0x03,       /*     Report Count (3) */
        0x81, 0x06,       /*     Input (Data, Var, Rel) -> 24 bits */
        0xC0,             /*   End Collection */
        0xC0              /* End Collection */
    };

    kira_hid_descriptor_t desc;
    kira_hid_status_t st = kira_hid_parse(mouse_desc, sizeof(mouse_desc), &desc);
    TEST_ASSERT(st == KIRA_HID_OK, "mouse descriptor should parse cleanly");
    TEST_ASSERT(desc.device_class == KIRA_HID_DEV_MOUSE, "classified as Mouse");
    TEST_ASSERT(!desc.is_composite, "single-class mouse is not composite");
    TEST_ASSERT(desc.primary_usage_page == KIRA_HID_UP_GENERIC_DESKTOP, "primary page 0x01");
    TEST_ASSERT(desc.primary_usage == KIRA_HID_USAGE_GD_MOUSE, "primary usage 0x02");
    TEST_ASSERT(desc.has_buttons, "has_buttons should be true");
    TEST_ASSERT(desc.button_count == 3U, "3 buttons detected");
    TEST_ASSERT(!desc.uses_report_ids, "no Report IDs");
    TEST_ASSERT(!desc.fields_truncated, "fields_truncated false on boot mouse");
    TEST_ASSERT(!desc.usages_truncated, "usages_truncated false on boot mouse");
    TEST_ASSERT(desc.input_bits == 32U, "input_bits == 32 (3+5+24)");
    TEST_ASSERT(desc.input_bytes == 4U, "input_bytes == 4");
    TEST_ASSERT(desc.output_bits == 0U && desc.feature_bits == 0U, "no output/feature");
    TEST_ASSERT(desc.total_report_bits == 32U, "total_report_bits == 32");
    TEST_ASSERT(desc.field_count == 3U, "3 Input fields decoded");

    /* Verify sign-extended logical min/max on X/Y/Wheel field */
    TEST_ASSERT(desc.fields[2].logical_min == -127, "logical_min sign-extended to -127");
    TEST_ASSERT(desc.fields[2].logical_max == 127, "logical_max == 127");
    TEST_ASSERT(desc.fields[2].is_relative && desc.fields[2].is_variable && !desc.fields[2].is_constant,
                "X/Y/Wheel field flags (Data, Var, Rel)");
    TEST_ASSERT(desc.fields[2].bit_offset == 8U, "X/Y/Wheel starts at bit 8");
    TEST_ASSERT(desc.fields[1].is_constant && desc.fields[1].total_bits == 5U, "5-bit constant padding");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 2: Standard USB Boot Keyboard with LED Output & Feature Report
 * ------------------------------------------------------------------------- */
static int test_boot_keyboard_descriptor(void) {
    static const uint8_t kbd_desc[] = {
        0x05, 0x01,       /* Usage Page (Generic Desktop) */
        0x09, 0x06,       /* Usage (Keyboard) */
        0xA1, 0x01,       /* Collection (Application) */
        0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
        0x19, 0xE0,       /*   Usage Min (224 - Left Control) */
        0x29, 0xE7,       /*   Usage Max (231 - Right GUI) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x25, 0x01,       /*   Logical Max (1) */
        0x75, 0x01,       /*   Report Size (1) */
        0x95, 0x08,       /*   Report Count (8) */
        0x81, 0x02,       /*   Input (Data, Var, Abs) -> 8 bits modifiers */
        0x95, 0x01,       /*   Report Count (1) */
        0x75, 0x08,       /*   Report Size (8) */
        0x81, 0x01,       /*   Input (Const) -> 8 bits reserved */
        0x95, 0x05,       /*   Report Count (5) */
        0x75, 0x01,       /*   Report Size (1) */
        0x05, 0x08,       /*   Usage Page (LEDs) */
        0x19, 0x01,       /*   Usage Min (1) */
        0x29, 0x05,       /*   Usage Max (5) */
        0x91, 0x02,       /*   Output (Data, Var, Abs) -> 5 bits LEDs */
        0x95, 0x01,       /*   Report Count (1) */
        0x75, 0x03,       /*   Report Size (3) */
        0x91, 0x01,       /*   Output (Const) -> 3 bits LED padding */
        0x95, 0x06,       /*   Report Count (6) */
        0x75, 0x08,       /*   Report Size (8) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x26, 0xFF, 0x00, /*   Logical Max (255) - 2-byte positive */
        0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
        0x19, 0x00,       /*   Usage Min (0) */
        0x29, 0x65,       /*   Usage Max (101) */
        0x81, 0x00,       /*   Input (Data, Array) -> 48 bits keycodes */
        0x06, 0x00, 0xFF, /*   Usage Page (Vendor 0xFF00) */
        0x09, 0x01,       /*   Usage (1) */
        0x75, 0x08,       /*   Report Size (8) */
        0x95, 0x02,       /*   Report Count (2) */
        0xB1, 0x02,       /*   Feature (Data, Var, Abs) -> 16 bits feature */
        0xC0              /* End Collection */
    };

    kira_hid_descriptor_t desc;
    kira_hid_status_t st = kira_hid_parse(kbd_desc, sizeof(kbd_desc), &desc);
    TEST_ASSERT(st == KIRA_HID_OK, "keyboard descriptor should parse");
    TEST_ASSERT(desc.device_class == KIRA_HID_DEV_KEYBOARD, "classified as Keyboard");
    TEST_ASSERT(desc.input_bits == 64U, "input_bits == 64 (8+8+48)");
    TEST_ASSERT(desc.input_bytes == 8U, "input_bytes == 8");
    TEST_ASSERT(desc.output_bits == 8U, "output_bits == 8 (5+3)");
    TEST_ASSERT(desc.output_bytes == 1U, "output_bytes == 1");
    TEST_ASSERT(desc.feature_bits == 16U, "feature_bits == 16");
    TEST_ASSERT(desc.feature_bytes == 2U, "feature_bytes == 2");
    TEST_ASSERT(desc.total_report_bits == 88U, "total_report_bits == 88");
    TEST_ASSERT(desc.field_count == 6U, "6 fields total");
    TEST_ASSERT(desc.fields[4].logical_max == 255, "2-byte Logical Max == 255");
    TEST_ASSERT(desc.fields[5].kind == KIRA_HID_REPORT_FEATURE, "6th field is Feature");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 3: Gamepad Descriptor with 16-bit Signed Axes & 12 Buttons
 * ------------------------------------------------------------------------- */
static int test_gamepad_descriptor(void) {
    static const uint8_t pad_desc[] = {
        0x05, 0x01,       /* Usage Page (Generic Desktop) */
        0x09, 0x05,       /* Usage (Gamepad) */
        0xA1, 0x01,       /* Collection (Application) */
        0x05, 0x09,       /*   Usage Page (Button) */
        0x19, 0x01,       /*   Usage Min (1) */
        0x29, 0x0C,       /*   Usage Max (12) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x25, 0x01,       /*   Logical Max (1) */
        0x75, 0x01,       /*   Report Size (1) */
        0x95, 0x0C,       /*   Report Count (12) */
        0x81, 0x02,       /*   Input (Data, Var, Abs) -> 12 bits */
        0x75, 0x04,       /*   Report Size (4) */
        0x95, 0x01,       /*   Report Count (1) */
        0x81, 0x01,       /*   Input (Const) -> 4 bits padding */
        0x05, 0x01,       /*   Usage Page (Generic Desktop) */
        0x09, 0x30,       /*   Usage (X) */
        0x09, 0x31,       /*   Usage (Y) */
        0x09, 0x32,       /*   Usage (Z) */
        0x09, 0x35,       /*   Usage (Rz) */
        0x16, 0x00, 0x80, /*   Logical Min (-32768) */
        0x26, 0xFF, 0x7F, /*   Logical Max (32767) */
        0x75, 0x10,       /*   Report Size (16) */
        0x95, 0x04,       /*   Report Count (4) */
        0x81, 0x02,       /*   Input (Data, Var, Abs) -> 64 bits */
        0xC0              /* End Collection */
    };

    kira_hid_descriptor_t desc;
    kira_hid_status_t st = kira_hid_parse(pad_desc, sizeof(pad_desc), &desc);
    TEST_ASSERT(st == KIRA_HID_OK, "gamepad descriptor should parse");
    TEST_ASSERT(desc.device_class == KIRA_HID_DEV_GAMEPAD, "classified as Gamepad");
    TEST_ASSERT(desc.has_buttons && desc.button_count == 12U, "12 buttons detected");
    TEST_ASSERT(desc.input_bits == 80U, "input_bits == 80 (12+4+64)");
    TEST_ASSERT(desc.input_bytes == 10U, "input_bytes == 10");
    TEST_ASSERT(desc.fields[2].logical_min == -32768, "16-bit Logical Min == -32768");
    TEST_ASSERT(desc.fields[2].logical_max == 32767, "16-bit Logical Max == 32767");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 4: Composite Device (Keyboard + Consumer Control) with Report IDs
 * ------------------------------------------------------------------------- */
static int test_composite_consumer_report_ids(void) {
    static const uint8_t comp_desc[] = {
        /* Report ID 1: Keyboard */
        0x05, 0x01,       /* Usage Page (Generic Desktop) */
        0x09, 0x06,       /* Usage (Keyboard) */
        0xA1, 0x01,       /* Collection (Application) */
        0x85, 0x01,       /*   Report ID (1) */
        0x05, 0x07,       /*   Usage Page (Keyboard) */
        0x75, 0x08,       /*   Report Size (8) */
        0x95, 0x06,       /*   Report Count (6) */
        0x81, 0x00,       /*   Input (Data, Array) -> 48 bits */
        0xC0,             /* End Collection */

        /* Report ID 2: Consumer Control (Media Keys) */
        0x05, 0x0C,       /* Usage Page (Consumer) */
        0x09, 0x01,       /* Usage (Consumer Control) */
        0xA1, 0x01,       /* Collection (Application) */
        0x85, 0x02,       /*   Report ID (2) */
        0x15, 0x00,       /*   Logical Min (0) */
        0x26, 0xFF, 0x03, /*   Logical Max (1023) */
        0x19, 0x00,       /*   Usage Min (0) */
        0x2A, 0xFF, 0x03, /*   Usage Max (1023) */
        0x75, 0x10,       /*   Report Size (16) */
        0x95, 0x01,       /*   Report Count (1) */
        0x81, 0x00,       /*   Input (Data, Array) -> 16 bits */
        0xC0              /* End Collection */
    };

    kira_hid_descriptor_t desc;
    kira_hid_status_t st = kira_hid_parse(comp_desc, sizeof(comp_desc), &desc);
    TEST_ASSERT(st == KIRA_HID_OK, "composite descriptor should parse");
    TEST_ASSERT(desc.device_class == KIRA_HID_DEV_KEYBOARD, "primary class Keyboard");
    TEST_ASSERT(desc.is_composite, "composite flag set");
    TEST_ASSERT((desc.device_classes_mask & KIRA_HID_CLASS_BIT(KIRA_HID_DEV_KEYBOARD)) != 0U,
                "keyboard class bit set");
    TEST_ASSERT((desc.device_classes_mask & KIRA_HID_CLASS_BIT(KIRA_HID_DEV_CONSUMER)) != 0U,
                "consumer class bit set");
    TEST_ASSERT(desc.has_consumer, "has_consumer true");
    TEST_ASSERT(desc.uses_report_ids, "uses_report_ids true");
    TEST_ASSERT(desc.app_collection_count == 2U, "2 application collections");
    TEST_ASSERT(desc.report_count == 2U, "2 distinct Report IDs");
    TEST_ASSERT(desc.input_bits == 64U, "aggregate input_bits == 48 + 16");

    const kira_hid_report_t *r1 = kira_hid_find_report(&desc, 1U);
    const kira_hid_report_t *r2 = kira_hid_find_report(&desc, 2U);
    TEST_ASSERT(r1 != NULL && r1->input_bits == 48U && r1->input_bytes == 6U, "Report ID 1 == 48 bits");
    TEST_ASSERT(r2 != NULL && r2->input_bits == 16U && r2->input_bytes == 2U, "Report ID 2 == 16 bits");
    TEST_ASSERT(kira_hid_find_report(&desc, 99U) == NULL, "missing Report ID returns NULL");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 5: Push / Pop Global State, 4-Byte Short Items (bSize == 3), Long Items
 * ------------------------------------------------------------------------- */
static int test_push_pop_4byte_and_long_items(void) {
    static const uint8_t special_desc[] = {
        0x05, 0x0C,                   /* Usage Page (Consumer) */
        0x0B, 0x01, 0x00, 0x0C, 0x00, /* Extended 4-byte Usage (bSize=3 -> 4 bytes: page 0x0C, usage 0x01) */
        0xA1, 0x01,                   /* Collection (Application) */
        0x75, 0x08,                   /*   Report Size (8) */
        0x95, 0x02,                   /*   Report Count (2) */
        0xA4,                         /*   Push */
        0x75, 0x04,                   /*     Report Size (4) */
        0x95, 0x01,                   /*     Report Count (1) */
        0x17, 0x00, 0xFF, 0xFF, 0xFF, /*     Logical Min (-256, 4-byte signed) */
        0x27, 0x00, 0x01, 0x00, 0x00, /*     Logical Max (+256, 4-byte signed) */
        0x81, 0x02,                   /*     Input -> 4 bits */
        0xFE, 0x02, 0xF0, 0xAA, 0xBB, /*     Long Item (2 bytes payload: 0xAA, 0xBB) */
        0xB4,                         /*   Pop (restores Report Size=8, Report Count=2) */
        0x81, 0x02,                   /*   Input -> 16 bits */
        0xC0                          /* End Collection */
    };

    kira_hid_descriptor_t desc;
    kira_hid_status_t st = kira_hid_parse(special_desc, sizeof(special_desc), &desc);
    TEST_ASSERT(st == KIRA_HID_OK, "special descriptor should parse");
    TEST_ASSERT(desc.device_class == KIRA_HID_DEV_CONSUMER, "classified as Consumer Control");
    TEST_ASSERT(desc.input_bits == 20U, "4 + 16 == 20 input bits");
    TEST_ASSERT(desc.input_bytes == 3U, "ceil(20 / 8) == 3 bytes");
    TEST_ASSERT(desc.field_count == 2U, "2 input fields");
    TEST_ASSERT(desc.fields[0].logical_min == -256, "4-byte Logical Min == -256");
    TEST_ASSERT(desc.fields[0].logical_max == 256, "4-byte Logical Max == 256");
    TEST_ASSERT(desc.fields[1].report_size == 8U && desc.fields[1].report_count == 2U,
                "Pop restored Report Size=8, Report Count=2");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 6: Low-Level Item Cursor Walker Verification
 * ------------------------------------------------------------------------- */
static int test_cursor_walker(void) {
    static const uint8_t buf[] = {
        0x05, 0x01,             /* Global Usage Page (1 byte) */
        0x09, 0x02,             /* Local Usage (1 byte) */
        0x17, 0xFF, 0xFF, 0xFF, 0xFF, /* Global Logical Min (-1, 4 bytes) */
        0xFE, 0x01, 0x55, 0x99, /* Long item (1 byte) */
        0xC0                    /* Main End Collection (0 bytes) */
    };

    kira_hid_cursor_t cur;
    kira_hid_item_t item;
    TEST_ASSERT(kira_hid_cursor_init(&cur, buf, sizeof(buf)) == KIRA_HID_OK, "cursor init");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_OK, "item 0");
    TEST_ASSERT(!item.is_long && item.type == KIRA_HID_TYPE_GLOBAL &&
                item.tag == KIRA_HID_GLOBAL_USAGE_PAGE && item.data_len == 1U && item.uval == 0x01U,
                "item 0 decoded");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_OK, "item 1");
    TEST_ASSERT(item.type == KIRA_HID_TYPE_LOCAL && item.tag == KIRA_HID_LOCAL_USAGE && item.uval == 0x02U,
                "item 1 decoded");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_OK, "item 2");
    TEST_ASSERT(item.data_len == 4U && item.sval == -1 && item.uval == 0xFFFFFFFFU,
                "item 2 4-byte sign-extended -1");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_OK, "item 3");
    TEST_ASSERT(item.is_long && item.tag == 0x55U && item.data_len == 1U, "item 3 long item");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_OK, "item 4");
    TEST_ASSERT(item.type == KIRA_HID_TYPE_MAIN && item.tag == KIRA_HID_MAIN_END_COLLECTION &&
                item.data_len == 0U, "item 4 end collection");

    TEST_ASSERT(kira_hid_next_item(&cur, &item) == KIRA_HID_EOF, "EOF reached");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 7: Malformed / Edge-Case Descriptors & Error Handling
 * ------------------------------------------------------------------------- */
static int test_error_handling(void) {
    kira_hid_descriptor_t desc;

    /* NULL and empty */
    TEST_ASSERT(kira_hid_parse(NULL, 4U, &desc) == KIRA_HID_ERR_INVALID_ARG, "NULL buf rejected");
    TEST_ASSERT(kira_hid_parse((const uint8_t *)"\xC0", 1U, NULL) == KIRA_HID_ERR_INVALID_ARG,
                "NULL out_desc rejected");
    TEST_ASSERT(kira_hid_parse((const uint8_t *)"", 0U, &desc) == KIRA_HID_ERR_EMPTY, "empty buf rejected");

    /* Truncated 2-byte short item */
    static const uint8_t trunc_short[] = { 0x06, 0x01 };
    TEST_ASSERT(kira_hid_parse(trunc_short, sizeof(trunc_short), &desc) == KIRA_HID_ERR_TRUNCATED,
                "truncated short item rejected");

    /* Truncated 4-byte short item (bSize=3 requires 4 bytes, only 3 given) */
    static const uint8_t trunc_4b[] = { 0x17, 0x01, 0x02, 0x03 };
    TEST_ASSERT(kira_hid_parse(trunc_4b, sizeof(trunc_4b), &desc) == KIRA_HID_ERR_TRUNCATED,
                "truncated 4-byte item rejected");

    /* Truncated long item */
    static const uint8_t trunc_long[] = { 0xFE, 0x04, 0x01, 0xAA, 0xBB };
    TEST_ASSERT(kira_hid_parse(trunc_long, sizeof(trunc_long), &desc) == KIRA_HID_ERR_TRUNCATED,
                "truncated long item rejected");

    /* Unclosed Collection */
    static const uint8_t unclosed[] = { 0x05, 0x01, 0x09, 0x02, 0xA1, 0x01 };
    TEST_ASSERT(kira_hid_parse(unclosed, sizeof(unclosed), &desc) == KIRA_HID_ERR_UNBALANCED_COLLECTION,
                "unclosed collection rejected");

    /* Extra End Collection */
    static const uint8_t extra_end[] = { 0xC0 };
    TEST_ASSERT(kira_hid_parse(extra_end, sizeof(extra_end), &desc) == KIRA_HID_ERR_UNBALANCED_COLLECTION,
                "extra end collection rejected");

    /* Pop without Push */
    static const uint8_t bad_pop[] = { 0xB4 };
    TEST_ASSERT(kira_hid_parse(bad_pop, sizeof(bad_pop), &desc) == KIRA_HID_ERR_STACK_UNDERFLOW,
                "stack underflow rejected");

    /* Invalid Report ID 0 */
    static const uint8_t bad_rid[] = { 0x85, 0x00 };
    TEST_ASSERT(kira_hid_parse(bad_rid, sizeof(bad_rid), &desc) == KIRA_HID_ERR_INVALID_REPORT_ID,
                "Report ID 0 rejected");

    /* Integer overflow in report_size * report_count (within 256-bit report_size cap) */
    static const uint8_t ovf_bits[] = {
        0x76, 0x00, 0x01,             /* Report Size (256) */
        0x97, 0x00, 0x00, 0x00, 0x01, /* Report Count (16777216) -> 2^32 overflows uint32_t */
        0x81, 0x02                    /* Input */
    };
    TEST_ASSERT(kira_hid_parse(ovf_bits, sizeof(ovf_bits), &desc) == KIRA_HID_ERR_OVERFLOW,
                "bit-size overflow rejected");

    return 0;
}

/* -------------------------------------------------------------------------
 * Test 8: String Lookup & Helper Functions
 * ------------------------------------------------------------------------- */
static int test_string_helpers(void) {
    TEST_ASSERT(strcmp(kira_hid_device_class_name(KIRA_HID_DEV_MOUSE), "Mouse") == 0, "Mouse name");
    TEST_ASSERT(strcmp(kira_hid_device_class_name(KIRA_HID_DEV_GAMEPAD), "Gamepad") == 0, "Gamepad name");
    TEST_ASSERT(strcmp(kira_hid_device_class_name(KIRA_HID_DEV_KEYBOARD), "Keyboard") == 0, "Keyboard name");
    TEST_ASSERT(strcmp(kira_hid_device_class_name(KIRA_HID_DEV_CONSUMER), "Consumer Control") == 0,
                "Consumer name");

    TEST_ASSERT(strcmp(kira_hid_usage_page_name(KIRA_HID_UP_GENERIC_DESKTOP), "Generic Desktop") == 0,
                "Generic Desktop page");
    TEST_ASSERT(strcmp(kira_hid_usage_page_name(KIRA_HID_UP_BUTTON), "Button") == 0, "Button page");
    TEST_ASSERT(strcmp(kira_hid_usage_page_name(KIRA_HID_UP_CONSUMER), "Consumer") == 0, "Consumer page");
    TEST_ASSERT(strcmp(kira_hid_usage_page_name(0xFF00U), "Vendor-Defined") == 0, "Vendor page");

    TEST_ASSERT(strcmp(kira_hid_usage_name(KIRA_HID_UP_GENERIC_DESKTOP, KIRA_HID_USAGE_GD_MOUSE), "Mouse") == 0,
                "Mouse usage");
    TEST_ASSERT(strcmp(kira_hid_usage_name(KIRA_HID_UP_GENERIC_DESKTOP, KIRA_HID_USAGE_GD_GAMEPAD), "Gamepad") == 0,
                "Gamepad usage");
    TEST_ASSERT(strcmp(kira_hid_usage_name(KIRA_HID_UP_GENERIC_DESKTOP, KIRA_HID_USAGE_GD_KEYBOARD), "Keyboard") == 0,
                "Keyboard usage");

    TEST_ASSERT(kira_hid_bits_to_bytes(0U) == 0U, "0 bits -> 0 bytes");
    TEST_ASSERT(kira_hid_bits_to_bytes(1U) == 1U, "1 bit -> 1 byte");
    TEST_ASSERT(kira_hid_bits_to_bytes(8U) == 1U, "8 bits -> 1 byte");
    TEST_ASSERT(kira_hid_bits_to_bytes(9U) == 2U, "9 bits -> 2 bytes");
    TEST_ASSERT(strcmp(kira_hid_status_name(KIRA_HID_OK), "OK") == 0, "OK status name");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 9: RFC-W15-T3-B Descriptor Length Cap (>4096B)
 * ------------------------------------------------------------------------- */
static int test_descriptor_length_cap(void) {
    uint8_t buf[KIRA_HID_MAX_DESC_BYTES + 2U];
    for (size_t i = 0U; i < sizeof(buf); i += 2U) {
        buf[i]     = 0x05U; /* Usage Page (1-byte Global) */
        buf[i + 1] = 0x01U; /* Generic Desktop */
    }

    kira_hid_descriptor_t desc;
    kira_hid_cursor_t cur;

    /* Exact 4096-byte descriptor is accepted */
    TEST_ASSERT(kira_hid_parse(buf, KIRA_HID_MAX_DESC_BYTES, &desc) == KIRA_HID_OK,
                "exact 4096-byte descriptor accepted");
    TEST_ASSERT(desc.item_count == (KIRA_HID_MAX_DESC_BYTES / 2U), "all 2048 items walked");

    /* >4096-byte descriptor is rejected */
    TEST_ASSERT(kira_hid_parse(buf, KIRA_HID_MAX_DESC_BYTES + 1U, &desc) == KIRA_HID_ERR_LIMIT_EXCEEDED,
                "4097-byte descriptor rejected");
    TEST_ASSERT(kira_hid_cursor_init(&cur, buf, KIRA_HID_MAX_DESC_BYTES + 1U) == KIRA_HID_ERR_LIMIT_EXCEEDED,
                "cursor_init rejects >4096-byte descriptor");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 10: RFC-W15-T3-B Report Size Cap (>256 bits)
 * ------------------------------------------------------------------------- */
static int test_report_size_cap(void) {
    kira_hid_descriptor_t desc;

    /* Boundary: Report Size == 256 bits accepted */
    static const uint8_t ok_256[] = {
        0x76, 0x00, 0x01, /* Report Size (256) */
        0x95, 0x01,       /* Report Count (1) */
        0x81, 0x02        /* Input */
    };
    TEST_ASSERT(kira_hid_parse(ok_256, sizeof(ok_256), &desc) == KIRA_HID_OK,
                "256-bit report size accepted");
    TEST_ASSERT(desc.input_bits == 256U && desc.input_bytes == 32U,
                "256-bit report accounted as 32 bytes");

    /* >256-bit Report Size rejected */
    static const uint8_t bad_257[] = {
        0x76, 0x01, 0x01, /* Report Size (257) */
        0x95, 0x01,       /* Report Count (1) */
        0x81, 0x02        /* Input */
    };
    TEST_ASSERT(kira_hid_parse(bad_257, sizeof(bad_257), &desc) == KIRA_HID_ERR_LIMIT_EXCEEDED,
                "257-bit report size rejected");
    return 0;
}

/* -------------------------------------------------------------------------
 * Test 11: RFC-W15-T3-B Explicit Truncation Flags (fields & usages)
 * ------------------------------------------------------------------------- */
static int test_truncation_flags(void) {
    /* Exceed KIRA_HID_MAX_FIELDS (128) with 130 Input items */
    uint8_t many_fields[4U + (KIRA_HID_MAX_FIELDS + 2U) * 2U];
    size_t pos = 0U;
    many_fields[pos++] = 0x75U; many_fields[pos++] = 0x01U; /* Report Size (1) */
    many_fields[pos++] = 0x95U; many_fields[pos++] = 0x01U; /* Report Count (1) */
    for (size_t i = 0U; i < KIRA_HID_MAX_FIELDS + 2U; i++) {
        many_fields[pos++] = 0x81U; /* Input */
        many_fields[pos++] = 0x02U; /* Data, Var, Abs */
    }

    kira_hid_descriptor_t desc;
    TEST_ASSERT(kira_hid_parse(many_fields, pos, &desc) == KIRA_HID_OK,
                "descriptor exceeding KIRA_HID_MAX_FIELDS still parses");
    TEST_ASSERT(desc.field_count == KIRA_HID_MAX_FIELDS,
                "stored field_count capped at KIRA_HID_MAX_FIELDS");
    TEST_ASSERT(desc.fields_truncated, "fields_truncated flag set when fields exceed cap");
    TEST_ASSERT(!desc.usages_truncated, "usages_truncated remains false");
    TEST_ASSERT(desc.input_bits == (KIRA_HID_MAX_FIELDS + 2U),
                "bit accounting still includes all 130 fields");

    /* Exceed KIRA_HID_MAX_LOCAL_USAGES (32) with 34 Local Usage items */
    uint8_t many_usages[4U + (KIRA_HID_MAX_LOCAL_USAGES + 2U) * 2U + 2U];
    pos = 0U;
    many_usages[pos++] = 0x75U; many_usages[pos++] = 0x01U; /* Report Size (1) */
    many_usages[pos++] = 0x95U; many_usages[pos++] = 0x01U; /* Report Count (1) */
    for (size_t i = 0U; i < KIRA_HID_MAX_LOCAL_USAGES + 2U; i++) {
        many_usages[pos++] = 0x09U; /* Local Usage */
        many_usages[pos++] = (uint8_t)(0x30U + (i & 0x3FU));
    }
    many_usages[pos++] = 0x81U; many_usages[pos++] = 0x02U; /* Input */

    TEST_ASSERT(kira_hid_parse(many_usages, pos, &desc) == KIRA_HID_OK,
                "descriptor exceeding KIRA_HID_MAX_LOCAL_USAGES still parses");
    TEST_ASSERT(desc.usages_truncated, "usages_truncated flag set when usages exceed cap");
    TEST_ASSERT(!desc.fields_truncated, "fields_truncated remains false");
    return 0;
}

int main(void) {
    printf("=== KiraOS USB HID 1.11 Report Descriptor Parser Tests ===\n");
    RUN_TEST(test_boot_mouse_descriptor);
    RUN_TEST(test_boot_keyboard_descriptor);
    RUN_TEST(test_gamepad_descriptor);
    RUN_TEST(test_composite_consumer_report_ids);
    RUN_TEST(test_push_pop_4byte_and_long_items);
    RUN_TEST(test_cursor_walker);
    RUN_TEST(test_error_handling);
    RUN_TEST(test_string_helpers);
    RUN_TEST(test_descriptor_length_cap);
    RUN_TEST(test_report_size_cap);
    RUN_TEST(test_truncation_flags);
    printf("Result: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
