#include "kira_input.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void write_fixture(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    assert(fp != NULL);
    fputs(content, fp);
    fclose(fp);
}

/* Realistic multi-device /proc/bus/input/devices fixture covering:
 * - Power Button (OTHER)
 * - AT Translated Set 2 keyboard (KEYBOARD)
 * - Logitech USB Optical Mouse (MOUSE)
 * - SYNA32A1 I2C Touchpad (TOUCHPAD)
 * - Microsoft Xbox Series X|S Controller (GAMEPAD / Xbox)
 * - Sony Interactive Entertainment DualSense Wireless Controller (GAMEPAD / DualSense)
 * - DualSense Touchpad sub-device (TOUCHPAD)
 */
static const char SYNTHETIC_FIXTURE[] =
    "I: Bus=0019 Vendor=0000 Product=0001 Version=0000\n"
    "N: Name=\"Power Button\"\n"
    "P: Phys=PNP0C0C/button/input0\n"
    "S: Sysfs=/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0C0C:00/input/input0\n"
    "U: Uniq=\n"
    "H: Handlers=kbd event0 \n"
    "B: PROP=0\n"
    "B: EV=3\n"
    "B: KEY=8000 10000000000000 0\n"
    "\n"
    "I: Bus=0011 Vendor=0001 Product=0001 Version=ab83\n"
    "N: Name=\"AT Translated Set 2 keyboard\"\n"
    "P: Phys=isa0060/serio0/input0\n"
    "S: Sysfs=/devices/platform/i8042/serio0/input/input1\n"
    "U: Uniq=\n"
    "H: Handlers=sysrq kbd leds event1 \n"
    "B: PROP=0\n"
    "B: EV=120013\n"
    "B: KEY=402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe\n"
    "B: MSC=10\n"
    "B: LED=7\n"
    "\n"
    "I: Bus=0003 Vendor=046d Product=c077 Version=0111\n"
    "N: Name=\"Logitech USB Optical Mouse\"\n"
    "P: Phys=usb-0000:00:14.0-2/input0\n"
    "S: Sysfs=/devices/pci0000:00/0000:00:14.0/usb1/1-2/input/input2\n"
    "U: Uniq=\n"
    "H: Handlers=mouse0 event2 \n"
    "B: PROP=0\n"
    "B: EV=17\n"
    "B: KEY=70000 0 0 0 0\n"
    "B: REL=903\n"
    "B: MSC=10\n"
    "\n"
    "I: Bus=0018 Vendor=06cb Product=ce17 Version=0100\n"
    "N: Name=\"SYNA32A1:00 06CB:CE17 Touchpad\"\n"
    "P: Phys=i2c-SYNA32A1:00\n"
    "S: Sysfs=/devices/pci0000:00/0000:00:15.0/i2c_designware.0/input/input3\n"
    "U: Uniq=\n"
    "H: Handlers=mouse1 event3 \n"
    "B: PROP=5\n"
    "B: EV=1b\n"
    "B: KEY=e520 10000 0 0 0 0\n"
    "B: ABS=2e0800000000003\n"
    "B: MSC=20\n"
    "\n"
    "I: Bus=0003 Vendor=045e Product=0b12 Version=0509\n"
    "N: Name=\"Microsoft Xbox Series S|X Controller\"\n"
    "P: Phys=usb-0000:00:14.0-4/input0\n"
    "S: Sysfs=/devices/pci0000:00/0000:00:14.0/usb1/1-4/input/input4\n"
    "U: Uniq=\n"
    "H: Handlers=event4 js0 \n"
    "B: PROP=0\n"
    "B: EV=20000b\n"
    "B: KEY=7cdb000000000000 0 0 0 0\n"
    "B: ABS=3003f\n"
    "B: FF=107030000 0\n"
    "\n"
    "I: Bus=0005 Vendor=054c Product=0ce6 Version=0100\n"
    "N: Name=\"DualSense Wireless Controller\"\n"
    "P: Phys=a4:cf:12:34:56:78\n"
    "S: Sysfs=/devices/virtual/misc/uhid/0005:054C:0CE6.0001/input/input5\n"
    "U: Uniq=dc:af:68:11:22:33\n"
    "H: Handlers=event5 js1 \n"
    "B: PROP=0\n"
    "B: EV=20000b\n"
    "B: KEY=7fdb000000000000 0 0 0 0\n"
    "B: ABS=3003f\n"
    "B: FF=107030000 0\n"
    "\n"
    "I: Bus=0005 Vendor=054c Product=0ce6 Version=0100\n"
    "N: Name=\"DualSense Wireless Controller Touchpad\"\n"
    "P: Phys=a4:cf:12:34:56:78\n"
    "S: Sysfs=/devices/virtual/misc/uhid/0005:054C:0CE6.0001/input/input6\n"
    "U: Uniq=dc:af:68:11:22:33\n"
    "H: Handlers=mouse2 event6 \n"
    "B: PROP=5\n"
    "B: EV=b\n"
    "B: KEY=2420 10000 0 0 0 0\n"
    "B: ABS=260800000000003\n";

static void test_synthetic_multi_device_fixture(void) {
    const char *fixture_path = "/tmp/kira_input_test_devices";
    write_fixture(fixture_path, SYNTHETIC_FIXTURE);

    kira_input_list_t list;
    int rc = kira_input_discover_from(fixture_path, &list);
    assert(rc == 0);
    assert(list.count == 7U);
    assert(list.total_found == 7U);

    /* Counts per device class */
    assert(kira_input_count_by_type(&list, KIRA_INPUT_OTHER) == 1U);
    assert(kira_input_count_by_type(&list, KIRA_INPUT_KEYBOARD) == 1U);
    assert(kira_input_count_by_type(&list, KIRA_INPUT_MOUSE) == 1U);
    assert(kira_input_count_by_type(&list, KIRA_INPUT_TOUCHPAD) == 2U);
    assert(kira_input_count_by_type(&list, KIRA_INPUT_GAMEPAD) == 2U);

    /* 0: Power Button -> OTHER (despite kbd handler) */
    const kira_input_device_t *pwr = kira_input_find_by_event(&list, 0);
    assert(pwr != NULL);
    assert(strcmp(pwr->name, "Power Button") == 0);
    assert(pwr->bus == KIRA_BUS_HOST);
    assert(pwr->vendor == 0x0000U);
    assert(pwr->product == 0x0001U);
    assert(strcmp(pwr->event_path, "/dev/input/event0") == 0);
    assert(pwr->has_kbd_handler == true);
    assert(pwr->type == KIRA_INPUT_OTHER);
    assert(pwr->gamepad_family == KIRA_GAMEPAD_NONE);
    assert(kira_input_bitmap_test(pwr->key_bits, KIRA_INPUT_KEY_WORDS, 116U)); /* KEY_POWER */

    /* 1: Keyboard */
    const kira_input_device_t *kbd = kira_input_find_first(&list, KIRA_INPUT_KEYBOARD);
    assert(kbd != NULL);
    assert(strcmp(kbd->name, "AT Translated Set 2 keyboard") == 0);
    assert(kbd->bus == KIRA_BUS_I8042);
    assert(kbd->vendor == 0x0001U);
    assert(kbd->product == 0x0001U);
    assert(kbd->event_num == 1);
    assert(strcmp(kbd->event_path, "/dev/input/event1") == 0);
    assert(kbd->type == KIRA_INPUT_KEYBOARD);

    /* 2: Mouse */
    const kira_input_device_t *mouse = kira_input_find_first(&list, KIRA_INPUT_MOUSE);
    assert(mouse != NULL);
    assert(strcmp(mouse->name, "Logitech USB Optical Mouse") == 0);
    assert(mouse->bus == KIRA_BUS_USB);
    assert(mouse->vendor == 0x046DU);
    assert(mouse->product == 0xC077U);
    assert(mouse->event_num == 2);
    assert(strcmp(mouse->event_path, "/dev/input/event2") == 0);
    assert(mouse->has_mouse_handler == true);
    assert(mouse->type == KIRA_INPUT_MOUSE);

    /* 3: I2C Touchpad */
    const kira_input_device_t *tpd = kira_input_find_by_event(&list, 3);
    assert(tpd != NULL);
    assert(tpd->bus == KIRA_BUS_I2C);
    assert(tpd->vendor == 0x06CBU);
    assert(tpd->product == 0xCE17U);
    assert(strcmp(tpd->event_path, "/dev/input/event3") == 0);
    assert(tpd->type == KIRA_INPUT_TOUCHPAD);

    /* 4: Xbox Series X|S Gamepad */
    const kira_input_device_t *xbox = kira_input_find_by_event(&list, 4);
    assert(xbox != NULL);
    assert(strcmp(xbox->name, "Microsoft Xbox Series S|X Controller") == 0);
    assert(xbox->bus == KIRA_BUS_USB);
    assert(xbox->vendor == 0x045EU);
    assert(xbox->product == 0x0B12U);
    assert(xbox->event_num == 4);
    assert(xbox->js_num == 0);
    assert(xbox->has_js_handler == true);
    assert(strcmp(xbox->event_path, "/dev/input/event4") == 0);
    assert(xbox->type == KIRA_INPUT_GAMEPAD);
    assert(xbox->gamepad_family == KIRA_GAMEPAD_XBOX);
    assert(kira_input_bitmap_test(xbox->key_bits, KIRA_INPUT_KEY_WORDS, 0x130U)); /* BTN_SOUTH */

    /* 5: Sony DualSense Gamepad */
    const kira_input_device_t *ds = kira_input_find_by_event(&list, 5);
    assert(ds != NULL);
    assert(strcmp(ds->name, "DualSense Wireless Controller") == 0);
    assert(ds->bus == KIRA_BUS_BLUETOOTH);
    assert(ds->vendor == 0x054CU);
    assert(ds->product == 0x0CE6U);
    assert(ds->event_num == 5);
    assert(ds->js_num == 1);
    assert(strcmp(ds->event_path, "/dev/input/event5") == 0);
    assert(ds->type == KIRA_INPUT_GAMEPAD);
    assert(ds->gamepad_family == KIRA_GAMEPAD_DUALSENSE);

    /* 6: DualSense Touchpad sub-device should classify as TOUCHPAD, not GAMEPAD */
    const kira_input_device_t *ds_tp = kira_input_find_by_event(&list, 6);
    assert(ds_tp != NULL);
    assert(ds_tp->type == KIRA_INPUT_TOUCHPAD);
    assert(ds_tp->gamepad_family == KIRA_GAMEPAD_NONE);

    /* Summary formatting */
    char summary[256];
    int n = kira_input_format_summary(&list, summary, sizeof(summary));
    assert(n > 0);
    assert(strstr(summary, "total=7") != NULL);
    assert(strstr(summary, "kbd=1") != NULL);
    assert(strstr(summary, "mouse=1") != NULL);
    assert(strstr(summary, "touchpad=2") != NULL);
    assert(strstr(summary, "gamepad=2") != NULL);

    (void)remove(fixture_path);

    printf("[PASS] Synthetic multi-device fixture: %s\n", summary);
    printf("       Xbox=%s (%s) | DualSense=%s (%s)\n",
           xbox->event_path, kira_input_gamepad_family_name(xbox->gamepad_family),
           ds->event_path, kira_input_gamepad_family_name(ds->gamepad_family));
}

static void test_edge_cases_and_empty_inputs(void) {
    /* Empty buffer */
    kira_input_list_t list;
    assert(kira_input_parse_buffer("", 0U, &list) == 0);
    assert(list.count == 0U);
    assert(list.total_found == 0U);

    /* Empty file */
    const char *empty_path = "/tmp/kira_input_test_empty";
    write_fixture(empty_path, "");
    assert(kira_input_discover_from(empty_path, &list) == 0);
    assert(list.count == 0U);
    (void)remove(empty_path);

    /* Non-existent file returns -1 */
    assert(kira_input_discover_from("/tmp/kira_input_does_not_exist_99999", &list) == -1);

    /* NULL argument guards */
    assert(kira_input_discover(NULL) == -1);
    assert(kira_input_discover_from(NULL, &list) == -1);
    assert(kira_input_parse_buffer(NULL, 10U, &list) == -1);
    assert(kira_input_classify(NULL) == KIRA_INPUT_OTHER);
    assert(kira_input_classify_gamepad(NULL) == KIRA_GAMEPAD_NONE);
    assert(kira_input_find_by_event(&list, -1) == NULL);

    /* Gamepad detected purely from B: KEY= BTN_GAMEPAD without jsN handler */
    const char *no_js_gamepad =
        "I: Bus=0003 Vendor=057e Product=2009 Version=0111\n"
        "N: Name=\"Nintendo Switch Pro Controller\"\n"
        "H: Handlers=event9\n"
        "B: EV=b\n"
        "B: KEY=7fdb000000000000 0 0 0 0\n"
        "B: ABS=3003f\n";
    assert(kira_input_parse_buffer(no_js_gamepad, strlen(no_js_gamepad), &list) == 0);
    assert(list.count == 1U);
    assert(list.devices[0].type == KIRA_INPUT_GAMEPAD);
    assert(list.devices[0].gamepad_family == KIRA_GAMEPAD_NINTENDO);
    assert(list.devices[0].event_num == 9);
    assert(list.devices[0].js_num == -1);
    assert(strcmp(list.devices[0].event_path, "/dev/input/event9") == 0);

    printf("[PASS] Edge cases, empty inputs, and bitmap-only gamepad classification\n");
}

static void test_live_proc_input_devices(void) {
    kira_input_list_t list;
    int rc = kira_input_discover(&list);
    if (rc != 0) {
        /* Container/headless environments may not expose /proc/bus/input/devices */
        printf("[PASS] Live %s unavailable (graceful fallback)\n",
               KIRA_INPUT_DEFAULT_PROC_PATH);
        return;
    }

    assert(list.count <= KIRA_INPUT_MAX_DEVICES);
    assert(list.total_found >= list.count);

    for (size_t i = 0; i < list.count; i++) {
        const kira_input_device_t *d = &list.devices[i];
        assert(kira_input_type_name(d->type) != NULL);
        assert(kira_input_bus_name(d->bus) != NULL);
        if (d->event_num >= 0) {
            assert(strncmp(d->event_path, "/dev/input/event", 16) == 0);
        }
    }

    char summary[256];
    assert(kira_input_format_summary(&list, summary, sizeof(summary)) > 0);
    printf("[PASS] Live %s: %s\n", KIRA_INPUT_DEFAULT_PROC_PATH, summary);
    for (size_t i = 0; i < list.count; i++) {
        const kira_input_device_t *d = &list.devices[i];
        printf("       [%zu] %-8s %-9s %04x:%04x %-18s \"%s\"\n",
               i,
               kira_input_type_name(d->type),
               kira_input_bus_name(d->bus),
               (unsigned)d->vendor,
               (unsigned)d->product,
               d->event_path[0] ? d->event_path : "(no event)",
               d->name);
    }
}

int main(void) {
    printf("=== KiraOS v0.7.0 Input Device Discovery & Gamepad Classifier Tests ===\n");
    test_synthetic_multi_device_fixture();
    test_edge_cases_and_empty_inputs();
    test_live_proc_input_devices();
    printf("ALL INPUT TESTS PASSED (100%%)\n");
    return 0;
}
