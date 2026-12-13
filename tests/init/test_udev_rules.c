#include "kira_udev_rules.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/*
 * KiraOS v2.3.0 Unit Test Suite for kira_udev_rules
 * Validates real hardware hotplug rules:
 *  - Valve Steam Controller (28de:1142)
 *  - Microsoft Xbox One / Series X|S Controllers (045e:02ea, 045e:0b12)
 *  - Sony DualSense Controller (054c:0ce6)
 *  - Android ADB & Fastboot over USB-C (18d1:4ee7, 18d1:d001)
 *  - DRM GPU render/card nodes (AMD/Intel/NVIDIA)
 *  - Wildcard glob matching, != negation, multi-rule TAG+= accumulation,
 *    ENV{} propagation, final := assignment, and syntax error handling.
 */

static const char *const KIRA_HW_RULES =
    "# KiraOS v2.3.0 Hardware Hotplug Rules (Zero-Systemd)\n"
    "\n"
    "# Base input/gamepad tagging for all USB HID gamepads\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"28de\", TAG+=\"kira-hw\", ENV{KIRA_HW_CLASS}=\"gamepad\"\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"045e\", TAG+=\"kira-hw\", ENV{KIRA_HW_CLASS}=\"gamepad\"\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"054c\", TAG+=\"kira-hw\", ENV{KIRA_HW_CLASS}=\"gamepad\"\n"
    "\n"
    "# Valve Steam Controller (Wired 28de:1102 / Wireless Dongle 28de:1142)\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"28de\", ATTRS{idProduct}==\"1142\", "
    "MODE=\"0660\", OWNER=\"kira\", GROUP=\"input\", TAG+=\"uaccess\", "
    "TAG+=\"steam-input\", SYMLINK+=\"kira_gamepad0\"\n"
    "SUBSYSTEM==\"hidraw\", ATTRS{idVendor}==\"28de\", ATTRS{idProduct}==\"11*\", "
    "MODE=\"0660\", GROUP=\"input\", TAG+=\"uaccess\", TAG+=\"hidraw-gamepad\"\n"
    "\n"
    "# Microsoft Xbox One S & Series X|S Controllers (wildcard product 02* / 0b*)\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"045e\", ATTRS{idProduct}==\"02ea\", "
    "MODE=\"0660\", GROUP=\"input\", TAG+=\"uaccess\", TAG+=\"xpad\", SYMLINK+=\"input/xbox_one\"\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"045e\", ATTRS{idProduct}==\"0b1*\", "
    "MODE=\"0660\", GROUP=\"input\", TAG+=\"uaccess\", TAG+=\"xpadneo\", SYMLINK+=\"input/xbox_series\"\n"
    "\n"
    "# Sony DualSense (PS5) Controller over USB or Bluetooth hidraw\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"054c\", ATTRS{idProduct}==\"0ce6\", "
    "MODE=\"0660\", GROUP=\"input\", TAG+=\"uaccess\", TAG+=\"dualsense\", "
    "SYMLINK+=\"input/dualsense0 input/ps5_pad\"\n"
    "SUBSYSTEM==\"hidraw\", ATTRS{idVendor}==\"054c\", ATTRS{idProduct}==\"0ce6\", "
    "MODE=\"0660\", GROUP=\"input\", TAG+=\"uaccess\", TAG+=\"dualsense-hid\"\n"
    "\n"
    "# Android ADB & Fastboot over USB-C (Google Pixel 18d1:4ee* / d00*)\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"18d1\", ATTRS{idProduct}==\"4ee*\", "
    "ACTION!=\"remove\", MODE=\"0666\", OWNER=\"root\", GROUP=\"plugdev\", "
    "TAG+=\"uaccess\", TAG+=\"android-adb\", SYMLINK+=\"android_adb\"\n"
    "SUBSYSTEM==\"usb\", ATTRS{idVendor}==\"18d1\", ATTRS{idProduct}==\"d00*\", "
    "ACTION!=\"remove\", MODE=\"0660\", GROUP=\"plugdev\", "
    "TAG+=\"uaccess\", TAG+=\"android-fastboot\", SYMLINK+=\"android_fastboot\"\n"
    "\n"
    "# USB-C Power Delivery / Type-C Port Controller (exclude virtual/test ports)\n"
    "SUBSYSTEM==\"typec\", KERNEL==\"port*\", DRIVER!=\"virtual*\", "
    "MODE=\"0664\", GROUP=\"usbc\", TAG+=\"kira-usbc\", SYMLINK+=\"usbc/port_active\"\n"
    "\n"
    "# DRM GPU render & card nodes (AMD 0x1002, Intel 0x8086, NVIDIA 0x10de)\n"
    "SUBSYSTEM==\"drm\", KERNEL==\"renderD*\", MODE=\"0666\", GROUP=\"render\", "
    "TAG+=\"uaccess\", TAG+=\"kira-gpu-render\", SYMLINK+=\"dri/kira_render\"\n"
    "SUBSYSTEM==\"drm\", KERNEL==\"card*\", ATTRS{vendor}!=\"0x1234\", "
    "MODE=\"0660\", GROUP=\"video\", TAG+=\"uaccess\", TAG+=\"kira-gpu-kms\"\n"
    "\n"
    "# Multi-rule ENV-based policy: all gamepads get low-latency seat tag\n"
    "ENV{KIRA_HW_CLASS}==\"gamepad\", TAG+=\"seat-gamepad\", TAG+=\"uaccess\"\n";

static void test_glob_matching(void)
{
    assert(kira_udev_glob_match("renderD*", "renderD128"));
    assert(kira_udev_glob_match("renderD*", "renderD"));
    assert(!kira_udev_glob_match("renderD*", "card0"));
    assert(kira_udev_glob_match("*gamepad*", "kira_gamepad0"));
    assert(kira_udev_glob_match("0b1?", "0b12"));
    assert(!kira_udev_glob_match("0b1?", "0b123"));
    assert(kira_udev_glob_match("*a*b*c*", "xxayybyyzc"));
    assert(kira_udev_glob_match("exact", "exact"));
    assert(!kira_udev_glob_match("exact", "exact2"));
    assert(kira_udev_glob_match("*", ""));
}

static void test_steam_controller(const kira_udev_ruleset_t *rs)
{
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;

    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "ACTION", "add") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idVendor}", "28de") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idProduct}", "1142") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 3U); /* base gamepad + steam rule + ENV rule */
    assert(res.has_mode && res.mode == 0660U);
    assert(res.has_owner && strcmp(res.owner, "kira") == 0);
    assert(res.has_group && strcmp(res.group, "input") == 0);

    /* Multi-rule TAG+= accumulation with deduplication of "uaccess" */
    assert(res.tag_count == 4U);
    assert(kira_udev_result_has_tag(&res, "kira-hw"));
    assert(kira_udev_result_has_tag(&res, "uaccess"));
    assert(kira_udev_result_has_tag(&res, "steam-input"));
    assert(kira_udev_result_has_tag(&res, "seat-gamepad"));

    assert(res.symlink_count == 1U);
    assert(kira_udev_result_has_symlink(&res, "kira_gamepad0"));
    assert(strcmp(kira_udev_result_get_env(&res, "KIRA_HW_CLASS"), "gamepad") == 0);
}

static void test_xbox_and_dualsense(const kira_udev_ruleset_t *rs)
{
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;

    /* Xbox Series X|S controller matched via wildcard 0b1* */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idVendor}", "045e") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idProduct}", "0b12") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 3U);
    assert(res.has_mode && res.mode == 0660U);
    assert(strcmp(res.group, "input") == 0);
    assert(kira_udev_result_has_tag(&res, "xpadneo"));
    assert(kira_udev_result_has_tag(&res, "seat-gamepad"));
    assert(kira_udev_result_has_symlink(&res, "input/xbox_series"));

    /* Sony DualSense (PS5) with space-separated multiple SYMLINK+= entries */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idVendor}", "054c") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idProduct}", "0ce6") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 3U);
    assert(res.has_mode && res.mode == 0660U);
    assert(kira_udev_result_has_tag(&res, "dualsense"));
    assert(kira_udev_result_has_tag(&res, "uaccess"));
    assert(res.symlink_count == 2U);
    assert(kira_udev_result_has_symlink(&res, "input/dualsense0"));
    assert(kira_udev_result_has_symlink(&res, "input/ps5_pad"));
}

static void test_android_adb_and_negation(const kira_udev_ruleset_t *rs)
{
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;

    /* Android Pixel ADB add event -> matches 4ee* and ACTION!="remove" */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "ACTION", "add") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idVendor}", "18d1") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{idProduct}", "4ee7") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 1U);
    assert(res.has_mode && res.mode == 0666U);
    assert(res.has_owner && strcmp(res.owner, "root") == 0);
    assert(res.has_group && strcmp(res.group, "plugdev") == 0);
    assert(kira_udev_result_has_tag(&res, "android-adb"));
    assert(kira_udev_result_has_tag(&res, "uaccess"));
    assert(kira_udev_result_has_symlink(&res, "android_adb"));

    /* Same device with ACTION=="remove" -> rejected by ACTION!="remove" */
    assert(kira_udev_dev_props_set(&dev, "ACTION", "remove") == KIRA_UDEV_OK);
    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 0U);
    assert(!res.has_mode);
    assert(res.tag_count == 0U);

    /* USB-C Type-C port controller: physical driver matches, virtual* rejected */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "typec") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "KERNEL", "port0") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "DRIVER", "ucsi_acpi") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 1U);
    assert(res.mode == 0664U);
    assert(strcmp(res.group, "usbc") == 0);
    assert(kira_udev_result_has_tag(&res, "kira-usbc"));

    assert(kira_udev_dev_props_set(&dev, "DRIVER", "virtual_tcpm") == KIRA_UDEV_OK);
    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 0U);
}

static void test_drm_gpu_rules(const kira_udev_ruleset_t *rs)
{
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;

    /* DRM renderD128 node */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "drm") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "KERNEL", "renderD128") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{vendor}", "0x1002") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 1U);
    assert(res.has_mode && res.mode == 0666U);
    assert(strcmp(res.group, "render") == 0);
    assert(kira_udev_result_has_tag(&res, "kira-gpu-render"));
    assert(kira_udev_result_has_symlink(&res, "dri/kira_render"));

    /* DRM card0 AMD GPU (0x1002 != 0x1234 -> matches) */
    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "drm") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "KERNEL", "card0") == KIRA_UDEV_OK);
    assert(kira_udev_dev_props_set(&dev, "ATTRS{vendor}", "0x1002") == KIRA_UDEV_OK);

    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 1U);
    assert(res.mode == 0660U);
    assert(strcmp(res.group, "video") == 0);
    assert(kira_udev_result_has_tag(&res, "kira-gpu-kms"));

    /* QEMU bochs/virtio dummy vendor 0x1234 rejected by ATTRS{vendor}!="0x1234" */
    assert(kira_udev_dev_props_set(&dev, "ATTRS{vendor}", "0x1234") == KIRA_UDEV_OK);
    assert(kira_udev_eval_rules(rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 0U);
}

static void test_overrides_and_errors(void)
{
    kira_udev_ruleset_t rs;
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;
    uint32_t err_line = 0U;

    const char *override_rules =
        "# Test = vs += vs := and line continuation\n"
        "SUBSYSTEM==\"usb\", \\\n"
        "  MODE=\"0600\", GROUP:=\"locked\", TAG+=\"t1\", SYMLINK+=\"s1\"\n"
        "SUBSYSTEM==\"usb\", MODE=\"0660\", GROUP=\"ignored\", TAG+=\"t2\", SYMLINK+=\"s2\"\n"
        "SUBSYSTEM==\"usb\", TAG+=\"t3\" # trailing comment\n";

    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, override_rules, &err_line) == KIRA_UDEV_OK);
    assert(rs.rule_count == 3U);

    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_eval_rules(&rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 3U);
    assert(res.mode == 0660U);
    assert(strcmp(res.group, "locked") == 0); /* := prevented overwrite */
    assert(res.tag_count == 3U);
    assert(kira_udev_result_has_tag(&res, "t1"));
    assert(kira_udev_result_has_tag(&res, "t2"));
    assert(kira_udev_result_has_tag(&res, "t3"));
    assert(res.symlink_count == 2U);
    assert(kira_udev_result_has_symlink(&res, "s1"));
    assert(kira_udev_result_has_symlink(&res, "s2"));

    /* Syntax error reporting */
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\"\nBROKEN_LINE\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    assert(err_line == 2U);

    /* Invalid octal mode detection */
    uint32_t m = 0U;
    assert(kira_udev_parse_octal_mode("0660", &m) == KIRA_UDEV_OK && m == 0660U);
    assert(kira_udev_parse_octal_mode("0777", &m) == KIRA_UDEV_OK && m == 0777U);
    assert(kira_udev_parse_octal_mode("0888", &m) == KIRA_UDEV_ERR_INVALID_MODE);
    assert(kira_udev_parse_octal_mode("", &m) == KIRA_UDEV_ERR_INVALID_MODE);
}

static void test_adversarial_hardening(void)
{
    kira_udev_ruleset_t rs;
    kira_udev_dev_props_t dev;
    kira_udev_result_t res;
    uint32_t err_line = 0U;
    uint32_t m = 0U;

    /* 1. Cap octal mode at 0777U (reject SUID/SGID/sticky like 4777, 2755, 1777) */
    assert(kira_udev_parse_octal_mode("4777", &m) == KIRA_UDEV_ERR_INVALID_MODE);
    assert(kira_udev_parse_octal_mode("2755", &m) == KIRA_UDEV_ERR_INVALID_MODE);
    assert(kira_udev_parse_octal_mode("1777", &m) == KIRA_UDEV_ERR_INVALID_MODE);

    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", MODE=\"4777\"\n",
                                 &err_line) == KIRA_UDEV_ERR_INVALID_MODE);
    assert(err_line == 1U);

    /* 2. Reject '..', leading '/', and control chars in SYMLINK */
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", SYMLINK+=\"../../pwn\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", SYMLINK+=\"/etc/shadow\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", SYMLINK+=\"ok ../../pwn\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", SYMLINK+=\"bad\x1f" "link\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);

    /* 3. Reject '..', leading '/', and control chars in ATTRS{...}, OWNER, GROUP */
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "ATTRS{../../etc/passwd}==\"root\", MODE=\"0660\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "ATTRS{/etc/passwd}==\"root\", MODE=\"0660\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", OWNER=\"../root\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", OWNER=\"/root\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);
    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, "SUBSYSTEM==\"usb\", GROUP=\"wheel\x7f\"\n",
                                 &err_line) == KIRA_UDEV_ERR_SYNTAX);

    /* 4. '# comment \' trailing-backslash must NOT swallow the next active rule */
    const char *comment_cont_rules =
        "# comment ending with backslash \\\n"
        "SUBSYSTEM==\"usb\", MODE=\"0660\", TAG+=\"after-comment\"\n"
        "   # indented comment with backslash \\\n"
        "SUBSYSTEM==\"usb\", TAG+=\"second-active\"\n";

    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, comment_cont_rules, &err_line) == KIRA_UDEV_OK);
    assert(rs.comments_skipped == 2U);
    assert(rs.rule_count == 2U);

    kira_udev_dev_props_init(&dev);
    assert(kira_udev_dev_props_set(&dev, "SUBSYSTEM", "usb") == KIRA_UDEV_OK);
    assert(kira_udev_eval_rules(&rs, &dev, &res) == KIRA_UDEV_OK);
    assert(res.matched_rules == 2U);
    assert(res.has_mode && res.mode == 0660U);
    assert(kira_udev_result_has_tag(&res, "after-comment"));
    assert(kira_udev_result_has_tag(&res, "second-active"));
}

int main(void)
{
    kira_udev_ruleset_t rs;
    uint32_t err_line = 0U;

    test_glob_matching();

    kira_udev_ruleset_init(&rs);
    assert(kira_udev_parse_rules(&rs, KIRA_HW_RULES, &err_line) == KIRA_UDEV_OK);
    assert(rs.rule_count == 15U);
    assert(rs.comments_skipped >= 7U);

    test_steam_controller(&rs);
    test_xbox_and_dualsense(&rs);
    test_android_adb_and_negation(&rs);
    test_drm_gpu_rules(&rs);
    test_overrides_and_errors();
    test_adversarial_hardening();

    printf("PASS: test_udev_rules (15 hw rules, Steam/Xbox/DualSense/ADB/USB-C/DRM, globs, !=, TAG+=, ENV, adversarial hardening)\n");
    return 0;
}
