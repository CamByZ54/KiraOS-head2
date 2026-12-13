#define _GNU_SOURCE

#include "kira_gaming.h"
#include "kira_wayland_seat.h"
#include "kira_waydroid.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

_Static_assert(sizeof(kira_wd_binderfs_dev_t) == 264U,
               "kira_wd_binderfs_dev_t must be exactly 264 bytes");

/* =========================================================================
 * 1. M5 Waydroid Dynamic BINDER_CTL_ADD Allocator Adversarial Tests
 * ========================================================================= */

static void test_m5_waydroid_binder_name_validation(void) {
    /* Constants & ioctl ABI checks */
    CHECK(KIRA_WD_MAX_BINDER_NODES == 8U, "KIRA_WD_MAX_BINDER_NODES == 8");
    CHECK(KIRA_WD_BINDER_NAME_MAX == 32U, "KIRA_WD_BINDER_NAME_MAX == 32");
    CHECK(_IOC_TYPE(KIRA_BINDER_CTL_ADD) == 'b', "KIRA_BINDER_CTL_ADD ioctl type 'b'");
    CHECK(_IOC_NR(KIRA_BINDER_CTL_ADD) == 1, "KIRA_BINDER_CTL_ADD ioctl nr 1");
    CHECK(_IOC_SIZE(KIRA_BINDER_CTL_ADD) == sizeof(kira_wd_binderfs_dev_t),
          "KIRA_BINDER_CTL_ADD ioctl payload size == 264");

    /* Valid binder names */
    CHECK(kira_wd_validate_binder_name("kira-binder0") == 0,
          "valid name: kira-binder0");
    CHECK(kira_wd_validate_binder_name("anbox_hwbinder") == 0,
          "valid name: anbox_hwbinder");
    CHECK(kira_wd_validate_binder_name("A1") == 0, "valid name: A1");
    CHECK(kira_wd_validate_binder_name("z") == 0, "valid single-char name");
    CHECK(kira_wd_validate_binder_name("0_-Z9") == 0,
          "valid name with digits, underscore, hyphen");

    /* Exact boundary: 31 chars valid, 32 chars rejected, 63 chars rejected */
    char boundary[64];
    memset(boundary, 'k', KIRA_WD_BINDER_NAME_MAX - 1U);
    boundary[KIRA_WD_BINDER_NAME_MAX - 1U] = '\0';
    CHECK(kira_wd_validate_binder_name(boundary) == 0,
          "valid 31-char boundary name");

    boundary[KIRA_WD_BINDER_NAME_MAX - 1U] = 'x';
    boundary[KIRA_WD_BINDER_NAME_MAX] = '\0';
    CHECK(kira_wd_validate_binder_name(boundary) == -EINVAL,
          "reject 32-char boundary name");

    memset(boundary, 'a', sizeof(boundary) - 1U);
    boundary[sizeof(boundary) - 1U] = '\0';
    CHECK(kira_wd_validate_binder_name(boundary) == -EINVAL,
          "reject 63-char overlong name");

    /* Adversarial invalid names: NULL, empty, traversal, slashes, metachars, ctrl */
    const char *bad_names[] = {
        NULL,
        "",
        ".",
        "..",
        "../escape",
        "../../etc/passwd",
        "foo/bar",
        "/dev/binder",
        "foo..bar",
        "binder.0",
        "bad;id",
        "bad$(id)",
        "bad|cat",
        "bad`id`",
        "bad name",
        "bad\tname",
        "bad\nname",
        "bad\rname",
        "bad\x01name",
        "bad\x7fname",
        "bad\x80name",
        "bad\\slash",
    };
    for (size_t i = 0U; i < sizeof(bad_names) / sizeof(bad_names[0]); ++i) {
        CHECK(kira_wd_validate_binder_name(bad_names[i]) == -EINVAL,
              "reject invalid binder node name");
    }
}

static void test_m5_waydroid_binder_ctl_add_adversarial(void) {
    uint32_t major = 0xDEADBEEFU;
    uint32_t minor = 0xCAFEBABEU;

    /* Invalid argument / path / name rejections */
    CHECK(kira_wd_binder_ctl_add(NULL, "kira-binder0", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects NULL ctl_path");
    CHECK(kira_wd_binder_ctl_add("", "kira-binder0", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects empty ctl_path");
    CHECK(kira_wd_binder_ctl_add("/dev/null", NULL, &major, &minor) == -EINVAL,
          "binder_ctl_add rejects NULL node_name");
    CHECK(kira_wd_binder_ctl_add("/dev/null", "", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects empty node_name");
    CHECK(kira_wd_binder_ctl_add("/dev/null", "../evil", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects traversal node_name");
    CHECK(kira_wd_binder_ctl_add("/dev/null", "bad;cmd", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects metachar node_name");
    CHECK(kira_wd_binder_ctl_add("/dev/binderfs/../binder-control",
                                 "kira-binder0", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects traversal in ctl_path");
    CHECK(kira_wd_binder_ctl_add("/tmp/ctl;id",
                                 "kira-binder0", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects shell metachar in ctl_path");
    CHECK(kira_wd_binder_ctl_add("/tmp/ctl\nbad",
                                 "kira-binder0", &major, &minor) == -EINVAL,
          "binder_ctl_add rejects control char in ctl_path");

    /* Non-existent ctl path -> -ENOENT */
    CHECK(kira_wd_binder_ctl_add("/nonexistent/kira_w29_t3_binder_ctl",
                                 "kira-binder0", &major, &minor) == -ENOENT,
          "binder_ctl_add returns -ENOENT for missing path");

    /* Non-binder character device (/dev/null) -> -ENOTTY */
    CHECK(kira_wd_binder_ctl_add("/dev/null", "kira-binder0", &major, &minor) == -ENOTTY,
          "binder_ctl_add returns -ENOTTY for /dev/null");
    CHECK(kira_wd_binder_ctl_add("/dev/null", "kira-binder0", NULL, NULL) == -ENOTTY,
          "binder_ctl_add with NULL out ptrs returns -ENOTTY for /dev/null");

    /* Real filesystem temp regular file + symlink O_NOFOLLOW -> -ELOOP */
    char reg_path[128];
    char sym_path[128];
    char devnull_sym_path[128];
    pid_t pid = getpid();
    snprintf(reg_path, sizeof(reg_path), "/tmp/kira_w29_t3_reg_%ld", (long)pid);
    snprintf(sym_path, sizeof(sym_path), "/tmp/kira_w29_t3_sym_%ld", (long)pid);
    snprintf(devnull_sym_path, sizeof(devnull_sym_path),
             "/tmp/kira_w29_t3_devnull_sym_%ld", (long)pid);

    (void)unlink(sym_path);
    (void)unlink(devnull_sym_path);
    (void)unlink(reg_path);

    int fd = open(reg_path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    CHECK(fd >= 0, "create temp regular file for non-binder ioctl test");
    if (fd >= 0) {
        (void)close(fd);

        /* Non-binder regular file -> -ENOTTY */
        CHECK(kira_wd_binder_ctl_add(reg_path, "kira-binder0", &major, &minor) == -ENOTTY,
              "binder_ctl_add returns -ENOTTY for non-binder regular file");

        /* Symlink to regular file -> O_NOFOLLOW -> -ELOOP */
        CHECK(symlink(reg_path, sym_path) == 0, "create symlink to regular file");
        CHECK(kira_wd_binder_ctl_add(sym_path, "kira-binder0", &major, &minor) == -ELOOP,
              "binder_ctl_add rejects symlink to regular file with -ELOOP");

        /* Symlink to /dev/null -> O_NOFOLLOW -> -ELOOP */
        CHECK(symlink("/dev/null", devnull_sym_path) == 0, "create symlink to /dev/null");
        CHECK(kira_wd_binder_ctl_add(devnull_sym_path, "kira-binder0", &major, &minor) == -ELOOP,
              "binder_ctl_add rejects symlink to /dev/null with -ELOOP");

        /* Verify out_major/out_minor remained untouched on failures */
        CHECK(major == 0xDEADBEEFU && minor == 0xCAFEBABEU,
              "out_major and out_minor untouched after failed binder_ctl_add");

        (void)unlink(sym_path);
        (void)unlink(devnull_sym_path);
        (void)unlink(reg_path);
    }

    /* Built-in W29 selftest */
    CHECK(kira_wd_w29_selftest() == 0, "kira_wd_w29_selftest() returns 0");
}

/* =========================================================================
 * 2. M5 Wayland Seat Host-Escape Mask & Held-Keys Flush Adversarial Tests
 * ========================================================================= */

static void test_m5_seat_host_escape_mask(void) {
    kira_seat_t seat;
    CHECK(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK,
          "seat init succeeds");
    CHECK(seat.host_escape_mask == KIRA_SEAT_ESC_DEFAULT,
          "default host_escape_mask equals KIRA_SEAT_ESC_DEFAULT");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "held_keys_bitmap initialized to zero");

    /* NULL safety */
    kira_seat_set_host_escape_mask(NULL, 0xFFFFFFFFU);
    CHECK(!kira_seat_is_host_escape(NULL, 125U, 0U),
          "is_host_escape NULL seat returns false");
    CHECK(!kira_seat_is_host_escape(NULL, 15U, KIRA_SEAT_MOD_ALT),
          "is_host_escape NULL seat Alt+Tab returns false");
    CHECK(kira_seat_flush_held_keys(NULL, 1U, 100U) == 0U,
          "flush_held_keys NULL seat returns 0");

    /* Mask sanitization clamps unknown upper bits */
    kira_seat_set_host_escape_mask(&seat, 0xFFFFFFFFU);
    CHECK(seat.host_escape_mask == KIRA_SEAT_ESC_DEFAULT,
          "set_host_escape_mask clamps unknown bits to KIRA_SEAT_ESC_DEFAULT");

    /* Super escape chords never swallowed */
    CHECK(kira_seat_is_host_escape(&seat, 125U, 0U),
          "KEY_LEFTMETA (125) is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 126U, 0U),
          "KEY_RIGHTMETA (126) is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 30U, KIRA_SEAT_MOD_SUPER),
          "Super+A is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 1U, KIRA_SEAT_MOD_SUPER | KIRA_SEAT_MOD_SHIFT),
          "Super+Shift+Esc is host escape");

    /* Alt+Tab escape chords never swallowed */
    CHECK(kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT),
          "Alt+Tab is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT | KIRA_SEAT_MOD_SHIFT),
          "Alt+Shift+Tab is host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, 0U),
          "bare Tab is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_CTRL),
          "Ctrl+Tab is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_SHIFT),
          "Shift+Tab is NOT host escape");

    /* Alt+F4 escape chords never swallowed */
    CHECK(kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT),
          "Alt+F4 is host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, 0U),
          "bare F4 is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_CTRL),
          "Ctrl+F4 is NOT host escape");

    /* Ctrl+Alt escape chords never swallowed */
    CHECK(kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "Ctrl+Alt+W is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 111U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "Ctrl+Alt+Del is host escape");
    CHECK(kira_seat_is_host_escape(&seat, 59U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "Ctrl+Alt+F1 is host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL),
          "Ctrl+W alone is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_ALT),
          "Alt+W alone is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_SHIFT),
          "Shift+W alone is NOT host escape");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, 0U),
          "bare W is NOT host escape");

    /* Selective individual mask bits */
    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_SUPER);
    CHECK(kira_seat_is_host_escape(&seat, 125U, 0U), "SUPER-only allows LeftMeta");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT), "SUPER-only blocks Alt+Tab");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT), "SUPER-only blocks Alt+F4");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "SUPER-only blocks Ctrl+Alt");

    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_ALT_TAB);
    CHECK(!kira_seat_is_host_escape(&seat, 125U, 0U), "ALT_TAB-only blocks LeftMeta");
    CHECK(kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT), "ALT_TAB-only allows Alt+Tab");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT), "ALT_TAB-only blocks Alt+F4");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "ALT_TAB-only blocks Ctrl+Alt");

    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_ALT_F4);
    CHECK(!kira_seat_is_host_escape(&seat, 125U, 0U), "ALT_F4-only blocks LeftMeta");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT), "ALT_F4-only blocks Alt+Tab");
    CHECK(kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT), "ALT_F4-only allows Alt+F4");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "ALT_F4-only blocks Ctrl+Alt");

    kira_seat_set_host_escape_mask(&seat, KIRA_SEAT_ESC_CTRL_ALT);
    CHECK(!kira_seat_is_host_escape(&seat, 125U, 0U), "CTRL_ALT-only blocks LeftMeta");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT), "CTRL_ALT-only blocks Alt+Tab");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT), "CTRL_ALT-only blocks Alt+F4");
    CHECK(kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "CTRL_ALT-only allows Ctrl+Alt");

    /* Disabled mask (0) */
    kira_seat_set_host_escape_mask(&seat, 0U);
    CHECK(!kira_seat_is_host_escape(&seat, 125U, 0U), "mask=0 disables Super");
    CHECK(!kira_seat_is_host_escape(&seat, 15U, KIRA_SEAT_MOD_ALT), "mask=0 disables Alt+Tab");
    CHECK(!kira_seat_is_host_escape(&seat, 62U, KIRA_SEAT_MOD_ALT), "mask=0 disables Alt+F4");
    CHECK(!kira_seat_is_host_escape(&seat, 17U, KIRA_SEAT_MOD_CTRL | KIRA_SEAT_MOD_ALT),
          "mask=0 disables Ctrl+Alt");
}

static void test_m5_seat_held_keys_flush_and_leave_order(void) {
    kira_seat_t seat;
    CHECK(kira_seat_init(&seat, "seat0", KIRA_SEAT_CAP_ALL) == KIRA_SEAT_OK,
          "seat init for flush test");

    kira_seat_rect_t r1 = {0, 0, 1280, 720};
    kira_seat_rect_t r2 = {1280, 0, 1280, 720};
    CHECK(kira_seat_register_surface(&seat, 101U, r1, 10, false) == KIRA_SEAT_OK,
          "register surface 101");
    CHECK(kira_seat_register_surface(&seat, 102U, r2, 20, false) == KIRA_SEAT_OK,
          "register surface 102");
    CHECK(kira_seat_set_keyboard_focus(&seat, 101U) == KIRA_SEAT_OK,
          "focus surface 101");

    /* Press boundary keys in word 0 (0, 17, 63), word 1 (64, 103, 127), plus out-of-range (128, 240) */
    const uint32_t press_keys[] = {0U, 17U, 63U, 64U, 103U, 127U, 128U, 240U};
    for (size_t i = 0U; i < sizeof(press_keys) / sizeof(press_keys[0]); ++i) {
        CHECK(kira_seat_keyboard_key(&seat, press_keys[i],
                                     KIRA_SEAT_STATE_PRESSED,
                                     1000U + (uint32_t)i) == KIRA_SEAT_OK,
              "press key");
    }

    CHECK((seat.held_keys_bitmap[0] & (1ULL << 0U)) != 0ULL, "bit 0 set");
    CHECK((seat.held_keys_bitmap[0] & (1ULL << 17U)) != 0ULL, "bit 17 set");
    CHECK((seat.held_keys_bitmap[0] & (1ULL << 63U)) != 0ULL, "bit 63 set");
    CHECK((seat.held_keys_bitmap[1] & (1ULL << 0U)) != 0ULL, "bit 64 set");
    CHECK((seat.held_keys_bitmap[1] & (1ULL << 39U)) != 0ULL, "bit 103 set");
    CHECK((seat.held_keys_bitmap[1] & (1ULL << 63U)) != 0ULL, "bit 127 set");

    /* Release one key (63) before flush and verify its bit clears */
    CHECK(kira_seat_keyboard_key(&seat, 63U, KIRA_SEAT_STATE_RELEASED, 1020U) == KIRA_SEAT_OK,
          "release key 63");
    CHECK((seat.held_keys_bitmap[0] & (1ULL << 63U)) == 0ULL, "bit 63 cleared after release");

    /* Direct flush_held_keys on surface 101 */
    kira_seat_clear_events(&seat);
    size_t flushed = kira_seat_flush_held_keys(&seat, 101U, 2000U);
    CHECK(flushed == 5U, "direct flush emits 5 remaining held keys");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "bitmap zeroed after direct flush");

    const uint32_t expected_flushed[] = {0U, 17U, 64U, 103U, 127U};
    uint32_t prev_serial = 0U;
    for (size_t i = 0U; i < 5U; ++i) {
        kira_seat_event_t ev;
        CHECK(kira_seat_poll_event(&seat, &ev), "poll synthetic release event");
        CHECK(ev.type == KIRA_SEAT_EVENT_KBD_KEY, "event type is KBD_KEY");
        CHECK(ev.surface_id == 101U, "event targets surface 101");
        CHECK(ev.time_ms == 2000U, "event timestamp matches flush time_ms");
        CHECK(ev.data.kbd_key.keycode == expected_flushed[i], "released keycode matches ascending order");
        CHECK(ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED, "event state is RELEASED");
        CHECK(ev.serial > prev_serial, "event serial strictly monotonic");
        prev_serial = ev.serial;
    }
    CHECK(kira_seat_pending_events(&seat) == 0U, "no extra events after direct flush");

    /* Second flush is a no-op */
    CHECK(kira_seat_flush_held_keys(&seat, 101U, 2001U) == 0U,
          "idempotent second flush returns 0");
    CHECK(kira_seat_pending_events(&seat) == 0U, "no events on second flush");

    /* Flush with surface_id == 0 zeroes bitmap without emitting events */
    CHECK(kira_seat_keyboard_key(&seat, 30U, KIRA_SEAT_STATE_PRESSED, 2100U) == KIRA_SEAT_OK,
          "press key 30 for silent flush");
    kira_seat_clear_events(&seat);
    CHECK(kira_seat_flush_held_keys(&seat, 0U, 2101U) == 1U,
          "flush with surface_id=0 returns count 1");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "flush with surface_id=0 zeroes bitmap");
    CHECK(kira_seat_pending_events(&seat) == 0U,
          "flush with surface_id=0 emits no events");

    /* Focus switch 101 -> 102 flushes held keys BEFORE KBD_LEAVE and KBD_ENTER */
    CHECK(kira_seat_keyboard_key(&seat, 18U, KIRA_SEAT_STATE_PRESSED, 3000U) == KIRA_SEAT_OK,
          "press key 18 on surface 101");
    CHECK(kira_seat_keyboard_key(&seat, 90U, KIRA_SEAT_STATE_PRESSED, 3001U) == KIRA_SEAT_OK,
          "press key 90 on surface 101");
    kira_seat_clear_events(&seat);

    CHECK(kira_seat_set_keyboard_focus(&seat, 102U) == KIRA_SEAT_OK,
          "switch keyboard focus 101 -> 102");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "bitmap zeroed on focus switch");

    kira_seat_event_t ev;
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_KEY &&
          ev.surface_id == 101U &&
          ev.data.kbd_key.keycode == 18U &&
          ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED,
          "focus switch emits synthetic release for key 18 before KBD_LEAVE");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_KEY &&
          ev.surface_id == 101U &&
          ev.data.kbd_key.keycode == 90U &&
          ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED,
          "focus switch emits synthetic release for key 90 before KBD_LEAVE");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_LEAVE &&
          ev.surface_id == 101U,
          "KBD_LEAVE emitted for 101 after synthetic releases");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_ENTER &&
          ev.surface_id == 102U,
          "KBD_ENTER emitted for 102 after KBD_LEAVE");

    /* Focus clear (102 -> 0) flushes held keys before KBD_LEAVE */
    CHECK(kira_seat_keyboard_key(&seat, 45U, KIRA_SEAT_STATE_PRESSED, 4000U) == KIRA_SEAT_OK,
          "press key 45 on surface 102");
    kira_seat_clear_events(&seat);
    CHECK(kira_seat_set_keyboard_focus(&seat, 0U) == KIRA_SEAT_OK,
          "clear keyboard focus to 0");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "bitmap zeroed on focus clear");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_KEY &&
          ev.surface_id == 102U &&
          ev.data.kbd_key.keycode == 45U &&
          ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED,
          "focus clear emits synthetic release for key 45 before KBD_LEAVE");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_LEAVE &&
          ev.surface_id == 102U,
          "KBD_LEAVE emitted for 102 on focus clear");

    /* Surface unregister flushes held keys before KBD_LEAVE */
    CHECK(kira_seat_set_keyboard_focus(&seat, 102U) == KIRA_SEAT_OK,
          "re-focus surface 102");
    CHECK(kira_seat_keyboard_key(&seat, 72U, KIRA_SEAT_STATE_PRESSED, 5000U) == KIRA_SEAT_OK,
          "press key 72 on surface 102");
    kira_seat_clear_events(&seat);
    CHECK(kira_seat_unregister_surface(&seat, 102U) == KIRA_SEAT_OK,
          "unregister focused surface 102");
    CHECK(seat.held_keys_bitmap[0] == 0ULL && seat.held_keys_bitmap[1] == 0ULL,
          "bitmap zeroed on surface unregister");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_KEY &&
          ev.surface_id == 102U &&
          ev.data.kbd_key.keycode == 72U &&
          ev.data.kbd_key.state == KIRA_SEAT_STATE_RELEASED,
          "unregister emits synthetic release for key 72 before KBD_LEAVE");
    CHECK(kira_seat_poll_event(&seat, &ev) &&
          ev.type == KIRA_SEAT_EVENT_KBD_LEAVE &&
          ev.surface_id == 102U,
          "KBD_LEAVE emitted for 102 on unregister");

    /* Built-in W29 freeform selftest */
    CHECK(kira_seat_freeform_w29_selftest() == 0,
          "kira_seat_freeform_w29_selftest() returns 0");
}

/* =========================================================================
 * 3. Gaming Shader Cache Path Hardening Adversarial Tests
 * ========================================================================= */

static void test_gaming_shader_cache_path_adversarial(void) {
    /* Rejected paths: NULL, empty, relative, traversal, /tmp, /var/tmp, ctrl chars */
    const char *bad_paths[] = {
        NULL,
        "",
        "cache/shaders",
        "./mesa_shader_cache",
        "../escape",
        "shaders",
        "/tmp",
        "/tmp/",
        "/tmp/cache",
        "/tmp/shader_cache",
        "//tmp/cache",
        "///tmp/cache",
        "/var/tmp",
        "/var/tmp/",
        "/var/tmp/dxvk_cache",
        "//var/tmp/dxvk_cache",
        "/home/kira/.cache/../etc",
        "/home/kira/..",
        "/..",
        "/../escape",
        "/home/kira/.cache/kira/../../etc/passwd",
        "/home/kira/.cache/\nshaders",
        "/home/kira/.cache/\tshaders",
        "/home/kira/.cache/\x01shaders",
        "/home/kira/.cache/\x7fshaders",
    };
    for (size_t i = 0U; i < sizeof(bad_paths) / sizeof(bad_paths[0]); ++i) {
        CHECK(kira_gaming_validate_shader_cache_path(bad_paths[i]) == -EINVAL,
              "reject unsafe shader cache path");
    }

    /* Accepted paths */
    CHECK(kira_gaming_validate_shader_cache_path("/home/kira/.cache/kira/shaders") == 0,
          "accept /home/kira/.cache/kira/shaders");
    CHECK(kira_gaming_validate_shader_cache_path("/home/kira/.cache/mesa_shader_cache") == 0,
          "accept /home/kira/.cache/mesa_shader_cache");
    CHECK(kira_gaming_validate_shader_cache_path("/var/cache/kira/shaders/1001") == 0,
          "accept /var/cache/kira/shaders/1001");
    CHECK(kira_gaming_validate_shader_cache_path("/tmpfs/kira/shaders") == 0,
          "accept /tmpfs/kira/shaders (not /tmp prefix)");
    CHECK(kira_gaming_validate_shader_cache_path("/var/tmpfs/shaders") == 0,
          "accept /var/tmpfs/shaders (not /var/tmp prefix)");
    CHECK(kira_gaming_validate_shader_cache_path("/home/kira/.cache/kira..shaders") == 0,
          "accept non-traversal double-dot filename");

    /* Symlink rejection (-ELOOP) outside /tmp (using /dev/shm if writable) */
    char shm_sym[128];
    snprintf(shm_sym, sizeof(shm_sym), "/dev/shm/kira_w29_t3_shader_sym_%ld",
             (long)getpid());
    (void)unlink(shm_sym);
    if (symlink("/home/kira/.cache/kira/shaders", shm_sym) == 0) {
        CHECK(kira_gaming_validate_shader_cache_path(shm_sym) == -ELOOP,
              "reject symlink shader cache path with -ELOOP");
        (void)unlink(shm_sym);
    }

    /* Built-in W29 gaming selftest */
    CHECK(kira_gaming_w29_selftest() == 0, "kira_gaming_w29_selftest() returns 0");
}

int main(void) {
    test_m5_waydroid_binder_name_validation();
    test_m5_waydroid_binder_ctl_add_adversarial();
    test_m5_seat_host_escape_mask();
    test_m5_seat_held_keys_flush_and_leave_order();
    test_gaming_shader_cache_path_adversarial();

    printf("test_w29_t3: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
