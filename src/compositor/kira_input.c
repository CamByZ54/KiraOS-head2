#include "kira_input.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Linux input-event-codes.h key/button/axis constants */
#define KIRA_BTN_LEFT           0x110U /* 272 */
#define KIRA_BTN_RIGHT          0x111U /* 273 */
#define KIRA_BTN_MIDDLE         0x112U /* 274 */

#define KIRA_BTN_JOYSTICK       0x120U /* 288 */
#define KIRA_BTN_THUMB          0x121U /* 289 */
#define KIRA_BTN_GAMEPAD        0x130U /* 304 (BTN_SOUTH / BTN_A) */
#define KIRA_BTN_EAST           0x131U /* 305 (BTN_B) */
#define KIRA_BTN_NORTH          0x133U /* 307 (BTN_X) */
#define KIRA_BTN_WEST           0x134U /* 308 (BTN_Y) */
#define KIRA_BTN_TL             0x136U /* 310 */
#define KIRA_BTN_TR             0x137U /* 311 */
#define KIRA_BTN_SELECT         0x13AU /* 314 */
#define KIRA_BTN_START          0x13BU /* 315 */
#define KIRA_BTN_MODE           0x13CU /* 316 */
#define KIRA_BTN_THUMBL         0x13DU /* 317 */
#define KIRA_BTN_THUMBR         0x13EU /* 318 */
#define KIRA_BTN_DPAD_UP        0x220U /* 544 */

#define KIRA_BTN_TOOL_FINGER    0x145U /* 325 */
#define KIRA_BTN_TOUCH          0x14AU /* 330 */
#define KIRA_BTN_TOOL_DOUBLETAP 0x14DU /* 333 */

#define KIRA_REL_X              0x00U
#define KIRA_REL_Y              0x01U

#define KIRA_ABS_X              0x00U
#define KIRA_ABS_Y              0x01U
#define KIRA_ABS_MT_POSITION_X  0x35U
#define KIRA_ABS_MT_POSITION_Y  0x36U

#define KIRA_PROP_POINTER       0x00U
#define KIRA_PROP_BUTTONPAD     0x02U

/* Common USB/Bluetooth vendor IDs for gamepad family identification */
#define KIRA_VID_MICROSOFT      0x045EU
#define KIRA_VID_SONY           0x054CU
#define KIRA_VID_NINTENDO       0x057EU
#define KIRA_VID_VALVE          0x28DEU
#define KIRA_VID_8BITDO         0x2DC8U

static bool is_hex_digit(char c) {
    return isxdigit((unsigned char)c) != 0;
}

static bool ci_contains(const char *haystack, const char *needle) {
    if (haystack == NULL || needle == NULL || needle[0] == '\0') {
        return false;
    }
    size_t nlen = strlen(needle);
    for (size_t i = 0; haystack[i] != '\0'; i++) {
        size_t j = 0;
        while (j < nlen && haystack[i + j] != '\0' &&
               tolower((unsigned char)haystack[i + j]) ==
               tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) {
            return true;
        }
    }
    return false;
}

static void copy_trimmed(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    while (*src == ' ' || *src == '\t') {
        src++;
    }
    size_t len = strlen(src);
    while (len > 0 && (src[len - 1] == '\r' || src[len - 1] == '\n' ||
                       src[len - 1] == ' '  || src[len - 1] == '\t')) {
        len--;
    }
    if (len >= dst_size) {
        len = dst_size - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Parses a Linux /proc/bus/input/devices hex bitmap line (most-significant word first)
 * into a little-endian word array where words[0] holds bits 0..63. */
static void parse_bitmap(const char *hex_str, uint64_t *words, size_t max_words) {
    if (words == NULL || max_words == 0) {
        return;
    }
    memset(words, 0, max_words * sizeof(uint64_t));
    if (hex_str == NULL) {
        return;
    }

    uint64_t parsed[32];
    size_t count = 0;
    const char *p = hex_str;

    while (*p != '\0' && count < 32) {
        while (*p != '\0' && !is_hex_digit(*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *end = NULL;
        unsigned long long val = strtoull(p, &end, 16);
        if (end == p) {
            break;
        }
        parsed[count++] = (uint64_t)val;
        p = end;
    }

    /* Kernel outputs highest word first; reverse so words[0] = lowest 64 bits. */
    for (size_t i = 0; i < count; i++) {
        size_t dst_idx = count - 1U - i;
        if (dst_idx < max_words) {
            words[dst_idx] = parsed[i];
        }
    }
}

static bool parse_uint16_kv(const char *line, const char *key, uint16_t *out) {
    const char *pos = strstr(line, key);
    if (pos == NULL) {
        return false;
    }
    pos += strlen(key);
    char *end = NULL;
    unsigned long val = strtoul(pos, &end, 16);
    if (end == pos) {
        return false;
    }
    *out = (uint16_t)(val & 0xFFFFUL);
    return true;
}

static bool parse_nonneg_suffix(const char *tok, size_t prefix_len, int32_t *out) {
    const char *digits = tok + prefix_len;
    if (*digits == '\0' || !isdigit((unsigned char)*digits)) {
        return false;
    }
    char *end = NULL;
    long val = strtol(digits, &end, 10);
    if (end == digits || *end != '\0' || val < 0 || val > 65535L) {
        return false;
    }
    *out = (int32_t)val;
    return true;
}

static void parse_handlers(const char *value, kira_input_device_t *dev) {
    copy_trimmed(dev->handlers, sizeof(dev->handlers), value);

    const char *p = dev->handlers;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        const char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') {
            p++;
        }
        size_t tlen = (size_t)(p - start);
        char tok[32];
        if (tlen >= sizeof(tok)) {
            tlen = sizeof(tok) - 1U;
        }
        memcpy(tok, start, tlen);
        tok[tlen] = '\0';

        if (strcmp(tok, "kbd") == 0) {
            dev->has_kbd_handler = true;
        } else if (strncmp(tok, "mouse", 5) == 0) {
            int32_t dummy = 0;
            if (parse_nonneg_suffix(tok, 5, &dummy)) {
                dev->has_mouse_handler = true;
            }
        } else if (strncmp(tok, "js", 2) == 0) {
            int32_t js_idx = -1;
            if (parse_nonneg_suffix(tok, 2, &js_idx)) {
                dev->has_js_handler = true;
                if (dev->js_num < 0) {
                    dev->js_num = js_idx;
                }
            }
        } else if (strncmp(tok, "event", 5) == 0) {
            int32_t ev_idx = -1;
            if (parse_nonneg_suffix(tok, 5, &ev_idx) && dev->event_num < 0) {
                dev->event_num = ev_idx;
                (void)snprintf(dev->event_path, sizeof(dev->event_path),
                               "/dev/input/event%d", (int)ev_idx);
            }
        }
    }
}

static void reset_device(kira_input_device_t *dev) {
    memset(dev, 0, sizeof(*dev));
    dev->event_num = -1;
    dev->js_num = -1;
}

static bool has_ev(const kira_input_device_t *dev, uint32_t ev) {
    return ev < 64U && ((dev->ev_bits >> ev) & 1ULL) != 0ULL;
}

static uint32_t count_standard_keyboard_keys(const kira_input_device_t *dev) {
    /* Count set bits in Linux KEY_ESC (1) through KEY_CAPSLOCK (58) */
    uint32_t count = 0;
    for (uint32_t bit = 1U; bit <= 58U; bit++) {
        if (kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, bit)) {
            count++;
        }
    }
    return count;
}

bool kira_input_bitmap_test(const uint64_t *words, size_t word_count, uint32_t bit) {
    if (words == NULL) {
        return false;
    }
    size_t idx = (size_t)(bit / 64U);
    uint32_t shift = bit % 64U;
    if (idx >= word_count) {
        return false;
    }
    return ((words[idx] >> shift) & 1ULL) != 0ULL;
}

kira_input_type_t kira_input_classify(const kira_input_device_t *dev) {
    if (dev == NULL) {
        return KIRA_INPUT_OTHER;
    }

    bool ev_key = has_ev(dev, KIRA_EV_KEY);
    bool ev_rel = has_ev(dev, KIRA_EV_REL);
    bool ev_abs = has_ev(dev, KIRA_EV_ABS);

    /* 1. Gamepad / Joystick: standard gamepad/joystick buttons or jsN handler */
    bool has_gamepad_btns =
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_GAMEPAD) ||
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_EAST) ||
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_NORTH) ||
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_WEST) ||
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_JOYSTICK) ||
        kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS, KIRA_BTN_DPAD_UP);

    if ((ev_key && has_gamepad_btns) || (dev->has_js_handler && (ev_key || ev_abs))) {
        return KIRA_INPUT_GAMEPAD;
    }

    /* 2. Touchpad: absolute pointer with finger/touch + click/tap or buttonpad prop */
    bool has_finger = kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS,
                                             KIRA_BTN_TOOL_FINGER);
    bool has_touch = kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS,
                                            KIRA_BTN_TOUCH);
    bool has_doubletap = kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS,
                                                KIRA_BTN_TOOL_DOUBLETAP);
    bool has_left = kira_input_bitmap_test(dev->key_bits, KIRA_INPUT_KEY_WORDS,
                                           KIRA_BTN_LEFT);
    bool has_abs_xy = (((dev->abs_bits >> KIRA_ABS_X) & 1ULL) != 0ULL &&
                       ((dev->abs_bits >> KIRA_ABS_Y) & 1ULL) != 0ULL) ||
                      (((dev->abs_bits >> KIRA_ABS_MT_POSITION_X) & 1ULL) != 0ULL &&
                       ((dev->abs_bits >> KIRA_ABS_MT_POSITION_Y) & 1ULL) != 0ULL);
    bool prop_buttonpad = ((dev->prop_bits >> KIRA_PROP_BUTTONPAD) & 1ULL) != 0ULL;
    bool prop_pointer = ((dev->prop_bits >> KIRA_PROP_POINTER) & 1ULL) != 0ULL;

    if (ev_key && ev_abs &&
        (has_finger ||
         (has_touch && (has_left || has_doubletap || prop_buttonpad || prop_pointer)) ||
         (prop_buttonpad && has_abs_xy))) {
        return KIRA_INPUT_TOUCHPAD;
    }

    /* 3. Mouse: left button with relative axes or mouseN handler */
    bool has_rel_xy = ((dev->rel_bits >> KIRA_REL_X) & 1ULL) != 0ULL &&
                      ((dev->rel_bits >> KIRA_REL_Y) & 1ULL) != 0ULL;
    if ((ev_key && has_left && (ev_rel || has_rel_xy || dev->has_mouse_handler)) ||
        (dev->has_mouse_handler && ev_rel)) {
        return KIRA_INPUT_MOUSE;
    }

    /* 4. Keyboard: EV_KEY with substantial alphanumeric key coverage
     * (filters out Power Button / Sleep Button / consumer media keys that only
     *  expose a handful of high-numbered keys despite having the kbd handler). */
    if (ev_key && count_standard_keyboard_keys(dev) >= 20U) {
        return KIRA_INPUT_KEYBOARD;
    }

    return KIRA_INPUT_OTHER;
}

kira_input_gamepad_family_t kira_input_classify_gamepad(const kira_input_device_t *dev) {
    if (dev == NULL || dev->type != KIRA_INPUT_GAMEPAD) {
        return KIRA_GAMEPAD_NONE;
    }

    /* Sony DualSense (PS5: 0x0CE6, DualSense Edge: 0x0DF2) vs DualShock (PS4/PS3) */
    if (dev->vendor == KIRA_VID_SONY) {
        if (dev->product == 0x0CE6U || dev->product == 0x0DF2U ||
            ci_contains(dev->name, "DualSense")) {
            return KIRA_GAMEPAD_DUALSENSE;
        }
        return KIRA_GAMEPAD_DUALSHOCK;
    }

    if (dev->vendor == KIRA_VID_MICROSOFT || ci_contains(dev->name, "Xbox") ||
        ci_contains(dev->name, "X-Box")) {
        return KIRA_GAMEPAD_XBOX;
    }

    if (dev->vendor == KIRA_VID_NINTENDO || ci_contains(dev->name, "Nintendo") ||
        ci_contains(dev->name, "Joy-Con") || ci_contains(dev->name, "Pro Controller")) {
        return KIRA_GAMEPAD_NINTENDO;
    }

    if (dev->vendor == KIRA_VID_VALVE || ci_contains(dev->name, "Steam")) {
        return KIRA_GAMEPAD_STEAM;
    }

    if (ci_contains(dev->name, "DualSense")) {
        return KIRA_GAMEPAD_DUALSENSE;
    }
    if (ci_contains(dev->name, "DualShock") || ci_contains(dev->name, "PLAYSTATION")) {
        return KIRA_GAMEPAD_DUALSHOCK;
    }

    return KIRA_GAMEPAD_GENERIC;
}

static void commit_device(kira_input_device_t *cur, bool *has_data, kira_input_list_t *out) {
    if (!(*has_data)) {
        return;
    }
    cur->type = kira_input_classify(cur);
    cur->gamepad_family = kira_input_classify_gamepad(cur);
    out->total_found++;
    if (out->count < KIRA_INPUT_MAX_DEVICES) {
        out->devices[out->count++] = *cur;
    }
    reset_device(cur);
    *has_data = false;
}

static void parse_line(const char *line,
                       kira_input_device_t *cur,
                       bool *has_data,
                       kira_input_list_t *out) {
    /* Strip leading spaces */
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    if (*line == '\0' || *line == '\n' || *line == '\r') {
        commit_device(cur, has_data, out);
        return;
    }

    if (strncmp(line, "I: ", 3) == 0) {
        /* If a new stanza starts without a separating blank line, flush prior */
        if (*has_data) {
            commit_device(cur, has_data, out);
        }
        *has_data = true;
        (void)parse_uint16_kv(line, "Bus=", &cur->bus);
        (void)parse_uint16_kv(line, "Vendor=", &cur->vendor);
        (void)parse_uint16_kv(line, "Product=", &cur->product);
        (void)parse_uint16_kv(line, "Version=", &cur->version);
    } else if (strncmp(line, "N: Name=", 8) == 0) {
        *has_data = true;
        const char *p = line + 8;
        if (*p == '"') {
            p++;
            const char *end = strrchr(p, '"');
            size_t len = (end != NULL && end >= p) ? (size_t)(end - p) : strlen(p);
            if (len >= sizeof(cur->name)) {
                len = sizeof(cur->name) - 1U;
            }
            memcpy(cur->name, p, len);
            cur->name[len] = '\0';
        } else {
            copy_trimmed(cur->name, sizeof(cur->name), p);
        }
    } else if (strncmp(line, "P: Phys=", 8) == 0) {
        *has_data = true;
        copy_trimmed(cur->phys, sizeof(cur->phys), line + 8);
    } else if (strncmp(line, "H: Handlers=", 12) == 0) {
        *has_data = true;
        parse_handlers(line + 12, cur);
    } else if (strncmp(line, "B: PROP=", 8) == 0) {
        *has_data = true;
        parse_bitmap(line + 8, &cur->prop_bits, 1U);
    } else if (strncmp(line, "B: EV=", 6) == 0) {
        *has_data = true;
        parse_bitmap(line + 6, &cur->ev_bits, 1U);
    } else if (strncmp(line, "B: KEY=", 7) == 0) {
        *has_data = true;
        parse_bitmap(line + 7, cur->key_bits, KIRA_INPUT_KEY_WORDS);
    } else if (strncmp(line, "B: REL=", 7) == 0) {
        *has_data = true;
        parse_bitmap(line + 7, &cur->rel_bits, 1U);
    } else if (strncmp(line, "B: ABS=", 7) == 0) {
        *has_data = true;
        parse_bitmap(line + 7, &cur->abs_bits, 1U);
    }
}

int kira_input_parse_buffer(const char *data, size_t len, kira_input_list_t *out) {
    if (out == NULL || (data == NULL && len > 0U)) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (data == NULL || len == 0U) {
        return 0;
    }

    kira_input_device_t cur;
    reset_device(&cur);
    bool has_data = false;

    char line[1024];
    size_t pos = 0;
    while (pos < len) {
        size_t line_len = 0;
        while (pos < len && data[pos] != '\n') {
            if (line_len + 1U < sizeof(line)) {
                line[line_len++] = data[pos];
            }
            pos++;
        }
        if (pos < len && data[pos] == '\n') {
            pos++;
        }
        line[line_len] = '\0';
        parse_line(line, &cur, &has_data, out);
    }

    commit_device(&cur, &has_data, out);
    return 0;
}

int kira_input_discover_from(const char *proc_devices_path, kira_input_list_t *out) {
    if (proc_devices_path == NULL || out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    FILE *fp = fopen(proc_devices_path, "r");
    if (fp == NULL) {
        return -1;
    }

    kira_input_device_t cur;
    reset_device(&cur);
    bool has_data = false;

    char line[1024];
    while (fgets(line, sizeof(line), fp) != NULL) {
        parse_line(line, &cur, &has_data, out);
    }

    commit_device(&cur, &has_data, out);
    fclose(fp);
    return 0;
}

int kira_input_discover(kira_input_list_t *out) {
    return kira_input_discover_from(KIRA_INPUT_DEFAULT_PROC_PATH, out);
}

size_t kira_input_count_by_type(const kira_input_list_t *list, kira_input_type_t type) {
    if (list == NULL) {
        return 0U;
    }
    size_t n = 0;
    for (size_t i = 0; i < list->count; i++) {
        if (list->devices[i].type == type) {
            n++;
        }
    }
    return n;
}

const kira_input_device_t *kira_input_find_first(const kira_input_list_t *list,
                                                 kira_input_type_t type) {
    if (list == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < list->count; i++) {
        if (list->devices[i].type == type) {
            return &list->devices[i];
        }
    }
    return NULL;
}

const kira_input_device_t *kira_input_find_by_event(const kira_input_list_t *list,
                                                    int32_t event_num) {
    if (list == NULL || event_num < 0) {
        return NULL;
    }
    for (size_t i = 0; i < list->count; i++) {
        if (list->devices[i].event_num == event_num) {
            return &list->devices[i];
        }
    }
    return NULL;
}

const char *kira_input_type_name(kira_input_type_t type) {
    switch (type) {
    case KIRA_INPUT_KEYBOARD: return "KEYBOARD";
    case KIRA_INPUT_MOUSE:    return "MOUSE";
    case KIRA_INPUT_TOUCHPAD: return "TOUCHPAD";
    case KIRA_INPUT_GAMEPAD:  return "GAMEPAD";
    case KIRA_INPUT_OTHER:
    default:                  return "OTHER";
    }
}

const char *kira_input_gamepad_family_name(kira_input_gamepad_family_t family) {
    switch (family) {
    case KIRA_GAMEPAD_XBOX:      return "Xbox";
    case KIRA_GAMEPAD_DUALSENSE: return "DualSense";
    case KIRA_GAMEPAD_DUALSHOCK: return "DualShock";
    case KIRA_GAMEPAD_NINTENDO:  return "Nintendo";
    case KIRA_GAMEPAD_STEAM:     return "Steam";
    case KIRA_GAMEPAD_GENERIC:   return "Generic";
    case KIRA_GAMEPAD_NONE:
    default:                     return "None";
    }
}

const char *kira_input_bus_name(uint16_t bus) {
    switch (bus) {
    case KIRA_BUS_PCI:       return "PCI";
    case KIRA_BUS_USB:       return "USB";
    case KIRA_BUS_HIL:       return "HIL";
    case KIRA_BUS_BLUETOOTH: return "Bluetooth";
    case KIRA_BUS_VIRTUAL:   return "Virtual";
    case KIRA_BUS_ISA:       return "ISA";
    case KIRA_BUS_I8042:     return "i8042";
    case KIRA_BUS_I2C:       return "I2C";
    case KIRA_BUS_HOST:      return "Host";
    case KIRA_BUS_SPI:       return "SPI";
    default:                 return "Unknown";
    }
}

int kira_input_format_summary(const kira_input_list_t *list, char *buf, size_t buf_size) {
    if (list == NULL || buf == NULL || buf_size == 0U) {
        return -1;
    }
    size_t kbd = kira_input_count_by_type(list, KIRA_INPUT_KEYBOARD);
    size_t mou = kira_input_count_by_type(list, KIRA_INPUT_MOUSE);
    size_t tpd = kira_input_count_by_type(list, KIRA_INPUT_TOUCHPAD);
    size_t gpd = kira_input_count_by_type(list, KIRA_INPUT_GAMEPAD);
    size_t oth = kira_input_count_by_type(list, KIRA_INPUT_OTHER);

    int written = snprintf(buf, buf_size,
                           "INPUT total=%zu (kbd=%zu mouse=%zu touchpad=%zu gamepad=%zu other=%zu)",
                           list->count, kbd, mou, tpd, gpd, oth);
    if (written < 0) {
        return -1;
    }
    return written;
}
