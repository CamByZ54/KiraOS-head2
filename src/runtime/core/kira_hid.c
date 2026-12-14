#include "kira_hid.h"

#include <limits.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal Parser State (HID 1.11 Section 6.2.2.7 / 6.2.2.8)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint16_t usage_page;
    int32_t  logical_min;
    int32_t  logical_max;
    int32_t  physical_min;
    int32_t  physical_max;
    int32_t  unit_exp;
    uint32_t unit;
    uint32_t report_size;
    uint32_t report_count;
    uint8_t  report_id;
} hid_global_state_t;

typedef struct {
    uint32_t usages[KIRA_HID_MAX_LOCAL_USAGES];
    uint16_t usage_pages[KIRA_HID_MAX_LOCAL_USAGES];
    bool     has_ext_page[KIRA_HID_MAX_LOCAL_USAGES];
    size_t   usage_count;

    uint16_t usage_min;
    uint16_t usage_max;
    bool     has_usage_min;
    bool     has_usage_max;
} hid_local_state_t;

/* -------------------------------------------------------------------------
 * Internal Helpers
 * ------------------------------------------------------------------------- */

/*
 * Contract: decode_short_size
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
static uint8_t decode_short_size(uint8_t bsize) {
    /* HID 1.11 Section 6.2.2.2: 0->0, 1->1, 2->2, 3->4 bytes */
    static const uint8_t k_size_lut[4] = { 0U, 1U, 2U, 4U };
    return k_size_lut[bsize & 0x03U];
}

static int32_t sign_extend_u32(uint32_t raw, uint8_t data_len) {
    switch (data_len) {
        case 0U:
            return 0;
        case 1U:
            return (int32_t)(int8_t)(raw & 0xFFU);
        case 2U:
            return (int32_t)(int16_t)(raw & 0xFFFFU);
        case 4U:
        default:
            return (int32_t)raw;
    }
}

/*
 * Contract: mul_u32_overflow
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static bool mul_u32_overflow(uint32_t a, uint32_t b, uint32_t *out) {
    uint64_t prod = (uint64_t)a * (uint64_t)b;
    if (prod > (uint64_t)UINT32_MAX) {
        return true;
    }
    *out = (uint32_t)prod;
    return false;
}

static bool add_u32_overflow(uint32_t a, uint32_t b, uint32_t *out) {
    if (a > UINT32_MAX - b) {
        return true;
    }
    *out = a + b;
    return false;
}

/*
 * Contract: classify_app_usage
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static kira_hid_device_class_t classify_app_usage(uint16_t usage_page, uint16_t usage) {
    if (usage_page == KIRA_HID_UP_GENERIC_DESKTOP) {
        switch (usage) {
            case KIRA_HID_USAGE_GD_MOUSE:
                return KIRA_HID_DEV_MOUSE;
            case KIRA_HID_USAGE_GD_GAMEPAD:
                return KIRA_HID_DEV_GAMEPAD;
            case KIRA_HID_USAGE_GD_KEYBOARD:
                return KIRA_HID_DEV_KEYBOARD;
            case KIRA_HID_USAGE_GD_JOYSTICK:
                return KIRA_HID_DEV_JOYSTICK;
            case KIRA_HID_USAGE_GD_KEYPAD:
                return KIRA_HID_DEV_KEYPAD;
            default:
                return KIRA_HID_DEV_UNKNOWN;
        }
    }
    if (usage_page == KIRA_HID_UP_CONSUMER) {
        return KIRA_HID_DEV_CONSUMER;
    }
    if (usage_page == KIRA_HID_UP_DIGITIZER) {
        return KIRA_HID_DEV_DIGITIZER;
    }
    if (usage_page >= KIRA_HID_UP_VENDOR_MIN) {
        return KIRA_HID_DEV_VENDOR;
    }
    return KIRA_HID_DEV_UNKNOWN;
}

/*
 * Contract: get_or_create_report
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
static kira_hid_report_t *get_or_create_report(kira_hid_descriptor_t *desc,
                                               uint8_t                report_id) {
    for (size_t i = 0U; i < desc->report_count; i++) {
        if (desc->reports[i].report_id == report_id) {
            return &desc->reports[i];
        }
    }
    if (desc->report_count >= KIRA_HID_MAX_REPORTS) {
        return NULL;
    }
    kira_hid_report_t *rep = &desc->reports[desc->report_count++];
    memset(rep, 0, sizeof(*rep));
    rep->report_id = report_id;
    return rep;
}

/*
 * Contract: count_set_bits
 *   requires:   valid scalar arguments.
 *   ensures:    computes deterministic pure result without side effects.
 *   terminates: always (O(1) or bounded loop).
 *   effects:    none (pure).
 */
static uint32_t count_set_bits(uint32_t mask) {
    uint32_t n = 0U;
    while (mask != 0U) {
        n += (mask & 1U);
        mask >>= 1U;
    }
    return n;
}

/* -------------------------------------------------------------------------
 * Public Cursor / Item Walker API
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_hid_cursor_init
 *   requires:   target pointer != NULL (or no-op/EINVAL if NULL).
 *   ensures:    initializes or resets struct fields to valid bounded defaults.
 *   terminates: always (O(1) or bounded by fixed capacity).
 *   effects:    mutates caller-provided struct.
 */
kira_hid_status_t kira_hid_cursor_init(kira_hid_cursor_t *cur,
                                       const uint8_t     *buf,
                                       size_t             len) {
    if (cur == NULL || (buf == NULL && len > 0U)) {
        return KIRA_HID_ERR_INVALID_ARG;
    }
    if (len > KIRA_HID_MAX_DESC_BYTES) {
        return KIRA_HID_ERR_LIMIT_EXCEEDED;
    }
    cur->buf = buf;
    cur->len = len;
    cur->pos = 0U;
    return KIRA_HID_OK;
}

/*
 * Contract: kira_hid_next_item
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
kira_hid_status_t kira_hid_next_item(kira_hid_cursor_t *cur,
                                     kira_hid_item_t   *out_item) {
    if (cur == NULL || out_item == NULL || (cur->buf == NULL && cur->len > 0U)) {
        return KIRA_HID_ERR_INVALID_ARG;
    }
    if (cur->pos >= cur->len) {
        return KIRA_HID_EOF;
    }

    memset(out_item, 0, sizeof(*out_item));
    out_item->offset = cur->pos;

    uint8_t prefix = cur->buf[cur->pos];
    out_item->prefix = prefix;

    /* Handle Long Items (prefix == 0xFE): [0xFE] [bDataSize] [bLongItemTag] [data...] */
    if (prefix == KIRA_HID_LONG_ITEM_PREFIX) {
        if (cur->len - cur->pos < 3U) {
            return KIRA_HID_ERR_TRUNCATED;
        }
        uint8_t data_size = cur->buf[cur->pos + 1U];
        uint8_t long_tag  = cur->buf[cur->pos + 2U];
        if (cur->len - cur->pos - 3U < (size_t)data_size) {
            return KIRA_HID_ERR_TRUNCATED;
        }
        out_item->is_long  = true;
        out_item->type     = KIRA_HID_TYPE_RESERVED;
        out_item->tag      = long_tag;
        out_item->data_len = data_size;
        cur->pos += 3U + (size_t)data_size;
        return KIRA_HID_OK;
    }

    /* Short Item (HID 1.11 Section 6.2.2.2) */
    uint8_t data_len = decode_short_size(prefix & 0x03U);
    if (cur->len - cur->pos - 1U < (size_t)data_len) {
        return KIRA_HID_ERR_TRUNCATED;
    }

    out_item->is_long  = false;
    out_item->type     = (kira_hid_item_type_t)((prefix >> 2) & 0x03U);
    out_item->tag      = (uint8_t)((prefix >> 4) & 0x0FU);
    out_item->data_len = data_len;

    uint32_t uval = 0U;
    for (uint8_t i = 0U; i < data_len; i++) {
        uval |= ((uint32_t)cur->buf[cur->pos + 1U + i]) << (8U * i);
    }
    out_item->uval = uval;
    out_item->sval = sign_extend_u32(uval, data_len);

    cur->pos += 1U + (size_t)data_len;
    return KIRA_HID_OK;
}

/* -------------------------------------------------------------------------
 * High-Level Descriptor Parser
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_hid_parse
 *   requires:   caller provides valid non-NULL input/output pointers and bounded lengths.
 *   ensures:    validates headers/bounds before reading; returns 0/OK on valid input or negative/error status without OOB access.
 *   terminates: always (bounded by input length / protocol max).
 *   effects:    writes output struct on success; no global/bss state.
 */
kira_hid_status_t kira_hid_parse(const uint8_t         *buf,
                                 size_t                 len,
                                 kira_hid_descriptor_t *out_desc) {
    if (buf == NULL || out_desc == NULL) {
        return KIRA_HID_ERR_INVALID_ARG;
    }
    if (len == 0U) {
        return KIRA_HID_ERR_EMPTY;
    }
    if (len > KIRA_HID_MAX_DESC_BYTES) {
        return KIRA_HID_ERR_LIMIT_EXCEEDED;
    }

    memset(out_desc, 0, sizeof(*out_desc));

    kira_hid_cursor_t cur;
    kira_hid_status_t st = kira_hid_cursor_init(&cur, buf, len);
    if (st != KIRA_HID_OK) {
        return st;
    }

    hid_global_state_t global;
    hid_global_state_t global_stack[KIRA_HID_GLOBAL_STACK_MAX];
    size_t             global_sp = 0U;
    hid_local_state_t  local;
    uint32_t           coll_depth = 0U;

    memset(&global, 0, sizeof(global));
    memset(&local, 0, sizeof(local));

    kira_hid_item_t item;
    while ((st = kira_hid_next_item(&cur, &item)) == KIRA_HID_OK) {
        out_desc->item_count++;

        if (item.is_long) {
            continue;
        }

        if (item.type == KIRA_HID_TYPE_GLOBAL) {
            switch (item.tag) {
                case KIRA_HID_GLOBAL_USAGE_PAGE:
                    global.usage_page = (uint16_t)(item.uval & 0xFFFFU);
                    if (global.usage_page == KIRA_HID_UP_CONSUMER) {
                        out_desc->has_consumer = true;
                    }
                    break;
                case KIRA_HID_GLOBAL_LOGICAL_MIN:
                    global.logical_min = item.sval;
                    break;
                case KIRA_HID_GLOBAL_LOGICAL_MAX:
                    global.logical_max = item.sval;
                    break;
                case KIRA_HID_GLOBAL_PHYSICAL_MIN:
                    global.physical_min = item.sval;
                    break;
                case KIRA_HID_GLOBAL_PHYSICAL_MAX:
                    global.physical_max = item.sval;
                    break;
                case KIRA_HID_GLOBAL_UNIT_EXP:
                    global.unit_exp = item.sval;
                    break;
                case KIRA_HID_GLOBAL_UNIT:
                    global.unit = item.uval;
                    break;
                case KIRA_HID_GLOBAL_REPORT_SIZE:
                    if (item.uval > KIRA_HID_MAX_REPORT_SIZE_BITS) {
                        return KIRA_HID_ERR_LIMIT_EXCEEDED;
                    }
                    global.report_size = item.uval;
                    break;
                case KIRA_HID_GLOBAL_REPORT_ID:
                    if (item.uval == 0U || item.uval > 255U) {
                        return KIRA_HID_ERR_INVALID_REPORT_ID;
                    }
                    global.report_id = (uint8_t)item.uval;
                    out_desc->uses_report_ids = true;
                    break;
                case KIRA_HID_GLOBAL_REPORT_COUNT:
                    global.report_count = item.uval;
                    break;
                case KIRA_HID_GLOBAL_PUSH:
                    if (global_sp >= KIRA_HID_GLOBAL_STACK_MAX) {
                        return KIRA_HID_ERR_STACK_OVERFLOW;
                    }
                    global_stack[global_sp++] = global;
                    break;
                case KIRA_HID_GLOBAL_POP:
                    if (global_sp == 0U) {
                        return KIRA_HID_ERR_STACK_UNDERFLOW;
                    }
                    global = global_stack[--global_sp];
                    break;
                default:
                    break;
            }
        } else if (item.type == KIRA_HID_TYPE_LOCAL) {
            switch (item.tag) {
                case KIRA_HID_LOCAL_USAGE:
                    if (local.usage_count < KIRA_HID_MAX_LOCAL_USAGES) {
                        size_t idx = local.usage_count++;
                        if (item.data_len == 4U) {
                            /* Extended usage: upper 16 bits = usage page, lower 16 = usage */
                            local.usage_pages[idx]  = (uint16_t)((item.uval >> 16) & 0xFFFFU);
                            local.usages[idx]       = (uint16_t)(item.uval & 0xFFFFU);
                            local.has_ext_page[idx] = true;
                        } else {
                            local.usage_pages[idx]  = global.usage_page;
                            local.usages[idx]       = (uint16_t)(item.uval & 0xFFFFU);
                            local.has_ext_page[idx] = false;
                        }
                    } else {
                        out_desc->usages_truncated = true;
                    }
                    break;
                case KIRA_HID_LOCAL_USAGE_MIN:
                    local.usage_min     = (uint16_t)(item.uval & 0xFFFFU);
                    local.has_usage_min = true;
                    break;
                case KIRA_HID_LOCAL_USAGE_MAX:
                    local.usage_max     = (uint16_t)(item.uval & 0xFFFFU);
                    local.has_usage_max = true;
                    break;
                default:
                    break;
            }
        } else if (item.type == KIRA_HID_TYPE_MAIN) {
            if (item.tag == KIRA_HID_MAIN_COLLECTION) {
                if (coll_depth >= KIRA_HID_MAX_COLLECTION_DEPTH) {
                    return KIRA_HID_ERR_LIMIT_EXCEEDED;
                }
                if (item.uval == KIRA_HID_COLL_APPLICATION) {
                    uint16_t app_page  = global.usage_page;
                    uint16_t app_usage = 0U;
                    if (local.usage_count > 0U) {
                        if (local.has_ext_page[0]) {
                            app_page = local.usage_pages[0];
                        }
                        app_usage = (uint16_t)(local.usages[0] & 0xFFFFU);
                    } else if (local.has_usage_min) {
                        app_usage = local.usage_min;
                    }

                    out_desc->app_collection_count++;
                    if (app_page == KIRA_HID_UP_CONSUMER) {
                        out_desc->has_consumer = true;
                    }

                    kira_hid_device_class_t cls = classify_app_usage(app_page, app_usage);
                    if (cls != KIRA_HID_DEV_UNKNOWN) {
                        out_desc->device_classes_mask |= KIRA_HID_CLASS_BIT(cls);
                        if (out_desc->device_class == KIRA_HID_DEV_UNKNOWN) {
                            out_desc->device_class       = cls;
                            out_desc->primary_usage_page = app_page;
                            out_desc->primary_usage      = app_usage;
                        }
                    } else if (out_desc->app_collection_count == 1U) {
                        out_desc->primary_usage_page = app_page;
                        out_desc->primary_usage      = app_usage;
                    }
                }
                coll_depth++;
            } else if (item.tag == KIRA_HID_MAIN_END_COLLECTION) {
                if (coll_depth == 0U) {
                    return KIRA_HID_ERR_UNBALANCED_COLLECTION;
                }
                coll_depth--;
            } else if (item.tag == KIRA_HID_MAIN_INPUT  ||
                       item.tag == KIRA_HID_MAIN_OUTPUT ||
                       item.tag == KIRA_HID_MAIN_FEATURE) {
                kira_hid_report_kind_t kind = KIRA_HID_REPORT_INPUT;
                if (item.tag == KIRA_HID_MAIN_OUTPUT) {
                    kind = KIRA_HID_REPORT_OUTPUT;
                } else if (item.tag == KIRA_HID_MAIN_FEATURE) {
                    kind = KIRA_HID_REPORT_FEATURE;
                }

                uint32_t field_bits = 0U;
                if (mul_u32_overflow(global.report_size, global.report_count, &field_bits)) {
                    return KIRA_HID_ERR_OVERFLOW;
                }

                kira_hid_report_t *rep = get_or_create_report(out_desc, global.report_id);
                if (rep == NULL) {
                    return KIRA_HID_ERR_LIMIT_EXCEEDED;
                }

                uint32_t bit_offset = 0U;
                if (kind == KIRA_HID_REPORT_INPUT) {
                    bit_offset = rep->input_bits;
                    if (add_u32_overflow(rep->input_bits, field_bits, &rep->input_bits) ||
                        add_u32_overflow(out_desc->input_bits, field_bits, &out_desc->input_bits)) {
                        return KIRA_HID_ERR_OVERFLOW;
                    }
                    rep->input_bytes = kira_hid_bits_to_bytes(rep->input_bits);
                } else if (kind == KIRA_HID_REPORT_OUTPUT) {
                    bit_offset = rep->output_bits;
                    if (add_u32_overflow(rep->output_bits, field_bits, &rep->output_bits) ||
                        add_u32_overflow(out_desc->output_bits, field_bits, &out_desc->output_bits)) {
                        return KIRA_HID_ERR_OVERFLOW;
                    }
                    rep->output_bytes = kira_hid_bits_to_bytes(rep->output_bits);
                } else {
                    bit_offset = rep->feature_bits;
                    if (add_u32_overflow(rep->feature_bits, field_bits, &rep->feature_bits) ||
                        add_u32_overflow(out_desc->feature_bits, field_bits, &out_desc->feature_bits)) {
                        return KIRA_HID_ERR_OVERFLOW;
                    }
                    rep->feature_bytes = kira_hid_bits_to_bytes(rep->feature_bits);
                }

                uint16_t eff_page = global.usage_page;
                uint16_t eff_usage = 0U;
                if (local.usage_count > 0U) {
                    if (local.has_ext_page[0]) {
                        eff_page = local.usage_pages[0];
                    }
                    eff_usage = (uint16_t)(local.usages[0] & 0xFFFFU);
                } else if (local.has_usage_min) {
                    eff_usage = local.usage_min;
                }

                bool is_const = (item.uval & KIRA_HID_FLAG_CONSTANT) != 0U;
                bool is_var   = (item.uval & KIRA_HID_FLAG_VARIABLE) != 0U;
                bool is_rel   = (item.uval & KIRA_HID_FLAG_RELATIVE) != 0U;

                if (eff_page == KIRA_HID_UP_BUTTON &&
                    kind == KIRA_HID_REPORT_INPUT &&
                    !is_const) {
                    out_desc->has_buttons = true;
                    if (add_u32_overflow(out_desc->button_count,
                                         global.report_count,
                                         &out_desc->button_count)) {
                        return KIRA_HID_ERR_OVERFLOW;
                    }
                }
                if (eff_page == KIRA_HID_UP_CONSUMER) {
                    out_desc->has_consumer = true;
                }

                if (out_desc->field_count < KIRA_HID_MAX_FIELDS) {
                    kira_hid_field_t *f = &out_desc->fields[out_desc->field_count++];
                    memset(f, 0, sizeof(*f));
                    f->kind            = kind;
                    f->report_id       = global.report_id;
                    f->usage_page      = eff_page;
                    f->usage           = eff_usage;
                    f->usage_min       = local.has_usage_min ? local.usage_min : eff_usage;
                    f->usage_max       = local.has_usage_max ? local.usage_max : eff_usage;
                    f->has_usage_range = (local.has_usage_min && local.has_usage_max);
                    f->logical_min     = global.logical_min;
                    f->logical_max     = global.logical_max;
                    f->report_size     = global.report_size;
                    f->report_count    = global.report_count;
                    f->total_bits      = field_bits;
                    f->bit_offset      = bit_offset;
                    f->flags           = item.uval;
                    f->is_constant     = is_const;
                    f->is_variable     = is_var;
                    f->is_relative     = is_rel;
                } else {
                    out_desc->fields_truncated = true;
                }
            }

            /* HID 1.11 Section 6.2.2.8: Local item state is cleared after every Main item */
            memset(&local, 0, sizeof(local));
        }
    }

    if (st != KIRA_HID_EOF) {
        return st;
    }
    if (coll_depth != 0U) {
        return KIRA_HID_ERR_UNBALANCED_COLLECTION;
    }

    uint32_t sum_io = 0U;
    if (add_u32_overflow(out_desc->input_bits, out_desc->output_bits, &sum_io) ||
        add_u32_overflow(sum_io, out_desc->feature_bits, &out_desc->total_report_bits)) {
        return KIRA_HID_ERR_OVERFLOW;
    }

    out_desc->input_bytes   = kira_hid_bits_to_bytes(out_desc->input_bits);
    out_desc->output_bytes  = kira_hid_bits_to_bytes(out_desc->output_bits);
    out_desc->feature_bytes = kira_hid_bits_to_bytes(out_desc->feature_bits);
    out_desc->is_composite  = (count_set_bits(out_desc->device_classes_mask) > 1U);

    return KIRA_HID_OK;
}

/* -------------------------------------------------------------------------
 * Lookup & Formatting Utilities
 * ------------------------------------------------------------------------- */

/*
 * Contract: kira_hid_find_report
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const kira_hid_report_t *kira_hid_find_report(const kira_hid_descriptor_t *desc,
                                              uint8_t                      report_id) {
    if (desc == NULL) {
        return NULL;
    }
    size_t count = (desc->report_count < KIRA_HID_MAX_REPORTS)
                       ? desc->report_count
                       : KIRA_HID_MAX_REPORTS;
    for (size_t i = 0U; i < count; i++) {
        if (desc->reports[i].report_id == report_id) {
            return &desc->reports[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_hid_bits_to_bytes
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
uint32_t kira_hid_bits_to_bytes(uint32_t bits) {
    if (bits == 0U) {
        return 0U;
    }
    return (bits / 8U) + ((bits % 8U) != 0U ? 1U : 0U);
}

const char *kira_hid_device_class_name(kira_hid_device_class_t cls) {
    switch (cls) {
        case KIRA_HID_DEV_MOUSE:     return "Mouse";
        case KIRA_HID_DEV_GAMEPAD:   return "Gamepad";
        case KIRA_HID_DEV_KEYBOARD:  return "Keyboard";
        case KIRA_HID_DEV_JOYSTICK:  return "Joystick";
        case KIRA_HID_DEV_KEYPAD:    return "Keypad";
        case KIRA_HID_DEV_CONSUMER:  return "Consumer Control";
        case KIRA_HID_DEV_DIGITIZER: return "Digitizer";
        case KIRA_HID_DEV_VENDOR:    return "Vendor-Defined";
        case KIRA_HID_DEV_UNKNOWN:
        default:                     return "Unknown";
    }
}

/*
 * Contract: kira_hid_usage_page_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_hid_usage_page_name(uint16_t usage_page) {
    if (usage_page >= KIRA_HID_UP_VENDOR_MIN) {
        return "Vendor-Defined";
    }
    switch (usage_page) {
        case KIRA_HID_UP_GENERIC_DESKTOP: return "Generic Desktop";
        case KIRA_HID_UP_SIMULATION:      return "Simulation Controls";
        case KIRA_HID_UP_KEYBOARD:        return "Keyboard/Keypad";
        case KIRA_HID_UP_LEDS:            return "LEDs";
        case KIRA_HID_UP_BUTTON:          return "Button";
        case KIRA_HID_UP_CONSUMER:        return "Consumer";
        case KIRA_HID_UP_DIGITIZER:       return "Digitizers";
        default:                          return "Unknown";
    }
}

/*
 * Contract: kira_hid_usage_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_hid_usage_name(uint16_t usage_page, uint16_t usage) {
    if (usage_page == KIRA_HID_UP_GENERIC_DESKTOP) {
        switch (usage) {
            case KIRA_HID_USAGE_GD_POINTER:    return "Pointer";
            case KIRA_HID_USAGE_GD_MOUSE:      return "Mouse";
            case KIRA_HID_USAGE_GD_JOYSTICK:   return "Joystick";
            case KIRA_HID_USAGE_GD_GAMEPAD:    return "Gamepad";
            case KIRA_HID_USAGE_GD_KEYBOARD:   return "Keyboard";
            case KIRA_HID_USAGE_GD_KEYPAD:     return "Keypad";
            case KIRA_HID_USAGE_GD_MULTIAXIS:  return "Multi-axis Controller";
            case KIRA_HID_USAGE_GD_X:          return "X";
            case KIRA_HID_USAGE_GD_Y:          return "Y";
            case KIRA_HID_USAGE_GD_Z:          return "Z";
            case KIRA_HID_USAGE_GD_RX:         return "Rx";
            case KIRA_HID_USAGE_GD_RY:         return "Ry";
            case KIRA_HID_USAGE_GD_RZ:         return "Rz";
            case KIRA_HID_USAGE_GD_SLIDER:     return "Slider";
            case KIRA_HID_USAGE_GD_DIAL:       return "Dial";
            case KIRA_HID_USAGE_GD_WHEEL:      return "Wheel";
            case KIRA_HID_USAGE_GD_HAT_SWITCH: return "Hat Switch";
            default:                           return "Unknown";
        }
    }
    if (usage_page == KIRA_HID_UP_CONSUMER) {
        if (usage == KIRA_HID_USAGE_CONSUMER_CTRL) {
            return "Consumer Control";
        }
        return "Consumer Usage";
    }
    if (usage_page == KIRA_HID_UP_BUTTON) {
        return "Button";
    }
    return "Unknown";
}

/*
 * Contract: kira_hid_status_name
 *   requires:   non-NULL pointers where required; counts/lengths within module limits.
 *   ensures:    enforces bounds and state invariants; returns deterministic status/value.
 *   terminates: always (bounded by module capacity constants).
 *   effects:    updates caller-owned state or returns read-only query result.
 */
const char *kira_hid_status_name(kira_hid_status_t status) {
    switch (status) {
        case KIRA_HID_OK:                        return "OK";
        case KIRA_HID_EOF:                       return "EOF";
        case KIRA_HID_ERR_INVALID_ARG:           return "INVALID_ARG";
        case KIRA_HID_ERR_EMPTY:                 return "EMPTY";
        case KIRA_HID_ERR_TRUNCATED:             return "TRUNCATED";
        case KIRA_HID_ERR_UNBALANCED_COLLECTION: return "UNBALANCED_COLLECTION";
        case KIRA_HID_ERR_STACK_OVERFLOW:        return "STACK_OVERFLOW";
        case KIRA_HID_ERR_STACK_UNDERFLOW:       return "STACK_UNDERFLOW";
        case KIRA_HID_ERR_OVERFLOW:              return "OVERFLOW";
        case KIRA_HID_ERR_INVALID_REPORT_ID:     return "INVALID_REPORT_ID";
        case KIRA_HID_ERR_LIMIT_EXCEEDED:        return "LIMIT_EXCEEDED";
        default:                                 return "UNKNOWN_ERROR";
    }
}
