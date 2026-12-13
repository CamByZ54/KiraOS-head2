/*
 * KiraOS v0.1.0-alpha — KiraTerminal Pure-C11 ANSI/VT100/VT500 Terminal Emulator
 *
 * Implements a streaming byte-by-byte VT100/VT500 CSI/OSC/DCS state machine
 * and bounded cell grid with automatic scrolling, cursor movement, line/screen
 * erase, SGR color/attribute tracking, sanitized OSC title capture, and strict
 * OSC 52 clipboard-read denial.
 */

#include "kira_pty_vt100.h"

#include <string.h>

static void vt100_clear_cell(kira_vt100_cell_t *cell) {
    cell->ch   = (uint32_t)' ';
    cell->fg   = KIRA_VT100_COLOR_DEFAULT;
    cell->bg   = KIRA_VT100_COLOR_DEFAULT;
    cell->attr = KIRA_VT100_ATTR_NONE;
}

static void vt100_clear_row_range(kira_vt100_t *vt, uint16_t row, uint16_t start_col, uint16_t end_col_excl) {
    if (row >= vt->rows) {
        return;
    }
    if (end_col_excl > vt->cols) {
        end_col_excl = vt->cols;
    }
    for (uint16_t c = start_col; c < end_col_excl; ++c) {
        vt100_clear_cell(&vt->cells[row][c]);
    }
}

static void vt100_clear_screen(kira_vt100_t *vt) {
    for (uint16_t r = 0; r < vt->rows; ++r) {
        vt100_clear_row_range(vt, r, 0U, vt->cols);
    }
}

static void vt100_scroll_up(kira_vt100_t *vt) {
    if (vt->rows > 1U) {
        for (uint16_t r = 1U; r < vt->rows; ++r) {
            memcpy(vt->cells[r - 1U], vt->cells[r], (size_t)vt->cols * sizeof(kira_vt100_cell_t));
        }
    }
    vt100_clear_row_range(vt, (uint16_t)(vt->rows - 1U), 0U, vt->cols);
    vt->scroll_count++;
}

static void vt100_linefeed(kira_vt100_t *vt) {
    vt->wrap_pending = false;
    if ((uint16_t)(vt->cursor_row + 1U) < vt->rows) {
        vt->cursor_row++;
    } else {
        vt100_scroll_up(vt);
    }
}

static void vt100_put_codepoint(kira_vt100_t *vt, uint32_t cp) {
    if (vt->wrap_pending) {
        vt->cursor_col = 0U;
        vt100_linefeed(vt);
    }

    kira_vt100_cell_t *cell = &vt->cells[vt->cursor_row][vt->cursor_col];
    cell->ch   = cp;
    cell->fg   = vt->cur_fg;
    cell->bg   = vt->cur_bg;
    cell->attr = vt->cur_attr;

    if ((uint16_t)(vt->cursor_col + 1U) < vt->cols) {
        vt->cursor_col++;
    } else {
        vt->wrap_pending = true;
    }
}

static void vt100_csi_reset_params(kira_vt100_t *vt) {
    memset(vt->params, 0, sizeof(vt->params));
    vt->param_count          = 0U;
    vt->cur_param            = 0U;
    vt->has_param_digit      = false;
    vt->csi_private          = 0U;
    vt->csi_has_intermediate = false;
}

static void vt100_osc_reset(kira_vt100_t *vt) {
    vt->osc_len      = 0U;
    vt->osc_overflow = false;
    vt->osc_buf[0]   = '\0';
}

static void vt100_set_default_security_policy(kira_vt100_t *vt) {
    vt->security_policy.allow_title_change   = true;
    vt->security_policy.allow_osc52_write    = false;
    vt->security_policy.allow_osc8_hyperlink = false;
}

static void vt100_csi_push_param(kira_vt100_t *vt) {
    if (vt->param_count < KIRA_VT100_MAX_PARAMS) {
        vt->params[vt->param_count++] = vt->has_param_digit ? vt->cur_param : 0U;
    }
    vt->cur_param       = 0U;
    vt->has_param_digit = false;
}

static uint16_t vt100_csi_param(const kira_vt100_t *vt, uint8_t idx, uint16_t def_val) {
    if (idx >= vt->param_count) {
        return def_val;
    }
    uint16_t v = vt->params[idx];
    return (v == 0U) ? def_val : v;
}

static void vt100_apply_sgr(kira_vt100_t *vt) {
    if (vt->param_count == 0U) {
        vt->cur_fg   = KIRA_VT100_COLOR_DEFAULT;
        vt->cur_bg   = KIRA_VT100_COLOR_DEFAULT;
        vt->cur_attr = KIRA_VT100_ATTR_NONE;
        return;
    }

    for (uint8_t i = 0U; i < vt->param_count; ++i) {
        uint16_t p = vt->params[i];
        if (p == 0U) {
            vt->cur_fg   = KIRA_VT100_COLOR_DEFAULT;
            vt->cur_bg   = KIRA_VT100_COLOR_DEFAULT;
            vt->cur_attr = KIRA_VT100_ATTR_NONE;
        } else if (p == 1U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr | KIRA_VT100_ATTR_BOLD);
        } else if (p == 4U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr | KIRA_VT100_ATTR_UNDERLINE);
        } else if (p == 7U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr | KIRA_VT100_ATTR_REVERSE);
        } else if (p == 22U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr & (uint8_t)(~KIRA_VT100_ATTR_BOLD));
        } else if (p == 24U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr & (uint8_t)(~KIRA_VT100_ATTR_UNDERLINE));
        } else if (p == 27U) {
            vt->cur_attr = (uint8_t)(vt->cur_attr & (uint8_t)(~KIRA_VT100_ATTR_REVERSE));
        } else if (p >= 30U && p <= 37U) {
            vt->cur_fg = (uint8_t)(p - 30U);
        } else if (p == 39U) {
            vt->cur_fg = KIRA_VT100_COLOR_DEFAULT;
        } else if (p >= 40U && p <= 47U) {
            vt->cur_bg = (uint8_t)(p - 40U);
        } else if (p == 49U) {
            vt->cur_bg = KIRA_VT100_COLOR_DEFAULT;
        } else if (p >= 90U && p <= 97U) {
            vt->cur_fg = (uint8_t)(8U + (p - 90U));
        } else if (p >= 100U && p <= 107U) {
            vt->cur_bg = (uint8_t)(8U + (p - 100U));
        }
    }
}

static void vt100_dispatch_csi(kira_vt100_t *vt, uint8_t final_byte) {
    /* Ignore private mode sequences (e.g. ESC[?25h) cleanly without corrupting state */
    if (vt->csi_private != 0U || vt->csi_has_intermediate) {
        return;
    }

    switch (final_byte) {
        case 'H':
        case 'f': {
            uint16_t row = vt100_csi_param(vt, 0U, 1U);
            uint16_t col = vt100_csi_param(vt, 1U, 1U);
            row = (uint16_t)(row - 1U);
            col = (uint16_t)(col - 1U);
            if (row >= vt->rows) {
                row = (uint16_t)(vt->rows - 1U);
            }
            if (col >= vt->cols) {
                col = (uint16_t)(vt->cols - 1U);
            }
            vt->cursor_row   = row;
            vt->cursor_col   = col;
            vt->wrap_pending = false;
            break;
        }

        case 'A': {
            uint16_t n = vt100_csi_param(vt, 0U, 1U);
            vt->cursor_row   = (vt->cursor_row > n) ? (uint16_t)(vt->cursor_row - n) : 0U;
            vt->wrap_pending = false;
            break;
        }

        case 'B': {
            uint16_t n = vt100_csi_param(vt, 0U, 1U);
            uint32_t next = (uint32_t)vt->cursor_row + (uint32_t)n;
            vt->cursor_row   = (next >= vt->rows) ? (uint16_t)(vt->rows - 1U) : (uint16_t)next;
            vt->wrap_pending = false;
            break;
        }

        case 'C': {
            uint16_t n = vt100_csi_param(vt, 0U, 1U);
            uint32_t next = (uint32_t)vt->cursor_col + (uint32_t)n;
            vt->cursor_col   = (next >= vt->cols) ? (uint16_t)(vt->cols - 1U) : (uint16_t)next;
            vt->wrap_pending = false;
            break;
        }

        case 'D': {
            uint16_t n = vt100_csi_param(vt, 0U, 1U);
            vt->cursor_col   = (vt->cursor_col > n) ? (uint16_t)(vt->cursor_col - n) : 0U;
            vt->wrap_pending = false;
            break;
        }

        case 'J': {
            uint16_t mode = (vt->param_count > 0U) ? vt->params[0] : 0U;
            if (mode == 0U) {
                vt100_clear_row_range(vt, vt->cursor_row, vt->cursor_col, vt->cols);
                for (uint16_t r = (uint16_t)(vt->cursor_row + 1U); r < vt->rows; ++r) {
                    vt100_clear_row_range(vt, r, 0U, vt->cols);
                }
            } else if (mode == 1U) {
                for (uint16_t r = 0U; r < vt->cursor_row; ++r) {
                    vt100_clear_row_range(vt, r, 0U, vt->cols);
                }
                vt100_clear_row_range(vt, vt->cursor_row, 0U, (uint16_t)(vt->cursor_col + 1U));
            } else if (mode == 2U || mode == 3U) {
                vt100_clear_screen(vt);
            }
            break;
        }

        case 'K': {
            uint16_t mode = (vt->param_count > 0U) ? vt->params[0] : 0U;
            if (mode == 0U) {
                vt100_clear_row_range(vt, vt->cursor_row, vt->cursor_col, vt->cols);
            } else if (mode == 1U) {
                vt100_clear_row_range(vt, vt->cursor_row, 0U, (uint16_t)(vt->cursor_col + 1U));
            } else if (mode == 2U) {
                vt100_clear_row_range(vt, vt->cursor_row, 0U, vt->cols);
            }
            break;
        }

        case 'm':
            vt100_apply_sgr(vt);
            break;

        case 's':
            vt->saved_row = vt->cursor_row;
            vt->saved_col = vt->cursor_col;
            break;

        case 'u':
            vt->cursor_row   = (vt->saved_row < vt->rows) ? vt->saved_row : (uint16_t)(vt->rows - 1U);
            vt->cursor_col   = (vt->saved_col < vt->cols) ? vt->saved_col : (uint16_t)(vt->cols - 1U);
            vt->wrap_pending = false;
            break;

        default:
            break;
    }
}

/* Copy OSC title payload while stripping C0 (0x00..0x1F), DEL (0x7F), raw C1 (0x80..0x9F),
 * and UTF-8 encoded C1 controls (U+0080..U+009F = 0xC2 0x80..0x9F). */
static void vt100_store_sanitized_title(kira_vt100_t *vt, const char *src, size_t len) {
    size_t out = 0U;
    size_t i   = 0U;
    while (i < len && out + 1U < KIRA_VT100_MAX_TITLE) {
        uint8_t b = (uint8_t)src[i];
        if (b < 0x20U || b == 0x7FU) {
            i++;
            continue;
        }
        if (b < 0x80U) {
            vt->title[out++] = (char)b;
            i++;
            continue;
        }
        /* Raw C1 control bytes (0x80..0x9F) or stray continuation bytes (0x80..0xBF) */
        if (b < 0xC2U) {
            i++;
            continue;
        }
        /* UTF-8 2-byte sequence */
        if ((b & 0xE0U) == 0xC0U) {
            if (i + 1U < len && ((uint8_t)src[i + 1U] & 0xC0U) == 0x80U) {
                uint8_t b1 = (uint8_t)src[i + 1U];
                /* Strip UTF-8 encoded C1 controls U+0080..U+009F (0xC2 0x80..0x9F) */
                if (b == 0xC2U && b1 <= 0x9FU) {
                    i += 2U;
                    continue;
                }
                if (out + 2U < KIRA_VT100_MAX_TITLE) {
                    vt->title[out++] = (char)b;
                    vt->title[out++] = (char)b1;
                }
                i += 2U;
            } else {
                i++;
            }
            continue;
        }
        /* UTF-8 3-byte sequence */
        if ((b & 0xF0U) == 0xE0U) {
            if (i + 2U < len &&
                ((uint8_t)src[i + 1U] & 0xC0U) == 0x80U &&
                ((uint8_t)src[i + 2U] & 0xC0U) == 0x80U) {
                if (out + 3U < KIRA_VT100_MAX_TITLE) {
                    vt->title[out++] = (char)b;
                    vt->title[out++] = src[i + 1U];
                    vt->title[out++] = src[i + 2U];
                }
                i += 3U;
            } else {
                i++;
            }
            continue;
        }
        /* UTF-8 4-byte sequence */
        if ((b & 0xF8U) == 0xF0U) {
            if (i + 3U < len &&
                ((uint8_t)src[i + 1U] & 0xC0U) == 0x80U &&
                ((uint8_t)src[i + 2U] & 0xC0U) == 0x80U &&
                ((uint8_t)src[i + 3U] & 0xC0U) == 0x80U) {
                if (out + 4U < KIRA_VT100_MAX_TITLE) {
                    vt->title[out++] = (char)b;
                    vt->title[out++] = src[i + 1U];
                    vt->title[out++] = src[i + 2U];
                    vt->title[out++] = src[i + 3U];
                }
                i += 4U;
            } else {
                i++;
            }
            continue;
        }
        i++;
    }
    vt->title[out] = '\0';
    vt->title_len  = out;
}

static void vt100_dispatch_osc(kira_vt100_t *vt) {
    vt->osc_buf[vt->osc_len] = '\0';
    if (vt->osc_len == 0U) {
        return;
    }

    /* Parse leading numeric OSC parameter Ps before ';' */
    size_t idx = 0U;
    uint32_t code = 0U;
    bool has_digit = false;
    while (idx < vt->osc_len && vt->osc_buf[idx] >= '0' && vt->osc_buf[idx] <= '9') {
        has_digit = true;
        if (code < 100000U) {
            code = code * 10U + (uint32_t)(vt->osc_buf[idx] - '0');
        }
        idx++;
    }
    if (!has_digit || idx >= vt->osc_len || vt->osc_buf[idx] != ';') {
        return;
    }

    const char *payload     = vt->osc_buf + idx + 1U;
    size_t      payload_len = vt->osc_len - (idx + 1U);

    if (code == 0U || code == 2U) {
        if (vt->security_policy.allow_title_change) {
            vt100_store_sanitized_title(vt, payload, payload_len);
        }
    } else if (code == 52U) {
        /* OSC 52;<Pc>;<Pd> — ALWAYS deny clipboard-read queries ("?") */
        const char *sep = memchr(payload, ';', payload_len);
        bool is_read_query = false;
        if (sep != NULL) {
            const char *pd     = sep + 1;
            size_t      pd_len = payload_len - (size_t)(pd - payload);
            if (pd_len == 1U && pd[0] == '?') {
                is_read_query = true;
            } else if (pd_len > 0U && pd[0] == '?') {
                is_read_query = true;
            }
        }
        if (is_read_query || !vt->security_policy.allow_osc52_write || sep == NULL) {
            vt->osc52_blocked_count++;
        }
    } else if (code == 8U) {
        /* OSC 8 hyperlinks: consumed without leaking to grid */
        (void)vt->security_policy.allow_osc8_hyperlink;
    }
}

static void vt100_exec_control(kira_vt100_t *vt, uint8_t b) {
    switch (b) {
        case '\r':
            vt->cursor_col   = 0U;
            vt->wrap_pending = false;
            break;

        case '\n':
        case '\v':
        case '\f':
            vt100_linefeed(vt);
            break;

        case '\b':
            vt->wrap_pending = false;
            if (vt->cursor_col > 0U) {
                vt->cursor_col--;
            }
            break;

        case '\t': {
            vt->wrap_pending = false;
            uint16_t next = (uint16_t)(((vt->cursor_col / 8U) + 1U) * 8U);
            if (next >= vt->cols) {
                next = (uint16_t)(vt->cols - 1U);
            }
            vt->cursor_col = next;
            break;
        }

        default:
            break;
    }
}

static void vt100_process_ground_byte(kira_vt100_t *vt, uint8_t b) {
    if (vt->utf8_remaining > 0U) {
        if ((b & 0xC0U) == 0x80U) {
            vt->utf8_cp = (vt->utf8_cp << 6U) | (uint32_t)(b & 0x3FU);
            vt->utf8_remaining--;
            if (vt->utf8_remaining == 0U) {
                vt100_put_codepoint(vt, vt->utf8_cp);
            }
            return;
        }
        /* Broken UTF-8 sequence: emit replacement and fall through to process b */
        vt->utf8_remaining = 0U;
        vt100_put_codepoint(vt, 0xFFFDU);
    }

    if (b < 0x20U || b == 0x7FU) {
        vt100_exec_control(vt, b);
    } else if (b < 0x80U) {
        vt100_put_codepoint(vt, (uint32_t)b);
    } else if ((b & 0xE0U) == 0xC0U) {
        vt->utf8_cp        = (uint32_t)(b & 0x1FU);
        vt->utf8_remaining = 1U;
    } else if ((b & 0xF0U) == 0xE0U) {
        vt->utf8_cp        = (uint32_t)(b & 0x0FU);
        vt->utf8_remaining = 2U;
    } else if ((b & 0xF8U) == 0xF0U) {
        vt->utf8_cp        = (uint32_t)(b & 0x07U);
        vt->utf8_remaining = 3U;
    } else {
        vt100_put_codepoint(vt, 0xFFFDU);
    }
}

static void vt100_process_esc_byte(kira_vt100_t *vt, uint8_t b) {
    if (b < 0x20U) {
        vt100_exec_control(vt, b);
        return;
    }
    if (b == 0x7FU) {
        return;
    }
    if (b >= 0x20U && b <= 0x2FU) {
        /* Intermediate byte (e.g. ESC ( B charset designation): stay in ESC */
        vt->esc_has_intermediate = true;
        return;
    }
    if (vt->esc_has_intermediate) {
        vt->esc_has_intermediate = false;
        vt->state                = KIRA_VT100_STATE_GROUND;
        return;
    }

    if (b == (uint8_t)'[') {
        vt100_csi_reset_params(vt);
        vt->state = KIRA_VT100_STATE_CSI_PARAM;
    } else if (b == (uint8_t)']') {
        vt100_osc_reset(vt);
        vt->state = KIRA_VT100_STATE_OSC_STRING;
    } else if (b == (uint8_t)'P' || b == (uint8_t)'_' ||
               b == (uint8_t)'^' || b == (uint8_t)'X') {
        /* DCS ('P'), APC ('_'), PM ('^'), SOS ('X') — consume silently until ST */
        vt->state = KIRA_VT100_STATE_DCS_IGNORE;
    } else if (b == (uint8_t)'c') {
        kira_vt100_reset(vt);
    } else if (b == (uint8_t)'7') {
        vt->saved_row = vt->cursor_row;
        vt->saved_col = vt->cursor_col;
        vt->state     = KIRA_VT100_STATE_GROUND;
    } else if (b == (uint8_t)'8') {
        vt->cursor_row   = (vt->saved_row < vt->rows) ? vt->saved_row : (uint16_t)(vt->rows - 1U);
        vt->cursor_col   = (vt->saved_col < vt->cols) ? vt->saved_col : (uint16_t)(vt->cols - 1U);
        vt->wrap_pending = false;
        vt->state        = KIRA_VT100_STATE_GROUND;
    } else if (b == (uint8_t)'D') {
        vt100_linefeed(vt);
        vt->state = KIRA_VT100_STATE_GROUND;
    } else if (b == (uint8_t)'E') {
        vt->cursor_col = 0U;
        vt100_linefeed(vt);
        vt->state = KIRA_VT100_STATE_GROUND;
    } else {
        vt->state = KIRA_VT100_STATE_GROUND;
    }
}

static void vt100_process_byte(kira_vt100_t *vt, uint8_t b) {
    /* VT500 anywhere transitions: CAN (0x18) / SUB (0x1A) abort active CSI/OSC/DCS cleanly */
    if (b == 0x18U || b == 0x1AU) {
        vt->utf8_remaining       = 0U;
        vt->esc_has_intermediate = false;
        vt100_csi_reset_params(vt);
        vt100_osc_reset(vt);
        vt->state = KIRA_VT100_STATE_GROUND;
        return;
    }

    /* ESC (0x1B) handling: inside OSC/DCS it may begin ST (ESC \) */
    if (b == 0x1BU) {
        vt->utf8_remaining = 0U;
        if (vt->state == KIRA_VT100_STATE_OSC_STRING) {
            vt->state = KIRA_VT100_STATE_OSC_ESC;
        } else if (vt->state == KIRA_VT100_STATE_DCS_IGNORE) {
            vt->state = KIRA_VT100_STATE_DCS_ESC;
        } else {
            vt->esc_has_intermediate = false;
            vt100_osc_reset(vt);
            vt->state = KIRA_VT100_STATE_ESC;
        }
        return;
    }

    switch (vt->state) {
        case KIRA_VT100_STATE_GROUND:
            vt100_process_ground_byte(vt, b);
            break;

        case KIRA_VT100_STATE_ESC:
            vt100_process_esc_byte(vt, b);
            break;

        case KIRA_VT100_STATE_CSI_PARAM:
            if (b >= (uint8_t)'0' && b <= (uint8_t)'9') {
                if (vt->csi_has_intermediate) {
                    vt->state = KIRA_VT100_STATE_CSI_IGNORE;
                } else {
                    uint32_t v = (uint32_t)vt->cur_param * 10U + (uint32_t)(b - (uint8_t)'0');
                    vt->cur_param       = (v > 9999U) ? 9999U : (uint16_t)v;
                    vt->has_param_digit = true;
                }
            } else if (b == (uint8_t)';') {
                if (vt->csi_has_intermediate) {
                    vt->state = KIRA_VT100_STATE_CSI_IGNORE;
                } else {
                    vt100_csi_push_param(vt);
                }
            } else if (b == (uint8_t)':') {
                /* Subparameter separator not executed: ignore remainder of CSI cleanly */
                vt->state = KIRA_VT100_STATE_CSI_IGNORE;
            } else if (b >= 0x3CU && b <= 0x3FU) {
                /* Private prefix bytes: '<', '=', '>', '?' (only valid before params/intermediates) */
                if (vt->csi_private == 0U && !vt->has_param_digit &&
                    vt->param_count == 0U && !vt->csi_has_intermediate) {
                    vt->csi_private = b;
                } else {
                    vt->state = KIRA_VT100_STATE_CSI_IGNORE;
                }
            } else if (b >= 0x20U && b <= 0x2FU) {
                /* Intermediate bytes: stay in CSI_PARAM */
                vt->csi_has_intermediate = true;
            } else if (b >= 0x40U && b <= 0x7EU) {
                if (vt->has_param_digit || vt->param_count > 0U) {
                    vt100_csi_push_param(vt);
                }
                vt100_dispatch_csi(vt, b);
                vt->state = KIRA_VT100_STATE_GROUND;
            } else if (b < 0x20U) {
                /* Execute C0 controls inline per VT100/ECMA-48 */
                vt100_exec_control(vt, b);
            } else if (b == 0x7FU) {
                /* Ignore DEL in CSI */
            } else {
                vt->state = KIRA_VT100_STATE_CSI_IGNORE;
            }
            break;

        case KIRA_VT100_STATE_CSI_IGNORE:
            if (b >= 0x40U && b <= 0x7EU) {
                vt->state = KIRA_VT100_STATE_GROUND;
            } else if (b < 0x20U) {
                vt100_exec_control(vt, b);
            }
            break;

        case KIRA_VT100_STATE_OSC_STRING:
            if (b == 0x07U) {
                /* BEL terminates OSC string */
                vt100_dispatch_osc(vt);
                vt100_osc_reset(vt);
                vt->state = KIRA_VT100_STATE_GROUND;
            } else if (vt->osc_len + 1U < KIRA_VT100_MAX_OSC_LEN) {
                vt->osc_buf[vt->osc_len++] = (char)b;
            } else {
                vt->osc_overflow = true;
            }
            break;

        case KIRA_VT100_STATE_OSC_ESC:
            if (b == (uint8_t)'\\') {
                /* ST (ESC \) terminates OSC string */
                vt100_dispatch_osc(vt);
                vt100_osc_reset(vt);
                vt->state = KIRA_VT100_STATE_GROUND;
            } else {
                /* Unterminated OSC interrupted by a new ESC sequence */
                vt100_osc_reset(vt);
                vt->esc_has_intermediate = false;
                vt->state                = KIRA_VT100_STATE_ESC;
                vt100_process_esc_byte(vt, b);
            }
            break;

        case KIRA_VT100_STATE_DCS_IGNORE:
            /* Consume all DCS/APC/PM/SOS payload bytes silently until ESC \ or CAN/SUB */
            break;

        case KIRA_VT100_STATE_DCS_ESC:
            if (b == (uint8_t)'\\') {
                vt->state = KIRA_VT100_STATE_GROUND;
            } else {
                vt->esc_has_intermediate = false;
                vt->state                = KIRA_VT100_STATE_ESC;
                vt100_process_esc_byte(vt, b);
            }
            break;
    }
}

int kira_vt100_init(kira_vt100_t *vt, uint16_t rows, uint16_t cols) {
    if (vt == NULL || rows == 0U || cols == 0U ||
        rows > KIRA_VT100_MAX_ROWS || cols > KIRA_VT100_MAX_COLS) {
        return -1;
    }

    memset(vt, 0, sizeof(*vt));
    vt->rows = rows;
    vt->cols = cols;
    vt100_set_default_security_policy(vt);
    kira_vt100_reset(vt);
    return 0;
}

void kira_vt100_reset(kira_vt100_t *vt) {
    if (vt == NULL) {
        return;
    }

    vt->cursor_row           = 0U;
    vt->cursor_col           = 0U;
    vt->saved_row            = 0U;
    vt->saved_col            = 0U;
    vt->wrap_pending         = false;
    vt->cur_fg               = KIRA_VT100_COLOR_DEFAULT;
    vt->cur_bg               = KIRA_VT100_COLOR_DEFAULT;
    vt->cur_attr             = KIRA_VT100_ATTR_NONE;
    vt->state                = KIRA_VT100_STATE_GROUND;
    vt->esc_has_intermediate = false;
    vt->utf8_cp              = 0U;
    vt->utf8_remaining       = 0U;
    vt->scroll_count         = 0U;
    vt->title[0]             = '\0';
    vt->title_len            = 0U;
    vt100_csi_reset_params(vt);
    vt100_osc_reset(vt);
    vt100_clear_screen(vt);
}

size_t kira_vt100_feed(kira_vt100_t *vt, const char *data, size_t len) {
    if (vt == NULL || data == NULL || len == 0U) {
        return 0U;
    }

    for (size_t i = 0U; i < len; ++i) {
        vt100_process_byte(vt, (uint8_t)data[i]);
    }
    return len;
}

static size_t vt100_encode_utf8(uint32_t cp, char out[4]) {
    if (cp <= 0x7FU) {
        out[0] = (char)cp;
        return 1U;
    } else if (cp <= 0x7FFU) {
        out[0] = (char)(0xC0U | (cp >> 6U));
        out[1] = (char)(0x80U | (cp & 0x3FU));
        return 2U;
    } else if (cp <= 0xFFFFU) {
        out[0] = (char)(0xE0U | (cp >> 12U));
        out[1] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        out[2] = (char)(0x80U | (cp & 0x3FU));
        return 3U;
    } else if (cp <= 0x10FFFFU) {
        out[0] = (char)(0xF0U | (cp >> 18U));
        out[1] = (char)(0x80U | ((cp >> 12U) & 0x3FU));
        out[2] = (char)(0x80U | ((cp >> 6U) & 0x3FU));
        out[3] = (char)(0x80U | (cp & 0x3FU));
        return 4U;
    }
    out[0] = '?';
    return 1U;
}

size_t kira_vt100_get_line(const kira_vt100_t *vt, uint16_t row, char *out_buf, size_t buf_sz) {
    if (out_buf == NULL || buf_sz == 0U) {
        return 0U;
    }
    out_buf[0] = '\0';

    if (vt == NULL || row >= vt->rows) {
        return 0U;
    }

    /* Find last non-space column to trim trailing spaces */
    uint16_t last_len = vt->cols;
    while (last_len > 0U && vt->cells[row][last_len - 1U].ch == (uint32_t)' ') {
        last_len--;
    }

    size_t pos = 0U;
    for (uint16_t c = 0U; c < last_len; ++c) {
        char utf8[4];
        size_t n = vt100_encode_utf8(vt->cells[row][c].ch, utf8);
        if (pos + n >= buf_sz) {
            break;
        }
        memcpy(out_buf + pos, utf8, n);
        pos += n;
    }

    out_buf[pos] = '\0';
    return pos;
}

const kira_vt100_cell_t *kira_vt100_get_cell(const kira_vt100_t *vt, uint16_t row, uint16_t col) {
    if (vt == NULL || row >= vt->rows || col >= vt->cols) {
        return NULL;
    }
    return &vt->cells[row][col];
}

void kira_vt100_get_cursor(const kira_vt100_t *vt, uint16_t *out_row, uint16_t *out_col) {
    if (vt == NULL) {
        return;
    }
    if (out_row != NULL) {
        *out_row = vt->cursor_row;
    }
    if (out_col != NULL) {
        *out_col = vt->cursor_col;
    }
}

uint64_t kira_vt100_get_scroll_count(const kira_vt100_t *vt) {
    if (vt == NULL) {
        return 0U;
    }
    return vt->scroll_count;
}

void kira_vt100_set_security_policy(kira_vt100_t *vt, const kira_vt100_security_policy_t *policy) {
    if (vt == NULL) {
        return;
    }
    if (policy == NULL) {
        vt100_set_default_security_policy(vt);
    } else {
        vt->security_policy = *policy;
    }
}

size_t kira_vt100_get_title(const kira_vt100_t *vt, char *out_buf, size_t buf_sz) {
    if (out_buf == NULL || buf_sz == 0U) {
        return 0U;
    }
    out_buf[0] = '\0';

    if (vt == NULL || vt->title_len == 0U) {
        return 0U;
    }

    size_t n = vt->title_len;
    if (n >= buf_sz) {
        n = buf_sz - 1U;
    }
    memcpy(out_buf, vt->title, n);
    out_buf[n] = '\0';
    return n;
}

uint64_t kira_vt100_get_osc52_blocked_count(const kira_vt100_t *vt) {
    if (vt == NULL) {
        return 0U;
    }
    return vt->osc52_blocked_count;
}
