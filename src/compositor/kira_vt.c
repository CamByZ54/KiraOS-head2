#include "kira_vt.h"

#include <string.h>

/* 16-color ANSI palette tuned for KiraOS Silk Aurora / dark glass surfaces (0xAARRGGBB) */
static const uint32_t KIRA_VT_PALETTE[16] = {
    0xFF161B22U, /*  0: Black */
    0xFFFF5F56U, /*  1: Red */
    0xFF27C93FU, /*  2: Green */
    0xFFFFBD2EU, /*  3: Yellow */
    0xFF58A6FFU, /*  4: Blue */
    0xFFBC8CFFU, /*  5: Magenta */
    0xFF39C5CFU, /*  6: Cyan */
    0xFFD0D7DEU, /*  7: White */
    0xFF6E7681U, /*  8: Bright Black (Gray) */
    0xFFFF7B72U, /*  9: Bright Red */
    0xFF56D364U, /* 10: Bright Green */
    0xFFE3B341U, /* 11: Bright Yellow */
    0xFF79C0FFU, /* 12: Bright Blue */
    0xFFD2A8FFU, /* 13: Bright Magenta */
    0xFF56D4DDU, /* 14: Bright Cyan */
    0xFFFFFFFFU  /* 15: Bright White */
};

static uint16_t vt_clamp_cols(uint16_t cols) {
    if (cols == 0U) {
        return (uint16_t)KIRA_VT_DEFAULT_COLS;
    }
    if (cols > (uint16_t)KIRA_VT_MAX_COLS) {
        return (uint16_t)KIRA_VT_MAX_COLS;
    }
    return cols;
}

static uint16_t vt_clamp_rows(uint16_t rows) {
    if (rows == 0U) {
        return (uint16_t)KIRA_VT_DEFAULT_ROWS;
    }
    if (rows > (uint16_t)KIRA_VT_MAX_ROWS) {
        return (uint16_t)KIRA_VT_MAX_ROWS;
    }
    return rows;
}

static kira_vt_cell_t vt_blank_cell(uint8_t bg) {
    kira_vt_cell_t cell;
    cell.ch   = ' ';
    cell.fg   = KIRA_VT_COLOR_DEFAULT;
    cell.bg   = bg;
    cell.attr = KIRA_VT_ATTR_NONE;
    return cell;
}

static void vt_clear_range(kira_vt_t *vt, uint16_t row, uint16_t col_start, uint16_t col_end) {
    if (row >= vt->rows || col_start >= vt->cols) {
        return;
    }
    if (col_end > vt->cols) {
        col_end = vt->cols;
    }
    kira_vt_cell_t blank = vt_blank_cell(vt->cur_bg);
    for (uint16_t c = col_start; c < col_end; ++c) {
        vt->cells[row][c] = blank;
    }
    vt->dirty = true;
}

static void vt_clear_row(kira_vt_t *vt, uint16_t row) {
    vt_clear_range(vt, row, 0U, vt->cols);
}

static void vt_csi_reset(kira_vt_t *vt) {
    memset(vt->params, 0, sizeof(vt->params));
    vt->param_count     = 0U;
    vt->param_has_digit = false;
    vt->csi_private     = false;
}

static int vt_csi_param(const kira_vt_t *vt, size_t idx, int default_val) {
    if (idx >= vt->param_count) {
        return default_val;
    }
    int v = vt->params[idx];
    return (v <= 0) ? default_val : v;
}

static void vt_save_cursor(kira_vt_t *vt) {
    vt->saved_row  = vt->cur_row;
    vt->saved_col  = vt->cur_col;
    vt->saved_fg   = vt->cur_fg;
    vt->saved_bg   = vt->cur_bg;
    vt->saved_attr = vt->cur_attr;
    vt->has_saved  = true;
}

static void vt_restore_cursor(kira_vt_t *vt) {
    if (!vt->has_saved) {
        return;
    }
    vt->cur_row      = (vt->saved_row < vt->rows) ? vt->saved_row : (uint16_t)(vt->rows - 1U);
    vt->cur_col      = (vt->saved_col < vt->cols) ? vt->saved_col : (uint16_t)(vt->cols - 1U);
    vt->cur_fg       = vt->saved_fg;
    vt->cur_bg       = vt->saved_bg;
    vt->cur_attr     = vt->saved_attr;
    vt->pending_wrap = false;
    vt->dirty        = true;
}

static void vt_linefeed(kira_vt_t *vt) {
    vt->pending_wrap = false;
    if (vt->cur_row + 1U < vt->rows) {
        vt->cur_row++;
    } else {
        kira_vt_scroll_up(vt, 1U);
    }
    vt->dirty = true;
}

static void vt_apply_sgr(kira_vt_t *vt) {
    if (vt->param_count == 0U) {
        vt->cur_fg   = KIRA_VT_COLOR_DEFAULT;
        vt->cur_bg   = KIRA_VT_COLOR_DEFAULT;
        vt->cur_attr = KIRA_VT_ATTR_NONE;
        return;
    }

    for (size_t i = 0U; i < vt->param_count; ++i) {
        int code = vt->params[i];
        if (code == 0) {
            vt->cur_fg   = KIRA_VT_COLOR_DEFAULT;
            vt->cur_bg   = KIRA_VT_COLOR_DEFAULT;
            vt->cur_attr = KIRA_VT_ATTR_NONE;
        } else if (code == 1) {
            vt->cur_attr |= KIRA_VT_ATTR_BOLD;
        } else if (code == 2) {
            vt->cur_attr |= KIRA_VT_ATTR_DIM;
        } else if (code == 4) {
            vt->cur_attr |= KIRA_VT_ATTR_UNDERLINE;
        } else if (code == 7) {
            vt->cur_attr |= KIRA_VT_ATTR_REVERSE;
        } else if (code == 21 || code == 22) {
            vt->cur_attr &= (uint8_t)~(KIRA_VT_ATTR_BOLD | KIRA_VT_ATTR_DIM);
        } else if (code == 24) {
            vt->cur_attr &= (uint8_t)~KIRA_VT_ATTR_UNDERLINE;
        } else if (code == 27) {
            vt->cur_attr &= (uint8_t)~KIRA_VT_ATTR_REVERSE;
        } else if (code >= 30 && code <= 37) {
            vt->cur_fg = (uint8_t)(code - 30);
        } else if (code == 39) {
            vt->cur_fg = KIRA_VT_COLOR_DEFAULT;
        } else if (code >= 40 && code <= 47) {
            vt->cur_bg = (uint8_t)(code - 40);
        } else if (code == 49) {
            vt->cur_bg = KIRA_VT_COLOR_DEFAULT;
        } else if (code >= 90 && code <= 97) {
            vt->cur_fg = (uint8_t)((code - 90) + 8);
        } else if (code >= 100 && code <= 107) {
            vt->cur_bg = (uint8_t)((code - 100) + 8);
        }
    }
}

static void vt_dispatch_csi(kira_vt_t *vt, char final_ch) {
    /* Finalize trailing parameter if digits were seen (or after a trailing ';') */
    if (vt->param_has_digit && vt->param_count < KIRA_VT_MAX_PARAMS) {
        vt->param_count++;
    }

    /* Handle DEC private modes (?25h / ?25l etc.) */
    if (vt->csi_private) {
        if (final_ch == 'h' || final_ch == 'l') {
            bool set = (final_ch == 'h');
            for (size_t i = 0U; i < vt->param_count; ++i) {
                if (vt->params[i] == 25) {
                    vt->cursor_visible = set;
                    vt->dirty          = true;
                }
            }
        }
        return;
    }

    switch (final_ch) {
    case 'A': { /* CUU: Cursor Up */
        int n = vt_csi_param(vt, 0U, 1);
        vt->cur_row      = (n >= (int)vt->cur_row) ? 0U : (uint16_t)(vt->cur_row - (uint16_t)n);
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'B': { /* CUD: Cursor Down */
        int n   = vt_csi_param(vt, 0U, 1);
        int dst = (int)vt->cur_row + n;
        if (dst >= (int)vt->rows) {
            dst = (int)vt->rows - 1;
        }
        vt->cur_row      = (uint16_t)dst;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'C': { /* CUF: Cursor Forward */
        int n   = vt_csi_param(vt, 0U, 1);
        int dst = (int)vt->cur_col + n;
        if (dst >= (int)vt->cols) {
            dst = (int)vt->cols - 1;
        }
        vt->cur_col      = (uint16_t)dst;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'D': { /* CUB: Cursor Back */
        int n = vt_csi_param(vt, 0U, 1);
        vt->cur_col      = (n >= (int)vt->cur_col) ? 0U : (uint16_t)(vt->cur_col - (uint16_t)n);
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'E': { /* CNL: Cursor Next Line */
        int n   = vt_csi_param(vt, 0U, 1);
        int dst = (int)vt->cur_row + n;
        if (dst >= (int)vt->rows) {
            dst = (int)vt->rows - 1;
        }
        vt->cur_row      = (uint16_t)dst;
        vt->cur_col      = 0U;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'F': { /* CPL: Cursor Previous Line */
        int n = vt_csi_param(vt, 0U, 1);
        vt->cur_row      = (n >= (int)vt->cur_row) ? 0U : (uint16_t)(vt->cur_row - (uint16_t)n);
        vt->cur_col      = 0U;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'G': { /* CHA: Cursor Horizontal Absolute (1-based) */
        int col = vt_csi_param(vt, 0U, 1) - 1;
        if (col < 0) {
            col = 0;
        } else if (col >= (int)vt->cols) {
            col = (int)vt->cols - 1;
        }
        vt->cur_col      = (uint16_t)col;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'd': { /* VPA: Vertical Position Absolute (1-based) */
        int row = vt_csi_param(vt, 0U, 1) - 1;
        if (row < 0) {
            row = 0;
        } else if (row >= (int)vt->rows) {
            row = (int)vt->rows - 1;
        }
        vt->cur_row      = (uint16_t)row;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'H':
    case 'f': { /* CUP / HVP: Cursor Position (1-based row;col) */
        int row = vt_csi_param(vt, 0U, 1) - 1;
        int col = vt_csi_param(vt, 1U, 1) - 1;
        if (row < 0) {
            row = 0;
        } else if (row >= (int)vt->rows) {
            row = (int)vt->rows - 1;
        }
        if (col < 0) {
            col = 0;
        } else if (col >= (int)vt->cols) {
            col = (int)vt->cols - 1;
        }
        vt->cur_row      = (uint16_t)row;
        vt->cur_col      = (uint16_t)col;
        vt->pending_wrap = false;
        vt->dirty        = true;
        break;
    }
    case 'J': { /* ED: Erase in Display */
        int mode = (vt->param_count > 0U) ? vt->params[0] : 0;
        if (mode == 0) {
            vt_clear_range(vt, vt->cur_row, vt->cur_col, vt->cols);
            for (uint16_t r = (uint16_t)(vt->cur_row + 1U); r < vt->rows; ++r) {
                vt_clear_row(vt, r);
            }
        } else if (mode == 1) {
            for (uint16_t r = 0U; r < vt->cur_row; ++r) {
                vt_clear_row(vt, r);
            }
            vt_clear_range(vt, vt->cur_row, 0U, (uint16_t)(vt->cur_col + 1U));
        } else if (mode == 2 || mode == 3) {
            for (uint16_t r = 0U; r < vt->rows; ++r) {
                vt_clear_row(vt, r);
            }
        }
        break;
    }
    case 'K': { /* EL: Erase in Line */
        int mode = (vt->param_count > 0U) ? vt->params[0] : 0;
        if (mode == 0) {
            vt_clear_range(vt, vt->cur_row, vt->cur_col, vt->cols);
        } else if (mode == 1) {
            vt_clear_range(vt, vt->cur_row, 0U, (uint16_t)(vt->cur_col + 1U));
        } else if (mode == 2) {
            vt_clear_row(vt, vt->cur_row);
        }
        break;
    }
    case 'S': { /* SU: Scroll Up */
        int n = vt_csi_param(vt, 0U, 1);
        kira_vt_scroll_up(vt, (uint16_t)n);
        break;
    }
    case 'T': { /* SD: Scroll Down */
        int n = vt_csi_param(vt, 0U, 1);
        kira_vt_scroll_down(vt, (uint16_t)n);
        break;
    }
    case 'm': { /* SGR: Select Graphic Rendition */
        vt_apply_sgr(vt);
        break;
    }
    case 's': { /* SCP: Save Cursor Position */
        vt_save_cursor(vt);
        break;
    }
    case 'u': { /* RCP: Restore Cursor Position */
        vt_restore_cursor(vt);
        break;
    }
    case 'h':
    case 'l': { /* SM / RM: Mode 20 (LNM: Line Feed / New Line Mode) */
        bool set = (final_ch == 'h');
        for (size_t i = 0U; i < vt->param_count; ++i) {
            if (vt->params[i] == 20) {
                vt->auto_cr_on_lf = set;
            }
        }
        break;
    }
    default:
        /* Unrecognized CSI sequence: safely ignore */
        break;
    }
}

void kira_vt_init(kira_vt_t *vt, uint16_t cols, uint16_t rows) {
    if (!vt) {
        return;
    }
    memset(vt, 0, sizeof(*vt));
    vt->cols          = vt_clamp_cols(cols);
    vt->rows          = vt_clamp_rows(rows);
    vt->auto_cr_on_lf = true;
    kira_vt_reset(vt);
}

void kira_vt_reset(kira_vt_t *vt) {
    if (!vt) {
        return;
    }
    uint16_t cols       = vt_clamp_cols(vt->cols);
    uint16_t rows       = vt_clamp_rows(vt->rows);
    bool     auto_cr    = vt->auto_cr_on_lf;

    vt->cols            = cols;
    vt->rows            = rows;
    vt->cur_row         = 0U;
    vt->cur_col         = 0U;
    vt->pending_wrap    = false;
    vt->cursor_visible  = true;
    vt->auto_cr_on_lf   = auto_cr;
    vt->cur_fg          = KIRA_VT_COLOR_DEFAULT;
    vt->cur_bg          = KIRA_VT_COLOR_DEFAULT;
    vt->cur_attr        = KIRA_VT_ATTR_NONE;
    vt->saved_row       = 0U;
    vt->saved_col       = 0U;
    vt->saved_fg        = KIRA_VT_COLOR_DEFAULT;
    vt->saved_bg        = KIRA_VT_COLOR_DEFAULT;
    vt->saved_attr      = KIRA_VT_ATTR_NONE;
    vt->has_saved       = false;
    vt->state           = KIRA_VT_STATE_GROUND;
    vt->scroll_count    = 0U;
    vt_csi_reset(vt);

    kira_vt_cell_t blank = vt_blank_cell(KIRA_VT_COLOR_DEFAULT);
    for (uint16_t r = 0U; r < KIRA_VT_MAX_ROWS; ++r) {
        for (uint16_t c = 0U; c < KIRA_VT_MAX_COLS; ++c) {
            vt->cells[r][c] = blank;
        }
    }
    vt->dirty = true;
}

void kira_vt_resize(kira_vt_t *vt, uint16_t cols, uint16_t rows) {
    if (!vt) {
        return;
    }
    uint16_t old_cols = vt->cols;
    uint16_t old_rows = vt->rows;
    uint16_t new_cols = vt_clamp_cols(cols);
    uint16_t new_rows = vt_clamp_rows(rows);

    kira_vt_cell_t blank = vt_blank_cell(KIRA_VT_COLOR_DEFAULT);

    /* Clear newly exposed columns in existing rows */
    if (new_cols > old_cols) {
        uint16_t shared_rows = (old_rows < new_rows) ? old_rows : new_rows;
        for (uint16_t r = 0U; r < shared_rows; ++r) {
            for (uint16_t c = old_cols; c < new_cols; ++c) {
                vt->cells[r][c] = blank;
            }
        }
    }
    /* Clear newly exposed rows */
    if (new_rows > old_rows) {
        for (uint16_t r = old_rows; r < new_rows; ++r) {
            for (uint16_t c = 0U; c < new_cols; ++c) {
                vt->cells[r][c] = blank;
            }
        }
    }

    vt->cols = new_cols;
    vt->rows = new_rows;
    if (vt->cur_row >= vt->rows) {
        vt->cur_row = (uint16_t)(vt->rows - 1U);
    }
    if (vt->cur_col >= vt->cols) {
        vt->cur_col = (uint16_t)(vt->cols - 1U);
    }
    vt->pending_wrap = false;
    vt->dirty        = true;
}

void kira_vt_set_auto_cr(kira_vt_t *vt, bool enable) {
    if (!vt) {
        return;
    }
    vt->auto_cr_on_lf = enable;
}

void kira_vt_clear(kira_vt_t *vt) {
    if (!vt) {
        return;
    }
    for (uint16_t r = 0U; r < vt->rows; ++r) {
        vt_clear_row(vt, r);
    }
    vt->cur_row      = 0U;
    vt->cur_col      = 0U;
    vt->pending_wrap = false;
    vt->dirty        = true;
}

void kira_vt_scroll_up(kira_vt_t *vt, uint16_t lines) {
    if (!vt || lines == 0U || vt->rows == 0U) {
        return;
    }
    if (lines >= vt->rows) {
        for (uint16_t r = 0U; r < vt->rows; ++r) {
            vt_clear_row(vt, r);
        }
        vt->scroll_count += lines;
        vt->dirty = true;
        return;
    }

    for (uint16_t r = 0U; r < (uint16_t)(vt->rows - lines); ++r) {
        memcpy(vt->cells[r], vt->cells[r + lines], sizeof(kira_vt_cell_t) * vt->cols);
    }
    for (uint16_t r = (uint16_t)(vt->rows - lines); r < vt->rows; ++r) {
        vt_clear_row(vt, r);
    }
    vt->scroll_count += lines;
    vt->dirty = true;
}

void kira_vt_scroll_down(kira_vt_t *vt, uint16_t lines) {
    if (!vt || lines == 0U || vt->rows == 0U) {
        return;
    }
    if (lines >= vt->rows) {
        for (uint16_t r = 0U; r < vt->rows; ++r) {
            vt_clear_row(vt, r);
        }
        vt->dirty = true;
        return;
    }

    for (uint16_t r = (uint16_t)(vt->rows - 1U); r >= lines; --r) {
        memcpy(vt->cells[r], vt->cells[r - lines], sizeof(kira_vt_cell_t) * vt->cols);
        if (r == lines) {
            break;
        }
    }
    for (uint16_t r = 0U; r < lines; ++r) {
        vt_clear_row(vt, r);
    }
    vt->dirty = true;
}

void kira_vt_put_char(kira_vt_t *vt, char ch) {
    if (!vt) {
        return;
    }
    unsigned char uc = (unsigned char)ch;

    switch (vt->state) {
    case KIRA_VT_STATE_GROUND:
        if (uc == 0x1BU) { /* ESC */
            vt->state = KIRA_VT_STATE_ESC;
        } else if (uc == '\r') {
            vt->cur_col      = 0U;
            vt->pending_wrap = false;
            vt->dirty        = true;
        } else if (uc == '\n' || uc == '\v' || uc == '\f') {
            if (vt->auto_cr_on_lf) {
                vt->cur_col = 0U;
            }
            vt_linefeed(vt);
        } else if (uc == '\b') {
            if (vt->pending_wrap) {
                vt->pending_wrap = false;
            } else if (vt->cur_col > 0U) {
                vt->cur_col--;
            }
            vt->dirty = true;
        } else if (uc == '\t') {
            vt->pending_wrap = false;
            uint16_t next_tab = (uint16_t)(((vt->cur_col / KIRA_VT_TAB_WIDTH) + 1U) * KIRA_VT_TAB_WIDTH);
            if (next_tab >= vt->cols) {
                next_tab = (uint16_t)(vt->cols - 1U);
            }
            vt->cur_col = next_tab;
            vt->dirty   = true;
        } else if (uc >= 0x20U && uc <= 0x7EU) {
            if (vt->pending_wrap) {
                vt->cur_col = 0U;
                vt_linefeed(vt);
            }
            kira_vt_cell_t *cell = &vt->cells[vt->cur_row][vt->cur_col];
            cell->ch   = (char)uc;
            cell->fg   = vt->cur_fg;
            cell->bg   = vt->cur_bg;
            cell->attr = vt->cur_attr;

            if (vt->cur_col + 1U < vt->cols) {
                vt->cur_col++;
            } else {
                vt->pending_wrap = true;
            }
            vt->dirty = true;
        }
        /* Other C0 controls (NUL, BEL, etc.) and non-ASCII bytes are ignored cleanly */
        break;

    case KIRA_VT_STATE_ESC:
        if (uc == '[') {
            vt_csi_reset(vt);
            vt->state = KIRA_VT_STATE_CSI;
        } else if (uc == ']') {
            vt->state = KIRA_VT_STATE_OSC;
        } else if (uc == '(' || uc == ')') {
            vt->state = KIRA_VT_STATE_CHARSET;
        } else if (uc == '7') {
            vt_save_cursor(vt);
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == '8') {
            vt_restore_cursor(vt);
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == 'c') { /* RIS: Full Reset */
            kira_vt_reset(vt);
        } else if (uc == 'D') { /* IND: Index */
            vt_linefeed(vt);
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == 'E') { /* NEL: Next Line */
            vt->cur_col = 0U;
            vt_linefeed(vt);
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == 'M') { /* RI: Reverse Index */
            vt->pending_wrap = false;
            if (vt->cur_row > 0U) {
                vt->cur_row--;
            } else {
                kira_vt_scroll_down(vt, 1U);
            }
            vt->dirty = true;
            vt->state = KIRA_VT_STATE_GROUND;
        } else {
            vt->state = KIRA_VT_STATE_GROUND;
        }
        break;

    case KIRA_VT_STATE_CSI:
        if (uc == '?' && vt->param_count == 0U && !vt->param_has_digit) {
            vt->csi_private = true;
        } else if (uc >= '0' && uc <= '9') {
            if (vt->param_count < KIRA_VT_MAX_PARAMS) {
                int digit = (int)(uc - '0');
                int cur   = vt->params[vt->param_count];
                if (cur < 100000) {
                    vt->params[vt->param_count] = cur * 10 + digit;
                }
                vt->param_has_digit = true;
            }
        } else if (uc == ';') {
            if (vt->param_count < KIRA_VT_MAX_PARAMS) {
                vt->param_count++;
            }
            vt->param_has_digit = false;
        } else if (uc >= 0x40U && uc <= 0x7EU) {
            vt_dispatch_csi(vt, (char)uc);
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == 0x1BU) {
            /* Aborted CSI, start new ESC sequence */
            vt->state = KIRA_VT_STATE_ESC;
        } else if (uc < 0x20U) {
            /* Ignore embedded C0 controls inside CSI */
        }
        /* Intermediate bytes (0x20..0x2F) are consumed until final byte */
        break;

    case KIRA_VT_STATE_OSC:
        if (uc == 0x07U) { /* BEL terminates OSC */
            vt->state = KIRA_VT_STATE_GROUND;
        } else if (uc == 0x1BU) {
            vt->state = KIRA_VT_STATE_OSC_ESC;
        }
        break;

    case KIRA_VT_STATE_OSC_ESC:
        if (uc == '\\') { /* ST (ESC \) terminates OSC */
            vt->state = KIRA_VT_STATE_GROUND;
        } else {
            vt->state = KIRA_VT_STATE_OSC;
        }
        break;

    case KIRA_VT_STATE_CHARSET:
        /* Consume single charset designator byte (e.g. ESC ( B) */
        vt->state = KIRA_VT_STATE_GROUND;
        break;
    }
}

void kira_vt_feed(kira_vt_t *vt, const char *data, size_t len) {
    if (!vt || !data || len == 0U) {
        return;
    }
    for (size_t i = 0U; i < len; ++i) {
        kira_vt_put_char(vt, data[i]);
    }
}

void kira_vt_feed_str(kira_vt_t *vt, const char *str) {
    if (!vt || !str) {
        return;
    }
    kira_vt_feed(vt, str, strlen(str));
}

const kira_vt_cell_t *kira_vt_cell(const kira_vt_t *vt, uint16_t row, uint16_t col) {
    if (!vt || row >= vt->rows || col >= vt->cols) {
        return NULL;
    }
    return &vt->cells[row][col];
}

size_t kira_vt_row_text(const kira_vt_t *vt, uint16_t row, char *out_buf, size_t out_cap) {
    if (!vt || !out_buf || out_cap == 0U || row >= vt->rows) {
        if (out_buf && out_cap > 0U) {
            out_buf[0] = '\0';
        }
        return 0U;
    }

    size_t last_non_space = 0U;
    for (uint16_t c = 0U; c < vt->cols; ++c) {
        if (vt->cells[row][c].ch != ' ' && vt->cells[row][c].ch != '\0') {
            last_non_space = (size_t)c + 1U;
        }
    }

    size_t copy_len = last_non_space;
    if (copy_len >= out_cap) {
        copy_len = out_cap - 1U;
    }
    for (size_t c = 0U; c < copy_len; ++c) {
        out_buf[c] = vt->cells[row][c].ch;
    }
    out_buf[copy_len] = '\0';
    return copy_len;
}

uint32_t kira_vt_palette_argb(uint8_t color_idx, uint32_t default_argb) {
    if (color_idx < 16U) {
        return KIRA_VT_PALETTE[color_idx];
    }
    return default_argb;
}

uint32_t kira_vt_cell_fg_argb(const kira_vt_cell_t *cell, uint32_t default_fg, uint32_t default_bg) {
    if (!cell) {
        return default_fg;
    }
    uint8_t fg_idx = cell->fg;
    if ((cell->attr & KIRA_VT_ATTR_BOLD) != 0U && fg_idx < 8U) {
        fg_idx = (uint8_t)(fg_idx + 8U);
    }
    uint32_t fg = kira_vt_palette_argb(fg_idx, default_fg);
    uint32_t bg = kira_vt_palette_argb(cell->bg, default_bg);
    return ((cell->attr & KIRA_VT_ATTR_REVERSE) != 0U) ? bg : fg;
}

uint32_t kira_vt_cell_bg_argb(const kira_vt_cell_t *cell, uint32_t default_fg, uint32_t default_bg) {
    if (!cell) {
        return default_bg;
    }
    uint8_t fg_idx = cell->fg;
    if ((cell->attr & KIRA_VT_ATTR_BOLD) != 0U && fg_idx < 8U) {
        fg_idx = (uint8_t)(fg_idx + 8U);
    }
    uint32_t fg = kira_vt_palette_argb(fg_idx, default_fg);
    uint32_t bg = kira_vt_palette_argb(cell->bg, default_bg);
    return ((cell->attr & KIRA_VT_ATTR_REVERSE) != 0U) ? fg : bg;
}
