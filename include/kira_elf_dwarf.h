#ifndef KIRA_ELF_DWARF_H
#define KIRA_ELF_DWARF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.1.0 DWARF .debug_line LEB128 Line-Number Program Decoder
 * & Crash Address Symbolizer.
 *
 * Pure C11, self-contained, zero external dependencies.
 * All public identifiers are prefixed with kira_dwarf_ / KIRA_DWARF_.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Capacity & string limits */
#define KIRA_DWARF_MAX_DIRS            32U
#define KIRA_DWARF_MAX_FILES           64U
#define KIRA_DWARF_MAX_ROWS           512U
#define KIRA_DWARF_MAX_STD_OPCODES     16U
#define KIRA_DWARF_MAX_NAME_LEN       128U
#define KIRA_DWARF_MAX_PATH_LEN       256U

/* Status / error codes */
#define KIRA_DWARF_OK                   0
#define KIRA_DWARF_ERR_ARGS            -1
#define KIRA_DWARF_ERR_EOF             -2
#define KIRA_DWARF_ERR_OVERFLOW        -3
#define KIRA_DWARF_ERR_UNSUPPORTED     -4
#define KIRA_DWARF_ERR_MALFORMED       -5
#define KIRA_DWARF_ERR_CAPACITY        -6
#define KIRA_DWARF_ERR_NOT_FOUND       -7

/* DWARF Standard Line-Number Opcodes (DW_LNS_*) */
#define KIRA_DWARF_LNS_COPY               1U
#define KIRA_DWARF_LNS_ADVANCE_PC         2U
#define KIRA_DWARF_LNS_ADVANCE_LINE       3U
#define KIRA_DWARF_LNS_SET_FILE           4U
#define KIRA_DWARF_LNS_SET_COLUMN         5U
#define KIRA_DWARF_LNS_NEGATE_STMT        6U
#define KIRA_DWARF_LNS_SET_BASIC_BLOCK    7U
#define KIRA_DWARF_LNS_CONST_ADD_PC       8U
#define KIRA_DWARF_LNS_FIXED_ADVANCE_PC   9U
#define KIRA_DWARF_LNS_SET_PROLOGUE_END  10U
#define KIRA_DWARF_LNS_SET_EPILOGUE_BEG  11U
#define KIRA_DWARF_LNS_SET_ISA           12U

/* DWARF Extended Line-Number Opcodes (DW_LNE_*) */
#define KIRA_DWARF_LNE_END_SEQUENCE       1U
#define KIRA_DWARF_LNE_SET_ADDRESS        2U
#define KIRA_DWARF_LNE_DEFINE_FILE        3U
#define KIRA_DWARF_LNE_SET_DISCRIMINATOR  4U

/* DWARF v5 Line-Number Header Content Types (DW_LNCT_*) */
#define KIRA_DWARF_LNCT_PATH              1U
#define KIRA_DWARF_LNCT_DIRECTORY_INDEX   2U
#define KIRA_DWARF_LNCT_TIMESTAMP         3U
#define KIRA_DWARF_LNCT_SIZE              4U
#define KIRA_DWARF_LNCT_MD5               5U

/* DWARF v5 Attribute Form Encodings (DW_FORM_*) */
#define KIRA_DWARF_FORM_DATA2          0x05U
#define KIRA_DWARF_FORM_DATA4          0x06U
#define KIRA_DWARF_FORM_DATA8          0x07U
#define KIRA_DWARF_FORM_STRING         0x08U
#define KIRA_DWARF_FORM_DATA1          0x0BU
#define KIRA_DWARF_FORM_UDATA          0x0FU
#define KIRA_DWARF_FORM_DATA16         0x1EU

/* Matrix row flag bits */
#define KIRA_DWARF_ROW_IS_STMT         (1U << 0)
#define KIRA_DWARF_ROW_BASIC_BLOCK     (1U << 1)
#define KIRA_DWARF_ROW_END_SEQUENCE    (1U << 2)
#define KIRA_DWARF_ROW_PROLOGUE_END    (1U << 3)
#define KIRA_DWARF_ROW_EPILOGUE_BEG    (1U << 4)

/* File table entry from .debug_line header or DW_LNE_define_file */
typedef struct {
    char     name[KIRA_DWARF_MAX_NAME_LEN];
    uint32_t dir_idx;
    uint64_t mtime;
    uint64_t size;
} kira_dwarf_file_entry_t;

/* Parsed DWARF v4/v5 .debug_line program header */
typedef struct {
    uint32_t unit_length;
    uint16_t version;
    uint8_t  address_size;
    uint8_t  segment_selector_size;
    uint32_t header_length;
    uint8_t  min_inst_len;
    uint8_t  max_ops_per_inst;
    uint8_t  default_is_stmt;
    int8_t   line_base;
    uint8_t  line_range;
    uint8_t  opcode_base;
    uint8_t  std_opcode_lengths[KIRA_DWARF_MAX_STD_OPCODES];

    size_t   prog_offset;   /* Byte offset of line-number bytecode in unit buffer */
    size_t   unit_end;      /* Byte offset of end of this compilation unit */

    uint32_t dir_count;
    char     dirs[KIRA_DWARF_MAX_DIRS][KIRA_DWARF_MAX_NAME_LEN];

    uint32_t file_count;
    kira_dwarf_file_entry_t files[KIRA_DWARF_MAX_FILES];
} kira_dwarf_line_header_t;

/* Single emitted row in the DWARF line-number matrix */
typedef struct {
    uint64_t address;
    uint32_t file_idx;
    uint32_t line;
    uint32_t column;
    uint32_t isa;
    uint32_t discriminator;
    uint8_t  flags;
} kira_dwarf_line_row_t;

/* Decoded .debug_line unit (header + emitted matrix rows) */
typedef struct {
    kira_dwarf_line_header_t header;
    size_t                   row_count;
    kira_dwarf_line_row_t    rows[KIRA_DWARF_MAX_ROWS];
} kira_dwarf_line_unit_t;

/* Resolved crash symbolization result for a query RIP */
typedef struct {
    uint64_t query_rip;
    uint64_t row_addr;
    uint32_t file_idx;
    uint32_t line;
    uint32_t column;
    uint8_t  flags;
    char     file_path[KIRA_DWARF_MAX_PATH_LEN];
} kira_dwarf_loc_t;

/*
 * Decode an unsigned LEB128 integer with strict bounds and 64-bit
 * shift-overflow protection. On error, *offset is left unmodified.
 */
int kira_dwarf_uleb128(const uint8_t *buf, size_t len,
                       size_t *offset, uint64_t *out_val);

/*
 * Decode a signed LEB128 integer with strict bounds, UB-free sign extension,
 * and 64-bit shift-overflow protection. On error, *offset is left unmodified.
 */
int kira_dwarf_sleb128(const uint8_t *buf, size_t len,
                       size_t *offset, int64_t *out_val);

/*
 * Parse a DWARF v4 or v5 .debug_line compilation unit header starting at *offset.
 * default_addr_size (4 or 8) is used for DWARF v4 units (which omit address_size).
 * On success, *offset is advanced to the start of the line-number bytecode.
 */
int kira_dwarf_parse_header(const uint8_t *buf, size_t len,
                            size_t *offset, uint8_t default_addr_size,
                            kira_dwarf_line_header_t *out_hdr);

/*
 * Execute a DWARF v4/v5 line-number program bytecode stream using the given
 * header parameters, emitting (address, file_idx, line, ...) matrix rows into
 * out_rows[0 .. max_rows-1].
 * Note: hdr may be updated if DW_LNE_define_file appends a file entry.
 */
int kira_dwarf_run_line_prog(kira_dwarf_line_header_t *hdr,
                             const uint8_t *prog, size_t prog_len,
                             kira_dwarf_line_row_t *out_rows,
                             size_t max_rows, size_t *out_row_count);

/*
 * Parse a complete .debug_line unit (header + bytecode execution) into out_unit.
 * On success, *offset is advanced to out_unit->header.unit_end.
 */
int kira_dwarf_decode_unit(const uint8_t *buf, size_t len,
                           size_t *offset, uint8_t default_addr_size,
                           kira_dwarf_line_unit_t *out_unit);

/*
 * Resolve a file index from a decoded header into a combined directory/file path.
 * Handles DWARF v4 (1-based) and DWARF v5 (0-based) file & directory tables.
 */
int kira_dwarf_resolve_file(const kira_dwarf_line_header_t *hdr,
                            uint32_t file_idx,
                            char *out_path, size_t out_path_size);

/*
 * Symbolize a query instruction pointer (RIP) against a decoded line unit,
 * returning the exact file_idx, file_path, and line number.
 */
int kira_dwarf_symbolize_rip(const kira_dwarf_line_unit_t *unit,
                             uint64_t rip,
                             kira_dwarf_loc_t *out_loc);

/*
 * Symbolize a query RIP across a raw .debug_line section containing one or
 * more concatenated DWARF v4/v5 compilation units.
 */
int kira_dwarf_symbolize_section(const uint8_t *section, size_t section_len,
                                 uint8_t default_addr_size, uint64_t rip,
                                 kira_dwarf_loc_t *out_loc);

/*
 * Format a resolved location as "<file_path>:<line>" into out_buf.
 */
int kira_dwarf_format_loc(const kira_dwarf_loc_t *loc,
                          char *out_buf, size_t out_buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ELF_DWARF_H */
