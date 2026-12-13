#ifndef KIRA_MD_H
#define KIRA_MD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v1.1.0 Lightweight Markdown & Word-Wrap Layout Engine
 * Pure C11, 100% self-contained, zero external libraries.
 *
 * Parses Markdown text into styled layout blocks (HEADING_1..3, PARAGRAPH,
 * BULLET, CODE_BLOCK, QUOTE) with inline style spans (bold, italic, inline
 * code, strikethrough, link) and lays out UTF-8 text wrapped cleanly to a
 * target column width without splitting words mid-token when possible.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_MD_OK                   0
#define KIRA_MD_ERR_ARGS            -1
#define KIRA_MD_ERR_NOMEM           -2
#define KIRA_MD_ERR_WIDTH           -3
#define KIRA_MD_ERR_BUFFER_TOO_SMALL -4
#define KIRA_MD_ERR_IO              -5
#define KIRA_MD_ERR_PATH            -6
#define KIRA_MD_ERR_EXPIRED         -7
#define KIRA_MD_ERR_NONCE           -8
#define KIRA_MD_ERR_HASH_MISMATCH   -9
#define KIRA_MD_ERR_SIG_INVALID    -10

/* Maximum validity window for a compositor Ed25519 ack (30 seconds) */
#define KIRA_MD_ACK_MAX_TTL_NS      30000000000ULL

/* Block types */
typedef enum {
    KIRA_MD_BLOCK_HEADING_1 = 0,
    KIRA_MD_BLOCK_HEADING_2,
    KIRA_MD_BLOCK_HEADING_3,
    KIRA_MD_BLOCK_PARAGRAPH,
    KIRA_MD_BLOCK_BULLET,
    KIRA_MD_BLOCK_CODE_BLOCK,
    KIRA_MD_BLOCK_QUOTE
} kira_md_block_type_t;

/* Inline style bitmask flags */
#define KIRA_MD_STYLE_NONE    ((uint8_t)0x00U)
#define KIRA_MD_STYLE_BOLD    ((uint8_t)0x01U)
#define KIRA_MD_STYLE_ITALIC  ((uint8_t)0x02U)
#define KIRA_MD_STYLE_CODE    ((uint8_t)0x04U)
#define KIRA_MD_STYLE_STRIKE  ((uint8_t)0x08U)
#define KIRA_MD_STYLE_LINK    ((uint8_t)0x10U)

#define KIRA_MD_LANG_MAX      32U

/* Styled span referencing byte range [start, start + length) in text */
typedef struct {
    size_t  start;
    size_t  length;
    uint8_t style;
} kira_md_span_t;

/* Single parsed Markdown block */
typedef struct {
    kira_md_block_type_t type;
    char                *text;
    size_t               text_len;
    char                 lang[KIRA_MD_LANG_MAX];
    uint8_t              indent_level;
    kira_md_span_t      *spans;
    size_t               span_count;
    size_t               span_cap;
} kira_md_block_t;

/* Parsed Markdown document */
typedef struct {
    kira_md_block_t *blocks;
    size_t           block_count;
    size_t           block_cap;
} kira_md_doc_t;

/* Layout configuration options */
typedef struct {
    size_t  max_cols;           /* Target column width (must be >= 1) */
    uint8_t tab_width;          /* Spaces per tab in code blocks (default: 4) */
    uint8_t bullet_indent;      /* Spaces per nested bullet level (default: 2) */
    bool    wrap_code_blocks;   /* Wrap overlong code lines to max_cols (default: true) */
    bool    add_blank_lines;    /* Insert blank separator line between blocks (default: true) */
} kira_md_layout_opts_t;

/* Single wrapped visual line */
typedef struct {
    kira_md_block_type_t block_type;
    size_t               block_index;
    bool                 is_blank_sep;
    bool                 is_first_line;
    bool                 is_hard_break;
    char                *text;
    size_t               text_len;
    size_t               col_width;
    size_t               content_offset;
    uint8_t              indent_cols;
    kira_md_span_t      *spans;
    size_t               span_count;
} kira_md_line_t;

/* Laid-out document containing wrapped visual lines */
typedef struct {
    kira_md_line_t *lines;
    size_t          line_count;
    size_t          line_cap;
    size_t          max_cols;
    size_t          widest_line_cols;
} kira_md_layout_t;

/* Populate default layout options for a target column width */
void kira_md_layout_opts_default(kira_md_layout_opts_t *opts, size_t max_cols);

/* Parse Markdown text buffer of length `len` into `out_doc` */
int kira_md_parse(const char *markdown, size_t len, kira_md_doc_t *out_doc);

/* Convenience wrapper for NUL-terminated Markdown strings */
int kira_md_parse_cstr(const char *markdown, kira_md_doc_t *out_doc);

/* Free all memory owned by a parsed Markdown document */
void kira_md_doc_free(kira_md_doc_t *doc);

/* Lay out and word-wrap a parsed Markdown document according to `opts` */
int kira_md_layout(const kira_md_doc_t *doc,
                   const kira_md_layout_opts_t *opts,
                   kira_md_layout_t *out_layout);

/* Free all memory owned by a laid-out document */
void kira_md_layout_free(kira_md_layout_t *layout);

/*
 * Standalone word-wrap helper for plain UTF-8 text.
 * Wraps `text` to `max_cols` without splitting words mid-token when possible.
 * Writes a NUL-terminated result into `out_buf` (capacity `out_cap`).
 * If `out_written` is non-NULL, stores the byte length (excluding NUL).
 */
int kira_md_wrap_text(const char *text,
                      size_t text_len,
                      size_t max_cols,
                      char *out_buf,
                      size_t out_cap,
                      size_t *out_written);

/*
 * Render a laid-out document into a single NUL-terminated plain-text buffer
 * with '\n' line separators.
 */
int kira_md_render_plain(const kira_md_layout_t *layout,
                         char *out_buf,
                         size_t out_cap,
                         size_t *out_written);

/* Human-readable name for a block type */
const char *kira_md_block_type_name(kira_md_block_type_t type);

/* Count display columns (UTF-8 codepoints) in a byte slice */
size_t kira_md_utf8_cols(const char *s, size_t len);

/* =========================================================================
 * RFC-W21-T4-B: Origin-Bound Dual-Store, Compositor Ed25519 Ack & Sanitizer
 * ========================================================================= */

typedef enum {
    KIRA_MD_STORE_USER_FACTS_RO = 0,
    KIRA_MD_STORE_EPISODIC_TAINTED = 1
} kira_md_store_t;

typedef struct {
    uint8_t  nonce[16];
    uint64_t created_ns;
    uint64_t expires_ns;
    uint8_t  fact_sha256[32];
    uint8_t  ed25519_sig[64];
} kira_md_ack_t;

/*
 * Open the user_facts store strictly read-only with O_RDONLY | O_NOFOLLOW | O_CLOEXEC.
 * Rejects NULL/empty paths, '..' traversal sequences, symlinks, and non-regular files.
 */
int kira_md_open_user_facts_ro(const char *path, int *out_fd);

/*
 * Sanitize a fact string by stripping ANSI ESC sequences (CSI/OSC/standalone ESC),
 * C0/DEL control bytes (except ASCII space 0x20), and UTF-8 Unicode BiDi override
 * sequences (U+202A-U+202E, U+2066-U+2069, U+200E-U+200F).
 * Writes a NUL-terminated string into `out` (capacity `cap`).
 */
int kira_md_sanitize_fact(const char *in, size_t len, char *out, size_t cap, size_t *out_len);

/*
 * Verify a compositor Ed25519 acknowledgement over a canonical transcript:
 *   "KIRA_MD_ACK_V1" (14B) || nonce (16B) || le64(created_ns) (8B) ||
 *   le64(expires_ns) (8B) || fact_sha256 (32B)  [total 78 bytes].
 * Rejects expired/excessive-TTL acks (> 30s), all-zero nonces, constant-time
 * fact_sha256 mismatches, and invalid Ed25519 signatures (callback returns 0 on valid).
 */
int kira_md_verify_ack(const kira_md_ack_t *ack,
                       const uint8_t expected_fact_sha256[32],
                       uint64_t now_ns,
                       int (*ed25519_verify_cb)(const uint8_t *msg,
                                                size_t msg_len,
                                                const uint8_t sig64[64],
                                                void *ud),
                       void *ud);

/* =========================================================================
 * RFC-W30-T2 J13 Trimmed: Zero-Flicker SSE Markdown Stream & ANSI Stripper
 * ========================================================================= */

#define KIRA_MD_STREAM_TAIL_CAP   65536U
#define KIRA_MD_ANSI_DISCARD_CAP  64U

typedef enum {
    KIRA_ANSI_NONE = 0,
    KIRA_ANSI_ESC,
    KIRA_ANSI_CSI,
    KIRA_ANSI_OSC
} kira_ansi_state_t;

typedef struct {
    kira_md_doc_t frozen;
    char *tail;
    size_t tail_len, tail_cap; /* hard cap 65536 */
    kira_ansi_state_t ansi_state;
    uint8_t ansi_discard_n; /* <=64 B cap */
    uint8_t utf8_carry[4], utf8_carry_len;
    bool in_code_fence;
    char fence_lang[KIRA_MD_LANG_MAX];
    size_t max_cols, tail_height_floor;
} kira_md_stream_t;

int  kira_md_stream_init(kira_md_stream_t *s, size_t max_cols);
int  kira_md_stream_feed(kira_md_stream_t *s, const char *chunk, size_t len);
int  kira_md_stream_render(const kira_md_stream_t *s, kira_md_layout_t *out_tail);
int  kira_md_stream_rewrap(kira_md_stream_t *s, size_t new_cols);
int  kira_md_stream_finish(kira_md_stream_t *s);
void kira_md_stream_free(kira_md_stream_t *s);
int  kira_md_stream_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_MD_H */
