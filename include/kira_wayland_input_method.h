#ifndef KIRA_WAYLAND_INPUT_METHOD_H
#define KIRA_WAYLAND_INPUT_METHOD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.0.0 Wayland zwp_text_input_v3 / Input Method Engine (IME)
 * Preedit, Commit-String & Hindi/Indic Devanagari Composition Engine
 *
 * Pure C11, 100% self-contained, zero external dependencies.
 * All public symbols are prefixed with kira_ime_ / KIRA_IME_.
 *
 * Implements:
 *   - zwp_text_input_v3 double-buffered pending/committed state machine:
 *       enter, leave, enable, disable, set_surrounding_text,
 *       set_text_change_cause, set_content_type, set_cursor_rectangle,
 *       commit (with monotonic serial tracking), and done synchronization
 *   - Double-buffered compositor-to-client events:
 *       preedit_string (UTF-8 byte cursor_begin/cursor_end highlight),
 *       commit_string (clean UTF-8), delete_surrounding_text, done(serial)
 *   - Preedit composition buffer with UTF-8 boundary validation and
 *     up to 8 ranked candidates
 *   - Built-in phonetic Hindi/Devanagari transliteration engine
 *     (curated lexicon + rule-based syllable transliterator)
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_IME_SURROUNDING_MAX    512U
#define KIRA_IME_PREEDIT_MAX        256U
#define KIRA_IME_COMMIT_MAX         256U
#define KIRA_IME_RAW_MAX            128U
#define KIRA_IME_CANDIDATE_MAX      8U
#define KIRA_IME_EVENT_QUEUE_CAP    64U

/* Return status codes */
typedef enum {
    KIRA_IME_OK                     =  0,
    KIRA_IME_ERR_INVALID_ARG        = -1,
    KIRA_IME_ERR_NOT_FOCUSED        = -2,
    KIRA_IME_ERR_NOT_ENABLED        = -3,
    KIRA_IME_ERR_INVALID_UTF8       = -4,
    KIRA_IME_ERR_INVALID_CURSOR     = -5,
    KIRA_IME_ERR_INVALID_RECT       = -6,
    KIRA_IME_ERR_BUFFER_TOO_SMALL   = -7,
    KIRA_IME_ERR_OUT_OF_RANGE       = -8,
    KIRA_IME_ERR_NO_PREEDIT         = -9
} kira_ime_status_t;

/* zwp_text_input_v3.change_cause */
typedef enum {
    KIRA_IME_CHANGE_CAUSE_INPUT_METHOD = 0,
    KIRA_IME_CHANGE_CAUSE_OTHER        = 1
} kira_ime_change_cause_t;

/* zwp_text_input_v3.content_hint bitmask */
typedef enum {
    KIRA_IME_HINT_NONE                = 0x000U,
    KIRA_IME_HINT_COMPLETION          = 0x001U,
    KIRA_IME_HINT_SPELLCHECK          = 0x002U,
    KIRA_IME_HINT_AUTO_CAPITALIZATION = 0x004U,
    KIRA_IME_HINT_LOWERCASE           = 0x008U,
    KIRA_IME_HINT_UPPERCASE           = 0x010U,
    KIRA_IME_HINT_TITLECASE           = 0x020U,
    KIRA_IME_HINT_HIDDEN_TEXT         = 0x040U,
    KIRA_IME_HINT_SENSITIVE_DATA      = 0x080U,
    KIRA_IME_HINT_LATIN               = 0x100U,
    KIRA_IME_HINT_MULTILINE           = 0x200U
} kira_ime_content_hint_t;

/* zwp_text_input_v3.content_purpose */
typedef enum {
    KIRA_IME_PURPOSE_NORMAL   = 0,
    KIRA_IME_PURPOSE_ALPHA    = 1,
    KIRA_IME_PURPOSE_DIGITS   = 2,
    KIRA_IME_PURPOSE_NUMBER   = 3,
    KIRA_IME_PURPOSE_PHONE    = 4,
    KIRA_IME_PURPOSE_URL      = 5,
    KIRA_IME_PURPOSE_EMAIL    = 6,
    KIRA_IME_PURPOSE_NAME     = 7,
    KIRA_IME_PURPOSE_PASSWORD = 8,
    KIRA_IME_PURPOSE_PIN      = 9,
    KIRA_IME_PURPOSE_DATE     = 10,
    KIRA_IME_PURPOSE_TIME     = 11,
    KIRA_IME_PURPOSE_DATETIME = 12,
    KIRA_IME_PURPOSE_TERMINAL = 13
} kira_ime_content_purpose_t;

/* Pending state dirty flags (client -> compositor) */
typedef enum {
    KIRA_IME_PENDING_NONE             = 0U,
    KIRA_IME_PENDING_ENABLE           = 1U << 0,
    KIRA_IME_PENDING_DISABLE          = 1U << 1,
    KIRA_IME_PENDING_SURROUNDING_TEXT = 1U << 2,
    KIRA_IME_PENDING_CHANGE_CAUSE     = 1U << 3,
    KIRA_IME_PENDING_CONTENT_TYPE     = 1U << 4,
    KIRA_IME_PENDING_CURSOR_RECT      = 1U << 5
} kira_ime_pending_flag_t;

/* Input method composition mode */
typedef enum {
    KIRA_IME_MODE_DIRECT         = 0,
    KIRA_IME_MODE_HINDI_PHONETIC = 1
} kira_ime_mode_t;

/* Compositor -> client zwp_text_input_v3 event types */
typedef enum {
    KIRA_IME_EVENT_NONE                    = 0,
    KIRA_IME_EVENT_ENTER                   = 1,
    KIRA_IME_EVENT_LEAVE                   = 2,
    KIRA_IME_EVENT_PREEDIT_STRING          = 3,
    KIRA_IME_EVENT_COMMIT_STRING           = 4,
    KIRA_IME_EVENT_DELETE_SURROUNDING_TEXT = 5,
    KIRA_IME_EVENT_DONE                    = 6
} kira_ime_event_type_t;

/* Cursor rectangle in surface-local coordinates */
typedef struct {
    int32_t x;
    int32_t y;
    int32_t width;
    int32_t height;
} kira_ime_rect_t;

/* Double-buffered client state (used for both pending and committed snapshots) */
typedef struct {
    bool                       enabled;
    char                       surrounding_text[KIRA_IME_SURROUNDING_MAX];
    uint32_t                   surrounding_cursor;
    uint32_t                   surrounding_anchor;
    kira_ime_change_cause_t    text_change_cause;
    uint32_t                   content_hint;
    kira_ime_content_purpose_t content_purpose;
    kira_ime_rect_t            cursor_rect;
    uint32_t                   dirty_flags;
} kira_ime_client_state_t;

/* Single candidate entry in the composition candidate list */
typedef struct {
    char     text[KIRA_IME_PREEDIT_MAX];
    uint32_t utf8_bytes;
    uint32_t char_count;
    bool     is_exact_match;
} kira_ime_candidate_t;

/* Active preedit composition buffer & candidate state */
typedef struct {
    char                 raw[KIRA_IME_RAW_MAX];
    size_t               raw_len;
    char                 preedit[KIRA_IME_PREEDIT_MAX];
    size_t               preedit_len;
    int32_t              cursor_begin; /* UTF-8 byte offset (-1 if hidden) */
    int32_t              cursor_end;   /* UTF-8 byte offset (-1 if hidden) */
    kira_ime_candidate_t candidates[KIRA_IME_CANDIDATE_MAX];
    size_t               candidate_count;
    size_t               selected_candidate;
    bool                 active;
} kira_ime_composition_t;

/* Protocol event emitted from compositor to client */
typedef struct {
    kira_ime_event_type_t type;
    uint32_t              surface_id;
    uint32_t              serial;
    char                  text[KIRA_IME_PREEDIT_MAX];
    int32_t               cursor_begin;
    int32_t               cursor_end;
    uint32_t              delete_before_bytes;
    uint32_t              delete_after_bytes;
} kira_ime_event_t;

typedef void (*kira_ime_event_cb_t)(const kira_ime_event_t *event, void *user_data);

/* Complete zwp_text_input_v3 + IME context */
typedef struct {
    bool                    focused;
    uint32_t                focused_surface_id;
    uint32_t                commit_serial;

    kira_ime_client_state_t pending;
    kira_ime_client_state_t committed;

    kira_ime_mode_t         mode;
    kira_ime_composition_t  comp;

    /* Last committed string emitted (convenience inspection) */
    char                    last_commit_string[KIRA_IME_COMMIT_MAX];
    uint64_t                total_commits;

    /* Ring buffer of emitted zwp_text_input_v3 events */
    kira_ime_event_t        events[KIRA_IME_EVENT_QUEUE_CAP];
    size_t                  event_head;
    size_t                  event_count;
    uint32_t                dropped_events;

    kira_ime_event_cb_t     event_cb;
    void                   *event_cb_user_data;
} kira_ime_context_t;

/* -------------------------------------------------------------------------
 * Lifecycle & Configuration
 * ------------------------------------------------------------------------- */
kira_ime_status_t kira_ime_init(kira_ime_context_t *ctx, kira_ime_mode_t initial_mode);
void              kira_ime_reset(kira_ime_context_t *ctx);
kira_ime_status_t kira_ime_set_mode(kira_ime_context_t *ctx, kira_ime_mode_t mode);
kira_ime_mode_t   kira_ime_get_mode(const kira_ime_context_t *ctx);
void              kira_ime_set_event_callback(kira_ime_context_t *ctx,
                                              kira_ime_event_cb_t cb,
                                              void *user_data);

/* -------------------------------------------------------------------------
 * UTF-8 Utility Helpers (strict RFC 3629 validation & boundary checks)
 * ------------------------------------------------------------------------- */
bool   kira_ime_utf8_validate(const char *str, size_t len);
bool   kira_ime_utf8_is_boundary(const char *str, size_t len, size_t byte_offset);
size_t kira_ime_utf8_char_count(const char *str, size_t len);

/* -------------------------------------------------------------------------
 * zwp_text_input_v3 Surface Focus & Double-Buffered State Machine
 * ------------------------------------------------------------------------- */
kira_ime_status_t kira_ime_enter(kira_ime_context_t *ctx, uint32_t surface_id);
kira_ime_status_t kira_ime_leave(kira_ime_context_t *ctx, uint32_t surface_id);

kira_ime_status_t kira_ime_enable(kira_ime_context_t *ctx);
kira_ime_status_t kira_ime_disable(kira_ime_context_t *ctx);

kira_ime_status_t kira_ime_set_surrounding_text(kira_ime_context_t *ctx,
                                                const char *text,
                                                uint32_t cursor,
                                                uint32_t anchor);
kira_ime_status_t kira_ime_set_text_change_cause(kira_ime_context_t *ctx,
                                                 kira_ime_change_cause_t cause);
kira_ime_status_t kira_ime_set_content_type(kira_ime_context_t *ctx,
                                            uint32_t content_hint,
                                            kira_ime_content_purpose_t content_purpose);
kira_ime_status_t kira_ime_set_cursor_rectangle(kira_ime_context_t *ctx,
                                                int32_t x,
                                                int32_t y,
                                                int32_t width,
                                                int32_t height);

/* Commits pending state -> committed state, increments serial, emits done(serial) */
kira_ime_status_t kira_ime_commit(kira_ime_context_t *ctx, uint32_t *out_serial);

/* Returns true if composition is inhibited by committed password/pin/sensitive state */
bool kira_ime_is_composition_inhibited(const kira_ime_context_t *ctx);

/* -------------------------------------------------------------------------
 * Secure Memory Scrubbing & Sensitive-Field Hard-Cut (N42 KiraSecureIME)
 * ------------------------------------------------------------------------- */
void kira_ime_secure_zero(void *ptr, size_t len);
void kira_ime_hard_cut_sensitive(kira_ime_context_t *ctx);

/* -------------------------------------------------------------------------
 * Event Queue Polling
 * ------------------------------------------------------------------------- */
bool   kira_ime_poll_event(kira_ime_context_t *ctx, kira_ime_event_t *out_event);
size_t kira_ime_pending_event_count(const kira_ime_context_t *ctx);
void   kira_ime_clear_events(kira_ime_context_t *ctx);

/* -------------------------------------------------------------------------
 * Preedit Composition, Candidate Selection & Commit-String Emission
 * ------------------------------------------------------------------------- */
kira_ime_status_t kira_ime_feed_ascii(kira_ime_context_t *ctx, char ch);
kira_ime_status_t kira_ime_feed_text(kira_ime_context_t *ctx, const char *ascii_text);
kira_ime_status_t kira_ime_backspace(kira_ime_context_t *ctx);

kira_ime_status_t kira_ime_set_preedit_cursor(kira_ime_context_t *ctx,
                                              int32_t cursor_begin,
                                              int32_t cursor_end);

kira_ime_status_t kira_ime_select_candidate(kira_ime_context_t *ctx, size_t index);
kira_ime_status_t kira_ime_next_candidate(kira_ime_context_t *ctx);
kira_ime_status_t kira_ime_prev_candidate(kira_ime_context_t *ctx);

kira_ime_status_t kira_ime_commit_preedit(kira_ime_context_t *ctx);
kira_ime_status_t kira_ime_commit_candidate(kira_ime_context_t *ctx, size_t index);
kira_ime_status_t kira_ime_cancel_preedit(kira_ime_context_t *ctx);

kira_ime_status_t kira_ime_delete_surrounding(kira_ime_context_t *ctx,
                                              uint32_t before_bytes,
                                              uint32_t after_bytes);

/* -------------------------------------------------------------------------
 * Standalone Hindi / Devanagari Phonetic Transliteration & Lexicon API
 * ------------------------------------------------------------------------- */
kira_ime_status_t kira_ime_transliterate_hindi(const char *latin_input,
                                               char *out_utf8,
                                               size_t out_cap,
                                               size_t *out_len);

size_t kira_ime_lookup_candidates(const char *latin_input,
                                  kira_ime_candidate_t *out_candidates,
                                  size_t max_candidates);

/* -------------------------------------------------------------------------
 * Candidate Popup Anchor Export (fcitx5 / zwp_input_method_v2)
 * ------------------------------------------------------------------------- */
typedef struct { int32_t x, y, w, h; } kira_ime_anchor_t;

int kira_ime_get_popup_anchor(const kira_ime_context_t *ctx,
                              int32_t surf_w,
                              int32_t surf_h,
                              kira_ime_anchor_t *out);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_WAYLAND_INPUT_METHOD_H */
