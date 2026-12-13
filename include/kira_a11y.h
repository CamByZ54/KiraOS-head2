#ifndef KIRA_A11Y_H
#define KIRA_A11Y_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
#include <atomic>
#define KIRA_A11Y_ATOMIC_U32 std::atomic<uint32_t>
#define KIRA_A11Y_ATOMIC_U64 std::atomic<uint64_t>
#else
#include <stdatomic.h>
#define KIRA_A11Y_ATOMIC_U32 _Atomic uint32_t
#define KIRA_A11Y_ATOMIC_U64 _Atomic uint64_t
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_A11Y_VERSION         "0.8.0"

/* WCAG 2.1 contrast ratio thresholds */
#define KIRA_WCAG_AA_NORMAL       4.5
#define KIRA_WCAG_AA_LARGE        3.0
#define KIRA_WCAG_AAA_NORMAL      7.0
#define KIRA_WCAG_AAA_LARGE       4.5
#define KIRA_WCAG_UI_COMPONENT    3.0

/* Screen magnifier zoom limits */
#define KIRA_A11Y_ZOOM_MIN        1.0f
#define KIRA_A11Y_ZOOM_MAX        16.0f

/* Pack/unpack 8-bit channels for 0xAARRGGBB */
#define KIRA_A11Y_ARGB(a, r, g, b) \
    (((uint32_t)(a) << 24) | ((uint32_t)(r) << 16) | ((uint32_t)(g) << 8) | (uint32_t)(b))

static inline uint8_t kira_a11y_argb_a(uint32_t c) { return (uint8_t)((c >> 24) & 0xFFU); }
static inline uint8_t kira_a11y_argb_r(uint32_t c) { return (uint8_t)((c >> 16) & 0xFFU); }
static inline uint8_t kira_a11y_argb_g(uint32_t c) { return (uint8_t)((c >> 8)  & 0xFFU); }
static inline uint8_t kira_a11y_argb_b(uint32_t c) { return (uint8_t)(c & 0xFFU); }

/* --------------------------------------------------------------------------
 * WCAG 2.1 Contrast & Luminance
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_WCAG_FAIL          = 0,
    KIRA_WCAG_AA_LARGE_ONLY = 1,
    KIRA_WCAG_AA            = 2,
    KIRA_WCAG_AAA           = 3
} kira_wcag_level_t;

typedef struct {
    double            ratio;
    bool              aa_normal;
    bool              aa_large;
    bool              aaa_normal;
    bool              aaa_large;
    bool              ui_component;
    kira_wcag_level_t level;
} kira_wcag_report_t;

/* Exact sRGB 8-bit channel (0..255) to WCAG 2.1 linear intensity [0.0, 1.0]. */
double kira_a11y_channel_linear(uint8_t channel);

/* WCAG 2.1 relative luminance L = 0.2126*R + 0.7152*G + 0.0722*B in [0.0, 1.0]. */
double kira_a11y_relative_luminance(uint32_t argb);

/* Alpha-composite foreground ARGB32 over opaque/semi-transparent background. */
uint32_t kira_a11y_composite_over(uint32_t fg_argb, uint32_t bg_argb);

/* WCAG 2.1 contrast ratio (L1 + 0.05) / (L2 + 0.05) in [1.0, 21.0] (RGB channels). */
double kira_a11y_contrast_ratio(uint32_t fg_argb, uint32_t bg_argb);

/* WCAG 2.1 contrast ratio after alpha-compositing fg over bg. */
double kira_a11y_contrast_ratio_alpha(uint32_t fg_argb, uint32_t bg_argb);

/* Full WCAG 2.1 conformance report for a foreground/background pair. */
kira_wcag_report_t kira_a11y_eval_contrast(uint32_t fg_argb, uint32_t bg_argb);

/* Convenience AA / AAA compliance checks. */
bool kira_a11y_meets_aa(uint32_t fg_argb, uint32_t bg_argb, bool is_large_text);
bool kira_a11y_meets_aaa(uint32_t fg_argb, uint32_t bg_argb, bool is_large_text);

/* Pick opaque black (0xFF000000) or white (0xFFFFFFFF) for max contrast on bg. */
uint32_t kira_a11y_best_text_color(uint32_t bg_argb);

const char *kira_a11y_wcag_level_name(kira_wcag_level_t level);

/* --------------------------------------------------------------------------
 * Color-Vision Deficiency & High-Contrast ARGB32 Pixel Filters
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_A11Y_FILTER_NONE = 0,
    KIRA_A11Y_FILTER_PROTANOPIA,
    KIRA_A11Y_FILTER_DEUTERANOPIA,
    KIRA_A11Y_FILTER_TRITANOPIA,
    KIRA_A11Y_FILTER_HIGH_CONTRAST,
    KIRA_A11Y_FILTER_ACHROMATOPSIA,
    KIRA_A11Y_FILTER_INVERT,
    KIRA_A11Y_FILTER_COUNT
} kira_a11y_filter_t;

const char *kira_a11y_filter_name(kira_a11y_filter_t filter);

/* Filter a single ARGB32 pixel at full strength (1.0), preserving alpha. */
uint32_t kira_a11y_filter_pixel(uint32_t argb, kira_a11y_filter_t filter);

/* Filter a single ARGB32 pixel blended by strength in [0.0f, 1.0f], preserving alpha. */
uint32_t kira_a11y_filter_pixel_ex(uint32_t argb, kira_a11y_filter_t filter, float strength);

/* Filter an ARGB32 buffer in-place. Returns 0 on success, -1 on invalid args. */
int kira_a11y_filter_buffer(uint32_t *pixels, size_t count, kira_a11y_filter_t filter);

/* Filter src -> dst (may alias for in-place) with strength in [0.0f, 1.0f]. */
int kira_a11y_filter_buffer_ex(const uint32_t *src,
                               uint32_t *dst,
                               size_t count,
                               kira_a11y_filter_t filter,
                               float strength);

/* --------------------------------------------------------------------------
 * Screen Magnifier Viewport
 * -------------------------------------------------------------------------- */

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
} kira_a11y_rect_t;

typedef struct {
    int32_t screen_w;
    int32_t screen_h;
    int32_t focus_x;
    int32_t focus_y;
    float   zoom;
} kira_a11y_magnifier_t;

/* Compute source viewport rect centered on focus and clamped to [0, screen].
 * Returns 0 on success, -1 on invalid arguments. */
int kira_a11y_magnifier_viewport(const kira_a11y_magnifier_t *mag,
                                 kira_a11y_rect_t *out_rect);

/* Map a source coordinate to magnified screen coordinates given a viewport.
 * Returns 0 on success, -1 on invalid arguments. */
int kira_a11y_magnifier_map_point(const kira_a11y_rect_t *viewport,
                                  int32_t screen_w,
                                  int32_t screen_h,
                                  int32_t src_x,
                                  int32_t src_y,
                                  int32_t *out_x,
                                  int32_t *out_y);

/* --------------------------------------------------------------------------
 * Screen-Reader Focus Announcements
 * -------------------------------------------------------------------------- */

typedef enum {
    KIRA_A11Y_ROLE_UNKNOWN = 0,
    KIRA_A11Y_ROLE_BUTTON,
    KIRA_A11Y_ROLE_CHECKBOX,
    KIRA_A11Y_ROLE_TOGGLE,
    KIRA_A11Y_ROLE_TEXTFIELD,
    KIRA_A11Y_ROLE_SLIDER,
    KIRA_A11Y_ROLE_LINK,
    KIRA_A11Y_ROLE_MENUITEM,
    KIRA_A11Y_ROLE_TAB,
    KIRA_A11Y_ROLE_LISTITEM,
    KIRA_A11Y_ROLE_WINDOW,
    KIRA_A11Y_ROLE_DIALOG,
    KIRA_A11Y_ROLE_ALERT,
    KIRA_A11Y_ROLE_HEADING,
    KIRA_A11Y_ROLE_COUNT
} kira_a11y_role_t;

/* Accessibility state flags */
#define KIRA_A11Y_STATE_NONE       0U
#define KIRA_A11Y_STATE_FOCUSED    (1U << 0)
#define KIRA_A11Y_STATE_DISABLED   (1U << 1)
#define KIRA_A11Y_STATE_CHECKED    (1U << 2)
#define KIRA_A11Y_STATE_SELECTED   (1U << 3)
#define KIRA_A11Y_STATE_EXPANDED   (1U << 4)
#define KIRA_A11Y_STATE_COLLAPSED  (1U << 5)
#define KIRA_A11Y_STATE_REQUIRED   (1U << 6)
#define KIRA_A11Y_STATE_READONLY   (1U << 7)
#define KIRA_A11Y_STATE_BUSY       (1U << 8)

typedef struct {
    kira_a11y_role_t role;
    const char      *label;
    const char      *value;
    const char      *hint;
    uint32_t         states;
    int32_t          pos_in_set; /* 1-based index, 0 if unset */
    int32_t          set_size;   /* Total items, 0 if unset */
} kira_a11y_node_t;

const char *kira_a11y_role_name(kira_a11y_role_t role);

/* Format a screen-reader focus announcement into buf (always NUL-terminated).
 * Returns number of bytes written (excluding NUL), or -1 on invalid args. */
int kira_a11y_format_announcement(const kira_a11y_node_t *node,
                                  char *buf,
                                  size_t buf_size);

/* --------------------------------------------------------------------------
 * System Accessibility Configuration
 * -------------------------------------------------------------------------- */

typedef struct {
    kira_a11y_filter_t color_filter;
    float              filter_strength;
    bool               high_contrast_ui;
    bool               screen_reader_enabled;
    bool               reduce_motion;
    float              text_scale;
    float              magnifier_zoom;
} kira_a11y_config_t;

void kira_a11y_config_default(kira_a11y_config_t *cfg);

/* --------------------------------------------------------------------------
 * Kira-AccessTree: Pull-Free Retained Accessibility & IME Tree Engine
 * -------------------------------------------------------------------------- */

#define KIRA_ACCESSTREE_NODE_NONE      0U
#define KIRA_ACCESSTREE_MAX_NODES      128U
#define KIRA_ACCESSTREE_MAX_DEPTH      32U
#define KIRA_ACCESSTREE_LABEL_MAX      64U
#define KIRA_ACCESSTREE_VALUE_MAX      64U
#define KIRA_ACCESSTREE_ANNOUNCE_RING  16U
#define KIRA_ACCESSTREE_ANNOUNCE_MAX   160U

/* Return codes for Kira-AccessTree APIs */
#define KIRA_ACCESSTREE_OK              0
#define KIRA_ACCESSTREE_ERR_INVALID    -1
#define KIRA_ACCESSTREE_ERR_REDACTED   -2
#define KIRA_ACCESSTREE_ERR_CYCLE      -3
#define KIRA_ACCESSTREE_ERR_FULL       -4
#define KIRA_ACCESSTREE_ERR_DEPTH      -5
#define KIRA_ACCESSTREE_ERR_NOT_FOUND  -6

/* Security, provenance, IME, and live-region node flags */
#define KIRA_A11Y_FLAG_NONE            0U
#define KIRA_A11Y_FLAG_SENSITIVE       (1U << 0) /* Redact value on snapshots & queries */
#define KIRA_A11Y_FLAG_LIVE_POLITE     (1U << 1) /* Polite live-region announcement */
#define KIRA_A11Y_FLAG_LIVE_ASSERTIVE  (1U << 2) /* Assertive live-region announcement */
#define KIRA_A11Y_FLAG_IME_EDITABLE    (1U << 3) /* Participates in IME caret/selection */
#define KIRA_A11Y_FLAG_UNTRUSTED       (1U << 4) /* App-supplied provenance tag */
#define KIRA_A11Y_FLAG_OCCLUDED        (1U << 5) /* Clipped or zero-size in compositor */

typedef enum {
    KIRA_ACCESSTREE_ANNOUNCE_FOCUS = 0,
    KIRA_ACCESSTREE_ANNOUNCE_LIVE_POLITE = 1,
    KIRA_ACCESSTREE_ANNOUNCE_LIVE_ASSERTIVE = 2
} kira_accesstree_announce_kind_t;

typedef struct {
    uint32_t         id;
    uint32_t         parent_id;
    kira_a11y_role_t role;
    uint32_t         states;
    uint32_t         flags;
    kira_a11y_rect_t bounds;
    const char      *label;
    const char      *value;
    uint32_t         ime_cursor_pos;
    uint32_t         ime_selection_end;
} kira_accesstree_node_desc_t;

typedef struct {
    uint32_t         id;
    uint32_t         parent_id;
    kira_a11y_role_t role;
    uint32_t         states;
    uint32_t         flags;
    uint32_t         surface_pid;
    kira_a11y_rect_t bounds;
    uint32_t         ime_cursor_pos;
    uint32_t         ime_selection_end;
    char             label[KIRA_ACCESSTREE_LABEL_MAX];
    char             value[KIRA_ACCESSTREE_VALUE_MAX];
} kira_accesstree_node_t;

typedef struct {
    uint64_t                        generation;
    uint32_t                        node_id;
    kira_accesstree_announce_kind_t kind;
    char                            message[KIRA_ACCESSTREE_ANNOUNCE_MAX];
} kira_accesstree_announcement_t;

typedef struct {
    uint64_t               generation;
    uint32_t               surface_pid;
    uint32_t               root_id;
    uint32_t               focused_id;
    uint32_t               node_count;
    bool                   stale;
    kira_accesstree_node_t nodes[KIRA_ACCESSTREE_MAX_NODES];
} kira_accesstree_snapshot_t;

typedef struct {
    kira_accesstree_snapshot_t     buffers[2];
    kira_accesstree_snapshot_t     staging;
    KIRA_A11Y_ATOMIC_U64           generation;
    KIRA_A11Y_ATOMIC_U32           active_idx;
    KIRA_A11Y_ATOMIC_U32           stale;
    uint32_t                       surface_pid;
    uint32_t                       focused_node_id;
    kira_a11y_rect_t               clip_bounds;
    kira_accesstree_announcement_t announce_ring[KIRA_ACCESSTREE_ANNOUNCE_RING];
    uint32_t                       announce_head;
    uint32_t                       announce_tail;
    uint32_t                       announce_count;
    uint32_t                       announce_dropped;
} kira_accesstree_t;

/* Visitor callback for depth-bounded traversal. Return false to stop early. */
typedef bool (*kira_accesstree_visit_fn)(const kira_accesstree_node_t *node,
                                         uint32_t depth,
                                         void *user_ctx);

/* Initialize a caller-owned bounded accessibility tree (zero heap, zero static .bss). */
int kira_accesstree_init(kira_accesstree_t *tree, uint32_t surface_pid);

/* Scrub and reset tree state, snapshots, focus, and announcement ring. */
void kira_accesstree_reset(kira_accesstree_t *tree);

/* Configure compositor surface clip bounds; nodes outside or zero-sized are marked OCCLUDED. */
int kira_accesstree_set_clip_bounds(kira_accesstree_t *tree, kira_a11y_rect_t clip_bounds);

/* Mark/query producer staleness without blocking assistive readers. */
void kira_accesstree_set_stale(kira_accesstree_t *tree, bool stale);
bool kira_accesstree_is_stale(const kira_accesstree_t *tree);

/* Return the latest atomically published snapshot generation. */
uint64_t kira_accesstree_generation(const kira_accesstree_t *tree);

/* Begin a tree update: incremental=false starts empty; incremental=true clones active snapshot. */
int kira_accesstree_begin_update(kira_accesstree_t *tree, bool incremental);

/* Insert or update a node in staging. Rejects self-cycles, ancestor cycles, and overflow. */
int kira_accesstree_upsert_node(kira_accesstree_t *tree,
                                const kira_accesstree_node_desc_t *desc);

/* Remove a node and its descendants from staging. */
int kira_accesstree_remove_node(kira_accesstree_t *tree, uint32_t node_id);

/* Validate staging (cycles, depth, parents), redact sensitive values, clip bounds, and
 * atomically publish an immutable generation-stamped snapshot. */
int kira_accesstree_commit(kira_accesstree_t *tree, uint64_t *out_generation);

/* Lock-free pull-free O(1) copy of the latest published immutable snapshot. */
int kira_accesstree_acquire_snapshot(const kira_accesstree_t *tree,
                                     kira_accesstree_snapshot_t *out_snap);

/* Lookup a node by ID inside an immutable snapshot. */
const kira_accesstree_node_t *kira_accesstree_find_node(
    const kira_accesstree_snapshot_t *snap,
    uint32_t node_id);

/* Copy a node's value for assistive queries. Returns KIRA_ACCESSTREE_ERR_REDACTED and writes ""
 * when KIRA_A11Y_FLAG_SENSITIVE is set. */
int kira_accesstree_query_value(const kira_accesstree_snapshot_t *snap,
                                uint32_t node_id,
                                char *out_buf,
                                size_t out_size);

/* Format a screen-reader announcement for a snapshot node with sensitive-value redaction. */
int kira_accesstree_format_node_announcement(const kira_accesstree_snapshot_t *snap,
                                             uint32_t node_id,
                                             char *buf,
                                             size_t buf_size);

/* Update focused node ID and enqueue a redacted focus announcement. */
int kira_accesstree_set_focus(kira_accesstree_t *tree, uint32_t node_id);

/* Push/pop announcements on the bounded focus & live-region ring. */
int kira_accesstree_push_announcement(kira_accesstree_t *tree,
                                      uint32_t node_id,
                                      kira_accesstree_announce_kind_t kind,
                                      const char *message);
int kira_accesstree_pop_announcement(kira_accesstree_t *tree,
                                     kira_accesstree_announcement_t *out_ann);
uint32_t kira_accesstree_announcement_count(const kira_accesstree_t *tree);

/* Overflow-safe hit-test by (x, y) returning deepest non-occluded node containing (x, y). */
int kira_accesstree_hit_test(const kira_accesstree_snapshot_t *snap,
                             int32_t x,
                             int32_t y,
                             uint32_t *out_node_id);

/* Iterative depth-bounded pre-order traversal starting at start_node_id (or root_id if 0).
 * Returns count of visited nodes, or negative error code on invalid args. */
int kira_accesstree_traverse(const kira_accesstree_snapshot_t *snap,
                             uint32_t start_node_id,
                             uint32_t max_depth,
                             kira_accesstree_visit_fn visit,
                             void *user_ctx);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_A11Y_H */
