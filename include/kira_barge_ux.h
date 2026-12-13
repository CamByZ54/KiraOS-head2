#ifndef KIRA_BARGE_UX_H
#define KIRA_BARGE_UX_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Mandatory C1/C2 lock-free ABI guarantees (zero -latomic or mutex fallback) */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,   "32-bit atomics must be always lock-free");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "64-bit atomics must be always lock-free");

/* ---- 1. Lock-Free Generation-Token Cancellation State Machine ---- */

typedef enum {
    KIRA_BG_IDLE        = 0, /* Ready; prefix may be warm */
    KIRA_BG_PREWARMING  = 1, /* Background KV prefix prefill in progress */
    KIRA_BG_PREFILL     = 2, /* Active user delta prefill */
    KIRA_BG_STREAMING   = 3, /* Emitting tokens to kira_chat_ui / TTS */
    KIRA_BG_TOOL_READ   = 4, /* In-flight idempotent read tool */
    KIRA_BG_TOOL_MUTATE = 5, /* Staged mutation awaiting confirm/WAL */
    KIRA_BG_CANCELLING  = 6, /* Barge-in asserted; worker draining */
    KIRA_BG_ROLLED_BACK = 7  /* KV truncated + WAL reconciled */
} kira_barge_state_t;

typedef enum {
    KIRA_CANCEL_NONE      = 0,
    KIRA_CANCEL_KEY_ESC   = 1, /* Hardware Esc / Shift+Esc */
    KIRA_CANCEL_VOICE_VAD = 2, /* 3-layer VAD sustained >= 200 ms */
    KIRA_CANCEL_NEW_INPUT = 3, /* User typed new query mid-stream */
    KIRA_CANCEL_FOCUS_OUT = 4, /* Compositor surface dismissed */
    KIRA_CANCEL_TIMEOUT   = 5  /* Watchdog / thermal throttle */
} kira_cancel_reason_t;

typedef enum {
    KIRA_KV_PARTIAL_OK = 0, /* Full-attention (SEQ_RM_TYPE_PART) */
    KIRA_KV_BOUNDED_RS = 1, /* Recurrent ring-buffer rewind (SEQ_RM_TYPE_RS) */
    KIRA_KV_CHECKPOINT = 2  /* SWA/Mamba full-checkpoint only (SEQ_RM_TYPE_FULL) */
} kira_kv_rewind_cap_t;

#define KIRA_CTRL_ABORT_BIT (1ULL << 0)
#define KIRA_CTRL_YIELD_BIT (1ULL << 1)
#define KIRA_CTRL_WAL_BIT   (1ULL << 2)

#define KIRA_CTRL_PACK(epoch, st, rsn, flg) \
    ((((uint64_t)(epoch) & 0xFFFFFFFFFFFFULL) << 16) | \
     (((uint64_t)(st)    & 0xFULL) << 12) | \
     (((uint64_t)(rsn)   & 0xFULL) << 8)  | \
     ((uint64_t)(flg)    & 0xFFULL))

#define KIRA_CTRL_EPOCH(w)  ((uint64_t)(w) >> 16)
#define KIRA_CTRL_STATE(w)  ((kira_barge_state_t)(((w) >> 12) & 0xFULL))
#define KIRA_CTRL_REASON(w) ((kira_cancel_reason_t)(((w) >> 8) & 0xFULL))
#define KIRA_CTRL_FLAGS(w)  ((uint8_t)((w) & 0xFFULL))

/* Cache-line 0 (64 B EXACT): C1/C2 fix uses _Atomic uint32_t / _Atomic uint64_t */
typedef struct {
    _Alignas(64) _Atomic uint64_t ctrl_word;      /* +0:  epoch|state|reason|flags */
    _Atomic uint32_t              generated_toks; /* +8:  worker-produced tokens */
    _Atomic uint32_t              visible_toks;   /* +12: UI-rendered / audio-played tokens */
    _Atomic uint32_t              kv_sys_prefix;  /* +16: immutable system+tool token len */
    _Atomic uint32_t              kv_turn_ckpt;   /* +20: last SWA/RS safe checkpoint pos */
    _Atomic uint32_t              vad_hold_ms;    /* +24: sustained VAD speech accumulator */
    _Atomic uint32_t              cancel_ts_ms;   /* +28: monotonic ms when barge-in fired */
    uint8_t                       kv_cap;         /* +32: kira_kv_rewind_cap_t */
    uint8_t                       rs_rewind_max;  /* +33: max n_rs_seq lookback if RS */
    uint8_t                       _pad0[30];      /* +34..63: pad to 64 B */
} kira_barge_hot_t;

_Static_assert(sizeof(kira_barge_hot_t) == 64, "kira_barge_hot_t must be exactly 64 bytes");

/* ---- 2. Prefix-Warm Scheduler & Deterministic Fast-Path ---- */

typedef enum {
    KIRA_ROUTE_LLM        = 0, /* Needs local 3B-8B model */
    KIRA_ROUTE_CALC       = 1, /* Deterministic arithmetic fast-path (depth <= 32) */
    KIRA_ROUTE_WIN_CTL    = 2, /* Compositor tile/focus/workspace verb */
    KIRA_ROUTE_SYS_CTL    = 3, /* Volume/brightness/wifi/power verb */
    KIRA_ROUTE_APP_LAUNCH = 4, /* Allowlisted direct execve app launch (no shell) */
    KIRA_ROUTE_CLIP_FIND  = 5  /* Local clipboard/file prefix lookup */
} kira_fast_route_t;

#define KIRA_CALC_MAX_DEPTH 32u

/* Cache-line 1 (64 B EXACT): Prefix-warm dirty tracker & U7-synced thermal/battery gate */
typedef struct {
    uint64_t warm_prefix_hash;   /* +0:  64-bit SHA-256 prefix of [sys_prompt || tool_schema] */
    uint64_t active_prefix_hash; /* +8:  Currently requested prefix hash */
    uint32_t last_focus_ms;      /* +16: Monotonic ms of last focus/hotkey event */
    uint32_t last_warm_ms;       /* +20: Monotonic ms of last completed prewarm */
    uint16_t debounce_ms;        /* +24: Default 180 ms (focus) / 0 ms (hotkey) */
    uint16_t cooldown_ms;        /* +26: Min gap between prewarms (default 1500 ms) */
    uint16_t warm_tok_len;       /* +28: Cached prefix token count */
    uint8_t  battery_pct;        /* +30: Synced from U7 kira_quota_ledger_t (<15% skips warm) */
    uint8_t  thermal_level;      /* +31: Synced from U7 (0=nominal, 1=fair, 2=serious->skip) */
    uint32_t warm_hits;          /* +32: Telemetry: warm KV prefix hits */
    uint32_t warm_misses;        /* +36: Telemetry: cold fallbacks */
    uint32_t fastpath_hits;      /* +40: Telemetry: zero-LLM <16ms resolutions */
    uint32_t _pad1[5];           /* +44..63: pad to 64 B */
} kira_warm_sched_t;

_Static_assert(sizeof(kira_warm_sched_t) == 64, "kira_warm_sched_t must be exactly 64 bytes");

/* ---- 3. Hardened 3-Tier Action Preview & Confirmation Card ---- */

typedef enum {
    KIRA_TIER_0_AUTO_READ  = 0, /* Read-only: execute immediately, no card */
    KIRA_TIER_1_UNDO_FIRST = 1, /* Reversible: execute + kira_undo_wal (bounded) + toast */
    KIRA_TIER_2_CONFIRM    = 2  /* Irreversible/external: SHA-256 + TOCTOU preview card */
} kira_risk_tier_t;

typedef enum {
    KIRA_BLAST_LOCAL_FILE   = (1u << 0),
    KIRA_BLAST_DELETE_PERM  = (1u << 1),
    KIRA_BLAST_NET_EGRESS   = (1u << 2),
    KIRA_BLAST_SYS_CONFIG   = (1u << 3),
    KIRA_BLAST_EXEC_SHELL   = (1u << 4),
    KIRA_BLAST_MULTI_TARGET = (1u << 5)
} kira_blast_flags_t;

typedef enum {
    KIRA_CARD_NONE     = 0,
    KIRA_CARD_ARMING   = 1, /* Shown < 400 ms; Enter/y ignored to block accidental mash */
    KIRA_CARD_ARMED    = 2, /* Ready for Enter/y (NEVER Tab), Esc, or 'e' */
    KIRA_CARD_APPROVED = 3, /* Exact (payload_sha256_128, state_rev_sha256_128) committed */
    KIRA_CARD_DENIED   = 4, /* User pressed Esc */
    KIRA_CARD_STALE    = 5  /* Target state_rev or payload drifted; refused execution */
} kira_card_status_t;

typedef enum {
    KIRA_KEY_NONE  = 0,
    KIRA_KEY_ESC   = 1,
    KIRA_KEY_ENTER = 2,
    KIRA_KEY_Y     = 3,
    KIRA_KEY_TAB   = 4, /* Explicitly NEVER approves Tier-2 */
    KIRA_KEY_E     = 5  /* Toggles expanded full payload view */
} kira_card_key_t;

typedef enum {
    KIRA_CARD_ACT_IGNORED   = 0,
    KIRA_CARD_ACT_EXPANDED  = 1,
    KIRA_CARD_ACT_APPROVED  = 2,
    KIRA_CARD_ACT_DENIED    = 3,
    KIRA_CARD_ACT_STALE     = 4
} kira_card_action_t;

#define KIRA_TIER2_MIN_ARM_MS      400u
#define KIRA_TIER1_MAX_OPS_TURN    1u
#define KIRA_TIER1_MAX_WAL_BYTES   65536u
#define KIRA_TIER1_MIN_WAL_FREE    4u

/* Canonical target state snapshot for unforgeable TOCTOU binding */
typedef struct {
    uint64_t st_dev;
    uint64_t st_ino;
    int64_t  ctime_sec;
    int64_t  ctime_nsec;
    uint64_t st_size;
    uint8_t  has_content_sha256;
    uint8_t  content_sha256[32];
} kira_state_rev_input_t;

/* Cache-lines 2..5 (256 B EXACT): Zero-alloc SHA-256 TOCTOU-bound Action Preview Card */
typedef struct {
    uint8_t  payload_sha256_128[16];   /* +0:   128-bit truncated SHA-256 of canonical payload */
    uint8_t  state_rev_sha256_128[16]; /* +16:  128-bit truncated SHA-256 of state_rev_input */
    uint64_t wal_tx_id;                /* +32:  Handle in kira_undo_wal.c (0 if Tier 2) */
    uint32_t shown_ts_ms;              /* +40:  Monotonic ms when card became visible */
    uint32_t tier1_wal_bytes_turn;     /* +44:  Cumulative Tier-1 WAL delta in current turn */
    uint16_t arm_delay_ms;             /* +48:  Anti-mash guard (clamped >= 400 ms) */
    uint16_t blast_flags;              /* +50:  kira_blast_flags_t bitmask */
    uint8_t  risk_tier;                /* +52:  kira_risk_tier_t */
    uint8_t  status;                   /* +53:  kira_card_status_t */
    uint8_t  diff_line_count;          /* +54:  0..3 compact sanitized diff lines */
    uint8_t  expanded;                 /* +55:  0=compact, 1=full raw payload ('e') */
    uint8_t  truncated_mask;           /* +56:  bit0=verb_target, bits1..3=diff_lines[0..2] */
    uint8_t  sanitized_dropped;        /* +57:  Count of stripped ANSI/control/BiDi seqs */
    uint8_t  tier1_ops_turn;           /* +58:  Tier-1 mutation count in current turn (<=1) */
    uint8_t  _pad2;                    /* +59:  Zeroed */
    char     verb_target[40];          /* +60:  Printable-ASCII sanitized verb+target */
    char     diff_lines[3][52];        /* +100: 3 sanitized diff/evidence lines (156 B) */
} kira_action_card_t;

_Static_assert(sizeof(kira_action_card_t) == 256, "kira_action_card_t must be exactly 256 bytes");

/* Total caller-owned context: 64 + 64 + 256 = 384 B (0 B .bss) */
typedef struct {
    kira_barge_hot_t   hot;
    kira_warm_sched_t  warm;
    kira_action_card_t card;
} kira_barge_ctx_t;

_Static_assert(sizeof(kira_barge_ctx_t) == 384, "kira_barge_ctx_t must be exactly 384 bytes");

/* Public API */
void kira_barge_init(kira_barge_ctx_t *ctx, kira_kv_rewind_cap_t kv_cap, uint8_t rs_rewind_max);

/* Lock-free UI/VAD barge-in cancel (writes visible_toks release before ctrl_word acq_rel CAS) */
bool kira_barge_cancel(kira_barge_ctx_t *ctx, kira_cancel_reason_t reason,
                       uint32_t frozen_visible_toks, uint32_t now_ms);

/* Inference worker poll + safe KV rewind offset calculation */
bool     kira_barge_should_abort(const kira_barge_ctx_t *ctx);
uint32_t kira_barge_compute_kv_rewind(const kira_barge_ctx_t *ctx);

/* Deterministic <2ms fast-path classifier (allowlisted execve + depth<=32 calc) */
kira_fast_route_t kira_fast_classify(const char *input, size_t len);
bool              kira_fast_eval_calc(const char *expr, size_t len, double *out_val);

/* Prefix-warm gate (battery_pct & thermal_level synced from U7) */
uint64_t kira_warm_hash_prefix(const uint8_t *sys_prompt, size_t sys_len,
                               const uint8_t *tool_schema, size_t schema_len);
bool     kira_warm_should_run(const kira_warm_sched_t *w, uint32_t now_ms);

/* 3-Tier classifier with Tier-1 WAL overflow auto-escalation to Tier-2 */
kira_risk_tier_t kira_card_classify_tier(const kira_action_card_t *card,
                                         kira_risk_tier_t base_tier,
                                         uint16_t blast_flags,
                                         uint32_t wal_delta_bytes,
                                         uint32_t wal_free_entries);

/* Stage Tier-2 card with SHA-256 payload/state binding + ANSI/BiDi sanitization */
int kira_card_stage(kira_action_card_t *card,
                    uint16_t blast_flags,
                    const uint8_t *canonical_payload, size_t payload_len,
                    const kira_state_rev_input_t *state_rev,
                    const char *verb_target,
                    const char *const *diff_lines, uint8_t diff_count,
                    uint32_t now_ms, uint16_t arm_delay_ms);

/* 1-keystroke dispatch: NEVER approves on Tab; enforces >=400ms arming + CT SHA-256 TOCTOU */
kira_card_action_t kira_card_on_key(kira_action_card_t *card,
                                    kira_card_key_t key,
                                    uint32_t now_ms,
                                    const uint8_t *pending_payload, size_t payload_len,
                                    const kira_state_rev_input_t *current_state_rev);

/* Reset per-turn Tier-1 counters at start of each user turn */
void kira_card_begin_turn(kira_action_card_t *card);

/* Built-in selftest returning 0 on pass, negative errno on failure */
int  kira_barge_ux_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_BARGE_UX_H */
