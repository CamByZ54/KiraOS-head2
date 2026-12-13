#ifndef KIRA_SPEC_DECODE_H
#define KIRA_SPEC_DECODE_H

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

/*
 * KiraOS v2.8.0 KiraAI Local LLM Speculative Decoding Engine
 * Pure C11, self-contained, zero external libraries (libc + libm only).
 *
 * Implements Leviathan et al. (2023) / Chen et al. (2023) exact speculative
 * decoding verification with:
 *   - Draft-vs-target rejection sampling: accept x if u <= min(1, p(x)/q(x)).
 *   - Exact normalized residual resampling r(i) = max(0, p(i) - q(i)) / Z
 *     on first rejection (O(1) auxiliary memory, zero heap allocation).
 *   - Bonus token sampling from target distribution p[K] when all K draft
 *     tokens are accepted.
 *   - Exponential Moving Average (EMA) acceptance rate tracking with adaptive
 *     draft length control clamped to [1, 8].
 *   - Built-in deterministic xoshiro256** PRNG and numerically stable softmax.
 *   - Per-session 0-VRAM, zero-heap rolling n-gram speculative drafter
 *     (n in [4, 12]) with automatic EMA < 0.35f bypass (RFC-W20-T4-B P3).
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Draft length bounds */
#define KIRA_SPEC_MIN_DRAFT_LEN  1u
#define KIRA_SPEC_MAX_DRAFT_LEN  8u
#define KIRA_SPEC_MAX_EMITTED    (KIRA_SPEC_MAX_DRAFT_LEN + 1u)

/* Rolling n-gram drafter bounds (0-VRAM, zero-heap, per-session) */
#define KIRA_SPEC_NGRAM_MIN_N             4u
#define KIRA_SPEC_NGRAM_MAX_N             12u
#define KIRA_SPEC_NGRAM_RING_CAP          2048u /* Must be power of 2 */
#define KIRA_SPEC_NGRAM_TABLE_CAP         4096u /* Must be power of 2 */
#define KIRA_SPEC_NGRAM_MAX_PROBE         64u
#define KIRA_SPEC_NGRAM_BYPASS_THRESHOLD  0.35f

/* Status codes */
#define KIRA_SPEC_OK             0
#define KIRA_SPEC_ERR_ARGS      -1
#define KIRA_SPEC_ERR_RANGE     -2
#define KIRA_SPEC_ERR_DEGEN     -3

/* Sentinel for unused token / index slots */
#define KIRA_SPEC_INVALID_TOKEN (-1)

/* Deterministic xoshiro256** PRNG state */
typedef struct kira_spec_rng {
    uint64_t s[4];
} kira_spec_rng_t;

/* Adaptive speculative decoding configuration */
typedef struct kira_spec_config {
    uint32_t initial_draft_len; /* Initial recommended K in [min, max] (default 4) */
    uint32_t min_draft_len;     /* Lower bound for adaptive K, >= 1 (default 1)    */
    uint32_t max_draft_len;     /* Upper bound for adaptive K, <= 8 (default 8)    */
    float    ema_alpha;         /* EMA smoothing factor in (0, 1] (default 0.25f)  */
    float    grow_threshold;    /* Increase K when EMA >= threshold (default 0.75f)*/
    float    shrink_threshold;  /* Decrease K when EMA <= threshold (default 0.35f)*/
} kira_spec_config_t;

/* Persistent engine state tracking EMA acceptance rate and telemetry */
typedef struct kira_spec_engine {
    kira_spec_config_t cfg;
    uint32_t           recommended_draft_len;
    float              ema_accept_rate;
    uint64_t           total_steps;
    uint64_t           total_draft_tokens;
    uint64_t           total_accepted_tokens;
    uint64_t           total_emitted_tokens;
    uint64_t           total_bonus_tokens;
    uint64_t           total_rejections;
} kira_spec_engine_t;

/* Output of a single speculative decoding verification step */
typedef struct kira_spec_step_result {
    int32_t  emitted_tokens[KIRA_SPEC_MAX_EMITTED]; /* Accepted + replacement/bonus */
    uint32_t emitted_count;      /* Always in [1, K + 1]                            */
    uint32_t accepted_count;     /* Number of draft tokens accepted in [0, K]       */
    uint32_t kv_rollback_count;  /* Draft tokens to discard from KV cache (K - acc) */
    int32_t  rejected_index;     /* First rejected draft index, or -1 if all accept */
    int32_t  replacement_token;  /* Sampled from residual r on rejection, else -1   */
    int32_t  bonus_token;        /* Sampled from p[K] if all accepted, else -1      */
    float    step_accept_rate;   /* accepted_count / (float)K                       */
    float    residual_norm_z;    /* Sum_i max(0, p(i)-q(i)) at rejection, else 0.0f */
    uint32_t next_draft_len;     /* Updated adaptive recommended K in [1, 8]        */
} kira_spec_step_result_t;

/* Open-addressing hash table slot for the rolling n-gram drafter */
typedef struct kira_spec_ngram_entry {
    uint64_t hash;    /* 64-bit hash of the n-gram key */
    uint64_t end_pos; /* Stream index immediately after the n-gram (0 = empty) */
} kira_spec_ngram_entry_t;

/*
 * Fixed-size, zero-heap, per-session rolling n-gram speculative drafter
 * (0 MB VRAM; static ring history buffer + open-addressing hash table).
 */
typedef struct kira_spec_ngram_drafter {
    uint32_t                ngram_len;    /* Active n-gram order in [4, 12]       */
    uint32_t                table_used;   /* Count of occupied slots in table[]   */
    uint64_t                total_tokens; /* Monotonic ingested token counter     */
    uint64_t                hits;         /* Proposals returning >= 1 draft token */
    uint64_t                misses;       /* Proposals returning 0 (no match)     */
    uint64_t                bypasses;     /* Proposals bypassed (EMA < 0.35f)     */
    int32_t                 ring[KIRA_SPEC_NGRAM_RING_CAP];
    kira_spec_ngram_entry_t table[KIRA_SPEC_NGRAM_TABLE_CAP];
} kira_spec_ngram_drafter_t;

/*
 * Returns default engine configuration:
 *   initial_draft_len = 4, min_draft_len = 1, max_draft_len = 8,
 *   ema_alpha = 0.25f, grow_threshold = 0.75f, shrink_threshold = 0.35f.
 */
kira_spec_config_t kira_spec_config_default(void);

/*
 * Initializes a speculative decoding engine.
 * If cfg is NULL, uses kira_spec_config_default().
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS on invalid configuration.
 */
int kira_spec_engine_init(kira_spec_engine_t *eng, const kira_spec_config_t *cfg);

/*
 * Resets runtime counters, EMA acceptance rate, and recommended draft length
 * back to initial_draft_len while preserving configuration.
 */
int kira_spec_engine_reset(kira_spec_engine_t *eng);

/*
 * Deterministic xoshiro256** PRNG helpers (SplitMix64 seeded).
 */
void     kira_spec_rng_seed(kira_spec_rng_t *rng, uint64_t seed);
uint64_t kira_spec_rng_next_u64(kira_spec_rng_t *rng);
float    kira_spec_rng_next_f32(kira_spec_rng_t *rng); /* Uniform in [0.0f, 1.0f) */

/*
 * Numerically stable temperature-scaled softmax: logits[V] -> probs[V].
 * temperature must be > 0.0f. Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS.
 */
int kira_spec_softmax(const float *logits,
                      float *probs_out,
                      size_t vocab_size,
                      float temperature);

/*
 * Computes the normalized residual distribution:
 *   r(i) = max(0, target_probs[i] - draft_probs[i]) / Z
 * where Z = sum_i max(0, target_probs[i] - draft_probs[i]).
 * Writes Z into *z_out if non-NULL.
 * Returns KIRA_SPEC_OK, KIRA_SPEC_ERR_ARGS, or KIRA_SPEC_ERR_DEGEN if Z == 0.
 */
int kira_spec_compute_residual(const float *target_probs,
                               const float *draft_probs,
                               float *residual_out,
                               size_t vocab_size,
                               float *z_out);

/*
 * Samples a token index in [0, vocab_size) from probability vector probs[V]
 * using deterministic uniform draw u in [0.0f, 1.0f].
 * Returns token index >= 0, or KIRA_SPEC_INVALID_TOKEN on invalid input.
 */
int32_t kira_spec_sample_categorical(const float *probs,
                                     size_t vocab_size,
                                     float u);

/*
 * Executes one Leviathan/Chen speculative decoding verification step.
 *
 * Parameters:
 *   eng           - Initialized engine state (updated with EMA and adaptive K).
 *   draft_len     - Number of speculative draft tokens K in [1, 8].
 *   vocab_size    - Vocabulary size V >= 1.
 *   draft_tokens  - Array of K drafted token IDs, each in [0, V).
 *   draft_probs   - Row-major [K][V] draft distributions q[k][i].
 *   target_probs  - Row-major [K + 1][V] target distributions p[k][i],
 *                   including bonus distribution p[K][i].
 *   uniform_draws - Array of K deterministic uniform draws u[k] in [0, 1]
 *                   used for acceptance checks u[k] <= min(1, p(x)/q(x)).
 *   resample_u    - Deterministic uniform draw in [0, 1] used to sample the
 *                   residual replacement token (on rejection) or bonus token
 *                   (if all K tokens are accepted).
 *   result_out    - Populated with emitted tokens, acceptance metadata, KV
 *                   rollback count, and next recommended draft length.
 *
 * Returns KIRA_SPEC_OK on success, KIRA_SPEC_ERR_ARGS or KIRA_SPEC_ERR_RANGE
 * on invalid inputs.
 */
int kira_spec_verify_step(kira_spec_engine_t *eng,
                          size_t draft_len,
                          size_t vocab_size,
                          const int32_t *draft_tokens,
                          const float *draft_probs,
                          const float *target_probs,
                          const float *uniform_draws,
                          float resample_u,
                          kira_spec_step_result_t *result_out);

/*
 * Convenience wrapper over kira_spec_verify_step that draws K acceptance
 * uniforms and 1 resample uniform from rng.
 */
int kira_spec_verify_step_rng(kira_spec_engine_t *eng,
                              kira_spec_rng_t *rng,
                              size_t draft_len,
                              size_t vocab_size,
                              const int32_t *draft_tokens,
                              const float *draft_probs,
                              const float *target_probs,
                              kira_spec_step_result_t *result_out);

/*
 * Query helpers for engine telemetry and adaptive draft length.
 */
uint32_t kira_spec_recommended_draft_len(const kira_spec_engine_t *eng);
float    kira_spec_ema_accept_rate(const kira_spec_engine_t *eng);
float    kira_spec_overall_accept_rate(const kira_spec_engine_t *eng);
float    kira_spec_tokens_per_step(const kira_spec_engine_t *eng);

/* -------------------------------------------------------------------------
 * Per-Session 0-VRAM Rolling N-Gram Speculative Drafter (RFC-W20-T4-B P3)
 * ------------------------------------------------------------------------- */

/*
 * Initializes a per-session rolling n-gram drafter with ngram_len in [4, 12].
 * Zeroes all ring buffer and hash table storage (0 heap allocations, 0 VRAM).
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS if drafter is NULL or ngram_len
 * is outside [KIRA_SPEC_NGRAM_MIN_N, KIRA_SPEC_NGRAM_MAX_N].
 */
int kira_spec_ngram_init(kira_spec_ngram_drafter_t *drafter, uint32_t ngram_len);

/*
 * Zeroes all session history, hash table slots, and telemetry counters for
 * strict cross-session isolation while preserving the configured ngram_len.
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS if drafter is NULL.
 */
int kira_spec_ngram_reset(kira_spec_ngram_drafter_t *drafter);

/*
 * Ingests `count` non-negative token IDs into the session ring buffer and
 * indexes completed n-grams into the open-addressing hash table.
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS on invalid inputs.
 */
int kira_spec_ngram_ingest(kira_spec_ngram_drafter_t *drafter,
                           const int32_t *tokens,
                           size_t count);

/*
 * Proposes up to min(k_max, KIRA_SPEC_MAX_DRAFT_LEN) continuation tokens
 * matching the trailing n-gram of `context_tokens` (or the drafter's own ring
 * buffer tail when `context_tokens == NULL`).
 *
 * Auto-bypass: immediately returns 0 whenever `ema_accept_rate < 0.35f` (or
 * non-finite), avoiding wasted speculative verification overhead.
 */
size_t kira_spec_ngram_propose(kira_spec_ngram_drafter_t *drafter,
                               const int32_t *context_tokens,
                               size_t context_len,
                               float ema_accept_rate,
                               size_t k_max,
                               int32_t *draft_out);

/* -------------------------------------------------------------------------
 * Zero-Weight Suffix Automaton Context Copy Drafter (RFC-W23-T4 D3)
 * ------------------------------------------------------------------------- */

#define KIRA_SAM_MAX_TOKENS 4096U

typedef struct {
    uint32_t tokens[KIRA_SAM_MAX_TOKENS];
    size_t   count;
} kira_sam_ctx_t;

/*
 * Initializes a zero-weight Suffix-Automaton context copy drafter.
 * Zeroes all token storage and resets count to 0.
 */
void kira_sam_init(kira_sam_ctx_t *sam);

/*
 * Appends a single token into the bounded context buffer.
 * Returns 0 on success, or -1 if sam is NULL or already full.
 */
int kira_sam_push(kira_sam_ctx_t *sam, uint32_t tok);

/*
 * Finds the longest exact suffix match of `suffix[0..suffix_len-1]` (length >= 2)
 * in `sam->tokens` that has at least one continuation token (breaking ties by
 * most recent occurrence) and copies up to `max_draft` continuation tokens into
 * `out_draft`. Returns the number of drafted tokens, or 0 if no match exists.
 */
size_t kira_sam_ctx_copy(const kira_sam_ctx_t *sam,
                         const uint32_t *suffix,
                         size_t suffix_len,
                         uint32_t *out_draft,
                         size_t max_draft);

/* -------------------------------------------------------------------------
 * E4: Adaptive Speculative-Decoding Controller (RFC-W25-T4)
 * Pure C11, zero-VRAM, <1 us/step with isfinite() NaN/Inf guard + hysteresis.
 * ------------------------------------------------------------------------- */

#define KIRA_SD_CTRL_DEFAULT_ALPHA       0.25f
#define KIRA_SD_CTRL_DEFAULT_GROW_THR    0.75f
#define KIRA_SD_CTRL_DEFAULT_SHRINK_THR  0.35f
#define KIRA_SD_CTRL_DEFAULT_HYSTERESIS  2u

typedef struct kira_sd_ctrl {
    uint32_t draft_len;          /* Current adaptive draft length in [min, max]     */
    uint32_t min_draft_len;      /* Lower clamp bound (0 <= min <= max <= 8)        */
    uint32_t max_draft_len;      /* Upper clamp bound (<= KIRA_SPEC_MAX_DRAFT_LEN)  */
    float    ema_accept_rate;    /* EWMA acceptance rate clamped to [0.0f, 1.0f]    */
    float    ema_alpha;          /* EWMA smoothing factor in (0.0f, 1.0f]           */
    float    grow_threshold;     /* Upper hysteresis band threshold                 */
    float    shrink_threshold;   /* Lower hysteresis band threshold                 */
    uint32_t hysteresis_steps;   /* Consecutive threshold hits required to step K   */
    uint32_t grow_streak;        /* Consecutive updates with ema >= grow_threshold  */
    uint32_t shrink_streak;      /* Consecutive updates with ema <= shrink_threshold*/
    uint64_t total_updates;      /* Count of valid finite updates processed         */
    uint64_t rejected_nonfinite; /* Count of NaN/Inf inputs safely ignored          */
} kira_sd_ctrl_t;

/*
 * Initializes an adaptive speculative-decoding controller with bounds
 * [min_draft_len, max_draft_len] (max_draft_len <= KIRA_SPEC_MAX_DRAFT_LEN).
 * Clamps initial_draft_len into [min_draft_len, max_draft_len].
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS on invalid bounds/NULL.
 */
int kira_sd_ctrl_init(kira_sd_ctrl_t *ctrl,
                      uint32_t min_draft_len,
                      uint32_t max_draft_len,
                      uint32_t initial_draft_len);

/*
 * Updates the controller with a new observed acceptance rate.
 * Guards against NaN/Inf via isfinite() (ignoring non-finite inputs without
 * corrupting state), applies EWMA smoothing + deadband/streak hysteresis, and
 * returns the updated draft_len clamped cleanly to [min_draft_len, max_draft_len].
 */
uint32_t kira_sd_ctrl_update(kira_sd_ctrl_t *ctrl, float accept_rate);

/* -------------------------------------------------------------------------
 * E3: Token-Recycling Direct-Mapped Adjacency Drafter (RFC-W25-T4)
 * Strictly bound to D6 seq_tag (uint64_t), max_nodes <= 4 CPU cap, and
 * mandatory volatile full-table wipe on session switch (SEQ_QUAR -> PRIV).
 * ------------------------------------------------------------------------- */

#define KIRA_TR_TABLE_CAP  4096u /* Direct-mapped power-of-2 adjacency table */
#define KIRA_TR_MAX_NODES  4u    /* Hard CPU cap: max_nodes <= 4             */
#define KIRA_TR_TOPK       4u    /* Recycled top-k next-token candidates     */

typedef struct kira_tr_entry {
    uint32_t key_token;                 /* Full vocab-ID tag (>32K vocab safe) */
    uint32_t next_tokens[KIRA_TR_TOPK]; /* Recycled next-token candidates      */
    uint8_t  valid_count;               /* Valid candidate count in [0..4]     */
    uint8_t  _pad[3];
} kira_tr_entry_t;

typedef struct kira_tr_ctx {
    uint64_t        seq_tag;        /* Bound D6 session tag (e.g. PRIV / QUAR) */
    uint32_t        vocab_size;     /* Upper vocab bound (0 = unbounded)       */
    uint32_t        active_entries; /* Number of populated adjacency slots     */
    uint64_t        hits;           /* Successful recycled draft proposals     */
    uint64_t        misses;         /* Lookup misses or seq_tag mismatches     */
    uint64_t        session_wipes;  /* Number of volatile session wipes        */
    kira_tr_entry_t table[KIRA_TR_TABLE_CAP];
} kira_tr_ctx_t;

/*
 * Initializes a token-recycling context strictly bound to `seq_tag` and
 * volatile-zeroes the entire table. `vocab_size` sets an optional upper bound
 * (0 disables vocab range checking). Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS.
 */
int kira_tr_init(kira_tr_ctx_t *ctx, uint64_t seq_tag, uint32_t vocab_size);

/*
 * Switches the token-recycling context to `new_seq_tag`, wiping ALL prior
 * table entries via a volatile zeroing loop so SEQ_QUAR tokens can NEVER leak
 * into PRIV sessions. Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS.
 */
int kira_tr_switch_session(kira_tr_ctx_t *ctx, uint64_t new_seq_tag);

/*
 * Records up to KIRA_TR_TOPK recycled continuation candidates for `prev_token`
 * into the direct-mapped adjacency table. Rejects mismatched `seq_tag`
 * (KIRA_SPEC_ERR_ARGS) and out-of-vocab tokens (KIRA_SPEC_ERR_RANGE).
 */
int kira_tr_record(kira_tr_ctx_t *ctx,
                   uint64_t seq_tag,
                   uint32_t prev_token,
                   const uint32_t *topk_tokens,
                   size_t topk_count);

/*
 * Drafts up to min(max_nodes, KIRA_TR_MAX_NODES) recycled continuation tokens
 * starting from `anchor_token`. Returns 0 immediately on `seq_tag` mismatch,
 * out-of-vocab token, or table miss.
 */
size_t kira_tr_draft(kira_tr_ctx_t *ctx,
                     uint64_t seq_tag,
                     uint32_t anchor_token,
                     uint32_t *out_draft,
                     size_t max_nodes);

/* -------------------------------------------------------------------------
 * F3: Transactional Speculative Decoding Gate + E7 DFA Snapshot (RFC-W26-T4)
 * Pure C11, zero-heap atomic KV/DFA rollback and EMA speedup gating.
 * ------------------------------------------------------------------------- */

typedef struct {
    uint32_t state;
    bool     trigger_active;
} kira_grammar_dfa_snap_t;

typedef struct {
    uint32_t                saved_kv_pos;
    kira_grammar_dfa_snap_t saved_dfa;
    uint32_t                min_speedup_x100;
    uint32_t                ema_speedup_x100;
    bool                    active;
    uint64_t                commits;
    uint64_t                rollbacks;
} kira_sd_txgate_t;

/*
 * Initializes a transactional speculative decoding gate.
 * Defaults min_speedup_x100 to 100u (1.00x) if 0, and ema_speedup_x100 to 120u.
 */
void kira_sd_txgate_init(kira_sd_txgate_t *g, uint32_t min_speedup_x100);

/*
 * Returns true iff g != NULL and g->ema_speedup_x100 >= g->min_speedup_x100.
 */
bool kira_sd_txgate_should_draft(const kira_sd_txgate_t *g);

/*
 * Begins a speculative transaction by snapshotting cur_kv_pos and cur_dfa.
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS if g is NULL or already active.
 */
int kira_sd_txgate_begin(kira_sd_txgate_t *g,
                         uint32_t cur_kv_pos,
                         kira_grammar_dfa_snap_t cur_dfa);

/*
 * Finalizes an active speculative transaction:
 *   - Updates EMA speedup: ema = (3 * ema + observed_speedup_x100) / 4.
 *   - If !accepted, atomically restores *io_kv_pos and *io_dfa from snapshot
 *     and increments rollbacks; otherwise increments commits.
 *   - Clears g->active = false.
 * Returns KIRA_SPEC_OK or KIRA_SPEC_ERR_ARGS on invalid arguments/state.
 */
int kira_sd_txgate_commit_or_rollback(kira_sd_txgate_t *g,
                                      bool accepted,
                                      uint32_t observed_speedup_x100,
                                      uint32_t *io_kv_pos,
                                      kira_grammar_dfa_snap_t *io_dfa);

/* -------------------------------------------------------------------------
 * H3: <=128 B L1 Micro-Tree Speculative Decoding (AI Cycle 8)
 * Pure C11, zero-heap, <=128 B L1-resident draft tree with quarantine
 * sequence isolation.
 * ------------------------------------------------------------------------- */

#define KIRA_SD_MTREE_MAX_NODES 4U
#define KIRA_SD_QUAR_ISOLATED   (1U << 0)
#define KIRA_SD_MTREE_NO_PARENT 0xFFU

typedef struct {
    int32_t  tokens[KIRA_SD_MTREE_MAX_NODES];
    uint8_t  parent[KIRA_SD_MTREE_MAX_NODES];
    uint16_t score_q15[KIRA_SD_MTREE_MAX_NODES];
    uint8_t  count;
    uint8_t  flags;
    uint16_t seq_id;
    uint32_t accepted_mask;
} kira_sd_mtree_t;

_Static_assert(sizeof(kira_sd_mtree_t) <= 128U, "kira_sd_mtree_t must fit in <=128B L1 cache");

/*
 * Initializes an L1 micro-tree for speculative decoding.
 */
void kira_sd_mtree_init(kira_sd_mtree_t *t, uint16_t seq_id, bool quarantine_isolated);

/*
 * Appends a draft token node (up to KIRA_SD_MTREE_MAX_NODES = 4).
 * Use parent_idx = KIRA_SD_MTREE_NO_PARENT (0xFFU) for a root node, or
 * parent_idx < t->count for a child of an existing node.
 * Returns the inserted node index [0..3] on success, -ENOSPC if full,
 * or -EINVAL on invalid arguments/parent.
 */
int kira_sd_mtree_add_draft(kira_sd_mtree_t *t,
                            int32_t token_id,
                            uint8_t parent_idx,
                            uint16_t score_q15);

/*
 * Verifies the longest matching root-to-node path against target_tokens.
 * Rejects cross-sequence access (caller_seq_id != t->seq_id when
 * KIRA_SD_QUAR_ISOLATED is set) with -EACCES.
 * Populates t->accepted_mask and *out_accepted (if non-NULL).
 * Returns 0 on success, -EACCES on sequence isolation violation, or -EINVAL.
 */
int kira_sd_mtree_verify(kira_sd_mtree_t *t,
                         const int32_t *target_tokens,
                         size_t n_target,
                         uint16_t caller_seq_id,
                         uint32_t *out_accepted);

/*
 * Built-in self-test for kira_sd_mtree. Returns 0 on pass.
 */
int kira_sd_mtree_selftest(void);

/* -------------------------------------------------------------------------
 * J3: Lossless Probabilistic Micro-Tree Traversal Verification (RFC-W30-T4)
 * Pure C11, 0 B BSS, 0 B heap, with Internal-Node Residual Bonus Fix.
 * ------------------------------------------------------------------------- */

#define KIRA_SD_MTREE_MAX_VOCAB (1U << 20)

/*
 * Performs lossless probabilistic speculative verification over an L1
 * micro-tree using target_probs_flat[(t->count + 1) * vocab_size] and per-node
 * draft probabilities draft_probs[t->count].
 *
 * Security & bounds:
 *   - Rejects cross-sequence access when KIRA_SD_QUAR_ISOLATED is set and
 *     t->seq_id != caller_seq_id with -EACCES.
 *   - Guards (t->count + 1U) * vocab_size with __builtin_mul_overflow and
 *     enforces 0 < vocab_size <= (1U << 20), returning -EINVAL on failure.
 *
 * Traversal & Internal-Node Residual Bonus Fix:
 *   - Traverses from virtual root (row 0) through accepted nodes u (row u+1),
 *     accepting child c with probability min(1.0, p_target(tok_c) /
 *     max(q_draft(c), 1e-12)) using xorshift64* rng_state.
 *   - When all drafted children of accepted node u are rejected (or u is a
 *     leaf), subtracts rejected child token mass from row_u (clamped >= 0.0f)
 *     and samples *out_bonus_tok from the renormalized residual distribution
 *     when Z_u > 1e-12f, falling back cleanly to row_u when Z_u <= 1e-12f.
 *
 * Populates t->accepted_mask, *out_accepted (if non-NULL), and *out_bonus_tok.
 * Returns 0 on success, -EACCES on isolation violation, or -EINVAL.
 */
int kira_sd_mtree_verify_prob(kira_sd_mtree_t *t,
                              const float *target_probs_flat,
                              size_t vocab_size,
                              const float *draft_probs,
                              uint16_t caller_seq_id,
                              uint64_t *rng_state,
                              uint32_t *out_accepted,
                              int32_t *out_bonus_tok);

/*
 * Built-in RFC-W30-T4 J3 self-test for probabilistic micro-tree verification.
 * Returns 0 on PASS.
 */
int kira_sd_mtree_w30_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_SPEC_DECODE_H */
