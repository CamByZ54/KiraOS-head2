#ifndef KIRA_ANDROID_SELINUX_H
#define KIRA_ANDROID_SELINUX_H

#include "kira_hugepage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Android/Linux SELinux Security Context Parser, SID Table,
 * Bell-LaPadula MLS Dominance Checker, Waydroid file_contexts Matcher,
 * 2 MiB HugePage Policy/AVC Arenas & 0-Float INT8 LSM/Neverallow Anomaly Scorer
 *
 * Pure ISO C11, 100% self-contained, zero external libraries, 0 B .bss.
 *
 * Implements:
 *   - Strict SELinux security context parsing & canonical formatting
 *     (user:role:type:mls with sensitivity s0..s15, category bitsets c0..c1023,
 *      comma lists, cA.cB category ranges, and low-high MLS clearance ranges)
 *   - 2 MiB HugePage-backed SID <-> security context table with initial SIDs
 *   - Bell-LaPadula MLS dominance, equality, incomparability & range checks
 *   - Ordered Android/Waydroid file_contexts parser & specificity-ranked
 *     matcher (exact, prefix (/.*)?, and wildcard/glob patterns + file types)
 *   - 2 MiB MADV_HUGEPAGE (kira_huge_alloc) dynamic arenas for large
 *     SELinux file_contexts, Type Enforcement (TE) policy tables, and AVC cache
 *   - Full TE policy enforcement (allow/auditallow/dontaudit/neverallow,
 *     permissive-domain rejection, and Bell-LaPadula MLS checks)
 *   - 0-float deterministic INT8 LSM/SELinux policy anomaly & neverallow scorer
 *   - Built-in Waydroid AOSP default file_contexts ruleset (/system, /vendor,
 *     /data/app, /data/data, /dev/binder, etc.)
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SELINUX_MAX_IDENT       64U
#define KIRA_SELINUX_MAX_SENS        15U     /* s0..s15 */
#define KIRA_SELINUX_MAX_CAT         1023U   /* c0..c1023 */
#define KIRA_SELINUX_CAT_WORDS       16U     /* 16 * 64 = 1024 category bits */
#define KIRA_SELINUX_MAX_PATTERN     256U
#define KIRA_SELINUX_MAX_RULES       256U
#define KIRA_SELINUX_MAX_CTX_STR     512U
#define KIRA_SELINUX_MAX_MATCH_DEPTH 64U
#define KIRA_SELINUX_MAX_MATCH_STEPS 4096U
#define KIRA_SELINUX_AVC_PROBE_LIMIT 16U

/* Well-known SELinux initial SIDs */
#define KIRA_SELINUX_SID_INVALID            0U
#define KIRA_SELINUX_SECINITSID_KERNEL      1U
#define KIRA_SELINUX_SECINITSID_SECURITY    2U
#define KIRA_SELINUX_SECINITSID_UNLABELED   3U
#define KIRA_SELINUX_SECINITSID_INIT        4U
#define KIRA_SELINUX_SECINITSID_ANY_SOCKET  5U
#define KIRA_SELINUX_SECINITSID_FILE        6U
#define KIRA_SELINUX_SID_FIRST_DYNAMIC      16U

/* TE / LSM permission bitmask constants */
#define KIRA_SELINUX_PERM_READ        (1U << 0)
#define KIRA_SELINUX_PERM_WRITE       (1U << 1)
#define KIRA_SELINUX_PERM_EXECUTE     (1U << 2)
#define KIRA_SELINUX_PERM_EXECMOD     (1U << 3)
#define KIRA_SELINUX_PERM_EXECMEM     (1U << 4)
#define KIRA_SELINUX_PERM_EXECSTACK   (1U << 5)
#define KIRA_SELINUX_PERM_EXECHEAP    (1U << 6)
#define KIRA_SELINUX_PERM_PTRACE      (1U << 7)
#define KIRA_SELINUX_PERM_SETENFORCE  (1U << 8)
#define KIRA_SELINUX_PERM_LOAD_POLICY (1U << 9)
#define KIRA_SELINUX_PERM_MODULE_LOAD (1U << 10)
#define KIRA_SELINUX_PERM_SYS_ADMIN   (1U << 11)
#define KIRA_SELINUX_PERM_RELABELFROM (1U << 12)
#define KIRA_SELINUX_PERM_RELABELTO   (1U << 13)
#define KIRA_SELINUX_PERM_IOCTL       (1U << 14)
#define KIRA_SELINUX_PERM_BINDER_CALL (1U << 15)
#define KIRA_SELINUX_PERM_TRANSITION  (1U << 16)
#define KIRA_SELINUX_PERM_ENTRYPOINT  (1U << 17)

typedef enum {
    KIRA_SELINUX_OK             =  0,
    KIRA_SELINUX_ERR_INVAL      = -1,
    KIRA_SELINUX_ERR_SYNTAX     = -2,
    KIRA_SELINUX_ERR_RANGE      = -3,
    KIRA_SELINUX_ERR_OVERFLOW   = -4,
    KIRA_SELINUX_ERR_NO_MATCH   = -5,
    KIRA_SELINUX_ERR_FULL       = -6,
    KIRA_SELINUX_ERR_NOMEM      = -7,
    KIRA_SELINUX_ERR_DENIED     = -8,
    KIRA_SELINUX_ERR_NEVERALLOW = -9,
    KIRA_SELINUX_ERR_PERMISSIVE = -10,
    KIRA_SELINUX_ERR_MLS        = -11
} kira_selinux_err_t;

typedef enum {
    KIRA_SELINUX_FTYPE_ANY  = 0,  /* matches any inode type */
    KIRA_SELINUX_FTYPE_REG  = 1,  /* -- regular file */
    KIRA_SELINUX_FTYPE_DIR  = 2,  /* -d directory */
    KIRA_SELINUX_FTYPE_LNK  = 3,  /* -l symbolic link */
    KIRA_SELINUX_FTYPE_CHR  = 4,  /* -c character device */
    KIRA_SELINUX_FTYPE_BLK  = 5,  /* -b block device */
    KIRA_SELINUX_FTYPE_SOCK = 6,  /* -s unix domain socket */
    KIRA_SELINUX_FTYPE_FIFO = 7   /* -p named pipe (FIFO) */
} kira_selinux_ftype_t;

typedef enum {
    KIRA_SELINUX_MATCH_EXACT    = 0,
    KIRA_SELINUX_MATCH_PREFIX   = 1,
    KIRA_SELINUX_MATCH_WILDCARD = 2
} kira_selinux_match_kind_t;

typedef enum {
    KIRA_SELINUX_TE_ALLOW           = 0,
    KIRA_SELINUX_TE_AUDITALLOW      = 1,
    KIRA_SELINUX_TE_DONTAUDIT       = 2,
    KIRA_SELINUX_TE_NEVERALLOW      = 3,
    KIRA_SELINUX_TE_PERMISSIVE      = 4,
    KIRA_SELINUX_TE_TYPE_TRANSITION = 5
} kira_selinux_te_kind_t;

/* Single MLS security level: sensitivity s0..s15 + 1024-bit category set c0..c1023 */
typedef struct {
    uint8_t  sens;
    uint64_t cats[KIRA_SELINUX_CAT_WORDS];
} kira_selinux_mls_level_t;

/* Full SELinux security context: user:role:type:low[-high] */
typedef struct {
    char                     user[KIRA_SELINUX_MAX_IDENT];
    char                     role[KIRA_SELINUX_MAX_IDENT];
    char                     type[KIRA_SELINUX_MAX_IDENT];
    kira_selinux_mls_level_t low;
    kira_selinux_mls_level_t high;
    bool                     has_range;
} kira_selinux_ctx_t;

/* SID table entry mapping uint32_t SID <-> canonical SELinux context */
typedef struct {
    uint32_t           sid;
    uint64_t           ctx_hash;
    kira_selinux_ctx_t ctx;
    bool               in_use;
} kira_selinux_sid_entry_t;

/* 2 MiB HugePage-backed dynamic SID table (unbounded growth, no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t           backing;
    kira_selinux_sid_entry_t *entries;
    size_t                    count;
    size_t                    capacity;
    uint32_t                  next_sid;
    bool                      hugepage_backed;
} kira_selinux_sidtab_t;

/* Compiled file_contexts rule */
typedef struct {
    char                      pattern[KIRA_SELINUX_MAX_PATTERN];
    kira_selinux_ftype_t      ftype;
    kira_selinux_ctx_t        ctx;
    kira_selinux_match_kind_t kind;
    uint16_t                  stem_len;
    uint16_t                  literal_len;
    uint32_t                  order;
} kira_selinux_fc_rule_t;

/* Fixed-capacity ordered file_contexts rule database (legacy compatible) */
typedef struct {
    kira_selinux_fc_rule_t rules[KIRA_SELINUX_MAX_RULES];
    size_t                 count;
} kira_selinux_fc_db_t;

/* 2 MiB HugePage-backed dynamic file_contexts arena (unbounded growth, no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t         backing;
    kira_selinux_fc_rule_t *rules;
    size_t                  count;
    size_t                  capacity;
    bool                    hugepage_backed;
} kira_selinux_fc_arena_t;

/* Compiled Type Enforcement (TE) policy / neverallow / permissive / transition rule */
typedef struct {
    char                   source_type[KIRA_SELINUX_MAX_IDENT];
    char                   target_type[KIRA_SELINUX_MAX_IDENT];
    char                   tclass[KIRA_SELINUX_MAX_IDENT];
    char                   default_type[KIRA_SELINUX_MAX_IDENT];
    kira_selinux_te_kind_t kind;
    uint32_t               perms_mask;
    uint32_t               order;
} kira_selinux_te_rule_t;

/* 2 MiB HugePage-backed dynamic TE policy & neverallow arena */
typedef struct {
    kira_huge_buf_t         backing;
    kira_selinux_te_rule_t *rules;
    size_t                  count;
    size_t                  capacity;
    uint64_t                policy_seqno;
    bool                    hugepage_backed;
} kira_selinux_te_arena_t;

/* TE policy enforcement decision */
typedef struct {
    bool     allowed;
    bool     neverallow_hit;
    bool     permissive_rejected;
    bool     mls_denied;
    uint32_t allowed_mask;
    uint32_t auditallow_mask;
    uint32_t dontaudit_mask;
    uint32_t denied_mask;
    size_t   violation_rule_idx;
    int      err;
} kira_selinux_te_decision_t;

/* Access Vector Cache (AVC) entry */
typedef struct {
    uint32_t ssid;
    uint32_t tsid;
    char     tclass[KIRA_SELINUX_MAX_IDENT];
    uint32_t allowed_mask;
    uint32_t auditallow_mask;
    uint32_t dontaudit_mask;
    uint32_t neverallow_mask;
    size_t   neverallow_rule_idx;
    uint64_t policy_seqno;
    uint64_t tag_hash;
    bool     valid;
} kira_selinux_avc_entry_t;

/* 2 MiB HugePage-backed dynamic AVC arena (no 4 MiB cap) */
typedef struct {
    kira_huge_buf_t           backing;
    kira_selinux_avc_entry_t *entries;
    size_t                    capacity;
    size_t                    count;
    uint64_t                  hits;
    uint64_t                  misses;
    uint64_t                  invalidations;
    uint64_t                  cached_seqno;
    bool                      hugepage_backed;
} kira_selinux_avc_arena_t;

/* LSM/SELinux policy evaluation request for 0-float INT8 anomaly scoring */
typedef struct {
    const kira_selinux_ctx_t *subject;
    const kira_selinux_ctx_t *object;
    const char               *tclass;
    uint32_t                  requested_perms;
    bool                      enforcing;
    bool                      is_unconfined_domain;
    bool                      has_type_transition;
} kira_selinux_lsm_eval_t;

/* ---- Category bitset helpers ---- */

/*
 * Contract: Category bitset helpers (mls_init, cat_set, cat_set_range, cat_clear, cat_has, cat_count)
 *   requires:   lvl != NULL; cat < KIRA_SELINUX_MAX_CATS (start <= end < KIRA_SELINUX_MAX_CATS).
 *   ensures:    initializes, mutates, or queries MLS sensitivity and 1024-bit category bitset.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    mutators write *lvl; queries are pure.
 */
void   kira_selinux_mls_init(kira_selinux_mls_level_t *lvl, uint8_t sens);
int    kira_selinux_cat_set(kira_selinux_mls_level_t *lvl, uint16_t cat);
int    kira_selinux_cat_set_range(kira_selinux_mls_level_t *lvl, uint16_t start, uint16_t end);
int    kira_selinux_cat_clear(kira_selinux_mls_level_t *lvl, uint16_t cat);
bool   kira_selinux_cat_has(const kira_selinux_mls_level_t *lvl, uint16_t cat);
size_t kira_selinux_cat_count(const kira_selinux_mls_level_t *lvl);

/* ---- Context parsing & canonical formatting ---- */

/*
 * Contract: kira_selinux_parse_mls_level / parse_ctx / format_mls_level / format_ctx
 *   requires:   non-NULL input and output pointers; buf_size > 0 for formatters.
 *   ensures:    parses or canonically formats SELinux security contexts and MLS levels without overflow.
 *   terminates: O(strlen(str)) / O(KIRA_SELINUX_MAX_CATS).
 *   effects:    writes *out or buf[0..buf_size-1].
 */
int kira_selinux_parse_mls_level(const char *str, kira_selinux_mls_level_t *out);
int kira_selinux_parse_ctx(const char *str, kira_selinux_ctx_t *out);
int kira_selinux_format_mls_level(const kira_selinux_mls_level_t *lvl,
                                  char *buf, size_t buf_size);
int kira_selinux_format_ctx(const kira_selinux_ctx_t *ctx,
                            char *buf, size_t buf_size);

/* ---- 2 MiB HugePage-backed SID <-> context table ---- */

/*
 * Contract: SID table lifecycle & lookup (sidtab_init, destroy, reserve, sid_from_ctx/str, sid_to_ctx/str)
 *   requires:   tab != NULL; non-NULL context/output pointers.
 *   ensures:    manages HugePage-backed SID <-> context mapping with bounds-checked SID lookup.
 *   terminates: O(tab->count) for lookup, O(min_entries) for reserve.
 *   effects:    allocates/frees HugePage/heap backing in *tab; writes output args.
 */
int  kira_selinux_sidtab_init(kira_selinux_sidtab_t *tab, size_t min_entries);
void kira_selinux_sidtab_destroy(kira_selinux_sidtab_t *tab);
int  kira_selinux_sidtab_reserve(kira_selinux_sidtab_t *tab, size_t min_entries);
int  kira_selinux_sid_from_ctx(kira_selinux_sidtab_t *tab,
                               const kira_selinux_ctx_t *ctx,
                               uint32_t *out_sid);
int  kira_selinux_sid_from_str(kira_selinux_sidtab_t *tab,
                               const char *ctx_str,
                               uint32_t *out_sid);
int  kira_selinux_sid_to_ctx(const kira_selinux_sidtab_t *tab,
                             uint32_t sid,
                             kira_selinux_ctx_t *out_ctx);
int  kira_selinux_sid_to_str(const kira_selinux_sidtab_t *tab,
                             uint32_t sid,
                             char *buf,
                             size_t buf_size);

/* ---- Bell-LaPadula MLS dominance & comparison ---- */

/*
 * Contract: MLS & context dominance (mls_dominates, mls_equals, mls_incomparable,
 *           ctx_dominates, mls_range_contains)
 *   requires:   a != NULL && b != NULL (clearance != NULL && target != NULL).
 *   ensures:    evaluates Bell-LaPadula sensitivity & category subset dominance.
 *   terminates: O(KIRA_SELINUX_CAT_WORDS).
 *   effects:    none (pure).
 */
/* True iff a.sens >= b.sens AND b.cats is a subset of a.cats */
bool kira_selinux_mls_dominates(const kira_selinux_mls_level_t *a,
                                const kira_selinux_mls_level_t *b);
bool kira_selinux_mls_equals(const kira_selinux_mls_level_t *a,
                             const kira_selinux_mls_level_t *b);
bool kira_selinux_mls_incomparable(const kira_selinux_mls_level_t *a,
                                   const kira_selinux_mls_level_t *b);

/* Context-level Bell-LaPadula helpers */
bool kira_selinux_ctx_dominates(const kira_selinux_ctx_t *a,
                                const kira_selinux_ctx_t *b);
bool kira_selinux_mls_range_contains(const kira_selinux_ctx_t *clearance,
                                     const kira_selinux_ctx_t *target);

/* ---- Waydroid/Android file_contexts fixed database & matcher ---- */

/*
 * Contract: Fixed file_contexts DB (fc_init, fc_add_rule, fc_load_text,
 *           fc_load_waydroid_defaults, match_file_context)
 *   requires:   db != NULL; non-NULL pattern/ctx_str/text/path/out_ctx.
 *   ensures:    registers file_contexts rules within fixed capacity and selects most-specific match.
 *   terminates: O(db->count * strlen(path)).
 *   effects:    mutators write *db; match_file_context writes *out_ctx.
 */
void kira_selinux_fc_init(kira_selinux_fc_db_t *db);
int  kira_selinux_fc_add_rule(kira_selinux_fc_db_t *db,
                              const char *pattern,
                              kira_selinux_ftype_t ftype,
                              const char *ctx_str);
int  kira_selinux_fc_load_text(kira_selinux_fc_db_t *db, const char *text);
int  kira_selinux_fc_load_waydroid_defaults(kira_selinux_fc_db_t *db);

/* Matches path against ordered file_contexts rules, selecting the most specific label */
int  kira_selinux_match_file_context(const kira_selinux_fc_db_t *db,
                                     const char *path,
                                     kira_selinux_ftype_t ftype,
                                     kira_selinux_ctx_t *out_ctx);

/* ---- 2 MiB HugePage-backed file_contexts arena ---- */

/*
 * Contract: HugePage file_contexts arena (fc_arena_init, destroy, reserve, add_rule,
 *           load_text, load_waydroid_defaults, match)
 *   requires:   arena != NULL; non-NULL pattern/ctx_str/text/path/out_ctx.
 *   ensures:    manages HugePage-backed file_contexts rules and matches paths deterministically.
 *   terminates: O(arena->count * strlen(path)).
 *   effects:    allocates/frees HugePage/heap backing in *arena; match writes *out_ctx.
 */
int  kira_selinux_fc_arena_init(kira_selinux_fc_arena_t *arena, size_t min_rules);
void kira_selinux_fc_arena_destroy(kira_selinux_fc_arena_t *arena);
int  kira_selinux_fc_arena_reserve(kira_selinux_fc_arena_t *arena, size_t min_rules);
int  kira_selinux_fc_arena_add_rule(kira_selinux_fc_arena_t *arena,
                                    const char *pattern,
                                    kira_selinux_ftype_t ftype,
                                    const char *ctx_str);
int  kira_selinux_fc_arena_load_text(kira_selinux_fc_arena_t *arena, const char *text);
int  kira_selinux_fc_arena_load_waydroid_defaults(kira_selinux_fc_arena_t *arena);
int  kira_selinux_fc_arena_match(const kira_selinux_fc_arena_t *arena,
                                 const char *path,
                                 kira_selinux_ftype_t ftype,
                                 kira_selinux_ctx_t *out_ctx);

/* ---- 2 MiB HugePage-backed TE policy, neverallow & permissive-domain arena ---- */

/*
 * Contract: TE policy arena (te_arena_init, destroy, reserve, add_rule, add_permissive,
 *           is_permissive, check_neverallow, enforce)
 *   requires:   arena != NULL; non-NULL domain/type/tclass/subject/object/out_decision.
 *   ensures:    manages TE rules and enforces allow/neverallow/permissive/MLS fail-closed.
 *   terminates: O(arena->count).
 *   effects:    mutators update *arena; queries/enforce write output args.
 */
int  kira_selinux_te_arena_init(kira_selinux_te_arena_t *arena, size_t min_rules);
void kira_selinux_te_arena_destroy(kira_selinux_te_arena_t *arena);
int  kira_selinux_te_arena_reserve(kira_selinux_te_arena_t *arena, size_t min_rules);
int  kira_selinux_te_arena_add_rule(kira_selinux_te_arena_t *arena,
                                    kira_selinux_te_kind_t kind,
                                    const char *source_type,
                                    const char *target_type,
                                    const char *tclass,
                                    uint32_t perms_mask);
int  kira_selinux_te_arena_add_permissive(kira_selinux_te_arena_t *arena,
                                          const char *domain);
bool kira_selinux_te_is_permissive(const kira_selinux_te_arena_t *arena,
                                   const char *domain);
bool kira_selinux_te_check_neverallow(const kira_selinux_te_arena_t *arena,
                                      const char *source_type,
                                      const char *target_type,
                                      const char *tclass,
                                      uint32_t perms_mask,
                                      size_t *out_violation_idx);
int  kira_selinux_te_enforce(const kira_selinux_te_arena_t *arena,
                             const kira_selinux_ctx_t *subject,
                             const kira_selinux_ctx_t *object,
                             const char *tclass,
                             uint32_t requested_perms,
                             bool reject_permissive,
                             kira_selinux_te_decision_t *out_decision);

/*
 * Domain transition rules and fail-closed transition enforcement.
 * requires:   arena != NULL, subject != NULL, target != NULL, tclass != NULL, out_new_ctx != NULL.
 * ensures:    registers or computes a validated domain transition enforcing
 *             permissive-domain rejection, neverallow, transition/entrypoint allow, and MLS bounds.
 * terminates: O(arena->count).
 * effects:    add_transition mutates arena and policy_seqno; compute_transition writes *out_new_ctx.
 */
int  kira_selinux_te_arena_add_transition(kira_selinux_te_arena_t *arena,
                                          const char *source_type,
                                          const char *target_type,
                                          const char *tclass,
                                          const char *default_type);
int  kira_selinux_te_compute_transition(const kira_selinux_te_arena_t *arena,
                                        const kira_selinux_ctx_t *subject,
                                        const kira_selinux_ctx_t *target,
                                        const char *tclass,
                                        bool reject_permissive,
                                        kira_selinux_ctx_t *out_new_ctx);

/* ---- 2 MiB HugePage-backed Access Vector Cache (AVC) arena ---- */

/*
 * Contract: AVC arena (avc_arena_init, destroy, reserve, invalidate, has_perm)
 *   requires:   avc != NULL; te_arena != NULL, sidtab != NULL, tclass != NULL, out_decision != NULL for has_perm.
 *   ensures:    caches TE decisions keyed by policy_seqno and fails closed on miss/denial.
 *   terminates: O(te_arena->count) on miss, O(1) on hit.
 *   effects:    mutates *avc; has_perm writes *out_decision.
 */
int  kira_selinux_avc_arena_init(kira_selinux_avc_arena_t *avc, size_t min_entries);
void kira_selinux_avc_arena_destroy(kira_selinux_avc_arena_t *avc);
int  kira_selinux_avc_arena_reserve(kira_selinux_avc_arena_t *avc, size_t min_entries);
void kira_selinux_avc_invalidate(kira_selinux_avc_arena_t *avc);
int  kira_selinux_avc_has_perm(kira_selinux_avc_arena_t *avc,
                               const kira_selinux_te_arena_t *te_arena,
                               const kira_selinux_sidtab_t *sidtab,
                               uint32_t ssid,
                               uint32_t tsid,
                               const char *tclass,
                               uint32_t requested_perms,
                               bool reject_permissive,
                               kira_selinux_te_decision_t *out_decision);

/* ---- 0-float INT8 LSM/SELinux policy anomaly & syscall guard ---- */

/*
 * requires:   eval != NULL (returns 127 fail-closed on NULL/invalid inputs).
 * ensures:    returns clamped [0, 127] INT8 anomaly score with zero floating-point ops.
 * terminates: O(te_arena->count) when te_arena != NULL, O(1) otherwise.
 * effects:    none (pure).
 */
int8_t kira_selinux_score_policy_anomaly_i8(const kira_selinux_te_arena_t *te_arena,
                                            const kira_selinux_lsm_eval_t *eval);

/*
 * requires:   te_arena != NULL, eval != NULL, out_decision != NULL.
 * ensures:    enforces TE + neverallow + permissive + MLS and checks INT8 anomaly score <= max_anomaly_score;
 *             fails closed in *out_decision if TE denies or score > max_anomaly_score.
 * terminates: O(te_arena->count).
 * effects:    writes *out_decision.
 */
int8_t kira_selinux_lsm_syscall_guard_i8(const kira_selinux_te_arena_t *te_arena,
                                         const kira_selinux_lsm_eval_t *eval,
                                         int8_t max_anomaly_score,
                                         kira_selinux_te_decision_t *out_decision);

/* ---- Self-contained deterministic selftest ---- */

/*
 * Contract: kira_selinux_selftest
 *   requires:   none.
 *   ensures:    runs deterministic SELinux/MLS/TE/AVC self-tests; returns 0 on PASS.
 *   terminates: O(1).
 *   effects:    allocates/frees temporary HugePage/heap test arenas.
 */
int kira_selinux_selftest(void);

#ifndef __cplusplus
_Static_assert(sizeof(kira_selinux_mls_level_t) < 512U,
               "kira_selinux_mls_level_t must stay compact for stack safety");
_Static_assert(sizeof(kira_selinux_ctx_t) < 1024U,
               "kira_selinux_ctx_t must stay < 1 KiB for stack safety");
_Static_assert(sizeof(kira_selinux_te_rule_t) < 1024U,
               "kira_selinux_te_rule_t must stay < 1 KiB");
_Static_assert(sizeof(kira_selinux_te_decision_t) < 256U,
               "kira_selinux_te_decision_t must stay < 256 B");
_Static_assert(sizeof(kira_selinux_avc_entry_t) < 256U,
               "kira_selinux_avc_entry_t must stay < 256 B");
_Static_assert(KIRA_HUGEPAGE_SIZE == ((size_t)2U * 1024U * 1024U),
               "HugePage arena unit must be 2 MiB");
#endif

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_SELINUX_H */
