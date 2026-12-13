#ifndef KIRA_ANDROID_SELINUX_H
#define KIRA_ANDROID_SELINUX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.9.0 Android/Linux SELinux Security Context Parser,
 * Bell-LaPadula MLS Dominance Checker & Waydroid file_contexts Matcher
 *
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 *
 * Implements:
 *   - Strict SELinux security context parsing & canonical formatting
 *     (user:role:type:mls with sensitivity s0..s15, category bitsets c0..c1023,
 *      comma lists, cA.cB category ranges, and low-high MLS clearance ranges)
 *   - Bell-LaPadula MLS dominance, equality, incomparability & range checks
 *   - Ordered Android/Waydroid file_contexts parser & specificity-ranked
 *     matcher (exact, prefix (/.*)?, and wildcard/glob patterns + file types)
 *   - Built-in Waydroid AOSP default file_contexts ruleset (/system, /vendor,
 *     /data/app, /data/data, /dev/binder, etc.)
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_SELINUX_MAX_IDENT    64U
#define KIRA_SELINUX_MAX_SENS     15U     /* s0..s15 */
#define KIRA_SELINUX_MAX_CAT      1023U   /* c0..c1023 */
#define KIRA_SELINUX_CAT_WORDS    16U     /* 16 * 64 = 1024 category bits */
#define KIRA_SELINUX_MAX_PATTERN  256U
#define KIRA_SELINUX_MAX_RULES    256U
#define KIRA_SELINUX_MAX_CTX_STR  512U
#define KIRA_SELINUX_MAX_MATCH_DEPTH 64U
#define KIRA_SELINUX_MAX_MATCH_STEPS 4096U

typedef enum {
    KIRA_SELINUX_OK           =  0,
    KIRA_SELINUX_ERR_INVAL    = -1,
    KIRA_SELINUX_ERR_SYNTAX   = -2,
    KIRA_SELINUX_ERR_RANGE    = -3,
    KIRA_SELINUX_ERR_OVERFLOW = -4,
    KIRA_SELINUX_ERR_NO_MATCH = -5,
    KIRA_SELINUX_ERR_FULL     = -6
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

/* Ordered file_contexts rule database */
typedef struct {
    kira_selinux_fc_rule_t rules[KIRA_SELINUX_MAX_RULES];
    size_t                 count;
} kira_selinux_fc_db_t;

/* ---- Category bitset helpers ---- */

void   kira_selinux_mls_init(kira_selinux_mls_level_t *lvl, uint8_t sens);
int    kira_selinux_cat_set(kira_selinux_mls_level_t *lvl, uint16_t cat);
int    kira_selinux_cat_set_range(kira_selinux_mls_level_t *lvl, uint16_t start, uint16_t end);
int    kira_selinux_cat_clear(kira_selinux_mls_level_t *lvl, uint16_t cat);
bool   kira_selinux_cat_has(const kira_selinux_mls_level_t *lvl, uint16_t cat);
size_t kira_selinux_cat_count(const kira_selinux_mls_level_t *lvl);

/* ---- Context parsing & canonical formatting ---- */

int kira_selinux_parse_mls_level(const char *str, kira_selinux_mls_level_t *out);
int kira_selinux_parse_ctx(const char *str, kira_selinux_ctx_t *out);
int kira_selinux_format_mls_level(const kira_selinux_mls_level_t *lvl,
                                  char *buf, size_t buf_size);
int kira_selinux_format_ctx(const kira_selinux_ctx_t *ctx,
                            char *buf, size_t buf_size);

/* ---- Bell-LaPadula MLS dominance & comparison ---- */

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

/* ---- Waydroid/Android file_contexts database & matcher ---- */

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

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_SELINUX_H */
