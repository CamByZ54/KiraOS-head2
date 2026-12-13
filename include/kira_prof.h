#ifndef KIRA_PROF_H
#define KIRA_PROF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Profiler capacity limits */
#define KIRA_PROF_MAX_SPANS     64U
#define KIRA_PROF_MAX_NAME_LEN  48U
#define KIRA_PROF_RING_CAPACITY 256U

/* Return status codes */
#define KIRA_PROF_OK            0
#define KIRA_PROF_ERR_INVALID  (-1)
#define KIRA_PROF_ERR_FULL     (-2)
#define KIRA_PROF_ERR_NOTFOUND (-3)
#define KIRA_PROF_ERR_NOMEM    (-4)

typedef struct {
    char     name[KIRA_PROF_MAX_NAME_LEN];
    bool     in_use;
    uint64_t total_count;
    uint64_t total_us;
    uint64_t min_us;
    uint64_t max_us;
    uint64_t samples[KIRA_PROF_RING_CAPACITY];
    size_t   ring_head;
    size_t   ring_count;
} kira_prof_span_t;

typedef struct {
    bool             initialized;
    size_t           span_count;
    kira_prof_span_t spans[KIRA_PROF_MAX_SPANS];
} kira_prof_t;

typedef struct {
    char     name[KIRA_PROF_MAX_NAME_LEN];
    uint64_t count;
    size_t   window_count;
    uint64_t total_us;
    uint64_t min_us;
    uint64_t max_us;
    double   avg_us;
    uint64_t p50_us;
    uint64_t p95_us;
    uint64_t p99_us;
} kira_prof_stats_t;

typedef struct {
    kira_prof_t *prof;
    const char  *name;
    uint64_t     start_us;
    bool         active;
    bool         pending;
} kira_prof_scope_t;

/* Lifecycle */
int      kira_prof_init(kira_prof_t *prof);
void     kira_prof_reset(kira_prof_t *prof);
int      kira_prof_reset_span(kira_prof_t *prof, const char *name);

/* Monotonic clock & sample recording */
uint64_t kira_prof_now_us(void);
int      kira_prof_record_us(kira_prof_t *prof, const char *name, uint64_t duration_us);

/* Scoped timing helpers */
kira_prof_scope_t kira_prof_begin(kira_prof_t *prof, const char *name);
int               kira_prof_end(kira_prof_scope_t *scope);

/*
 * Pure C11 scoped measurement block.
 * The block executes exactly once even if prof is NULL (profiling disabled).
 */
#define KIRA_PROF_SCOPE(prof_ptr, span_name)                                          \
    for (kira_prof_scope_t _kira_prof_sc = kira_prof_begin((prof_ptr), (span_name));  \
         _kira_prof_sc.pending;                                                       \
         (void)kira_prof_end(&_kira_prof_sc))

/* Statistics & reporting */
size_t kira_prof_span_count(const kira_prof_t *prof);
int    kira_prof_get_stats(const kira_prof_t *prof,
                           const char *name,
                           kira_prof_stats_t *out_stats);
int    kira_prof_get_stats_at(const kira_prof_t *prof,
                              size_t index,
                              kira_prof_stats_t *out_stats);
int    kira_prof_format_report(const kira_prof_t *prof,
                               char *buf,
                               size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROF_H */
