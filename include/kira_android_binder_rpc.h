#ifndef KIRA_ANDROID_BINDER_RPC_H
#define KIRA_ANDROID_BINDER_RPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v3.0.0 Waydroid Android Intent URI Parser & Cross-OS Activity Filter Dispatcher
 *
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 * All public symbols are prefixed with kira_intent_ / KIRA_INTENT_ to avoid
 * collisions with kira_binder, kira_waydroid, or kira_apk.
 *
 * Implements:
 *   - Android `intent:` URI parser & canonical serializer (kira_intent_parse_uri,
 *     kira_intent_format_uri) extracting action, scheme, host, port, path, query,
 *     package, component, categories, MIME type, launchFlags, and percent-decoded
 *     typed extras (S.=string, i.=int32, l.=int64, B.=bool).
 *   - Cross-OS Activity Intent-Filter Registry, Resolver & Dispatcher
 *     (kira_intent_register_filter, kira_intent_resolve, kira_intent_resolve_all,
 *     kira_intent_dispatch) matching native KiraOS and Waydroid Android handlers
 *     by explicit package, action, categories, scheme, host, and wildcard MIME
 *     type (exact, subtype wildcard image/any, full wildcard any/any), returning
 *     the highest-priority match with deterministic specificity tie-breaking.
 */

#ifdef __cplusplus
extern "C" {
#endif

#define KIRA_INTENT_MAX_ACTION_LEN     128U
#define KIRA_INTENT_MAX_SCHEME_LEN      32U
#define KIRA_INTENT_MAX_HOST_LEN       128U
#define KIRA_INTENT_MAX_PATH_LEN       256U
#define KIRA_INTENT_MAX_QUERY_LEN      256U
#define KIRA_INTENT_MAX_PKG_LEN        128U
#define KIRA_INTENT_MAX_COMP_LEN       192U
#define KIRA_INTENT_MAX_CAT_LEN        128U
#define KIRA_INTENT_MAX_MIME_LEN        96U
#define KIRA_INTENT_MAX_HANDLER_LEN    192U

#define KIRA_INTENT_MAX_EXTRA_KEY_LEN   64U
#define KIRA_INTENT_MAX_EXTRA_VAL_LEN  256U
#define KIRA_INTENT_MAX_EXTRAS          24U
#define KIRA_INTENT_MAX_CATEGORIES       8U

#define KIRA_INTENT_FILTER_MAX_ACTIONS   8U
#define KIRA_INTENT_FILTER_MAX_CATS      8U
#define KIRA_INTENT_FILTER_MAX_SCHEMES   8U
#define KIRA_INTENT_FILTER_MAX_HOSTS     8U
#define KIRA_INTENT_FILTER_MAX_MIMES     8U
#define KIRA_INTENT_MAX_FILTERS         64U

typedef enum {
    KIRA_INTENT_OK             =  0,
    KIRA_INTENT_ERR_INVAL      = -1,
    KIRA_INTENT_ERR_SYNTAX     = -2,
    KIRA_INTENT_ERR_OVERFLOW   = -3,
    KIRA_INTENT_ERR_NO_MATCH   = -4,
    KIRA_INTENT_ERR_FULL       = -5,
    KIRA_INTENT_ERR_NOT_FOUND  = -6,
    KIRA_INTENT_ERR_TYPE       = -7
} kira_intent_err_t;

typedef enum {
    KIRA_INTENT_EXTRA_NONE   = 0,
    KIRA_INTENT_EXTRA_STRING = 1, /* S.key=val */
    KIRA_INTENT_EXTRA_INT    = 2, /* i.key=val */
    KIRA_INTENT_EXTRA_BOOL   = 3, /* B.key=true|false */
    KIRA_INTENT_EXTRA_LONG   = 4  /* l.key=val */
} kira_intent_extra_type_t;

typedef enum {
    KIRA_INTENT_TARGET_NATIVE   = 0, /* Native KiraOS application/service */
    KIRA_INTENT_TARGET_WAYDROID = 1  /* Waydroid Android container activity */
} kira_intent_target_os_t;

typedef struct {
    char                     key[KIRA_INTENT_MAX_EXTRA_KEY_LEN];
    kira_intent_extra_type_t type;
    char                     str_val[KIRA_INTENT_MAX_EXTRA_VAL_LEN];
    int32_t                  int_val;
    int64_t                  long_val;
    bool                     bool_val;
} kira_intent_extra_t;

typedef struct {
    char     action[KIRA_INTENT_MAX_ACTION_LEN];
    char     scheme[KIRA_INTENT_MAX_SCHEME_LEN];
    char     host[KIRA_INTENT_MAX_HOST_LEN];
    uint16_t port;
    char     path[KIRA_INTENT_MAX_PATH_LEN];
    char     query[KIRA_INTENT_MAX_QUERY_LEN];
    char     package_name[KIRA_INTENT_MAX_PKG_LEN];
    char     component[KIRA_INTENT_MAX_COMP_LEN];
    char     categories[KIRA_INTENT_MAX_CATEGORIES][KIRA_INTENT_MAX_CAT_LEN];
    size_t   category_count;
    char     mime_type[KIRA_INTENT_MAX_MIME_LEN];
    uint32_t launch_flags;
    kira_intent_extra_t extras[KIRA_INTENT_MAX_EXTRAS];
    size_t   extra_count;
} kira_intent_t;

/* Forward declaration for optional cross-OS dispatch callback */
struct kira_intent_filter;

typedef int (*kira_intent_dispatch_fn)(
    const kira_intent_t *intent,
    const struct kira_intent_filter *filter,
    void *user_data);

typedef struct kira_intent_filter {
    char                    handler_name[KIRA_INTENT_MAX_HANDLER_LEN];
    char                    package_name[KIRA_INTENT_MAX_PKG_LEN];
    kira_intent_target_os_t target_os;
    int32_t                 priority;
    bool                    enabled;

    char   actions[KIRA_INTENT_FILTER_MAX_ACTIONS][KIRA_INTENT_MAX_ACTION_LEN];
    size_t action_count;

    char   categories[KIRA_INTENT_FILTER_MAX_CATS][KIRA_INTENT_MAX_CAT_LEN];
    size_t category_count;

    char   schemes[KIRA_INTENT_FILTER_MAX_SCHEMES][KIRA_INTENT_MAX_SCHEME_LEN];
    size_t scheme_count;

    char   hosts[KIRA_INTENT_FILTER_MAX_HOSTS][KIRA_INTENT_MAX_HOST_LEN];
    size_t host_count;

    char   mime_types[KIRA_INTENT_FILTER_MAX_MIMES][KIRA_INTENT_MAX_MIME_LEN];
    size_t mime_type_count;

    kira_intent_dispatch_fn dispatch_cb;
    void                   *user_data;
} kira_intent_filter_t;

typedef struct {
    kira_intent_filter_t filters[KIRA_INTENT_MAX_FILTERS];
    size_t               count;
} kira_intent_registry_t;

typedef struct {
    const kira_intent_filter_t *filter;
    size_t                      filter_index;
    int32_t                     priority;
    uint32_t                    specificity;
    bool                        explicit_package_match;
} kira_intent_resolution_t;

/* --------------------------------------------------------------------------
 * Intent Lifecycle, Parsing, Formatting & Extra Accessors
 * -------------------------------------------------------------------------- */

void kira_intent_init(kira_intent_t *intent);

/*
 * Parses an Android `intent:` URI of the form:
 *   intent://host[:port]/path[?query]#Intent;scheme=...;action=...;package=...;
 *          component=...;category=...;type=...;launchFlags=...;S.k=v;i.k=n;
 *          l.k=n;B.k=true;end
 * Percent-encoded sequences (%XX) in URI components and string extras are decoded.
 * If `action=` is omitted, defaults to "android.intent.action.VIEW".
 */
kira_intent_err_t kira_intent_parse_uri(const char *uri, kira_intent_t *out_intent);

/*
 * Formats a kira_intent_t back into a canonical Android `intent:` URI.
 */
kira_intent_err_t kira_intent_format_uri(
    const kira_intent_t *intent,
    char *out_buf,
    size_t buf_size);

kira_intent_err_t kira_intent_add_category(kira_intent_t *intent, const char *category);
bool kira_intent_has_category(const kira_intent_t *intent, const char *category);

kira_intent_err_t kira_intent_put_string_extra(
    kira_intent_t *intent,
    const char *key,
    const char *value);
kira_intent_err_t kira_intent_put_int_extra(
    kira_intent_t *intent,
    const char *key,
    int32_t value);
kira_intent_err_t kira_intent_put_long_extra(
    kira_intent_t *intent,
    const char *key,
    int64_t value);
kira_intent_err_t kira_intent_put_bool_extra(
    kira_intent_t *intent,
    const char *key,
    bool value);

const kira_intent_extra_t *kira_intent_get_extra(
    const kira_intent_t *intent,
    const char *key);
kira_intent_err_t kira_intent_get_string_extra(
    const kira_intent_t *intent,
    const char *key,
    const char **out_val);
kira_intent_err_t kira_intent_get_int_extra(
    const kira_intent_t *intent,
    const char *key,
    int32_t *out_val);
kira_intent_err_t kira_intent_get_long_extra(
    const kira_intent_t *intent,
    const char *key,
    int64_t *out_val);
kira_intent_err_t kira_intent_get_bool_extra(
    const kira_intent_t *intent,
    const char *key,
    bool *out_val);

/* --------------------------------------------------------------------------
 * Activity Intent-Filter Registry, Matcher & Cross-OS Dispatcher
 * -------------------------------------------------------------------------- */

void kira_intent_registry_init(kira_intent_registry_t *reg);
void kira_intent_filter_init(
    kira_intent_filter_t *filter,
    const char *handler_name,
    const char *package_name,
    kira_intent_target_os_t target_os,
    int32_t priority);

kira_intent_err_t kira_intent_filter_add_action(kira_intent_filter_t *filter, const char *action);
kira_intent_err_t kira_intent_filter_add_category(kira_intent_filter_t *filter, const char *category);
kira_intent_err_t kira_intent_filter_add_scheme(kira_intent_filter_t *filter, const char *scheme);
kira_intent_err_t kira_intent_filter_add_host(kira_intent_filter_t *filter, const char *host);
kira_intent_err_t kira_intent_filter_add_mime_type(kira_intent_filter_t *filter, const char *mime_type);

kira_intent_err_t kira_intent_register_filter(
    kira_intent_registry_t *reg,
    const kira_intent_filter_t *filter);

kira_intent_err_t kira_intent_unregister_filter(
    kira_intent_registry_t *reg,
    const char *handler_name);

/*
 * Matches a filter MIME pattern (exact e.g. "text/plain", subtype wildcard
 * e.g. image/any, or full wildcard any/any) against an incoming MIME type
 * (case-insensitive, stripping optional ";charset=..." parameters).
 */
bool kira_intent_mime_matches(const char *filter_mime, const char *intent_mime);

/*
 * Resolves the highest-priority matching handler for `intent` across registered
 * native KiraOS and Waydroid Android activity filters.
 */
kira_intent_err_t kira_intent_resolve(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_res);

/*
 * Resolves all matching handlers sorted by priority descending, then
 * specificity descending, then registration order.
 */
kira_intent_err_t kira_intent_resolve_all(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_list,
    size_t max_results,
    size_t *out_count);

/*
 * Resolves the highest-priority handler and invokes its dispatch_cb if non-NULL.
 * Returns KIRA_INTENT_OK (or the callback's return code if non-zero) on match,
 * or KIRA_INTENT_ERR_NO_MATCH if no handler matches.
 */
int kira_intent_dispatch(
    const kira_intent_registry_t *reg,
    const kira_intent_t *intent,
    kira_intent_resolution_t *out_res);

/*
 * Registers a baseline set of KiraOS native and Waydroid Android handlers.
 */
kira_intent_err_t kira_intent_register_defaults(kira_intent_registry_t *reg);

const char *kira_intent_err_str(kira_intent_err_t err);
const char *kira_intent_target_os_str(kira_intent_target_os_t target_os);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_ANDROID_BINDER_RPC_H */
