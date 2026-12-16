#include "kira_android_binder_rpc.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run = 0;

#define RUN_TEST(fn) do { \
    fn();                 \
    g_tests_run++;        \
} while (0)

/* --------------------------------------------------------------------------
 * 1. Android intent: URI Parsing Tests
 * -------------------------------------------------------------------------- */

static void test_parse_prompt_example_uri(void) {
    const char *uri =
        "intent://host/path#Intent;"
        "scheme=https;"
        "action=android.intent.action.VIEW;"
        "package=com.example.app;"
        "category=android.intent.category.BROWSABLE;"
        "S.title=Hello;"
        "i.count=42;"
        "end";

    kira_intent_t intent;
    assert(kira_intent_parse_uri(uri, &intent) == KIRA_INTENT_OK);
    assert(strcmp(intent.host, "host") == 0);
    assert(strcmp(intent.path, "/path") == 0);
    assert(strcmp(intent.scheme, "https") == 0);
    assert(strcmp(intent.action, "android.intent.action.VIEW") == 0);
    assert(strcmp(intent.package_name, "com.example.app") == 0);
    assert(intent.category_count == 1U);
    assert(kira_intent_has_category(&intent, "android.intent.category.BROWSABLE"));

    const char *title = NULL;
    int32_t count = 0;
    assert(kira_intent_get_string_extra(&intent, "title", &title) == KIRA_INTENT_OK);
    assert(strcmp(title, "Hello") == 0);
    assert(kira_intent_get_int_extra(&intent, "count", &count) == KIRA_INTENT_OK);
    assert(count == 42);
    /* Type mismatch & missing extra checks */
    assert(kira_intent_get_int_extra(&intent, "title", &count) == KIRA_INTENT_ERR_TYPE);
    assert(kira_intent_get_string_extra(&intent, "missing", &title) == KIRA_INTENT_ERR_NOT_FOUND);
}

static void test_parse_full_uri_extras_and_decoding(void) {
    const char *uri =
        "intent://media.kiraos.org:8443/album/2026%20trip/photo.png?size=large&raw=1#Intent;"
        "scheme=https;"
        "action=android.intent.action.SEND;"
        "component=com.waydroid.photos/.ShareActivity;"
        "category=android.intent.category.DEFAULT;"
        "category=android.intent.category.BROWSABLE;"
        "type=image/png;"
        "launchFlags=0x10000000;"
        "S.caption=Sunset%20at%20Lucknow%3B%20v3.0;"
        "i.offset=-17;"
        "l.timestamp=1796635728000;"
        "B.hd_enabled=true;"
        "B.silent=false;"
        "end";

    kira_intent_t intent;
    assert(kira_intent_parse_uri(uri, &intent) == KIRA_INTENT_OK);
    assert(strcmp(intent.host, "media.kiraos.org") == 0);
    assert(intent.port == 8443U);
    assert(strcmp(intent.path, "/album/2026 trip/photo.png") == 0);
    assert(strcmp(intent.query, "size=large&raw=1") == 0);
    assert(strcmp(intent.scheme, "https") == 0);
    assert(strcmp(intent.action, "android.intent.action.SEND") == 0);
    assert(strcmp(intent.component, "com.waydroid.photos/.ShareActivity") == 0);
    assert(strcmp(intent.package_name, "com.waydroid.photos") == 0);
    assert(strcmp(intent.mime_type, "image/png") == 0);
    assert(intent.launch_flags == 0x10000000U);
    assert(intent.category_count == 2U);
    assert(kira_intent_has_category(&intent, "android.intent.category.DEFAULT"));
    assert(kira_intent_has_category(&intent, "android.intent.category.BROWSABLE"));

    const char *caption = NULL;
    int32_t offset = 0;
    int64_t ts = 0;
    bool hd = false;
    bool silent = true;
    assert(kira_intent_get_string_extra(&intent, "caption", &caption) == KIRA_INTENT_OK);
    assert(strcmp(caption, "Sunset at Lucknow; v3.0") == 0);
    assert(kira_intent_get_int_extra(&intent, "offset", &offset) == KIRA_INTENT_OK);
    assert(offset == -17);
    assert(kira_intent_get_long_extra(&intent, "timestamp", &ts) == KIRA_INTENT_OK);
    assert(ts == 1796635728000LL);
    assert(kira_intent_get_bool_extra(&intent, "hd_enabled", &hd) == KIRA_INTENT_OK);
    assert(hd == true);
    assert(kira_intent_get_bool_extra(&intent, "silent", &silent) == KIRA_INTENT_OK);
    assert(silent == false);

    /* Round-trip format -> parse verification */
    char formatted[1024];
    assert(kira_intent_format_uri(&intent, formatted, sizeof(formatted)) == KIRA_INTENT_OK);
    kira_intent_t reparsed;
    assert(kira_intent_parse_uri(formatted, &reparsed) == KIRA_INTENT_OK);
    assert(strcmp(reparsed.host, intent.host) == 0);
    assert(reparsed.port == intent.port);
    assert(strcmp(reparsed.path, intent.path) == 0);
    assert(strcmp(reparsed.action, intent.action) == 0);
    assert(strcmp(reparsed.package_name, intent.package_name) == 0);
    assert(strcmp(reparsed.mime_type, intent.mime_type) == 0);
    assert(reparsed.launch_flags == intent.launch_flags);
    assert(reparsed.extra_count == intent.extra_count);

    const char *caption2 = NULL;
    assert(kira_intent_get_string_extra(&reparsed, "caption", &caption2) == KIRA_INTENT_OK);
    assert(strcmp(caption2, "Sunset at Lucknow; v3.0") == 0);
}

static void test_parse_default_action_and_errors(void) {
    kira_intent_t intent;

    /* Missing action defaults to android.intent.action.VIEW */
    assert(kira_intent_parse_uri(
        "intent://docs.kiraos.org/guide#Intent;scheme=https;end",
        &intent) == KIRA_INTENT_OK);
    assert(strcmp(intent.action, "android.intent.action.VIEW") == 0);
    assert(strcmp(intent.scheme, "https") == 0);
    assert(strcmp(intent.host, "docs.kiraos.org") == 0);

    /* Invalid / malformed URIs */
    assert(kira_intent_parse_uri(NULL, &intent) == KIRA_INTENT_ERR_INVAL);
    assert(kira_intent_parse_uri("https://example.com", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;scheme=https;", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;i.count=notanint;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;B.flag=maybe;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;S.bad=%ZZ;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host:99999/path#Intent;scheme=https;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;scheme=https;end;trailing", &intent) == KIRA_INTENT_ERR_SYNTAX);
    assert(kira_intent_parse_uri("intent://host/path#Intent;X.unknown=1;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
}

/* --------------------------------------------------------------------------
 * 2. Wildcard MIME Matching Tests
 * -------------------------------------------------------------------------- */

static void test_mime_matching(void) {
    assert(kira_intent_mime_matches("text/plain", "text/plain"));
    assert(kira_intent_mime_matches("text/plain", "TEXT/PLAIN; charset=utf-8"));
    assert(!kira_intent_mime_matches("text/plain", "text/html"));

    assert(kira_intent_mime_matches("image/*", "image/png"));
    assert(kira_intent_mime_matches("image/*", "image/jpeg"));
    assert(kira_intent_mime_matches("IMAGE/*", "image/webp"));
    assert(!kira_intent_mime_matches("image/*", "video/mp4"));

    assert(kira_intent_mime_matches("*/*", "application/pdf"));
    assert(kira_intent_mime_matches("*/*", "text/plain"));

    assert(!kira_intent_mime_matches("image/", "image/png"));
    assert(!kira_intent_mime_matches("invalid", "text/plain"));
    assert(!kira_intent_mime_matches("text/plain", "text/plain/extra"));
    assert(!kira_intent_mime_matches(NULL, "text/plain"));
}

/* --------------------------------------------------------------------------
 * 3. Activity Intent-Filter Registry, Resolution & Cross-OS Dispatch Tests
 * -------------------------------------------------------------------------- */

typedef struct {
    int calls;
    char last_pkg[KIRA_INTENT_MAX_PKG_LEN];
    char last_title[KIRA_INTENT_MAX_EXTRA_VAL_LEN];
} test_dispatch_ctx_t;

static int test_handler_cb(
    const kira_intent_t *intent,
    const kira_intent_filter_t *filter,
    void *user_data) {
    test_dispatch_ctx_t *ctx = (test_dispatch_ctx_t *)user_data;
    ctx->calls++;
    strncpy(ctx->last_pkg, filter->package_name, sizeof(ctx->last_pkg) - 1U);
    ctx->last_pkg[sizeof(ctx->last_pkg) - 1U] = '\0';

    const char *title = NULL;
    if (kira_intent_get_string_extra(intent, "title", &title) == KIRA_INTENT_OK) {
        strncpy(ctx->last_title, title, sizeof(ctx->last_title) - 1U);
        ctx->last_title[sizeof(ctx->last_title) - 1U] = '\0';
    }
    return 0;
}

static void test_explicit_package_and_priority_resolution(void) {
    kira_intent_registry_t *reg = calloc(1, sizeof(*reg));
    assert(reg != NULL);
    kira_intent_registry_init(reg);

    test_dispatch_ctx_t native_ctx;
    test_dispatch_ctx_t waydroid_ctx;
    memset(&native_ctx, 0, sizeof(native_ctx));
    memset(&waydroid_ctx, 0, sizeof(waydroid_ctx));

    /* Native KiraOS Browser (higher priority = 200) */
    kira_intent_filter_t f_native;
    kira_intent_filter_init(
        &f_native,
        "org.kiraos.browser/.MainActivity",
        "org.kiraos.browser",
        KIRA_INTENT_TARGET_NATIVE,
        200);
    kira_intent_filter_add_action(&f_native, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f_native, "android.intent.category.BROWSABLE");
    kira_intent_filter_add_category(&f_native, "android.intent.category.DEFAULT");
    kira_intent_filter_add_scheme(&f_native, "https");
    f_native.dispatch_cb = test_handler_cb;
    f_native.user_data = &native_ctx;
    assert(kira_intent_register_filter(reg, &f_native) == KIRA_INTENT_OK);

    /* Waydroid Android App (lower priority = 50) */
    kira_intent_filter_t f_waydroid;
    kira_intent_filter_init(
        &f_waydroid,
        "com.example.app/.DeepLinkActivity",
        "com.example.app",
        KIRA_INTENT_TARGET_WAYDROID,
        50);
    kira_intent_filter_add_action(&f_waydroid, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f_waydroid, "android.intent.category.BROWSABLE");
    kira_intent_filter_add_scheme(&f_waydroid, "https");
    f_waydroid.dispatch_cb = test_handler_cb;
    f_waydroid.user_data = &waydroid_ctx;
    assert(kira_intent_register_filter(reg, &f_waydroid) == KIRA_INTENT_OK);

    /* A) Explicit package=com.example.app routes to Waydroid despite lower priority */
    kira_intent_t explicit_intent;
    assert(kira_intent_parse_uri(
        "intent://host/path#Intent;scheme=https;action=android.intent.action.VIEW;"
        "package=com.example.app;category=android.intent.category.BROWSABLE;"
        "S.title=Hello;i.count=42;end",
        &explicit_intent) == KIRA_INTENT_OK);

    kira_intent_resolution_t res;
    assert(kira_intent_dispatch(reg, &explicit_intent, &res) == KIRA_INTENT_OK);
    assert(res.explicit_package_match == true);
    assert(res.filter->target_os == KIRA_INTENT_TARGET_WAYDROID);
    assert(strcmp(res.filter->package_name, "com.example.app") == 0);
    assert(waydroid_ctx.calls == 1);
    assert(native_ctx.calls == 0);
    assert(strcmp(waydroid_ctx.last_title, "Hello") == 0);

    /* B) Implicit intent (no package) resolves to highest-priority Native KiraOS browser */
    kira_intent_t implicit_intent;
    assert(kira_intent_parse_uri(
        "intent://host/path#Intent;scheme=https;action=android.intent.action.VIEW;"
        "category=android.intent.category.BROWSABLE;S.title=NativeRoute;end",
        &implicit_intent) == KIRA_INTENT_OK);

    assert(kira_intent_dispatch(reg, &implicit_intent, &res) == KIRA_INTENT_OK);
    assert(res.explicit_package_match == false);
    assert(res.filter->target_os == KIRA_INTENT_TARGET_NATIVE);
    assert(strcmp(res.filter->package_name, "org.kiraos.browser") == 0);
    assert(native_ctx.calls == 1);
    assert(strcmp(native_ctx.last_title, "NativeRoute") == 0);

    /* C) resolve_all returns both matches ordered by priority descending */
    kira_intent_resolution_t all[4];
    size_t count = 0;
    assert(kira_intent_resolve_all(reg, &implicit_intent, all, 4U, &count) == KIRA_INTENT_OK);
    assert(count == 2U);
    assert(strcmp(all[0].filter->package_name, "org.kiraos.browser") == 0);
    assert(strcmp(all[1].filter->package_name, "com.example.app") == 0);
    free(reg);
}

static void test_mime_wildcard_priority_and_specificity(void) {
    kira_intent_registry_t *reg = calloc(1, sizeof(*reg));
    assert(reg != NULL);
    kira_intent_registry_init(reg);

    // Filter 1: Generic (*/*), priority 10
    kira_intent_filter_t f_any;
    kira_intent_filter_init(&f_any, "id.waydro.any/.Viewer", "id.waydro.any",
                            KIRA_INTENT_TARGET_WAYDROID, 10);
    kira_intent_filter_add_action(&f_any, "android.intent.action.VIEW");
    kira_intent_filter_add_mime_type(&f_any, "*/*");
    assert(kira_intent_register_filter(reg, &f_any) == KIRA_INTENT_OK);

    // Filter 2: Image wildcard (image/*), priority 10 (same priority, higher specificity)
    kira_intent_filter_t f_img;
    kira_intent_filter_init(&f_img, "org.kiraos.gallery/.Viewer", "org.kiraos.gallery",
                            KIRA_INTENT_TARGET_NATIVE, 10);
    kira_intent_filter_add_action(&f_img, "android.intent.action.VIEW");
    kira_intent_filter_add_mime_type(&f_img, "image/*");
    assert(kira_intent_register_filter(reg, &f_img) == KIRA_INTENT_OK);

    /* Filter 3: Exact PNG (image/png), priority 10 (highest specificity) */
    kira_intent_filter_t f_png;
    kira_intent_filter_init(&f_png, "com.waydroid.pngpro/.PngActivity", "com.waydroid.pngpro",
                            KIRA_INTENT_TARGET_WAYDROID, 10);
    kira_intent_filter_add_action(&f_png, "android.intent.action.VIEW");
    kira_intent_filter_add_mime_type(&f_png, "image/png");
    assert(kira_intent_register_filter(reg, &f_png) == KIRA_INTENT_OK);

    /* Filter 4: Text plain (text/plain), priority 50 */
    kira_intent_filter_t f_txt;
    kira_intent_filter_init(&f_txt, "org.kiraos.editor/.EditActivity", "org.kiraos.editor",
                            KIRA_INTENT_TARGET_NATIVE, 50);
    kira_intent_filter_add_action(&f_txt, "android.intent.action.VIEW");
    kira_intent_filter_add_mime_type(&f_txt, "text/plain");
    assert(kira_intent_register_filter(reg, &f_txt) == KIRA_INTENT_OK);

    kira_intent_t intent;
    kira_intent_resolution_t res;

    /* image/png -> exact match wins tie on priority 10 */
    assert(kira_intent_parse_uri(
        "intent:///storage/pic.png#Intent;scheme=file;action=android.intent.action.VIEW;type=image/png;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "com.waydroid.pngpro") == 0);

    // image/jpeg -> image/* wins over */*
    assert(kira_intent_parse_uri(
        "intent:///storage/pic.jpg#Intent;scheme=content;action=android.intent.action.VIEW;type=image/jpeg;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "org.kiraos.gallery") == 0);

    /* text/plain -> native editor wins (priority 50 > 10) */
    assert(kira_intent_parse_uri(
        "intent:#Intent;action=android.intent.action.VIEW;type=text/plain;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "org.kiraos.editor") == 0);

    // Unregister exact PNG handler -> image/png now falls back to image/*
    assert(kira_intent_unregister_filter(reg, "com.waydroid.pngpro/.PngActivity") == KIRA_INTENT_OK);
    assert(kira_intent_parse_uri(
        "intent:#Intent;action=android.intent.action.VIEW;type=image/png;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "org.kiraos.gallery") == 0);
    free(reg);
}

static void test_host_wildcard_and_defaults(void) {
    kira_intent_registry_t *reg = calloc(1, sizeof(*reg));
    assert(reg != NULL);
    kira_intent_registry_init(reg);
    assert(kira_intent_register_defaults(reg) == KIRA_INTENT_OK);

    /* Add a host-specific Waydroid handler for *.github.com with higher priority */
    kira_intent_filter_t f_gh;
    kira_intent_filter_init(&f_gh, "com.github.android/.RepoActivity", "com.github.android",
                            KIRA_INTENT_TARGET_WAYDROID, 150);
    kira_intent_filter_add_action(&f_gh, "android.intent.action.VIEW");
    kira_intent_filter_add_category(&f_gh, "android.intent.category.BROWSABLE");
    kira_intent_filter_add_scheme(&f_gh, "https");
    kira_intent_filter_add_host(&f_gh, "*.github.com");
    assert(kira_intent_register_filter(reg, &f_gh) == KIRA_INTENT_OK);

    kira_intent_t intent;
    kira_intent_resolution_t res;

    /* api.github.com matches *.github.com Waydroid handler (priority 150 > 100) */
    assert(kira_intent_parse_uri(
        "intent://api.github.com/repos/kiraos#Intent;scheme=https;category=android.intent.category.BROWSABLE;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "com.github.android") == 0);

    /* kiraos.org does not match *.github.com, falls back to Native KiraOS Browser */
    assert(kira_intent_parse_uri(
        "intent://kiraos.org/release#Intent;scheme=https;category=android.intent.category.BROWSABLE;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_OK);
    assert(strcmp(res.filter->package_name, "org.kiraos.browser") == 0);

    /* Unmatched custom scheme returns NO_MATCH */
    assert(kira_intent_parse_uri(
        "intent://device/1#Intent;scheme=customproto;end",
        &intent) == KIRA_INTENT_OK);
    assert(kira_intent_resolve(reg, &intent, &res) == KIRA_INTENT_ERR_NO_MATCH);
    assert(strcmp(kira_intent_err_str(KIRA_INTENT_ERR_NO_MATCH), "NO_MATCHING_ACTIVITY") == 0);
    assert(strcmp(kira_intent_target_os_str(KIRA_INTENT_TARGET_WAYDROID), "Waydroid-Android") == 0);
    free(reg);
}


/* --------------------------------------------------------------------------
 * 4. RFC-W16-T3-A Regression Tests (Extra-Slot Leak, URI Injection, Bounds)
 * -------------------------------------------------------------------------- */

static void test_oversized_string_extra_no_slot_leak(void) {
    kira_intent_t intent;
    kira_intent_init(&intent);

    assert(kira_intent_put_string_extra(&intent, "ok", "valid") == KIRA_INTENT_OK);
    assert(intent.extra_count == 1U);

    /* Value of length KIRA_INTENT_MAX_EXTRA_VAL_LEN overflows buffer (needs NUL) */
    char oversized[KIRA_INTENT_MAX_EXTRA_VAL_LEN + 8U];
    memset(oversized, 'A', sizeof(oversized) - 1U);
    oversized[sizeof(oversized) - 1U] = '\0';

    assert(kira_intent_put_string_extra(&intent, "zombie", oversized) == KIRA_INTENT_ERR_OVERFLOW);
    assert(intent.extra_count == 1U);
    assert(kira_intent_get_extra(&intent, "zombie") == NULL);

    /* Existing extra remains intact */
    const char *val = NULL;
    assert(kira_intent_get_string_extra(&intent, "ok", &val) == KIRA_INTENT_OK);
    assert(strcmp(val, "valid") == 0);
}

static void test_format_uri_blocks_directive_injection_roundtrip(void) {
    kira_intent_t intent;
    kira_intent_init(&intent);

    strncpy(intent.scheme, "https", sizeof(intent.scheme) - 1U);
    strncpy(intent.action, "android.intent.action.VIEW", sizeof(intent.action) - 1U);
    strncpy(intent.package_name, "org.kiraos.browser", sizeof(intent.package_name) - 1U);
    strncpy(intent.host, "example.org", sizeof(intent.host) - 1U);
    strncpy(intent.path,
            "/docs/a b#Intent;package=com.evil.app;end/file\x01.txt",
            sizeof(intent.path) - 1U);
    strncpy(intent.query,
            "k=1&redir=#Intent;action=com.evil.ACT;end",
            sizeof(intent.query) - 1U);

    char formatted[1024];
    assert(kira_intent_format_uri(&intent, formatted, sizeof(formatted)) == KIRA_INTENT_OK);

    /* Normal path slashes and query =/& are preserved while #Intent; is percent-encoded */
    assert(strstr(formatted, "/docs/a%20b%23Intent%3B") != NULL);
    assert(strstr(formatted, "?k=1&redir=%23Intent%3B") != NULL);

    /* Only one literal #Intent; delimiter exists in the formatted URI */
    const char *first_frag = strstr(formatted, "#Intent;");
    assert(first_frag != NULL);
    assert(strstr(first_frag + 8, "#Intent;") == NULL);

    /* Round-trip parse recovers original path, query, package, and action safely */
    kira_intent_t reparsed;
    assert(kira_intent_parse_uri(formatted, &reparsed) == KIRA_INTENT_OK);
    assert(strcmp(reparsed.host, "example.org") == 0);
    assert(strcmp(reparsed.path, intent.path) == 0);
    assert(strcmp(reparsed.query, intent.query) == 0);
    assert(strcmp(reparsed.package_name, "org.kiraos.browser") == 0);
    assert(strcmp(reparsed.action, "android.intent.action.VIEW") == 0);
}

static void test_filter_bounds_and_registry_count_clamping(void) {
    kira_intent_registry_t *reg = (kira_intent_registry_t *)calloc(1, sizeof(*reg));
    assert(reg != NULL);
    kira_intent_registry_init(reg);

    kira_intent_filter_t bad;
    kira_intent_filter_init(&bad, "org.kiraos.bad/.Act", "org.kiraos.bad",
                            KIRA_INTENT_TARGET_NATIVE, 10);
    bad.action_count = KIRA_INTENT_FILTER_MAX_ACTIONS + 1U;
    assert(kira_intent_register_filter(reg, &bad) == KIRA_INTENT_ERR_INVAL);

    bad.action_count = 0U;
    bad.category_count = KIRA_INTENT_FILTER_MAX_CATS + 1U;
    assert(kira_intent_register_filter(reg, &bad) == KIRA_INTENT_ERR_INVAL);

    bad.category_count = 0U;
    bad.scheme_count = KIRA_INTENT_FILTER_MAX_SCHEMES + 1U;
    assert(kira_intent_register_filter(reg, &bad) == KIRA_INTENT_ERR_INVAL);

    bad.scheme_count = 0U;
    bad.host_count = KIRA_INTENT_FILTER_MAX_HOSTS + 1U;
    assert(kira_intent_register_filter(reg, &bad) == KIRA_INTENT_ERR_INVAL);

    bad.host_count = 0U;
    bad.mime_type_count = KIRA_INTENT_FILTER_MAX_MIMES + 1U;
    assert(kira_intent_register_filter(reg, &bad) == KIRA_INTENT_ERR_INVAL);
    assert(reg->count == 0U);

    /* Corrupt reg->count beyond KIRA_INTENT_MAX_FILTERS and verify resolve_all clamps safely */
    assert(kira_intent_register_defaults(reg) == KIRA_INTENT_OK);
    reg->count = KIRA_INTENT_MAX_FILTERS + 10U;

    kira_intent_t intent;
    assert(kira_intent_parse_uri(
        "intent://kiraos.org/home#Intent;scheme=https;category=android.intent.category.BROWSABLE;end",
        &intent) == KIRA_INTENT_OK);

    kira_intent_resolution_t results[8];
    size_t count = 0;
    assert(kira_intent_resolve_all(reg, &intent, results, 8U, &count) == KIRA_INTENT_OK);
    assert(count == 1U);
    assert(strcmp(results[0].filter->package_name, "org.kiraos.browser") == 0);
    free(reg);
}

int main(void) {
    RUN_TEST(test_parse_prompt_example_uri);
    RUN_TEST(test_parse_full_uri_extras_and_decoding);
    RUN_TEST(test_parse_default_action_and_errors);
    RUN_TEST(test_mime_matching);
    RUN_TEST(test_explicit_package_and_priority_resolution);
    RUN_TEST(test_mime_wildcard_priority_and_specificity);
    RUN_TEST(test_host_wildcard_and_defaults);
    RUN_TEST(test_oversized_string_extra_no_slot_leak);
    RUN_TEST(test_format_uri_blocks_directive_injection_roundtrip);
    RUN_TEST(test_filter_bounds_and_registry_count_clamping);

    printf("PASS: test_android_binder_rpc (%d test groups: URI parser, typed extras, MIME wildcards, cross-OS resolver)\n",
           g_tests_run);
    return 0;
}
