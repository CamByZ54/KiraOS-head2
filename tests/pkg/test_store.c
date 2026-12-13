#include "kira_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                     \
    do {                                                                     \
        if (cond) {                                                          \
            g_passed++;                                                      \
        } else {                                                             \
            g_failed++;                                                      \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);  \
        }                                                                    \
    } while (0)

static const char *VALID_SHA_UPPER =
    "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
static const char *VALID_SHA_LOWER =
    "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
static const char *VALID_SHA_ALT =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

static void test_seed_and_runtimes(void) {
    kira_store_catalog_t cat;
    kira_store_init(&cat);
    CHECK(cat.count == 0U, "fresh catalog is empty");

    int rc = kira_store_seed_defaults(&cat);
    CHECK(rc == KIRA_STORE_OK, "seed_defaults succeeds");
    CHECK(cat.count == 15U, "seed_defaults loads 15 multi-OS apps");

    kira_store_stats_t stats;
    CHECK(kira_store_get_stats(&cat, &stats) == KIRA_STORE_OK, "get_stats succeeds");
    CHECK(stats.total_apps == 15U, "stats total_apps == 15");
    CHECK(stats.by_runtime[NATIVE_KIRA] == 3U, "3 NATIVE_KIRA apps");
    CHECK(stats.by_runtime[WINDOWS_PROTON] == 3U, "3 WINDOWS_PROTON apps");
    CHECK(stats.by_runtime[ANDROID_WAYDROID] == 3U, "3 ANDROID_WAYDROID apps");
    CHECK(stats.by_runtime[LINUX_ELF] == 3U, "3 LINUX_ELF apps");
    CHECK(stats.by_runtime[CHROME_PWA] == 3U, "3 CHROME_PWA apps");
    CHECK(stats.by_status[AVAILABLE] == 6U, "6 AVAILABLE apps");
    CHECK(stats.by_status[INSTALLED] == 5U, "5 INSTALLED apps");
    CHECK(stats.by_status[UPDATE_READY] == 4U, "4 UPDATE_READY apps");
    CHECK(stats.total_catalog_mb > stats.installed_mb && stats.installed_mb > 0U,
          "catalog and installed MB totals computed");

    /* Verify every seeded entry has valid 64-char SHA-256 hex */
    for (size_t i = 0U; i < cat.count; i++) {
        CHECK(kira_store_validate_sha256_hex(cat.entries[i].sha256_hex),
              "seeded entry has valid SHA-256 hex");
        CHECK(cat.entries[i].size_mb > 0U, "seeded entry has positive size_mb");
    }
}

static void test_add_upsert_remove_validation(void) {
    kira_store_catalog_t cat;
    kira_store_init(&cat);

    kira_store_entry_t e;
    kira_store_entry_init(&e);
    snprintf(e.id, sizeof(e.id), "org.example.custom");
    snprintf(e.name, sizeof(e.name), "Custom App");
    snprintf(e.version, sizeof(e.version), "1.0.0");
    snprintf(e.sha256_hex, sizeof(e.sha256_hex), "%s", VALID_SHA_UPPER);
    snprintf(e.category, sizeof(e.category), "Utilities");
    snprintf(e.publisher, sizeof(e.publisher), "Example Labs");
    snprintf(e.description, sizeof(e.description), "Custom utility for KiraOS.");
    e.size_mb = 12U;
    e.runtime = LINUX_ELF;
    e.status = AVAILABLE;
    e.rating_x10 = 44U;
    e.downloads = 1200U;

    CHECK(kira_store_add(&cat, &e) == KIRA_STORE_OK, "add valid entry succeeds");
    CHECK(kira_store_add(&cat, &e) == KIRA_STORE_ERR_DUPLICATE,
          "duplicate add rejected");

    const kira_store_entry_t *found = kira_store_find_by_id(&cat, "org.example.custom");
    CHECK(found != NULL, "find_by_id locates added entry");
    CHECK(strcmp(found->sha256_hex, VALID_SHA_LOWER) == 0,
          "SHA-256 hex normalized to lowercase");

    /* Reject malformed SHA-256 */
    kira_store_entry_t bad = e;
    snprintf(bad.id, sizeof(bad.id), "org.example.badsha");
    snprintf(bad.sha256_hex, sizeof(bad.sha256_hex), "not-a-valid-sha256");
    CHECK(kira_store_add(&cat, &bad) == KIRA_STORE_ERR_INVALID_SHA256,
          "short/non-hex SHA-256 rejected");

    /* Upsert updates existing entry */
    snprintf(e.version, sizeof(e.version), "1.0.1");
    e.size_mb = 15U;
    CHECK(kira_store_upsert(&cat, &e) == KIRA_STORE_OK, "upsert updates existing");
    found = kira_store_find_by_id(&cat, "org.example.custom");
    CHECK(found != NULL && strcmp(found->version, "1.0.1") == 0 && found->size_mb == 15U,
          "upserted version and size applied");
    CHECK(cat.count == 1U, "upsert did not duplicate count");

    /* Remove */
    CHECK(kira_store_remove(&cat, "org.example.custom") == KIRA_STORE_OK,
          "remove existing succeeds");
    CHECK(cat.count == 0U, "catalog empty after remove");
    CHECK(kira_store_remove(&cat, "org.example.custom") == KIRA_STORE_ERR_NOT_FOUND,
          "removing missing id returns NOT_FOUND");
}

static void test_install_lifecycle_and_digest(void) {
    kira_store_catalog_t cat;
    kira_store_init(&cat);
    kira_store_seed_defaults(&cat);

    /* Blender starts AVAILABLE */
    const kira_store_entry_t *b = kira_store_find_by_id(&cat, "org.blender.blender");
    CHECK(b != NULL && b->status == AVAILABLE && b->installed_version[0] == '\0',
          "Blender initially AVAILABLE");

    /* Cannot apply update on AVAILABLE app */
    CHECK(kira_store_apply_update(&cat, "org.blender.blender") == KIRA_STORE_ERR_INVALID_STATE,
          "apply_update fails on AVAILABLE app");

    /* Install Blender */
    CHECK(kira_store_mark_installed(&cat, "org.blender.blender") == KIRA_STORE_OK,
          "mark_installed succeeds");
    CHECK(b->status == INSTALLED && strcmp(b->installed_version, "4.3.2") == 0,
          "Blender now INSTALLED at 4.3.2");

    /* Publish new version -> transitions INSTALLED -> UPDATE_READY */
    CHECK(kira_store_publish_update(&cat, "org.blender.blender",
                                    "4.4.0", VALID_SHA_ALT, 410U) == KIRA_STORE_OK,
          "publish_update succeeds");
    CHECK(b->status == UPDATE_READY, "installed app transitions to UPDATE_READY");
    CHECK(strcmp(b->version, "4.4.0") == 0 && strcmp(b->installed_version, "4.3.2") == 0,
          "catalog version updated while installed_version preserved");
    CHECK(b->size_mb == 410U, "updated size_mb recorded");

    /* Verify SHA-256 digest (case-insensitive) */
    CHECK(kira_store_verify_digest(&cat, "org.blender.blender", VALID_SHA_ALT) == KIRA_STORE_OK,
          "verify_digest matches lowercase");
    CHECK(kira_store_verify_digest(&cat, "org.blender.blender",
                                   "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF") == KIRA_STORE_OK,
          "verify_digest matches uppercase");
    CHECK(kira_store_verify_digest(&cat, "org.blender.blender", VALID_SHA_LOWER) == KIRA_STORE_ERR_INVALID_SHA256,
          "verify_digest rejects mismatched SHA-256");

    /* Apply update -> UPDATE_READY -> INSTALLED */
    CHECK(kira_store_apply_update(&cat, "org.blender.blender") == KIRA_STORE_OK,
          "apply_update succeeds");
    CHECK(b->status == INSTALLED && strcmp(b->installed_version, "4.4.0") == 0,
          "Blender now INSTALLED at 4.4.0");

    /* Uninstall -> AVAILABLE */
    CHECK(kira_store_mark_available(&cat, "org.blender.blender") == KIRA_STORE_OK,
          "mark_available succeeds");
    CHECK(b->status == AVAILABLE && b->installed_version[0] == '\0',
          "Blender returned to AVAILABLE");
}

static void test_category_runtime_status_filters(void) {
    kira_store_catalog_t cat;
    kira_store_init(&cat);
    kira_store_seed_defaults(&cat);

    kira_store_search_hit_t hits[32];

    /* Case-insensitive category filtering */
    int n = kira_store_filter_category(&cat, "creativity", hits, 32U);
    CHECK(n == 3, "category 'creativity' (lowercase) matches 3 apps");
    CHECK(strcmp(hits[0].entry->id, "org.blender.blender") == 0,
          "highest rated Creativity app (Blender 4.9) ranked first");

    n = kira_store_filter_category(&cat, "MEDIA", hits, 32U);
    CHECK(n == 3, "category 'MEDIA' (uppercase) matches 3 apps");

    n = kira_store_filter_category(&cat, "NonExistentCategory", hits, 32U);
    CHECK(n == 0, "unknown category returns 0 hits");

    /* Runtime filtering */
    n = kira_store_filter_runtime(&cat, ANDROID_WAYDROID, hits, 32U);
    CHECK(n == 3, "ANDROID_WAYDROID filter matches 3 apps");
    for (int i = 0; i < n; i++) {
        CHECK(hits[i].entry->runtime == ANDROID_WAYDROID,
              "runtime filter only returns ANDROID_WAYDROID");
    }

    /* Status filtering */
    n = kira_store_filter_status(&cat, UPDATE_READY, hits, 32U);
    CHECK(n == 4, "UPDATE_READY filter matches 4 apps");
    for (int i = 0; i < n; i++) {
        CHECK(hits[i].entry->status == UPDATE_READY,
              "status filter only returns UPDATE_READY");
    }

    /* Combined filter with max_size_mb */
    kira_store_filter_t f;
    kira_store_filter_init(&f);
    f.filter_runtime = true;
    f.runtime = CHROME_PWA;
    f.max_size_mb = 6U;
    n = kira_store_search(&cat, NULL, &f, hits, 32U);
    CHECK(n == 2, "CHROME_PWA with max_size_mb <= 6 matches Figma (6MB) & Docs (4MB)");
}

static void test_ranked_case_insensitive_search(void) {
    kira_store_catalog_t cat;
    kira_store_init(&cat);
    kira_store_seed_defaults(&cat);

    kira_store_search_hit_t hits[32];

    /* Exact case-insensitive name match ranks #1 */
    int n = kira_store_search(&cat, "bLeNdEr", NULL, hits, 32U);
    CHECK(n >= 1, "case-insensitive 'bLeNdEr' finds hit");
    CHECK(strcmp(hits[0].entry->id, "org.blender.blender") == 0,
          "exact name match Blender ranks #1");
    CHECK(hits[0].score >= 1000, "exact name match scores >= 1000");

    /* Multi-token AND search + phrase bonus */
    n = kira_store_search(&cat, "kira terminal", NULL, hits, 32U);
    CHECK(n == 1, "'kira terminal' matches exactly Kira Terminal");
    CHECK(strcmp(hits[0].entry->id, "org.kiraos.terminal") == 0,
          "multi-token query returns Kira Terminal");

    /* Runtime keyword search */
    n = kira_store_search(&cat, "PROTON", NULL, hits, 32U);
    CHECK(n == 3, "'PROTON' matches all 3 WINDOWS_PROTON apps");
    CHECK(strcmp(hits[0].entry->id, "com.valvesoftware.steam") == 0,
          "Steam (Proton) ranks #1 for 'PROTON' due to name match");

    /* Tag/description search + ranking order */
    n = kira_store_search(&cat, "vulkan", NULL, hits, 32U);
    CHECK(n == 2, "'vulkan' matches Steam and Genshin Impact");
    CHECK(hits[0].score >= hits[1].score, "hits sorted by descending score");

    /* Fuzzy subsequence search */
    n = kira_store_search(&cat, "kterm", NULL, hits, 32U);
    CHECK(n >= 1 && strcmp(hits[0].entry->id, "org.kiraos.terminal") == 0,
          "fuzzy query 'kterm' matches Kira Terminal");

    /* Search combined with category filter */
    kira_store_filter_t f;
    kira_store_filter_init(&f);
    f.category = "productivity";
    n = kira_store_search(&cat, "pwa", &f, hits, 32U);
    CHECK(n == 2, "'pwa' in Productivity matches Google Docs and Notion");

    /* max_hits truncation */
    n = kira_store_search(&cat, "", NULL, hits, 3U);
    CHECK(n == 3, "empty query respects max_hits=3");
}

static void test_enum_strings_and_parsers(void) {
    kira_store_runtime_t rt = NATIVE_KIRA;
    kira_store_status_t st = AVAILABLE;

    CHECK(strcmp(kira_store_runtime_str(NATIVE_KIRA), "NATIVE_KIRA") == 0, "NATIVE_KIRA str");
    CHECK(strcmp(kira_store_runtime_str(WINDOWS_PROTON), "WINDOWS_PROTON") == 0, "WINDOWS_PROTON str");
    CHECK(strcmp(kira_store_runtime_str(ANDROID_WAYDROID), "ANDROID_WAYDROID") == 0, "ANDROID_WAYDROID str");
    CHECK(strcmp(kira_store_runtime_str(LINUX_ELF), "LINUX_ELF") == 0, "LINUX_ELF str");
    CHECK(strcmp(kira_store_runtime_str(CHROME_PWA), "CHROME_PWA") == 0, "CHROME_PWA str");

    CHECK(strcmp(kira_store_status_str(AVAILABLE), "AVAILABLE") == 0, "AVAILABLE str");
    CHECK(strcmp(kira_store_status_str(INSTALLED), "INSTALLED") == 0, "INSTALLED str");
    CHECK(strcmp(kira_store_status_str(UPDATE_READY), "UPDATE_READY") == 0, "UPDATE_READY str");

    CHECK(kira_store_parse_runtime("android_waydroid", &rt) == KIRA_STORE_OK &&
          rt == ANDROID_WAYDROID, "parse_runtime case-insensitive");
    CHECK(kira_store_parse_runtime("invalid_rt", &rt) == KIRA_STORE_ERR_INVALID_ARG,
          "parse_runtime rejects invalid");

    CHECK(kira_store_parse_status("update_ready", &st) == KIRA_STORE_OK &&
          st == UPDATE_READY, "parse_status case-insensitive");
    CHECK(kira_store_parse_status("broken", &st) == KIRA_STORE_ERR_INVALID_ARG,
          "parse_status rejects invalid");
}

static void test_fsverity_metadata(void) {
    kira_store_entry_t e;
    kira_store_entry_init(&e);
    CHECK(e.verity_digest[0] == '\0', "entry_init zero-initializes verity_digest");
    CHECK(e.verity_enforced == false, "entry_init sets verity_enforced=false");

    /* Null entry rejected */
    CHECK(kira_store_set_verity(NULL, VALID_SHA_LOWER, true) == KIRA_STORE_ERR_INVALID_ARG,
          "set_verity rejects NULL entry");

    /* Invalid digests rejected without mutating entry */
    CHECK(kira_store_set_verity(&e, NULL, true) == KIRA_STORE_ERR_INVALID_SHA256,
          "set_verity rejects NULL digest");
    CHECK(kira_store_set_verity(&e, "deadbeef", true) == KIRA_STORE_ERR_INVALID_SHA256,
          "set_verity rejects short digest");
    CHECK(kira_store_set_verity(&e,
          "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
          true) == KIRA_STORE_ERR_INVALID_SHA256,
          "set_verity rejects non-hex 64-char string");
    CHECK(e.verity_digest[0] == '\0' && !e.verity_enforced,
          "failed set_verity leaves entry unmodified");

    /* Valid uppercase digest normalized to lowercase and enforced flag stored */
    CHECK(kira_store_set_verity(&e, VALID_SHA_UPPER, true) == KIRA_STORE_OK,
          "set_verity accepts valid 64-hex digest");
    CHECK(strcmp(e.verity_digest, VALID_SHA_LOWER) == 0,
          "set_verity normalizes digest to lowercase");
    CHECK(e.verity_enforced == true, "set_verity records enforced=true");

    /* Update digest and clear enforced flag */
    CHECK(kira_store_set_verity(&e, VALID_SHA_ALT, false) == KIRA_STORE_OK,
          "set_verity updates digest and enforced=false");
    CHECK(strcmp(e.verity_digest, VALID_SHA_ALT) == 0,
          "set_verity overwrites digest cleanly");
    CHECK(e.verity_enforced == false, "set_verity updates enforced=false");

    /* Verify seeded catalog entries default to zero-initialized verity fields */
    kira_store_catalog_t cat;
    kira_store_init(&cat);
    CHECK(kira_store_seed_defaults(&cat) == KIRA_STORE_OK, "seed_defaults succeeds for verity check");
    for (size_t i = 0U; i < cat.count; i++) {
        CHECK(cat.entries[i].verity_digest[0] == '\0' && !cat.entries[i].verity_enforced,
              "seeded entry verity fields zero-initialized");
    }
}

int main(void) {
    test_seed_and_runtimes();
    test_add_upsert_remove_validation();
    test_install_lifecycle_and_digest();
    test_category_runtime_status_filters();
    test_ranked_case_insensitive_search();
    test_enum_strings_and_parsers();
    test_fsverity_metadata();

    printf("test_store: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
