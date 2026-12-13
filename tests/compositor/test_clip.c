/*
 * KiraOS v0.6.0 Multi-MIME Clipboard & History Manager Test Suite
 * Validates bounded ring history (16 x 4096 B), MIME type handling
 * (text/plain, text/uri-list, application/octet-stream), consecutive
 * deduplication, pin/unpin eviction protection, selective & full clear,
 * promotion, deletion, safe binary paste with embedded NUL bytes, and
 * RAM clipboard hardening (sensitive MIME skip, volatile wipe, 60s TTL).
 */

#include "kira_clip.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

static void check(const char *name, bool cond) {
    if (cond) {
        printf("[PASS] %s\n", name);
        g_passed++;
    } else {
        fprintf(stderr, "[FAIL] %s\n", name);
        g_failed++;
    }
}

static void test_mime_helpers(void) {
    kira_clip_mime_t mime = KIRA_CLIP_MIME_ANY;

    check("MIME text/plain to string",
          strcmp(kira_clip_mime_to_string(KIRA_CLIP_MIME_TEXT_PLAIN),
                 "text/plain") == 0);
    check("MIME text/uri-list to string",
          strcmp(kira_clip_mime_to_string(KIRA_CLIP_MIME_TEXT_URI_LIST),
                 "text/uri-list") == 0);
    check("MIME application/octet-stream to string",
          strcmp(kira_clip_mime_to_string(KIRA_CLIP_MIME_OCTET_STREAM),
                 "application/octet-stream") == 0);
    check("MIME ANY returns NULL string",
          kira_clip_mime_to_string(KIRA_CLIP_MIME_ANY) == NULL);

    check("Parse text/plain",
          kira_clip_mime_from_string("text/plain", &mime) &&
          mime == KIRA_CLIP_MIME_TEXT_PLAIN);
    check("Parse text/uri-list",
          kira_clip_mime_from_string("text/uri-list", &mime) &&
          mime == KIRA_CLIP_MIME_TEXT_URI_LIST);
    check("Parse application/octet-stream",
          kira_clip_mime_from_string("application/octet-stream", &mime) &&
          mime == KIRA_CLIP_MIME_OCTET_STREAM);
    check("Reject unknown MIME string",
          !kira_clip_mime_from_string("image/png", &mime));
    check("Reject NULL MIME parse args",
          !kira_clip_mime_from_string(NULL, &mime) &&
          !kira_clip_mime_from_string("text/plain", NULL));
}

static void test_basic_copy_paste_and_mimes(void) {
    kira_clip_t clip;
    kira_clip_init(&clip);

    uint8_t buf[128];
    size_t len = 99U;
    kira_clip_mime_t mime = KIRA_CLIP_MIME_ANY;

    check("Empty clipboard paste returns EMPTY",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_ANY, buf, sizeof(buf), &len, &mime) ==
              KIRA_CLIP_ERR_EMPTY && len == 0U);
    check("Empty clipboard count is 0", kira_clip_count(&clip) == 0U);
    check("Empty clipboard current is NULL", kira_clip_get_current(&clip) == NULL);

    /* Copy text/plain */
    uint32_t id1 = 0U;
    check("Copy text/plain succeeds",
          kira_clip_copy_text(&clip, "Hello KiraOS v0.6.0", 1000U, &id1) ==
              KIRA_CLIP_OK && id1 == 1U);

    char text_buf[64];
    check("Paste text/plain succeeds",
          kira_clip_paste_text(&clip, text_buf, sizeof(text_buf), &len) ==
              KIRA_CLIP_OK &&
          len == strlen("Hello KiraOS v0.6.0") &&
          strcmp(text_buf, "Hello KiraOS v0.6.0") == 0);

    /* Copy text/uri-list */
    const char *uris = "file:///home/kira/notes.txt\r\nhttps://kiraos.dev/docs\r\n";
    uint32_t id2 = 0U;
    check("Copy text/uri-list succeeds",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_TEXT_URI_LIST,
                         uris, strlen(uris), 2000U, &id2) == KIRA_CLIP_OK &&
          id2 == 2U);

    check("Paste URI list with exact MIME succeeds",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_TEXT_URI_LIST,
                          buf, sizeof(buf), &len, &mime) == KIRA_CLIP_OK &&
          mime == KIRA_CLIP_MIME_TEXT_URI_LIST &&
          len == strlen(uris) &&
          memcmp(buf, uris, len) == 0);

    check("Paste URI list with mismatched MIME fails",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_TEXT_PLAIN,
                          buf, sizeof(buf), &len, &mime) ==
              KIRA_CLIP_ERR_MIME_MISMATCH);

    check("History order: index 0 is newest, index 1 is older",
          kira_clip_get_at(&clip, 0U)->id == id2 &&
          kira_clip_get_at(&clip, 1U)->id == id1);
}

static void test_safe_binary_paste(void) {
    kira_clip_t clip;
    kira_clip_init(&clip);

    /* Binary payload with embedded NULs, 0xFF, and arbitrary byte patterns */
    uint8_t payload[256];
    for (size_t i = 0; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)i;
    }
    payload[0] = 0x00U;
    payload[1] = 0xFFU;
    payload[2] = 0x00U;
    payload[3] = 0x7FU;

    uint32_t bin_id = 0U;
    check("Copy binary octet-stream with embedded NULs",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                         payload, sizeof(payload), 3000U, &bin_id) == KIRA_CLIP_OK);

    /* Size query with NULL buffer */
    size_t req_len = 0U;
    kira_clip_mime_t mime = KIRA_CLIP_MIME_ANY;
    check("Size query with NULL buffer returns BUF_TOO_SMALL and exact size",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                          NULL, 0U, &req_len, &mime) == KIRA_CLIP_ERR_BUF_TOO_SMALL &&
          req_len == sizeof(payload) &&
          mime == KIRA_CLIP_MIME_OCTET_STREAM);

    /* Guard canary against buffer overflow when cap < size */
    uint8_t small_buf[16];
    memset(small_buf, 0xA5, sizeof(small_buf));
    check("Undersized buffer returns BUF_TOO_SMALL without writing",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                          small_buf, sizeof(small_buf), &req_len, NULL) ==
              KIRA_CLIP_ERR_BUF_TOO_SMALL &&
          req_len == sizeof(payload) &&
          small_buf[0] == 0xA5U && small_buf[15] == 0xA5U);

    /* Full binary paste round-trip with canary bytes */
    uint8_t out_buf[260];
    memset(out_buf, 0xCC, sizeof(out_buf));
    check("Full binary paste preserves all 256 bytes including embedded NULs",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                          out_buf, sizeof(payload), &req_len, &mime) == KIRA_CLIP_OK &&
          req_len == sizeof(payload) &&
          memcmp(out_buf, payload, sizeof(payload)) == 0 &&
          out_buf[256] == 0xCCU);

    /* paste_text rejects application/octet-stream */
    char txt[300];
    check("paste_text rejects application/octet-stream",
          kira_clip_paste_text(&clip, txt, sizeof(txt), &req_len) ==
              KIRA_CLIP_ERR_MIME_MISMATCH);

    /* Max-size 4096-byte payload succeeds, 4097-byte payload is rejected */
    uint8_t max_blob[KIRA_CLIP_MAX_DATA];
    for (size_t i = 0; i < sizeof(max_blob); i++) {
        max_blob[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }
    check("Copy exact 4096-byte max payload succeeds",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                         max_blob, sizeof(max_blob), 3100U, NULL) == KIRA_CLIP_OK);

    uint8_t out_max[KIRA_CLIP_MAX_DATA];
    check("Paste exact 4096-byte max payload round-trips byte-for-byte",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_ANY,
                          out_max, sizeof(out_max), &req_len, &mime) == KIRA_CLIP_OK &&
          req_len == KIRA_CLIP_MAX_DATA &&
          memcmp(out_max, max_blob, KIRA_CLIP_MAX_DATA) == 0);

    uint8_t too_big[KIRA_CLIP_MAX_DATA + 1U];
    memset(too_big, 0x5A, sizeof(too_big));
    check("Copy 4097-byte payload rejected with TOO_LARGE",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                         too_big, sizeof(too_big), 3200U, NULL) ==
              KIRA_CLIP_ERR_TOO_LARGE);

    /* Zero-length payload */
    uint32_t zero_id = 0U;
    check("Copy zero-length payload succeeds",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_TEXT_PLAIN,
                         NULL, 0U, 3300U, &zero_id) == KIRA_CLIP_OK);
    check("Paste zero-length payload succeeds",
          kira_clip_paste(&clip, KIRA_CLIP_MIME_TEXT_PLAIN,
                          NULL, 0U, &req_len, &mime) == KIRA_CLIP_OK &&
          req_len == 0U);
}

static void test_consecutive_deduplication(void) {
    kira_clip_t clip;
    kira_clip_init(&clip);

    uint32_t id1 = 0U, id2 = 0U, id3 = 0U, id4 = 0U;
    check("Initial copy succeeds",
          kira_clip_copy_text(&clip, "alpha", 100U, &id1) == KIRA_CLIP_OK);
    check("Consecutive identical copy deduplicates (same ID, count=1)",
          kira_clip_copy_text(&clip, "alpha", 200U, &id2) == KIRA_CLIP_OK &&
          id2 == id1 &&
          kira_clip_count(&clip) == 1U &&
          kira_clip_get_current(&clip)->copy_count == 2U &&
          kira_clip_get_current(&clip)->timestamp_ms == 200U &&
          clip.dedup_hits == 1U);

    /* Same bytes but different MIME must NOT deduplicate */
    check("Same bytes with different MIME creates a new entry",
          kira_clip_copy(&clip, KIRA_CLIP_MIME_OCTET_STREAM,
                         "alpha", 5U, 300U, &id3) == KIRA_CLIP_OK &&
          id3 != id1 &&
          kira_clip_count(&clip) == 2U);

    /* Non-consecutive identical copy creates a new entry */
    check("Non-consecutive identical copy creates a new entry",
          kira_clip_copy_text(&clip, "alpha", 400U, &id4) == KIRA_CLIP_OK &&
          id4 != id1 && id4 != id3 &&
          kira_clip_count(&clip) == 3U);
}

static void test_ring_eviction_and_pinning(void) {
    kira_clip_t clip;
    kira_clip_init(&clip);

    uint32_t ids[24];
    char item[32];

    /* Fill all 16 slots */
    for (size_t i = 0; i < KIRA_CLIP_MAX_HISTORY; i++) {
        snprintf(item, sizeof(item), "entry-%zu", i);
        kira_clip_status_t st = kira_clip_copy_text(&clip, item, (uint64_t)(1000U + i), &ids[i]);
        if (st != KIRA_CLIP_OK) {
            check("Fill 16 history slots", false);
            return;
        }
    }
    check("Filled 16 history slots", kira_clip_count(&clip) == KIRA_CLIP_MAX_HISTORY);

    /* Pin the oldest entry (ids[0]) and a middle entry (ids[5]) */
    bool pinned = false;
    check("Pin oldest entry ids[0]",
          kira_clip_pin(&clip, ids[0]) == KIRA_CLIP_OK &&
          kira_clip_is_pinned(&clip, ids[0], &pinned) == KIRA_CLIP_OK &&
          pinned);
    check("Pin middle entry ids[5]",
          kira_clip_pin(&clip, ids[5]) == KIRA_CLIP_OK &&
          kira_clip_pinned_count(&clip) == 2U);

    /* Push 4 more entries: ids[1], ids[2], ids[3], ids[4] should be evicted,
     * while pinned ids[0] and ids[5] survive */
    for (size_t i = KIRA_CLIP_MAX_HISTORY; i < KIRA_CLIP_MAX_HISTORY + 4U; i++) {
        snprintf(item, sizeof(item), "entry-%zu", i);
        kira_clip_status_t st = kira_clip_copy_text(&clip, item, (uint64_t)(1000U + i), &ids[i]);
        if (st != KIRA_CLIP_OK) {
            check("Overflow ring by 4 entries", false);
            return;
        }
    }
    check("History remains bounded at 16 after overflow",
          kira_clip_count(&clip) == KIRA_CLIP_MAX_HISTORY &&
          clip.evictions == 4U);
    check("Pinned oldest entry ids[0] survived ring eviction",
          kira_clip_get_by_id(&clip, ids[0]) != NULL);
    check("Pinned middle entry ids[5] survived ring eviction",
          kira_clip_get_by_id(&clip, ids[5]) != NULL);
    check("Oldest unpinned entries ids[1..4] were evicted",
          kira_clip_get_by_id(&clip, ids[1]) == NULL &&
          kira_clip_get_by_id(&clip, ids[2]) == NULL &&
          kira_clip_get_by_id(&clip, ids[3]) == NULL &&
          kira_clip_get_by_id(&clip, ids[4]) == NULL);

    /* Unpin ids[0] and push one more entry: now ids[0] should be evicted */
    check("Unpin ids[0] succeeds",
          kira_clip_unpin(&clip, ids[0]) == KIRA_CLIP_OK &&
          kira_clip_pinned_count(&clip) == 1U);
    check("After unpin, oldest entry ids[0] is evicted on next copy",
          kira_clip_copy_text(&clip, "entry-evict-0", 2000U, NULL) == KIRA_CLIP_OK &&
          kira_clip_get_by_id(&clip, ids[0]) == NULL);

    /* Pin all 16 entries -> next copy must return HISTORY_FULL */
    for (size_t i = 0; i < kira_clip_count(&clip); i++) {
        const kira_clip_entry_t *e = kira_clip_get_at(&clip, i);
        kira_clip_pin(&clip, e->id);
    }
    check("All 16 entries pinned", kira_clip_pinned_count(&clip) == KIRA_CLIP_MAX_HISTORY);
    check("Copy fails with HISTORY_FULL when all 16 entries are pinned",
          kira_clip_copy_text(&clip, "cannot-fit", 3000U, NULL) ==
              KIRA_CLIP_ERR_HISTORY_FULL);
}

static void test_clear_promote_and_delete(void) {
    kira_clip_t clip;
    kira_clip_init(&clip);

    uint32_t id1 = 0U, id2 = 0U, id3 = 0U, id4 = 0U;
    kira_clip_copy_text(&clip, "one", 10U, &id1);
    kira_clip_copy_text(&clip, "two", 20U, &id2);
    kira_clip_copy_text(&clip, "three", 30U, &id3);
    kira_clip_copy_text(&clip, "four", 40U, &id4);

    /* Promote id2 to head */
    check("Promote id2 to current head",
          kira_clip_promote(&clip, id2) == KIRA_CLIP_OK &&
          kira_clip_get_current(&clip)->id == id2 &&
          kira_clip_get_at(&clip, 1U)->id == id4);

    /* Paste by ID for non-head entry */
    uint8_t out[16];
    size_t out_len = 0U;
    check("Paste by ID retrieves non-head entry id1",
          kira_clip_paste_by_id(&clip, id1, KIRA_CLIP_MIME_TEXT_PLAIN,
                                out, sizeof(out), &out_len, NULL) == KIRA_CLIP_OK &&
          out_len == 3U && memcmp(out, "one", 3U) == 0);

    /* Delete id3 */
    check("Delete id3 removes only id3",
          kira_clip_delete(&clip, id3) == KIRA_CLIP_OK &&
          kira_clip_count(&clip) == 3U &&
          kira_clip_get_by_id(&clip, id3) == NULL);

    /* Pin id1 and clear with keep_pinned = true */
    kira_clip_pin(&clip, id1);
    check("Clear with keep_pinned=true preserves only pinned id1",
          kira_clip_clear(&clip, true) == KIRA_CLIP_OK &&
          kira_clip_count(&clip) == 1U &&
          kira_clip_get_current(&clip)->id == id1);

    /* Full clear with keep_pinned = false wipes everything including pinned */
    check("Clear with keep_pinned=false wipes all entries",
          kira_clip_clear(&clip, false) == KIRA_CLIP_OK &&
          kira_clip_count(&clip) == 0U &&
          kira_clip_pinned_count(&clip) == 0U &&
          kira_clip_get_current(&clip) == NULL);

    /* Verify error handling on invalid/missing IDs */
    check("Operations on missing/invalid IDs return proper errors",
          kira_clip_pin(&clip, 999U) == KIRA_CLIP_ERR_NOT_FOUND &&
          kira_clip_unpin(&clip, KIRA_CLIP_INVALID_ID) == KIRA_CLIP_ERR_INVALID_ARG &&
          kira_clip_delete(&clip, 999U) == KIRA_CLIP_ERR_NOT_FOUND &&
          kira_clip_promote(&clip, 999U) == KIRA_CLIP_ERR_NOT_FOUND);
}

static void test_sensitive_mime_hardening(void) {
    check("Sensitive MIME: x-kde-passwordManagerHint returns 1",
          kira_clip_is_sensitive_mime("x-kde-passwordManagerHint") == 1);
    check("Sensitive MIME: application/x-keepass returns 1",
          kira_clip_is_sensitive_mime("application/x-keepass") == 1);
    check("Sensitive MIME: application/x-bitwarden returns 1",
          kira_clip_is_sensitive_mime("application/x-bitwarden") == 1);
    check("Sensitive MIME: application/x-1password returns 1",
          kira_clip_is_sensitive_mime("application/x-1password") == 1);
    check("Sensitive MIME: NULL returns 1",
          kira_clip_is_sensitive_mime(NULL) == 1);
    check("Sensitive MIME: empty string returns 1",
          kira_clip_is_sensitive_mime("") == 1);

    check("Non-sensitive MIME: text/plain returns 0",
          kira_clip_is_sensitive_mime("text/plain") == 0);
    check("Non-sensitive MIME: text/uri-list returns 0",
          kira_clip_is_sensitive_mime("text/uri-list") == 0);
    check("Non-sensitive MIME: application/octet-stream returns 0",
          kira_clip_is_sensitive_mime("application/octet-stream") == 0);
    check("Non-sensitive MIME: image/png returns 0",
          kira_clip_is_sensitive_mime("image/png") == 0);
    check("Non-sensitive MIME: prefix/suffix variants return 0",
          kira_clip_is_sensitive_mime("application/x-keepass2") == 0 &&
          kira_clip_is_sensitive_mime("x-kde-passwordManagerHint ") == 0);
}

static void test_secure_wipe_hardening(void) {
    /* Safe no-op on NULL and zero-length */
    kira_clip_secure_wipe(NULL, 0U);
    kira_clip_secure_wipe(NULL, 64U);

    uint8_t buf[68];
    for (size_t i = 0U; i < sizeof(buf); i++) {
        buf[i] = (uint8_t)(0xA0U + (i & 0x1FU));
    }
    buf[64] = 0xDEU;
    buf[65] = 0xADU;
    buf[66] = 0xBEU;
    buf[67] = 0xEFU;

    /* Zero-length wipe must not alter buffer */
    kira_clip_secure_wipe(buf, 0U);
    check("Secure wipe with len=0 leaves buffer unchanged",
          buf[0] == 0xA0U && buf[63] == 0xBFU);

    /* Wipe first 64 bytes and verify all 64 bytes zeroed while trailing canaries intact */
    kira_clip_secure_wipe(buf, 64U);
    bool all_zero = true;
    const volatile uint8_t *vp = buf;
    for (size_t i = 0U; i < 64U; i++) {
        if (vp[i] != 0U) {
            all_zero = false;
            break;
        }
    }
    check("Secure wipe zeroes all 64 secret bytes", all_zero);
    check("Secure wipe preserves trailing canary bytes",
          buf[64] == 0xDEU && buf[65] == 0xADU &&
          buf[66] == 0xBEU && buf[67] == 0xEFU);

    /* Single-byte wipe */
    uint8_t single[2] = { 0xFFU, 0x5AU };
    kira_clip_secure_wipe(single, 1U);
    check("Secure wipe single byte zeroes only byte 0",
          single[0] == 0x00U && single[1] == 0x5AU);
}

static void test_ttl_expiration_hardening(void) {
    const uint64_t NS_PER_SEC = 1000000000ULL;
    const uint64_t t0 = 1000ULL * NS_PER_SEC;

    check("Default TTL macro is 60 seconds",
          KIRA_CLIP_DEFAULT_TTL_SEC == 60U);

    check("TTL not expired at elapsed=0ns",
          kira_clip_ttl_expired(t0, t0, KIRA_CLIP_DEFAULT_TTL_SEC) == 0);

    check("TTL not expired at 59.999999999s (1ns before expiry)",
          kira_clip_ttl_expired(t0,
                                t0 + (uint64_t)KIRA_CLIP_DEFAULT_TTL_SEC * NS_PER_SEC - 1ULL,
                                KIRA_CLIP_DEFAULT_TTL_SEC) == 0);

    check("TTL expired at exact 60.000000000s boundary",
          kira_clip_ttl_expired(t0,
                                t0 + (uint64_t)KIRA_CLIP_DEFAULT_TTL_SEC * NS_PER_SEC,
                                KIRA_CLIP_DEFAULT_TTL_SEC) == 1);

    check("TTL expired well past 60s",
          kira_clip_ttl_expired(t0,
                                t0 + 120ULL * NS_PER_SEC,
                                KIRA_CLIP_DEFAULT_TTL_SEC) == 1);

    check("TTL expired on monotonic clock rollback (now < stored)",
          kira_clip_ttl_expired(t0, t0 - 1ULL, KIRA_CLIP_DEFAULT_TTL_SEC) == 1 &&
          kira_clip_ttl_expired(t0, 0ULL, KIRA_CLIP_DEFAULT_TTL_SEC) == 1);

    check("TTL with ttl_sec=0 expires immediately",
          kira_clip_ttl_expired(t0, t0, 0U) == 1);

    /* Max uint32_t TTL boundary without 64-bit overflow */
    uint64_t max_ttl_ns = (uint64_t)UINT32_MAX * NS_PER_SEC;
    check("TTL handles UINT32_MAX seconds without overflow",
          kira_clip_ttl_expired(100ULL, 100ULL + max_ttl_ns - 1ULL, UINT32_MAX) == 0 &&
          kira_clip_ttl_expired(100ULL, 100ULL + max_ttl_ns, UINT32_MAX) == 1);
}

int main(void) {
    printf("=== KiraOS v0.6.0 Multi-MIME Clipboard & History Manager Tests ===\n");
    test_mime_helpers();
    test_basic_copy_paste_and_mimes();
    test_safe_binary_paste();
    test_consecutive_deduplication();
    test_ring_eviction_and_pinning();
    test_clear_promote_and_delete();
    test_sensitive_mime_hardening();
    test_secure_wipe_hardening();
    test_ttl_expiration_hardening();

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
