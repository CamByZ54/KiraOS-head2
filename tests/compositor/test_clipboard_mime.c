#include "kira_clipboard_mime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks_passed = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                              \
        }                                                                         \
        g_checks_passed++;                                                        \
    } while (0)

static void test_multi_mime_offer_container(void) {
    kira_cmime_offer_t offer;
    kira_cmime_offer_init(&offer, 4242U, KIRA_CMIME_SEL_CLIPBOARD);

    CHECK(offer.source_pid == 4242U);
    CHECK(offer.selection == KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(offer.rep_count == 0U);
    CHECK(kira_cmime_offer_is_sensitive(&offer) == 0);

    const char *plain = "Hello KiraOS v2.4.0";
    const char *html  = "<b>Hello KiraOS v2.4.0</b>";
    const uint8_t png_sig[8] = {0x89U, 'P', 'N', 'G', 0x0DU, 0x0AU, 0x1AU, 0x0AU};
    const char *uri_list = "file:///home/kira/report.pdf\r\n";

    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain;charset=utf-8", plain, strlen(plain)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/html", html, strlen(html)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "image/png", png_sig, sizeof(png_sig)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/uri-list", uri_list, strlen(uri_list)) == KIRA_CMIME_OK);
    CHECK(offer.rep_count == 4U);

    /* Duplicate MIME (case-insensitive) must be rejected */
    CHECK(kira_cmime_offer_add_mime(&offer, "TEXT/HTML", html, strlen(html)) == KIRA_CMIME_ERR_DUPLICATE);

    /* Lookup and payload verification */
    CHECK(kira_cmime_offer_has_mime(&offer, "image/png") == 1);
    CHECK(kira_cmime_offer_has_mime(&offer, "IMAGE/PNG") == 1);
    CHECK(kira_cmime_offer_has_mime(&offer, "image/webp") == 0);

    const kira_cmime_rep_t *png = kira_cmime_offer_find_mime(&offer, "image/png");
    CHECK(png != NULL);
    CHECK(png->data_len == sizeof(png_sig));
    CHECK(memcmp(png->data, png_sig, sizeof(png_sig)) == 0);

    /* Fill up to max 8 MIME representations, then verify 9th fails with ERR_FULL */
    CHECK(kira_cmime_offer_add_mime(&offer, "text/markdown", "# KiraOS", 8U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "application/json", "{}", 2U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "image/jpeg", "\xFF\xD8\xFF", 3U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/rtf", "{\\rtf1}", 7U) == KIRA_CMIME_OK);
    CHECK(offer.rep_count == KIRA_CMIME_MAX_OFFER_MIMES);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/csv", "a,b", 3U) == KIRA_CMIME_ERR_FULL);

    /* Oversized payload must be rejected */
    kira_cmime_offer_t big_offer;
    kira_cmime_offer_init(&big_offer, 1U, KIRA_CMIME_SEL_CLIPBOARD);
    static uint8_t huge_buf[KIRA_CMIME_MAX_PAYLOAD_SIZE + 1U];
    CHECK(kira_cmime_offer_add_mime(&big_offer, "application/octet-stream", huge_buf, sizeof(huge_buf)) == KIRA_CMIME_ERR_TOO_LARGE);
}

static void test_preference_ranked_negotiation(void) {
    kira_cmime_offer_t offer;
    kira_cmime_offer_init(&offer, 1001U, KIRA_CMIME_SEL_CLIPBOARD);

    const char *plain = "Plain text";
    const char *html  = "<p>Rich HTML</p>";
    const uint8_t png[4] = {0x89U, 'P', 'N', 'G'};

    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain;charset=utf-8", plain, strlen(plain)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/html", html, strlen(html)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "image/png", png, sizeof(png)) == KIRA_CMIME_OK);

    /* Rich editor prefers HTML over plain text */
    const char *rich_prefs[] = {"application/rtf", "text/html", "text/plain;charset=utf-8"};
    const kira_cmime_rep_t *chosen = kira_cmime_negotiate(&offer, rich_prefs, 3U);
    CHECK(chosen != NULL);
    CHECK(strcmp(chosen->mime_type, "text/html") == 0);
    CHECK(chosen->data_len == strlen(html));

    /* Terminal prefers UTF-8 plain text over HTML */
    const char *term_prefs[] = {"text/plain;charset=utf-8", "text/plain", "text/html"};
    size_t offer_idx = 99U, pref_idx = 99U;
    CHECK(kira_cmime_negotiate_index(&offer, term_prefs, 3U, &offer_idx, &pref_idx) == KIRA_CMIME_OK);
    CHECK(offer_idx == 0U);
    CHECK(pref_idx == 0U);

    /* Base-type fallback: "text/plain" matches "text/plain;charset=utf-8" */
    const char *base_prefs[] = {"text/plain"};
    chosen = kira_cmime_negotiate(&offer, base_prefs, 1U);
    CHECK(chosen != NULL);
    CHECK(strcmp(chosen->mime_type, "text/plain;charset=utf-8") == 0);

    // Wildcard match: "image/*" selects "image/png"
    const char *img_prefs[] = {"image/webp", "image/*"};
    chosen = kira_cmime_negotiate(&offer, img_prefs, 2U);
    CHECK(chosen != NULL);
    CHECK(strcmp(chosen->mime_type, "image/png") == 0);

    /* Disjoint preference list returns NULL */
    const char *none_prefs[] = {"audio/flac", "video/mp4"};
    CHECK(kira_cmime_negotiate(&offer, none_prefs, 2U) == NULL);
    CHECK(kira_cmime_negotiate_index(&offer, none_prefs, 2U, &offer_idx, &pref_idx) == KIRA_CMIME_ERR_NO_MATCH);
}

static void test_sensitive_hint_and_privacy_autoclear(void) {
    kira_cmime_history_t hist;
    CHECK(kira_cmime_history_init(&hist, 4U, KIRA_CMIME_DEFAULT_TTL_MS) == KIRA_CMIME_OK);

    /* 1. Push a normal offer at t = 1,000 ms */
    kira_cmime_offer_t normal_offer;
    kira_cmime_offer_init(&normal_offer, 100U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&normal_offer, "text/plain;charset=utf-8", "public-note", 11U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_is_sensitive(&normal_offer) == 0);
    CHECK(kira_cmime_set_offer(&hist, &normal_offer, 1000ULL) == KIRA_CMIME_OK);
    CHECK(kira_cmime_history_count(&hist) == 1U);
    CHECK(kira_cmime_get_active(&hist) != NULL);

    /* 2. Push a password manager offer with x-kde-passwordManagerHint="secret" at t = 5,000 ms */
    kira_cmime_offer_t secret_offer;
    kira_cmime_offer_init(&secret_offer, 200U, KIRA_CMIME_SEL_CLIPBOARD);
    const char *pw = "S3cr3t!Pass#2026";
    CHECK(kira_cmime_offer_add_mime(&secret_offer, KIRA_CMIME_HINT_KDE_PASSWORD, "secret", 6U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&secret_offer, "text/plain;charset=utf-8", pw, strlen(pw)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_is_sensitive(&secret_offer) == 1);

    /* Wildcard negotiation must NEVER pick x-kde-passwordManagerHint */
    const char *any_prefs[] = {"*/*"};
    const kira_cmime_rep_t *any_rep = kira_cmime_negotiate(&secret_offer, any_prefs, 1U);
    CHECK(any_rep != NULL);
    CHECK(strcmp(any_rep->mime_type, "text/plain;charset=utf-8") == 0);

    CHECK(kira_cmime_set_offer(&hist, &secret_offer, 5000ULL) == KIRA_CMIME_OK);

    /* Must be active, but MUST NOT enter persistent history */
    CHECK(kira_cmime_history_count(&hist) == 1U);
    CHECK(hist.stats_sensitive_blocked == 1ULL);
    CHECK(kira_cmime_get_active(&hist) != NULL);
    CHECK(kira_cmime_get_active(&hist)->sensitive == 1U);
    CHECK(hist.active_expires_ms == 35000ULL);

    /* Before TTL (t = 34,999 ms): tick does not clear, negotiation succeeds */
    CHECK(kira_cmime_tick(&hist, 34999ULL) == 0);
    CHECK(kira_cmime_get_active(&hist) != NULL);
    const char *paste_prefs[] = {"text/plain;charset=utf-8"};
    const kira_cmime_rep_t *active_rep = NULL;
    CHECK(kira_cmime_negotiate_active(&hist, 34999ULL, paste_prefs, 1U, &active_rep) == KIRA_CMIME_OK);
    CHECK(active_rep != NULL);
    CHECK(active_rep->data_len == strlen(pw));
    CHECK(memcmp(active_rep->data, pw, strlen(pw)) == 0);

    /* Defense-in-depth: negotiate_active refuses at t = 35,000 ms even before tick() */
    CHECK(kira_cmime_negotiate_active(&hist, 35000ULL, paste_prefs, 1U, &active_rep) == KIRA_CMIME_ERR_EXPIRED);
    CHECK(active_rep == NULL);

    /* At TTL (t = 35,000 ms): tick auto-clears and securely zeroes active buffer */
    CHECK(kira_cmime_tick(&hist, 35000ULL) == 1);
    CHECK(kira_cmime_get_active(&hist) == NULL);
    CHECK(hist.stats_sensitive_expired == 1ULL);
    CHECK(hist.active.rep_count == 0U);
    for (size_t i = 0U; i < strlen(pw); i++) {
        CHECK(hist.active.reps[1].data[i] == 0U);
    }

    /* Subsequent tick is a no-op */
    CHECK(kira_cmime_tick(&hist, 40000ULL) == 0);

    /* Normal history entry from step 1 remains intact */
    CHECK(kira_cmime_history_count(&hist) == 1U);
    const kira_cmime_offer_t *h0 = kira_cmime_history_get(&hist, 0U);
    CHECK(h0 != NULL);
    CHECK(h0->sensitive == 0U);
    CHECK(memcmp(h0->reps[0].data, "public-note", 11U) == 0);

    kira_cmime_history_destroy(&hist);
}

static void test_bounded_history_ring_wraparound(void) {
    kira_cmime_history_t hist;
    CHECK(kira_cmime_history_init(&hist, 3U, 30000ULL) == KIRA_CMIME_OK);

    /* Push 5 normal offers into a capacity-3 ring */
    for (int i = 1; i <= 5; i++) {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "entry-%d", i);
        CHECK(n > 0);
        kira_cmime_offer_t o;
        kira_cmime_offer_init(&o, (uint32_t)(500 + i), KIRA_CMIME_SEL_CLIPBOARD);
        CHECK(kira_cmime_offer_add_mime(&o, "text/plain", buf, (size_t)n) == KIRA_CMIME_OK);
        CHECK(kira_cmime_set_offer(&hist, &o, (uint64_t)i * 1000ULL) == KIRA_CMIME_OK);
    }

    /* Ring must hold exactly 3 newest entries: entry-5 (age 0), entry-4 (age 1), entry-3 (age 2) */
    CHECK(kira_cmime_history_count(&hist) == 3U);

    const kira_cmime_offer_t *e0 = kira_cmime_history_get(&hist, 0U);
    const kira_cmime_offer_t *e1 = kira_cmime_history_get(&hist, 1U);
    const kira_cmime_offer_t *e2 = kira_cmime_history_get(&hist, 2U);
    CHECK(e0 != NULL && memcmp(e0->reps[0].data, "entry-5", 7U) == 0);
    CHECK(e1 != NULL && memcmp(e1->reps[0].data, "entry-4", 7U) == 0);
    CHECK(e2 != NULL && memcmp(e2->reps[0].data, "entry-3", 7U) == 0);
    CHECK(kira_cmime_history_get(&hist, 3U) == NULL);

    /* Serial numbers must be strictly increasing */
    CHECK(e0->serial > e1->serial && e1->serial > e2->serial);

    /* Replacing active sensitive offer with a normal offer cancels TTL expiration */
    kira_cmime_offer_t sec;
    kira_cmime_offer_init(&sec, 900U, KIRA_CMIME_SEL_CLIPBOARD);
    kira_cmime_offer_set_sensitive(&sec, 1);
    CHECK(kira_cmime_offer_add_mime(&sec, "text/plain", "otp-998877", 10U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer(&hist, &sec, 10000ULL) == KIRA_CMIME_OK);
    CHECK(hist.active_expires_ms == 40000ULL);
    CHECK(kira_cmime_history_count(&hist) == 3U);

    kira_cmime_offer_t norm;
    kira_cmime_offer_init(&norm, 901U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&norm, "text/plain", "entry-6", 7U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer(&hist, &norm, 12000ULL) == KIRA_CMIME_OK);
    CHECK(hist.active_expires_ms == 0ULL);
    CHECK(kira_cmime_tick(&hist, 999999ULL) == 0);
    CHECK(kira_cmime_get_active(&hist) != NULL);

    /* Clear all wipes active and ring */
    CHECK(kira_cmime_clear_all(&hist) == KIRA_CMIME_OK);
    CHECK(kira_cmime_get_active(&hist) == NULL);
    CHECK(kira_cmime_history_count(&hist) == 0U);
}

static void test_error_handling(void) {
    kira_cmime_history_t hist;
    CHECK(kira_cmime_history_init(NULL, 4U, 30000ULL) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_history_init(&hist, 0U, 30000ULL) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_history_init(&hist, KIRA_CMIME_MAX_HISTORY + 1U, 30000ULL) == KIRA_CMIME_ERR_ARGS);

    CHECK(kira_cmime_history_init(&hist, 4U, 30000ULL) == KIRA_CMIME_OK);
    kira_cmime_offer_t empty_offer;
    kira_cmime_offer_init(&empty_offer, 1U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_set_offer(&hist, &empty_offer, 100ULL) == KIRA_CMIME_ERR_ARGS);

    const char *prefs[] = {"text/plain"};
    const kira_cmime_rep_t *rep = NULL;
    CHECK(kira_cmime_negotiate_active(&hist, 100ULL, prefs, 1U, &rep) == KIRA_CMIME_ERR_EMPTY);
    CHECK(kira_cmime_tick(NULL, 100ULL) == KIRA_CMIME_ERR_ARGS);
}

/* -------------------------------------------------------------------------
 * RFC-W17-T2-B Regression Tests
 * ------------------------------------------------------------------------- */

static void test_strict_mime_validation_and_parameterized_hints(void) {
    kira_cmime_offer_t offer;
    kira_cmime_offer_init(&offer, 700U, KIRA_CMIME_SEL_CLIPBOARD);

    /* Reject spaces, wildcards, control chars, non-ASCII, and malformed type/subtype */
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain ", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/ plain", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain; charset=utf-8", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/*", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "*/*", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain\n", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/pl\x7Fin", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/pl\xC3\xA4in", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "plaintext", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "/plain", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain/extra", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain;", "x", 1U) == KIRA_CMIME_ERR_ARGS);
    CHECK(offer.rep_count == 0U);

    /* Parameterized KDE password manager hint must still be detected as sensitive */
    const char *pw = "ParamHint!Pass#99";
    CHECK(kira_cmime_offer_add_mime(&offer, "x-kde-passwordManagerHint;charset=utf-8", "secret", 6U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain;charset=utf-8", pw, strlen(pw)) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_is_sensitive(&offer) == 1);

    /* Wildcard negotiation must NEVER select parameterized hint pseudo-MIME */
    const char *any_prefs[] = {"*/*"};
    const kira_cmime_rep_t *chosen = kira_cmime_negotiate(&offer, any_prefs, 1U);
    CHECK(chosen != NULL);
    CHECK(strcmp(chosen->mime_type, "text/plain;charset=utf-8") == 0);

    /* Parameterized Kira sensitive hint must also be detected */
    kira_cmime_offer_t kira_sec;
    kira_cmime_offer_init(&kira_sec, 701U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&kira_sec, "application/x-kira-sensitive;level=high", "1", 1U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_is_sensitive(&kira_sec) == 1);
}

static void test_separate_primary_and_clipboard_slots(void) {
    kira_cmime_history_t hist;
    CHECK(kira_cmime_history_init(&hist, 4U, 30000ULL) == KIRA_CMIME_OK);

    /* Set CLIPBOARD offer */
    kira_cmime_offer_t clip_offer;
    kira_cmime_offer_init(&clip_offer, 100U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&clip_offer, "text/plain", "clipboard-payload", 17U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer(&hist, &clip_offer, 1000ULL) == KIRA_CMIME_OK);
    CHECK(kira_cmime_history_count(&hist) == 1U);

    /* Set PRIMARY (middle-click) offer: must NOT clobber CLIPBOARD or its history ring */
    kira_cmime_offer_t prim_offer;
    kira_cmime_offer_init(&prim_offer, 101U, KIRA_CMIME_SEL_PRIMARY);
    CHECK(kira_cmime_offer_add_mime(&prim_offer, "text/plain", "primary-highlight", 17U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer(&hist, &prim_offer, 2000ULL) == KIRA_CMIME_OK);

    const kira_cmime_offer_t *act_clip = kira_cmime_get_active(&hist);
    const kira_cmime_offer_t *act_prim = kira_cmime_get_active_for(&hist, KIRA_CMIME_SEL_PRIMARY);
    CHECK(act_clip != NULL);
    CHECK(act_prim != NULL);
    CHECK(memcmp(act_clip->reps[0].data, "clipboard-payload", 17U) == 0);
    CHECK(memcmp(act_prim->reps[0].data, "primary-highlight", 17U) == 0);
    CHECK(kira_cmime_history_count(&hist) == 1U);

    /* Clearing PRIMARY must leave CLIPBOARD intact */
    CHECK(kira_cmime_clear_active_for(&hist, KIRA_CMIME_SEL_PRIMARY) == KIRA_CMIME_OK);
    CHECK(kira_cmime_get_active_for(&hist, KIRA_CMIME_SEL_PRIMARY) == NULL);
    CHECK(kira_cmime_get_active(&hist) != NULL);
    CHECK(memcmp(kira_cmime_get_active(&hist)->reps[0].data, "clipboard-payload", 17U) == 0);

    /* Sensitive PRIMARY expires independently without touching CLIPBOARD */
    kira_cmime_offer_t prim_sec;
    kira_cmime_offer_init(&prim_sec, 102U, KIRA_CMIME_SEL_PRIMARY);
    CHECK(kira_cmime_offer_add_mime(&prim_sec, "x-kde-passwordManagerHint;charset=utf-8", "1", 1U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&prim_sec, "text/plain", "temp-token", 10U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer(&hist, &prim_sec, 5000ULL) == KIRA_CMIME_OK);
    CHECK(kira_cmime_tick(&hist, 35000ULL) == 1);
    CHECK(kira_cmime_get_active_for(&hist, KIRA_CMIME_SEL_PRIMARY) == NULL);
    CHECK(kira_cmime_get_active(&hist) != NULL);

    kira_cmime_history_destroy(&hist);
}

static void test_focus_serial_gating_and_untrusted_peer_barrier(void) {
    kira_cmime_history_t hist;
    CHECK(kira_cmime_history_init(&hist, 4U, 30000ULL) == KIRA_CMIME_OK);

    kira_cmime_offer_t offer;
    kira_cmime_offer_init(&offer, 500U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&offer, "text/plain", "hello-world", 11U) == KIRA_CMIME_OK);

    /* Unfocused client cannot set offer before compositor sets focus */
    CHECK(kira_cmime_set_offer_gated(&hist, &offer, 1000ULL, 10ULL) == KIRA_CMIME_ERR_UNFOCUSED);

    /* Focus PID 500 with input serial 10 */
    CHECK(kira_cmime_set_focus(&hist, 500U, 10ULL) == KIRA_CMIME_OK);

    /* Stale or zero serial must be rejected */
    CHECK(kira_cmime_set_offer_gated(&hist, &offer, 1000ULL, 0ULL) == KIRA_CMIME_ERR_STALE_SERIAL);
    CHECK(kira_cmime_set_offer_gated(&hist, &offer, 1000ULL, 9ULL) == KIRA_CMIME_ERR_STALE_SERIAL);

    /* Background PID 600 must be rejected even with current serial */
    kira_cmime_offer_t bg_offer;
    kira_cmime_offer_init(&bg_offer, 600U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&bg_offer, "text/plain", "spoof", 5U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer_gated(&hist, &bg_offer, 1000ULL, 10ULL) == KIRA_CMIME_ERR_UNFOCUSED);

    /* Focused PID 500 with valid serial succeeds */
    CHECK(kira_cmime_set_offer_gated(&hist, &offer, 1000ULL, 10ULL) == KIRA_CMIME_OK);

    /* Non-sensitive offer: focused trusted AND untrusted peers can paste; unfocused denied */
    const char *prefs[] = {"text/plain"};
    const kira_cmime_rep_t *rep = NULL;
    CHECK(kira_cmime_negotiate_active_for(&hist, KIRA_CMIME_SEL_CLIPBOARD, 600U,
                                          KIRA_CMIME_PEER_TRUSTED, 1500ULL,
                                          prefs, 1U, &rep) == KIRA_CMIME_ERR_UNFOCUSED);
    CHECK(rep == NULL);

    CHECK(kira_cmime_set_focus(&hist, 777U, 11ULL) == KIRA_CMIME_OK);
    CHECK(kira_cmime_negotiate_active_for(&hist, KIRA_CMIME_SEL_CLIPBOARD, 777U,
                                          KIRA_CMIME_PEER_UNTRUSTED, 1500ULL,
                                          prefs, 1U, &rep) == KIRA_CMIME_OK);
    CHECK(rep != NULL && memcmp(rep->data, "hello-world", 11U) == 0);

    /* Sensitive offer: Wine/Proton/sandboxed (KIRA_CMIME_PEER_UNTRUSTED) MUST be denied */
    CHECK(kira_cmime_set_focus(&hist, 500U, 12ULL) == KIRA_CMIME_OK);
    kira_cmime_offer_t sec_offer;
    kira_cmime_offer_init(&sec_offer, 500U, KIRA_CMIME_SEL_CLIPBOARD);
    CHECK(kira_cmime_offer_add_mime(&sec_offer, "x-kde-passwordManagerHint;charset=utf-8", "secret", 6U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_offer_add_mime(&sec_offer, "text/plain", "VaultMasterKey!", 15U) == KIRA_CMIME_OK);
    CHECK(kira_cmime_set_offer_gated(&hist, &sec_offer, 2000ULL, 12ULL) == KIRA_CMIME_OK);

    /* Focus switches to Wine/Proton peer PID 888 */
    CHECK(kira_cmime_set_focus(&hist, 888U, 13ULL) == KIRA_CMIME_OK);
    rep = NULL;
    CHECK(kira_cmime_negotiate_active_for(&hist, KIRA_CMIME_SEL_CLIPBOARD, 888U,
                                          KIRA_CMIME_PEER_UNTRUSTED, 2500ULL,
                                          prefs, 1U, &rep) == KIRA_CMIME_ERR_DENIED);
    CHECK(rep == NULL);

    /* Focus switches to trusted native peer PID 999: succeeds before TTL */
    CHECK(kira_cmime_set_focus(&hist, 999U, 14ULL) == KIRA_CMIME_OK);
    CHECK(kira_cmime_negotiate_active_for(&hist, KIRA_CMIME_SEL_CLIPBOARD, 999U,
                                          KIRA_CMIME_PEER_TRUSTED, 2500ULL,
                                          prefs, 1U, &rep) == KIRA_CMIME_OK);
    CHECK(rep != NULL && memcmp(rep->data, "VaultMasterKey!", 15U) == 0);

    /* After TTL (t = 32,000 ms), even trusted peer gets KIRA_CMIME_ERR_EXPIRED */
    rep = NULL;
    CHECK(kira_cmime_negotiate_active_for(&hist, KIRA_CMIME_SEL_CLIPBOARD, 999U,
                                          KIRA_CMIME_PEER_TRUSTED, 32000ULL,
                                          prefs, 1U, &rep) == KIRA_CMIME_ERR_EXPIRED);
    CHECK(rep == NULL);

    kira_cmime_history_destroy(&hist);
}

int main(void) {
    test_multi_mime_offer_container();
    test_preference_ranked_negotiation();
    test_sensitive_hint_and_privacy_autoclear();
    test_bounded_history_ring_wraparound();
    test_error_handling();
    test_strict_mime_validation_and_parameterized_hints();
    test_separate_primary_and_clipboard_slots();
    test_focus_serial_gating_and_untrusted_peer_barrier();

    printf("PASS: test_clipboard_mime (%d checks)\n", g_checks_passed);
    return 0;
}
