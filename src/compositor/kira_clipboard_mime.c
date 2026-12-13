#include "kira_clipboard_mime.h"

#include <string.h>

/* -------------------------------------------------------------------------
 * Internal ASCII & MIME matching helpers (locale-independent, pure C11)
 * ------------------------------------------------------------------------- */

static unsigned char cmime_tolower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return c;
}

static int cmime_strcasecmp(const char *a, const char *b) {
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = cmime_tolower((unsigned char)*a);
        unsigned char cb = cmime_tolower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)cmime_tolower((unsigned char)*a) -
           (int)cmime_tolower((unsigned char)*b);
}

static int cmime_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        unsigned char ca = cmime_tolower((unsigned char)a[i]);
        unsigned char cb = cmime_tolower((unsigned char)b[i]);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        if (ca == '\0') {
            return 0;
        }
    }
    return 0;
}

static size_t cmime_base_len(const char *mime) {
    size_t len = 0U;
    while (mime[len] != '\0' && mime[len] != ';') {
        len++;
    }
    while (len > 0U && (mime[len - 1U] == ' ' || mime[len - 1U] == '\t')) {
        len--;
    }
    return len;
}

static int cmime_base_equals_ci(const char *mime, const char *target) {
    if (!mime || !target) {
        return 0;
    }
    size_t base_len   = cmime_base_len(mime);
    size_t target_len = strlen(target);
    if (base_len != target_len) {
        return 0;
    }
    return cmime_strncasecmp(mime, target, base_len) == 0 ? 1 : 0;
}

static int cmime_is_hint_mime(const char *mime) {
    if (!mime) {
        return 0;
    }
    if (cmime_base_equals_ci(mime, KIRA_CMIME_HINT_KDE_PASSWORD)) {
        return 1;
    }
    if (cmime_base_equals_ci(mime, KIRA_CMIME_HINT_KIRA_SENSITIVE)) {
        return 1;
    }
    return 0;
}

static int cmime_payload_equals_ci(const uint8_t *data, size_t len, const char *lit) {
    size_t lit_len = strlen(lit);
    /* Trim trailing NUL or whitespace/newlines commonly emitted by password managers */
    while (len > 0U && (data[len - 1U] == 0U || data[len - 1U] == '\n' ||
                        data[len - 1U] == '\r' || data[len - 1U] == ' ')) {
        len--;
    }
    if (len != lit_len) {
        return 0;
    }
    for (size_t i = 0U; i < len; i++) {
        if (cmime_tolower(data[i]) != cmime_tolower((unsigned char)lit[i])) {
            return 0;
        }
    }
    return 1;
}

static int cmime_is_token_char(unsigned char c) {
    if ((c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
        (c >= (unsigned char)'a' && c <= (unsigned char)'z') ||
        (c >= (unsigned char)'0' && c <= (unsigned char)'9')) {
        return 1;
    }
    switch (c) {
        case '-':
        case '.':
        case '+':
        case '_':
        case '!':
        case '#':
        case '$':
        case '&':
        case '^':
            return 1;
        default:
            return 0;
    }
}

/*
 * Strict RFC-W17-T2-B MIME validation:
 *  - Rejects spaces, wildcards ('*'), control chars (< 0x20, 0x7F), and non-ASCII (>= 0x80).
 *  - Enforces strict `type/subtype` token structure (with explicit exception for
 *    the standard Wayland/KDE pseudo-MIME `x-kde-passwordManagerHint`).
 *  - Validates optional `;key=value` parameters when present.
 */
static int cmime_is_valid_mime_name(const char *mime) {
    if (!mime || mime[0] == '\0') {
        return 0;
    }

    size_t len = 0U;
    while (mime[len] != '\0') {
        unsigned char c = (unsigned char)mime[len];
        if (c <= 0x20U || c >= 0x7FU || c == (unsigned char)'*') {
            return 0;
        }
        len++;
        if (len >= KIRA_CMIME_MAX_MIME_LEN) {
            return 0;
        }
    }

    size_t base_len = 0U;
    while (base_len < len && mime[base_len] != ';') {
        base_len++;
    }
    if (base_len == 0U) {
        return 0;
    }

    /* Allow the standard Wayland/KDE password manager hint pseudo-MIME */
    if (!cmime_base_equals_ci(mime, KIRA_CMIME_HINT_KDE_PASSWORD)) {
        size_t slash_pos   = base_len;
        size_t slash_count = 0U;
        for (size_t i = 0U; i < base_len; i++) {
            unsigned char c = (unsigned char)mime[i];
            if (c == (unsigned char)'/') {
                slash_pos = i;
                slash_count++;
            } else if (!cmime_is_token_char(c)) {
                return 0;
            }
        }
        if (slash_count != 1U || slash_pos == 0U || slash_pos + 1U >= base_len) {
            return 0;
        }
    }

    /* Validate optional `;key=value` parameter segments */
    size_t pos = base_len;
    while (pos < len) {
        if (mime[pos] != ';') {
            return 0;
        }
        pos++; /* skip ';' */
        size_t key_start = pos;
        while (pos < len && mime[pos] != '=' && mime[pos] != ';') {
            if (!cmime_is_token_char((unsigned char)mime[pos])) {
                return 0;
            }
            pos++;
        }
        if (pos == key_start || pos >= len || mime[pos] != '=') {
            return 0;
        }
        pos++; /* skip '=' */
        size_t val_start = pos;
        while (pos < len && mime[pos] != ';') {
            unsigned char c = (unsigned char)mime[pos];
            if (c == (unsigned char)'=' || c <= 0x20U || c >= 0x7FU || c == (unsigned char)'*') {
                return 0;
            }
            pos++;
        }
        if (pos == val_start) {
            return 0;
        }
    }

    return 1;
}

static int cmime_is_valid_selection(kira_cmime_selection_kind_t selection) {
    return (selection == KIRA_CMIME_SEL_CLIPBOARD ||
            selection == KIRA_CMIME_SEL_PRIMARY) ? 1 : 0;
}

static int cmime_is_valid_peer_class(kira_cmime_peer_class_t peer_class) {
    return (peer_class == KIRA_CMIME_PEER_TRUSTED ||
            peer_class == KIRA_CMIME_PEER_UNTRUSTED) ? 1 : 0;
}

/*
 * Match a single preferred MIME pattern against an offered MIME type.
 * Match quality levels:
 *   3 = exact case-insensitive match
 *   2 = base-type match (preferred has no ';', matches offered base before ';')
 *   1 = wildcard match (subtype or full wildcard, excluding privacy-hint pseudo-MIMEs)
 *   0 = no match
 */
static int cmime_match_score(const char *offered, const char *preferred) {
    if (!offered || !preferred || offered[0] == '\0' || preferred[0] == '\0') {
        return 0;
    }

    /* 1. Exact case-insensitive match */
    if (cmime_strcasecmp(offered, preferred) == 0) {
        return 3;
    }

    /* 2. Base-type match when preferred omits parameters (e.g. "text/plain" -> "text/plain;charset=utf-8") */
    if (strchr(preferred, ';') == NULL && strchr(preferred, '*') == NULL) {
        size_t off_base = cmime_base_len(offered);
        size_t pref_len = strlen(preferred);
        if (off_base == pref_len && cmime_strncasecmp(offered, preferred, pref_len) == 0) {
            return 2;
        }
    }

    /* 3. Wildcard matching (never match privacy-hint pseudo-MIMEs) */
    if (cmime_is_hint_mime(offered)) {
        return 0;
    }

    if (strcmp(preferred, "*/*") == 0) {
        return 1;
    }

    const char *slash = strchr(preferred, '/');
    if (slash != NULL && strcmp(slash, "/*") == 0) {
        size_t prefix_len = (size_t)(slash - preferred) + 1U; /* includes '/' */
        if (cmime_strncasecmp(offered, preferred, prefix_len) == 0) {
            return 1;
        }
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * Public API: Secure wipe
 * ------------------------------------------------------------------------- */

void kira_cmime_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
}

/* -------------------------------------------------------------------------
 * Public API: Offer lifecycle & manipulation
 * ------------------------------------------------------------------------- */

void kira_cmime_offer_init(kira_cmime_offer_t *offer,
                           uint32_t source_pid,
                           kira_cmime_selection_kind_t selection) {
    if (!offer) {
        return;
    }
    kira_cmime_secure_zero(offer, sizeof(*offer));
    offer->source_pid = source_pid;
    offer->selection  = selection;
}

void kira_cmime_offer_clear(kira_cmime_offer_t *offer) {
    if (!offer) {
        return;
    }
    kira_cmime_secure_zero(offer, sizeof(*offer));
}

int kira_cmime_offer_add_mime(kira_cmime_offer_t *offer,
                              const char *mime_type,
                              const void *data,
                              size_t data_len) {
    if (!offer || !cmime_is_valid_mime_name(mime_type)) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (data_len > 0U && !data) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (data_len > KIRA_CMIME_MAX_PAYLOAD_SIZE) {
        return KIRA_CMIME_ERR_TOO_LARGE;
    }
    if (offer->rep_count >= KIRA_CMIME_MAX_OFFER_MIMES) {
        return KIRA_CMIME_ERR_FULL;
    }

    /* Prevent duplicate MIME entries in the same offer */
    for (uint8_t i = 0U; i < offer->rep_count; i++) {
        if (cmime_strcasecmp(offer->reps[i].mime_type, mime_type) == 0) {
            return KIRA_CMIME_ERR_DUPLICATE;
        }
    }

    kira_cmime_rep_t *slot = &offer->reps[offer->rep_count];
    size_t mlen = strlen(mime_type);
    memcpy(slot->mime_type, mime_type, mlen + 1U);
    if (data_len > 0U) {
        memcpy(slot->data, data, data_len);
    }
    slot->data_len = data_len;
    offer->rep_count++;

    /* Automatic sensitivity detection via base-MIME matching (strips `;parameters`) */
    if (cmime_base_equals_ci(mime_type, KIRA_CMIME_HINT_KDE_PASSWORD)) {
        if (data_len == 0U ||
            cmime_payload_equals_ci(slot->data, slot->data_len, "secret") ||
            cmime_payload_equals_ci(slot->data, slot->data_len, "1") ||
            cmime_payload_equals_ci(slot->data, slot->data_len, "true")) {
            offer->sensitive = 1U;
        }
    } else if (cmime_base_equals_ci(mime_type, KIRA_CMIME_HINT_KIRA_SENSITIVE)) {
        offer->sensitive = 1U;
    }

    return KIRA_CMIME_OK;
}

void kira_cmime_offer_set_sensitive(kira_cmime_offer_t *offer, int sensitive) {
    if (!offer) {
        return;
    }
    offer->sensitive = sensitive ? 1U : 0U;
}

int kira_cmime_offer_is_sensitive(const kira_cmime_offer_t *offer) {
    if (!offer) {
        return 0;
    }
    return offer->sensitive ? 1 : 0;
}

const kira_cmime_rep_t *kira_cmime_offer_find_mime(const kira_cmime_offer_t *offer,
                                                   const char *mime_type) {
    if (!offer || !mime_type || mime_type[0] == '\0') {
        return NULL;
    }
    for (uint8_t i = 0U; i < offer->rep_count; i++) {
        if (cmime_strcasecmp(offer->reps[i].mime_type, mime_type) == 0) {
            return &offer->reps[i];
        }
    }
    return NULL;
}

int kira_cmime_offer_has_mime(const kira_cmime_offer_t *offer,
                              const char *mime_type) {
    return kira_cmime_offer_find_mime(offer, mime_type) != NULL ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Public API: Preference-ranked MIME negotiation
 * ------------------------------------------------------------------------- */

int kira_cmime_negotiate_index(const kira_cmime_offer_t *offer,
                               const char *const *preferred_mimes,
                               size_t count,
                               size_t *out_offer_idx,
                               size_t *out_pref_idx) {
    if (!offer || !preferred_mimes || count == 0U) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (offer->rep_count == 0U) {
        return KIRA_CMIME_ERR_NO_MATCH;
    }

    /* Strict preference-rank order: first preferred MIME that matches wins.
     * Within a single preferred MIME (e.g. "text/plain"), choose the highest
     * match score (exact > base-type > wildcard). */
    for (size_t p = 0U; p < count; p++) {
        const char *pref = preferred_mimes[p];
        if (!pref || pref[0] == '\0') {
            continue;
        }

        int best_score = 0;
        size_t best_idx = 0U;

        for (uint8_t i = 0U; i < offer->rep_count; i++) {
            int score = cmime_match_score(offer->reps[i].mime_type, pref);
            if (score > best_score) {
                best_score = score;
                best_idx = (size_t)i;
                if (score == 3) {
                    break; /* Exact match cannot be beaten */
                }
            }
        }

        if (best_score > 0) {
            if (out_offer_idx) {
                *out_offer_idx = best_idx;
            }
            if (out_pref_idx) {
                *out_pref_idx = p;
            }
            return KIRA_CMIME_OK;
        }
    }

    return KIRA_CMIME_ERR_NO_MATCH;
}

const kira_cmime_rep_t *kira_cmime_negotiate(const kira_cmime_offer_t *offer,
                                             const char *const *preferred_mimes,
                                             size_t count) {
    size_t offer_idx = 0U;
    if (kira_cmime_negotiate_index(offer, preferred_mimes, count, &offer_idx, NULL) != KIRA_CMIME_OK) {
        return NULL;
    }
    return &offer->reps[offer_idx];
}

/* -------------------------------------------------------------------------
 * Public API: Bounded history ring & privacy auto-clear engine
 * ------------------------------------------------------------------------- */

int kira_cmime_history_init(kira_cmime_history_t *hist,
                            uint32_t capacity,
                            uint64_t sensitive_ttl_ms) {
    if (!hist || capacity == 0U || capacity > KIRA_CMIME_MAX_HISTORY) {
        return KIRA_CMIME_ERR_ARGS;
    }
    kira_cmime_secure_zero(hist, sizeof(*hist));
    hist->ring_capacity    = capacity;
    hist->sensitive_ttl_ms = sensitive_ttl_ms;
    return KIRA_CMIME_OK;
}

void kira_cmime_history_destroy(kira_cmime_history_t *hist) {
    if (!hist) {
        return;
    }
    kira_cmime_secure_zero(hist, sizeof(*hist));
}

static uint64_t cmime_compute_expires_ms(uint64_t now_ms, uint64_t ttl_ms) {
    if (ttl_ms == 0ULL) {
        return 0ULL;
    }
    if (UINT64_MAX - now_ms < ttl_ms) {
        return UINT64_MAX;
    }
    return now_ms + ttl_ms;
}

int kira_cmime_set_offer(kira_cmime_history_t *hist,
                         const kira_cmime_offer_t *offer,
                         uint64_t now_ms) {
    if (!hist || !offer || hist->ring_capacity == 0U ||
        hist->ring_capacity > KIRA_CMIME_MAX_HISTORY) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (offer->rep_count == 0U || offer->rep_count > KIRA_CMIME_MAX_OFFER_MIMES) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (!cmime_is_valid_selection(offer->selection)) {
        return KIRA_CMIME_ERR_ARGS;
    }

    if (offer->selection == KIRA_CMIME_SEL_PRIMARY) {
        /* Independent PRIMARY slot: middle-click selection never clobbers CLIPBOARD */
        if (hist->has_primary_active) {
            kira_cmime_offer_clear(&hist->primary_active);
        }

        hist->next_serial++;
        hist->primary_active            = *offer;
        hist->primary_active.serial     = hist->next_serial;
        hist->primary_active.created_ms = now_ms;
        hist->has_primary_active        = 1U;
        hist->stats_offers_accepted++;

        if (hist->primary_active.sensitive) {
            hist->stats_sensitive_blocked++;
            hist->primary_expires_ms = cmime_compute_expires_ms(now_ms, hist->sensitive_ttl_ms);
        } else {
            hist->primary_expires_ms = 0ULL;
        }
        return KIRA_CMIME_OK;
    }

    /* Securely wipe any prior active CLIPBOARD selection (especially if sensitive) */
    if (hist->has_active) {
        kira_cmime_offer_clear(&hist->active);
    }

    hist->next_serial++;
    hist->active            = *offer;
    hist->active.serial     = hist->next_serial;
    hist->active.created_ms = now_ms;
    hist->has_active        = 1U;
    hist->stats_offers_accepted++;

    if (hist->active.sensitive) {
        /* Exclude sensitive/password offers from persistent history ring */
        hist->stats_sensitive_blocked++;
        hist->active_expires_ms = cmime_compute_expires_ms(now_ms, hist->sensitive_ttl_ms);
    } else {
        hist->active_expires_ms = 0ULL;

        /* Push into bounded history ring (securely overwriting evicted slot) */
        kira_cmime_offer_t *dst = &hist->ring[hist->ring_write_idx];
        kira_cmime_offer_clear(dst);
        *dst = hist->active;

        hist->ring_write_idx = (hist->ring_write_idx + 1U) % hist->ring_capacity;
        if (hist->ring_count < hist->ring_capacity) {
            hist->ring_count++;
        }
    }

    return KIRA_CMIME_OK;
}

int kira_cmime_set_focus(kira_cmime_history_t *hist,
                         uint32_t focused_pid,
                         uint64_t input_serial) {
    if (!hist) {
        return KIRA_CMIME_ERR_ARGS;
    }
    hist->focused_pid = focused_pid;
    if (input_serial > hist->last_input_serial) {
        hist->last_input_serial = input_serial;
    }
    return KIRA_CMIME_OK;
}

int kira_cmime_set_offer_gated(kira_cmime_history_t *hist,
                               const kira_cmime_offer_t *offer,
                               uint64_t now_ms,
                               uint64_t input_serial) {
    if (!hist || !offer || hist->ring_capacity == 0U ||
        hist->ring_capacity > KIRA_CMIME_MAX_HISTORY) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (offer->rep_count == 0U || offer->rep_count > KIRA_CMIME_MAX_OFFER_MIMES) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (!cmime_is_valid_selection(offer->selection)) {
        return KIRA_CMIME_ERR_ARGS;
    }

    /* Enforce keyboard/pointer focus ownership */
    if (hist->focused_pid == 0U || offer->source_pid == 0U ||
        offer->source_pid != hist->focused_pid) {
        hist->stats_focus_denied++;
        return KIRA_CMIME_ERR_UNFOCUSED;
    }

    /* Enforce non-zero, non-stale compositor input serial */
    if (input_serial == 0ULL || input_serial < hist->last_input_serial) {
        hist->stats_focus_denied++;
        return KIRA_CMIME_ERR_STALE_SERIAL;
    }

    int rc = kira_cmime_set_offer(hist, offer, now_ms);
    if (rc == KIRA_CMIME_OK && input_serial > hist->last_input_serial) {
        hist->last_input_serial = input_serial;
    }
    return rc;
}

int kira_cmime_tick(kira_cmime_history_t *hist, uint64_t now_ms) {
    if (!hist) {
        return KIRA_CMIME_ERR_ARGS;
    }
    int expired = 0;

    if (hist->has_active && hist->active.sensitive &&
        hist->active_expires_ms > 0ULL && now_ms >= hist->active_expires_ms) {
        kira_cmime_offer_clear(&hist->active);
        hist->has_active        = 0U;
        hist->active_expires_ms = 0ULL;
        hist->stats_sensitive_expired++;
        expired++;
    }

    if (hist->has_primary_active && hist->primary_active.sensitive &&
        hist->primary_expires_ms > 0ULL && now_ms >= hist->primary_expires_ms) {
        kira_cmime_offer_clear(&hist->primary_active);
        hist->has_primary_active = 0U;
        hist->primary_expires_ms = 0ULL;
        hist->stats_sensitive_expired++;
        expired++;
    }

    return expired;
}

const kira_cmime_offer_t *kira_cmime_get_active(const kira_cmime_history_t *hist) {
    return kira_cmime_get_active_for(hist, KIRA_CMIME_SEL_CLIPBOARD);
}

const kira_cmime_offer_t *kira_cmime_get_active_for(const kira_cmime_history_t *hist,
                                                    kira_cmime_selection_kind_t selection) {
    if (!hist || !cmime_is_valid_selection(selection)) {
        return NULL;
    }
    if (selection == KIRA_CMIME_SEL_PRIMARY) {
        return hist->has_primary_active ? &hist->primary_active : NULL;
    }
    return hist->has_active ? &hist->active : NULL;
}

const kira_cmime_offer_t *kira_cmime_history_get(const kira_cmime_history_t *hist,
                                                 uint32_t age_index) {
    if (!hist || hist->ring_capacity == 0U || age_index >= hist->ring_count) {
        return NULL;
    }
    /* ring_write_idx points one past the newest item */
    uint32_t offset = age_index + 1U;
    uint32_t idx = (hist->ring_write_idx + hist->ring_capacity - offset) % hist->ring_capacity;
    return &hist->ring[idx];
}

uint32_t kira_cmime_history_count(const kira_cmime_history_t *hist) {
    if (!hist) {
        return 0U;
    }
    return hist->ring_count;
}

int kira_cmime_clear_active(kira_cmime_history_t *hist) {
    return kira_cmime_clear_active_for(hist, KIRA_CMIME_SEL_CLIPBOARD);
}

int kira_cmime_clear_active_for(kira_cmime_history_t *hist,
                                kira_cmime_selection_kind_t selection) {
    if (!hist || !cmime_is_valid_selection(selection)) {
        return KIRA_CMIME_ERR_ARGS;
    }
    if (selection == KIRA_CMIME_SEL_PRIMARY) {
        kira_cmime_offer_clear(&hist->primary_active);
        hist->has_primary_active = 0U;
        hist->primary_expires_ms = 0ULL;
    } else {
        kira_cmime_offer_clear(&hist->active);
        hist->has_active        = 0U;
        hist->active_expires_ms = 0ULL;
    }
    return KIRA_CMIME_OK;
}

int kira_cmime_clear_all(kira_cmime_history_t *hist) {
    if (!hist) {
        return KIRA_CMIME_ERR_ARGS;
    }
    kira_cmime_clear_active_for(hist, KIRA_CMIME_SEL_CLIPBOARD);
    kira_cmime_clear_active_for(hist, KIRA_CMIME_SEL_PRIMARY);
    for (uint32_t i = 0U; i < KIRA_CMIME_MAX_HISTORY; i++) {
        kira_cmime_offer_clear(&hist->ring[i]);
    }
    hist->ring_write_idx = 0U;
    hist->ring_count     = 0U;
    return KIRA_CMIME_OK;
}

int kira_cmime_negotiate_active(const kira_cmime_history_t *hist,
                                uint64_t now_ms,
                                const char *const *preferred_mimes,
                                size_t count,
                                const kira_cmime_rep_t **out_rep) {
    if (!hist || !preferred_mimes || count == 0U || !out_rep) {
        return KIRA_CMIME_ERR_ARGS;
    }
    *out_rep = NULL;
    if (!hist->has_active) {
        return KIRA_CMIME_ERR_EMPTY;
    }
    if (hist->active.sensitive && hist->active_expires_ms > 0ULL &&
        now_ms >= hist->active_expires_ms) {
        return KIRA_CMIME_ERR_EXPIRED;
    }
    const kira_cmime_rep_t *rep = kira_cmime_negotiate(&hist->active, preferred_mimes, count);
    if (!rep) {
        return KIRA_CMIME_ERR_NO_MATCH;
    }
    *out_rep = rep;
    return KIRA_CMIME_OK;
}

int kira_cmime_negotiate_active_for(const kira_cmime_history_t *hist,
                                    kira_cmime_selection_kind_t selection,
                                    uint32_t requester_pid,
                                    kira_cmime_peer_class_t peer_class,
                                    uint64_t now_ms,
                                    const char *const *preferred_mimes,
                                    size_t count,
                                    const kira_cmime_rep_t **out_rep) {
    if (!hist || !preferred_mimes || count == 0U || !out_rep ||
        !cmime_is_valid_selection(selection) ||
        !cmime_is_valid_peer_class(peer_class)) {
        return KIRA_CMIME_ERR_ARGS;
    }
    *out_rep = NULL;

    /* Focus gate: background/unfocused peers cannot snoop active selections */
    if (hist->focused_pid == 0U || requester_pid == 0U ||
        requester_pid != hist->focused_pid) {
        return KIRA_CMIME_ERR_UNFOCUSED;
    }

    const kira_cmime_offer_t *slot = NULL;
    uint64_t expires_ms = 0ULL;
    if (selection == KIRA_CMIME_SEL_PRIMARY) {
        if (!hist->has_primary_active) {
            return KIRA_CMIME_ERR_EMPTY;
        }
        slot       = &hist->primary_active;
        expires_ms = hist->primary_expires_ms;
    } else {
        if (!hist->has_active) {
            return KIRA_CMIME_ERR_EMPTY;
        }
        slot       = &hist->active;
        expires_ms = hist->active_expires_ms;
    }

    /* Defense-in-depth TTL expiration check */
    if (slot->sensitive && expires_ms > 0ULL && now_ms >= expires_ms) {
        return KIRA_CMIME_ERR_EXPIRED;
    }

    /* Sensitive privacy barrier: deny Wine/Proton/sandboxed peers */
    if (slot->sensitive && peer_class == KIRA_CMIME_PEER_UNTRUSTED) {
        return KIRA_CMIME_ERR_DENIED;
    }

    const kira_cmime_rep_t *rep = kira_cmime_negotiate(slot, preferred_mimes, count);
    if (!rep) {
        return KIRA_CMIME_ERR_NO_MATCH;
    }
    *out_rep = rep;
    return KIRA_CMIME_OK;
}
