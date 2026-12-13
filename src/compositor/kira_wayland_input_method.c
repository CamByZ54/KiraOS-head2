#include "kira_wayland_input_method.h"

#include <ctype.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Secure Memory Scrubbing (N42 KiraSecureIME)
 * ------------------------------------------------------------------------- */

void kira_ime_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0U) {
        return;
    }
#if defined(__USE_MISC) && \
    ((defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || \
     defined(__OpenBSD__) || defined(__FreeBSD__))
    explicit_bzero(ptr, len);
#else
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len-- > 0U) {
        *p++ = 0U;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

/* -------------------------------------------------------------------------
 * Internal Helpers: Event Queue & Composition Reset
 * ------------------------------------------------------------------------- */

static void kira_ime_push_event(kira_ime_context_t *ctx, const kira_ime_event_t *ev) {
    if (!ctx || !ev) {
        return;
    }
    if (ctx->event_count == KIRA_IME_EVENT_QUEUE_CAP) {
        ctx->event_head = (ctx->event_head + 1U) % KIRA_IME_EVENT_QUEUE_CAP;
        ctx->event_count--;
        ctx->dropped_events++;
    }
    size_t tail = (ctx->event_head + ctx->event_count) % KIRA_IME_EVENT_QUEUE_CAP;
    ctx->events[tail] = *ev;
    ctx->event_count++;

    if (ctx->event_cb) {
        ctx->event_cb(ev, ctx->event_cb_user_data);
    }
}

static void kira_ime_emit_done(kira_ime_context_t *ctx) {
    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_DONE;
    ev.surface_id = ctx->focused_surface_id;
    ev.serial = ctx->commit_serial;
    kira_ime_push_event(ctx, &ev);
}

static void kira_ime_emit_preedit(kira_ime_context_t *ctx,
                                  const char *text,
                                  int32_t cursor_begin,
                                  int32_t cursor_end) {
    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_PREEDIT_STRING;
    ev.surface_id = ctx->focused_surface_id;
    ev.serial = ctx->commit_serial;
    ev.cursor_begin = cursor_begin;
    ev.cursor_end = cursor_end;
    if (text && text[0] != '\0') {
        size_t len = strlen(text);
        if (len >= KIRA_IME_PREEDIT_MAX) {
            len = KIRA_IME_PREEDIT_MAX - 1U;
        }
        memcpy(ev.text, text, len);
        ev.text[len] = '\0';
    }
    kira_ime_push_event(ctx, &ev);
    kira_ime_secure_zero(&ev, sizeof(ev));
}

static void kira_ime_emit_commit_string(kira_ime_context_t *ctx, const char *text) {
    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_COMMIT_STRING;
    ev.surface_id = ctx->focused_surface_id;
    ev.serial = ctx->commit_serial;
    if (text && text[0] != '\0') {
        size_t len = strlen(text);
        if (len >= KIRA_IME_PREEDIT_MAX) {
            len = KIRA_IME_PREEDIT_MAX - 1U;
        }
        memcpy(ev.text, text, len);
        ev.text[len] = '\0';

        size_t clen = len;
        if (clen >= KIRA_IME_COMMIT_MAX) {
            clen = KIRA_IME_COMMIT_MAX - 1U;
        }
        if (kira_ime_is_composition_inhibited(ctx)) {
            kira_ime_secure_zero(ctx->last_commit_string, sizeof(ctx->last_commit_string));
        } else {
            memcpy(ctx->last_commit_string, text, clen);
            ctx->last_commit_string[clen] = '\0';
        }
        ctx->total_commits++;
    }
    kira_ime_push_event(ctx, &ev);
    kira_ime_secure_zero(&ev, sizeof(ev));
}

static void kira_ime_reset_client_state_defaults(kira_ime_client_state_t *st, bool enabled) {
    kira_ime_secure_zero(st, sizeof(*st));
    st->enabled = enabled;
    st->text_change_cause = KIRA_IME_CHANGE_CAUSE_INPUT_METHOD;
    st->content_hint = KIRA_IME_HINT_NONE;
    st->content_purpose = KIRA_IME_PURPOSE_NORMAL;
}

static void kira_ime_clear_composition_local(kira_ime_composition_t *comp) {
    kira_ime_secure_zero(comp, sizeof(*comp));
}

/* -------------------------------------------------------------------------
 * Strict UTF-8 Validation & Boundary Utilities (RFC 3629)
 * ------------------------------------------------------------------------- */

bool kira_ime_utf8_validate(const char *str, size_t len) {
    if (!str && len > 0U) {
        return false;
    }
    size_t i = 0U;
    while (i < len) {
        unsigned char c0 = (unsigned char)str[i];
        if (c0 <= 0x7FU) {
            i += 1U;
        } else if (c0 >= 0xC2U && c0 <= 0xDFU) {
            if (i + 1U >= len) {
                return false;
            }
            unsigned char c1 = (unsigned char)str[i + 1U];
            if ((c1 & 0xC0U) != 0x80U) {
                return false;
            }
            i += 2U;
        } else if (c0 >= 0xE0U && c0 <= 0xEFU) {
            if (i + 2U >= len) {
                return false;
            }
            unsigned char c1 = (unsigned char)str[i + 1U];
            unsigned char c2 = (unsigned char)str[i + 2U];
            if ((c1 & 0xC0U) != 0x80U || (c2 & 0xC0U) != 0x80U) {
                return false;
            }
            if (c0 == 0xE0U && c1 < 0xA0U) {
                return false; /* overlong */
            }
            if (c0 == 0xEDU && c1 >= 0xA0U) {
                return false; /* UTF-16 surrogate U+D800..U+DFFF */
            }
            i += 3U;
        } else if (c0 >= 0xF0U && c0 <= 0xF4U) {
            if (i + 3U >= len) {
                return false;
            }
            unsigned char c1 = (unsigned char)str[i + 1U];
            unsigned char c2 = (unsigned char)str[i + 2U];
            unsigned char c3 = (unsigned char)str[i + 3U];
            if ((c1 & 0xC0U) != 0x80U ||
                (c2 & 0xC0U) != 0x80U ||
                (c3 & 0xC0U) != 0x80U) {
                return false;
            }
            if (c0 == 0xF0U && c1 < 0x90U) {
                return false; /* overlong */
            }
            if (c0 == 0xF4U && c1 > 0x8FU) {
                return false; /* > U+10FFFF */
            }
            i += 4U;
        } else {
            return false;
        }
    }
    return true;
}

bool kira_ime_utf8_is_boundary(const char *str, size_t len, size_t byte_offset) {
    if (!str && len > 0U) {
        return false;
    }
    if (byte_offset > len) {
        return false;
    }
    if (byte_offset == 0U || byte_offset == len) {
        return true;
    }
    unsigned char b = (unsigned char)str[byte_offset];
    return (b & 0xC0U) != 0x80U;
}

size_t kira_ime_utf8_char_count(const char *str, size_t len) {
    if (!str || len == 0U) {
        return 0U;
    }
    size_t count = 0U;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char b = (unsigned char)str[i];
        if ((b & 0xC0U) != 0x80U) {
            count++;
        }
    }
    return count;
}

/* -------------------------------------------------------------------------
 * Hindi / Devanagari Phonetic Lexicon & Rule-Based Transliterator
 * ------------------------------------------------------------------------- */

typedef struct {
    const char *latin;
    const char *devanagari;
} kira_ime_lex_entry_t;

static const kira_ime_lex_entry_t k_hindi_lexicon[] = {
    { "namaste",    "नमस्ते" },
    { "namaskar",   "नमस्कार" },
    { "bharat",     "भारत" },
    { "bharatiya",  "भारतीय" },
    { "kira",       "कीरा" },
    { "kira",       "किरा" },
    { "kiraos",     "कीराओएस" },
    { "shukriya",   "शुक्रिया" },
    { "dhanyavaad", "धन्यवाद" },
    { "dhanyavad",  "धन्यवाद" },
    { "swagat",     "स्वागत" },
    { "hindi",      "हिंदी" },
    { "hindi",      "हिन्दी" },
    { "lucknow",    "लखनऊ" },
    { "dilli",      "दिल्ली" },
    { "delhi",      "दिल्ली" },
    { "mumbai",     "मुंबई" },
    { "mitra",      "मित्र" },
    { "dost",       "दोस्त" },
    { "pyar",       "प्यार" },
    { "shanti",     "शांति" },
    { "gyaan",      "ज्ञान" },
    { "gyan",       "ज्ञान" },
    { "vigyan",     "विज्ञान" },
    { "sangeet",    "संगीत" },
    { "samay",      "समय" },
    { "desh",       "देश" },
    { "bhasha",     "भाषा" },
    { "suraj",      "सूरज" },
    { "chand",      "चाँद" },
    { "paani",      "पानी" },
    { "pani",       "पानी" },
    { "chai",       "चाय" },
    { "khana",      "खाना" },
    { "ghar",       "घर" },
    { "kamal",      "कमल" },
    { "kya",        "क्या" },
    { "kaise",      "कैसे" },
    { "theek",      "ठीक" },
    { "accha",      "अच्छा" },
    { "achha",      "अच्छा" },
    { "bahut",      "बहुत" },
    { "aap",        "आप" },
    { "main",       "मैं" },
    { "hum",        "हम" },
    { "yeh",        "यह" },
    { "woh",        "वह" },
    { "hai",        "है" },
    { "hain",       "हैं" },
    { "nahi",       "नहीं" },
    { "nahin",      "नहीं" },
    { "haan",       "हाँ" },
    { "subah",      "सुबह" },
    { "shaam",      "शाम" },
    { "raat",       "रात" },
    { "din",        "दिन" },
    { "shakti",     "शक्ति" },
    { "prakash",    "प्रकाश" }
};

typedef struct {
    const char *latin;
    const char *devanagari;
} kira_ime_consonant_t;

static const kira_ime_consonant_t k_consonants[] = {
    { "ksh", "क्ष" },
    { "shr", "श्र" },
    { "chh", "छ" },
    { "gy",  "ज्ञ" },
    { "tr",  "त्र" },
    { "kh",  "ख" },
    { "gh",  "घ" },
    { "ch",  "च" },
    { "jh",  "झ" },
    { "Th",  "ठ" },
    { "Dh",  "ढ" },
    { "th",  "थ" },
    { "dh",  "ध" },
    { "ph",  "फ" },
    { "bh",  "भ" },
    { "sh",  "श" },
    { "Sh",  "ष" },
    { "ng",  "ङ" },
    { "ny",  "ञ" },
    { "T",   "ट" },
    { "D",   "ड" },
    { "N",   "ण" },
    { "S",   "ष" },
    { "L",   "ळ" },
    { "k",   "क" },
    { "g",   "ग" },
    { "j",   "ज" },
    { "t",   "त" },
    { "d",   "द" },
    { "n",   "न" },
    { "p",   "प" },
    { "b",   "ब" },
    { "m",   "म" },
    { "y",   "य" },
    { "r",   "र" },
    { "l",   "ल" },
    { "v",   "व" },
    { "w",   "व" },
    { "s",   "स" },
    { "h",   "ह" },
    { "z",   "ज़" },
    { "f",   "फ़" },
    { "q",   "क़" }
};

typedef struct {
    const char *latin;
    const char *independent;
    const char *matra;
} kira_ime_vowel_t;

static const kira_ime_vowel_t k_vowels[] = {
    { "aa", "आ", "ा" },
    { "ee", "ई", "ी" },
    { "ii", "ई", "ी" },
    { "oo", "ऊ", "ू" },
    { "uu", "ऊ", "ू" },
    { "ai", "ऐ", "ै" },
    { "au", "औ", "ौ" },
    { "A",  "आ", "ा" },
    { "I",  "ई", "ी" },
    { "U",  "ऊ", "ू" },
    { "a",  "अ", ""  },
    { "i",  "इ", "ि" },
    { "u",  "उ", "ु" },
    { "e",  "ए", "े" },
    { "o",  "ओ", "ो" }
};

static bool kira_ime_str_ieq(const char *a, const char *b) {
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool kira_ime_str_iprefix(const char *prefix, const char *str) {
    while (*prefix) {
        if (*str == '\0') {
            return false;
        }
        if (tolower((unsigned char)*prefix) != tolower((unsigned char)*str)) {
            return false;
        }
        prefix++;
        str++;
    }
    return true;
}

static bool kira_ime_append_bytes(char *dst, size_t cap, size_t *pos, const char *src) {
    size_t slen = strlen(src);
    if (*pos + slen >= cap) {
        return false;
    }
    memcpy(dst + *pos, src, slen);
    *pos += slen;
    dst[*pos] = '\0';
    return true;
}

static bool kira_ime_match_prefix_exact(const char *s, const char *pat, size_t *pat_len) {
    size_t plen = strlen(pat);
    if (strncmp(s, pat, plen) == 0) {
        *pat_len = plen;
        return true;
    }
    return false;
}

static const kira_ime_consonant_t *kira_ime_match_consonant(const char *s, size_t *matched_len) {
    const size_t count = sizeof(k_consonants) / sizeof(k_consonants[0]);
    for (size_t i = 0U; i < count; ++i) {
        size_t plen = 0U;
        if (kira_ime_match_prefix_exact(s, k_consonants[i].latin, &plen)) {
            *matched_len = plen;
            return &k_consonants[i];
        }
    }
    return NULL;
}

static const kira_ime_vowel_t *kira_ime_match_vowel(const char *s, size_t *matched_len) {
    const size_t count = sizeof(k_vowels) / sizeof(k_vowels[0]);
    for (size_t i = 0U; i < count; ++i) {
        size_t plen = 0U;
        if (kira_ime_match_prefix_exact(s, k_vowels[i].latin, &plen)) {
            *matched_len = plen;
            return &k_vowels[i];
        }
    }
    return NULL;
}

/* Rule-based syllable transliterator (used directly and as fallback for unknown words) */
static kira_ime_status_t kira_ime_transliterate_rules(const char *latin_input,
                                                      char *out_utf8,
                                                      size_t out_cap,
                                                      size_t *out_len) {
    static const char k_halant[] = "्"; /* U+094D DEVANAGARI SIGN VIRAMA */
    size_t pos = 0U;
    out_utf8[0] = '\0';

    size_t i = 0U;
    size_t in_len = strlen(latin_input);

    while (i < in_len) {
        if (latin_input[i] == 'M') {
            if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, "ं")) {
                return KIRA_IME_ERR_BUFFER_TOO_SMALL;
            }
            i++;
            continue;
        }
        if (latin_input[i] == 'H') {
            if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, "ः")) {
                return KIRA_IME_ERR_BUFFER_TOO_SMALL;
            }
            i++;
            continue;
        }

        size_t mlen = 0U;
        const kira_ime_consonant_t *cons = kira_ime_match_consonant(latin_input + i, &mlen);
        if (cons) {
            if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, cons->devanagari)) {
                return KIRA_IME_ERR_BUFFER_TOO_SMALL;
            }
            i += mlen;

            /* Check for following vowel matra */
            size_t vlen = 0U;
            const kira_ime_vowel_t *vow = kira_ime_match_vowel(latin_input + i, &vlen);
            if (vow) {
                if (vow->matra[0] != '\0') {
                    if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, vow->matra)) {
                        return KIRA_IME_ERR_BUFFER_TOO_SMALL;
                    }
                }
                i += vlen;
            } else {
                /* If another consonant immediately follows, join with halant */
                size_t next_clen = 0U;
                if (i < in_len && kira_ime_match_consonant(latin_input + i, &next_clen) != NULL) {
                    if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, k_halant)) {
                        return KIRA_IME_ERR_BUFFER_TOO_SMALL;
                    }
                }
            }
            continue;
        }

        size_t vlen = 0U;
        const kira_ime_vowel_t *vow = kira_ime_match_vowel(latin_input + i, &vlen);
        if (vow) {
            if (!kira_ime_append_bytes(out_utf8, out_cap, &pos, vow->independent)) {
                return KIRA_IME_ERR_BUFFER_TOO_SMALL;
            }
            i += vlen;
            continue;
        }

        /* Pass through any non-phonetic ASCII character (digits, punctuation, etc.) */
        if (pos + 1U >= out_cap) {
            return KIRA_IME_ERR_BUFFER_TOO_SMALL;
        }
        out_utf8[pos++] = latin_input[i++];
        out_utf8[pos] = '\0';
    }

    if (out_len) {
        *out_len = pos;
    }
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_transliterate_hindi(const char *latin_input,
                                               char *out_utf8,
                                               size_t out_cap,
                                               size_t *out_len) {
    if (!latin_input || !out_utf8 || out_cap == 0U) {
        return KIRA_IME_ERR_INVALID_ARG;
    }

    /* 1. Exact lexicon lookup (case-insensitive) */
    const size_t lex_count = sizeof(k_hindi_lexicon) / sizeof(k_hindi_lexicon[0]);
    for (size_t i = 0U; i < lex_count; ++i) {
        if (kira_ime_str_ieq(latin_input, k_hindi_lexicon[i].latin)) {
            size_t dlen = strlen(k_hindi_lexicon[i].devanagari);
            if (dlen + 1U > out_cap) {
                return KIRA_IME_ERR_BUFFER_TOO_SMALL;
            }
            memcpy(out_utf8, k_hindi_lexicon[i].devanagari, dlen + 1U);
            if (out_len) {
                *out_len = dlen;
            }
            return KIRA_IME_OK;
        }
    }

    /* 2. Rule-based transliteration fallback */
    return kira_ime_transliterate_rules(latin_input, out_utf8, out_cap, out_len);
}

static bool kira_ime_candidate_exists(const kira_ime_candidate_t *list,
                                      size_t count,
                                      const char *text) {
    for (size_t i = 0U; i < count; ++i) {
        if (strcmp(list[i].text, text) == 0) {
            return true;
        }
    }
    return false;
}

static void kira_ime_add_candidate(kira_ime_candidate_t *list,
                                   size_t *count,
                                   size_t max_candidates,
                                   const char *text,
                                   bool is_exact) {
    if (*count >= max_candidates || !text || text[0] == '\0') {
        return;
    }
    if (kira_ime_candidate_exists(list, *count, text)) {
        return;
    }
    size_t len = strlen(text);
    if (len >= KIRA_IME_PREEDIT_MAX) {
        return;
    }
    kira_ime_candidate_t *cand = &list[*count];
    memset(cand, 0, sizeof(*cand));
    memcpy(cand->text, text, len + 1U);
    cand->utf8_bytes = (uint32_t)len;
    cand->char_count = (uint32_t)kira_ime_utf8_char_count(text, len);
    cand->is_exact_match = is_exact;
    (*count)++;
}

size_t kira_ime_lookup_candidates(const char *latin_input,
                                  kira_ime_candidate_t *out_candidates,
                                  size_t max_candidates) {
    if (!latin_input || latin_input[0] == '\0' || !out_candidates || max_candidates == 0U) {
        return 0U;
    }
    if (max_candidates > KIRA_IME_CANDIDATE_MAX) {
        max_candidates = KIRA_IME_CANDIDATE_MAX;
    }

    size_t count = 0U;
    const size_t lex_count = sizeof(k_hindi_lexicon) / sizeof(k_hindi_lexicon[0]);

    /* Priority 1: Exact lexicon matches (all variants) */
    for (size_t i = 0U; i < lex_count && count < max_candidates; ++i) {
        if (kira_ime_str_ieq(latin_input, k_hindi_lexicon[i].latin)) {
            kira_ime_add_candidate(out_candidates, &count, max_candidates,
                                   k_hindi_lexicon[i].devanagari, true);
        }
    }

    /* Priority 2: Rule-based phonetic transliteration */
    char rule_buf[KIRA_IME_PREEDIT_MAX];
    size_t rule_len = 0U;
    if (kira_ime_transliterate_rules(latin_input, rule_buf, sizeof(rule_buf), &rule_len) == KIRA_IME_OK &&
        rule_len > 0U) {
        kira_ime_add_candidate(out_candidates, &count, max_candidates, rule_buf, false);
    }

    /* Priority 3: Lexicon prefix suggestions (useful while typing partial words) */
    if (strlen(latin_input) >= 2U) {
        for (size_t i = 0U; i < lex_count && count < max_candidates; ++i) {
            if (kira_ime_str_iprefix(latin_input, k_hindi_lexicon[i].latin) &&
                !kira_ime_str_ieq(latin_input, k_hindi_lexicon[i].latin)) {
                kira_ime_add_candidate(out_candidates, &count, max_candidates,
                                       k_hindi_lexicon[i].devanagari, false);
            }
        }
    }

    /* Priority 4: Raw Latin fallback so user can always commit literal ASCII */
    kira_ime_add_candidate(out_candidates, &count, max_candidates, latin_input, false);

    return count;
}

/* -------------------------------------------------------------------------
 * Lifecycle & Configuration
 * ------------------------------------------------------------------------- */

kira_ime_status_t kira_ime_init(kira_ime_context_t *ctx, kira_ime_mode_t initial_mode) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (initial_mode != KIRA_IME_MODE_DIRECT &&
        initial_mode != KIRA_IME_MODE_HINDI_PHONETIC) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    kira_ime_secure_zero(ctx, sizeof(*ctx));
    ctx->mode = initial_mode;
    kira_ime_reset_client_state_defaults(&ctx->pending, false);
    kira_ime_reset_client_state_defaults(&ctx->committed, false);
    return KIRA_IME_OK;
}

void kira_ime_reset(kira_ime_context_t *ctx) {
    if (!ctx) {
        return;
    }
    kira_ime_mode_t saved_mode = ctx->mode;
    kira_ime_event_cb_t saved_cb = ctx->event_cb;
    void *saved_ud = ctx->event_cb_user_data;
    (void)kira_ime_init(ctx, saved_mode);
    ctx->event_cb = saved_cb;
    ctx->event_cb_user_data = saved_ud;
}

kira_ime_status_t kira_ime_set_mode(kira_ime_context_t *ctx, kira_ime_mode_t mode) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (mode != KIRA_IME_MODE_DIRECT && mode != KIRA_IME_MODE_HINDI_PHONETIC) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    ctx->mode = mode;
    return KIRA_IME_OK;
}

kira_ime_mode_t kira_ime_get_mode(const kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_MODE_DIRECT;
    }
    return ctx->mode;
}

void kira_ime_set_event_callback(kira_ime_context_t *ctx,
                                 kira_ime_event_cb_t cb,
                                 void *user_data) {
    if (!ctx) {
        return;
    }
    ctx->event_cb = cb;
    ctx->event_cb_user_data = user_data;
}

/* -------------------------------------------------------------------------
 * zwp_text_input_v3 Surface Focus & Double-Buffered State Machine
 * ------------------------------------------------------------------------- */

kira_ime_status_t kira_ime_enter(kira_ime_context_t *ctx, uint32_t surface_id) {
    if (!ctx || surface_id == 0U) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (ctx->focused && ctx->focused_surface_id != surface_id) {
        (void)kira_ime_leave(ctx, ctx->focused_surface_id);
    }
    ctx->focused = true;
    ctx->focused_surface_id = surface_id;

    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_ENTER;
    ev.surface_id = surface_id;
    ev.serial = ctx->commit_serial;
    kira_ime_push_event(ctx, &ev);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_leave(kira_ime_context_t *ctx, uint32_t surface_id) {
    if (!ctx || surface_id == 0U) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused || ctx->focused_surface_id != surface_id) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }

    kira_ime_clear_composition_local(&ctx->comp);
    kira_ime_secure_zero(ctx->last_commit_string, sizeof(ctx->last_commit_string));
    kira_ime_secure_zero(ctx->events, sizeof(ctx->events));
    ctx->event_head = 0U;
    ctx->event_count = 0U;
    kira_ime_reset_client_state_defaults(&ctx->pending, false);
    kira_ime_reset_client_state_defaults(&ctx->committed, false);
    ctx->focused = false;
    ctx->focused_surface_id = 0U;

    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_LEAVE;
    ev.surface_id = surface_id;
    ev.serial = ctx->commit_serial;
    kira_ime_push_event(ctx, &ev);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_enable(kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    /* Per zwp_text_input_v3: enable resets pending surrounding/content/cursor state */
    kira_ime_reset_client_state_defaults(&ctx->pending, true);
    ctx->pending.dirty_flags = KIRA_IME_PENDING_ENABLE;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_disable(kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    ctx->pending.enabled = false;
    ctx->pending.dirty_flags &= ~((uint32_t)KIRA_IME_PENDING_ENABLE);
    ctx->pending.dirty_flags |= KIRA_IME_PENDING_DISABLE;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_set_surrounding_text(kira_ime_context_t *ctx,
                                                const char *text,
                                                uint32_t cursor,
                                                uint32_t anchor) {
    if (!ctx || !text) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    size_t len = strlen(text);
    if (len >= KIRA_IME_SURROUNDING_MAX) {
        return KIRA_IME_ERR_BUFFER_TOO_SMALL;
    }
    if (!kira_ime_utf8_validate(text, len)) {
        return KIRA_IME_ERR_INVALID_UTF8;
    }
    if ((size_t)cursor > len || (size_t)anchor > len ||
        !kira_ime_utf8_is_boundary(text, len, cursor) ||
        !kira_ime_utf8_is_boundary(text, len, anchor)) {
        return KIRA_IME_ERR_INVALID_CURSOR;
    }

    memcpy(ctx->pending.surrounding_text, text, len + 1U);
    ctx->pending.surrounding_cursor = cursor;
    ctx->pending.surrounding_anchor = anchor;
    ctx->pending.dirty_flags |= KIRA_IME_PENDING_SURROUNDING_TEXT;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_set_text_change_cause(kira_ime_context_t *ctx,
                                                 kira_ime_change_cause_t cause) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (cause != KIRA_IME_CHANGE_CAUSE_INPUT_METHOD &&
        cause != KIRA_IME_CHANGE_CAUSE_OTHER) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    ctx->pending.text_change_cause = cause;
    ctx->pending.dirty_flags |= KIRA_IME_PENDING_CHANGE_CAUSE;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_set_content_type(kira_ime_context_t *ctx,
                                            uint32_t content_hint,
                                            kira_ime_content_purpose_t content_purpose) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if ((int)content_purpose < (int)KIRA_IME_PURPOSE_NORMAL ||
        (int)content_purpose > (int)KIRA_IME_PURPOSE_TERMINAL) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    ctx->pending.content_hint = content_hint;
    ctx->pending.content_purpose = content_purpose;
    ctx->pending.dirty_flags |= KIRA_IME_PENDING_CONTENT_TYPE;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_set_cursor_rectangle(kira_ime_context_t *ctx,
                                                int32_t x,
                                                int32_t y,
                                                int32_t width,
                                                int32_t height) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (width < 0 || height < 0) {
        return KIRA_IME_ERR_INVALID_RECT;
    }
    ctx->pending.cursor_rect.x = x;
    ctx->pending.cursor_rect.y = y;
    ctx->pending.cursor_rect.width = width;
    ctx->pending.cursor_rect.height = height;
    ctx->pending.dirty_flags |= KIRA_IME_PENDING_CURSOR_RECT;
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_commit(kira_ime_context_t *ctx, uint32_t *out_serial) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }

    bool was_enabled = ctx->committed.enabled;
    ctx->committed = ctx->pending;
    ctx->committed.dirty_flags = KIRA_IME_PENDING_NONE;
    ctx->pending.dirty_flags = KIRA_IME_PENDING_NONE;

    ctx->commit_serial++;
    if (out_serial) {
        *out_serial = ctx->commit_serial;
    }

    if (ctx->committed.content_purpose == KIRA_IME_PURPOSE_PASSWORD ||
        ctx->committed.content_purpose == KIRA_IME_PURPOSE_PIN ||
        kira_ime_is_composition_inhibited(ctx)) {
        kira_ime_hard_cut_sensitive(ctx);
    } else if ((was_enabled && !ctx->committed.enabled) ||
               (!ctx->committed.enabled && ctx->comp.active)) {
        if (ctx->comp.active) {
            kira_ime_clear_composition_local(&ctx->comp);
            kira_ime_emit_preedit(ctx, "", 0, 0);
        }
    }

    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

void kira_ime_hard_cut_sensitive(kira_ime_context_t *ctx) {
    if (!ctx) {
        return;
    }
    bool had_active_preedit = ctx->comp.active;
    kira_ime_clear_composition_local(&ctx->comp);
    kira_ime_secure_zero(ctx->last_commit_string, sizeof(ctx->last_commit_string));
    kira_ime_secure_zero(ctx->events, sizeof(ctx->events));
    ctx->event_head = 0U;
    ctx->event_count = 0U;

    if (had_active_preedit && ctx->focused) {
        kira_ime_emit_preedit(ctx, "", 0, 0);
    }
}

bool kira_ime_is_composition_inhibited(const kira_ime_context_t *ctx) {
    if (!ctx) {
        return true;
    }
    if (ctx->committed.content_purpose == KIRA_IME_PURPOSE_PASSWORD ||
        ctx->committed.content_purpose == KIRA_IME_PURPOSE_PIN) {
        return true;
    }
    if ((ctx->committed.content_hint &
         (KIRA_IME_HINT_HIDDEN_TEXT | KIRA_IME_HINT_SENSITIVE_DATA)) != 0U) {
        return true;
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Event Queue Polling
 * ------------------------------------------------------------------------- */

bool kira_ime_poll_event(kira_ime_context_t *ctx, kira_ime_event_t *out_event) {
    if (!ctx || !out_event || ctx->event_count == 0U) {
        return false;
    }
    *out_event = ctx->events[ctx->event_head];
    kira_ime_secure_zero(&ctx->events[ctx->event_head], sizeof(ctx->events[ctx->event_head]));
    ctx->event_head = (ctx->event_head + 1U) % KIRA_IME_EVENT_QUEUE_CAP;
    ctx->event_count--;
    return true;
}

size_t kira_ime_pending_event_count(const kira_ime_context_t *ctx) {
    return ctx ? ctx->event_count : 0U;
}

void kira_ime_clear_events(kira_ime_context_t *ctx) {
    if (!ctx) {
        return;
    }
    kira_ime_secure_zero(ctx->events, sizeof(ctx->events));
    ctx->event_head = 0U;
    ctx->event_count = 0U;
}

/* -------------------------------------------------------------------------
 * Preedit Composition, Candidate Selection & Commit-String Emission
 * ------------------------------------------------------------------------- */

static void kira_ime_sync_preedit_from_candidate(kira_ime_context_t *ctx) {
    kira_ime_composition_t *comp = &ctx->comp;
    if (comp->raw_len == 0U) {
        kira_ime_clear_composition_local(comp);
        kira_ime_emit_preedit(ctx, "", 0, 0);
        kira_ime_emit_done(ctx);
        return;
    }

    comp->candidate_count = kira_ime_lookup_candidates(comp->raw,
                                                       comp->candidates,
                                                       KIRA_IME_CANDIDATE_MAX);
    if (comp->candidate_count == 0U) {
        kira_ime_clear_composition_local(comp);
        kira_ime_emit_preedit(ctx, "", 0, 0);
        kira_ime_emit_done(ctx);
        return;
    }

    if (comp->selected_candidate >= comp->candidate_count) {
        comp->selected_candidate = 0U;
    }

    const kira_ime_candidate_t *sel = &comp->candidates[comp->selected_candidate];
    memcpy(comp->preedit, sel->text, sel->utf8_bytes + 1U);
    comp->preedit_len = sel->utf8_bytes;
    comp->cursor_begin = 0;
    comp->cursor_end = (int32_t)comp->preedit_len;
    comp->active = true;

    kira_ime_emit_preedit(ctx, comp->preedit, comp->cursor_begin, comp->cursor_end);
    kira_ime_emit_done(ctx);
}

kira_ime_status_t kira_ime_feed_ascii(kira_ime_context_t *ctx, char ch) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }

    /* Direct mode or password/sensitive field: bypass composition */
    if (ctx->mode == KIRA_IME_MODE_DIRECT || kira_ime_is_composition_inhibited(ctx)) {
        char buf[2] = { ch, '\0' };
        kira_ime_emit_commit_string(ctx, buf);
        kira_ime_secure_zero(buf, sizeof(buf));
        kira_ime_emit_done(ctx);
        return KIRA_IME_OK;
    }

    /* Enter commits active preedit cleanly without trailing newline */
    if (ch == '\n' || ch == '\r') {
        if (ctx->comp.active) {
            return kira_ime_commit_preedit(ctx);
        }
        char buf[2] = { '\n', '\0' };
        kira_ime_emit_commit_string(ctx, buf);
        kira_ime_emit_done(ctx);
        return KIRA_IME_OK;
    }

    /* ASCII letters compose in Hindi phonetic mode */
    if (isalpha((unsigned char)ch)) {
        if (ctx->comp.raw_len + 1U >= KIRA_IME_RAW_MAX) {
            return KIRA_IME_ERR_BUFFER_TOO_SMALL;
        }
        ctx->comp.raw[ctx->comp.raw_len++] = ch;
        ctx->comp.raw[ctx->comp.raw_len] = '\0';
        ctx->comp.selected_candidate = 0U;
        kira_ime_sync_preedit_from_candidate(ctx);
        return KIRA_IME_OK;
    }

    /* Space or punctuation commits active preedit first, then commits separator */
    if (ctx->comp.active) {
        kira_ime_status_t st = kira_ime_commit_preedit(ctx);
        if (st != KIRA_IME_OK) {
            return st;
        }
    }
    char sep[2] = { ch, '\0' };
    kira_ime_emit_commit_string(ctx, sep);
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_feed_text(kira_ime_context_t *ctx, const char *ascii_text) {
    if (!ctx || !ascii_text) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    for (size_t i = 0U; ascii_text[i] != '\0'; ++i) {
        kira_ime_status_t st = kira_ime_feed_ascii(ctx, ascii_text[i]);
        if (st != KIRA_IME_OK) {
            return st;
        }
    }
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_backspace(kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }

    if (ctx->comp.active && ctx->comp.raw_len > 0U) {
        ctx->comp.raw[--ctx->comp.raw_len] = '\0';
        ctx->comp.selected_candidate = 0U;
        kira_ime_sync_preedit_from_candidate(ctx);
        return KIRA_IME_OK;
    }

    /* No active preedit: delete one UTF-8 character before cursor in surrounding text if known */
    uint32_t del_bytes = 1U;
    if (ctx->committed.surrounding_cursor > 0U) {
        size_t pos = ctx->committed.surrounding_cursor - 1U;
        while (pos > 0U &&
               (((unsigned char)ctx->committed.surrounding_text[pos]) & 0xC0U) == 0x80U) {
            pos--;
        }
        del_bytes = (uint32_t)(ctx->committed.surrounding_cursor - pos);
    }
    return kira_ime_delete_surrounding(ctx, del_bytes, 0U);
}

kira_ime_status_t kira_ime_set_preedit_cursor(kira_ime_context_t *ctx,
                                              int32_t cursor_begin,
                                              int32_t cursor_end) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }
    if (!ctx->comp.active) {
        return KIRA_IME_ERR_NO_PREEDIT;
    }

    /* Both -1 means hidden cursor per zwp_text_input_v3 */
    if (cursor_begin == -1 && cursor_end == -1) {
        ctx->comp.cursor_begin = -1;
        ctx->comp.cursor_end = -1;
        kira_ime_emit_preedit(ctx, ctx->comp.preedit, -1, -1);
        kira_ime_emit_done(ctx);
        return KIRA_IME_OK;
    }

    if (cursor_begin < 0 || cursor_end < 0 || cursor_begin > cursor_end) {
        return KIRA_IME_ERR_INVALID_CURSOR;
    }
    if ((size_t)cursor_end > ctx->comp.preedit_len ||
        !kira_ime_utf8_is_boundary(ctx->comp.preedit, ctx->comp.preedit_len, (size_t)cursor_begin) ||
        !kira_ime_utf8_is_boundary(ctx->comp.preedit, ctx->comp.preedit_len, (size_t)cursor_end)) {
        return KIRA_IME_ERR_INVALID_CURSOR;
    }

    ctx->comp.cursor_begin = cursor_begin;
    ctx->comp.cursor_end = cursor_end;
    kira_ime_emit_preedit(ctx, ctx->comp.preedit, cursor_begin, cursor_end);
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_select_candidate(kira_ime_context_t *ctx, size_t index) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }
    if (!ctx->comp.active || ctx->comp.candidate_count == 0U) {
        return KIRA_IME_ERR_NO_PREEDIT;
    }
    if (index >= ctx->comp.candidate_count) {
        return KIRA_IME_ERR_OUT_OF_RANGE;
    }

    ctx->comp.selected_candidate = index;
    const kira_ime_candidate_t *sel = &ctx->comp.candidates[index];
    memcpy(ctx->comp.preedit, sel->text, sel->utf8_bytes + 1U);
    ctx->comp.preedit_len = sel->utf8_bytes;
    ctx->comp.cursor_begin = 0;
    ctx->comp.cursor_end = (int32_t)ctx->comp.preedit_len;

    kira_ime_emit_preedit(ctx, ctx->comp.preedit,
                          ctx->comp.cursor_begin, ctx->comp.cursor_end);
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_next_candidate(kira_ime_context_t *ctx) {
    if (!ctx || !ctx->comp.active || ctx->comp.candidate_count == 0U) {
        return ctx ? KIRA_IME_ERR_NO_PREEDIT : KIRA_IME_ERR_INVALID_ARG;
    }
    size_t next = (ctx->comp.selected_candidate + 1U) % ctx->comp.candidate_count;
    return kira_ime_select_candidate(ctx, next);
}

kira_ime_status_t kira_ime_prev_candidate(kira_ime_context_t *ctx) {
    if (!ctx || !ctx->comp.active || ctx->comp.candidate_count == 0U) {
        return ctx ? KIRA_IME_ERR_NO_PREEDIT : KIRA_IME_ERR_INVALID_ARG;
    }
    size_t prev = (ctx->comp.selected_candidate == 0U)
                      ? (ctx->comp.candidate_count - 1U)
                      : (ctx->comp.selected_candidate - 1U);
    return kira_ime_select_candidate(ctx, prev);
}

kira_ime_status_t kira_ime_commit_preedit(kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }
    if (!ctx->comp.active || ctx->comp.preedit_len == 0U) {
        return KIRA_IME_ERR_NO_PREEDIT;
    }

    char committed_utf8[KIRA_IME_PREEDIT_MAX];
    memcpy(committed_utf8, ctx->comp.preedit, ctx->comp.preedit_len + 1U);

    kira_ime_clear_composition_local(&ctx->comp);

    /* Per zwp_text_input_v3: emit clear preedit + commit_string + done(serial) */
    kira_ime_emit_preedit(ctx, "", 0, 0);
    kira_ime_emit_commit_string(ctx, committed_utf8);
    kira_ime_secure_zero(committed_utf8, sizeof(committed_utf8));
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_commit_candidate(kira_ime_context_t *ctx, size_t index) {
    kira_ime_status_t st = kira_ime_select_candidate(ctx, index);
    if (st != KIRA_IME_OK) {
        return st;
    }
    return kira_ime_commit_preedit(ctx);
}

kira_ime_status_t kira_ime_cancel_preedit(kira_ime_context_t *ctx) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }
    if (!ctx->comp.active) {
        return KIRA_IME_ERR_NO_PREEDIT;
    }

    kira_ime_clear_composition_local(&ctx->comp);
    kira_ime_emit_preedit(ctx, "", 0, 0);
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

kira_ime_status_t kira_ime_delete_surrounding(kira_ime_context_t *ctx,
                                              uint32_t before_bytes,
                                              uint32_t after_bytes) {
    if (!ctx) {
        return KIRA_IME_ERR_INVALID_ARG;
    }
    if (!ctx->focused) {
        return KIRA_IME_ERR_NOT_FOCUSED;
    }
    if (!ctx->committed.enabled) {
        return KIRA_IME_ERR_NOT_ENABLED;
    }

    kira_ime_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = KIRA_IME_EVENT_DELETE_SURROUNDING_TEXT;
    ev.surface_id = ctx->focused_surface_id;
    ev.serial = ctx->commit_serial;
    ev.delete_before_bytes = before_bytes;
    ev.delete_after_bytes = after_bytes;
    kira_ime_push_event(ctx, &ev);
    kira_ime_emit_done(ctx);
    return KIRA_IME_OK;
}

/* -------------------------------------------------------------------------
 * Candidate Popup Anchor Export (fcitx5 / zwp_input_method_v2)
 * ------------------------------------------------------------------------- */

static int64_t kira_ime_clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

int kira_ime_get_popup_anchor(const kira_ime_context_t *ctx,
                              int32_t surf_w,
                              int32_t surf_h,
                              kira_ime_anchor_t *out) {
    if (!ctx || !out || surf_w <= 0 || surf_h <= 0) {
        return -1;
    }

    const kira_ime_rect_t *r = &ctx->committed.cursor_rect;
    int64_t x0 = (int64_t)r->x;
    int64_t y0 = (int64_t)r->y;
    int64_t rw = r->width > 0 ? (int64_t)r->width : 0;
    int64_t rh = r->height > 0 ? (int64_t)r->height : 0;
    int64_t x1 = x0 + rw;
    int64_t y1 = y0 + rh;

    int64_t cx0 = kira_ime_clamp_i64(x0, 0, (int64_t)surf_w);
    int64_t cx1 = kira_ime_clamp_i64(x1, 0, (int64_t)surf_w);
    int64_t cy0 = kira_ime_clamp_i64(y0, 0, (int64_t)surf_h);
    int64_t cy1 = kira_ime_clamp_i64(y1, 0, (int64_t)surf_h);

    out->x = (int32_t)cx0;
    out->y = (int32_t)cy0;
    out->w = (int32_t)(cx1 - cx0);
    out->h = (int32_t)(cy1 - cy0);
    return 0;
}
