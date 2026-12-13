#include "kira_xgram_mask.h"

#include <string.h>

static bool is_ws(uint8_t ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

void kira_xgram_init(kira_xgram_t *g) {
    if (!g) return;
    memset(g, 0, sizeof(*g));
    g->state = KIRA_XGRAM_ST_ROOT;
}

int kira_xgram_feed_byte(kira_xgram_t *g, uint8_t ch) {
    if (!g || g->state == KIRA_XGRAM_ST_ERROR) return -1;
    if (ch == 0u) {
        g->state = KIRA_XGRAM_ST_ERROR;
        return -1;
    }

    if (g->state == KIRA_XGRAM_ST_IN_STR) {
        if (ch < 0x20u) {
            g->state = KIRA_XGRAM_ST_ERROR;
            return -1;
        }
        if (ch == '\\') {
            g->state = KIRA_XGRAM_ST_STR_ESC;
            return 0;
        }
        if (ch == '"') {
            g->state = (g->depth > 0u && !g->in_array[g->depth - 1u] &&
                        g->state == KIRA_XGRAM_ST_IN_STR)
                       ? KIRA_XGRAM_ST_AFTER_VAL
                       : KIRA_XGRAM_ST_AFTER_VAL;
            return 0;
        }
        return 0;
    }

    if (g->state == KIRA_XGRAM_ST_STR_ESC) {
        if (ch == '"' || ch == '\\' || ch == '/' || ch == 'b' ||
            ch == 'f' || ch == 'n'  || ch == 'r' || ch == 't' || ch == 'u') {
            g->state = KIRA_XGRAM_ST_IN_STR;
            return 0;
        }
        g->state = KIRA_XGRAM_ST_ERROR;
        return -1;
    }

    if (is_ws(ch)) {
        return 0;
    }

    switch (g->state) {
        case KIRA_XGRAM_ST_ROOT:
            if (ch == '{') {
                g->in_array[0] = false;
                g->depth = 1u;
                g->state = KIRA_XGRAM_ST_OBJ_KEY;
                return 0;
            }
            break;
        case KIRA_XGRAM_ST_OBJ_KEY:
            if (ch == '"') {
                g->state = KIRA_XGRAM_ST_OBJ_COLON;
                return 0;
            }
            if (ch == '}') {
                g->depth--;
                g->state = (g->depth == 0u) ? KIRA_XGRAM_ST_DONE : KIRA_XGRAM_ST_AFTER_VAL;
                return 0;
            }
            break;
        case KIRA_XGRAM_ST_OBJ_COLON:
            if (ch == ':') {
                g->state = KIRA_XGRAM_ST_VALUE;
                return 0;
            }
            /* Allow key characters until closing quote + colon */
            if (ch >= 0x20u && ch != '{' && ch != '}') {
                return 0;
            }
            break;
        case KIRA_XGRAM_ST_VALUE:
            if (ch == '"') {
                g->state = KIRA_XGRAM_ST_IN_STR;
                return 0;
            }
            if (ch == '{' || ch == '[') {
                if (g->depth >= KIRA_XGRAM_MAX_DEPTH) break;
                g->in_array[g->depth] = (ch == '[');
                g->depth++;
                g->state = (ch == '{') ? KIRA_XGRAM_ST_OBJ_KEY : KIRA_XGRAM_ST_VALUE;
                return 0;
            }
            if ((ch >= '0' && ch <= '9') || ch == '-' || ch == 't' || ch == 'f' || ch == 'n') {
                g->state = KIRA_XGRAM_ST_AFTER_VAL;
                return 0;
            }
            if (ch == ']' && g->depth > 0u && g->in_array[g->depth - 1u]) {
                g->depth--;
                g->state = (g->depth == 0u) ? KIRA_XGRAM_ST_DONE : KIRA_XGRAM_ST_AFTER_VAL;
                return 0;
            }
            break;
        case KIRA_XGRAM_ST_AFTER_VAL:
            if ((ch >= '0' && ch <= '9') || ch == '.' || ch == 'e' || ch == 'E' ||
                ch == '+' || ch == '-' || (ch >= 'a' && ch <= 'z')) {
                return 0;
            }
            if (ch == ',') {
                if (g->depth == 0u) break;
                g->state = g->in_array[g->depth - 1u] ? KIRA_XGRAM_ST_VALUE : KIRA_XGRAM_ST_OBJ_KEY;
                return 0;
            }
            if (ch == '}' && g->depth > 0u && !g->in_array[g->depth - 1u]) {
                g->depth--;
                g->state = (g->depth == 0u) ? KIRA_XGRAM_ST_DONE : KIRA_XGRAM_ST_AFTER_VAL;
                return 0;
            }
            if (ch == ']' && g->depth > 0u && g->in_array[g->depth - 1u]) {
                g->depth--;
                g->state = (g->depth == 0u) ? KIRA_XGRAM_ST_DONE : KIRA_XGRAM_ST_AFTER_VAL;
                return 0;
            }
            break;
        case KIRA_XGRAM_ST_DONE:
        default:
            break;
    }

    g->state = KIRA_XGRAM_ST_ERROR;
    return -1;
}

bool kira_xgram_allows_token(const kira_xgram_t *g, const char *tok_str, size_t tok_len) {
    if (!g || !tok_str || tok_len == 0u) return false;
    kira_xgram_t sim = *g;
    for (size_t i = 0; i < tok_len; i++) {
        if (kira_xgram_feed_byte(&sim, (uint8_t)tok_str[i]) != 0) {
            return false;
        }
    }
    return true;
}

int kira_xgram_mask_logits(const kira_xgram_t *g,
                           const char *const *vocab, size_t vocab_size,
                           float *logits) {
    if (!g || !vocab || !logits || vocab_size == 0u || vocab_size > KIRA_XGRAM_MAX_VOCAB) {
        return -1;
    }
    for (size_t i = 0; i < vocab_size; i++) {
        const char *s = vocab[i];
        size_t slen = s ? strlen(s) : 0u;
        if (!kira_xgram_allows_token(g, s, slen)) {
            logits[i] = -1e30f;
        }
    }
    return 0;
}

int kira_xgram_mask_selftest(void) {
    kira_xgram_t g;
    kira_xgram_init(&g);

    const char *vocab[4] = {"{", "hello", "\"tool\":", "}"};
    float logits[4] = {1.0f, 2.0f, 1.5f, 0.5f};

    if (kira_xgram_mask_logits(&g, vocab, 4u, logits) != 0) return -1;
    if (logits[0] != 1.0f || logits[1] > -1e20f || logits[3] > -1e20f) return -2;

    const char *json = "{\"tool\":\"kira_status\",\"ok\":true}";
    for (size_t i = 0; json[i]; i++) {
        if (kira_xgram_feed_byte(&g, (uint8_t)json[i]) != 0) return -3;
    }
    if (g.state != KIRA_XGRAM_ST_DONE) return -4;

    /* Trailing garbage after DONE must fail closed */
    if (kira_xgram_feed_byte(&g, 'X') == 0) return -5;
    return 0;
}
