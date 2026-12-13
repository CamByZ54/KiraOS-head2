/*
 * KiraOS v0.1.0-alpha — Wave 39 Team 4 Module U6: Kira-BargeUX
 *
 * Pure C11, zero static mutable .bss (0 B .bss), strictly libm.so.6 + libc.so.6.
 * Implements:
 *   1. Lock-free generation-token barge-in cancellation & safe KV rewind clamping
 *   2. Deterministic <2ms fast-path classifier (allowlisted execve + depth<=32 calc)
 *   3. Prefix-warm scheduler gate synced with U7 battery/thermal hints
 *   4. 3-Tier action preview & confirmation card with SHA-256 TOCTOU binding,
 *      ANSI/control/BiDi sanitization, >=400ms anti-mash guard, and hard Tab veto
 */

#include "kira_barge_ux.h"
#include "kira_crypto.h"
#include "kira_undo_wal.h"

#include <errno.h>
#include <math.h>
#include <string.h>

_Static_assert(KIRA_TIER1_MIN_WAL_FREE < KIRA_UNDO_MAX_ENTRIES,
               "Tier-1 WAL safety margin must fit within KIRA_UNDO_MAX_ENTRIES");

/* ---- Read-only allowlist & verb tables (.rodata, 0 B .bss) ---- */

static const char *const KIRA_EXEC_ALLOWLIST[] = {
    "files",
    "term",
    "settings",
    "browser",
    "editor",
    "calc"
};

static const char *const KIRA_WIN_VERBS[] = {
    "tile",
    "focus",
    "workspace",
    "ws",
    "minimize",
    "maximize",
    "close-win"
};

static const char *const KIRA_SYS_VERBS[] = {
    "volume",
    "vol",
    "brightness",
    "bright",
    "wifi",
    "power",
    "mute",
    "sleep",
    "lock"
};

static const char *const KIRA_CLIP_VERBS[] = {
    "clip",
    "clipboard",
    "find",
    "locate"
};

static const char KIRA_TRUNC_SUFFIX[] = " [TRUNC:'e']";
#define KIRA_TRUNC_SUFFIX_LEN 12u

/* ---- Internal Little-Endian & Crypto Helpers ---- */

static void store_le64(uint8_t out[8], uint64_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8)  & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
    out[4] = (uint8_t)((v >> 32) & 0xFFu);
    out[5] = (uint8_t)((v >> 40) & 0xFFu);
    out[6] = (uint8_t)((v >> 48) & 0xFFu);
    out[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static uint64_t load_le64(const uint8_t in[8]) {
    return ((uint64_t)in[0])       |
           ((uint64_t)in[1] << 8)  |
           ((uint64_t)in[2] << 16) |
           ((uint64_t)in[3] << 24) |
           ((uint64_t)in[4] << 32) |
           ((uint64_t)in[5] << 40) |
           ((uint64_t)in[6] << 48) |
           ((uint64_t)in[7] << 56);
}

static void hash_state_rev_128(const kira_state_rev_input_t *in, uint8_t out[16]) {
    kira_sha256_ctx_t sctx;
    uint8_t buf[8];
    uint8_t flag;
    uint8_t dig[KIRA_SHA256_DIGEST_SIZE];

    kira_sha256_init(&sctx);

    store_le64(buf, in->st_dev);
    kira_sha256_update(&sctx, buf, sizeof(buf));

    store_le64(buf, in->st_ino);
    kira_sha256_update(&sctx, buf, sizeof(buf));

    store_le64(buf, (uint64_t)in->ctime_sec);
    kira_sha256_update(&sctx, buf, sizeof(buf));

    store_le64(buf, (uint64_t)in->ctime_nsec);
    kira_sha256_update(&sctx, buf, sizeof(buf));

    store_le64(buf, in->st_size);
    kira_sha256_update(&sctx, buf, sizeof(buf));

    flag = in->has_content_sha256 ? 1u : 0u;
    kira_sha256_update(&sctx, &flag, 1u);
    if (flag != 0u) {
        kira_sha256_update(&sctx, in->content_sha256, 32u);
    }

    kira_sha256_final(&sctx, dig);
    memcpy(out, dig, 16u);

    kira_secure_zero(dig, sizeof(dig));
    kira_secure_zero(&sctx, sizeof(sctx));
}

/* ---- Internal ASCII & Sanitization Helpers ---- */

static bool is_ascii_space(char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n');
}

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool ascii_ieq_n(const char *s, size_t n, const char *lit) {
    size_t lit_len = strlen(lit);
    if (n != lit_len) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if (ascii_tolower(s[i]) != lit[i]) {
            return false;
        }
    }
    return true;
}

static bool match_verb_table(const char *verb, size_t verb_len,
                             const char *const *table, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (ascii_ieq_n(verb, verb_len, table[i])) {
            return true;
        }
    }
    return false;
}

static void inc_sat_u8(uint8_t *v) {
    if (*v < 255u) {
        (*v)++;
    }
}

/*
 * Sanitize UTF-8 input into strict printable ASCII (0x20..0x7E):
 *  - Strips ANSI CSI (0x1B '[' ... 0x40..0x7E), OSC (0x1B ']' ... BEL/ST), and bare ESC
 *  - Strips UTF-8 BiDi overrides/isolates (E2 80 8B..8F, E2 80 AA..AE, E2 81 A6..A9,
 *    D8 9C, EF BB BF) and C1 controls (C2 80..9F)
 *  - Strips ASCII controls (<0x20, 0x7F)
 *  - Replaces remaining non-ASCII bytes (>=0x80) with '?'
 *  - On overflow, marks *truncated = true and appends " [TRUNC:'e']" (12 B)
 *    preserving the final path component (.../file.c) for path-like strings.
 */
static void sanitize_field(const char *src, char *dst, size_t dst_cap,
                           uint8_t *dropped, bool *truncated) {
    char   tmp[256];
    size_t tmp_len = 0u;
    bool   overflowed_tmp = false;

    *truncated = false;
    if (dst_cap == 0u) {
        return;
    }
    dst[0] = '\0';
    if (!src) {
        return;
    }

    const uint8_t *p = (const uint8_t *)src;
    size_t i = 0u;
    while (p[i] != 0u) {
        uint8_t b = p[i];

        /* ANSI escape sequences */
        if (b == 0x1Bu) {
            inc_sat_u8(dropped);
            i++;
            if (p[i] == '[') {
                /* CSI: advance until final byte 0x40..0x7E */
                i++;
                while (p[i] != 0u) {
                    uint8_t cb = p[i++];
                    if (cb >= 0x40u && cb <= 0x7Eu) {
                        break;
                    }
                }
            } else if (p[i] == ']') {
                /* OSC: advance until BEL (0x07) or ST (0x1B '\') */
                i++;
                while (p[i] != 0u) {
                    if (p[i] == 0x07u) {
                        i++;
                        break;
                    }
                    if (p[i] == 0x1Bu && p[i + 1u] == '\\') {
                        i += 2u;
                        break;
                    }
                    i++;
                }
            } else if (p[i] >= 0x40u && p[i] <= 0x5Fu) {
                i++;
            }
            continue;
        }

        /* ASCII control characters (<0x20, 0x7F) */
        if (b < 0x20u || b == 0x7Fu) {
            inc_sat_u8(dropped);
            i++;
            continue;
        }

        /* Printable ASCII (0x20..0x7E) */
        if (b <= 0x7Eu) {
            if (tmp_len < sizeof(tmp)) {
                tmp[tmp_len++] = (char)b;
            } else {
                overflowed_tmp = true;
            }
            i++;
            continue;
        }

        /* UTF-8 3-byte BiDi overrides/isolates & zero-width / BOM */
        if (b == 0xE2u && p[i + 1u] != 0u && p[i + 2u] != 0u) {
            uint8_t b1 = p[i + 1u];
            uint8_t b2 = p[i + 2u];
            bool is_bidi =
                (b1 == 0x80u && ((b2 >= 0x8Bu && b2 <= 0x8Fu) ||
                                 (b2 >= 0xAAu && b2 <= 0xAEu))) ||
                (b1 == 0x81u && (b2 >= 0xA6u && b2 <= 0xA9u));
            if (is_bidi) {
                inc_sat_u8(dropped);
                i += 3u;
                continue;
            }
        }
        if (b == 0xEFu && p[i + 1u] == 0xBBu && p[i + 2u] == 0xBFu) {
            inc_sat_u8(dropped);
            i += 3u;
            continue;
        }

        /* UTF-8 2-byte ALM (D8 9C) and C1 controls (C2 80..9F) */
        if (b == 0xD8u && p[i + 1u] == 0x9Cu) {
            inc_sat_u8(dropped);
            i += 2u;
            continue;
        }
        if (b == 0xC2u && p[i + 1u] >= 0x80u && p[i + 1u] <= 0x9Fu) {
            inc_sat_u8(dropped);
            i += 2u;
            continue;
        }

        /* Remaining non-ASCII byte -> '?' (strict printable-ASCII invariant) */
        if (tmp_len < sizeof(tmp)) {
            tmp[tmp_len++] = '?';
        } else {
            overflowed_tmp = true;
        }
        i++;
    }

    size_t dst_max = dst_cap - 1u;
    if (!overflowed_tmp && tmp_len <= dst_max) {
        if (tmp_len > 0u) {
            memcpy(dst, tmp, tmp_len);
        }
        dst[tmp_len] = '\0';
        return;
    }

    *truncated = true;
    if (dst_max <= KIRA_TRUNC_SUFFIX_LEN) {
        memcpy(dst, KIRA_TRUNC_SUFFIX, dst_max);
        dst[dst_max] = '\0';
        return;
    }

    size_t keep = dst_max - KIRA_TRUNC_SUFFIX_LEN;

    /* Preserve final path component for path-like strings (.../file.c) */
    size_t last_slash = tmp_len;
    for (size_t k = tmp_len; k > 0u; k--) {
        if (tmp[k - 1u] == '/') {
            last_slash = k - 1u;
            break;
        }
    }

    if (last_slash < tmp_len) {
        size_t base_start = last_slash + 1u;
        size_t base_len = tmp_len - base_start;
        if (base_len > 0u && (base_len + 4u) <= keep) {
            size_t prefix_len = keep - (base_len + 4u);
            size_t pos = 0u;
            if (prefix_len > 0u) {
                memcpy(dst + pos, tmp, prefix_len);
                pos += prefix_len;
            }
            memcpy(dst + pos, ".../", 4u);
            pos += 4u;
            memcpy(dst + pos, tmp + base_start, base_len);
            pos += base_len;
            memcpy(dst + pos, KIRA_TRUNC_SUFFIX, KIRA_TRUNC_SUFFIX_LEN);
            pos += KIRA_TRUNC_SUFFIX_LEN;
            dst[pos] = '\0';
            return;
        }
    }

    memcpy(dst, tmp, keep);
    memcpy(dst + keep, KIRA_TRUNC_SUFFIX, KIRA_TRUNC_SUFFIX_LEN);
    dst[dst_max] = '\0';
}

/* ---- 1. Lock-Free Barge-In State Machine ---- */

void kira_barge_init(kira_barge_ctx_t *ctx, kira_kv_rewind_cap_t kv_cap, uint8_t rs_rewind_max) {
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));

    atomic_init(&ctx->hot.ctrl_word, KIRA_CTRL_PACK(0ULL, KIRA_BG_IDLE, KIRA_CANCEL_NONE, 0ULL));
    atomic_init(&ctx->hot.generated_toks, 0u);
    atomic_init(&ctx->hot.visible_toks, 0u);
    atomic_init(&ctx->hot.kv_sys_prefix, 0u);
    atomic_init(&ctx->hot.kv_turn_ckpt, 0u);
    atomic_init(&ctx->hot.vad_hold_ms, 0u);
    atomic_init(&ctx->hot.cancel_ts_ms, 0u);

    ctx->hot.kv_cap = (uint8_t)kv_cap;
    ctx->hot.rs_rewind_max = rs_rewind_max;

    ctx->warm.debounce_ms = 180u;
    ctx->warm.cooldown_ms = 1500u;
    ctx->warm.battery_pct = 100u;
    ctx->warm.thermal_level = 0u;

    ctx->card.arm_delay_ms = (uint16_t)KIRA_TIER2_MIN_ARM_MS;
    ctx->card.risk_tier = (uint8_t)KIRA_TIER_0_AUTO_READ;
    ctx->card.status = (uint8_t)KIRA_CARD_NONE;
}

bool kira_barge_cancel(kira_barge_ctx_t *ctx, kira_cancel_reason_t reason,
                       uint32_t frozen_visible_toks, uint32_t now_ms) {
    if (!ctx) {
        return false;
    }

    /* Release-store frozen_visible_toks BEFORE acq_rel CAS on ctrl_word (C2 ordering) */
    atomic_store_explicit(&ctx->hot.visible_toks, frozen_visible_toks, memory_order_release);

    uint64_t cur = atomic_load_explicit(&ctx->hot.ctrl_word, memory_order_acquire);
    for (;;) {
        kira_barge_state_t st = KIRA_CTRL_STATE(cur);
        if (st != KIRA_BG_PREWARMING &&
            st != KIRA_BG_PREFILL &&
            st != KIRA_BG_STREAMING &&
            st != KIRA_BG_TOOL_READ &&
            st != KIRA_BG_TOOL_MUTATE) {
            return false;
        }

        uint64_t epoch = KIRA_CTRL_EPOCH(cur);
        uint64_t flags = (uint64_t)KIRA_CTRL_FLAGS(cur) | KIRA_CTRL_ABORT_BIT;
        if (st == KIRA_BG_TOOL_MUTATE) {
            flags |= KIRA_CTRL_WAL_BIT;
        }

        uint64_t next = KIRA_CTRL_PACK(epoch, KIRA_BG_CANCELLING, reason, flags);
        if (atomic_compare_exchange_weak_explicit(
                &ctx->hot.ctrl_word, &cur, next,
                memory_order_acq_rel, memory_order_acquire)) {
            atomic_store_explicit(&ctx->hot.cancel_ts_ms, now_ms, memory_order_release);
            return true;
        }
    }
}

bool kira_barge_should_abort(const kira_barge_ctx_t *ctx) {
    if (!ctx) {
        return false;
    }
    uint64_t w = atomic_load_explicit(&ctx->hot.ctrl_word, memory_order_acquire);
    kira_barge_state_t st = KIRA_CTRL_STATE(w);
    return ((KIRA_CTRL_FLAGS(w) & KIRA_CTRL_ABORT_BIT) != 0u) ||
           (st == KIRA_BG_CANCELLING) ||
           (st == KIRA_BG_ROLLED_BACK);
}

uint32_t kira_barge_compute_kv_rewind(const kira_barge_ctx_t *ctx) {
    if (!ctx) {
        return 0u;
    }

    (void)atomic_load_explicit(&ctx->hot.ctrl_word, memory_order_acquire);
    uint32_t gen  = atomic_load_explicit(&ctx->hot.generated_toks, memory_order_acquire);
    uint32_t vis  = atomic_load_explicit(&ctx->hot.visible_toks, memory_order_acquire);
    uint32_t sys  = atomic_load_explicit(&ctx->hot.kv_sys_prefix, memory_order_acquire);
    uint32_t ckpt = atomic_load_explicit(&ctx->hot.kv_turn_ckpt, memory_order_acquire);

    /* Exact C2 clamp order */
    if (gen < sys) {
        return 0u; /* Cancelled during PREWARMING before sys prefix completed */
    }
    if (vis < sys) {
        vis = sys;
    }
    if (vis > gen) {
        vis = gen; /* Strictly <= generated_toks AFTER sys floor */
    }
    if (ctx->hot.kv_cap == (uint8_t)KIRA_KV_PARTIAL_OK) {
        return vis;
    }
    if (ctx->hot.kv_cap == (uint8_t)KIRA_KV_BOUNDED_RS &&
        (gen - vis) <= (uint32_t)ctx->hot.rs_rewind_max) {
        return vis;
    }
    return (ckpt <= gen) ? ckpt : 0u;
}

/* ---- 2. Deterministic Fast-Path Classifier & Bounded Calculator ---- */

static bool is_valid_app_name(const char *name, size_t len) {
    if (len == 0u || len > 32u) {
        return false;
    }
    if (name[0] == '.') {
        return false;
    }
    for (size_t i = 0u; i < len; i++) {
        char c = name[i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  (c == '.') || (c == '_') || (c == '-');
        if (!ok) {
            return false;
        }
        if (c == '.' && (i + 1u) < len && name[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

kira_fast_route_t kira_fast_classify(const char *input, size_t len) {
    if (!input || len == 0u) {
        return KIRA_ROUTE_LLM;
    }

    size_t start = 0u;
    size_t end = len;
    while (start < end && is_ascii_space(input[start])) {
        start++;
    }
    while (end > start && is_ascii_space(input[end - 1u])) {
        end--;
    }
    if (start >= end) {
        return KIRA_ROUTE_LLM;
    }

    const char *s = input + start;
    size_t n = end - start;

    /* Explicit '=' prefix calculator expression */
    if (s[0] == '=') {
        return KIRA_ROUTE_CALC;
    }

    /* Bare arithmetic expression (digits + at least one operator, only calc chars) */
    bool has_digit = false;
    bool has_op = false;
    bool all_calc = true;
    for (size_t i = 0u; i < n; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            has_digit = true;
        } else if (c == '+' || c == '-' || c == '*' || c == '/') {
            has_op = true;
        } else if (c == '.' || c == '(' || c == ')' || c == ' ' || c == '\t') {
            /* allowed */
        } else {
            all_calc = false;
            break;
        }
    }
    if (all_calc && has_digit && has_op) {
        return KIRA_ROUTE_CALC;
    }

    /* Extract leading verb token */
    size_t verb_len = 0u;
    while (verb_len < n && !is_ascii_space(s[verb_len])) {
        verb_len++;
    }

    /* Allowlisted direct app launch: "open <name>" or "launch <name>" */
    if (ascii_ieq_n(s, verb_len, "open") || ascii_ieq_n(s, verb_len, "launch")) {
        size_t arg_pos = verb_len;
        while (arg_pos < n && is_ascii_space(s[arg_pos])) {
            arg_pos++;
        }
        size_t arg_len = n - arg_pos;
        if (arg_len == 0u) {
            return KIRA_ROUTE_LLM;
        }
        const char *arg = s + arg_pos;
        if (!is_valid_app_name(arg, arg_len)) {
            return KIRA_ROUTE_LLM;
        }
        size_t allow_cnt = sizeof(KIRA_EXEC_ALLOWLIST) / sizeof(KIRA_EXEC_ALLOWLIST[0]);
        for (size_t i = 0u; i < allow_cnt; i++) {
            size_t alen = strlen(KIRA_EXEC_ALLOWLIST[i]);
            if (arg_len == alen && memcmp(arg, KIRA_EXEC_ALLOWLIST[i], alen) == 0) {
                return KIRA_ROUTE_APP_LAUNCH;
            }
        }
        return KIRA_ROUTE_LLM;
    }

    if (match_verb_table(s, verb_len, KIRA_WIN_VERBS,
                         sizeof(KIRA_WIN_VERBS) / sizeof(KIRA_WIN_VERBS[0]))) {
        return KIRA_ROUTE_WIN_CTL;
    }
    if (match_verb_table(s, verb_len, KIRA_SYS_VERBS,
                         sizeof(KIRA_SYS_VERBS) / sizeof(KIRA_SYS_VERBS[0]))) {
        return KIRA_ROUTE_SYS_CTL;
    }
    if (match_verb_table(s, verb_len, KIRA_CLIP_VERBS,
                         sizeof(KIRA_CLIP_VERBS) / sizeof(KIRA_CLIP_VERBS[0]))) {
        return KIRA_ROUTE_CLIP_FIND;
    }

    return KIRA_ROUTE_LLM;
}

typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    uint32_t    depth;
    bool        err;
} kira_calc_parser_t;

static void calc_skip_ws(kira_calc_parser_t *p) {
    while (p->pos < p->len && is_ascii_space(p->s[p->pos])) {
        p->pos++;
    }
}

static double calc_parse_expr(kira_calc_parser_t *p);

static double calc_parse_primary(kira_calc_parser_t *p) {
    calc_skip_ws(p);
    if (p->err || p->pos >= p->len) {
        p->err = true;
        return 0.0;
    }

    if (p->s[p->pos] == '(') {
        p->pos++;
        p->depth++;
        if (p->depth > KIRA_CALC_MAX_DEPTH) {
            p->err = true;
            return 0.0;
        }
        double val = calc_parse_expr(p);
        calc_skip_ws(p);
        if (p->err || p->pos >= p->len || p->s[p->pos] != ')') {
            p->err = true;
            return 0.0;
        }
        p->pos++;
        p->depth--;
        return val;
    }

    /* Parse unsigned decimal literal */
    bool has_digits = false;
    bool has_dot = false;
    double val = 0.0;
    double frac_scale = 0.1;

    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c >= '0' && c <= '9') {
            has_digits = true;
            double d = (double)(c - '0');
            if (!has_dot) {
                val = val * 10.0 + d;
            } else {
                val += d * frac_scale;
                frac_scale *= 0.1;
            }
            if (!isfinite(val)) {
                p->err = true;
                return 0.0;
            }
            p->pos++;
        } else if (c == '.' && !has_dot) {
            has_dot = true;
            p->pos++;
        } else {
            break;
        }
    }

    if (!has_digits) {
        p->err = true;
        return 0.0;
    }
    return val;
}

static double calc_parse_unary(kira_calc_parser_t *p) {
    calc_skip_ws(p);
    if (p->err || p->pos >= p->len) {
        p->err = true;
        return 0.0;
    }
    if (p->s[p->pos] == '+' || p->s[p->pos] == '-') {
        char op = p->s[p->pos++];
        p->depth++;
        if (p->depth > KIRA_CALC_MAX_DEPTH) {
            p->err = true;
            return 0.0;
        }
        double v = calc_parse_unary(p);
        p->depth--;
        return (op == '-') ? -v : v;
    }
    return calc_parse_primary(p);
}

static double calc_parse_term(kira_calc_parser_t *p) {
    double lhs = calc_parse_unary(p);
    while (!p->err) {
        calc_skip_ws(p);
        if (p->pos >= p->len) {
            break;
        }
        char op = p->s[p->pos];
        if (op != '*' && op != '/') {
            break;
        }
        p->pos++;
        double rhs = calc_parse_unary(p);
        if (p->err) {
            return 0.0;
        }
        if (op == '*') {
            lhs *= rhs;
        } else {
            if (rhs == 0.0) {
                p->err = true;
                return 0.0;
            }
            lhs /= rhs;
        }
        if (!isfinite(lhs)) {
            p->err = true;
            return 0.0;
        }
    }
    return lhs;
}

static double calc_parse_expr(kira_calc_parser_t *p) {
    double lhs = calc_parse_term(p);
    while (!p->err) {
        calc_skip_ws(p);
        if (p->pos >= p->len) {
            break;
        }
        char op = p->s[p->pos];
        if (op != '+' && op != '-') {
            break;
        }
        p->pos++;
        double rhs = calc_parse_term(p);
        if (p->err) {
            return 0.0;
        }
        lhs = (op == '+') ? (lhs + rhs) : (lhs - rhs);
        if (!isfinite(lhs)) {
            p->err = true;
            return 0.0;
        }
    }
    return lhs;
}

bool kira_fast_eval_calc(const char *expr, size_t len, double *out_val) {
    if (!expr || len == 0u || !out_val) {
        return false;
    }

    kira_calc_parser_t p;
    p.s = expr;
    p.len = len;
    p.pos = 0u;
    p.depth = 0u;
    p.err = false;

    calc_skip_ws(&p);
    if (p.pos < p.len && p.s[p.pos] == '=') {
        p.pos++;
    }

    double result = calc_parse_expr(&p);
    calc_skip_ws(&p);

    if (p.err || p.pos != p.len || !isfinite(result)) {
        return false;
    }
    *out_val = result;
    return true;
}

/* ---- 3. Prefix-Warm Gate (U7 Battery & Thermal Synced) ---- */

uint64_t kira_warm_hash_prefix(const uint8_t *sys_prompt, size_t sys_len,
                               const uint8_t *tool_schema, size_t schema_len) {
    kira_sha256_ctx_t sctx;
    uint8_t len_buf[8];
    uint8_t dig[KIRA_SHA256_DIGEST_SIZE];

    kira_sha256_init(&sctx);

    store_le64(len_buf, (uint64_t)sys_len);
    kira_sha256_update(&sctx, len_buf, sizeof(len_buf));
    if (sys_prompt && sys_len > 0u) {
        kira_sha256_update(&sctx, sys_prompt, sys_len);
    }

    store_le64(len_buf, (uint64_t)schema_len);
    kira_sha256_update(&sctx, len_buf, sizeof(len_buf));
    if (tool_schema && schema_len > 0u) {
        kira_sha256_update(&sctx, tool_schema, schema_len);
    }

    kira_sha256_final(&sctx, dig);
    uint64_t out = load_le64(dig);

    kira_secure_zero(dig, sizeof(dig));
    kira_secure_zero(&sctx, sizeof(sctx));
    return out;
}

bool kira_warm_should_run(const kira_warm_sched_t *w, uint32_t now_ms) {
    if (!w) {
        return false;
    }
    if (w->battery_pct < 15u || w->thermal_level >= 2u) {
        return false;
    }
    if (w->active_prefix_hash == 0ULL || w->active_prefix_hash == w->warm_prefix_hash) {
        return false;
    }

    uint32_t since_focus = (uint32_t)(now_ms - w->last_focus_ms);
    if (since_focus < (uint32_t)w->debounce_ms) {
        return false;
    }

    if (w->last_warm_ms != 0u) {
        uint32_t since_warm = (uint32_t)(now_ms - w->last_warm_ms);
        if (since_warm < (uint32_t)w->cooldown_ms) {
            return false;
        }
    }

    return true;
}

/* ---- 4. 3-Tier Action Preview & Confirmation Card ---- */

kira_risk_tier_t kira_card_classify_tier(const kira_action_card_t *card,
                                         kira_risk_tier_t base_tier,
                                         uint16_t blast_flags,
                                         uint32_t wal_delta_bytes,
                                         uint32_t wal_free_entries) {
    const uint16_t high_risk_mask = (uint16_t)(KIRA_BLAST_DELETE_PERM |
                                               KIRA_BLAST_NET_EGRESS  |
                                               KIRA_BLAST_SYS_CONFIG  |
                                               KIRA_BLAST_EXEC_SHELL  |
                                               KIRA_BLAST_MULTI_TARGET);

    if (base_tier == KIRA_TIER_2_CONFIRM) {
        return KIRA_TIER_2_CONFIRM;
    }
    if ((blast_flags & high_risk_mask) != 0u) {
        return KIRA_TIER_2_CONFIRM;
    }
    if (base_tier == KIRA_TIER_0_AUTO_READ) {
        return KIRA_TIER_0_AUTO_READ;
    }

    /* Tier-1 WAL overflow & per-turn budget guard (C2 fix) */
    if (!card) {
        return KIRA_TIER_2_CONFIRM;
    }
    if (card->tier1_ops_turn >= (uint8_t)KIRA_TIER1_MAX_OPS_TURN) {
        return KIRA_TIER_2_CONFIRM;
    }
    if (wal_delta_bytes > KIRA_TIER1_MAX_WAL_BYTES) {
        return KIRA_TIER_2_CONFIRM;
    }
    if ((uint64_t)card->tier1_wal_bytes_turn + (uint64_t)wal_delta_bytes >
        (uint64_t)KIRA_TIER1_MAX_WAL_BYTES) {
        return KIRA_TIER_2_CONFIRM;
    }
    if (wal_free_entries < KIRA_TIER1_MIN_WAL_FREE) {
        return KIRA_TIER_2_CONFIRM;
    }

    return KIRA_TIER_1_UNDO_FIRST;
}

int kira_card_stage(kira_action_card_t *card,
                    uint16_t blast_flags,
                    const uint8_t *canonical_payload, size_t payload_len,
                    const kira_state_rev_input_t *state_rev,
                    const char *verb_target,
                    const char *const *diff_lines, uint8_t diff_count,
                    uint32_t now_ms, uint16_t arm_delay_ms) {
    if (!card || !state_rev || !verb_target) {
        return -EINVAL;
    }
    if (!canonical_payload && payload_len > 0u) {
        return -EINVAL;
    }
    if (diff_count > 0u && !diff_lines) {
        return -EINVAL;
    }

    uint8_t  saved_ops = card->tier1_ops_turn;
    uint32_t saved_wal_bytes = card->tier1_wal_bytes_turn;

    memset(card, 0, sizeof(*card));
    card->tier1_ops_turn = saved_ops;
    card->tier1_wal_bytes_turn = saved_wal_bytes;

    uint8_t dig[KIRA_SHA256_DIGEST_SIZE];
    const uint8_t empty_byte = 0u;
    kira_sha256(canonical_payload ? canonical_payload : &empty_byte, payload_len, dig);
    memcpy(card->payload_sha256_128, dig, 16u);
    kira_secure_zero(dig, sizeof(dig));

    hash_state_rev_128(state_rev, card->state_rev_sha256_128);

    card->wal_tx_id = 0ULL;
    card->shown_ts_ms = now_ms;
    card->arm_delay_ms = (arm_delay_ms < (uint16_t)KIRA_TIER2_MIN_ARM_MS)
                         ? (uint16_t)KIRA_TIER2_MIN_ARM_MS
                         : arm_delay_ms;
    card->blast_flags = blast_flags;
    card->risk_tier = (uint8_t)KIRA_TIER_2_CONFIRM;
    card->status = (uint8_t)KIRA_CARD_ARMING;
    card->expanded = 0u;

    bool trunc = false;
    sanitize_field(verb_target, card->verb_target, sizeof(card->verb_target),
                   &card->sanitized_dropped, &trunc);
    if (trunc) {
        card->truncated_mask |= (uint8_t)(1u << 0);
    }

    uint8_t lines = (diff_count > 3u) ? 3u : diff_count;
    card->diff_line_count = lines;
    for (uint8_t i = 0u; i < lines; i++) {
        trunc = false;
        sanitize_field(diff_lines[i], card->diff_lines[i], sizeof(card->diff_lines[i]),
                       &card->sanitized_dropped, &trunc);
        if (trunc) {
            card->truncated_mask |= (uint8_t)(1u << (1u + i));
        }
    }

    return 0;
}

kira_card_action_t kira_card_on_key(kira_action_card_t *card,
                                    kira_card_key_t key,
                                    uint32_t now_ms,
                                    const uint8_t *pending_payload, size_t payload_len,
                                    const kira_state_rev_input_t *current_state_rev) {
    if (!card) {
        return KIRA_CARD_ACT_IGNORED;
    }
    if (card->status != (uint8_t)KIRA_CARD_ARMING &&
        card->status != (uint8_t)KIRA_CARD_ARMED) {
        return KIRA_CARD_ACT_IGNORED;
    }

    if (key == KIRA_KEY_ESC) {
        card->status = (uint8_t)KIRA_CARD_DENIED;
        kira_secure_zero(card->payload_sha256_128, sizeof(card->payload_sha256_128));
        kira_secure_zero(card->state_rev_sha256_128, sizeof(card->state_rev_sha256_128));
        return KIRA_CARD_ACT_DENIED;
    }

    if (key == KIRA_KEY_E) {
        card->expanded ^= 1u;
        return KIRA_CARD_ACT_EXPANDED;
    }

    /* Hard veto: Tab NEVER approves Tier-2 destructive actions */
    if (key == KIRA_KEY_TAB) {
        return KIRA_CARD_ACT_IGNORED;
    }

    if (key == KIRA_KEY_ENTER || key == KIRA_KEY_Y) {
        uint32_t elapsed = (uint32_t)(now_ms - card->shown_ts_ms);
        if (elapsed < (uint32_t)card->arm_delay_ms) {
            return KIRA_CARD_ACT_IGNORED;
        }

        card->status = (uint8_t)KIRA_CARD_ARMED;

        if (!current_state_rev || (!pending_payload && payload_len > 0u)) {
            card->status = (uint8_t)KIRA_CARD_STALE;
            kira_secure_zero(card->payload_sha256_128, sizeof(card->payload_sha256_128));
            kira_secure_zero(card->state_rev_sha256_128, sizeof(card->state_rev_sha256_128));
            return KIRA_CARD_ACT_STALE;
        }

        uint8_t dig[KIRA_SHA256_DIGEST_SIZE];
        uint8_t cur_payload_128[16];
        uint8_t cur_rev_128[16];
        const uint8_t empty_byte = 0u;

        kira_sha256(pending_payload ? pending_payload : &empty_byte, payload_len, dig);
        memcpy(cur_payload_128, dig, 16u);
        kira_secure_zero(dig, sizeof(dig));

        hash_state_rev_128(current_state_rev, cur_rev_128);

        int payload_match = (kira_ct_memcmp(cur_payload_128, card->payload_sha256_128, 16u) == 0);
        int rev_match     = (kira_ct_memcmp(cur_rev_128, card->state_rev_sha256_128, 16u) == 0);

        kira_secure_zero(cur_payload_128, sizeof(cur_payload_128));
        kira_secure_zero(cur_rev_128, sizeof(cur_rev_128));

        /* Strictly single-use: wipe staged digests on both approve and stale */
        kira_secure_zero(card->payload_sha256_128, sizeof(card->payload_sha256_128));
        kira_secure_zero(card->state_rev_sha256_128, sizeof(card->state_rev_sha256_128));

        if (!payload_match || !rev_match) {
            card->status = (uint8_t)KIRA_CARD_STALE;
            return KIRA_CARD_ACT_STALE;
        }

        card->status = (uint8_t)KIRA_CARD_APPROVED;
        return KIRA_CARD_ACT_APPROVED;
    }

    return KIRA_CARD_ACT_IGNORED;
}

void kira_card_begin_turn(kira_action_card_t *card) {
    if (!card) {
        return;
    }
    card->tier1_ops_turn = 0u;
    card->tier1_wal_bytes_turn = 0u;
}

/* ---- 5. Built-In Selftest (10 Mandatory RFC Section 5.2 Vectors) ---- */

int kira_barge_ux_selftest(void) {
    kira_barge_ctx_t ctx;

    /* Vector 1: ABI layout & lock-free guarantees */
    if (sizeof(kira_barge_hot_t) != 64u ||
        sizeof(kira_warm_sched_t) != 64u ||
        sizeof(kira_action_card_t) != 256u ||
        sizeof(kira_barge_ctx_t) != 384u) {
        return -EFAULT;
    }

    /* Vector 2: C2 PREWARMING rewind clamp (gen < sys -> 0, never sys > gen) */
    kira_barge_init(&ctx, KIRA_KV_PARTIAL_OK, 0u);
    atomic_store_explicit(&ctx.hot.ctrl_word,
                          KIRA_CTRL_PACK(1ULL, KIRA_BG_PREWARMING, KIRA_CANCEL_NONE, 0ULL),
                          memory_order_release);
    atomic_store_explicit(&ctx.hot.kv_sys_prefix, 128u, memory_order_release);
    atomic_store_explicit(&ctx.hot.generated_toks, 40u, memory_order_release);
    if (!kira_barge_cancel(&ctx, KIRA_CANCEL_KEY_ESC, 0u, 500u)) {
        return -EINVAL;
    }
    if (!kira_barge_should_abort(&ctx)) {
        return -EINVAL;
    }
    if (kira_barge_compute_kv_rewind(&ctx) != 0u) {
        return -ERANGE;
    }

    /* Vector 3: SWA/Hybrid checkpoint rewind (returns 256, never partial 290) */
    kira_barge_init(&ctx, KIRA_KV_CHECKPOINT, 0u);
    atomic_store_explicit(&ctx.hot.kv_sys_prefix, 128u, memory_order_release);
    atomic_store_explicit(&ctx.hot.kv_turn_ckpt, 256u, memory_order_release);
    atomic_store_explicit(&ctx.hot.generated_toks, 320u, memory_order_release);
    atomic_store_explicit(&ctx.hot.visible_toks, 290u, memory_order_release);
    if (kira_barge_compute_kv_rewind(&ctx) != 256u) {
        return -ERANGE;
    }

    /* Vector 4: C2 Tab NEVER approves Tier-2 */
    const uint8_t payload[] = "{\"op\":\"rm\",\"path\":\"/tmp/test.bin\"}";
    kira_state_rev_input_t rev;
    memset(&rev, 0, sizeof(rev));
    rev.st_dev = 2049u;
    rev.st_ino = 99123u;
    rev.ctime_sec = 1700000000;
    rev.ctime_nsec = 123456789;
    rev.st_size = 4096u;
    rev.has_content_sha256 = 0u;

    const char *d0[] = { "- /tmp/test.bin (4096 B)" };
    if (kira_card_stage(&ctx.card, KIRA_BLAST_DELETE_PERM,
                        payload, sizeof(payload) - 1u, &rev,
                        "delete /tmp/test.bin", d0, 1u, 1000u, 400u) != 0) {
        return -EINVAL;
    }
    if (kira_card_on_key(&ctx.card, KIRA_KEY_TAB, 2000u,
                         payload, sizeof(payload) - 1u, &rev) != KIRA_CARD_ACT_IGNORED) {
        return -EACCES;
    }
    if (ctx.card.status == (uint8_t)KIRA_CARD_APPROVED) {
        return -EACCES;
    }

    /* Vector 5: C2 Anti-mash >= 400ms guard + single-use digest wipe */
    if (kira_card_stage(&ctx.card, KIRA_BLAST_DELETE_PERM,
                        payload, sizeof(payload) - 1u, &rev,
                        "delete /tmp/test.bin", d0, 1u, 1000u, 100u) != 0) {
        return -EINVAL;
    }
    if (ctx.card.arm_delay_ms < KIRA_TIER2_MIN_ARM_MS) {
        return -EINVAL;
    }
    if (kira_card_on_key(&ctx.card, KIRA_KEY_ENTER, 1399u,
                         payload, sizeof(payload) - 1u, &rev) != KIRA_CARD_ACT_IGNORED) {
        return -EPERM;
    }
    if (kira_card_on_key(&ctx.card, KIRA_KEY_ENTER, 1400u,
                         payload, sizeof(payload) - 1u, &rev) != KIRA_CARD_ACT_APPROVED) {
        return -EPERM;
    }
    uint8_t or_acc = 0u;
    for (size_t i = 0u; i < 16u; i++) {
        or_acc |= ctx.card.payload_sha256_128[i];
    }
    if (or_acc != 0u) {
        return -EPERM;
    }
    if (kira_card_on_key(&ctx.card, KIRA_KEY_ENTER, 1500u,
                         payload, sizeof(payload) - 1u, &rev) != KIRA_CARD_ACT_IGNORED) {
        return -EPERM;
    }

    /* Vector 6: C2 SHA-256 TOCTOU drift detection (ctime_nsec +1 and 1-bit payload flip) */
    if (kira_card_stage(&ctx.card, KIRA_BLAST_DELETE_PERM,
                        payload, sizeof(payload) - 1u, &rev,
                        "delete /tmp/test.bin", d0, 1u, 2000u, 400u) != 0) {
        return -EINVAL;
    }
    kira_state_rev_input_t rev_drifted = rev;
    rev_drifted.ctime_nsec += 1;
    if (kira_card_on_key(&ctx.card, KIRA_KEY_ENTER, 2500u,
                         payload, sizeof(payload) - 1u, &rev_drifted) != KIRA_CARD_ACT_STALE ||
        ctx.card.status != (uint8_t)KIRA_CARD_STALE) {
        return -ESTALE;
    }

    if (kira_card_stage(&ctx.card, KIRA_BLAST_DELETE_PERM,
                        payload, sizeof(payload) - 1u, &rev,
                        "delete /tmp/test.bin", d0, 1u, 3000u, 400u) != 0) {
        return -EINVAL;
    }
    uint8_t payload_flipped[sizeof(payload)];
    memcpy(payload_flipped, payload, sizeof(payload));
    payload_flipped[5] ^= 0x01u;
    if (kira_card_on_key(&ctx.card, KIRA_KEY_Y, 3500u,
                         payload_flipped, sizeof(payload) - 1u, &rev) != KIRA_CARD_ACT_STALE ||
        ctx.card.status != (uint8_t)KIRA_CARD_STALE) {
        return -ESTALE;
    }

    /* Vector 7: C2/C3 ANSI + BiDi + Truncation sanitization */
    const char *evil_diff[] = {
        "\x1b[31mrm -rf /\x1b[0m \xE2\x80\xAEtxt.gnp"
        "0123456789012345678901234567890123456789012345678901234567890123456789"
    };
    if (kira_card_stage(&ctx.card, KIRA_BLAST_EXEC_SHELL,
                        payload, sizeof(payload) - 1u, &rev,
                        "exec shell", evil_diff, 1u, 4000u, 400u) != 0) {
        return -EINVAL;
    }
    if (ctx.card.sanitized_dropped < 3u || ctx.card.truncated_mask == 0u) {
        return -EBADMSG;
    }
    size_t dlen = strlen(ctx.card.diff_lines[0]);
    if (dlen < KIRA_TRUNC_SUFFIX_LEN ||
        memcmp(ctx.card.diff_lines[0] + (dlen - KIRA_TRUNC_SUFFIX_LEN),
               KIRA_TRUNC_SUFFIX, KIRA_TRUNC_SUFFIX_LEN) != 0) {
        return -EBADMSG;
    }
    for (size_t i = 0u; i < dlen; i++) {
        uint8_t c = (uint8_t)ctx.card.diff_lines[0][i];
        if (c < 0x20u || c > 0x7Eu) {
            return -EBADMSG;
        }
    }

    /* Vector 8: C2 Tier-1 WAL overflow auto-escalation */
    kira_card_begin_turn(&ctx.card);
    if (kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                KIRA_BLAST_LOCAL_FILE, 4096u, 60u) != KIRA_TIER_1_UNDO_FIRST) {
        return -EOVERFLOW;
    }
    ctx.card.tier1_ops_turn = 1u;
    if (kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                KIRA_BLAST_LOCAL_FILE, 1024u, 60u) != KIRA_TIER_2_CONFIRM) {
        return -EOVERFLOW;
    }
    kira_card_begin_turn(&ctx.card);
    if (kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                KIRA_BLAST_LOCAL_FILE, 70000u, 60u) != KIRA_TIER_2_CONFIRM) {
        return -EOVERFLOW;
    }
    if (kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                KIRA_BLAST_LOCAL_FILE, 1024u, 3u) != KIRA_TIER_2_CONFIRM) {
        return -EOVERFLOW;
    }
    if (kira_card_classify_tier(&ctx.card, KIRA_TIER_1_UNDO_FIRST,
                                KIRA_BLAST_MULTI_TARGET, 1024u, 60u) != KIRA_TIER_2_CONFIRM) {
        return -EOVERFLOW;
    }

    /* Vector 9: C2 Fast-path allowlist & calc depth guard */
    if (kira_fast_classify("open files", 10u) != KIRA_ROUTE_APP_LAUNCH) {
        return -ENOENT;
    }
    if (kira_fast_classify("open /bin/sh;rm -rf /", 21u) != KIRA_ROUTE_LLM) {
        return -EACCES;
    }
    const char deep_expr[] =
        "=(((((((((((((((((((((((((((((((((((1)))))))))))))))))))))))))))))))))))";
    double calc_out = 0.0;
    if (kira_fast_eval_calc(deep_expr, sizeof(deep_expr) - 1u, &calc_out)) {
        return -E2BIG;
    }
    const char ok_expr[] = "=(12+8)*3/4";
    if (kira_fast_classify(ok_expr, sizeof(ok_expr) - 1u) != KIRA_ROUTE_CALC) {
        return -EINVAL;
    }
    if (!kira_fast_eval_calc(ok_expr, sizeof(ok_expr) - 1u, &calc_out) ||
        calc_out < 14.999999 || calc_out > 15.000001) {
        return -EDOM;
    }
    if (kira_fast_eval_calc("=1/0", 4u, &calc_out)) {
        return -EDOM;
    }

    /* Vector 10: Prefix-warm gate with U7 hints */
    const uint8_t sys_p[] = "KiraOS System Prompt v39";
    const uint8_t sch_p[] = "{\"tools\":[\"fs\",\"ctl\"]}";
    ctx.warm.active_prefix_hash = kira_warm_hash_prefix(sys_p, sizeof(sys_p) - 1u,
                                                        sch_p, sizeof(sch_p) - 1u);
    ctx.warm.warm_prefix_hash = 0ULL;
    ctx.warm.last_focus_ms = 1000u;
    ctx.warm.last_warm_ms = 1000u;
    ctx.warm.debounce_ms = 180u;
    ctx.warm.cooldown_ms = 1500u;

    ctx.warm.battery_pct = 80u;
    ctx.warm.thermal_level = 2u;
    if (kira_warm_should_run(&ctx.warm, 3000u)) {
        return -EBUSY;
    }

    ctx.warm.thermal_level = 0u;
    ctx.warm.battery_pct = 14u;
    if (kira_warm_should_run(&ctx.warm, 3000u)) {
        return -EBUSY;
    }

    ctx.warm.battery_pct = 80u;
    if (!kira_warm_should_run(&ctx.warm, 3000u)) {
        return -EAGAIN;
    }

    return 0;
}
