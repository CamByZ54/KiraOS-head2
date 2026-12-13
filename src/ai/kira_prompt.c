#include "kira_prompt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Known template control tokens (ordered longest-first for greedy match)
 * ------------------------------------------------------------------------- */

static const char *const k_control_tokens[] = {
    "</untrusted_tool_output>",
    "<untrusted_tool_output>",
    "<|start_header_id|>",
    "<|end_header_id|>",
    "<|begin_of_text|>",
    "</tool_response>",
    "<|end_of_text|>",
    "<start_of_turn>",
    "<tool_response>",
    "<|python_tag|>",
    "<|assistant|>",
    "<end_of_turn>",
    "<|endoftext|>",
    "<|im_start|>",
    "</tool_call>",
    "<tool_call>",
    "<|system|>",
    "<|im_end|>",
    "<|eot_id|>",
    "<|eom_id|>",
    "<|user|>",
    "<|tool|>",
    "</tools>",
    "<</SYS>>",
    "<tools>",
    "<|end|>",
    "<<SYS>>",
    "<bos>",
    "<eos>"
};

static const size_t k_control_token_count =
    sizeof(k_control_tokens) / sizeof(k_control_tokens[0]);

/* -------------------------------------------------------------------------
 * Internal helpers
 * ------------------------------------------------------------------------- */

static bool kira_valid_template(kira_prompt_template_t tmpl) {
    return tmpl == KIRA_PROMPT_CHATML ||
           tmpl == KIRA_PROMPT_GEMMA  ||
           tmpl == KIRA_PROMPT_LLAMA3;
}

static bool kira_valid_role(kira_prompt_role_t role) {
    return role == KIRA_ROLE_SYSTEM    ||
           role == KIRA_ROLE_USER      ||
           role == KIRA_ROLE_ASSISTANT ||
           role == KIRA_ROLE_TOOL;
}

static bool kira_valid_param_type(kira_param_type_t type) {
    return type == KIRA_PARAM_STRING  ||
           type == KIRA_PARAM_INTEGER ||
           type == KIRA_PARAM_NUMBER  ||
           type == KIRA_PARAM_BOOLEAN ||
           type == KIRA_PARAM_ARRAY   ||
           type == KIRA_PARAM_OBJECT;
}

static bool kira_is_ascii_space(char c) {
    return c == ' '  || c == '\t' || c == '\n' ||
           c == '\r' || c == '\f' || c == '\v';
}

static char *kira_strdup(const char *s) {
    size_t len = strlen(s);
    if (len == SIZE_MAX) {
        return NULL;
    }
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, len + 1U);
    return copy;
}

static void kira_copy_bounded(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Match a control token at the start of `p[0..rem)`. Returns its length, or 0 if none. */
static size_t kira_match_control_token_n(const char *p, size_t rem) {
    static const char k_tool_resp_prefix[] = "<tool_response";
    const size_t prefix_len = sizeof(k_tool_resp_prefix) - 1U;

    if (p == NULL || rem == 0U || *p != '<') {
        return 0U;
    }
    for (size_t i = 0U; i < k_control_token_count; ++i) {
        const char *tok = k_control_tokens[i];
        size_t tok_len = strlen(tok);
        if (rem >= tok_len && memcmp(p, tok, tok_len) == 0) {
            return tok_len;
        }
    }
    /* Prefix-match "<tool_response" followed by '>' or ASCII whitespace */
    if (rem > prefix_len && memcmp(p, k_tool_resp_prefix, prefix_len) == 0) {
        char next = p[prefix_len];
        if (next == '>') {
            return prefix_len + 1U;
        }
        if (kira_is_ascii_space(next)) {
            return prefix_len;
        }
    }
    /* Prefix-match "<untrusted_tool_output" followed by '>' or ASCII whitespace */
    {
        static const char k_untrusted_prefix[] = "<untrusted_tool_output";
        const size_t u_len = sizeof(k_untrusted_prefix) - 1U;
        if (rem > u_len && memcmp(p, k_untrusted_prefix, u_len) == 0) {
            char next = p[u_len];
            if (next == '>') {
                return u_len + 1U;
            }
            if (kira_is_ascii_space(next)) {
                return u_len;
            }
        }
    }
    return 0U;
}

/* Match a control token at the start of NUL-terminated `p`. Returns its length, or 0 if none. */
static size_t kira_match_control_token(const char *p) {
    static const char k_tool_resp_prefix[] = "<tool_response";
    const size_t prefix_len = sizeof(k_tool_resp_prefix) - 1U;

    if (p == NULL || *p != '<') {
        return 0U;
    }
    for (size_t i = 0U; i < k_control_token_count; ++i) {
        const char *tok = k_control_tokens[i];
        size_t tok_len = strlen(tok);
        if (strncmp(p, tok, tok_len) == 0) {
            return tok_len;
        }
    }
    /* Prefix-match "<tool_response" followed by '>' or ASCII whitespace */
    if (strncmp(p, k_tool_resp_prefix, prefix_len) == 0) {
        char next = p[prefix_len];
        if (next == '>') {
            return prefix_len + 1U;
        }
        if (kira_is_ascii_space(next)) {
            return prefix_len;
        }
    }
    /* Prefix-match "<untrusted_tool_output" followed by '>' or ASCII whitespace */
    {
        static const char k_untrusted_prefix[] = "<untrusted_tool_output";
        const size_t u_len = sizeof(k_untrusted_prefix) - 1U;
        if (strncmp(p, k_untrusted_prefix, u_len) == 0) {
            char next = p[u_len];
            if (next == '>') {
                return u_len + 1U;
            }
            if (kira_is_ascii_space(next)) {
                return u_len;
            }
        }
    }
    return 0U;
}

static bool kira_tools_have_control_token(const kira_prompt_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    for (size_t i = 0U; i < ctx->tool_count; ++i) {
        const kira_mcp_tool_t *t = &ctx->tools[i];
        if (kira_prompt_contains_control_token(t->name) ||
            kira_prompt_contains_control_token(t->description)) {
            return true;
        }
        for (size_t j = 0U; j < t->param_count; ++j) {
            const kira_mcp_param_t *p = &t->params[j];
            if (kira_prompt_contains_control_token(p->name) ||
                kira_prompt_contains_control_token(p->description)) {
                return true;
            }
        }
    }
    return false;
}

static bool kira_ctx_has_untrusted_control_token(const kira_prompt_ctx_t *ctx) {
    if (ctx == NULL) {
        return false;
    }
    if (kira_tools_have_control_token(ctx)) {
        return true;
    }
    for (size_t i = 0U; i < ctx->message_count; ++i) {
        const kira_prompt_msg_t *m = &ctx->messages[i];
        if (m->role == KIRA_ROLE_SYSTEM) {
            continue;
        }
        if (kira_prompt_contains_control_token(m->content) ||
            kira_prompt_contains_control_token(m->tool_name)) {
            return true;
        }
    }
    return false;
}

/* -------------------------------------------------------------------------
 * Two-pass safe string builder (supports sizing when buf == NULL)
 * ------------------------------------------------------------------------- */

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
    bool   overflow;
} kira_sb_t;

static void kira_sb_init(kira_sb_t *sb, char *buf, size_t cap) {
    sb->buf      = buf;
    sb->cap      = cap;
    sb->len      = 0U;
    sb->overflow = false;
    if (buf != NULL && cap > 0U) {
        buf[0] = '\0';
    }
}

static void kira_sb_putc(kira_sb_t *sb, char c) {
    if (sb->buf != NULL) {
        if (!sb->overflow && sb->cap > 1U && sb->len < sb->cap - 1U) {
            sb->buf[sb->len] = c;
            sb->buf[sb->len + 1U] = '\0';
        } else {
            sb->overflow = true;
        }
    }
    if (sb->len < SIZE_MAX) {
        sb->len += 1U;
    } else {
        sb->overflow = true;
    }
}

static void kira_sb_putn(kira_sb_t *sb, const char *s, size_t n) {
    if (s == NULL || n == 0U) {
        return;
    }
    if (sb->buf != NULL) {
        if (!sb->overflow && sb->cap > 1U && sb->len < sb->cap - 1U) {
            size_t avail = (sb->cap - 1U) - sb->len;
            size_t to_copy = n < avail ? n : avail;
            memcpy(sb->buf + sb->len, s, to_copy);
            sb->buf[sb->len + to_copy] = '\0';
            if (to_copy < n) {
                sb->overflow = true;
            }
        } else {
            sb->overflow = true;
        }
    }
    if (n <= SIZE_MAX - sb->len) {
        sb->len += n;
    } else {
        sb->len = SIZE_MAX;
        sb->overflow = true;
    }
}

static void kira_sb_puts(kira_sb_t *sb, const char *s) {
    if (s == NULL) {
        return;
    }
    kira_sb_putn(sb, s, strlen(s));
}

/* Append `s[0..len)`, neutralizing control tokens if `sanitize` is true. */
static void kira_sb_put_sanitized_n(kira_sb_t *sb,
                                    const char *s,
                                    size_t len,
                                    bool sanitize,
                                    size_t *out_hits) {
    size_t hits = 0U;
    if (s == NULL || len == 0U) {
        if (out_hits != NULL) {
            *out_hits = 0U;
        }
        return;
    }
    if (!sanitize) {
        kira_sb_putn(sb, s, len);
        if (out_hits != NULL) {
            *out_hits = 0U;
        }
        return;
    }

    size_t pos = 0U;
    while (pos < len) {
        const char *p = s + pos;
        size_t tok_len = kira_match_control_token_n(p, len - pos);
        if (tok_len >= 2U) {
            /* Rewrite "<...>" to "&lt;...&gt;" (or "<prefix" to "&lt;prefix") */
            kira_sb_putn(sb, "&lt;", 4U);
            if (p[tok_len - 1U] == '>') {
                kira_sb_putn(sb, p + 1U, tok_len - 2U);
                kira_sb_putn(sb, "&gt;", 4U);
            } else {
                kira_sb_putn(sb, p + 1U, tok_len - 1U);
            }
            pos += tok_len;
            hits += 1U;
        } else {
            kira_sb_putc(sb, *p);
            pos += 1U;
        }
    }

    if (out_hits != NULL) {
        *out_hits = hits;
    }
}

/* Append `s`, neutralizing control tokens if `sanitize` is true. */
static void kira_sb_put_sanitized(kira_sb_t *sb,
                                  const char *s,
                                  bool sanitize,
                                  size_t *out_hits) {
    size_t hits = 0U;
    if (s == NULL) {
        if (out_hits != NULL) {
            *out_hits = 0U;
        }
        return;
    }
    if (!sanitize) {
        kira_sb_puts(sb, s);
        if (out_hits != NULL) {
            *out_hits = 0U;
        }
        return;
    }

    const char *p = s;
    while (*p != '\0') {
        size_t tok_len = kira_match_control_token(p);
        if (tok_len >= 2U) {
            /* Rewrite "<...>" to "&lt;...&gt;" (or "<prefix" to "&lt;prefix") */
            kira_sb_putn(sb, "&lt;", 4U);
            if (p[tok_len - 1U] == '>') {
                kira_sb_putn(sb, p + 1U, tok_len - 2U);
                kira_sb_putn(sb, "&gt;", 4U);
            } else {
                kira_sb_putn(sb, p + 1U, tok_len - 1U);
            }
            p += tok_len;
            hits += 1U;
        } else {
            kira_sb_putc(sb, *p);
            p += 1U;
        }
    }

    if (out_hits != NULL) {
        *out_hits = hits;
    }
}

/* Append an XML attribute value, escaping quotes/angle brackets/newlines when sanitizing. */
static void kira_sb_put_attr_sanitized(kira_sb_t *sb,
                                       const char *s,
                                       bool sanitize) {
    if (s == NULL) {
        return;
    }
    if (!sanitize) {
        kira_sb_puts(sb, s);
        return;
    }

    const char *p = s;
    while (*p != '\0') {
        size_t tok_len = kira_match_control_token(p);
        if (tok_len >= 2U) {
            kira_sb_putn(sb, "&lt;", 4U);
            if (p[tok_len - 1U] == '>') {
                kira_sb_putn(sb, p + 1U, tok_len - 2U);
                kira_sb_putn(sb, "&gt;", 4U);
            } else {
                kira_sb_putn(sb, p + 1U, tok_len - 1U);
            }
            p += tok_len;
            continue;
        }
        switch (*p) {
            case '\"': kira_sb_putn(sb, "&quot;", 6U); break;
            case '<':  kira_sb_putn(sb, "&lt;", 4U);   break;
            case '>':  kira_sb_putn(sb, "&gt;", 4U);   break;
            case '\r':
            case '\n': kira_sb_putc(sb, ' ');          break;
            default:   kira_sb_putc(sb, *p);           break;
        }
        p += 1U;
    }
}

/* Append a single character with JSON string escaping. */
static void kira_sb_put_json_char(kira_sb_t *sb, unsigned char c) {
    switch (c) {
        case '\"': kira_sb_putn(sb, "\\\"", 2U); break;
        case '\\': kira_sb_putn(sb, "\\\\", 2U); break;
        case '\b': kira_sb_putn(sb, "\\b", 2U);  break;
        case '\f': kira_sb_putn(sb, "\\f", 2U);  break;
        case '\n': kira_sb_putn(sb, "\\n", 2U);  break;
        case '\r': kira_sb_putn(sb, "\\r", 2U);  break;
        case '\t': kira_sb_putn(sb, "\\t", 2U);  break;
        default:
            if (c < 0x20U) {
                char esc[7];
                (void)snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                kira_sb_putn(sb, esc, 6U);
            } else {
                kira_sb_putc(sb, (char)c);
            }
            break;
    }
}

/* Append a JSON-quoted string, optionally sanitizing control tokens first. */
static void kira_sb_put_json_str(kira_sb_t *sb, const char *s, bool sanitize) {
    kira_sb_putc(sb, '\"');
    if (s != NULL) {
        const char *p = s;
        while (*p != '\0') {
            if (sanitize) {
                size_t tok_len = kira_match_control_token(p);
                if (tok_len >= 2U) {
                    kira_sb_putn(sb, "&lt;", 4U);
                    if (p[tok_len - 1U] == '>') {
                        for (size_t i = 1U; i + 1U < tok_len; ++i) {
                            kira_sb_put_json_char(sb, (unsigned char)p[i]);
                        }
                        kira_sb_putn(sb, "&gt;", 4U);
                    } else {
                        for (size_t i = 1U; i < tok_len; ++i) {
                            kira_sb_put_json_char(sb, (unsigned char)p[i]);
                        }
                    }
                    p += tok_len;
                    continue;
                }
            }
            kira_sb_put_json_char(sb, (unsigned char)*p);
            p += 1U;
        }
    }
    kira_sb_putc(sb, '\"');
}

static void kira_sb_append_tools_json(kira_sb_t *sb,
                                      const kira_prompt_ctx_t *ctx,
                                      bool sanitize) {
    kira_sb_puts(sb, "{\"protocol\":");
    kira_sb_put_json_str(sb, KIRA_PROMPT_MCP_VERSION, false);
    kira_sb_puts(sb, ",\"tools\":[");

    for (size_t i = 0U; i < ctx->tool_count; ++i) {
        const kira_mcp_tool_t *t = &ctx->tools[i];
        if (i > 0U) {
            kira_sb_putc(sb, ',');
        }
        kira_sb_puts(sb, "{\"name\":");
        kira_sb_put_json_str(sb, t->name, sanitize);
        kira_sb_puts(sb, ",\"description\":");
        kira_sb_put_json_str(sb, t->description, sanitize);
        kira_sb_puts(sb, ",\"inputSchema\":{\"type\":\"object\",\"properties\":{");

        for (size_t j = 0U; j < t->param_count; ++j) {
            const kira_mcp_param_t *p = &t->params[j];
            if (j > 0U) {
                kira_sb_putc(sb, ',');
            }
            kira_sb_put_json_str(sb, p->name, sanitize);
            kira_sb_puts(sb, ":{\"type\":");
            kira_sb_put_json_str(sb, kira_prompt_param_type_name(p->type), false);
            kira_sb_puts(sb, ",\"description\":");
            kira_sb_put_json_str(sb, p->description, sanitize);
            kira_sb_putc(sb, '}');
        }

        kira_sb_puts(sb, "},\"required\":[");
        bool first_req = true;
        for (size_t j = 0U; j < t->param_count; ++j) {
            const kira_mcp_param_t *p = &t->params[j];
            if (p->required) {
                if (!first_req) {
                    kira_sb_putc(sb, ',');
                }
                kira_sb_put_json_str(sb, p->name, sanitize);
                first_req = false;
            }
        }
        kira_sb_puts(sb, "]}}");
    }

    kira_sb_puts(sb, "]}");
}

/* Append combined system messages + KiraMCP v2 <tools> block (if any). */
static void kira_sb_append_system_block(kira_sb_t *sb,
                                        const kira_prompt_ctx_t *ctx,
                                        bool sanitize) {
    bool wrote_any = false;
    for (size_t i = 0U; i < ctx->message_count; ++i) {
        const kira_prompt_msg_t *m = &ctx->messages[i];
        if (m->role == KIRA_ROLE_SYSTEM) {
            if (wrote_any) {
                kira_sb_puts(sb, "\n\n");
            }
            kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
            wrote_any = true;
        }
    }

    if (ctx->tool_count > 0U) {
        if (wrote_any) {
            kira_sb_puts(sb, "\n\n");
        }
        kira_sb_puts(sb, "<tools>\n");
        kira_sb_append_tools_json(sb, ctx, sanitize);
        kira_sb_puts(sb, "\n</tools>");
    }
}

static bool kira_has_system_or_tools(const kira_prompt_ctx_t *ctx) {
    if (ctx->tool_count > 0U) {
        return true;
    }
    for (size_t i = 0U; i < ctx->message_count; ++i) {
        if (ctx->messages[i].role == KIRA_ROLE_SYSTEM) {
            return true;
        }
    }
    return false;
}

static void kira_sb_append_tool_body(kira_sb_t *sb,
                                     const kira_prompt_msg_t *m,
                                     bool sanitize) {
    if (m->tool_name[0] != '\0') {
        kira_sb_puts(sb, "<tool_response name=\"");
        kira_sb_put_attr_sanitized(sb, m->tool_name, sanitize);
        kira_sb_puts(sb, "\">\n");
        kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
        kira_sb_puts(sb, "\n</tool_response>");
    } else {
        kira_sb_puts(sb, "<tool_response>\n");
        kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
        kira_sb_puts(sb, "\n</tool_response>");
    }
}

/* -------------------------------------------------------------------------
 * Metadata helpers
 * ------------------------------------------------------------------------- */

const char *kira_prompt_template_name(kira_prompt_template_t tmpl) {
    switch (tmpl) {
        case KIRA_PROMPT_CHATML: return "CHATML";
        case KIRA_PROMPT_GEMMA:  return "GEMMA";
        case KIRA_PROMPT_LLAMA3: return "LLAMA3";
        default:                 return "UNKNOWN";
    }
}

const char *kira_prompt_role_name(kira_prompt_role_t role) {
    switch (role) {
        case KIRA_ROLE_SYSTEM:    return "system";
        case KIRA_ROLE_USER:      return "user";
        case KIRA_ROLE_ASSISTANT: return "assistant";
        case KIRA_ROLE_TOOL:      return "tool";
        default:                  return "unknown";
    }
}

const char *kira_prompt_param_type_name(kira_param_type_t type) {
    switch (type) {
        case KIRA_PARAM_STRING:  return "string";
        case KIRA_PARAM_INTEGER: return "integer";
        case KIRA_PARAM_NUMBER:  return "number";
        case KIRA_PARAM_BOOLEAN: return "boolean";
        case KIRA_PARAM_ARRAY:   return "array";
        case KIRA_PARAM_OBJECT:  return "object";
        default:                 return "string";
    }
}

uint64_t kira_prompt_effective_taint(const kira_prompt_msg_t *msgs, size_t count) {
    uint64_t mask = KIRA_TAINT_PRIVILEGED;
    if (msgs == NULL || count == 0U) {
        return mask;
    }
    for (size_t i = 0U; i < count; ++i) {
        mask |= msgs[i].taint_mask;
    }
    return mask;
}

/* -------------------------------------------------------------------------
 * Control-token sanitization
 * ------------------------------------------------------------------------- */

bool kira_prompt_contains_control_token(const char *input) {
    if (input == NULL) {
        return false;
    }
    for (const char *p = input; *p != '\0'; ++p) {
        if (*p == '<' && kira_match_control_token(p) > 0U) {
            return true;
        }
    }
    return false;
}

bool kira_prompt_has_control_token(const char *input) {
    return kira_prompt_contains_control_token(input);
}

int kira_prompt_sanitize(const char *input,
                         char *out,
                         size_t out_cap,
                         size_t *out_len,
                         size_t *out_hits) {
    kira_sb_t sb;
    size_t hits = 0U;

    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    if (input == NULL) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        if (out_hits != NULL) {
            *out_hits = 0U;
        }
        return KIRA_PROMPT_ERR_ARGS;
    }

    kira_sb_init(&sb, out, out_cap);
    kira_sb_put_sanitized(&sb, input, true, &hits);

    if (out_len != NULL) {
        *out_len = sb.len;
    }
    if (out_hits != NULL) {
        *out_hits = hits;
    }
    if (sb.overflow || (out != NULL && out_cap == 0U)) {
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    return KIRA_PROMPT_OK;
}

int kira_prompt_neutralize_special_tokens(const char *in,
                                          size_t in_len,
                                          char *out,
                                          size_t out_cap,
                                          size_t *out_len) {
    kira_sb_t sb;

    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    if (in == NULL) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_PROMPT_ERR_ARGS;
    }

    kira_sb_init(&sb, out, out_cap);
    kira_sb_put_sanitized_n(&sb, in, in_len, true, NULL);

    if (out_len != NULL) {
        *out_len = sb.len;
    }
    if (sb.overflow || (out != NULL && out_cap == 0U)) {
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    return KIRA_PROMPT_OK;
}

static bool kira_is_untrusted_stripped_ctrl(unsigned char c) {
    return (c < 0x20U && c != (unsigned char)'\n' && c != (unsigned char)'\t') ||
           c == 0x7FU;
}

static char kira_ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Match `tok` at `p`, transparently skipping ASCII control characters that
 * will be stripped so interleaved control bytes cannot reassemble a breakout
 * token after stripping. Returns the byte span consumed in `p`, or 0.
 */
static size_t kira_match_tok_skip_ctrl(const char *p,
                                       const char *tok,
                                       bool case_insensitive) {
    size_t pi = 0U;
    size_t ti = 0U;
    while (tok[ti] != '\0') {
        while (p[pi] != '\0' && kira_is_untrusted_stripped_ctrl((unsigned char)p[pi])) {
            pi += 1U;
        }
        if (p[pi] == '\0') {
            return 0U;
        }
        char pc = case_insensitive ? kira_ascii_tolower(p[pi]) : p[pi];
        char tc = case_insensitive ? kira_ascii_tolower(tok[ti]) : tok[ti];
        if (pc != tc) {
            return 0U;
        }
        pi += 1U;
        ti += 1U;
    }
    return pi;
}

static size_t kira_match_prefix_tag_skip_ctrl(const char *p,
                                              const char *prefix,
                                              bool case_insensitive) {
    size_t span = kira_match_tok_skip_ctrl(p, prefix, case_insensitive);
    if (span == 0U) {
        return 0U;
    }
    size_t next_idx = span;
    while (p[next_idx] != '\0' && kira_is_untrusted_stripped_ctrl((unsigned char)p[next_idx])) {
        next_idx += 1U;
    }
    if (p[next_idx] == '>') {
        return next_idx + 1U;
    }
    if (p[next_idx] != '\0' && (kira_is_ascii_space(p[next_idx]) || p[next_idx] == '/')) {
        return span;
    }
    return 0U;
}

static size_t kira_match_untrusted_token(const char *p) {
    if (p == NULL || *p != '<') {
        return 0U;
    }
    /* Case-insensitive closing/opening envelope breakout tags */
    size_t span = kira_match_prefix_tag_skip_ctrl(p, "</untrusted_tool_output", true);
    if (span > 0U) {
        return span;
    }
    span = kira_match_prefix_tag_skip_ctrl(p, "<untrusted_tool_output", true);
    if (span > 0U) {
        return span;
    }
    /* All known LLM / tool control tokens */
    for (size_t i = 0U; i < k_control_token_count; ++i) {
        span = kira_match_tok_skip_ctrl(p, k_control_tokens[i], false);
        if (span > 0U) {
            return span;
        }
    }
    /* Attribute-form <tool_response ...> */
    span = kira_match_prefix_tag_skip_ctrl(p, "<tool_response", false);
    if (span > 0U) {
        return span;
    }
    return 0U;
}

static void kira_sb_put_untrusted_attr(kira_sb_t *sb, const char *s) {
    const char *p = s;
    while (*p != '\0') {
        unsigned char uc = (unsigned char)*p;
        if (uc < 0x20U || uc == 0x7FU) {
            p += 1U;
            continue;
        }
        size_t span = kira_match_untrusted_token(p);
        if (span >= 2U) {
            bool ends_gt = (p[span - 1U] == '>');
            size_t body_end = ends_gt ? (span - 1U) : span;
            kira_sb_putn(sb, "&lt;", 4U);
            for (size_t i = 1U; i < body_end; ++i) {
                unsigned char ic = (unsigned char)p[i];
                if (ic < 0x20U || ic == 0x7FU) {
                    continue;
                }
                if (ic == (unsigned char)'\"') {
                    kira_sb_putn(sb, "&quot;", 6U);
                } else if (ic == (unsigned char)'<') {
                    kira_sb_putn(sb, "&lt;", 4U);
                } else if (ic == (unsigned char)'>') {
                    kira_sb_putn(sb, "&gt;", 4U);
                } else {
                    kira_sb_putc(sb, p[i]);
                }
            }
            if (ends_gt) {
                kira_sb_putn(sb, "&gt;", 4U);
            }
            p += span;
            continue;
        }
        switch (*p) {
            case '\"': kira_sb_putn(sb, "&quot;", 6U); break;
            case '<':  kira_sb_putn(sb, "&lt;", 4U);   break;
            case '>':  kira_sb_putn(sb, "&gt;", 4U);   break;
            default:   kira_sb_putc(sb, *p);           break;
        }
        p += 1U;
    }
}

static void kira_sb_put_untrusted_body(kira_sb_t *sb, const char *s) {
    const char *p = s;
    while (*p != '\0') {
        unsigned char uc = (unsigned char)*p;
        if (kira_is_untrusted_stripped_ctrl(uc)) {
            p += 1U;
            continue;
        }
        size_t span = kira_match_untrusted_token(p);
        if (span >= 2U) {
            bool ends_gt = (p[span - 1U] == '>');
            size_t body_end = ends_gt ? (span - 1U) : span;
            kira_sb_putn(sb, "&lt;", 4U);
            for (size_t i = 1U; i < body_end; ++i) {
                if (!kira_is_untrusted_stripped_ctrl((unsigned char)p[i])) {
                    kira_sb_putc(sb, p[i]);
                }
            }
            if (ends_gt) {
                kira_sb_putn(sb, "&gt;", 4U);
            }
            p += span;
            continue;
        }
        kira_sb_putc(sb, *p);
        p += 1U;
    }
}

int kira_prompt_wrap_untrusted(const char *tool_name,
                               const char *raw_output,
                               char *out_buf,
                               size_t out_cap) {
    kira_sb_t sb;

    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }
    if (tool_name == NULL || raw_output == NULL || out_buf == NULL || out_cap < 64U) {
        return -1;
    }

    kira_sb_init(&sb, out_buf, out_cap);
    kira_sb_puts(&sb, "<untrusted_tool_output tool=\"");
    kira_sb_put_untrusted_attr(&sb, tool_name);
    kira_sb_puts(&sb, "\">");
    kira_sb_put_untrusted_body(&sb, raw_output);
    kira_sb_puts(&sb, "</untrusted_tool_output>");

    if (sb.overflow) {
        out_buf[0] = '\0';
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Context lifecycle & configuration
 * ------------------------------------------------------------------------- */

int kira_prompt_init(kira_prompt_ctx_t *ctx, kira_prompt_template_t tmpl) {
    if (ctx == NULL || !kira_valid_template(tmpl)) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->tmpl    = tmpl;
    ctx->options = KIRA_PROMPT_OPT_DEFAULT;
    return KIRA_PROMPT_OK;
}

void kira_prompt_clear_messages(kira_prompt_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    for (size_t i = 0U; i < ctx->message_count; ++i) {
        free(ctx->messages[i].content);
        ctx->messages[i].content    = NULL;
        ctx->messages[i].taint_mask = KIRA_TAINT_PRIVILEGED;
    }
    ctx->message_count = 0U;
}

void kira_prompt_clear_tools(kira_prompt_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx->tools, 0, sizeof(ctx->tools));
    ctx->tool_count = 0U;
}

void kira_prompt_free(kira_prompt_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    kira_prompt_clear_messages(ctx);
    free(ctx->messages);
    memset(ctx, 0, sizeof(*ctx));
}

int kira_prompt_set_template(kira_prompt_ctx_t *ctx, kira_prompt_template_t tmpl) {
    if (ctx == NULL || !kira_valid_template(tmpl)) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    ctx->tmpl = tmpl;
    return KIRA_PROMPT_OK;
}

int kira_prompt_set_options(kira_prompt_ctx_t *ctx, uint32_t options) {
    if (ctx == NULL) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    ctx->options = options;
    return KIRA_PROMPT_OK;
}

/* -------------------------------------------------------------------------
 * Multi-turn message API
 * ------------------------------------------------------------------------- */

static int kira_prompt_append_msg_internal(kira_prompt_ctx_t *ctx,
                                           kira_prompt_role_t role,
                                           const char *tool_name,
                                           const char *content) {
    if (ctx == NULL || !kira_valid_role(role) || content == NULL) {
        return KIRA_PROMPT_ERR_ARGS;
    }

    if (ctx->message_count == ctx->message_capacity) {
        size_t new_cap;
        if (ctx->message_capacity == 0U) {
            new_cap = 8U;
        } else {
            if (ctx->message_capacity > (SIZE_MAX / 2U) / sizeof(kira_prompt_msg_t)) {
                return KIRA_PROMPT_ERR_NOMEM;
            }
            new_cap = ctx->message_capacity * 2U;
        }
        kira_prompt_msg_t *grown = (kira_prompt_msg_t *)realloc(
            ctx->messages, new_cap * sizeof(kira_prompt_msg_t));
        if (grown == NULL) {
            return KIRA_PROMPT_ERR_NOMEM;
        }
        ctx->messages         = grown;
        ctx->message_capacity = new_cap;
    }

    char *dup = kira_strdup(content);
    if (dup == NULL) {
        return KIRA_PROMPT_ERR_NOMEM;
    }

    kira_prompt_msg_t *slot = &ctx->messages[ctx->message_count];
    slot->role       = role;
    slot->content    = dup;
    slot->taint_mask = KIRA_TAINT_PRIVILEGED;
    kira_copy_bounded(slot->tool_name, sizeof(slot->tool_name), tool_name);
    ctx->message_count += 1U;
    return KIRA_PROMPT_OK;
}

int kira_prompt_add_message(kira_prompt_ctx_t *ctx,
                            kira_prompt_role_t role,
                            const char *content) {
    return kira_prompt_append_msg_internal(ctx, role, NULL, content);
}

int kira_prompt_add_tool_message(kira_prompt_ctx_t *ctx,
                                 const char *tool_name,
                                 const char *content) {
    return kira_prompt_append_msg_internal(ctx, KIRA_ROLE_TOOL, tool_name, content);
}

size_t kira_prompt_message_count(const kira_prompt_ctx_t *ctx) {
    return (ctx != NULL) ? ctx->message_count : 0U;
}

/* -------------------------------------------------------------------------
 * KiraMCP v2 tool schema registration & JSON formatting
 * ------------------------------------------------------------------------- */

int kira_prompt_tool_init(kira_mcp_tool_t *tool,
                          const char *name,
                          const char *description) {
    if (tool == NULL || name == NULL || name[0] == '\0') {
        return KIRA_PROMPT_ERR_ARGS;
    }
    memset(tool, 0, sizeof(*tool));
    kira_copy_bounded(tool->name, sizeof(tool->name), name);
    kira_copy_bounded(tool->description, sizeof(tool->description),
                      description != NULL ? description : "");
    return KIRA_PROMPT_OK;
}

int kira_prompt_tool_add_param(kira_mcp_tool_t *tool,
                               const char *name,
                               kira_param_type_t type,
                               const char *description,
                               bool required) {
    if (tool == NULL || name == NULL || name[0] == '\0' || !kira_valid_param_type(type)) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (tool->param_count >= KIRA_PROMPT_MAX_PARAMS) {
        return KIRA_PROMPT_ERR_FULL;
    }
    for (size_t i = 0U; i < tool->param_count; ++i) {
        if (strcmp(tool->params[i].name, name) == 0) {
            return KIRA_PROMPT_ERR_EXISTS;
        }
    }

    kira_mcp_param_t *p = &tool->params[tool->param_count];
    kira_copy_bounded(p->name, sizeof(p->name), name);
    p->type = type;
    kira_copy_bounded(p->description, sizeof(p->description),
                      description != NULL ? description : "");
    p->required = required;
    tool->param_count += 1U;
    return KIRA_PROMPT_OK;
}

int kira_prompt_register_tool(kira_prompt_ctx_t *ctx,
                              const kira_mcp_tool_t *tool) {
    if (ctx == NULL || tool == NULL || tool->name[0] == '\0') {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (memchr(tool->name, '\0', sizeof(tool->name)) == NULL) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (tool->param_count > KIRA_PROMPT_MAX_PARAMS) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    for (size_t j = 0U; j < tool->param_count; ++j) {
        const kira_mcp_param_t *p = &tool->params[j];
        if (p->name[0] == '\0' ||
            memchr(p->name, '\0', sizeof(p->name)) == NULL ||
            !kira_valid_param_type(p->type)) {
            return KIRA_PROMPT_ERR_ARGS;
        }
        for (size_t k = 0U; k < j; ++k) {
            if (strcmp(tool->params[k].name, p->name) == 0) {
                return KIRA_PROMPT_ERR_ARGS;
            }
        }
    }
    if (ctx->tool_count >= KIRA_PROMPT_MAX_TOOLS) {
        return KIRA_PROMPT_ERR_FULL;
    }
    for (size_t i = 0U; i < ctx->tool_count; ++i) {
        if (strcmp(ctx->tools[i].name, tool->name) == 0) {
            return KIRA_PROMPT_ERR_EXISTS;
        }
    }

    kira_mcp_tool_t *dst = &ctx->tools[ctx->tool_count];
    *dst = *tool;
    dst->name[sizeof(dst->name) - 1U] = '\0';
    dst->description[sizeof(dst->description) - 1U] = '\0';
    for (size_t j = 0U; j < dst->param_count; ++j) {
        dst->params[j].name[sizeof(dst->params[j].name) - 1U] = '\0';
        dst->params[j].description[sizeof(dst->params[j].description) - 1U] = '\0';
    }
    ctx->tool_count += 1U;
    return KIRA_PROMPT_OK;
}

int kira_prompt_unregister_tool(kira_prompt_ctx_t *ctx, const char *name) {
    if (ctx == NULL || name == NULL || name[0] == '\0') {
        return KIRA_PROMPT_ERR_ARGS;
    }
    for (size_t i = 0U; i < ctx->tool_count; ++i) {
        if (strcmp(ctx->tools[i].name, name) == 0) {
            for (size_t j = i + 1U; j < ctx->tool_count; ++j) {
                ctx->tools[j - 1U] = ctx->tools[j];
            }
            ctx->tool_count -= 1U;
            memset(&ctx->tools[ctx->tool_count], 0, sizeof(kira_mcp_tool_t));
            return KIRA_PROMPT_OK;
        }
    }
    return KIRA_PROMPT_ERR_NOT_FOUND;
}

size_t kira_prompt_tool_count(const kira_prompt_ctx_t *ctx) {
    return (ctx != NULL) ? ctx->tool_count : 0U;
}

int kira_prompt_format_tools_json(const kira_prompt_ctx_t *ctx,
                                  char *out,
                                  size_t out_cap,
                                  size_t *out_len) {
    kira_sb_t sb;
    bool sanitize;

    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    if (ctx == NULL) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_PROMPT_ERR_ARGS;
    }

    if ((ctx->options & KIRA_PROMPT_OPT_REJECT_CONTROL_TOKENS) != 0U &&
        kira_tools_have_control_token(ctx)) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_PROMPT_ERR_INJECTION;
    }

    sanitize = (ctx->options & KIRA_PROMPT_OPT_SANITIZE) != 0U;
    kira_sb_init(&sb, out, out_cap);
    kira_sb_append_tools_json(&sb, ctx, sanitize);

    if (out_len != NULL) {
        *out_len = sb.len;
    }
    if (sb.overflow || (out != NULL && out_cap == 0U)) {
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    return KIRA_PROMPT_OK;
}

/* -------------------------------------------------------------------------
 * Template-specific renderers
 * ------------------------------------------------------------------------- */

static void kira_render_chatml(kira_sb_t *sb,
                               const kira_prompt_ctx_t *ctx,
                               bool sanitize,
                               bool add_gen) {
    if (kira_has_system_or_tools(ctx)) {
        kira_sb_puts(sb, "<|im_start|>system\n");
        kira_sb_append_system_block(sb, ctx, sanitize);
        kira_sb_puts(sb, "<|im_end|>\n");
    }

    for (size_t i = 0U; i < ctx->message_count; ++i) {
        const kira_prompt_msg_t *m = &ctx->messages[i];
        if (m->role == KIRA_ROLE_SYSTEM) {
            continue;
        }
        kira_sb_puts(sb, "<|im_start|>");
        kira_sb_puts(sb, kira_prompt_role_name(m->role));
        kira_sb_putc(sb, '\n');
        if (m->role == KIRA_ROLE_TOOL) {
            kira_sb_append_tool_body(sb, m, sanitize);
        } else {
            kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
        }
        kira_sb_puts(sb, "<|im_end|>\n");
    }

    if (add_gen) {
        kira_sb_puts(sb, "<|im_start|>assistant\n");
    }
}

static void kira_render_gemma(kira_sb_t *sb,
                              const kira_prompt_ctx_t *ctx,
                              bool sanitize,
                              bool add_gen) {
    bool has_sys = kira_has_system_or_tools(ctx);
    bool sys_emitted = false;
    bool first_non_sys_is_user = false;

    for (size_t i = 0U; i < ctx->message_count; ++i) {
        if (ctx->messages[i].role == KIRA_ROLE_SYSTEM) {
            continue;
        }
        first_non_sys_is_user = (ctx->messages[i].role == KIRA_ROLE_USER);
        break;
    }

    kira_sb_puts(sb, "<bos>");

    /*
     * Emit the system block up front whenever there is no leading user turn
     * (e.g., system-only prompts, or a leading KIRA_ROLE_TOOL / KIRA_ROLE_ASSISTANT turn).
     */
    if (has_sys && !first_non_sys_is_user) {
        kira_sb_puts(sb, "<start_of_turn>user\n");
        kira_sb_append_system_block(sb, ctx, sanitize);
        kira_sb_puts(sb, "<end_of_turn>\n");
        sys_emitted = true;
    }

    for (size_t i = 0U; i < ctx->message_count; ++i) {
        const kira_prompt_msg_t *m = &ctx->messages[i];
        if (m->role == KIRA_ROLE_SYSTEM) {
            continue;
        }
        if (m->role == KIRA_ROLE_USER) {
            kira_sb_puts(sb, "<start_of_turn>user\n");
            if (has_sys && !sys_emitted) {
                kira_sb_append_system_block(sb, ctx, sanitize);
                kira_sb_puts(sb, "\n\n");
                sys_emitted = true;
            }
            kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
            kira_sb_puts(sb, "<end_of_turn>\n");
        } else if (m->role == KIRA_ROLE_ASSISTANT) {
            kira_sb_puts(sb, "<start_of_turn>model\n");
            kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
            kira_sb_puts(sb, "<end_of_turn>\n");
        } else if (m->role == KIRA_ROLE_TOOL) {
            kira_sb_puts(sb, "<start_of_turn>user\n");
            kira_sb_append_tool_body(sb, m, sanitize);
            kira_sb_puts(sb, "<end_of_turn>\n");
        }
    }

    if (add_gen) {
        kira_sb_puts(sb, "<start_of_turn>model\n");
    }
}

static void kira_render_llama3(kira_sb_t *sb,
                               const kira_prompt_ctx_t *ctx,
                               bool sanitize,
                               bool add_gen) {
    kira_sb_puts(sb, "<|begin_of_text|>");

    if (kira_has_system_or_tools(ctx)) {
        kira_sb_puts(sb, "<|start_header_id|>system<|end_header_id|>\n\n");
        kira_sb_append_system_block(sb, ctx, sanitize);
        kira_sb_puts(sb, "<|eot_id|>");
    }

    for (size_t i = 0U; i < ctx->message_count; ++i) {
        const kira_prompt_msg_t *m = &ctx->messages[i];
        if (m->role == KIRA_ROLE_SYSTEM) {
            continue;
        }
        kira_sb_puts(sb, "<|start_header_id|>");
        kira_sb_puts(sb, kira_prompt_role_name(m->role));
        kira_sb_puts(sb, "<|end_header_id|>\n\n");
        if (m->role == KIRA_ROLE_TOOL) {
            kira_sb_append_tool_body(sb, m, sanitize);
        } else {
            kira_sb_put_sanitized(sb, m->content, sanitize, NULL);
        }
        kira_sb_puts(sb, "<|eot_id|>");
    }

    if (add_gen) {
        kira_sb_puts(sb, "<|start_header_id|>assistant<|end_header_id|>\n\n");
    }
}

/* -------------------------------------------------------------------------
 * Public prompt formatter & token estimator
 * ------------------------------------------------------------------------- */

int kira_prompt_format(const kira_prompt_ctx_t *ctx,
                       char *out,
                       size_t out_cap,
                       size_t *out_len) {
    kira_sb_t sb;
    bool sanitize;
    bool add_gen;

    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    if (ctx == NULL || !kira_valid_template(ctx->tmpl)) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_PROMPT_ERR_ARGS;
    }

    if ((ctx->options & KIRA_PROMPT_OPT_REJECT_CONTROL_TOKENS) != 0U &&
        kira_ctx_has_untrusted_control_token(ctx)) {
        if (out_len != NULL) {
            *out_len = 0U;
        }
        return KIRA_PROMPT_ERR_INJECTION;
    }

    sanitize = (ctx->options & KIRA_PROMPT_OPT_SANITIZE) != 0U;
    add_gen  = (ctx->options & KIRA_PROMPT_OPT_ADD_GEN_PROMPT) != 0U;

    kira_sb_init(&sb, out, out_cap);

    switch (ctx->tmpl) {
        case KIRA_PROMPT_CHATML:
            kira_render_chatml(&sb, ctx, sanitize, add_gen);
            break;
        case KIRA_PROMPT_GEMMA:
            kira_render_gemma(&sb, ctx, sanitize, add_gen);
            break;
        case KIRA_PROMPT_LLAMA3:
            kira_render_llama3(&sb, ctx, sanitize, add_gen);
            break;
        default:
            return KIRA_PROMPT_ERR_ARGS;
    }

    if (out_len != NULL) {
        *out_len = sb.len;
    }
    if (sb.overflow || (out != NULL && out_cap == 0U)) {
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    return KIRA_PROMPT_OK;
}

size_t kira_prompt_estimate_tokens(const char *formatted_prompt) {
    size_t len;
    if (formatted_prompt == NULL || formatted_prompt[0] == '\0') {
        return 0U;
    }
    len = strlen(formatted_prompt);
    return (len / 4U) + ((len % 4U) != 0U ? 1U : 0U);
}

/* -------------------------------------------------------------------------
 * E12: 16-slot Pinned Side-Constraint Register (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

static const char *kira_constraint_prov_label(kira_constraint_prov_t prov) {
    switch (prov) {
        case KIRA_CONSTRAINT_PROV_USER:   return "USER";
        case KIRA_CONSTRAINT_PROV_SYSTEM: return "SYSTEM";
        default:                          return NULL;
    }
}

int kira_side_constraint_init(kira_side_constraint_reg_t *reg) {
    if (reg == NULL) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    memset(reg, 0, sizeof(*reg));
    return KIRA_PROMPT_OK;
}

int kira_side_constraint_pin(kira_side_constraint_reg_t *reg,
                             const char *text,
                             size_t token_est,
                             kira_constraint_prov_t prov) {
    size_t eff_tokens;
    kira_side_constraint_slot_t *slot;

    if (reg == NULL || text == NULL || text[0] == '\0') {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (prov == KIRA_CONSTRAINT_PROV_TOOL_UNTRUSTED) {
        return KIRA_PROMPT_ERR_UNTRUSTED;
    }
    if (prov != KIRA_CONSTRAINT_PROV_USER && prov != KIRA_CONSTRAINT_PROV_SYSTEM) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (reg->count >= KIRA_SIDE_CONSTRAINT_MAX_SLOTS) {
        return KIRA_PROMPT_ERR_FULL;
    }

    eff_tokens = (token_est > 0U) ? token_est : kira_prompt_estimate_tokens(text);
    if (eff_tokens == 0U) {
        eff_tokens = 1U;
    }
    if (eff_tokens > KIRA_SIDE_CONSTRAINT_MAX_TOKENS ||
        reg->total_tokens > KIRA_SIDE_CONSTRAINT_MAX_TOKENS - eff_tokens) {
        return KIRA_PROMPT_ERR_BUDGET;
    }

    slot = &reg->slots[reg->count];
    memset(slot, 0, sizeof(*slot));
    kira_copy_bounded(slot->text, sizeof(slot->text), text);
    slot->token_est = eff_tokens;
    slot->prov      = prov;
    slot->occupied  = true;

    reg->count        += 1U;
    reg->total_tokens += eff_tokens;
    return KIRA_PROMPT_OK;
}

int kira_side_constraint_render(const kira_side_constraint_reg_t *reg,
                                char *out,
                                size_t out_cap) {
    kira_sb_t sb;

    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    if (reg == NULL || out == NULL) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (out_cap == 0U) {
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    if (reg->count > KIRA_SIDE_CONSTRAINT_MAX_SLOTS ||
        reg->total_tokens > KIRA_SIDE_CONSTRAINT_MAX_TOKENS) {
        return KIRA_PROMPT_ERR_ARGS;
    }
    if (reg->count == 0U) {
        out[0] = '\0';
        return KIRA_PROMPT_OK;
    }

    kira_sb_init(&sb, out, out_cap);
    kira_sb_puts(&sb, "[PINNED_SIDE_CONSTRAINTS]\n");

    for (size_t i = 0U; i < reg->count; ++i) {
        const kira_side_constraint_slot_t *slot = &reg->slots[i];
        const char *label;
        char prefix[32];
        int n;

        if (!slot->occupied) {
            out[0] = '\0';
            return KIRA_PROMPT_ERR_ARGS;
        }
        if (slot->prov == KIRA_CONSTRAINT_PROV_TOOL_UNTRUSTED) {
            out[0] = '\0';
            return KIRA_PROMPT_ERR_UNTRUSTED;
        }
        label = kira_constraint_prov_label(slot->prov);
        if (label == NULL) {
            out[0] = '\0';
            return KIRA_PROMPT_ERR_ARGS;
        }

        n = snprintf(prefix, sizeof(prefix), "[%zu][%s] ", i + 1U, label);
        if (n < 0 || (size_t)n >= sizeof(prefix)) {
            out[0] = '\0';
            return KIRA_PROMPT_ERR_ARGS;
        }
        kira_sb_putn(&sb, prefix, (size_t)n);
        kira_sb_put_sanitized(&sb, slot->text, true, NULL);
        kira_sb_putc(&sb, '\n');
    }

    kira_sb_puts(&sb, "[/PINNED_SIDE_CONSTRAINTS]");

    if (sb.overflow) {
        out[0] = '\0';
        return KIRA_PROMPT_ERR_BUF_SMALL;
    }
    return KIRA_PROMPT_OK;
}
