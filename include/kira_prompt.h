#ifndef KIRA_PROMPT_H
#define KIRA_PROMPT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS Local AI Prompt Template & KiraMCP v2 Tool-Schema Formatter
 * Pure C11, 100% self-contained, zero external dependencies.
 *
 * Implements:
 *   - Multi-turn prompt formatting for CHATML, GEMMA, and LLAMA3 templates
 *   - Roles: system, user, assistant, and tool (with optional tool name)
 *   - KiraMCP v2 tool-schema registration and JSON Schema serialization
 *   - Control-token detection, sanitization, and optional strict rejection
 *     for untrusted user/tool input (<|im_start|>, <|im_end|>, <|system|>,
 *     <|user|>, <|assistant|>, <|tool|>, <|end|>, <|endoftext|>,
 *     <start_of_turn>, <end_of_turn>, <bos>, <eos>, <|begin_of_text|>,
 *     <|end_of_text|>, <|start_header_id|>, <|end_header_id|>, <|eot_id|>,
 *     <|eom_id|>, <|python_tag|>, <<SYS>>, <</SYS>>, <tools>, </tools>,
 *     <tool_call>, </tool_call>, <tool_response ...>, </tool_response>,
 *     <untrusted_tool_output ...>, </untrusted_tool_output>)
 *   - 64-bit message taint provenance mask (KIRA_TAINT_PRIVILEGED /
 *     KIRA_TAINT_QUARANTINED) with effective bitwise-OR aggregation
 *   - Two-pass buffer sizing (out == NULL queries exact required length)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol & limits */
#define KIRA_PROMPT_MCP_VERSION    "KiraMCP/2.0"
#define KIRA_PROMPT_MAX_NAME       64U
#define KIRA_PROMPT_MAX_DESC       256U
#define KIRA_PROMPT_MAX_PARAMS     16U
#define KIRA_PROMPT_MAX_TOOLS      32U

/* Status / error codes */
#define KIRA_PROMPT_OK              0
#define KIRA_PROMPT_ERR_ARGS       -1
#define KIRA_PROMPT_ERR_NOMEM      -2
#define KIRA_PROMPT_ERR_FULL       -3
#define KIRA_PROMPT_ERR_EXISTS     -4
#define KIRA_PROMPT_ERR_NOT_FOUND  -5
#define KIRA_PROMPT_ERR_BUF_SMALL  -6
#define KIRA_PROMPT_ERR_INJECTION  -7
#define KIRA_PROMPT_ERR_UNTRUSTED  -8
#define KIRA_PROMPT_ERR_BUDGET     -9

/* Formatting option bitflags */
#define KIRA_PROMPT_OPT_NONE                  0U
#define KIRA_PROMPT_OPT_SANITIZE              (1U << 0) /* Defang control tokens in untrusted text */
#define KIRA_PROMPT_OPT_ADD_GEN_PROMPT        (1U << 1) /* Append assistant/model generation header */
#define KIRA_PROMPT_OPT_REJECT_CONTROL_TOKENS (1U << 2) /* Reject untrusted control tokens with ERR_INJECTION */
#define KIRA_PROMPT_OPT_DEFAULT               (KIRA_PROMPT_OPT_SANITIZE | KIRA_PROMPT_OPT_ADD_GEN_PROMPT)

/* 64-bit taint provenance bitmask for conversation messages (RFC-W20-T4-A P7) */
#define KIRA_TAINT_PRIVILEGED                 0ULL
#define KIRA_TAINT_QUARANTINED                (1ULL << 0)

/* Supported local LLM chat templates */
typedef enum {
    KIRA_PROMPT_CHATML = 0,
    KIRA_PROMPT_GEMMA  = 1,
    KIRA_PROMPT_LLAMA3 = 2
} kira_prompt_template_t;

/* Conversation turn roles */
typedef enum {
    KIRA_ROLE_SYSTEM    = 0,
    KIRA_ROLE_USER      = 1,
    KIRA_ROLE_ASSISTANT = 2,
    KIRA_ROLE_TOOL      = 3
} kira_prompt_role_t;

/* JSON Schema parameter types for KiraMCP v2 tools */
typedef enum {
    KIRA_PARAM_STRING  = 0,
    KIRA_PARAM_INTEGER = 1,
    KIRA_PARAM_NUMBER  = 2,
    KIRA_PARAM_BOOLEAN = 3,
    KIRA_PARAM_ARRAY   = 4,
    KIRA_PARAM_OBJECT  = 5
} kira_param_type_t;

/* Single parameter in a KiraMCP v2 tool schema */
typedef struct {
    char              name[KIRA_PROMPT_MAX_NAME];
    kira_param_type_t type;
    char              description[KIRA_PROMPT_MAX_DESC];
    bool              required;
} kira_mcp_param_t;

/* KiraMCP v2 tool definition */
typedef struct {
    char             name[KIRA_PROMPT_MAX_NAME];
    char             description[KIRA_PROMPT_MAX_DESC];
    kira_mcp_param_t params[KIRA_PROMPT_MAX_PARAMS];
    size_t           param_count;
} kira_mcp_tool_t;

/* Single conversation message */
typedef struct {
    kira_prompt_role_t role;
    char              *content;
    char               tool_name[KIRA_PROMPT_MAX_NAME];
    uint64_t           taint_mask;
} kira_prompt_msg_t;

/* Prompt builder & KiraMCP v2 tool registry context */
typedef struct {
    kira_prompt_template_t tmpl;
    uint32_t               options;
    kira_prompt_msg_t     *messages;
    size_t                 message_count;
    size_t                 message_capacity;
    kira_mcp_tool_t        tools[KIRA_PROMPT_MAX_TOOLS];
    size_t                 tool_count;
} kira_prompt_ctx_t;

/* -------------------------------------------------------------------------
 * Metadata helpers
 * ------------------------------------------------------------------------- */

const char *kira_prompt_template_name(kira_prompt_template_t tmpl);
const char *kira_prompt_role_name(kira_prompt_role_t role);
const char *kira_prompt_param_type_name(kira_param_type_t type);

/*
 * Compute the effective 64-bit taint mask across `count` messages by bitwise OR.
 * Returns KIRA_TAINT_PRIVILEGED (0ULL) if `msgs == NULL` or `count == 0`.
 */
uint64_t kira_prompt_effective_taint(const kira_prompt_msg_t *msgs, size_t count);

/* -------------------------------------------------------------------------
 * Control-token sanitization (prompt injection defense)
 * ------------------------------------------------------------------------- */

/*
 * Return true if `input` contains any known ChatML, Gemma, Llama 3, role,
 * or tool-envelope control token (e.g., "<|im_start|>", "<|im_end|>",
 * "<|system|>", "<end_of_turn>", "<|eot_id|>", "<|python_tag|>",
 * "<tool_call>", "<tool_response ...>").
 */
bool kira_prompt_contains_control_token(const char *input);

/*
 * Convenience alias for kira_prompt_contains_control_token().
 */
bool kira_prompt_has_control_token(const char *input);

/*
 * Copy `input` into `out`, neutralizing all known control tokens by rewriting
 * their angle brackets to "&lt;...&gt;" (or "&lt;..." for attribute-form
 * prefixes) so no raw control token remains.
 *
 * If `out` is NULL, computes the required length (excluding NUL) into
 * `*out_len` and returns KIRA_PROMPT_OK (or KIRA_PROMPT_ERR_BUF_SMALL on
 * size_t overflow).
 * If `out` is non-NULL and `out_cap` is 0 or too small, writes the required
 * length to `*out_len`, NUL-terminates `out` whenever `out_cap > 0`, and
 * returns KIRA_PROMPT_ERR_BUF_SMALL.
 * `out_len` and `out_hits` (number of neutralized tokens) may be NULL.
 */
int kira_prompt_sanitize(const char *input,
                         char *out,
                         size_t out_cap,
                         size_t *out_len,
                         size_t *out_hits);

/*
 * Neutralize chat-template role-boundary spoofing and special control tokens
 * (including "<|im_start|>", "<|im_end|>", "<|system|>", "<<SYS>>",
 * "<</SYS>>", Gemma, Llama 3, and tool-envelope delimiters) inside an
 * untrusted length-bounded user/tool/RAG span `in[0..in_len)`.
 *
 * Does not require `in` to be NUL-terminated. Supports two-pass sizing when
 * `out == NULL`. Always NUL-terminates `out` whenever `out != NULL &&
 * out_cap > 0`.
 */
int kira_prompt_neutralize_special_tokens(const char *in,
                                          size_t in_len,
                                          char *out,
                                          size_t out_cap,
                                          size_t *out_len);

/*
 * Wrap `raw_output` from `tool_name` inside an untrusted framing envelope:
 *   <untrusted_tool_output tool="...">...</untrusted_tool_output>
 *
 * Validates non-NULL pointers and `out_cap >= 64`. Neutralizes closing/opening
 * tag injection (`</untrusted_tool_output>`, `<untrusted_tool_output ...>`,
 * `<|im_end|>`, and all known template control tokens, including control-char-
 * interleaved obfuscation) and strips dangerous ASCII control characters
 * (`< 0x20` except `\n` and `\t`, plus DEL `0x7F`). Fails closed (clearing
 * `out_buf` to empty string) on invalid arguments or buffer overflow.
 *
 * Returns 0 on success, -1 on invalid arguments or buffer overflow.
 */
int kira_prompt_wrap_untrusted(const char *tool_name,
                               const char *raw_output,
                               char *out_buf,
                               size_t out_cap);

/* -------------------------------------------------------------------------
 * Context lifecycle & configuration
 * ------------------------------------------------------------------------- */

int  kira_prompt_init(kira_prompt_ctx_t *ctx, kira_prompt_template_t tmpl);
void kira_prompt_free(kira_prompt_ctx_t *ctx);
void kira_prompt_clear_messages(kira_prompt_ctx_t *ctx);
void kira_prompt_clear_tools(kira_prompt_ctx_t *ctx);

int  kira_prompt_set_template(kira_prompt_ctx_t *ctx, kira_prompt_template_t tmpl);
int  kira_prompt_set_options(kira_prompt_ctx_t *ctx, uint32_t options);

/* -------------------------------------------------------------------------
 * Multi-turn message API
 * ------------------------------------------------------------------------- */

int kira_prompt_add_message(kira_prompt_ctx_t *ctx,
                            kira_prompt_role_t role,
                            const char *content);

int kira_prompt_add_tool_message(kira_prompt_ctx_t *ctx,
                                 const char *tool_name,
                                 const char *content);

size_t kira_prompt_message_count(const kira_prompt_ctx_t *ctx);

/* -------------------------------------------------------------------------
 * KiraMCP v2 tool schema registration & JSON formatting
 * ------------------------------------------------------------------------- */

int kira_prompt_tool_init(kira_mcp_tool_t *tool,
                          const char *name,
                          const char *description);

int kira_prompt_tool_add_param(kira_mcp_tool_t *tool,
                               const char *name,
                               kira_param_type_t type,
                               const char *description,
                               bool required);

int kira_prompt_register_tool(kira_prompt_ctx_t *ctx,
                              const kira_mcp_tool_t *tool);

int kira_prompt_unregister_tool(kira_prompt_ctx_t *ctx,
                                const char *name);

size_t kira_prompt_tool_count(const kira_prompt_ctx_t *ctx);

/*
 * Serialize registered KiraMCP v2 tools into a canonical JSON object:
 *   {"protocol":"KiraMCP/2.0","tools":[...]}
 * Supports two-pass sizing when `out == NULL`. Always NUL-terminates `out`
 * whenever `out != NULL && out_cap > 0`.
 */
int kira_prompt_format_tools_json(const kira_prompt_ctx_t *ctx,
                                  char *out,
                                  size_t out_cap,
                                  size_t *out_len);

/* -------------------------------------------------------------------------
 * Full multi-turn prompt formatting
 * ------------------------------------------------------------------------- */

/*
 * Render all messages and registered KiraMCP v2 tool schemas using `ctx->tmpl`.
 * Automatically sanitizes untrusted control tokens when KIRA_PROMPT_OPT_SANITIZE
 * is set, rejects untrusted control tokens with KIRA_PROMPT_ERR_INJECTION when
 * KIRA_PROMPT_OPT_REJECT_CONTROL_TOKENS is set, and appends the assistant/model
 * generation header when KIRA_PROMPT_OPT_ADD_GEN_PROMPT is set.
 *
 * Supports two-pass sizing when `out == NULL`. Always NUL-terminates `out`
 * whenever `out != NULL && out_cap > 0`.
 */
int kira_prompt_format(const kira_prompt_ctx_t *ctx,
                       char *out,
                       size_t out_cap,
                       size_t *out_len);

/*
 * Lightweight heuristic token count estimator (~4 chars/token) for context
 * budgeting in kira-ai without loading a tokenizer model.
 */
size_t kira_prompt_estimate_tokens(const char *formatted_prompt);

/* -------------------------------------------------------------------------
 * E12: 16-slot Pinned Side-Constraint Register (RFC-W25-T4)
 * ------------------------------------------------------------------------- */

#define KIRA_SIDE_CONSTRAINT_MAX_SLOTS   16U
#define KIRA_SIDE_CONSTRAINT_MAX_TOKENS  512U
#define KIRA_SIDE_CONSTRAINT_MAX_TEXT    512U

/* Provenance classification for pinned side constraints */
typedef enum kira_constraint_prov_t {
    KIRA_CONSTRAINT_PROV_USER           = 1,
    KIRA_CONSTRAINT_PROV_SYSTEM         = 2,
    KIRA_CONSTRAINT_PROV_TOOL_UNTRUSTED = 3
} kira_constraint_prov_t;

/* Single pinned side-constraint slot */
typedef struct {
    char                   text[KIRA_SIDE_CONSTRAINT_MAX_TEXT];
    size_t                 token_est;
    kira_constraint_prov_t prov;
    bool                   occupied;
} kira_side_constraint_slot_t;

/* 16-slot pinned Side-Constraint Register (survives context compaction) */
typedef struct {
    kira_side_constraint_slot_t slots[KIRA_SIDE_CONSTRAINT_MAX_SLOTS];
    size_t                      count;
    size_t                      total_tokens;
} kira_side_constraint_reg_t;

/*
 * Initialize (zero) a 16-slot Side-Constraint Register.
 * Returns KIRA_PROMPT_OK on success, or KIRA_PROMPT_ERR_ARGS if `reg == NULL`.
 */
int kira_side_constraint_init(kira_side_constraint_reg_t *reg);

/*
 * Pin a constraint into the register.
 * STRICTLY rejects KIRA_CONSTRAINT_PROV_TOOL_UNTRUSTED provenance
 * (KIRA_PROMPT_ERR_UNTRUSTED), unknown provenance / empty text
 * (KIRA_PROMPT_ERR_ARGS), >16 slots (KIRA_PROMPT_ERR_FULL), or total_tokens
 * exceeding KIRA_SIDE_CONSTRAINT_MAX_TOKENS (512) (KIRA_PROMPT_ERR_BUDGET).
 * If `token_est == 0`, estimates tokens via kira_prompt_estimate_tokens(text).
 */
int kira_side_constraint_pin(kira_side_constraint_reg_t *reg,
                             const char *text,
                             size_t token_est,
                             kira_constraint_prov_t prov);

/*
 * Deterministically render all pinned side constraints into `out[0..out_cap)`.
 * Output is independent of mutable conversation history and survives context
 * compaction byte-for-byte identically. Neutralizes control tokens and fails
 * closed (clearing `out` to "") on error or insufficient capacity.
 */
int kira_side_constraint_render(const kira_side_constraint_reg_t *reg,
                                char *out,
                                size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROMPT_H */
