#if !defined(_DEFAULT_SOURCE) && defined(__linux__)
#define _DEFAULT_SOURCE 1
#endif
/*
 * KiraOS v1.6.0 Steam / Valve VDF & AppManifest (.acf) Library Parser
 * Pure C11, 100% self-contained, zero external dependencies.
 */

#include "kira_vdf.h"
#include "kira_hugepage.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Hard cap on total allocated DOM nodes per parse to prevent memory-exhaustion DoS */
#define KIRA_VDF_MAX_NODES 65536U

/* Internal parser state */
typedef struct {
    const char *data;
    size_t      len;
    size_t      pos;
    size_t      node_count;
} kira_vdf_lexer_t;

typedef struct vdf_arena_slab {
    kira_huge_buf_t        buf;
    size_t                 cap;
    size_t                 used;
    struct vdf_arena_slab *next;
} vdf_arena_slab_t;

typedef struct {
    vdf_arena_slab_t *head;
} vdf_arena_t;

/*
 * Contract: vdf_arena_init
 *   requires:   arena != NULL.
 *   ensures:    initializes *arena to empty (no slabs allocated yet).
 *   terminates: O(1).
 *   effects:    mutates *arena.
 */
static void vdf_arena_init(vdf_arena_t *arena) {
    if (arena) {
        arena->head = NULL;
    }
}

/*
 * Contract: vdf_arena_free
 *   requires:   arena != NULL.
 *   ensures:    unmaps/frees all 2 MiB HugePage slabs in *arena and resets head to NULL.
 *   terminates: bounded by slab count.
 *   effects:    releases HugePage/heap memory and mutates *arena.
 */
static void vdf_arena_free(vdf_arena_t *arena) {
    if (!arena) {
        return;
    }
    vdf_arena_slab_t *cur = arena->head;
    while (cur) {
        vdf_arena_slab_t *next = cur->next;
        kira_huge_buf_t hbuf = cur->buf;
        kira_huge_free(&hbuf);
        cur = next;
    }
    arena->head = NULL;
}

/*
 * Contract: vdf_arena_alloc
 *   requires:   arena != NULL && size > 0 && align is a power of two.
 *   ensures:    returns align-aligned pointer (zeroed when zero_init is true)
 *               from a >= 2 MiB HugePage-aligned slab (no 4 MiB cap), or NULL
 *               on OOM/overflow.
 *   terminates: O(1) amortized.
 *   effects:    mutates *arena (may allocate a new >= 2 MiB HugePage slab).
 */
static void *vdf_arena_alloc(vdf_arena_t *arena, size_t size, size_t align,
                             bool zero_init) {
    if (!arena || size == 0U || !kira_huge_truss_is_pow2(align)) {
        return NULL;
    }
    vdf_arena_slab_t *slab = arena->head;
    if (slab) {
        size_t aligned_off = kira_huge_align_up(slab->used, align);
        if (aligned_off >= slab->used &&
            aligned_off <= slab->cap &&
            size <= slab->cap - aligned_off) {
            void *ptr = (uint8_t *)slab->buf.ptr + aligned_off;
            if (zero_init) {
                memset(ptr, 0, size);
            }
            slab->used = aligned_off + size;
            return ptr;
        }
    }

    size_t hdr_size = kira_huge_align_up(sizeof(vdf_arena_slab_t), align);
    if (hdr_size == 0U || size > SIZE_MAX - hdr_size) {
        return NULL;
    }
    size_t min_bytes = hdr_size + size;
    size_t slab_bytes = (min_bytes <= KIRA_HUGEPAGE_SIZE)
                            ? KIRA_HUGEPAGE_SIZE
                            : kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (slab_bytes == 0U) {
        return NULL;
    }

    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc_tier(slab_bytes, KIRA_HUGE_TIER_2M, false, &hbuf) ||
        !kira_huge_truss_buf_valid(&hbuf, slab_bytes)) {
        kira_huge_free(&hbuf);
        return NULL;
    }

    vdf_arena_slab_t *new_slab = (vdf_arena_slab_t *)hbuf.ptr;
    new_slab->buf = hbuf;
    new_slab->cap = (hbuf.mapped_len > 0U) ? hbuf.mapped_len : slab_bytes;
    new_slab->used = hdr_size + size;
    new_slab->next = arena->head;
    arena->head = new_slab;

    void *ptr = (uint8_t *)hbuf.ptr + hdr_size;
    if (zero_init && hbuf.mapped_len == 0U) {
        memset(ptr, 0, size);
    }
    return ptr;
}

typedef enum {
    TOK_EOF = 0,
    TOK_STRING,
    TOK_LBRACE,
    TOK_RBRACE
} kira_vdf_tok_type_t;

/*
 * Contract: ascii_lower
 *   requires:   true.
 *   ensures:    returns ASCII lowercase of c if 'A'..'Z', else c unchanged.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static unsigned char ascii_lower(unsigned char c) {
    if (c >= (unsigned char)'A' && c <= (unsigned char)'Z') {
        return (unsigned char)(c + ('a' - 'A'));
    }
    return c;
}

/*
 * Contract: ascii_strcasecmp
 *   requires:   a and b may be NULL or NUL-terminated strings.
 *   ensures:    returns 0 iff a and b match ASCII case-insensitively.
 *   terminates: bounded by min(strlen(a), strlen(b)).
 *   effects:    none (pure).
 */
static int ascii_strcasecmp(const char *a, const char *b) {
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (*a != '\0' && *b != '\0') {
        unsigned char ca = ascii_lower((unsigned char)*a);
        unsigned char cb = ascii_lower((unsigned char)*b);
        if (ca != cb) {
            return (int)ca - (int)cb;
        }
        a++;
        b++;
    }
    return (int)ascii_lower((unsigned char)*a) - (int)ascii_lower((unsigned char)*b);
}

/*
 * Contract: is_vdf_space
 *   requires:   true.
 *   ensures:    returns non-zero iff c is ASCII whitespace.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static int is_vdf_space(unsigned char c) {
    return (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v');
}

/*
 * Contract: is_ascii_digit
 *   requires:   true.
 *   ensures:    returns non-zero iff c is '0'..'9'.
 *   terminates: constant time.
 *   effects:    none (pure).
 */
static int is_ascii_digit(unsigned char c) {
    return (c >= (unsigned char)'0' && c <= (unsigned char)'9');
}

/*
 * Contract: vdf_strndup
 *   requires:   n < SIZE_MAX; src != NULL when n > 0.
 *   ensures:    returns heap-allocated NUL-terminated copy of src[0..n), or NULL.
 *   terminates: O(n).
 *   effects:    allocates n + 1 bytes on heap.
 */
static char *vdf_strndup(const char *src, size_t n) {
    if (n == SIZE_MAX || (!src && n > 0U)) {
        return NULL;
    }
    char *copy = (char *)malloc(n + 1U);
    if (!copy) {
        return NULL;
    }
    if (n > 0U) {
        memcpy(copy, src, n);
    }
    copy[n] = '\0';
    return copy;
}

/*
 * Contract: vdf_fnv1a_ci
 *   requires:   s != NULL.
 *   ensures:    returns 64-bit FNV-1a hash of s with ASCII uppercase folded to lowercase.
 *   terminates: bounded by strlen(s).
 *   effects:    none (pure).
 */
static uint64_t vdf_fnv1a_ci(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    if (!s) {
        return h;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        h ^= (uint64_t)ascii_lower(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: vdf_arena_strndup
 *   requires:   n < SIZE_MAX; src != NULL when n > 0.
 *   ensures:    returns NUL-terminated copy of src[0..n) from arena if non-NULL,
 *               else from malloc, or NULL on OOM.
 *   terminates: O(n).
 *   effects:    allocates n + 1 bytes in *arena or on heap.
 */
static char *vdf_arena_strndup(vdf_arena_t *arena, const char *src, size_t n) {
    if (n == SIZE_MAX || (!src && n > 0U)) {
        return NULL;
    }
    if (!arena) {
        return vdf_strndup(src, n);
    }
    char *copy = (char *)vdf_arena_alloc(arena, n + 1U, 1U, false);
    if (!copy) {
        return NULL;
    }
    if (n > 0U) {
        memcpy(copy, src, n);
    }
    copy[n] = '\0';
    return copy;
}

/*
 * Contract: parse_u64_strict
 *   requires:   s != NULL && s[0] != '\0' && out_val != NULL.
 *   ensures:    parses unsigned base-10 uint64_t without overflow into *out_val.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on KIRA_VDF_OK.
 */
static int parse_u64_strict(const char *s, uint64_t *out_val) {
    if (!s || *s == '\0' || !out_val) {
        return KIRA_VDF_ERR_FORMAT;
    }
    uint64_t acc = 0U;
    const char *p = s;
    while (*p != '\0') {
        unsigned char c = (unsigned char)*p;
        if (!is_ascii_digit(c)) {
            return KIRA_VDF_ERR_FORMAT;
        }
        uint64_t digit = (uint64_t)(c - (unsigned char)'0');
        if (acc > (UINT64_MAX - digit) / 10U) {
            return KIRA_VDF_ERR_FORMAT;
        }
        acc = acc * 10U + digit;
        p++;
    }
    *out_val = acc;
    return KIRA_VDF_OK;
}

/*
 * Contract: parse_u32_strict
 *   requires:   s != NULL && s[0] != '\0' && out_val != NULL.
 *   ensures:    parses unsigned base-10 uint32_t without overflow into *out_val.
 *   terminates: bounded by strlen(s).
 *   effects:    writes *out_val on KIRA_VDF_OK.
 */
static int parse_u32_strict(const char *s, uint32_t *out_val) {
    uint64_t v = 0U;
    int rc = parse_u64_strict(s, &v);
    if (rc != KIRA_VDF_OK) {
        return rc;
    }
    if (v > (uint64_t)UINT32_MAX) {
        return KIRA_VDF_ERR_FORMAT;
    }
    *out_val = (uint32_t)v;
    return KIRA_VDF_OK;
}

/*
 * Contract: vdf_has_no_traversal
 *   requires:   p may be NULL or NUL-terminated.
 *   ensures:    returns 1 iff p is non-empty, has no control/DEL bytes, and
 *               contains no '..' directory segments.
 *   terminates: bounded by strlen(p).
 *   effects:    none (pure).
 */
static int vdf_has_no_traversal(const char *p) {
    if (!p || p[0] == '\0') {
        return 0;
    }
    const char *seg = p;
    for (const char *cur = p; ; cur++) {
        unsigned char uc = (unsigned char)*cur;
        if (uc != '\0' && (uc < 0x20U || uc == 0x7FU)) {
            return 0;
        }
        if (uc == '\0' || uc == '/' || uc == '\\') {
            size_t seg_len = (size_t)(cur - seg);
            if (seg_len == 2U && seg[0] == '.' && seg[1] == '.') {
                return 0;
            }
            if (uc == '\0') {
                break;
            }
            seg = cur + 1;
        }
    }
    return 1;
}

/*
 * Contract: vdf_is_safe_rel_subpath
 *   requires:   p may be NULL or NUL-terminated.
 *   ensures:    returns 1 iff p is relative (no leading slash or drive letter),
 *               free of '..' traversal segments, and free of control bytes.
 *   terminates: bounded by strlen(p).
 *   effects:    none (pure).
 */
static int vdf_is_safe_rel_subpath(const char *p) {
    if (!vdf_has_no_traversal(p)) {
        return 0;
    }
    if (p[0] == '/' || p[0] == '\\') {
        return 0;
    }
    unsigned char c0 = (unsigned char)p[0];
    if (((c0 >= (unsigned char)'A' && c0 <= (unsigned char)'Z') ||
         (c0 >= (unsigned char)'a' && c0 <= (unsigned char)'z')) &&
        p[1] == ':') {
        return 0;
    }
    return 1;
}

/*
 * Contract: copy_bounded
 *   requires:   dst != NULL && dst_size > 0 && src != NULL.
 *   ensures:    copies src into dst with NUL termination; returns KIRA_VDF_ERR_BUFSIZE on truncation.
 *   terminates: bounded by strlen(src).
 *   effects:    mutates dst[0..dst_size).
 */
static int copy_bounded(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0U || !src) {
        return KIRA_VDF_ERR_ARGS;
    }
    size_t slen = strlen(src);
    if (slen >= dst_size) {
        if (dst_size > 1U) {
            memcpy(dst, src, dst_size - 1U);
        }
        dst[dst_size - 1U] = '\0';
        return KIRA_VDF_ERR_BUFSIZE;
    }
    memcpy(dst, src, slen + 1U);
    return KIRA_VDF_OK;
}

/*
 * Contract: node_create
 *   requires:   key != NULL when key_len > 0.
 *   ensures:    allocates a zeroed kira_vdf_node_t (from arena if non-NULL, else heap)
 *               with optional copied key, or NULL on OOM.
 *   terminates: O(key_len).
 *   effects:    allocates node and key in *arena or on heap.
 */
static kira_vdf_node_t *node_create(vdf_arena_t *arena, const char *key,
                                    size_t key_len, kira_vdf_node_type_t type) {
    kira_vdf_node_t *node = arena
        ? (kira_vdf_node_t *)vdf_arena_alloc(arena, sizeof(kira_vdf_node_t),
                                             _Alignof(kira_vdf_node_t), true)
        : (kira_vdf_node_t *)calloc(1U, sizeof(kira_vdf_node_t));
    if (!node) {
        return NULL;
    }
    node->type = type;
    if (key) {
        node->key = vdf_arena_strndup(arena, key, key_len);
        if (!node->key) {
            if (!arena) {
                free(node);
            }
            return NULL;
        }
    }
    return node;
}

/*
 * Contract: node_ht_insert
 *   requires:   ht != NULL && ht_cap is power of two >= 32 && child != NULL.
 *   ensures:    inserts child into open-addressed hash table ht[0..ht_cap) if
 *               child->key is non-NULL and not already present case-insensitively
 *               (preserving first-occurrence semantics).
 *   terminates: bounded by ht_cap probes (load factor <= 0.5).
 *   effects:    mutates ht.
 */
static void node_ht_insert(kira_vdf_node_t **ht, size_t ht_cap,
                           kira_vdf_node_t *child) {
    if (!ht || ht_cap == 0U || !child || !child->key) {
        return;
    }
    size_t mask = ht_cap - 1U;
    size_t idx = (size_t)(vdf_fnv1a_ci(child->key) & (uint64_t)mask);
    for (size_t step = 0U; step < ht_cap; step++) {
        kira_vdf_node_t *slot = ht[idx];
        if (!slot) {
            ht[idx] = child;
            return;
        }
        if (slot->key && ascii_strcasecmp(slot->key, child->key) == 0) {
            return;
        }
        idx = (idx + 1U) & mask;
    }
}

/*
 * Contract: node_add_child
 *   requires:   parent != NULL (OBJECT), child != NULL.
 *   ensures:    appends child to parent->children, growing capacity without overflow
 *               and maintaining trailing open-addressed hash index when child_cap >= 16.
 *   terminates: amortized O(1).
 *   effects:    allocates/reallocates parent->children and mutates *parent.
 */
static int node_add_child(vdf_arena_t *arena, kira_vdf_node_t *parent,
                          kira_vdf_node_t *child) {
    if (!parent || parent->type != KIRA_VDF_NODE_OBJECT || !child) {
        return KIRA_VDF_ERR_ARGS;
    }
    if (parent->child_count == parent->child_cap) {
        size_t new_cap = (parent->child_cap == 0U) ? 8U : (parent->child_cap * 2U);
        if (new_cap < parent->child_cap) {
            return KIRA_VDF_ERR_NOMEM;
        }
        if (new_cap >= 16U && new_cap > SIZE_MAX / 3U) {
            return KIRA_VDF_ERR_NOMEM;
        }
        size_t total_ptrs = (new_cap >= 16U) ? (new_cap * 3U) : new_cap;
        if (total_ptrs < new_cap ||
            total_ptrs > SIZE_MAX / sizeof(kira_vdf_node_t *)) {
            return KIRA_VDF_ERR_NOMEM;
        }
        kira_vdf_node_t **grown = NULL;
        if (arena) {
            grown = (kira_vdf_node_t **)vdf_arena_alloc(
                arena, total_ptrs * sizeof(kira_vdf_node_t *),
                _Alignof(kira_vdf_node_t *), true);
            if (!grown) {
                return KIRA_VDF_ERR_NOMEM;
            }
            if (parent->children && parent->child_count > 0U) {
                memcpy(grown, parent->children,
                       parent->child_count * sizeof(kira_vdf_node_t *));
            }
        } else {
            grown = (kira_vdf_node_t **)realloc(
                parent->children, total_ptrs * sizeof(kira_vdf_node_t *));
            if (!grown) {
                return KIRA_VDF_ERR_NOMEM;
            }
        }
        parent->children = grown;
        parent->child_cap = new_cap;

        if (new_cap >= 16U) {
            size_t ht_cap = new_cap * 2U;
            kira_vdf_node_t **ht = parent->children + new_cap;
            if (!arena) {
                memset(ht, 0, ht_cap * sizeof(kira_vdf_node_t *));
            }
            for (size_t i = 0U; i < parent->child_count; i++) {
                node_ht_insert(ht, ht_cap, parent->children[i]);
            }
        }
    }
    parent->children[parent->child_count++] = child;
    if (parent->child_cap >= 16U) {
        node_ht_insert(parent->children + parent->child_cap,
                       parent->child_cap * 2U, child);
    }
    return KIRA_VDF_OK;
}

/*
 * Contract: kira_vdf_free
 *   requires:   root == NULL or root is a valid tree from kira_vdf_parse().
 *   ensures:    iteratively frees all nodes, keys, and string values without recursion.
 *   terminates: bounded by total allocated node count.
 *   effects:    releases heap memory.
 */
void kira_vdf_free(kira_vdf_node_t *root) {
    if (!root) {
        return;
    }
    kira_vdf_node_t *inline_stack[64];
    kira_vdf_node_t **stack = inline_stack;
    size_t cap = sizeof(inline_stack) / sizeof(inline_stack[0]);
    size_t sp = 0U;
    stack[sp++] = root;

    while (sp > 0U) {
        kira_vdf_node_t *cur = stack[--sp];
        if (!cur) {
            continue;
        }
        if (cur->children) {
            for (size_t i = 0U; i < cur->child_count; i++) {
                kira_vdf_node_t *ch = cur->children[i];
                if (!ch) {
                    continue;
                }
                if (sp == cap) {
                    size_t new_cap = (cap <= SIZE_MAX / 2U) ? (cap * 2U) : 0U;
                    if (new_cap == 0U || new_cap > SIZE_MAX / sizeof(kira_vdf_node_t *)) {
                        /* Fallback only if worklist cannot grow */
                        kira_vdf_free(ch);
                        continue;
                    }
                    kira_vdf_node_t **grown = NULL;
                    if (stack == inline_stack) {
                        grown = (kira_vdf_node_t **)malloc(new_cap * sizeof(kira_vdf_node_t *));
                        if (grown) {
                            memcpy(grown, inline_stack, sp * sizeof(kira_vdf_node_t *));
                        }
                    } else {
                        grown = (kira_vdf_node_t **)realloc(stack, new_cap * sizeof(kira_vdf_node_t *));
                    }
                    if (!grown) {
                        kira_vdf_free(ch);
                        continue;
                    }
                    stack = grown;
                    cap = new_cap;
                }
                stack[sp++] = ch;
            }
            free(cur->children);
        }
        free(cur->key);
        free(cur->value);
        free(cur);
    }

    if (stack != inline_stack) {
        free(stack);
    }
}

/*
 * Contract: lexer_skip_ws_and_comments
 *   requires:   lex != NULL && lex->data != NULL.
 *   ensures:    advances lex->pos past ASCII whitespace and // line comments, never past lex->len;
 *               returns KIRA_VDF_ERR_SYNTAX if an embedded NUL byte appears in a comment.
 *   terminates: bounded by lex->len - lex->pos.
 *   effects:    mutates lex->pos.
 */
static int lexer_skip_ws_and_comments(kira_vdf_lexer_t *lex) {
    while (lex->pos < lex->len) {
        unsigned char c = (unsigned char)lex->data[lex->pos];
        if (is_vdf_space(c)) {
            lex->pos++;
            continue;
        }
        if (c == '/' && (lex->pos + 1U) < lex->len &&
            lex->data[lex->pos + 1U] == '/') {
            lex->pos += 2U;
            while (lex->pos < lex->len && lex->data[lex->pos] != '\n') {
                if (lex->data[lex->pos] == '\0') {
                    return KIRA_VDF_ERR_SYNTAX;
                }
                lex->pos++;
            }
            continue;
        }
        break;
    }
    return KIRA_VDF_OK;
}

/*
 * Contract: lexer_next
 *   requires:   lex != NULL && out_type != NULL && (buf != NULL || buf_cap == 0).
 *   ensures:    reads next VDF token into buf within buf_cap, rejecting NUL bytes and unterminated strings.
 *   terminates: bounded by lex->len - lex->pos.
 *   effects:    mutates lex->pos, *out_type, *buf, and *out_len (if non-NULL).
 */
static int lexer_next(kira_vdf_lexer_t *lex, kira_vdf_tok_type_t *out_type,
                      char *buf, size_t buf_cap, size_t *out_len) {
    int ws_rc = lexer_skip_ws_and_comments(lex);
    if (ws_rc != KIRA_VDF_OK) {
        return ws_rc;
    }

    if (out_len) {
        *out_len = 0U;
    }

    if (lex->pos >= lex->len) {
        *out_type = TOK_EOF;
        if (buf && buf_cap > 0U) {
            buf[0] = '\0';
        }
        return KIRA_VDF_OK;
    }

    char c = lex->data[lex->pos];
    if (c == '\0') {
        return KIRA_VDF_ERR_SYNTAX;
    }
    if (c == '{') {
        lex->pos++;
        *out_type = TOK_LBRACE;
        return KIRA_VDF_OK;
    }
    if (c == '}') {
        lex->pos++;
        *out_type = TOK_RBRACE;
        return KIRA_VDF_OK;
    }

    size_t w = 0U;

    if (c == '"') {
        /* Quoted string with backslash escapes */
        lex->pos++; /* consume opening '"' */
        int closed = 0;
        while (lex->pos < lex->len) {
            char ch = lex->data[lex->pos++];
            if (ch == '\0') {
                return KIRA_VDF_ERR_SYNTAX;
            }
            if (ch == '"') {
                closed = 1;
                break;
            }
            if (ch == '\\') {
                if (lex->pos >= lex->len) {
                    return KIRA_VDF_ERR_SYNTAX;
                }
                char esc = lex->data[lex->pos++];
                if (esc == '\0') {
                    return KIRA_VDF_ERR_SYNTAX;
                }
                switch (esc) {
                    case '"':  ch = '"';  break;
                    case '\\': ch = '\\'; break;
                    case 'n':  ch = '\n'; break;
                    case 'r':  ch = '\r'; break;
                    case 't':  ch = '\t'; break;
                    default:   ch = esc;  break;
                }
            }
            if (w + 1U >= buf_cap) {
                return KIRA_VDF_ERR_LIMIT;
            }
            buf[w++] = ch;
        }
        if (!closed) {
            return KIRA_VDF_ERR_SYNTAX;
        }
        if (!buf || buf_cap == 0U) {
            return KIRA_VDF_ERR_LIMIT;
        }
        buf[w] = '\0';
        *out_type = TOK_STRING;
        if (out_len) {
            *out_len = w;
        }
        return KIRA_VDF_OK;
    }

    /* Unquoted token: stops at whitespace, quotes, braces, or // comment */
    while (lex->pos < lex->len) {
        unsigned char uc = (unsigned char)lex->data[lex->pos];
        if (uc == '\0') {
            return KIRA_VDF_ERR_SYNTAX;
        }
        if (is_vdf_space(uc) || uc == '"' || uc == '{' || uc == '}') {
            break;
        }
        if (uc == '/' && (lex->pos + 1U) < lex->len &&
            lex->data[lex->pos + 1U] == '/') {
            break;
        }
        if (w + 1U >= buf_cap) {
            return KIRA_VDF_ERR_LIMIT;
        }
        buf[w++] = (char)uc;
        lex->pos++;
    }

    if (w == 0U) {
        return KIRA_VDF_ERR_SYNTAX;
    }

    buf[w] = '\0';
    *out_type = TOK_STRING;
    if (out_len) {
        *out_len = w;
    }
    return KIRA_VDF_OK;
}

/*
 * Contract: parse_object_body
 *   requires:   lex != NULL && parent != NULL && tok_buf != NULL && tok_buf_cap >= KIRA_VDF_MAX_TOKEN.
 *   ensures:    parses KeyValues entries into parent, enforcing depth <= KIRA_VDF_MAX_DEPTH and
 *               node_count <= KIRA_VDF_MAX_NODES.
 *   terminates: bounded by lex->len - lex->pos and depth <= KIRA_VDF_MAX_DEPTH.
 *   effects:    mutates *lex, *parent, and tok_buf; allocates child nodes in *arena or on heap.
 */
static int parse_object_body(kira_vdf_lexer_t *lex, vdf_arena_t *arena,
                             kira_vdf_node_t *parent, unsigned int depth,
                             int expect_rbrace, char *tok_buf,
                             size_t tok_buf_cap) {
    if (depth > KIRA_VDF_MAX_DEPTH) {
        return KIRA_VDF_ERR_DEPTH;
    }

    for (;;) {
        kira_vdf_tok_type_t tok = TOK_EOF;
        size_t key_len = 0U;
        int rc = lexer_next(lex, &tok, tok_buf, tok_buf_cap, &key_len);
        if (rc != KIRA_VDF_OK) {
            return rc;
        }

        if (tok == TOK_EOF) {
            return expect_rbrace ? KIRA_VDF_ERR_SYNTAX : KIRA_VDF_OK;
        }
        if (tok == TOK_RBRACE) {
            return expect_rbrace ? KIRA_VDF_OK : KIRA_VDF_ERR_SYNTAX;
        }
        if (tok != TOK_STRING) {
            /* Unexpected '{' without a key */
            return KIRA_VDF_ERR_SYNTAX;
        }

        char *key_copy = vdf_arena_strndup(arena, tok_buf, key_len);
        if (!key_copy) {
            return KIRA_VDF_ERR_NOMEM;
        }

        kira_vdf_tok_type_t val_tok = TOK_EOF;
        size_t val_len = 0U;
        rc = lexer_next(lex, &val_tok, tok_buf, tok_buf_cap, &val_len);
        if (rc != KIRA_VDF_OK) {
            if (!arena) {
                free(key_copy);
            }
            return rc;
        }

        if (val_tok == TOK_STRING) {
            if (lex->node_count >= KIRA_VDF_MAX_NODES) {
                if (!arena) {
                    free(key_copy);
                }
                return KIRA_VDF_ERR_LIMIT;
            }
            kira_vdf_node_t *leaf = node_create(arena, NULL, 0U, KIRA_VDF_NODE_STRING);
            if (!leaf) {
                if (!arena) {
                    free(key_copy);
                }
                return KIRA_VDF_ERR_NOMEM;
            }
            leaf->key = key_copy;
            leaf->value = vdf_arena_strndup(arena, tok_buf, val_len);
            if (!leaf->value) {
                if (!arena) {
                    kira_vdf_free(leaf);
                }
                return KIRA_VDF_ERR_NOMEM;
            }
            rc = node_add_child(arena, parent, leaf);
            if (rc != KIRA_VDF_OK) {
                if (!arena) {
                    kira_vdf_free(leaf);
                }
                return rc;
            }
            lex->node_count++;
        } else if (val_tok == TOK_LBRACE) {
            /* Enforce nesting depth cap strictly before allocating or recursing */
            if (depth >= KIRA_VDF_MAX_DEPTH) {
                if (!arena) {
                    free(key_copy);
                }
                return KIRA_VDF_ERR_DEPTH;
            }
            if (lex->node_count >= KIRA_VDF_MAX_NODES) {
                if (!arena) {
                    free(key_copy);
                }
                return KIRA_VDF_ERR_LIMIT;
            }
            kira_vdf_node_t *sub = node_create(arena, NULL, 0U, KIRA_VDF_NODE_OBJECT);
            if (!sub) {
                if (!arena) {
                    free(key_copy);
                }
                return KIRA_VDF_ERR_NOMEM;
            }
            sub->key = key_copy;
            rc = node_add_child(arena, parent, sub);
            if (rc != KIRA_VDF_OK) {
                if (!arena) {
                    kira_vdf_free(sub);
                }
                return rc;
            }
            lex->node_count++;
            rc = parse_object_body(lex, arena, sub, depth + 1U, 1, tok_buf, tok_buf_cap);
            if (rc != KIRA_VDF_OK) {
                return rc;
            }
        } else {
            /* EOF or '}' where a value or '{' was expected */
            if (!arena) {
                free(key_copy);
            }
            return KIRA_VDF_ERR_SYNTAX;
        }
    }
}

/*
 * Contract: vdf_parse_internal
 *   requires:   out_root != NULL; data != NULL when len > 0.
 *   ensures:    parses KeyValues buffer into *out_root using arena if non-NULL or
 *               individual heap allocations otherwise; enforces depth, token, and node limits.
 *   terminates: bounded by input length len and recursion depth <= KIRA_VDF_MAX_DEPTH.
 *   effects:    allocates DOM tree in *arena or on heap; sets *out_root.
 */
static int vdf_parse_internal(const char *data, size_t len, vdf_arena_t *arena,
                              kira_vdf_node_t **out_root) {
    if (!out_root || (!data && len > 0U)) {
        return KIRA_VDF_ERR_ARGS;
    }
    *out_root = NULL;

    kira_vdf_lexer_t lex;
    lex.data = data ? data : "";
    lex.len = len;
    lex.pos = 0U;
    lex.node_count = 1U; /* count synthetic root */

    /* Skip UTF-8 BOM if present */
    if (lex.len >= 3U &&
        (unsigned char)lex.data[0] == 0xEFU &&
        (unsigned char)lex.data[1] == 0xBBU &&
        (unsigned char)lex.data[2] == 0xBFU) {
        lex.pos = 3U;
    }

    kira_vdf_node_t *root = node_create(arena, "", 0U, KIRA_VDF_NODE_OBJECT);
    if (!root) {
        return KIRA_VDF_ERR_NOMEM;
    }

    char *tok_buf = (char *)malloc(KIRA_VDF_MAX_TOKEN);
    if (!tok_buf) {
        if (!arena) {
            kira_vdf_free(root);
        }
        return KIRA_VDF_ERR_NOMEM;
    }

    int rc = parse_object_body(&lex, arena, root, 0U, 0, tok_buf, KIRA_VDF_MAX_TOKEN);
    free(tok_buf);

    if (rc != KIRA_VDF_OK) {
        if (!arena) {
            kira_vdf_free(root);
        }
        return rc;
    }

    *out_root = root;
    return KIRA_VDF_OK;
}

/*
 * Contract: kira_vdf_parse
 *   requires:   out_root != NULL; data != NULL when len > 0.
 *   ensures:    parses KeyValues buffer within KIRA_VDF_MAX_DEPTH, KIRA_VDF_MAX_TOKEN,
 *               and KIRA_VDF_MAX_NODES; sets *out_root on success or NULL on error.
 *   terminates: bounded by input length len and recursion depth <= KIRA_VDF_MAX_DEPTH.
 *   effects:    allocates DOM tree in *out_root (caller frees via kira_vdf_free).
 */
int kira_vdf_parse(const char *data, size_t len, kira_vdf_node_t **out_root) {
    return vdf_parse_internal(data, len, NULL, out_root);
}

/*
 * Contract: kira_vdf_find
 *   requires:   none (NULL-safe).
 *   ensures:    returns first direct child node matching key case-insensitively, or NULL;
 *               uses O(1) hash probe when child_count > 8 and trailing hash table is active.
 *   terminates: O(1) expected when indexed; bounded by obj->child_count otherwise.
 *   effects:    none (pure).
 */
const kira_vdf_node_t *kira_vdf_find(const kira_vdf_node_t *obj, const char *key) {
    if (!obj || obj->type != KIRA_VDF_NODE_OBJECT || !key) {
        return NULL;
    }
    if (obj->child_count > 8U && obj->child_cap >= 16U &&
        kira_huge_truss_is_pow2(obj->child_cap) && obj->children) {
        size_t ht_cap = obj->child_cap * 2U;
        size_t mask = ht_cap - 1U;
        kira_vdf_node_t *const *ht = obj->children + obj->child_cap;
        size_t idx = (size_t)(vdf_fnv1a_ci(key) & (uint64_t)mask);
        for (size_t step = 0U; step < ht_cap; step++) {
            const kira_vdf_node_t *cand = ht[idx];
            if (!cand) {
                return NULL;
            }
            if (cand->key && ascii_strcasecmp(cand->key, key) == 0) {
                return cand;
            }
            idx = (idx + 1U) & mask;
        }
        return NULL;
    }
    for (size_t i = 0U; i < obj->child_count; i++) {
        const kira_vdf_node_t *child = obj->children[i];
        if (child && child->key && ascii_strcasecmp(child->key, key) == 0) {
            return child;
        }
    }
    return NULL;
}

/*
 * Contract: kira_vdf_get_string
 *   requires:   none (returns NULL if obj or key is NULL or not an object).
 *   ensures:    returns pointer to NUL-terminated string value for matching key, or NULL.
 *   terminates: bounded by direct child count of obj.
 *   effects:    none (pure).
 */
const char *kira_vdf_get_string(const kira_vdf_node_t *obj, const char *key) {
    const kira_vdf_node_t *node = kira_vdf_find(obj, key);
    if (!node || node->type != KIRA_VDF_NODE_STRING) {
        return NULL;
    }
    return node->value;
}

/*
 * Contract: kira_vdf_get_u64
 *   requires:   out_val != NULL; obj and key valid.
 *   ensures:    parses base-10 uint64_t without overflow into *out_val on 0; -1 otherwise.
 *   terminates: bounded by child lookup + decimal digit count.
 *   effects:    writes *out_val on success.
 */
int kira_vdf_get_u64(const kira_vdf_node_t *obj, const char *key, uint64_t *out_val) {
    if (!obj || !key || !out_val) {
        return KIRA_VDF_ERR_ARGS;
    }
    const char *s = kira_vdf_get_string(obj, key);
    if (!s) {
        return KIRA_VDF_ERR_NOT_FOUND;
    }
    return parse_u64_strict(s, out_val);
}

/*
 * Contract: kira_vdf_get_u32
 *   requires:   out_val != NULL; obj and key valid.
 *   ensures:    parses base-10 uint32_t without overflow into *out_val on 0; -1 otherwise.
 *   terminates: bounded by child lookup + decimal digit count.
 *   effects:    writes *out_val on success.
 */
int kira_vdf_get_u32(const kira_vdf_node_t *obj, const char *key, uint32_t *out_val) {
    if (!obj || !key || !out_val) {
        return KIRA_VDF_ERR_ARGS;
    }
    const char *s = kira_vdf_get_string(obj, key);
    if (!s) {
        return KIRA_VDF_ERR_NOT_FOUND;
    }
    return parse_u32_strict(s, out_val);
}

/*
 * Contract: kira_vdf_parse_appmanifest
 *   requires:   data != NULL && len > 0 && out_app != NULL.
 *   ensures:    validates AppState numeric fields without overflow, rejects path
 *               traversal or absolute installdir, and populates *out_app.
 *   terminates: bounded by input length len and fixed field extraction.
 *   effects:    writes *out_app; temporary DOM freed before return.
 */
int kira_vdf_parse_appmanifest(const char *data, size_t len,
                               kira_vdf_appmanifest_t *out_app) {
    if (!data || len == 0U || !out_app) {
        return KIRA_VDF_ERR_ARGS;
    }
    memset(out_app, 0, sizeof(*out_app));

    vdf_arena_t arena;
    vdf_arena_init(&arena);

    kira_vdf_node_t *root = NULL;
    int rc = vdf_parse_internal(data, len, &arena, &root);
    if (rc != KIRA_VDF_OK) {
        vdf_arena_free(&arena);
        return rc;
    }

    const kira_vdf_node_t *appstate = kira_vdf_find(root, "AppState");
    if (!appstate || appstate->type != KIRA_VDF_NODE_OBJECT) {
        vdf_arena_free(&arena);
        return KIRA_VDF_ERR_NOT_FOUND;
    }

    /* Required: appid */
    rc = kira_vdf_get_u32(appstate, "appid", &out_app->appid);
    if (rc != KIRA_VDF_OK) {
        vdf_arena_free(&arena);
        return rc;
    }

    /* Optional string fields with strict bounds checks */
    const char *name = kira_vdf_get_string(appstate, "name");
    if (name) {
        rc = copy_bounded(out_app->name, sizeof(out_app->name), name);
        if (rc != KIRA_VDF_OK) {
            vdf_arena_free(&arena);
            return rc;
        }
    }

    const char *installdir = kira_vdf_get_string(appstate, "installdir");
    if (installdir) {
        if (installdir[0] != '\0' && !vdf_is_safe_rel_subpath(installdir)) {
            vdf_arena_free(&arena);
            return KIRA_VDF_ERR_FORMAT;
        }
        rc = copy_bounded(out_app->installdir, sizeof(out_app->installdir), installdir);
        if (rc != KIRA_VDF_OK) {
            vdf_arena_free(&arena);
            return rc;
        }
    }

    /* Numeric fields: validate strictly if present */
    rc = kira_vdf_get_u64(appstate, "SizeOnDisk", &out_app->size_on_disk);
    if (rc != KIRA_VDF_OK && rc != KIRA_VDF_ERR_NOT_FOUND) {
        vdf_arena_free(&arena);
        return rc;
    }

    rc = kira_vdf_get_u32(appstate, "StateFlags", &out_app->state_flags);
    if (rc != KIRA_VDF_OK && rc != KIRA_VDF_ERR_NOT_FOUND) {
        vdf_arena_free(&arena);
        return rc;
    }

    rc = kira_vdf_get_u64(appstate, "LastUpdated", &out_app->last_updated);
    if (rc != KIRA_VDF_OK && rc != KIRA_VDF_ERR_NOT_FOUND) {
        vdf_arena_free(&arena);
        return rc;
    }

    rc = kira_vdf_get_u32(appstate, "buildid", &out_app->buildid);
    if (rc != KIRA_VDF_OK && rc != KIRA_VDF_ERR_NOT_FOUND) {
        vdf_arena_free(&arena);
        return rc;
    }

    vdf_arena_free(&arena);
    return KIRA_VDF_OK;
}

/*
 * Contract: kira_vdf_app_is_installed
 *   requires:   none (returns 0 if app == NULL).
 *   ensures:    returns 1 iff app != NULL and state_flags has KIRA_STEAM_STATE_FULLY_INSTALLED.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_vdf_app_is_installed(const kira_vdf_appmanifest_t *app) {
    if (!app) {
        return 0;
    }
    return (app->state_flags & KIRA_STEAM_STATE_FULLY_INSTALLED) != 0U ? 1 : 0;
}

/*
 * Contract: kira_vdf_parse_libraryfolders
 *   requires:   data != NULL && len > 0 && out_libs != NULL.
 *   ensures:    parses up to KIRA_VDF_MAX_LIBRARIES slots, rejects '..' traversal
 *               and control characters in library paths, and populates *out_libs.
 *   terminates: bounded by input length len and libraryfolders child count.
 *   effects:    writes *out_libs; temporary HugePage arena freed before return.
 */
int kira_vdf_parse_libraryfolders(const char *data, size_t len,
                                  kira_vdf_library_list_t *out_libs) {
    if (!data || len == 0U || !out_libs) {
        return KIRA_VDF_ERR_ARGS;
    }
    memset(out_libs, 0, sizeof(*out_libs));

    vdf_arena_t arena;
    vdf_arena_init(&arena);

    kira_vdf_node_t *root = NULL;
    int rc = vdf_parse_internal(data, len, &arena, &root);
    if (rc != KIRA_VDF_OK) {
        vdf_arena_free(&arena);
        return rc;
    }

    const kira_vdf_node_t *lf = kira_vdf_find(root, "libraryfolders");
    if (!lf || lf->type != KIRA_VDF_NODE_OBJECT) {
        vdf_arena_free(&arena);
        return KIRA_VDF_ERR_NOT_FOUND;
    }

    for (size_t i = 0U; i < lf->child_count; i++) {
        const kira_vdf_node_t *entry = lf->children[i];
        if (!entry || !entry->key) {
            continue;
        }

        /* Only numeric keys represent Steam library slots ("0", "1", "2", ...) */
        uint32_t slot_idx = 0U;
        if (parse_u32_strict(entry->key, &slot_idx) != KIRA_VDF_OK) {
            continue;
        }

        if (out_libs->count >= KIRA_VDF_MAX_LIBRARIES) {
            vdf_arena_free(&arena);
            return KIRA_VDF_ERR_LIMIT;
        }

        kira_vdf_library_folder_t *dst = &out_libs->folders[out_libs->count];
        memset(dst, 0, sizeof(*dst));
        dst->index = slot_idx;

        if (entry->type == KIRA_VDF_NODE_OBJECT) {
            const char *path = kira_vdf_get_string(entry, "path");
            if (!path || !vdf_has_no_traversal(path)) {
                vdf_arena_free(&arena);
                return KIRA_VDF_ERR_FORMAT;
            }
            rc = copy_bounded(dst->path, sizeof(dst->path), path);
            if (rc != KIRA_VDF_OK) {
                vdf_arena_free(&arena);
                return rc;
            }

            const char *label = kira_vdf_get_string(entry, "label");
            if (label) {
                rc = copy_bounded(dst->label, sizeof(dst->label), label);
                if (rc != KIRA_VDF_OK) {
                    vdf_arena_free(&arena);
                    return rc;
                }
            }

            rc = kira_vdf_get_u64(entry, "totalsize", &dst->total_size);
            if (rc != KIRA_VDF_OK && rc != KIRA_VDF_ERR_NOT_FOUND) {
                vdf_arena_free(&arena);
                return rc;
            }

            const kira_vdf_node_t *apps = kira_vdf_find(entry, "apps");
            if (apps && apps->type == KIRA_VDF_NODE_OBJECT) {
                dst->app_count = (apps->child_count > (size_t)UINT32_MAX)
                                     ? UINT32_MAX
                                     : (uint32_t)apps->child_count;
            }
        } else {
            /* Legacy Steam libraryfolders.vdf format: "1" "/path/to/library" */
            if (!entry->value || !vdf_has_no_traversal(entry->value)) {
                vdf_arena_free(&arena);
                return KIRA_VDF_ERR_FORMAT;
            }
            rc = copy_bounded(dst->path, sizeof(dst->path), entry->value);
            if (rc != KIRA_VDF_OK) {
                vdf_arena_free(&arena);
                return rc;
            }
        }

        out_libs->count++;
    }

    vdf_arena_free(&arena);
    return KIRA_VDF_OK;
}

/*
 * Contract: kira_vdf_strerror
 *   requires:   none.
 *   ensures:    returns non-NULL static NUL-terminated error string for err.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_vdf_strerror(int err) {
    switch (err) {
        case KIRA_VDF_OK:            return "ok";
        case KIRA_VDF_ERR_ARGS:      return "invalid arguments";
        case KIRA_VDF_ERR_NOMEM:     return "out of memory";
        case KIRA_VDF_ERR_SYNTAX:    return "VDF syntax error";
        case KIRA_VDF_ERR_DEPTH:     return "maximum nesting depth exceeded";
        case KIRA_VDF_ERR_FORMAT:    return "invalid field format";
        case KIRA_VDF_ERR_NOT_FOUND: return "required key or section not found";
        case KIRA_VDF_ERR_BUFSIZE:   return "value exceeds destination buffer";
        case KIRA_VDF_ERR_LIMIT:     return "parser limit exceeded";
        default:                     return "unknown error";
    }
}
