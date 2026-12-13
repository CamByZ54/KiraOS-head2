#include "kira_nftables.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Internal Helpers (Pure ISO C11)
 * ========================================================================= */

static int nft_strcasecmp(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) {
            return ca - cb;
        }
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static bool nft_copy_name(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (!dst || !src || dst_cap == 0u || src[0] == '\0') {
        return false;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        return false;
    }
    memcpy(dst, src, len + 1u);
    return true;
}

static bool nft_parse_u32_strict(const char *s, size_t len, uint32_t *out) {
    uint32_t val = 0u;
    size_t i;
    if (!s || len == 0u || !out) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (!isdigit((unsigned char)s[i])) {
            return false;
        }
        if (val > 429496729u) {
            return false;
        }
        uint32_t digit = (uint32_t)(s[i] - '0');
        if (val == 429496729u && digit > 5u) {
            return false;
        }
        val = val * 10u + digit;
    }
    *out = val;
    return true;
}

static bool nft_parse_port_range(const char *tok, kira_nft_port_range_t *out) {
    const char *sep = NULL;
    size_t sep_len = 0u;
    size_t tok_len;
    uint32_t p1 = 0u, p2 = 0u;

    if (!tok || !out || tok[0] == '\0') {
        return false;
    }
    tok_len = strlen(tok);

    /* Support both "8000..8080" and "8000-8080" */
    sep = strstr(tok, "..");
    if (sep) {
        sep_len = 2u;
    } else {
        sep = strchr(tok, '-');
        if (sep) {
            sep_len = 1u;
        }
    }

    if (!sep) {
        if (!nft_parse_u32_strict(tok, tok_len, &p1) || p1 > 65535u) {
            return false;
        }
        out->min_port = (uint16_t)p1;
        out->max_port = (uint16_t)p1;
        return true;
    }

    size_t left_len = (size_t)(sep - tok);
    const char *right = sep + sep_len;
    size_t right_len = strlen(right);
    if (left_len == 0u || right_len == 0u) {
        return false;
    }
    if (!nft_parse_u32_strict(tok, left_len, &p1) ||
        !nft_parse_u32_strict(right, right_len, &p2)) {
        return false;
    }
    if (p1 > 65535u || p2 > 65535u || p1 > p2) {
        return false;
    }
    out->min_port = (uint16_t)p1;
    out->max_port = (uint16_t)p2;
    return true;
}

static bool nft_parse_ct_states(const char *tok, uint32_t *out_mask) {
    uint32_t mask = 0u;
    const char *p = tok;

    if (!tok || !out_mask || tok[0] == '\0') {
        return false;
    }

    while (*p != '\0') {
        char part[32];
        size_t n = 0u;
        while (*p != '\0' && *p != ',') {
            if (n + 1u >= sizeof(part)) {
                return false;
            }
            part[n++] = *p++;
        }
        part[n] = '\0';
        if (*p == ',') {
            p++;
            if (*p == '\0') {
                return false; /* trailing comma */
            }
        }
        if (n == 0u) {
            return false;
        }

        if (nft_strcasecmp(part, "new") == 0) {
            mask |= KIRA_NFT_CT_NEW;
        } else if (nft_strcasecmp(part, "established") == 0) {
            mask |= KIRA_NFT_CT_ESTABLISHED;
        } else if (nft_strcasecmp(part, "related") == 0) {
            mask |= KIRA_NFT_CT_RELATED;
        } else if (nft_strcasecmp(part, "invalid") == 0) {
            mask |= KIRA_NFT_CT_INVALID;
        } else {
            return false;
        }
    }

    if (mask == 0u) {
        return false;
    }
    *out_mask = mask;
    return true;
}

/* Tokenize rule text into tokens, supporting quoted strings for log prefix */
typedef struct {
    char   text[64];
    bool   quoted;
} nft_token_t;

static int nft_tokenize(const char *input, nft_token_t *tokens, size_t max_tokens) {
    const char *p = input;
    size_t count = 0u;

    if (!input || !tokens) {
        return -1;
    }

    while (*p != '\0') {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        if (count >= max_tokens) {
            return -1;
        }

        size_t len = 0u;
        if (*p == '"') {
            p++;
            tokens[count].quoted = true;
            while (*p != '\0' && *p != '"') {
                if (len + 1u >= sizeof(tokens[count].text)) {
                    return -1;
                }
                tokens[count].text[len++] = *p++;
            }
            if (*p != '"') {
                return -1; /* unterminated quote */
            }
            p++;
            tokens[count].text[len] = '\0';
        } else {
            tokens[count].quoted = false;
            while (*p != '\0' && !isspace((unsigned char)*p)) {
                if (len + 1u >= sizeof(tokens[count].text)) {
                    return -1;
                }
                tokens[count].text[len++] = *p++;
            }
            tokens[count].text[len] = '\0';
        }
        count++;
    }

    return (int)count;
}

/* =========================================================================
 * IPv4 & CIDR Helpers
 * ========================================================================= */

uint32_t kira_nft_ipv4(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return ((uint32_t)a << 24) |
           ((uint32_t)b << 16) |
           ((uint32_t)c << 8)  |
           ((uint32_t)d);
}

uint32_t kira_nft_prefix_mask(uint8_t prefixlen) {
    if (prefixlen == 0u) {
        return 0u;
    }
    if (prefixlen >= 32u) {
        return 0xFFFFFFFFu;
    }
    return 0xFFFFFFFFu << (32u - (uint32_t)prefixlen);
}

kira_nft_err_t kira_nft_parse_ipv4(const char *str, uint32_t *out_ip) {
    uint32_t octets[4];
    const char *p = str;
    int i;

    if (!str || !out_ip || str[0] == '\0') {
        return KIRA_NFT_ERR_INVAL;
    }

    for (i = 0; i < 4; i++) {
        const char *start = p;
        while (*p != '\0' && *p != '.') {
            p++;
        }
        size_t len = (size_t)(p - start);
        uint32_t val = 0u;
        if (len == 0u || len > 3u || !nft_parse_u32_strict(start, len, &val) || val > 255u) {
            return KIRA_NFT_ERR_SYNTAX;
        }
        octets[i] = val;
        if (i < 3) {
            if (*p != '.') {
                return KIRA_NFT_ERR_SYNTAX;
            }
            p++;
        } else {
            if (*p != '\0') {
                return KIRA_NFT_ERR_SYNTAX;
            }
        }
    }

    *out_ip = kira_nft_ipv4((uint8_t)octets[0],
                            (uint8_t)octets[1],
                            (uint8_t)octets[2],
                            (uint8_t)octets[3]);
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_parse_cidr(const char *str, kira_nft_cidr_t *out_cidr) {
    const char *slash;
    char ip_buf[32];
    uint32_t ip = 0u;
    uint32_t prefix = 32u;
    kira_nft_err_t err;

    if (!str || !out_cidr || str[0] == '\0') {
        return KIRA_NFT_ERR_INVAL;
    }

    slash = strchr(str, '/');
    if (slash) {
        size_t ip_len = (size_t)(slash - str);
        const char *pfx_str = slash + 1;
        size_t pfx_len = strlen(pfx_str);
        if (ip_len == 0u || ip_len >= sizeof(ip_buf) || pfx_len == 0u || pfx_len > 2u) {
            return KIRA_NFT_ERR_SYNTAX;
        }
        memcpy(ip_buf, str, ip_len);
        ip_buf[ip_len] = '\0';
        if (!nft_parse_u32_strict(pfx_str, pfx_len, &prefix) || prefix > 32u) {
            return KIRA_NFT_ERR_RANGE;
        }
        err = kira_nft_parse_ipv4(ip_buf, &ip);
    } else {
        err = kira_nft_parse_ipv4(str, &ip);
    }

    if (err != KIRA_NFT_OK) {
        return err;
    }

    out_cidr->prefixlen = (uint8_t)prefix;
    out_cidr->mask = kira_nft_prefix_mask((uint8_t)prefix);
    out_cidr->addr = ip & out_cidr->mask;
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_format_ipv4(uint32_t ip, char *buf, size_t buf_len) {
    int n;
    if (!buf || buf_len == 0u) {
        return KIRA_NFT_ERR_INVAL;
    }
    n = snprintf(buf, buf_len, "%u.%u.%u.%u",
                 (unsigned)((ip >> 24) & 0xFFu),
                 (unsigned)((ip >> 16) & 0xFFu),
                 (unsigned)((ip >> 8)  & 0xFFu),
                 (unsigned)(ip & 0xFFu));
    if (n < 0 || (size_t)n >= buf_len) {
        return KIRA_NFT_ERR_BUF_SMALL;
    }
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_format_cidr(const kira_nft_cidr_t *cidr, char *buf, size_t buf_len) {
    int n;
    if (!cidr || !buf || buf_len == 0u) {
        return KIRA_NFT_ERR_INVAL;
    }
    n = snprintf(buf, buf_len, "%u.%u.%u.%u/%u",
                 (unsigned)((cidr->addr >> 24) & 0xFFu),
                 (unsigned)((cidr->addr >> 16) & 0xFFu),
                 (unsigned)((cidr->addr >> 8)  & 0xFFu),
                 (unsigned)(cidr->addr & 0xFFu),
                 (unsigned)cidr->prefixlen);
    if (n < 0 || (size_t)n >= buf_len) {
        return KIRA_NFT_ERR_BUF_SMALL;
    }
    return KIRA_NFT_OK;
}

bool kira_nft_cidr_match(const kira_nft_cidr_t *cidr, uint32_t ip) {
    if (!cidr) {
        return false;
    }
    return (ip & cidr->mask) == cidr->addr;
}

/* =========================================================================
 * Rule Compiler & Text Parser
 * ========================================================================= */

void kira_nft_rule_init(kira_nft_rule_t *rule) {
    if (!rule) {
        return;
    }
    memset(rule, 0, sizeof(*rule));
    rule->proto = KIRA_NFT_PROTO_ANY;
    rule->verdict = KIRA_NFT_VERDICT_ACCEPT;
}

static kira_nft_err_t nft_emit_insn(kira_nft_rule_t *rule,
                                    uint8_t op,
                                    uint16_t arg16,
                                    uint32_t imm1,
                                    uint32_t imm2) {
    if (rule->insn_count >= KIRA_NFT_MAX_INSNS) {
        return KIRA_NFT_ERR_FULL;
    }
    kira_nft_insn_t *ins = &rule->insns[rule->insn_count++];
    ins->op = op;
    ins->flags = 0u;
    ins->arg16 = arg16;
    ins->imm1 = imm1;
    ins->imm2 = imm2;
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_compile_rule(kira_nft_rule_t *rule) {
    kira_nft_err_t err;

    if (!rule) {
        return KIRA_NFT_ERR_INVAL;
    }

    /* Validate semantic constraints */
    if ((rule->match_mask & (KIRA_NFT_MATCH_SPORT | KIRA_NFT_MATCH_DPORT)) != 0u) {
        if ((rule->match_mask & KIRA_NFT_MATCH_PROTO) != 0u &&
            rule->proto == KIRA_NFT_PROTO_ICMP) {
            return KIRA_NFT_ERR_INVAL;
        }
    }
    if ((rule->match_mask & KIRA_NFT_MATCH_SPORT) != 0u &&
        rule->sport.min_port > rule->sport.max_port) {
        return KIRA_NFT_ERR_RANGE;
    }
    if ((rule->match_mask & KIRA_NFT_MATCH_DPORT) != 0u &&
        rule->dport.min_port > rule->dport.max_port) {
        return KIRA_NFT_ERR_RANGE;
    }
    if ((rule->match_mask & KIRA_NFT_MATCH_SADDR) != 0u && rule->saddr.prefixlen > 32u) {
        return KIRA_NFT_ERR_RANGE;
    }
    if ((rule->match_mask & KIRA_NFT_MATCH_DADDR) != 0u && rule->daddr.prefixlen > 32u) {
        return KIRA_NFT_ERR_RANGE;
    }

    /* Normalize CIDRs */
    if ((rule->match_mask & KIRA_NFT_MATCH_SADDR) != 0u) {
        rule->saddr.mask = kira_nft_prefix_mask(rule->saddr.prefixlen);
        rule->saddr.addr &= rule->saddr.mask;
    }
    if ((rule->match_mask & KIRA_NFT_MATCH_DADDR) != 0u) {
        rule->daddr.mask = kira_nft_prefix_mask(rule->daddr.prefixlen);
        rule->daddr.addr &= rule->daddr.mask;
    }

    /* Emit ordered fast-fail VM bytecode: cheapest scalar checks first */
    rule->insn_count = 0u;
    rule->compiled = false;

    if ((rule->match_mask & KIRA_NFT_MATCH_PROTO) != 0u &&
        rule->proto != KIRA_NFT_PROTO_ANY) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_PROTO, 0u, (uint32_t)rule->proto, 0u);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_CTSTATE) != 0u &&
        rule->ct_state_mask != KIRA_NFT_CT_ANY) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_CTSTATE, 0u, rule->ct_state_mask, 0u);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_DPORT) != 0u) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_DPORT, 0u,
                            (uint32_t)rule->dport.min_port,
                            (uint32_t)rule->dport.max_port);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_SPORT) != 0u) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_SPORT, 0u,
                            (uint32_t)rule->sport.min_port,
                            (uint32_t)rule->sport.max_port);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_SADDR) != 0u &&
        rule->saddr.prefixlen > 0u) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_SADDR, 0u,
                            rule->saddr.addr, rule->saddr.mask);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_DADDR) != 0u &&
        rule->daddr.prefixlen > 0u) {
        err = nft_emit_insn(rule, KIRA_NFT_OP_MATCH_DADDR, 0u,
                            rule->daddr.addr, rule->daddr.mask);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    err = nft_emit_insn(rule, KIRA_NFT_OP_VERDICT, 0u, (uint32_t)rule->verdict, 0u);
    if (err != KIRA_NFT_OK) {
        return err;
    }

    rule->compiled = true;
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_parse_rule(const char *rule_text, kira_nft_rule_t *out_rule) {
    nft_token_t tokens[32];
    int ntok;
    int i = 0;
    kira_nft_rule_t rule;
    bool has_verdict = false;
    bool has_log = false;

    if (!rule_text || !out_rule) {
        return KIRA_NFT_ERR_INVAL;
    }

    ntok = nft_tokenize(rule_text, tokens, 32u);
    if (ntok <= 0) {
        return KIRA_NFT_ERR_SYNTAX;
    }

    kira_nft_rule_init(&rule);

    while (i < ntok) {
        const char *t = tokens[i].text;

        /* Optional leading family / meta qualifiers */
        if (nft_strcasecmp(t, "ip") == 0) {
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "meta") == 0) {
            if (i + 2 >= ntok || nft_strcasecmp(tokens[i + 1].text, "l4proto") != 0) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            i += 2;
            t = tokens[i].text;
            /* fall through to protocol parsing */
        }

        /* Protocols */
        if (nft_strcasecmp(t, "tcp") == 0) {
            if ((rule.match_mask & KIRA_NFT_MATCH_PROTO) != 0u && rule.proto != KIRA_NFT_PROTO_TCP) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.proto = KIRA_NFT_PROTO_TCP;
            rule.match_mask |= KIRA_NFT_MATCH_PROTO;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "udp") == 0) {
            if ((rule.match_mask & KIRA_NFT_MATCH_PROTO) != 0u && rule.proto != KIRA_NFT_PROTO_UDP) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.proto = KIRA_NFT_PROTO_UDP;
            rule.match_mask |= KIRA_NFT_MATCH_PROTO;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "icmp") == 0) {
            if ((rule.match_mask & KIRA_NFT_MATCH_PROTO) != 0u && rule.proto != KIRA_NFT_PROTO_ICMP) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.proto = KIRA_NFT_PROTO_ICMP;
            rule.match_mask |= KIRA_NFT_MATCH_PROTO;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "any") == 0) {
            rule.proto = KIRA_NFT_PROTO_ANY;
            i++;
            continue;
        }

        /* Source / Destination IPv4 CIDR */
        if (nft_strcasecmp(t, "saddr") == 0) {
            kira_nft_err_t err;
            if (i + 1 >= ntok) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            err = kira_nft_parse_cidr(tokens[i + 1].text, &rule.saddr);
            if (err != KIRA_NFT_OK) {
                return err;
            }
            rule.match_mask |= KIRA_NFT_MATCH_SADDR;
            i += 2;
            continue;
        }
        if (nft_strcasecmp(t, "daddr") == 0) {
            kira_nft_err_t err;
            if (i + 1 >= ntok) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            err = kira_nft_parse_cidr(tokens[i + 1].text, &rule.daddr);
            if (err != KIRA_NFT_OK) {
                return err;
            }
            rule.match_mask |= KIRA_NFT_MATCH_DADDR;
            i += 2;
            continue;
        }

        /* Source / Destination port or port range */
        if (nft_strcasecmp(t, "dport") == 0) {
            if (i + 1 >= ntok || !nft_parse_port_range(tokens[i + 1].text, &rule.dport)) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.match_mask |= KIRA_NFT_MATCH_DPORT;
            i += 2;
            continue;
        }
        if (nft_strcasecmp(t, "sport") == 0) {
            if (i + 1 >= ntok || !nft_parse_port_range(tokens[i + 1].text, &rule.sport)) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.match_mask |= KIRA_NFT_MATCH_SPORT;
            i += 2;
            continue;
        }

        /* Connection tracking state: "ct state <states>" or "state <states>" */
        if (nft_strcasecmp(t, "ct") == 0) {
            uint32_t mask = 0u;
            if (i + 2 >= ntok || nft_strcasecmp(tokens[i + 1].text, "state") != 0) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            if (!nft_parse_ct_states(tokens[i + 2].text, &mask)) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.ct_state_mask |= mask;
            rule.match_mask |= KIRA_NFT_MATCH_CTSTATE;
            i += 3;
            continue;
        }
        if (nft_strcasecmp(t, "state") == 0) {
            uint32_t mask = 0u;
            if (i + 1 >= ntok || !nft_parse_ct_states(tokens[i + 1].text, &mask)) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.ct_state_mask |= mask;
            rule.match_mask |= KIRA_NFT_MATCH_CTSTATE;
            i += 2;
            continue;
        }

        /* Optional "counter" keyword (counters are always active per rule) */
        if (nft_strcasecmp(t, "counter") == 0) {
            i++;
            continue;
        }

        /* Logging modifier: "log" [prefix "<text>"] followed by "accept" */
        if (nft_strcasecmp(t, "log") == 0) {
            has_log = true;
            i++;
            if (i + 1 < ntok && nft_strcasecmp(tokens[i].text, "prefix") == 0) {
                if (!nft_copy_name(rule.log_prefix, sizeof(rule.log_prefix), tokens[i + 1].text)) {
                    return KIRA_NFT_ERR_RANGE;
                }
                i += 2;
            }
            continue;
        }

        /* Verdicts */
        if (nft_strcasecmp(t, "accept") == 0) {
            if (has_verdict) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.verdict = has_log ? KIRA_NFT_VERDICT_LOG_ACCEPT : KIRA_NFT_VERDICT_ACCEPT;
            has_verdict = true;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "log_accept") == 0) {
            if (has_verdict) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.verdict = KIRA_NFT_VERDICT_LOG_ACCEPT;
            has_verdict = true;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "drop") == 0) {
            if (has_verdict || has_log) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.verdict = KIRA_NFT_VERDICT_DROP;
            has_verdict = true;
            i++;
            continue;
        }
        if (nft_strcasecmp(t, "reject") == 0) {
            if (has_verdict || has_log) {
                return KIRA_NFT_ERR_SYNTAX;
            }
            rule.verdict = KIRA_NFT_VERDICT_REJECT;
            has_verdict = true;
            i++;
            continue;
        }

        /* Unrecognized token */
        return KIRA_NFT_ERR_SYNTAX;
    }

    if (!has_verdict) {
        return KIRA_NFT_ERR_SYNTAX;
    }

    kira_nft_err_t cerr = kira_nft_compile_rule(&rule);
    if (cerr != KIRA_NFT_OK) {
        return cerr;
    }

    *out_rule = rule;
    return KIRA_NFT_OK;
}

static bool nft_append_str(char *buf, size_t cap, size_t *pos, const char *s) {
    size_t len = strlen(s);
    if (*pos + len >= cap) {
        return false;
    }
    memcpy(buf + *pos, s, len);
    *pos += len;
    buf[*pos] = '\0';
    return true;
}

kira_nft_err_t kira_nft_format_rule(const kira_nft_rule_t *rule, char *buf, size_t buf_len) {
    size_t pos = 0u;
    char tmp[64];

    if (!rule || !buf || buf_len == 0u) {
        return KIRA_NFT_ERR_INVAL;
    }
    buf[0] = '\0';

    if ((rule->match_mask & KIRA_NFT_MATCH_PROTO) != 0u && rule->proto != KIRA_NFT_PROTO_ANY) {
        if (!nft_append_str(buf, buf_len, &pos, kira_nft_proto_str(rule->proto)) ||
            !nft_append_str(buf, buf_len, &pos, " ")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_SADDR) != 0u) {
        if (kira_nft_format_cidr(&rule->saddr, tmp, sizeof(tmp)) != KIRA_NFT_OK ||
            !nft_append_str(buf, buf_len, &pos, "saddr ") ||
            !nft_append_str(buf, buf_len, &pos, tmp) ||
            !nft_append_str(buf, buf_len, &pos, " ")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_DADDR) != 0u) {
        if (kira_nft_format_cidr(&rule->daddr, tmp, sizeof(tmp)) != KIRA_NFT_OK ||
            !nft_append_str(buf, buf_len, &pos, "daddr ") ||
            !nft_append_str(buf, buf_len, &pos, tmp) ||
            !nft_append_str(buf, buf_len, &pos, " ")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_SPORT) != 0u) {
        if (rule->sport.min_port == rule->sport.max_port) {
            snprintf(tmp, sizeof(tmp), "sport %u ", (unsigned)rule->sport.min_port);
        } else {
            snprintf(tmp, sizeof(tmp), "sport %u..%u ",
                     (unsigned)rule->sport.min_port, (unsigned)rule->sport.max_port);
        }
        if (!nft_append_str(buf, buf_len, &pos, tmp)) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_DPORT) != 0u) {
        if (rule->dport.min_port == rule->dport.max_port) {
            snprintf(tmp, sizeof(tmp), "dport %u ", (unsigned)rule->dport.min_port);
        } else {
            snprintf(tmp, sizeof(tmp), "dport %u..%u ",
                     (unsigned)rule->dport.min_port, (unsigned)rule->dport.max_port);
        }
        if (!nft_append_str(buf, buf_len, &pos, tmp)) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if ((rule->match_mask & KIRA_NFT_MATCH_CTSTATE) != 0u && rule->ct_state_mask != 0u) {
        bool first = true;
        if (!nft_append_str(buf, buf_len, &pos, "ct state ")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
        if ((rule->ct_state_mask & KIRA_NFT_CT_NEW) != 0u) {
            if (!nft_append_str(buf, buf_len, &pos, "new")) return KIRA_NFT_ERR_BUF_SMALL;
            first = false;
        }
        if ((rule->ct_state_mask & KIRA_NFT_CT_ESTABLISHED) != 0u) {
            if (!first && !nft_append_str(buf, buf_len, &pos, ",")) return KIRA_NFT_ERR_BUF_SMALL;
            if (!nft_append_str(buf, buf_len, &pos, "established")) return KIRA_NFT_ERR_BUF_SMALL;
            first = false;
        }
        if ((rule->ct_state_mask & KIRA_NFT_CT_RELATED) != 0u) {
            if (!first && !nft_append_str(buf, buf_len, &pos, ",")) return KIRA_NFT_ERR_BUF_SMALL;
            if (!nft_append_str(buf, buf_len, &pos, "related")) return KIRA_NFT_ERR_BUF_SMALL;
            first = false;
        }
        if ((rule->ct_state_mask & KIRA_NFT_CT_INVALID) != 0u) {
            if (!first && !nft_append_str(buf, buf_len, &pos, ",")) return KIRA_NFT_ERR_BUF_SMALL;
            if (!nft_append_str(buf, buf_len, &pos, "invalid")) return KIRA_NFT_ERR_BUF_SMALL;
        }
        if (!nft_append_str(buf, buf_len, &pos, " ")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    if (rule->verdict == KIRA_NFT_VERDICT_LOG_ACCEPT && rule->log_prefix[0] != '\0') {
        if (!nft_append_str(buf, buf_len, &pos, "log prefix \"") ||
            !nft_append_str(buf, buf_len, &pos, rule->log_prefix) ||
            !nft_append_str(buf, buf_len, &pos, "\" accept")) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    } else {
        if (!nft_append_str(buf, buf_len, &pos, kira_nft_verdict_str(rule->verdict))) {
            return KIRA_NFT_ERR_BUF_SMALL;
        }
    }

    return KIRA_NFT_OK;
}

/* =========================================================================
 * Engine, Table, Chain & Rule Management
 * ========================================================================= */

void kira_nft_engine_init(kira_nft_engine_t *engine) {
    if (!engine) {
        return;
    }
    memset(engine, 0, sizeof(*engine));
}

void kira_nft_set_log_callback(kira_nft_engine_t *engine,
                               kira_nft_log_fn_t cb,
                               void *user_data) {
    if (!engine) {
        return;
    }
    engine->global_log_cb = cb;
    engine->global_log_user_data = user_data;
}

kira_nft_table_t *kira_nft_table_find(kira_nft_engine_t *engine, const char *name) {
    size_t i;
    if (!engine || !name) {
        return NULL;
    }
    for (i = 0u; i < engine->table_count; i++) {
        if (engine->tables[i].active && strcmp(engine->tables[i].name, name) == 0) {
            return &engine->tables[i];
        }
    }
    return NULL;
}

kira_nft_err_t kira_nft_table_add(kira_nft_engine_t *engine,
                                  const char *name,
                                  kira_nft_family_t family,
                                  kira_nft_table_t **out_table) {
    if (!engine || !name || name[0] == '\0') {
        return KIRA_NFT_ERR_INVAL;
    }
    if (kira_nft_table_find(engine, name) != NULL) {
        return KIRA_NFT_ERR_EXISTS;
    }
    if (engine->table_count >= KIRA_NFT_MAX_TABLES) {
        return KIRA_NFT_ERR_FULL;
    }

    kira_nft_table_t *tbl = &engine->tables[engine->table_count];
    memset(tbl, 0, sizeof(*tbl));
    if (!nft_copy_name(tbl->name, sizeof(tbl->name), name)) {
        return KIRA_NFT_ERR_RANGE;
    }
    tbl->family = family;
    tbl->active = true;
    engine->table_count++;

    if (out_table) {
        *out_table = tbl;
    }
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_table_delete(kira_nft_engine_t *engine, const char *name) {
    size_t i;
    if (!engine || !name) {
        return KIRA_NFT_ERR_INVAL;
    }
    for (i = 0u; i < engine->table_count; i++) {
        if (engine->tables[i].active && strcmp(engine->tables[i].name, name) == 0) {
            if (i + 1u < engine->table_count) {
                memmove(&engine->tables[i], &engine->tables[i + 1u],
                        (engine->table_count - i - 1u) * sizeof(engine->tables[0]));
            }
            engine->table_count--;
            memset(&engine->tables[engine->table_count], 0, sizeof(engine->tables[0]));
            return KIRA_NFT_OK;
        }
    }
    return KIRA_NFT_ERR_NOT_FOUND;
}

void kira_nft_chain_init(kira_nft_chain_t *chain,
                         const char *name,
                         kira_nft_hook_t hook,
                         int32_t priority,
                         kira_nft_policy_t policy) {
    if (!chain) {
        return;
    }
    memset(chain, 0, sizeof(*chain));
    if (name) {
        (void)nft_copy_name(chain->name, sizeof(chain->name), name);
    }
    chain->hook = hook;
    chain->priority = priority;
    chain->policy = policy;
    chain->active = true;
    chain->next_handle = 1u;
}

kira_nft_chain_t *kira_nft_chain_find(kira_nft_table_t *table, const char *name) {
    size_t i;
    if (!table || !name) {
        return NULL;
    }
    for (i = 0u; i < table->chain_count; i++) {
        if (table->chains[i].active && strcmp(table->chains[i].name, name) == 0) {
            return &table->chains[i];
        }
    }
    return NULL;
}

kira_nft_err_t kira_nft_chain_add(kira_nft_table_t *table,
                                  const char *name,
                                  kira_nft_hook_t hook,
                                  int32_t priority,
                                  kira_nft_policy_t policy,
                                  kira_nft_chain_t **out_chain) {
    if (!table || !name || name[0] == '\0') {
        return KIRA_NFT_ERR_INVAL;
    }
    if (strlen(name) >= KIRA_NFT_MAX_NAME) {
        return KIRA_NFT_ERR_RANGE;
    }
    if (kira_nft_chain_find(table, name) != NULL) {
        return KIRA_NFT_ERR_EXISTS;
    }
    if (table->chain_count >= KIRA_NFT_MAX_CHAINS_PER_TABLE) {
        return KIRA_NFT_ERR_FULL;
    }

    kira_nft_chain_t *ch = &table->chains[table->chain_count];
    kira_nft_chain_init(ch, name, hook, priority, policy);
    table->chain_count++;

    if (out_chain) {
        *out_chain = ch;
    }
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_chain_delete(kira_nft_table_t *table, const char *name) {
    size_t i;
    if (!table || !name) {
        return KIRA_NFT_ERR_INVAL;
    }
    for (i = 0u; i < table->chain_count; i++) {
        if (table->chains[i].active && strcmp(table->chains[i].name, name) == 0) {
            if (i + 1u < table->chain_count) {
                memmove(&table->chains[i], &table->chains[i + 1u],
                        (table->chain_count - i - 1u) * sizeof(table->chains[0]));
            }
            table->chain_count--;
            memset(&table->chains[table->chain_count], 0, sizeof(table->chains[0]));
            return KIRA_NFT_OK;
        }
    }
    return KIRA_NFT_ERR_NOT_FOUND;
}

kira_nft_err_t kira_nft_chain_set_policy(kira_nft_chain_t *chain, kira_nft_policy_t policy) {
    if (!chain) {
        return KIRA_NFT_ERR_INVAL;
    }
    chain->policy = policy;
    return KIRA_NFT_OK;
}

void kira_nft_chain_flush(kira_nft_chain_t *chain) {
    if (!chain) {
        return;
    }
    memset(chain->rules, 0, sizeof(chain->rules));
    chain->rule_count = 0u;
}

void kira_nft_chain_reset_counters(kira_nft_chain_t *chain) {
    size_t i;
    if (!chain) {
        return;
    }
    chain->policy_packets = 0u;
    chain->policy_bytes = 0u;
    chain->total_packets = 0u;
    chain->total_bytes = 0u;
    for (i = 0u; i < chain->rule_count; i++) {
        chain->rules[i].packets = 0u;
        chain->rules[i].bytes = 0u;
    }
}

void kira_nft_chain_set_log_callback(kira_nft_chain_t *chain,
                                     kira_nft_log_fn_t cb,
                                     void *user_data) {
    if (!chain) {
        return;
    }
    chain->log_cb = cb;
    chain->log_user_data = user_data;
}

kira_nft_err_t kira_nft_rule_insert(kira_nft_chain_t *chain,
                                    size_t index,
                                    const kira_nft_rule_t *rule,
                                    uint32_t *out_handle) {
    kira_nft_rule_t copy;
    kira_nft_err_t err;

    if (!chain || !rule) {
        return KIRA_NFT_ERR_INVAL;
    }
    if (chain->rule_count >= KIRA_NFT_MAX_RULES_PER_CHAIN) {
        return KIRA_NFT_ERR_FULL;
    }
    if (index > chain->rule_count) {
        return KIRA_NFT_ERR_RANGE;
    }

    copy = *rule;
    if (!copy.compiled) {
        err = kira_nft_compile_rule(&copy);
        if (err != KIRA_NFT_OK) {
            return err;
        }
    }

    if (chain->next_handle == 0u) {
        chain->next_handle = 1u;
    }
    copy.handle = chain->next_handle++;
    copy.packets = 0u;
    copy.bytes = 0u;

    if (index < chain->rule_count) {
        memmove(&chain->rules[index + 1u], &chain->rules[index],
                (chain->rule_count - index) * sizeof(chain->rules[0]));
    }
    chain->rules[index] = copy;
    chain->rule_count++;

    if (out_handle) {
        *out_handle = copy.handle;
    }
    return KIRA_NFT_OK;
}

kira_nft_err_t kira_nft_rule_append(kira_nft_chain_t *chain,
                                    const kira_nft_rule_t *rule,
                                    uint32_t *out_handle) {
    if (!chain) {
        return KIRA_NFT_ERR_INVAL;
    }
    return kira_nft_rule_insert(chain, chain->rule_count, rule, out_handle);
}

kira_nft_err_t kira_nft_rule_add_text(kira_nft_chain_t *chain,
                                      const char *rule_text,
                                      uint32_t *out_handle) {
    kira_nft_rule_t rule;
    kira_nft_err_t err;

    if (!chain || !rule_text) {
        return KIRA_NFT_ERR_INVAL;
    }
    err = kira_nft_parse_rule(rule_text, &rule);
    if (err != KIRA_NFT_OK) {
        return err;
    }
    return kira_nft_rule_append(chain, &rule, out_handle);
}

kira_nft_err_t kira_nft_rule_delete(kira_nft_chain_t *chain, uint32_t handle) {
    size_t i;
    if (!chain || handle == 0u) {
        return KIRA_NFT_ERR_INVAL;
    }
    for (i = 0u; i < chain->rule_count; i++) {
        if (chain->rules[i].handle == handle) {
            if (i + 1u < chain->rule_count) {
                memmove(&chain->rules[i], &chain->rules[i + 1u],
                        (chain->rule_count - i - 1u) * sizeof(chain->rules[0]));
            }
            chain->rule_count--;
            memset(&chain->rules[chain->rule_count], 0, sizeof(chain->rules[0]));
            return KIRA_NFT_OK;
        }
    }
    return KIRA_NFT_ERR_NOT_FOUND;
}

kira_nft_rule_t *kira_nft_rule_find(kira_nft_chain_t *chain, uint32_t handle) {
    size_t i;
    if (!chain || handle == 0u) {
        return NULL;
    }
    for (i = 0u; i < chain->rule_count; i++) {
        if (chain->rules[i].handle == handle) {
            return &chain->rules[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Fast Packet Verdict Evaluation (Compiled Bytecode VM)
 * ========================================================================= */

static inline bool nft_exec_rule_vm(const kira_nft_rule_t *rule,
                                    const kira_nft_packet_t *pkt,
                                    kira_nft_verdict_t *out_verdict) {
    uint8_t pc;
    for (pc = 0u; pc < rule->insn_count; pc++) {
        const kira_nft_insn_t *ins = &rule->insns[pc];
        switch (ins->op) {
            case KIRA_NFT_OP_MATCH_PROTO:
                if ((uint32_t)pkt->proto != ins->imm1) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_MATCH_CTSTATE:
                if (((uint32_t)pkt->ct_state & ins->imm1) == 0u) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_MATCH_DPORT:
                if (pkt->proto == KIRA_NFT_PROTO_ICMP) {
                    return false;
                }
                if ((uint32_t)pkt->dport < ins->imm1 || (uint32_t)pkt->dport > ins->imm2) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_MATCH_SPORT:
                if (pkt->proto == KIRA_NFT_PROTO_ICMP) {
                    return false;
                }
                if ((uint32_t)pkt->sport < ins->imm1 || (uint32_t)pkt->sport > ins->imm2) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_MATCH_SADDR:
                if ((pkt->saddr & ins->imm2) != ins->imm1) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_MATCH_DADDR:
                if ((pkt->daddr & ins->imm2) != ins->imm1) {
                    return false;
                }
                break;

            case KIRA_NFT_OP_VERDICT:
                *out_verdict = (kira_nft_verdict_t)ins->imm1;
                return true;

            case KIRA_NFT_OP_NOP:
            default:
                break;
        }
    }
    return false;
}

static kira_nft_verdict_t nft_eval_chain_internal(kira_nft_chain_t *chain,
                                                  const kira_nft_packet_t *pkt,
                                                  kira_nft_eval_result_t *out_res,
                                                  kira_nft_log_fn_t fallback_log_cb,
                                                  void *fallback_log_user_data) {
    size_t i;

    if (!chain || !pkt) {
        return KIRA_NFT_VERDICT_DROP;
    }

    chain->total_packets++;
    chain->total_bytes += pkt->length;

    for (i = 0u; i < chain->rule_count; i++) {
        kira_nft_rule_t *r = &chain->rules[i];
        kira_nft_verdict_t verdict = KIRA_NFT_VERDICT_DROP;

        if (!r->compiled) {
            if (kira_nft_compile_rule(r) != KIRA_NFT_OK) {
                continue;
            }
        }

        if (nft_exec_rule_vm(r, pkt, &verdict)) {
            r->packets++;
            r->bytes += pkt->length;

            if (verdict == KIRA_NFT_VERDICT_LOG_ACCEPT) {
                if (chain->log_cb) {
                    chain->log_cb(chain->name, r, pkt, chain->log_user_data);
                } else if (fallback_log_cb) {
                    fallback_log_cb(chain->name, r, pkt, fallback_log_user_data);
                }
            }

            if (out_res) {
                out_res->verdict = verdict;
                out_res->matched_rule = true;
                out_res->rule_handle = r->handle;
                out_res->rule_index = (uint32_t)i;
                out_res->chain_name = chain->name;
                out_res->log_prefix = (r->log_prefix[0] != '\0') ? r->log_prefix : NULL;
            }
            return verdict;
        }
    }

    /* No rule matched: apply default chain policy */
    chain->policy_packets++;
    chain->policy_bytes += pkt->length;

    kira_nft_verdict_t def_verdict = (chain->policy == KIRA_NFT_POLICY_ACCEPT)
                                         ? KIRA_NFT_VERDICT_ACCEPT
                                         : KIRA_NFT_VERDICT_DROP;
    if (out_res) {
        out_res->verdict = def_verdict;
        out_res->matched_rule = false;
        out_res->rule_handle = 0u;
        out_res->rule_index = 0u;
        out_res->chain_name = chain->name;
        out_res->log_prefix = NULL;
    }
    return def_verdict;
}

kira_nft_verdict_t kira_nft_eval_packet(kira_nft_chain_t *chain,
                                        const kira_nft_packet_t *pkt,
                                        kira_nft_eval_result_t *out_res) {
    return nft_eval_chain_internal(chain, pkt, out_res, NULL, NULL);
}

static kira_nft_verdict_t nft_eval_table_internal(kira_nft_table_t *table,
                                                  kira_nft_hook_t hook,
                                                  const kira_nft_packet_t *pkt,
                                                  kira_nft_eval_result_t *out_res,
                                                  kira_nft_log_fn_t fallback_log_cb,
                                                  void *fallback_log_user_data) {
    size_t idx_list[KIRA_NFT_MAX_CHAINS_PER_TABLE];
    size_t n = 0u;
    size_t i, j;
    kira_nft_verdict_t final_verdict = KIRA_NFT_VERDICT_ACCEPT;

    if (!table || !pkt) {
        return KIRA_NFT_VERDICT_DROP;
    }

    /* Collect active chains on this hook */
    for (i = 0u; i < table->chain_count; i++) {
        if (table->chains[i].active && table->chains[i].hook == hook) {
            idx_list[n++] = i;
        }
    }

    /* Insertion sort by ascending priority (stable) */
    for (i = 1u; i < n; i++) {
        size_t key = idx_list[i];
        int32_t key_prio = table->chains[key].priority;
        j = i;
        while (j > 0u && table->chains[idx_list[j - 1u]].priority > key_prio) {
            idx_list[j] = idx_list[j - 1u];
            j--;
        }
        idx_list[j] = key;
    }

    if (out_res) {
        memset(out_res, 0, sizeof(*out_res));
        out_res->verdict = KIRA_NFT_VERDICT_ACCEPT;
    }

    for (i = 0u; i < n; i++) {
        kira_nft_eval_result_t step_res;
        memset(&step_res, 0, sizeof(step_res));
        kira_nft_verdict_t v = nft_eval_chain_internal(
            &table->chains[idx_list[i]], pkt, &step_res,
            fallback_log_cb, fallback_log_user_data);

        if (out_res) {
            *out_res = step_res;
        }
        if (v == KIRA_NFT_VERDICT_DROP || v == KIRA_NFT_VERDICT_REJECT) {
            return v;
        }
        if (v == KIRA_NFT_VERDICT_LOG_ACCEPT) {
            final_verdict = KIRA_NFT_VERDICT_LOG_ACCEPT;
        }
    }

    if (out_res) {
        out_res->verdict = final_verdict;
    }
    return final_verdict;
}

kira_nft_verdict_t kira_nft_eval_table(kira_nft_table_t *table,
                                       kira_nft_hook_t hook,
                                       const kira_nft_packet_t *pkt,
                                       kira_nft_eval_result_t *out_res) {
    return nft_eval_table_internal(table, hook, pkt, out_res, NULL, NULL);
}

kira_nft_verdict_t kira_nft_eval_engine(kira_nft_engine_t *engine,
                                        kira_nft_hook_t hook,
                                        const kira_nft_packet_t *pkt,
                                        kira_nft_eval_result_t *out_res) {
    size_t i;
    kira_nft_verdict_t final_verdict = KIRA_NFT_VERDICT_ACCEPT;

    if (!engine || !pkt) {
        return KIRA_NFT_VERDICT_DROP;
    }

    if (out_res) {
        memset(out_res, 0, sizeof(*out_res));
        out_res->verdict = KIRA_NFT_VERDICT_ACCEPT;
    }

    for (i = 0u; i < engine->table_count; i++) {
        if (!engine->tables[i].active) {
            continue;
        }
        kira_nft_eval_result_t tbl_res;
        memset(&tbl_res, 0, sizeof(tbl_res));
        kira_nft_verdict_t v = nft_eval_table_internal(
            &engine->tables[i], hook, pkt, &tbl_res,
            engine->global_log_cb, engine->global_log_user_data);
        if (out_res) {
            *out_res = tbl_res;
        }
        if (v == KIRA_NFT_VERDICT_DROP || v == KIRA_NFT_VERDICT_REJECT) {
            return v;
        }
        if (v == KIRA_NFT_VERDICT_LOG_ACCEPT) {
            final_verdict = KIRA_NFT_VERDICT_LOG_ACCEPT;
        }
    }

    if (out_res) {
        out_res->verdict = final_verdict;
    }
    return final_verdict;
}

/* =========================================================================
 * String Conversion Utilities
 * ========================================================================= */

const char *kira_nft_verdict_str(kira_nft_verdict_t verdict) {
    switch (verdict) {
        case KIRA_NFT_VERDICT_ACCEPT:     return "accept";
        case KIRA_NFT_VERDICT_DROP:       return "drop";
        case KIRA_NFT_VERDICT_REJECT:     return "reject";
        case KIRA_NFT_VERDICT_LOG_ACCEPT: return "log_accept";
        default:                          return "unknown";
    }
}

const char *kira_nft_policy_str(kira_nft_policy_t policy) {
    switch (policy) {
        case KIRA_NFT_POLICY_ACCEPT: return "accept";
        case KIRA_NFT_POLICY_DROP:   return "drop";
        default:                     return "unknown";
    }
}

const char *kira_nft_proto_str(kira_nft_proto_t proto) {
    switch (proto) {
        case KIRA_NFT_PROTO_ANY:  return "any";
        case KIRA_NFT_PROTO_ICMP: return "icmp";
        case KIRA_NFT_PROTO_TCP:  return "tcp";
        case KIRA_NFT_PROTO_UDP:  return "udp";
        default:                  return "unknown";
    }
}

const char *kira_nft_hook_str(kira_nft_hook_t hook) {
    switch (hook) {
        case KIRA_NFT_HOOK_PREROUTING:  return "prerouting";
        case KIRA_NFT_HOOK_INPUT:       return "input";
        case KIRA_NFT_HOOK_FORWARD:     return "forward";
        case KIRA_NFT_HOOK_OUTPUT:      return "output";
        case KIRA_NFT_HOOK_POSTROUTING: return "postrouting";
        default:                        return "unknown";
    }
}

const char *kira_nft_err_str(kira_nft_err_t err) {
    switch (err) {
        case KIRA_NFT_OK:            return "ok";
        case KIRA_NFT_ERR_INVAL:     return "invalid argument";
        case KIRA_NFT_ERR_SYNTAX:    return "syntax error";
        case KIRA_NFT_ERR_FULL:      return "capacity full";
        case KIRA_NFT_ERR_NOT_FOUND: return "not found";
        case KIRA_NFT_ERR_EXISTS:    return "already exists";
        case KIRA_NFT_ERR_RANGE:     return "out of range";
        case KIRA_NFT_ERR_BUF_SMALL: return "buffer too small";
        default:                     return "unknown error";
    }
}

/* =========================================================================
 * RFC-W13: NETLINK_NETFILTER Atomic Transaction Batch Serializer
 * ========================================================================= */

static size_t nft_bounded_strnlen(const char *s, size_t max_len) {
    size_t n = 0u;
    if (!s) {
        return max_len;
    }
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static uint8_t nft_family_to_nfproto(kira_nft_family_t family) {
    switch (family) {
        case KIRA_NFT_FAMILY_IP:   return (uint8_t)KIRA_NFT_NFPROTO_IPV4;
        case KIRA_NFT_FAMILY_INET:
        default:                   return (uint8_t)KIRA_NFT_NFPROTO_INET;
    }
}

static void nft_put_u16_host(uint8_t *dst, uint16_t v) {
    memcpy(dst, &v, sizeof(v));
}

static void nft_put_u32_host(uint8_t *dst, uint32_t v) {
    memcpy(dst, &v, sizeof(v));
}

static void nft_put_be16(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)((v >> 8) & 0xFFu);
    dst[1] = (uint8_t)(v & 0xFFu);
}

static size_t nft_nla_str_aligned_size(size_t str_len) {
    return KIRA_NFT_NL_ALIGN(KIRA_NFT_NLA_HDRLEN + str_len + 1u);
}

static int nft_emit_nl_headers(uint8_t *out_buf,
                               size_t out_cap,
                               size_t *pos,
                               uint32_t msg_len,
                               uint16_t msg_type,
                               uint16_t msg_flags,
                               uint32_t seq,
                               uint8_t nfgen_family,
                               uint16_t res_id_be_val) {
    size_t hdr_total = KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN;
    if (*pos > out_cap || hdr_total > out_cap - *pos) {
        return KIRA_NFT_ERR_BUF_SMALL;
    }

    uint8_t *p = out_buf + *pos;
    /* struct nlmsghdr (16 bytes, host byte order) */
    nft_put_u32_host(p + 0u, msg_len);
    nft_put_u16_host(p + 4u, msg_type);
    nft_put_u16_host(p + 6u, msg_flags);
    nft_put_u32_host(p + 8u, seq);
    nft_put_u32_host(p + 12u, 0u); /* nlmsg_pid = 0 (kernel) */

    /* struct nfgenmsg (4 bytes; res_id is big-endian __be16) */
    p[16] = nfgen_family;
    p[17] = (uint8_t)KIRA_NFT_NFNETLINK_V0;
    nft_put_be16(p + 18u, res_id_be_val);

    *pos += hdr_total;
    return KIRA_NFT_OK;
}

static int nft_emit_nla_str(uint8_t *out_buf,
                            size_t out_cap,
                            size_t *pos,
                            uint16_t attr_type,
                            const char *str,
                            size_t str_len) {
    size_t raw_len = KIRA_NFT_NLA_HDRLEN + str_len + 1u;
    size_t aligned_len = KIRA_NFT_NL_ALIGN(raw_len);
    size_t pad_len = aligned_len - raw_len;

    if (raw_len > 0xFFFFu) {
        return KIRA_NFT_ERR_RANGE;
    }
    if (*pos > out_cap || aligned_len > out_cap - *pos) {
        return KIRA_NFT_ERR_BUF_SMALL;
    }

    uint8_t *p = out_buf + *pos;
    nft_put_u16_host(p + 0u, (uint16_t)raw_len);
    nft_put_u16_host(p + 2u, attr_type);
    memcpy(p + KIRA_NFT_NLA_HDRLEN, str, str_len);
    p[KIRA_NFT_NLA_HDRLEN + str_len] = '\0';
    if (pad_len > 0u) {
        memset(p + raw_len, 0, pad_len);
    }

    *pos += aligned_len;
    return KIRA_NFT_OK;
}

int kira_nft_serialize_nl_batch(const kira_nft_engine_t *rs,
                                uint8_t *out_buf,
                                size_t out_cap,
                                size_t *out_len) {
    size_t i, j;
    size_t required = 0u;
    size_t pos = 0u;
    uint32_t seq = 1u;
    const size_t base_msg_len = KIRA_NFT_NLMSG_HDRLEN + KIRA_NFT_NFGENMSG_LEN;

    if (out_len) {
        *out_len = 0u;
    }
    if (!rs || !out_buf || !out_len) {
        return KIRA_NFT_ERR_INVAL;
    }
    if (rs->table_count > KIRA_NFT_MAX_TABLES) {
        return KIRA_NFT_ERR_INVAL;
    }

    /* Pass 1: validate names/bounds and compute exact required byte length
     * so we never partially write or overflow out_buf when out_cap is too small. */
    required += KIRA_NFT_NL_ALIGN(base_msg_len); /* NFNL_MSG_BATCH_BEGIN */

    for (i = 0u; i < rs->table_count; i++) {
        const kira_nft_table_t *tbl = &rs->tables[i];
        if (!tbl->active) {
            continue;
        }
        if (tbl->chain_count > KIRA_NFT_MAX_CHAINS_PER_TABLE) {
            return KIRA_NFT_ERR_INVAL;
        }
        size_t tname_len = nft_bounded_strnlen(tbl->name, KIRA_NFT_MAX_NAME);
        if (tname_len == 0u || tname_len >= KIRA_NFT_MAX_NAME) {
            return KIRA_NFT_ERR_INVAL;
        }
        required += KIRA_NFT_NL_ALIGN(base_msg_len + nft_nla_str_aligned_size(tname_len));

        for (j = 0u; j < tbl->chain_count; j++) {
            const kira_nft_chain_t *ch = &tbl->chains[j];
            if (!ch->active) {
                continue;
            }
            size_t cname_len = nft_bounded_strnlen(ch->name, KIRA_NFT_MAX_NAME);
            if (cname_len == 0u || cname_len >= KIRA_NFT_MAX_NAME) {
                return KIRA_NFT_ERR_INVAL;
            }
            required += KIRA_NFT_NL_ALIGN(base_msg_len +
                                          nft_nla_str_aligned_size(tname_len) +
                                          nft_nla_str_aligned_size(cname_len));
        }
    }

    required += KIRA_NFT_NL_ALIGN(base_msg_len); /* NFNL_MSG_BATCH_END */

    if (required > out_cap) {
        return KIRA_NFT_ERR_BUF_SMALL;
    }

    /* Pass 2: emit atomic NETLINK_NETFILTER batch */
    /* 1. NFNL_MSG_BATCH_BEGIN (0x10, res_id = NFNL_SUBSYS_NFTABLES = 10) */
    int rc = nft_emit_nl_headers(out_buf, out_cap, &pos,
                                 (uint32_t)base_msg_len,
                                 KIRA_NFT_NFNL_MSG_BATCH_BEGIN,
                                 KIRA_NFT_NLM_F_REQUEST,
                                 seq++,
                                 (uint8_t)KIRA_NFT_NFPROTO_UNSPEC,
                                 (uint16_t)KIRA_NFT_NFNL_SUBSYS_NFTABLES);
    if (rc != KIRA_NFT_OK) {
        return rc;
    }

    /* 2. NFT_MSG_NEWTABLE ((10 << 8) | 0) per active table */
    for (i = 0u; i < rs->table_count; i++) {
        const kira_nft_table_t *tbl = &rs->tables[i];
        if (!tbl->active) {
            continue;
        }
        size_t tname_len = nft_bounded_strnlen(tbl->name, KIRA_NFT_MAX_NAME);
        size_t msg_len = KIRA_NFT_NL_ALIGN(base_msg_len + nft_nla_str_aligned_size(tname_len));
        uint8_t nfproto = nft_family_to_nfproto(tbl->family);

        rc = nft_emit_nl_headers(out_buf, out_cap, &pos,
                                 (uint32_t)msg_len,
                                 KIRA_NFT_MSG_NEWTABLE,
                                 (uint16_t)(KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_CREATE),
                                 seq++,
                                 nfproto,
                                 0u);
        if (rc != KIRA_NFT_OK) {
            return rc;
        }
        rc = nft_emit_nla_str(out_buf, out_cap, &pos,
                              KIRA_NFT_NFTA_TABLE_NAME,
                              tbl->name, tname_len);
        if (rc != KIRA_NFT_OK) {
            return rc;
        }
    }

    /* 3. NFT_MSG_NEWCHAIN ((10 << 8) | 3) per active chain */
    for (i = 0u; i < rs->table_count; i++) {
        const kira_nft_table_t *tbl = &rs->tables[i];
        if (!tbl->active) {
            continue;
        }
        size_t tname_len = nft_bounded_strnlen(tbl->name, KIRA_NFT_MAX_NAME);
        uint8_t nfproto = nft_family_to_nfproto(tbl->family);

        for (j = 0u; j < tbl->chain_count; j++) {
            const kira_nft_chain_t *ch = &tbl->chains[j];
            if (!ch->active) {
                continue;
            }
            size_t cname_len = nft_bounded_strnlen(ch->name, KIRA_NFT_MAX_NAME);
            size_t msg_len = KIRA_NFT_NL_ALIGN(base_msg_len +
                                               nft_nla_str_aligned_size(tname_len) +
                                               nft_nla_str_aligned_size(cname_len));

            rc = nft_emit_nl_headers(out_buf, out_cap, &pos,
                                     (uint32_t)msg_len,
                                     KIRA_NFT_MSG_NEWCHAIN,
                                     (uint16_t)(KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_CREATE),
                                     seq++,
                                     nfproto,
                                     0u);
            if (rc != KIRA_NFT_OK) {
                return rc;
            }
            rc = nft_emit_nla_str(out_buf, out_cap, &pos,
                                  KIRA_NFT_NFTA_CHAIN_TABLE,
                                  tbl->name, tname_len);
            if (rc != KIRA_NFT_OK) {
                return rc;
            }
            rc = nft_emit_nla_str(out_buf, out_cap, &pos,
                                  KIRA_NFT_NFTA_CHAIN_NAME,
                                  ch->name, cname_len);
            if (rc != KIRA_NFT_OK) {
                return rc;
            }
        }
    }

    /* 4. NFNL_MSG_BATCH_END (0x11, res_id = NFNL_SUBSYS_NFTABLES = 10)
     * Set NLM_F_ACK alongside NLM_F_REQUEST so kira_nl_nft_commit() receives
     * a deterministic NLMSG_ERROR ACK instead of waiting for poll timeout. */
    rc = nft_emit_nl_headers(out_buf, out_cap, &pos,
                             (uint32_t)base_msg_len,
                             KIRA_NFT_NFNL_MSG_BATCH_END,
                             (uint16_t)(KIRA_NFT_NLM_F_REQUEST | KIRA_NFT_NLM_F_ACK),
                             seq++,
                             (uint8_t)KIRA_NFT_NFPROTO_UNSPEC,
                             (uint16_t)KIRA_NFT_NFNL_SUBSYS_NFTABLES);
    if (rc != KIRA_NFT_OK) {
        return rc;
    }

    *out_len = pos;
    return KIRA_NFT_OK;
}

/* =========================================================================
 * Wave 12 N11: KiraNetCapsule Intent-Scoped socket cgroupv2 Egress Builder
 * ========================================================================= */

static bool nft_is_cgroup_char(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '/' || c == '-';
}

int kira_nft_validate_cgroup_path(const char *path) {
    size_t len;
    size_t prefix_len;
    size_t i;

    if (!path) {
        return KIRA_NFT_ERR_INVAL;
    }

    len = nft_bounded_strnlen(path, KIRA_NFT_CAPSULE_CGROUP_MAX);
    if (len == 0u || len >= KIRA_NFT_CAPSULE_CGROUP_MAX) {
        return KIRA_NFT_ERR_INVAL;
    }

    if (len >= 14u && memcmp(path, "kira-capsules/", 14u) == 0) {
        prefix_len = 14u;
    } else if (len >= 15u && memcmp(path, "/kira-capsules/", 15u) == 0) {
        prefix_len = 15u;
    } else {
        return KIRA_NFT_ERR_INVAL;
    }

    /* Require a non-empty capsule component after prefix and no trailing '/' */
    if (len <= prefix_len || path[len - 1u] == '/') {
        return KIRA_NFT_ERR_INVAL;
    }

    for (i = 0u; i < len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (!nft_is_cgroup_char(c)) {
            return KIRA_NFT_ERR_INVAL;
        }
        /* Reject any ".." sequence */
        if (c == '.' && i + 1u < len && path[i + 1u] == '.') {
            return KIRA_NFT_ERR_INVAL;
        }
        /* Reject consecutive slashes "//" */
        if (c == '/' && i + 1u < len && path[i + 1u] == '/') {
            return KIRA_NFT_ERR_INVAL;
        }
        /* Reject standalone "." path segment */
        if (c == '.' &&
            (i == 0u || path[i - 1u] == '/') &&
            (i + 1u == len || path[i + 1u] == '/')) {
            return KIRA_NFT_ERR_INVAL;
        }
    }

    return KIRA_NFT_OK;
}

int kira_nft_format_capsule_egress(const kira_nft_capsule_egress_t *cfg,
                                   char *out,
                                   size_t out_cap) {
    uint16_t ports[KIRA_NFT_CAPSULE_MAX_PORTS];
    size_t unique_ports = 0u;
    size_t i, j;
    const char *cg_norm;
    char tmp[1024];
    size_t pos = 0u;

    if (!out || out_cap == 0u) {
        return -1;
    }
    out[0] = '\0';

    if (!cfg) {
        return -1;
    }

    if (kira_nft_validate_cgroup_path(cfg->cgroup_path) != KIRA_NFT_OK) {
        return -1;
    }

    if (cfg->port_count > KIRA_NFT_CAPSULE_MAX_PORTS) {
        return -1;
    }

    /* Validate non-zero ports and produce a deterministic sorted unique list */
    for (i = 0u; i < cfg->port_count; i++) {
        uint16_t p = cfg->allowed_tcp_ports[i];
        bool dup = false;
        if (p == 0u) {
            return -1;
        }
        for (j = 0u; j < unique_ports; j++) {
            if (ports[j] == p) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            size_t k = unique_ports;
            while (k > 0u && ports[k - 1u] > p) {
                ports[k] = ports[k - 1u];
                k--;
            }
            ports[k] = p;
            unique_ports++;
        }
    }

    /* Normalize optional leading '/' for canonical nftables cgroupv2 matching */
    cg_norm = (cfg->cgroup_path[0] == '/') ? (cfg->cgroup_path + 1) : cfg->cgroup_path;

    tmp[0] = '\0';

    /* 1. Block RFC1918, loopback, link-local, ::1, and fc00::/7 before any allow rules */
    if (cfg->block_private_cidrs != 0u) {
        if (!nft_append_str(tmp, sizeof(tmp), &pos, "socket cgroupv2 level 2 \"") ||
            !nft_append_str(tmp, sizeof(tmp), &pos, cg_norm) ||
            !nft_append_str(tmp, sizeof(tmp), &pos,
                            "\" ip daddr { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } drop\n")) {
            return -1;
        }
        if (!nft_append_str(tmp, sizeof(tmp), &pos, "socket cgroupv2 level 2 \"") ||
            !nft_append_str(tmp, sizeof(tmp), &pos, cg_norm) ||
            !nft_append_str(tmp, sizeof(tmp), &pos,
                            "\" ip6 daddr { ::1, fc00::/7 } drop\n")) {
            return -1;
        }
    }

    /* 2. Allow only validated non-zero TCP destination ports */
    if (unique_ports > 0u) {
        char port_buf[16];
        if (!nft_append_str(tmp, sizeof(tmp), &pos, "socket cgroupv2 level 2 \"") ||
            !nft_append_str(tmp, sizeof(tmp), &pos, cg_norm) ||
            !nft_append_str(tmp, sizeof(tmp), &pos, "\" tcp dport ")) {
            return -1;
        }
        if (unique_ports == 1u) {
            int n = snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)ports[0]);
            if (n < 0 || (size_t)n >= sizeof(port_buf) ||
                !nft_append_str(tmp, sizeof(tmp), &pos, port_buf)) {
                return -1;
            }
        } else {
            if (!nft_append_str(tmp, sizeof(tmp), &pos, "{ ")) {
                return -1;
            }
            for (i = 0u; i < unique_ports; i++) {
                int n = snprintf(port_buf, sizeof(port_buf), "%s%u",
                                 (i > 0u) ? ", " : "", (unsigned)ports[i]);
                if (n < 0 || (size_t)n >= sizeof(port_buf) ||
                    !nft_append_str(tmp, sizeof(tmp), &pos, port_buf)) {
                    return -1;
                }
            }
            if (!nft_append_str(tmp, sizeof(tmp), &pos, " }")) {
                return -1;
            }
        }
        if (!nft_append_str(tmp, sizeof(tmp), &pos, " accept\n")) {
            return -1;
        }
    }

    /* 3. Default-deny catch-all egress drop for the capsule cgroup */
    if (!nft_append_str(tmp, sizeof(tmp), &pos, "socket cgroupv2 level 2 \"") ||
        !nft_append_str(tmp, sizeof(tmp), &pos, cg_norm) ||
        !nft_append_str(tmp, sizeof(tmp), &pos, "\" drop\n")) {
        return -1;
    }

    /* Reject truncation (must fit string + NUL terminator) */
    if (pos + 1u > out_cap || pos > 0x7FFFFFFFu) {
        out[0] = '\0';
        return -1;
    }

    memcpy(out, tmp, pos + 1u);
    return (int)pos;
}
