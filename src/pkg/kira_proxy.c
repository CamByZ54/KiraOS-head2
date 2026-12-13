/*
 * KiraOS v2.0.0 System Network Proxy & NO_PROXY Rule Matcher
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 */

#include "kira_proxy.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Internal ASCII & string helpers ---- */

static bool is_ascii_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

static char ascii_tolower(unsigned char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return (char)c;
}

static void trim_span(const char *s, size_t len, const char **out_start, size_t *out_len) {
    size_t start = 0U;
    size_t end   = len;
    while (start < end && is_ascii_space((unsigned char)s[start])) {
        start++;
    }
    while (end > start && is_ascii_space((unsigned char)s[end - 1U])) {
        end--;
    }
    *out_start = s + start;
    *out_len   = end - start;
}

static bool ascii_ieq_n(const char *a, size_t a_len, const char *b_lower) {
    size_t b_len = strlen(b_lower);
    if (a_len != b_len) {
        return false;
    }
    for (size_t i = 0U; i < a_len; ++i) {
        if (ascii_tolower((unsigned char)a[i]) != b_lower[i]) {
            return false;
        }
    }
    return true;
}

static uint16_t default_port_for_scheme(kira_proxy_scheme_t scheme) {
    switch (scheme) {
        case KIRA_PROXY_SCHEME_HTTP:    return 80U;
        case KIRA_PROXY_SCHEME_HTTPS:   return 443U;
        case KIRA_PROXY_SCHEME_SOCKS4:  return 1080U;
        case KIRA_PROXY_SCHEME_SOCKS5:  return 1080U;
        case KIRA_PROXY_SCHEME_SOCKS5H: return 1080U;
        case KIRA_PROXY_SCHEME_NONE:
        default:                        return 0U;
    }
}

static kira_proxy_scheme_t parse_scheme_n(const char *s, size_t len) {
    if (ascii_ieq_n(s, len, "http"))    return KIRA_PROXY_SCHEME_HTTP;
    if (ascii_ieq_n(s, len, "https"))   return KIRA_PROXY_SCHEME_HTTPS;
    if (ascii_ieq_n(s, len, "socks4"))  return KIRA_PROXY_SCHEME_SOCKS4;
    if (ascii_ieq_n(s, len, "socks5"))  return KIRA_PROXY_SCHEME_SOCKS5;
    if (ascii_ieq_n(s, len, "socks5h")) return KIRA_PROXY_SCHEME_SOCKS5H;
    return KIRA_PROXY_SCHEME_NONE;
}

static bool parse_port_n(const char *s, size_t len, uint16_t *out_port) {
    if (s == NULL || len == 0U || len > 5U) {
        return false;
    }
    uint32_t val = 0U;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return false;
        }
        val = val * 10U + (uint32_t)(c - '0');
        if (val > 65535U) {
            return false;
        }
    }
    if (val == 0U) {
        return false;
    }
    *out_port = (uint16_t)val;
    return true;
}

static bool parse_ipv4_n(const char *s, size_t len, uint32_t *out_addr) {
    if (s == NULL || len < 7U || len > 15U) {
        return false;
    }
    uint32_t addr = 0U;
    size_t pos = 0U;

    for (unsigned int oct = 0U; oct < 4U; ++oct) {
        if (pos >= len) {
            return false;
        }
        size_t start = pos;
        uint32_t val = 0U;
        while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
            val = val * 10U + (uint32_t)(s[pos] - '0');
            if (val > 255U) {
                return false;
            }
            pos++;
        }
        size_t digits = pos - start;
        if (digits == 0U || digits > 3U) {
            return false;
        }
        /* Reject ambiguous leading zeros (e.g., "01", "007") */
        if (digits > 1U && s[start] == '0') {
            return false;
        }
        addr = (addr << 8U) | val;
        if (oct < 3U) {
            if (pos >= len || s[pos] != '.') {
                return false;
            }
            pos++;
        }
    }

    if (pos != len) {
        return false;
    }
    if (out_addr != NULL) {
        *out_addr = addr;
    }
    return true;
}

/*
 * Normalize a host string into lowercase, stripping surrounding IPv6 brackets
 * and any trailing FQDN dot. Rejects empty hosts or whitespace/control chars.
 */
static int normalize_host_n(const char *s, size_t len,
                            char *out, size_t out_cap,
                            bool *is_ipv6_out) {
    if (s == NULL || out == NULL || out_cap == 0U) {
        return KIRA_PROXY_ERR_ARGS;
    }
    if (len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    bool ipv6 = false;
    if (s[0] == '[') {
        if (len < 3U || s[len - 1U] != ']') {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        s++;
        len -= 2U;
        ipv6 = true;
    }

    /* Strip trailing FQDN dot for non-IPv6 hostnames */
    if (!ipv6 && len > 1U && s[len - 1U] == '.') {
        len--;
    }

    if (len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }
    if (len >= out_cap) {
        return KIRA_PROXY_ERR_BUFSIZE;
    }

    bool has_colon = false;
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20U || c >= 0x7FU || c == '/' || c == '?' || c == '#' || c == '@') {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        if (c == ':') {
            has_colon = true;
        }
        out[i] = ascii_tolower(c);
    }
    out[len] = '\0';

    if (is_ipv6_out != NULL) {
        *is_ipv6_out = ipv6 || has_colon;
    }
    return KIRA_PROXY_OK;
}

/*
 * Split "host[:port]" or "[ipv6][:port]" into host span and optional port.
 * Bare IPv6 literals without brackets (containing >= 2 colons) are kept intact
 * with port = 0.
 */
static int split_host_port(const char *authority, size_t len,
                           const char **host_start, size_t *host_len,
                           uint16_t *port_out, bool *has_port_out) {
    if (authority == NULL || len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    *has_port_out = false;
    *port_out     = 0U;

    if (authority[0] == '[') {
        const char *close = memchr(authority, ']', len);
        if (close == NULL) {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        size_t bracket_end = (size_t)(close - authority) + 1U;
        *host_start = authority;
        *host_len   = bracket_end;

        if (bracket_end == len) {
            return KIRA_PROXY_OK;
        }
        if (authority[bracket_end] != ':') {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        if (!parse_port_n(authority + bracket_end + 1U,
                          len - (bracket_end + 1U), port_out)) {
            return KIRA_PROXY_ERR_PORT;
        }
        *has_port_out = true;
        return KIRA_PROXY_OK;
    }

    /* Count colons to distinguish host:port from bare IPv6 literal */
    size_t colon_count = 0U;
    size_t last_colon  = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (authority[i] == ':') {
            colon_count++;
            last_colon = i;
        }
    }

    if (colon_count == 1U) {
        if (last_colon == 0U) {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        if (!parse_port_n(authority + last_colon + 1U,
                          len - (last_colon + 1U), port_out)) {
            return KIRA_PROXY_ERR_PORT;
        }
        *host_start   = authority;
        *host_len     = last_colon;
        *has_port_out = true;
        return KIRA_PROXY_OK;
    }

    /* 0 colons (hostname/IPv4) or >= 2 colons (bare IPv6 without port) */
    *host_start = authority;
    *host_len   = len;
    return KIRA_PROXY_OK;
}

static bool has_valid_domain_chars(const char *s, size_t len) {
    if (len == 0U) {
        return false;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20U || c >= 0x7FU || c == '/' || c == '?' ||
            c == '#' || c == '@' || c == '*') {
            return false;
        }
    }
    return true;
}

/* ---- Public API ---- */

void kira_proxy_config_init(kira_proxy_config_t *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
}

bool kira_proxy_parse_ipv4(const char *str, uint32_t *out_addr) {
    if (str == NULL) {
        return false;
    }
    return parse_ipv4_n(str, strlen(str), out_addr);
}

int kira_proxy_parse_endpoint(const char *proxy_url, kira_proxy_endpoint_t *out) {
    if (out == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (proxy_url == NULL) {
        return KIRA_PROXY_OK;
    }

    const char *s = NULL;
    size_t len = 0U;
    trim_span(proxy_url, strlen(proxy_url), &s, &len);
    if (len == 0U) {
        return KIRA_PROXY_OK;
    }

    /* Parse optional scheme:// */
    kira_proxy_scheme_t scheme = KIRA_PROXY_SCHEME_HTTP;
    const char *rest = s;
    size_t rest_len  = len;

    const char *sep = strstr(s, "://");
    if (sep != NULL && (size_t)(sep - s) < len) {
        size_t scheme_len = (size_t)(sep - s);
        scheme = parse_scheme_n(s, scheme_len);
        if (scheme == KIRA_PROXY_SCHEME_NONE) {
            return KIRA_PROXY_ERR_SCHEME;
        }
        rest     = sep + 3U;
        rest_len = len - (scheme_len + 3U);
    }

    if (rest_len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    /* Strip any path, query, or fragment from the proxy URL */
    size_t auth_len = rest_len;
    for (size_t i = 0U; i < rest_len; ++i) {
        if (rest[i] == '/' || rest[i] == '?' || rest[i] == '#') {
            auth_len = i;
            break;
        }
    }
    if (auth_len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    /* Check for optional user[:pass]@ inside authority (use last '@') */
    const char *hostport     = rest;
    size_t      hostport_len = auth_len;
    const char *at_pos       = NULL;
    for (size_t i = 0U; i < auth_len; ++i) {
        if (rest[i] == '@') {
            at_pos = rest + i;
        }
    }

    if (at_pos != NULL) {
        size_t userinfo_len = (size_t)(at_pos - rest);
        const char *colon = memchr(rest, ':', userinfo_len);
        size_t user_len = (colon != NULL) ? (size_t)(colon - rest) : userinfo_len;
        size_t pass_len = (colon != NULL) ? (userinfo_len - user_len - 1U) : 0U;

        if (user_len >= KIRA_PROXY_MAX_CRED || pass_len >= KIRA_PROXY_MAX_CRED) {
            return KIRA_PROXY_ERR_BUFSIZE;
        }
        if (user_len > 0U) {
            memcpy(out->username, rest, user_len);
        }
        out->username[user_len] = '\0';
        if (pass_len > 0U && colon != NULL) {
            memcpy(out->password, colon + 1U, pass_len);
        }
        out->password[pass_len] = '\0';
        out->has_auth = true;

        hostport     = at_pos + 1U;
        hostport_len = auth_len - (userinfo_len + 1U);
    }

    if (hostport_len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    const char *host_start = NULL;
    size_t      host_len   = 0U;
    uint16_t    port       = 0U;
    bool        has_port   = false;
    int rc = split_host_port(hostport, hostport_len,
                             &host_start, &host_len, &port, &has_port);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }

    rc = normalize_host_n(host_start, host_len,
                          out->host, sizeof(out->host), &out->is_ipv6);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }

    out->scheme     = scheme;
    out->port       = has_port ? port : default_port_for_scheme(scheme);
    out->configured = true;
    return KIRA_PROXY_OK;
}

int kira_proxy_parse_no_proxy_rule(const char *rule_str, kira_no_proxy_rule_t *out) {
    if (rule_str == NULL || out == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    const char *s = NULL;
    size_t len = 0U;
    trim_span(rule_str, strlen(rule_str), &s, &len);
    if (len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    /* Split optional :port first (handles "*", "*:8080", "10.0.0.0/8:80", "[::1]:8080") */
    const char *body     = NULL;
    size_t      body_len = 0U;
    uint16_t    port     = 0U;
    bool        has_port = false;
    int rc = split_host_port(s, len, &body, &body_len, &port, &has_port);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    out->port = has_port ? port : 0U;

    /* 1. Global wildcard "*" */
    if (body_len == 1U && body[0] == '*') {
        out->kind       = KIRA_NO_PROXY_WILDCARD_ALL;
        out->pattern[0] = '*';
        out->pattern[1] = '\0';
        return KIRA_PROXY_OK;
    }

    /* 2. IPv4 CIDR block: "a.b.c.d/prefix" */
    const char *slash = memchr(body, '/', body_len);
    if (slash != NULL) {
        size_t ip_len     = (size_t)(slash - body);
        size_t prefix_len = body_len - (ip_len + 1U);
        if (ip_len == 0U || prefix_len == 0U || prefix_len > 2U) {
            return KIRA_PROXY_ERR_CIDR;
        }
        uint32_t ip_addr = 0U;
        if (!parse_ipv4_n(body, ip_len, &ip_addr)) {
            return KIRA_PROXY_ERR_CIDR;
        }
        uint32_t prefix = 0U;
        for (size_t i = 0U; i < prefix_len; ++i) {
            unsigned char c = (unsigned char)slash[1U + i];
            if (c < '0' || c > '9') {
                return KIRA_PROXY_ERR_CIDR;
            }
            prefix = prefix * 10U + (uint32_t)(c - '0');
        }
        if (prefix > 32U || (prefix_len > 1U && slash[1U] == '0')) {
            return KIRA_PROXY_ERR_CIDR;
        }
        uint32_t mask = (prefix == 0U) ? 0U : (~0U << (32U - prefix));
        out->kind        = KIRA_NO_PROXY_IPV4_CIDR;
        out->ipv4_mask   = mask;
        out->ipv4_net    = ip_addr & mask;
        out->cidr_prefix = (uint8_t)prefix;
        if (body_len < sizeof(out->pattern)) {
            memcpy(out->pattern, body, body_len);
            out->pattern[body_len] = '\0';
        }
        return KIRA_PROXY_OK;
    }

    /* 3. Wildcard subdomain suffix: "*.corp.internal" */
    if (body_len >= 3U && body[0] == '*' && body[1] == '.') {
        const char *dom     = body + 2U;
        size_t      dom_len = body_len - 2U;
        if (dom_len > 1U && dom[dom_len - 1U] == '.') {
            dom_len--;
        }
        if (dom_len == 0U || dom[0] == '.' || !has_valid_domain_chars(dom, dom_len)) {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        if (dom_len >= sizeof(out->pattern)) {
            return KIRA_PROXY_ERR_BUFSIZE;
        }
        for (size_t i = 0U; i < dom_len; ++i) {
            out->pattern[i] = ascii_tolower((unsigned char)dom[i]);
        }
        out->pattern[dom_len] = '\0';
        out->kind = KIRA_NO_PROXY_WILDCARD_SUBDOMAIN;
        return KIRA_PROXY_OK;
    }

    /* 4. Leading-dot domain suffix: ".local", ".example.com" */
    if (body[0] == '.') {
        const char *dom     = body + 1U;
        size_t      dom_len = body_len - 1U;
        if (dom_len > 1U && dom[dom_len - 1U] == '.') {
            dom_len--;
        }
        if (dom_len == 0U || dom[0] == '.' || !has_valid_domain_chars(dom, dom_len)) {
            return KIRA_PROXY_ERR_SYNTAX;
        }
        if (dom_len >= sizeof(out->pattern)) {
            return KIRA_PROXY_ERR_BUFSIZE;
        }
        for (size_t i = 0U; i < dom_len; ++i) {
            out->pattern[i] = ascii_tolower((unsigned char)dom[i]);
        }
        out->pattern[dom_len] = '\0';
        out->kind = KIRA_NO_PROXY_DOMAIN_SUFFIX;
        return KIRA_PROXY_OK;
    }

    /* Reject stray '*' in non-wildcard rules */
    if (memchr(body, '*', body_len) != NULL) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    /* 5. Exact hostname / IPv4 / IPv6 literal */
    rc = normalize_host_n(body, body_len, out->pattern, sizeof(out->pattern), NULL);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    out->kind = KIRA_NO_PROXY_EXACT_HOST;
    return KIRA_PROXY_OK;
}

int kira_proxy_set_http_proxy(kira_proxy_config_t *cfg, const char *proxy_url) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_endpoint_t ep;
    int rc = kira_proxy_parse_endpoint(proxy_url, &ep);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    cfg->http_proxy = ep;
    return KIRA_PROXY_OK;
}

int kira_proxy_set_https_proxy(kira_proxy_config_t *cfg, const char *proxy_url) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_endpoint_t ep;
    int rc = kira_proxy_parse_endpoint(proxy_url, &ep);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    cfg->https_proxy = ep;
    return KIRA_PROXY_OK;
}

int kira_proxy_set_all_proxy(kira_proxy_config_t *cfg, const char *proxy_url) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_endpoint_t ep;
    int rc = kira_proxy_parse_endpoint(proxy_url, &ep);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    cfg->all_proxy = ep;
    return KIRA_PROXY_OK;
}

int kira_proxy_add_no_proxy_rule(kira_proxy_config_t *cfg, const char *rule_str) {
    if (cfg == NULL || rule_str == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    if (cfg->no_proxy_count >= KIRA_PROXY_MAX_RULES) {
        return KIRA_PROXY_ERR_CAPACITY;
    }
    kira_no_proxy_rule_t rule;
    int rc = kira_proxy_parse_no_proxy_rule(rule_str, &rule);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    cfg->no_proxy_rules[cfg->no_proxy_count++] = rule;
    return KIRA_PROXY_OK;
}

int kira_proxy_set_no_proxy(kira_proxy_config_t *cfg, const char *no_proxy_list) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    if (no_proxy_list == NULL) {
        cfg->no_proxy_count = 0U;
        return KIRA_PROXY_OK;
    }

    kira_no_proxy_rule_t parsed[KIRA_PROXY_MAX_RULES];
    size_t count = 0U;

    const char *p = no_proxy_list;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t tok_len = (comma != NULL) ? (size_t)(comma - p) : strlen(p);

        const char *tok = NULL;
        size_t trimmed_len = 0U;
        trim_span(p, tok_len, &tok, &trimmed_len);

        if (trimmed_len > 0U) {
            if (count >= KIRA_PROXY_MAX_RULES) {
                return KIRA_PROXY_ERR_CAPACITY;
            }
            if (trimmed_len >= KIRA_PROXY_MAX_HOST + 16U) {
                return KIRA_PROXY_ERR_BUFSIZE;
            }
            char tmp[KIRA_PROXY_MAX_HOST + 16U];
            memcpy(tmp, tok, trimmed_len);
            tmp[trimmed_len] = '\0';

            int rc = kira_proxy_parse_no_proxy_rule(tmp, &parsed[count]);
            if (rc != KIRA_PROXY_OK) {
                return rc;
            }
            count++;
        }

        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }

    if (count > 0U) {
        memcpy(cfg->no_proxy_rules, parsed, count * sizeof(parsed[0]));
    }
    cfg->no_proxy_count = count;
    return KIRA_PROXY_OK;
}

int kira_proxy_load_values(kira_proxy_config_t *cfg,
                           const char *http_proxy,
                           const char *https_proxy,
                           const char *no_proxy) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_config_t tmp;
    kira_proxy_config_init(&tmp);

    int rc = kira_proxy_set_http_proxy(&tmp, http_proxy);
    if (rc != KIRA_PROXY_OK) return rc;

    rc = kira_proxy_set_https_proxy(&tmp, https_proxy);
    if (rc != KIRA_PROXY_OK) return rc;

    rc = kira_proxy_set_no_proxy(&tmp, no_proxy);
    if (rc != KIRA_PROXY_OK) return rc;

    *cfg = tmp;
    return KIRA_PROXY_OK;
}

static const char *get_env_pair(const char *lower_name, const char *upper_name) {
    const char *v = getenv(lower_name);
    if (v != NULL && v[0] != '\0') {
        return v;
    }
    v = getenv(upper_name);
    if (v != NULL && v[0] != '\0') {
        return v;
    }
    return NULL;
}

int kira_proxy_load_env(kira_proxy_config_t *cfg) {
    if (cfg == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_config_t tmp;
    kira_proxy_config_init(&tmp);

    const char *http_val  = get_env_pair("http_proxy",  "HTTP_PROXY");
    const char *https_val = get_env_pair("https_proxy", "HTTPS_PROXY");
    const char *all_val   = get_env_pair("all_proxy",   "ALL_PROXY");
    const char *no_val    = get_env_pair("no_proxy",    "NO_PROXY");

    int rc = kira_proxy_set_http_proxy(&tmp, http_val);
    if (rc != KIRA_PROXY_OK) return rc;

    rc = kira_proxy_set_https_proxy(&tmp, https_val);
    if (rc != KIRA_PROXY_OK) return rc;

    rc = kira_proxy_set_all_proxy(&tmp, all_val);
    if (rc != KIRA_PROXY_OK) return rc;

    rc = kira_proxy_set_no_proxy(&tmp, no_val);
    if (rc != KIRA_PROXY_OK) return rc;

    *cfg = tmp;
    return KIRA_PROXY_OK;
}

int kira_proxy_parse_target_url(const char *url,
                                kira_proxy_scheme_t *scheme_out,
                                char *host_out, size_t host_cap,
                                uint16_t *port_out) {
    if (url == NULL || scheme_out == NULL || host_out == NULL ||
        host_cap == 0U || port_out == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }

    const char *s = NULL;
    size_t len = 0U;
    trim_span(url, strlen(url), &s, &len);
    if (len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    const char *sep = strstr(s, "://");
    if (sep == NULL || (size_t)(sep - s) >= len) {
        return KIRA_PROXY_ERR_SYNTAX;
    }
    size_t scheme_len = (size_t)(sep - s);
    kira_proxy_scheme_t scheme = parse_scheme_n(s, scheme_len);
    if (scheme != KIRA_PROXY_SCHEME_HTTP && scheme != KIRA_PROXY_SCHEME_HTTPS) {
        return KIRA_PROXY_ERR_SCHEME;
    }

    const char *rest = sep + 3U;
    size_t rest_len  = len - (scheme_len + 3U);

    size_t auth_len = rest_len;
    for (size_t i = 0U; i < rest_len; ++i) {
        if (rest[i] == '/' || rest[i] == '?' || rest[i] == '#') {
            auth_len = i;
            break;
        }
    }
    if (auth_len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    /* Skip optional userinfo@ */
    const char *hostport     = rest;
    size_t      hostport_len = auth_len;
    for (size_t i = 0U; i < auth_len; ++i) {
        if (rest[i] == '@') {
            hostport     = rest + i + 1U;
            hostport_len = auth_len - (i + 1U);
        }
    }
    if (hostport_len == 0U) {
        return KIRA_PROXY_ERR_SYNTAX;
    }

    const char *host_start = NULL;
    size_t      host_len   = 0U;
    uint16_t    port       = 0U;
    bool        has_port   = false;
    int rc = split_host_port(hostport, hostport_len,
                             &host_start, &host_len, &port, &has_port);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }

    rc = normalize_host_n(host_start, host_len, host_out, host_cap, NULL);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }

    *scheme_out = scheme;
    *port_out   = has_port ? port : default_port_for_scheme(scheme);
    return KIRA_PROXY_OK;
}

static bool match_no_proxy_rule(const kira_no_proxy_rule_t *rule,
                                const char *norm_host, size_t host_len,
                                bool is_ipv4, uint32_t ipv4_addr,
                                uint16_t effective_port,
                                kira_proxy_reason_t *reason_out) {
    /* Port constraint check (0 = matches any port) */
    if (rule->port != 0U && rule->port != effective_port) {
        return false;
    }

    switch (rule->kind) {
        case KIRA_NO_PROXY_WILDCARD_ALL:
            *reason_out = KIRA_PROXY_REASON_BYPASS_WILDCARD;
            return true;

        case KIRA_NO_PROXY_EXACT_HOST:
            if (strcmp(norm_host, rule->pattern) == 0) {
                *reason_out = KIRA_PROXY_REASON_BYPASS_EXACT_HOST;
                return true;
            }
            return false;

        case KIRA_NO_PROXY_DOMAIN_SUFFIX: {
            /* ".local" matches "local" and "<label>.local", not "notlocal" */
            size_t pat_len = strlen(rule->pattern);
            if (host_len == pat_len && memcmp(norm_host, rule->pattern, pat_len) == 0) {
                *reason_out = KIRA_PROXY_REASON_BYPASS_DOMAIN_SUFFIX;
                return true;
            }
            if (host_len > pat_len &&
                norm_host[host_len - pat_len - 1U] == '.' &&
                memcmp(norm_host + (host_len - pat_len), rule->pattern, pat_len) == 0) {
                *reason_out = KIRA_PROXY_REASON_BYPASS_DOMAIN_SUFFIX;
                return true;
            }
            return false;
        }

        case KIRA_NO_PROXY_WILDCARD_SUBDOMAIN: {
            /* "*.corp.internal" matches "<label>.corp.internal" only (not bare "corp.internal") */
            size_t pat_len = strlen(rule->pattern);
            if (host_len > pat_len &&
                norm_host[host_len - pat_len - 1U] == '.' &&
                memcmp(norm_host + (host_len - pat_len), rule->pattern, pat_len) == 0) {
                *reason_out = KIRA_PROXY_REASON_BYPASS_WILDCARD_SUBDOMAIN;
                return true;
            }
            return false;
        }

        case KIRA_NO_PROXY_IPV4_CIDR:
            if (is_ipv4 && ((ipv4_addr & rule->ipv4_mask) == rule->ipv4_net)) {
                *reason_out = KIRA_PROXY_REASON_BYPASS_IPV4_CIDR;
                return true;
            }
            return false;
    }
    return false;
}

int kira_proxy_decide(const kira_proxy_config_t *cfg,
                      kira_proxy_scheme_t scheme,
                      const char *host,
                      uint16_t port,
                      kira_proxy_decision_t *decision_out) {
    if (cfg == NULL || host == NULL || decision_out == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    memset(decision_out, 0, sizeof(*decision_out));
    decision_out->matched_rule_index = -1;

    if (scheme != KIRA_PROXY_SCHEME_HTTP && scheme != KIRA_PROXY_SCHEME_HTTPS) {
        return KIRA_PROXY_ERR_SCHEME;
    }

    const char *trimmed = NULL;
    size_t trimmed_len = 0U;
    trim_span(host, strlen(host), &trimmed, &trimmed_len);

    char norm_host[KIRA_PROXY_MAX_HOST];
    int rc = normalize_host_n(trimmed, trimmed_len, norm_host, sizeof(norm_host), NULL);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }

    uint16_t effective_port = (port != 0U) ? port : default_port_for_scheme(scheme);
    size_t   norm_len       = strlen(norm_host);
    uint32_t ipv4_addr      = 0U;
    bool     is_ipv4        = parse_ipv4_n(norm_host, norm_len, &ipv4_addr);

    /* 1. Evaluate NO_PROXY rules in declaration order */
    for (size_t i = 0U; i < cfg->no_proxy_count; ++i) {
        kira_proxy_reason_t reason = KIRA_PROXY_REASON_NO_PROXY_CONFIGURED;
        if (match_no_proxy_rule(&cfg->no_proxy_rules[i],
                                norm_host, norm_len,
                                is_ipv4, ipv4_addr,
                                effective_port, &reason)) {
            decision_out->action             = KIRA_PROXY_ACTION_DIRECT;
            decision_out->reason             = reason;
            decision_out->matched_rule_index = (int)i;
            return KIRA_PROXY_OK;
        }
    }

    /* 2. Select scheme-specific proxy, falling back to all_proxy if configured */
    if (scheme == KIRA_PROXY_SCHEME_HTTP && cfg->http_proxy.configured) {
        decision_out->action = KIRA_PROXY_ACTION_PROXY;
        decision_out->reason = KIRA_PROXY_REASON_PROXY_HTTP;
        decision_out->proxy  = cfg->http_proxy;
        return KIRA_PROXY_OK;
    }
    if (scheme == KIRA_PROXY_SCHEME_HTTPS && cfg->https_proxy.configured) {
        decision_out->action = KIRA_PROXY_ACTION_PROXY;
        decision_out->reason = KIRA_PROXY_REASON_PROXY_HTTPS;
        decision_out->proxy  = cfg->https_proxy;
        return KIRA_PROXY_OK;
    }
    if (cfg->all_proxy.configured) {
        decision_out->action = KIRA_PROXY_ACTION_PROXY;
        decision_out->reason = KIRA_PROXY_REASON_PROXY_ALL;
        decision_out->proxy  = cfg->all_proxy;
        return KIRA_PROXY_OK;
    }

    /* 3. No applicable proxy configured -> DIRECT */
    decision_out->action = KIRA_PROXY_ACTION_DIRECT;
    decision_out->reason = KIRA_PROXY_REASON_NO_PROXY_CONFIGURED;
    return KIRA_PROXY_OK;
}

int kira_proxy_decide_url(const kira_proxy_config_t *cfg,
                          const char *target_url,
                          kira_proxy_decision_t *decision_out) {
    if (cfg == NULL || target_url == NULL || decision_out == NULL) {
        return KIRA_PROXY_ERR_ARGS;
    }
    kira_proxy_scheme_t scheme = KIRA_PROXY_SCHEME_NONE;
    char host[KIRA_PROXY_MAX_HOST];
    uint16_t port = 0U;

    int rc = kira_proxy_parse_target_url(target_url, &scheme, host, sizeof(host), &port);
    if (rc != KIRA_PROXY_OK) {
        return rc;
    }
    return kira_proxy_decide(cfg, scheme, host, port, decision_out);
}

int kira_proxy_format_endpoint(const kira_proxy_endpoint_t *ep,
                               bool include_auth,
                               char *buf, size_t buf_cap) {
    if (ep == NULL || buf == NULL || buf_cap == 0U || !ep->configured) {
        return KIRA_PROXY_ERR_ARGS;
    }
    const char *scheme = kira_proxy_scheme_name(ep->scheme);
    int written = 0;

    if (include_auth && ep->has_auth) {
        if (ep->is_ipv6) {
            written = snprintf(buf, buf_cap, "%s://%s:%s@[%s]:%u",
                               scheme, ep->username, ep->password,
                               ep->host, (unsigned int)ep->port);
        } else {
            written = snprintf(buf, buf_cap, "%s://%s:%s@%s:%u",
                               scheme, ep->username, ep->password,
                               ep->host, (unsigned int)ep->port);
        }
    } else {
        if (ep->is_ipv6) {
            written = snprintf(buf, buf_cap, "%s://[%s]:%u",
                               scheme, ep->host, (unsigned int)ep->port);
        } else {
            written = snprintf(buf, buf_cap, "%s://%s:%u",
                               scheme, ep->host, (unsigned int)ep->port);
        }
    }

    if (written < 0 || (size_t)written >= buf_cap) {
        return KIRA_PROXY_ERR_BUFSIZE;
    }
    return written;
}

const char *kira_proxy_action_name(kira_proxy_action_t action) {
    switch (action) {
        case KIRA_PROXY_ACTION_DIRECT: return "DIRECT";
        case KIRA_PROXY_ACTION_PROXY:  return "PROXY";
    }
    return "UNKNOWN";
}

const char *kira_proxy_scheme_name(kira_proxy_scheme_t scheme) {
    switch (scheme) {
        case KIRA_PROXY_SCHEME_HTTP:    return "http";
        case KIRA_PROXY_SCHEME_HTTPS:   return "https";
        case KIRA_PROXY_SCHEME_SOCKS4:  return "socks4";
        case KIRA_PROXY_SCHEME_SOCKS5:  return "socks5";
        case KIRA_PROXY_SCHEME_SOCKS5H: return "socks5h";
        case KIRA_PROXY_SCHEME_NONE:
        default:                        return "none";
    }
}

const char *kira_proxy_reason_name(kira_proxy_reason_t reason) {
    switch (reason) {
        case KIRA_PROXY_REASON_NO_PROXY_CONFIGURED:       return "no_proxy_configured";
        case KIRA_PROXY_REASON_BYPASS_WILDCARD:           return "bypass_wildcard";
        case KIRA_PROXY_REASON_BYPASS_EXACT_HOST:         return "bypass_exact_host";
        case KIRA_PROXY_REASON_BYPASS_DOMAIN_SUFFIX:      return "bypass_domain_suffix";
        case KIRA_PROXY_REASON_BYPASS_WILDCARD_SUBDOMAIN: return "bypass_wildcard_subdomain";
        case KIRA_PROXY_REASON_BYPASS_IPV4_CIDR:          return "bypass_ipv4_cidr";
        case KIRA_PROXY_REASON_PROXY_HTTP:                return "proxy_http";
        case KIRA_PROXY_REASON_PROXY_HTTPS:               return "proxy_https";
        case KIRA_PROXY_REASON_PROXY_ALL:                 return "proxy_all";
    }
    return "unknown";
}
