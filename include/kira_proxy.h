#ifndef KIRA_PROXY_H
#define KIRA_PROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.0.0 System Network Proxy & NO_PROXY Rule Matcher
 * Pure C11, 100% self-contained, zero external dependencies, zero heap allocations.
 *
 * Implements:
 *   - Proxy endpoint parsing for http_proxy / https_proxy / all_proxy
 *     (http, https, socks4, socks5, socks5h, optional user:pass@, IPv6 brackets,
 *     default ports, and bare host:port shorthand)
 *   - NO_PROXY rule parsing & matching:
 *       * Global wildcard:          "*" (and optional "*:port")
 *       * Exact hostname / IP:      "localhost", "api.example.com", "127.0.0.1", "[::1]"
 *       * Leading-dot domain suffix:".local", ".example.com" (domain + subdomains)
 *       * Wildcard subdomain suffix:"*.corp.internal" (strictly subdomains)
 *       * IPv4 CIDR blocks:         "10.0.0.0/8", "127.0.0.0/8", "192.168.0.0/16"
 *       * Optional port constraints on any rule (e.g., "localhost:8080",
 *         ".local:8443", "*.corp.internal:443", "10.0.0.0/8:80")
 *   - Deterministic DIRECT vs PROXY routing decisions from (scheme, host, port)
 *     or full target URLs, plus environment variable loader (lowercase priority)
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes */
#define KIRA_PROXY_OK            0
#define KIRA_PROXY_ERR_ARGS     -1   /* NULL pointer or invalid argument */
#define KIRA_PROXY_ERR_SYNTAX   -2   /* Malformed URL, host, or rule syntax */
#define KIRA_PROXY_ERR_SCHEME   -3   /* Unsupported URI scheme */
#define KIRA_PROXY_ERR_PORT     -4   /* Invalid port number (0 or > 65535) */
#define KIRA_PROXY_ERR_CIDR     -5   /* Invalid IPv4 address or CIDR prefix */
#define KIRA_PROXY_ERR_CAPACITY -6   /* Exceeded KIRA_PROXY_MAX_RULES */
#define KIRA_PROXY_ERR_BUFSIZE  -7   /* Output buffer too small */

/* Fixed-size capacity limits (zero heap allocations) */
#define KIRA_PROXY_MAX_HOST     256U
#define KIRA_PROXY_MAX_CRED      64U
#define KIRA_PROXY_MAX_RULES     64U

/* Supported URI / proxy schemes */
typedef enum {
    KIRA_PROXY_SCHEME_NONE = 0,
    KIRA_PROXY_SCHEME_HTTP,
    KIRA_PROXY_SCHEME_HTTPS,
    KIRA_PROXY_SCHEME_SOCKS4,
    KIRA_PROXY_SCHEME_SOCKS5,
    KIRA_PROXY_SCHEME_SOCKS5H
} kira_proxy_scheme_t;

/* Routing decision action */
typedef enum {
    KIRA_PROXY_ACTION_DIRECT = 0,
    KIRA_PROXY_ACTION_PROXY  = 1
} kira_proxy_action_t;

/* Explanation for the routing decision */
typedef enum {
    KIRA_PROXY_REASON_NO_PROXY_CONFIGURED = 0,
    KIRA_PROXY_REASON_BYPASS_WILDCARD,
    KIRA_PROXY_REASON_BYPASS_EXACT_HOST,
    KIRA_PROXY_REASON_BYPASS_DOMAIN_SUFFIX,
    KIRA_PROXY_REASON_BYPASS_WILDCARD_SUBDOMAIN,
    KIRA_PROXY_REASON_BYPASS_IPV4_CIDR,
    KIRA_PROXY_REASON_PROXY_HTTP,
    KIRA_PROXY_REASON_PROXY_HTTPS,
    KIRA_PROXY_REASON_PROXY_ALL
} kira_proxy_reason_t;

/* Kind of parsed NO_PROXY rule */
typedef enum {
    KIRA_NO_PROXY_WILDCARD_ALL = 0,      /* "*" */
    KIRA_NO_PROXY_EXACT_HOST,            /* "localhost", "127.0.0.1", "[::1]" */
    KIRA_NO_PROXY_DOMAIN_SUFFIX,         /* ".local" (matches local & *.local) */
    KIRA_NO_PROXY_WILDCARD_SUBDOMAIN,    /* "*.corp.internal" (matches subdomains only) */
    KIRA_NO_PROXY_IPV4_CIDR              /* "10.0.0.0/8", "127.0.0.0/8" */
} kira_no_proxy_rule_kind_t;

/* Parsed proxy server endpoint */
typedef struct {
    bool                configured;
    kira_proxy_scheme_t scheme;
    char                host[KIRA_PROXY_MAX_HOST];
    uint16_t            port;
    bool                is_ipv6;
    bool                has_auth;
    char                username[KIRA_PROXY_MAX_CRED];
    char                password[KIRA_PROXY_MAX_CRED];
} kira_proxy_endpoint_t;

/* Parsed single NO_PROXY rule */
typedef struct {
    kira_no_proxy_rule_kind_t kind;
    char                      pattern[KIRA_PROXY_MAX_HOST]; /* Normalized lowercase */
    uint32_t                  ipv4_net;    /* Network address in host byte order */
    uint32_t                  ipv4_mask;   /* Subnet mask in host byte order */
    uint8_t                   cidr_prefix; /* 0..32 */
    uint16_t                  port;        /* 0 = any port, 1..65535 = exact port */
} kira_no_proxy_rule_t;

/* Complete system proxy configuration */
typedef struct {
    kira_proxy_endpoint_t http_proxy;
    kira_proxy_endpoint_t https_proxy;
    kira_proxy_endpoint_t all_proxy;
    kira_no_proxy_rule_t  no_proxy_rules[KIRA_PROXY_MAX_RULES];
    size_t                no_proxy_count;
} kira_proxy_config_t;

/* Output of proxy decision evaluation */
typedef struct {
    kira_proxy_action_t   action;
    kira_proxy_reason_t   reason;
    kira_proxy_endpoint_t proxy;              /* Valid when action == PROXY */
    int                   matched_rule_index; /* >= 0 when bypassed by a rule, else -1 */
} kira_proxy_decision_t;

/* Initialize a proxy configuration to an empty (DIRECT) state. */
void kira_proxy_config_init(kira_proxy_config_t *cfg);

/*
 * Parse a proxy URL into a kira_proxy_endpoint_t.
 * Empty or whitespace-only strings clear out->configured = false and return OK.
 */
int kira_proxy_parse_endpoint(const char *proxy_url, kira_proxy_endpoint_t *out);

/*
 * Parse a single NO_PROXY rule string (e.g., "localhost", ".local",
 * "*.corp.internal:443", "10.0.0.0/8", "*").
 */
int kira_proxy_parse_no_proxy_rule(const char *rule_str, kira_no_proxy_rule_t *out);

/* Set individual proxy endpoints (NULL or empty string clears that endpoint). */
int kira_proxy_set_http_proxy(kira_proxy_config_t *cfg, const char *proxy_url);
int kira_proxy_set_https_proxy(kira_proxy_config_t *cfg, const char *proxy_url);
int kira_proxy_set_all_proxy(kira_proxy_config_t *cfg, const char *proxy_url);

/*
 * Replace the NO_PROXY rule set by parsing a comma-separated list.
 * Empty tokens and surrounding ASCII whitespace are ignored.
 * On parse error, cfg->no_proxy_rules is left unchanged.
 */
int kira_proxy_set_no_proxy(kira_proxy_config_t *cfg, const char *no_proxy_list);

/* Append a single parsed NO_PROXY rule to cfg. */
int kira_proxy_add_no_proxy_rule(kira_proxy_config_t *cfg, const char *rule_str);

/*
 * Reset cfg and load explicit http_proxy, https_proxy, and no_proxy strings.
 * Any NULL or empty parameter leaves that field unset.
 */
int kira_proxy_load_values(kira_proxy_config_t *cfg,
                           const char *http_proxy,
                           const char *https_proxy,
                           const char *no_proxy);

/*
 * Reset cfg and load from process environment variables:
 *   http_proxy / HTTP_PROXY
 *   https_proxy / HTTPS_PROXY
 *   all_proxy / ALL_PROXY
 *   no_proxy / NO_PROXY
 * Lowercase variables take precedence over uppercase when both are non-empty.
 */
int kira_proxy_load_env(kira_proxy_config_t *cfg);

/*
 * Strict IPv4 dotted-quad parser (host byte order uint32_t).
 * Rejects leading zeros on multi-digit octets, out-of-range values, and garbage.
 */
bool kira_proxy_parse_ipv4(const char *str, uint32_t *out_addr);

/*
 * Parse a target URL (http:// or https://) into scheme, normalized host, and
 * effective port (applying default port 80/443 when omitted).
 */
int kira_proxy_parse_target_url(const char *url,
                                kira_proxy_scheme_t *scheme_out,
                                char *host_out, size_t host_cap,
                                uint16_t *port_out);

/*
 * Decide DIRECT vs PROXY for a given target (scheme, host, port).
 * If port == 0, the default port for scheme (80 for HTTP, 443 for HTTPS) is used.
 */
int kira_proxy_decide(const kira_proxy_config_t *cfg,
                      kira_proxy_scheme_t scheme,
                      const char *host,
                      uint16_t port,
                      kira_proxy_decision_t *decision_out);

/*
 * Decide DIRECT vs PROXY for a full target URL (e.g., "https://api.corp.internal/v1").
 */
int kira_proxy_decide_url(const kira_proxy_config_t *cfg,
                          const char *target_url,
                          kira_proxy_decision_t *decision_out);

/*
 * Format a configured proxy endpoint into a canonical URL string.
 * Returns number of bytes written (excluding NUL) or negative KIRA_PROXY_ERR_*.
 */
int kira_proxy_format_endpoint(const kira_proxy_endpoint_t *ep,
                               bool include_auth,
                               char *buf, size_t buf_cap);

/* Human-readable enum name helpers */
const char *kira_proxy_action_name(kira_proxy_action_t action);
const char *kira_proxy_scheme_name(kira_proxy_scheme_t scheme);
const char *kira_proxy_reason_name(kira_proxy_reason_t reason);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PROXY_H */
