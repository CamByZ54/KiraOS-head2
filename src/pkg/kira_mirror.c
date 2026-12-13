/*
 * KiraOS v2.0.0 OTA & KiraStore Mirror Ranker & Release Channel Manager
 * Pure C11, 100% self-contained, zero external libraries, zero heap allocations.
 */

#include "kira_mirror.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ---- Internal String & Parsing Helpers (Strict ISO C11) ---- */

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

static int kira_strcasecmp_ascii(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return (a == b) ? 0 : ((a == NULL) ? -1 : 1);
    }
    while (*a != '\0' && *b != '\0') {
        char ca = ascii_tolower(*a);
        char cb = ascii_tolower(*b);
        if (ca != cb) {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)ascii_tolower(*a) -
           (int)(unsigned char)ascii_tolower(*b);
}

static int kira_strncasecmp_ascii(const char *a, const char *b, size_t n) {
    for (size_t i = 0U; i < n; ++i) {
        char ca = ascii_tolower(a[i]);
        char cb = ascii_tolower(b[i]);
        if (ca != cb || ca == '\0' || cb == '\0') {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
    }
    return 0;
}

static size_t kira_strlcpy(char *dst, const char *src, size_t dst_cap) {
    if (dst == NULL || dst_cap == 0U) {
        return (src != NULL) ? strlen(src) : 0U;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0U;
    }
    size_t srclen = strlen(src);
    size_t copylen = (srclen < dst_cap - 1U) ? srclen : (dst_cap - 1U);
    if (copylen > 0U) {
        memcpy(dst, src, copylen);
    }
    dst[copylen] = '\0';
    return srclen;
}

static bool url_is_https(const char *url) {
    return url != NULL && kira_strncasecmp_ascii(url, "https://", 8U) == 0;
}

static bool url_is_http(const char *url) {
    return url != NULL && kira_strncasecmp_ascii(url, "http://", 7U) == 0;
}

static int normalize_and_validate_url(const char *url, char *out, size_t out_cap) {
    if (url == NULL || out == NULL || out_cap == 0U) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    size_t prefix_len = 0U;
    if (url_is_https(url)) {
        prefix_len = 8U;
    } else if (url_is_http(url)) {
        prefix_len = 7U;
    } else {
        return KIRA_MIRROR_ERR_INVALID_URL;
    }

    size_t len = strlen(url);
    if (len <= prefix_len) {
        return KIRA_MIRROR_ERR_INVALID_URL;
    }

    /* Validate printable non-whitespace ASCII characters and non-empty host */
    if (url[prefix_len] == '/' || url[prefix_len] == '?' || url[prefix_len] == '#') {
        return KIRA_MIRROR_ERR_INVALID_URL;
    }
    for (size_t i = 0U; i < len; ++i) {
        unsigned char ch = (unsigned char)url[i];
        if (ch <= 0x20U || ch >= 0x7FU) {
            return KIRA_MIRROR_ERR_INVALID_URL;
        }
    }

    /* Strip trailing slashes past the scheme prefix */
    while (len > prefix_len && url[len - 1U] == '/') {
        len--;
    }
    if (len <= prefix_len || len >= out_cap) {
        return (len >= out_cap) ? KIRA_MIRROR_ERR_BUFSIZE : KIRA_MIRROR_ERR_INVALID_URL;
    }

    /* Lowercase scheme for canonical comparison, preserve rest of URL */
    for (size_t i = 0U; i < prefix_len; ++i) {
        out[i] = ascii_tolower(url[i]);
    }
    memcpy(out + prefix_len, url + prefix_len, len - prefix_len);
    out[len] = '\0';
    return KIRA_MIRROR_OK;
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (s == NULL || *s == '\0' || out == NULL) {
        return false;
    }
    uint64_t val = 0U;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(*p - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

static bool parse_u32_strict(const char *s, uint32_t *out) {
    uint64_t v = 0U;
    if (!parse_u64_strict(s, &v) || v > (uint64_t)UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static bool parse_bool_strict(const char *s, bool *out) {
    if (s == NULL || out == NULL) {
        return false;
    }
    if (kira_strcasecmp_ascii(s, "true") == 0 ||
        strcmp(s, "1") == 0 ||
        kira_strcasecmp_ascii(s, "yes") == 0) {
        *out = true;
        return true;
    }
    if (kira_strcasecmp_ascii(s, "false") == 0 ||
        strcmp(s, "0") == 0 ||
        kira_strcasecmp_ascii(s, "no") == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool validate_and_copy_sha256(const char *hex, char out[KIRA_MIRROR_SHA256_HEX_LEN + 1U]) {
    if (hex == NULL || out == NULL) {
        return false;
    }
    if (strlen(hex) != KIRA_MIRROR_SHA256_HEX_LEN) {
        return false;
    }
    for (size_t i = 0U; i < KIRA_MIRROR_SHA256_HEX_LEN; ++i) {
        char c = hex[i];
        if (c >= '0' && c <= '9') {
            out[i] = c;
        } else if (c >= 'a' && c <= 'f') {
            out[i] = c;
        } else if (c >= 'A' && c <= 'F') {
            out[i] = (char)(c - 'A' + 'a');
        } else {
            return false;
        }
    }
    out[KIRA_MIRROR_SHA256_HEX_LEN] = '\0';
    return true;
}

static void trim_inplace(char *s) {
    if (s == NULL) {
        return;
    }
    size_t len = strlen(s);
    size_t start = 0U;
    while (start < len && isspace((unsigned char)s[start])) {
        start++;
    }
    size_t end = len;
    while (end > start && isspace((unsigned char)s[end - 1U])) {
        end--;
    }
    size_t new_len = end - start;
    if (start > 0U && new_len > 0U) {
        memmove(s, s + start, new_len);
    }
    s[new_len] = '\0';
}

/* ---- Mirror Pool & Ranker Implementation ---- */

void kira_mirror_pool_init(kira_mirror_pool_t *pool) {
    if (pool == NULL) {
        return;
    }
    memset(pool, 0, sizeof(*pool));
    pool->policy.enforce_tls_global = true;
    pool->policy.fail_threshold     = KIRA_MIRROR_DEFAULT_FAIL_THRESHOLD;
    pool->policy.base_cooldown_ms   = KIRA_MIRROR_DEFAULT_BASE_COOLDOWN_MS;
    pool->policy.max_cooldown_ms    = KIRA_MIRROR_DEFAULT_MAX_COOLDOWN_MS;
    pool->policy.region_bonus_ms    = KIRA_MIRROR_DEFAULT_REGION_BONUS_MS;
}

int kira_mirror_pool_set_policy(kira_mirror_pool_t *pool,
                                const kira_mirror_policy_t *policy) {
    if (pool == NULL || policy == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    pool->policy = *policy;
    if (pool->policy.fail_threshold == 0U) {
        pool->policy.fail_threshold = 1U;
    }
    if (pool->policy.base_cooldown_ms == 0ULL) {
        pool->policy.base_cooldown_ms = KIRA_MIRROR_DEFAULT_BASE_COOLDOWN_MS;
    }
    if (pool->policy.max_cooldown_ms < pool->policy.base_cooldown_ms) {
        pool->policy.max_cooldown_ms = pool->policy.base_cooldown_ms;
    }
    pool->policy.preferred_region[KIRA_MIRROR_REGION_MAX - 1U] = '\0';
    return KIRA_MIRROR_OK;
}

int kira_mirror_pool_set_preferred_region(kira_mirror_pool_t *pool,
                                          const char *region) {
    if (pool == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    if (region == NULL) {
        pool->policy.preferred_region[0] = '\0';
        return KIRA_MIRROR_OK;
    }
    if (strlen(region) >= KIRA_MIRROR_REGION_MAX) {
        return KIRA_MIRROR_ERR_BUFSIZE;
    }
    kira_strlcpy(pool->policy.preferred_region, region, KIRA_MIRROR_REGION_MAX);
    return KIRA_MIRROR_OK;
}

int kira_mirror_find_by_url(const kira_mirror_pool_t *pool,
                            const char *url,
                            size_t *out_index) {
    if (pool == NULL || url == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    char norm[KIRA_MIRROR_URL_MAX];
    int rc = normalize_and_validate_url(url, norm, sizeof(norm));
    if (rc != KIRA_MIRROR_OK) {
        return rc;
    }
    for (size_t i = 0U; i < pool->count; ++i) {
        if (strcmp(pool->entries[i].url, norm) == 0) {
            if (out_index != NULL) {
                *out_index = i;
            }
            return KIRA_MIRROR_OK;
        }
    }
    return KIRA_MIRROR_ERR_NOT_FOUND;
}

int kira_mirror_add(kira_mirror_pool_t *pool,
                    const char *url,
                    const char *region,
                    uint32_t initial_rtt_ms,
                    bool tls_required,
                    size_t *out_index) {
    if (pool == NULL || url == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    if (pool->count >= KIRA_MIRROR_MAX_POOL) {
        return KIRA_MIRROR_ERR_FULL;
    }

    char norm[KIRA_MIRROR_URL_MAX];
    int rc = normalize_and_validate_url(url, norm, sizeof(norm));
    if (rc != KIRA_MIRROR_OK) {
        return rc;
    }

    if ((tls_required || pool->policy.enforce_tls_global) && !url_is_https(norm)) {
        return KIRA_MIRROR_ERR_TLS_REQUIRED;
    }

    for (size_t i = 0U; i < pool->count; ++i) {
        if (strcmp(pool->entries[i].url, norm) == 0) {
            return KIRA_MIRROR_ERR_DUPLICATE;
        }
    }

    size_t idx = pool->count;
    kira_mirror_entry_t *e = &pool->entries[idx];
    memset(e, 0, sizeof(*e));
    kira_strlcpy(e->url, norm, sizeof(e->url));
    if (region != NULL) {
        kira_strlcpy(e->region, region, sizeof(e->region));
    }
    e->rtt_ms               = initial_rtt_ms;
    e->consecutive_failures = 0U;
    e->cooldown_until_ms    = 0ULL;
    e->tls_required         = tls_required;
    e->enabled              = true;

    pool->count++;
    if (out_index != NULL) {
        *out_index = idx;
    }
    return KIRA_MIRROR_OK;
}

int kira_mirror_remove(kira_mirror_pool_t *pool, size_t index) {
    if (pool == NULL || index >= pool->count) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    for (size_t i = index + 1U; i < pool->count; ++i) {
        pool->entries[i - 1U] = pool->entries[i];
    }
    pool->count--;
    memset(&pool->entries[pool->count], 0, sizeof(pool->entries[0]));
    return KIRA_MIRROR_OK;
}

int kira_mirror_set_enabled(kira_mirror_pool_t *pool, size_t index, bool enabled) {
    if (pool == NULL || index >= pool->count) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    pool->entries[index].enabled = enabled;
    return KIRA_MIRROR_OK;
}

bool kira_mirror_is_healthy(const kira_mirror_pool_t *pool,
                            size_t index,
                            uint64_t now_ms) {
    if (pool == NULL || index >= pool->count) {
        return false;
    }
    const kira_mirror_entry_t *e = &pool->entries[index];
    if (!e->enabled) {
        return false;
    }
    if ((e->tls_required || pool->policy.enforce_tls_global) && !url_is_https(e->url)) {
        return false;
    }
    if (e->cooldown_until_ms > 0ULL && now_ms < e->cooldown_until_ms) {
        return false;
    }
    return true;
}

uint64_t kira_mirror_effective_score(const kira_mirror_pool_t *pool,
                                     size_t index,
                                     uint64_t now_ms) {
    if (!kira_mirror_is_healthy(pool, index, now_ms)) {
        return UINT64_MAX;
    }
    const kira_mirror_entry_t *e = &pool->entries[index];
    uint64_t score = (e->rtt_ms == KIRA_MIRROR_RTT_UNKNOWN)
                         ? 0x10000000ULL
                         : (uint64_t)e->rtt_ms;

    /* Penalize mirrors that have recent failures (even if below cooldown or post-cooldown) */
    uint64_t fail_penalty = (uint64_t)e->consecutive_failures * 50ULL;
    if (UINT64_MAX - score > fail_penalty) {
        score += fail_penalty;
    } else {
        score = UINT64_MAX - 1ULL;
    }

    /* Apply preferred-region latency bonus */
    if (pool->policy.preferred_region[0] != '\0' &&
        e->region[0] != '\0' &&
        kira_strcasecmp_ascii(pool->policy.preferred_region, e->region) == 0) {
        uint64_t bonus = (uint64_t)pool->policy.region_bonus_ms;
        score = (score > bonus) ? (score - bonus) : 0ULL;
    }

    return score;
}

static bool mirror_ranks_before(const kira_mirror_pool_t *pool,
                                size_t a,
                                size_t b,
                                uint64_t now_ms) {
    uint64_t sa = kira_mirror_effective_score(pool, a, now_ms);
    uint64_t sb = kira_mirror_effective_score(pool, b, now_ms);
    if (sa != sb) {
        return sa < sb;
    }
    const kira_mirror_entry_t *ea = &pool->entries[a];
    const kira_mirror_entry_t *eb = &pool->entries[b];
    if (ea->consecutive_failures != eb->consecutive_failures) {
        return ea->consecutive_failures < eb->consecutive_failures;
    }
    if (ea->rtt_ms != eb->rtt_ms) {
        return ea->rtt_ms < eb->rtt_ms;
    }
    return a < b;
}

static int select_best_excluding(const kira_mirror_pool_t *pool,
                                 uint64_t now_ms,
                                 bool has_exclude,
                                 size_t exclude_index,
                                 size_t *out_index) {
    if (pool == NULL || out_index == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    bool found = false;
    size_t best = 0U;
    for (size_t i = 0U; i < pool->count; ++i) {
        if (has_exclude && i == exclude_index) {
            continue;
        }
        if (!kira_mirror_is_healthy(pool, i, now_ms)) {
            continue;
        }
        if (!found || mirror_ranks_before(pool, i, best, now_ms)) {
            best = i;
            found = true;
        }
    }
    if (!found) {
        return KIRA_MIRROR_ERR_NO_HEALTHY;
    }
    *out_index = best;
    return KIRA_MIRROR_OK;
}

int kira_mirror_select(const kira_mirror_pool_t *pool,
                       uint64_t now_ms,
                       size_t *out_index) {
    return select_best_excluding(pool, now_ms, false, 0U, out_index);
}

int kira_mirror_rank(const kira_mirror_pool_t *pool,
                     uint64_t now_ms,
                     size_t *out_indices,
                     size_t max_out,
                     size_t *out_count) {
    if (pool == NULL || out_count == NULL || (max_out > 0U && out_indices == NULL)) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    size_t ranked[KIRA_MIRROR_MAX_POOL];
    size_t n = 0U;
    for (size_t i = 0U; i < pool->count; ++i) {
        if (kira_mirror_is_healthy(pool, i, now_ms)) {
            ranked[n++] = i;
        }
    }
    /* Insertion sort (N <= 32, deterministic & zero-heap) */
    for (size_t i = 1U; i < n; ++i) {
        size_t key = ranked[i];
        size_t j = i;
        while (j > 0U && mirror_ranks_before(pool, key, ranked[j - 1U], now_ms)) {
            ranked[j] = ranked[j - 1U];
            j--;
        }
        ranked[j] = key;
    }
    size_t to_copy = (n < max_out) ? n : max_out;
    for (size_t i = 0U; i < to_copy; ++i) {
        out_indices[i] = ranked[i];
    }
    *out_count = to_copy;
    return KIRA_MIRROR_OK;
}

int kira_mirror_report_success(kira_mirror_pool_t *pool,
                               size_t index,
                               uint32_t observed_rtt_ms,
                               uint64_t now_ms) {
    if (pool == NULL || index >= pool->count) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    kira_mirror_entry_t *e = &pool->entries[index];
    e->consecutive_failures = 0U;
    e->cooldown_until_ms    = 0ULL;
    e->last_probe_ms        = now_ms;
    if (e->total_successes < UINT32_MAX) {
        e->total_successes++;
    }
    if (observed_rtt_ms != KIRA_MIRROR_RTT_UNKNOWN) {
        if (e->rtt_ms == KIRA_MIRROR_RTT_UNKNOWN) {
            e->rtt_ms = observed_rtt_ms;
        } else {
            /* Integer EWMA: alpha = 0.25 -> (3 * old + new + 2) / 4 */
            uint64_t smoothed = ((uint64_t)e->rtt_ms * 3ULL + (uint64_t)observed_rtt_ms + 2ULL) / 4ULL;
            e->rtt_ms = (smoothed > (uint64_t)(UINT32_MAX - 1U))
                            ? (UINT32_MAX - 1U)
                            : (uint32_t)smoothed;
        }
    }
    return KIRA_MIRROR_OK;
}

int kira_mirror_report_failure(kira_mirror_pool_t *pool,
                               size_t index,
                               uint64_t now_ms) {
    if (pool == NULL || index >= pool->count) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    kira_mirror_entry_t *e = &pool->entries[index];
    if (e->consecutive_failures < UINT32_MAX) {
        e->consecutive_failures++;
    }
    if (e->total_failures < UINT32_MAX) {
        e->total_failures++;
    }
    e->last_probe_ms = now_ms;

    uint32_t threshold = (pool->policy.fail_threshold > 0U) ? pool->policy.fail_threshold : 1U;
    if (e->consecutive_failures >= threshold) {
        uint32_t exp = e->consecutive_failures - threshold;
        if (exp > 30U) {
            exp = 30U;
        }
        uint64_t base = (pool->policy.base_cooldown_ms > 0ULL)
                            ? pool->policy.base_cooldown_ms
                            : KIRA_MIRROR_DEFAULT_BASE_COOLDOWN_MS;
        uint64_t cap  = (pool->policy.max_cooldown_ms >= base)
                            ? pool->policy.max_cooldown_ms
                            : base;
        uint64_t cooldown = base;
        for (uint32_t step = 0U; step < exp; ++step) {
            if (cooldown >= cap / 2ULL) {
                cooldown = cap;
                break;
            }
            cooldown *= 2ULL;
        }
        if (cooldown > cap) {
            cooldown = cap;
        }
        e->cooldown_until_ms = (UINT64_MAX - now_ms < cooldown)
                                   ? UINT64_MAX
                                   : (now_ms + cooldown);
    }
    return KIRA_MIRROR_OK;
}

int kira_mirror_failover(kira_mirror_pool_t *pool,
                         size_t failed_index,
                         uint64_t now_ms,
                         size_t *out_next_index) {
    if (pool == NULL || out_next_index == NULL || failed_index >= pool->count) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    int rc = kira_mirror_report_failure(pool, failed_index, now_ms);
    if (rc != KIRA_MIRROR_OK) {
        return rc;
    }
    return select_best_excluding(pool, now_ms, true, failed_index, out_next_index);
}

size_t kira_mirror_import_from_manifest(kira_mirror_pool_t *pool,
                                        const kira_channel_manifest_t *manifest) {
    if (pool == NULL || manifest == NULL) {
        return 0U;
    }
    size_t imported = 0U;
    for (size_t i = 0U; i < manifest->manifest_mirror_count; ++i) {
        const kira_mirror_entry_t *m = &manifest->manifest_mirrors[i];
        size_t idx = 0U;
        int rc = kira_mirror_add(pool, m->url, m->region, m->rtt_ms, m->tls_required, &idx);
        if (rc == KIRA_MIRROR_OK) {
            pool->entries[idx].enabled = m->enabled;
            imported++;
        }
    }
    return imported;
}

/* ---- SemVer & Channel Utilities ---- */

const char *kira_channel_to_str(kira_release_channel_t channel) {
    switch (channel) {
        case KIRA_CHANNEL_STABLE:  return "stable";
        case KIRA_CHANNEL_BETA:    return "beta";
        case KIRA_CHANNEL_NIGHTLY: return "nightly";
        default:                   return "unknown";
    }
}

int kira_channel_parse(const char *name, kira_release_channel_t *out_channel) {
    if (name == NULL || out_channel == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    if (kira_strcasecmp_ascii(name, "stable") == 0) {
        *out_channel = KIRA_CHANNEL_STABLE;
        return KIRA_MIRROR_OK;
    }
    if (kira_strcasecmp_ascii(name, "beta") == 0) {
        *out_channel = KIRA_CHANNEL_BETA;
        return KIRA_MIRROR_OK;
    }
    if (kira_strcasecmp_ascii(name, "nightly") == 0) {
        *out_channel = KIRA_CHANNEL_NIGHTLY;
        return KIRA_MIRROR_OK;
    }
    return KIRA_MIRROR_ERR_NOT_FOUND;
}

static bool parse_semver_num(const char **pp, uint32_t *out) {
    const char *p = *pp;
    if (*p < '0' || *p > '9') {
        return false;
    }
    /* Disallow leading zeros like 01 */
    if (*p == '0' && (p[1] >= '0' && p[1] <= '9')) {
        return false;
    }
    uint64_t val = 0U;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (val > (UINT32_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
        p++;
    }
    *out = (uint32_t)val;
    *pp = p;
    return true;
}

int kira_mirror_semver_parse(const char *str, kira_mirror_semver_t *out_ver) {
    if (str == NULL || out_ver == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    kira_mirror_semver_t v;
    memset(&v, 0, sizeof(v));

    const char *p = str;
    if (*p == 'v' || *p == 'V') {
        p++;
    }
    if (!parse_semver_num(&p, &v.major) || *p != '.') {
        return KIRA_MIRROR_ERR_INVALID_SEMVER;
    }
    p++;
    if (!parse_semver_num(&p, &v.minor) || *p != '.') {
        return KIRA_MIRROR_ERR_INVALID_SEMVER;
    }
    p++;
    if (!parse_semver_num(&p, &v.patch)) {
        return KIRA_MIRROR_ERR_INVALID_SEMVER;
    }

    if (*p == '-') {
        p++;
        size_t pre_len = 0U;
        bool seg_empty = true;
        while (*p != '\0' && *p != '+') {
            char c = *p;
            if (c == '.') {
                if (seg_empty) {
                    return KIRA_MIRROR_ERR_INVALID_SEMVER;
                }
                seg_empty = true;
            } else if ((c >= '0' && c <= '9') ||
                       (c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       c == '-') {
                seg_empty = false;
            } else {
                return KIRA_MIRROR_ERR_INVALID_SEMVER;
            }
            if (pre_len + 1U >= sizeof(v.prerelease)) {
                return KIRA_MIRROR_ERR_INVALID_SEMVER;
            }
            v.prerelease[pre_len++] = c;
            p++;
        }
        if (pre_len == 0U || seg_empty) {
            return KIRA_MIRROR_ERR_INVALID_SEMVER;
        }
        v.prerelease[pre_len] = '\0';
        v.has_prerelease = true;
    }

    /* Optional +build metadata is permitted and ignored in precedence per SemVer 2.0.0 */
    if (*p == '+') {
        p++;
        if (*p == '\0') {
            return KIRA_MIRROR_ERR_INVALID_SEMVER;
        }
        while (*p != '\0') {
            char c = *p;
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') || c == '-' || c == '.')) {
                return KIRA_MIRROR_ERR_INVALID_SEMVER;
            }
            p++;
        }
    }

    if (*p != '\0') {
        return KIRA_MIRROR_ERR_INVALID_SEMVER;
    }

    *out_ver = v;
    return KIRA_MIRROR_OK;
}

static bool ident_is_numeric(const char *s, size_t len, uint64_t *out_num) {
    if (len == 0U) {
        return false;
    }
    uint64_t val = 0U;
    for (size_t i = 0U; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(s[i] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
    }
    *out_num = val;
    return true;
}

static int compare_prerelease(const char *a, const char *b) {
    const char *pa = a;
    const char *pb = b;
    while (*pa != '\0' && *pb != '\0') {
        const char *da = strchr(pa, '.');
        const char *db = strchr(pb, '.');
        size_t la = (da != NULL) ? (size_t)(da - pa) : strlen(pa);
        size_t lb = (db != NULL) ? (size_t)(db - pb) : strlen(pb);

        uint64_t na = 0U, nb = 0U;
        bool is_na = ident_is_numeric(pa, la, &na);
        bool is_nb = ident_is_numeric(pb, lb, &nb);

        if (is_na && is_nb) {
            if (na != nb) {
                return (na < nb) ? -1 : 1;
            }
        } else if (is_na != is_nb) {
            /* Numeric identifiers always have lower precedence than non-numeric */
            return is_na ? -1 : 1;
        } else {
            size_t min_l = (la < lb) ? la : lb;
            int cmp = memcmp(pa, pb, min_l);
            if (cmp != 0) {
                return (cmp < 0) ? -1 : 1;
            }
            if (la != lb) {
                return (la < lb) ? -1 : 1;
            }
        }

        pa = (da != NULL) ? (da + 1) : (pa + la);
        pb = (db != NULL) ? (db + 1) : (pb + lb);
    }
    if (*pa == '\0' && *pb == '\0') {
        return 0;
    }
    return (*pa == '\0') ? -1 : 1;
}

int kira_mirror_semver_compare(const kira_mirror_semver_t *a, const kira_mirror_semver_t *b) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    if (a->major != b->major) return (a->major < b->major) ? -1 : 1;
    if (a->minor != b->minor) return (a->minor < b->minor) ? -1 : 1;
    if (a->patch != b->patch) return (a->patch < b->patch) ? -1 : 1;

    if (!a->has_prerelease && !b->has_prerelease) return 0;
    if (!a->has_prerelease && b->has_prerelease)  return 1;
    if (a->has_prerelease && !b->has_prerelease)  return -1;

    return compare_prerelease(a->prerelease, b->prerelease);
}

/* ---- Channel Manifest Parser ---- */

typedef enum {
    SEC_ROOT    = 0,
    SEC_CHANNEL = 1,
    SEC_MIRROR  = 2
} parser_section_t;

static int finalize_mirror_entry(kira_channel_manifest_t *m,
                                 const kira_mirror_entry_t *pending,
                                 bool has_url) {
    if (!has_url) {
        return KIRA_MIRROR_ERR_PARSE;
    }
    if (pending->tls_required && !url_is_https(pending->url)) {
        return KIRA_MIRROR_ERR_TLS_REQUIRED;
    }
    if (m->manifest_mirror_count >= KIRA_MIRROR_MAX_POOL) {
        return KIRA_MIRROR_ERR_FULL;
    }
    m->manifest_mirrors[m->manifest_mirror_count++] = *pending;
    return KIRA_MIRROR_OK;
}

int kira_manifest_parse(const char *text,
                        size_t text_len,
                        kira_channel_manifest_t *out_manifest) {
    if (text == NULL || out_manifest == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    if (text_len == 0U) {
        return KIRA_MIRROR_ERR_PARSE;
    }

    kira_channel_manifest_t manifest;
    memset(&manifest, 0, sizeof(manifest));
    for (int i = 0; i < KIRA_CHANNEL_COUNT; ++i) {
        manifest.channels[i].channel = (kira_release_channel_t)i;
        manifest.channels[i].rollout_percent = 100U;
    }

    parser_section_t section = SEC_ROOT;
    kira_release_channel_t cur_chan = KIRA_CHANNEL_STABLE;
    kira_mirror_entry_t cur_mirror;
    bool mirror_open = false;
    bool mirror_has_url = false;
    memset(&cur_mirror, 0, sizeof(cur_mirror));

    size_t pos = 0U;
    while (pos < text_len) {
        size_t line_start = pos;
        while (pos < text_len && text[pos] != '\n' && text[pos] != '\r') {
            pos++;
        }
        size_t line_len = pos - line_start;
        if (pos < text_len && text[pos] == '\r') {
            pos++;
            if (pos < text_len && text[pos] == '\n') {
                pos++;
            }
        } else if (pos < text_len && text[pos] == '\n') {
            pos++;
        }

        char line[512];
        if (line_len >= sizeof(line)) {
            return KIRA_MIRROR_ERR_PARSE;
        }
        memcpy(line, text + line_start, line_len);
        line[line_len] = '\0';
        trim_inplace(line);

        if (line[0] == '\0' || line[0] == '#' || line[0] == ';') {
            continue;
        }

        /* Section header */
        if (line[0] == '[') {
            size_t llen = strlen(line);
            if (llen < 3U || line[llen - 1U] != ']') {
                return KIRA_MIRROR_ERR_PARSE;
            }
            if (mirror_open) {
                int frc = finalize_mirror_entry(&manifest, &cur_mirror, mirror_has_url);
                if (frc != KIRA_MIRROR_OK) {
                    return frc;
                }
                mirror_open = false;
                mirror_has_url = false;
            }

            line[llen - 1U] = '\0';
            char *sec_name = line + 1;
            trim_inplace(sec_name);

            if (kira_strncasecmp_ascii(sec_name, "channel:", 8U) == 0) {
                char *cname = sec_name + 8;
                trim_inplace(cname);
                if (kira_channel_parse(cname, &cur_chan) != KIRA_MIRROR_OK) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
                if (manifest.channels[cur_chan].present) {
                    return KIRA_MIRROR_ERR_PARSE; /* Duplicate channel section */
                }
                manifest.channels[cur_chan].present = true;
                manifest.channels[cur_chan].channel = cur_chan;
                manifest.channels[cur_chan].rollout_percent = 100U;
                section = SEC_CHANNEL;
            } else if (kira_strcasecmp_ascii(sec_name, "mirror") == 0) {
                memset(&cur_mirror, 0, sizeof(cur_mirror));
                cur_mirror.rtt_ms = KIRA_MIRROR_RTT_UNKNOWN;
                cur_mirror.tls_required = true;
                cur_mirror.enabled = true;
                mirror_open = true;
                mirror_has_url = false;
                section = SEC_MIRROR;
            } else {
                return KIRA_MIRROR_ERR_PARSE;
            }
            continue;
        }

        /* Key = Value pair */
        char *eq = strchr(line, '=');
        if (eq == NULL) {
            return KIRA_MIRROR_ERR_PARSE;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_inplace(key);
        trim_inplace(val);
        if (key[0] == '\0' || val[0] == '\0') {
            return KIRA_MIRROR_ERR_PARSE;
        }

        if (section == SEC_ROOT) {
            if (kira_strcasecmp_ascii(key, "manifest_version") == 0) {
                if (!parse_u32_strict(val, &manifest.manifest_version) ||
                    manifest.manifest_version == 0U) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else if (kira_strcasecmp_ascii(key, "generated_at") == 0) {
                if (strlen(val) >= sizeof(manifest.generated_at)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(manifest.generated_at, val, sizeof(manifest.generated_at));
            } else if (kira_strcasecmp_ascii(key, "min_updater_version") == 0) {
                int vrc = kira_mirror_semver_parse(val, &manifest.min_updater_version);
                if (vrc != KIRA_MIRROR_OK) {
                    return vrc;
                }
                manifest.has_min_updater = true;
            } else {
                return KIRA_MIRROR_ERR_PARSE;
            }
        } else if (section == SEC_CHANNEL) {
            kira_channel_release_t *ch = &manifest.channels[cur_chan];
            if (kira_strcasecmp_ascii(key, "version") == 0) {
                int vrc = kira_mirror_semver_parse(val, &ch->version);
                if (vrc != KIRA_MIRROR_OK) {
                    return vrc;
                }
                if (strlen(val) >= sizeof(ch->version_str)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(ch->version_str, val, sizeof(ch->version_str));
            } else if (kira_strcasecmp_ascii(key, "build_id") == 0) {
                if (strlen(val) >= sizeof(ch->build_id)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(ch->build_id, val, sizeof(ch->build_id));
            } else if (kira_strcasecmp_ascii(key, "artifact_url") == 0 ||
                       kira_strcasecmp_ascii(key, "artifact_path") == 0) {
                if (strlen(val) >= sizeof(ch->artifact_path)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(ch->artifact_path, val, sizeof(ch->artifact_path));
            } else if (kira_strcasecmp_ascii(key, "delta_url") == 0 ||
                       kira_strcasecmp_ascii(key, "delta_path") == 0) {
                if (strlen(val) >= sizeof(ch->delta_path)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(ch->delta_path, val, sizeof(ch->delta_path));
            } else if (kira_strcasecmp_ascii(key, "sha256") == 0) {
                if (!validate_and_copy_sha256(val, ch->sha256)) {
                    return KIRA_MIRROR_ERR_INVALID_HASH;
                }
            } else if (kira_strcasecmp_ascii(key, "size_bytes") == 0) {
                if (!parse_u64_strict(val, &ch->size_bytes) || ch->size_bytes == 0ULL) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else if (kira_strcasecmp_ascii(key, "min_from_version") == 0) {
                int vrc = kira_mirror_semver_parse(val, &ch->min_from_version);
                if (vrc != KIRA_MIRROR_OK) {
                    return vrc;
                }
                ch->has_min_from_version = true;
            } else if (kira_strcasecmp_ascii(key, "rollout_percent") == 0) {
                uint32_t pct = 0U;
                if (!parse_u32_strict(val, &pct) || pct > 100U) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
                ch->rollout_percent = (uint8_t)pct;
            } else if (kira_strcasecmp_ascii(key, "mandatory") == 0) {
                if (!parse_bool_strict(val, &ch->mandatory)) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else if (kira_strcasecmp_ascii(key, "released_at") == 0) {
                if (strlen(val) >= sizeof(ch->released_at)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(ch->released_at, val, sizeof(ch->released_at));
            } else {
                return KIRA_MIRROR_ERR_PARSE;
            }
        } else { /* SEC_MIRROR */
            if (kira_strcasecmp_ascii(key, "url") == 0) {
                int urc = normalize_and_validate_url(val, cur_mirror.url, sizeof(cur_mirror.url));
                if (urc != KIRA_MIRROR_OK) {
                    return urc;
                }
                mirror_has_url = true;
            } else if (kira_strcasecmp_ascii(key, "region") == 0) {
                if (strlen(val) >= sizeof(cur_mirror.region)) {
                    return KIRA_MIRROR_ERR_BUFSIZE;
                }
                kira_strlcpy(cur_mirror.region, val, sizeof(cur_mirror.region));
            } else if (kira_strcasecmp_ascii(key, "rtt_ms") == 0) {
                if (!parse_u32_strict(val, &cur_mirror.rtt_ms)) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else if (kira_strcasecmp_ascii(key, "tls_required") == 0) {
                if (!parse_bool_strict(val, &cur_mirror.tls_required)) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else if (kira_strcasecmp_ascii(key, "enabled") == 0) {
                if (!parse_bool_strict(val, &cur_mirror.enabled)) {
                    return KIRA_MIRROR_ERR_PARSE;
                }
            } else {
                return KIRA_MIRROR_ERR_PARSE;
            }
        }
    }

    if (mirror_open) {
        int frc = finalize_mirror_entry(&manifest, &cur_mirror, mirror_has_url);
        if (frc != KIRA_MIRROR_OK) {
            return frc;
        }
    }

    if (manifest.manifest_version == 0U) {
        return KIRA_MIRROR_ERR_PARSE;
    }

    /* Validate every declared channel has required release metadata */
    size_t present_channels = 0U;
    for (int i = 0; i < KIRA_CHANNEL_COUNT; ++i) {
        const kira_channel_release_t *ch = &manifest.channels[i];
        if (!ch->present) {
            continue;
        }
        present_channels++;
        if (ch->version_str[0] == '\0' ||
            ch->artifact_path[0] == '\0' ||
            ch->sha256[0] == '\0' ||
            ch->size_bytes == 0ULL) {
            return KIRA_MIRROR_ERR_PARSE;
        }
    }
    if (present_channels == 0U) {
        return KIRA_MIRROR_ERR_PARSE;
    }

    *out_manifest = manifest;
    return KIRA_MIRROR_OK;
}

/* ---- Release Channel Manager & Update Planner ---- */

int kira_channel_manager_init(kira_channel_manager_t *mgr,
                              kira_release_channel_t channel,
                              const char *installed_version,
                              uint8_t rollout_bucket) {
    if (mgr == NULL || installed_version == NULL ||
        (int)channel < 0 || channel >= KIRA_CHANNEL_COUNT) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    kira_mirror_semver_t ver;
    int rc = kira_mirror_semver_parse(installed_version, &ver);
    if (rc != KIRA_MIRROR_OK) {
        return rc;
    }
    memset(mgr, 0, sizeof(*mgr));
    mgr->active_channel    = channel;
    mgr->installed_version = ver;
    mgr->allow_downgrade   = false;
    mgr->rollout_bucket    = (uint8_t)(rollout_bucket % 100U);
    mgr->manifest_loaded   = false;
    return KIRA_MIRROR_OK;
}

int kira_channel_manager_set_channel(kira_channel_manager_t *mgr,
                                     kira_release_channel_t channel) {
    if (mgr == NULL || (int)channel < 0 || channel >= KIRA_CHANNEL_COUNT) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    mgr->active_channel = channel;
    return KIRA_MIRROR_OK;
}

int kira_channel_manager_set_allow_downgrade(kira_channel_manager_t *mgr,
                                             bool allow_downgrade) {
    if (mgr == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    mgr->allow_downgrade = allow_downgrade;
    return KIRA_MIRROR_OK;
}

int kira_channel_manager_load_manifest(kira_channel_manager_t *mgr,
                                       const char *manifest_text,
                                       size_t manifest_len) {
    if (mgr == NULL || manifest_text == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    kira_channel_manifest_t parsed;
    int rc = kira_manifest_parse(manifest_text, manifest_len, &parsed);
    if (rc != KIRA_MIRROR_OK) {
        return rc;
    }
    mgr->manifest = parsed;
    mgr->manifest_loaded = true;
    return KIRA_MIRROR_OK;
}

int kira_mirror_build_url(const char *mirror_url,
                          const char *artifact_path,
                          char *out_buf,
                          size_t out_cap) {
    if (mirror_url == NULL || artifact_path == NULL || out_buf == NULL || out_cap == 0U) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    if (artifact_path[0] == '\0') {
        out_buf[0] = '\0';
        return KIRA_MIRROR_OK;
    }
    /* If artifact_path is already a full URL, copy directly after validation */
    if (url_is_https(artifact_path) || url_is_http(artifact_path)) {
        if (strlen(artifact_path) >= out_cap) {
            return KIRA_MIRROR_ERR_BUFSIZE;
        }
        kira_strlcpy(out_buf, artifact_path, out_cap);
        return KIRA_MIRROR_OK;
    }

    size_t mlen = strlen(mirror_url);
    while (mlen > 0U && mirror_url[mlen - 1U] == '/') {
        mlen--;
    }
    const char *p = artifact_path;
    while (*p == '/') {
        p++;
    }
    size_t plen = strlen(p);
    /* mirror_url + '/' + p + '\0' */
    if (mlen + 1U + plen + 1U > out_cap) {
        return KIRA_MIRROR_ERR_BUFSIZE;
    }
    memcpy(out_buf, mirror_url, mlen);
    out_buf[mlen] = '/';
    memcpy(out_buf + mlen + 1U, p, plen);
    out_buf[mlen + 1U + plen] = '\0';
    return KIRA_MIRROR_OK;
}

int kira_channel_plan_update(const kira_channel_manager_t *mgr,
                             const kira_mirror_pool_t *pool,
                             uint64_t now_ms,
                             kira_update_plan_t *out_plan) {
    if (mgr == NULL || pool == NULL || out_plan == NULL) {
        return KIRA_MIRROR_ERR_ARGS;
    }
    memset(out_plan, 0, sizeof(*out_plan));
    out_plan->channel = mgr->active_channel;

    if (!mgr->manifest_loaded) {
        out_plan->status = KIRA_UPDATE_CHANNEL_MISSING;
        return KIRA_MIRROR_ERR_NOT_FOUND;
    }

    const kira_channel_release_t *rel = &mgr->manifest.channels[mgr->active_channel];
    if (!rel->present) {
        out_plan->status = KIRA_UPDATE_CHANNEL_MISSING;
        return KIRA_MIRROR_OK;
    }

    kira_strlcpy(out_plan->target_version, rel->version_str, sizeof(out_plan->target_version));
    kira_strlcpy(out_plan->sha256, rel->sha256, sizeof(out_plan->sha256));
    out_plan->size_bytes = rel->size_bytes;
    out_plan->mandatory  = rel->mandatory;

    int cmp = kira_mirror_semver_compare(&rel->version, &mgr->installed_version);
    if (cmp == 0) {
        out_plan->status = KIRA_UPDATE_UP_TO_DATE;
        return KIRA_MIRROR_OK;
    }
    if (cmp < 0) {
        if (!mgr->allow_downgrade) {
            out_plan->status = KIRA_UPDATE_UP_TO_DATE;
            return KIRA_MIRROR_OK;
        }
    } else {
        /* Upgrade path: check min_from_version and staged rollout gate */
        if (rel->has_min_from_version &&
            kira_mirror_semver_compare(&mgr->installed_version, &rel->min_from_version) < 0) {
            out_plan->status = KIRA_UPDATE_BLOCKED_MIN_VERSION;
            return KIRA_MIRROR_OK;
        }
        if (!rel->mandatory && mgr->rollout_bucket >= rel->rollout_percent) {
            out_plan->status = KIRA_UPDATE_DEFERRED_ROLLOUT;
            return KIRA_MIRROR_OK;
        }
    }

    size_t best_idx = 0U;
    int mrc = kira_mirror_select(pool, now_ms, &best_idx);
    if (mrc != KIRA_MIRROR_OK) {
        return mrc;
    }
    out_plan->mirror_index = best_idx;

    int urc = kira_mirror_build_url(pool->entries[best_idx].url,
                                    rel->artifact_path,
                                    out_plan->download_url,
                                    sizeof(out_plan->download_url));
    if (urc != KIRA_MIRROR_OK) {
        return urc;
    }
    if (rel->delta_path[0] != '\0') {
        int drc = kira_mirror_build_url(pool->entries[best_idx].url,
                                        rel->delta_path,
                                        out_plan->delta_url,
                                        sizeof(out_plan->delta_url));
        if (drc != KIRA_MIRROR_OK) {
            return drc;
        }
    }

    out_plan->status = (cmp < 0) ? KIRA_UPDATE_DOWNGRADE_AVAILABLE : KIRA_UPDATE_AVAILABLE;
    return KIRA_MIRROR_OK;
}
