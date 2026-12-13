#define _GNU_SOURCE

#include "kira_verifier.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            g_passed++;                                                       \
        } else {                                                              \
            g_failed++;                                                       \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                     \
    } while (0)

static void test_parse_and_name_all_faults(void) {
    CHECK(kira_verifier_parse_fault("enomem") == KIRA_FAULT_ENOMEM,
          "parse enomem");
    CHECK(kira_verifier_parse_fault("enospc") == KIRA_FAULT_ENOSPC,
          "parse enospc");
    CHECK(kira_verifier_parse_fault("eintr") == KIRA_FAULT_EINTR,
          "parse eintr");
    CHECK(kira_verifier_parse_fault("short-read") == KIRA_FAULT_SHORT_READ,
          "parse short-read");

    CHECK(strcmp(kira_verifier_fault_name(KIRA_FAULT_NONE), "none") == 0,
          "name none");
    CHECK(strcmp(kira_verifier_fault_name(KIRA_FAULT_ENOMEM), "enomem") == 0,
          "name enomem");
    CHECK(strcmp(kira_verifier_fault_name(KIRA_FAULT_ENOSPC), "enospc") == 0,
          "name enospc");
    CHECK(strcmp(kira_verifier_fault_name(KIRA_FAULT_EINTR), "eintr") == 0,
          "name eintr");
    CHECK(strcmp(kira_verifier_fault_name(KIRA_FAULT_SHORT_READ), "short-read") == 0,
          "name short-read");

    /* Invalid fault names and out-of-range enum values */
    CHECK(kira_verifier_parse_fault(NULL) == KIRA_FAULT_NONE,
          "parse NULL -> NONE");
    CHECK(kira_verifier_parse_fault("") == KIRA_FAULT_NONE,
          "parse empty -> NONE");
    CHECK(kira_verifier_parse_fault("ENOMEM") == KIRA_FAULT_NONE,
          "parse uppercase -> NONE");
    CHECK(kira_verifier_parse_fault("short_read") == KIRA_FAULT_NONE,
          "parse underscore -> NONE");
    CHECK(kira_verifier_parse_fault("efault") == KIRA_FAULT_NONE,
          "parse unknown -> NONE");
    CHECK(strcmp(kira_verifier_fault_name((kira_fault_kind_t)99), "none") == 0,
          "name invalid positive enum -> none");
    CHECK(strcmp(kira_verifier_fault_name((kira_fault_kind_t)-1), "none") == 0,
          "name invalid negative enum -> none");
}

static void test_deterministic_seeding(void) {
    uint32_t h1 = kira_verifier_hash_callsite(0x123456789abcdef0ULL, "alloc_buf");
    uint32_t h2 = kira_verifier_hash_callsite(0x123456789abcdef0ULL, "alloc_buf");
    uint32_t h_diff_seed = kira_verifier_hash_callsite(0x123456789abcdef1ULL, "alloc_buf");
    uint32_t h_diff_tag = kira_verifier_hash_callsite(0x123456789abcdef0ULL, "write_blk");
    uint32_t h_null_tag = kira_verifier_hash_callsite(42ULL, NULL);
    uint32_t h_empty_tag = kira_verifier_hash_callsite(42ULL, "");

    CHECK(h1 == h2, "same seed and tag produce identical hash");
    CHECK(h1 != 0u, "callsite hash is non-zero");
    CHECK(h1 != h_diff_seed, "different seed changes callsite hash");
    CHECK(h1 != h_diff_tag, "different tag changes callsite hash");
    CHECK(h_null_tag == h_empty_tag, "NULL tag and empty tag hash deterministically");
    CHECK(h_null_tag != 0u, "NULL tag hash is non-zero");
}

static void test_should_inject_and_filtering(void) {
    const uint64_t seed = 9001ULL;
    const uint32_t site_a = kira_verifier_hash_callsite(seed, "fs_read");
    const uint32_t site_b = kira_verifier_hash_callsite(seed, "fs_write");

    /* Exact callsite + nth_call across all 4 fault kinds */
    const kira_fault_kind_t kinds[4] = {
        KIRA_FAULT_ENOMEM,
        KIRA_FAULT_ENOSPC,
        KIRA_FAULT_EINTR,
        KIRA_FAULT_SHORT_READ
    };
    for (size_t i = 0; i < 4; i++) {
        kira_verifier_cfg_t cfg = {
            .seed = seed,
            .callsite_hash = site_a,
            .nth_call = (uint32_t)(i + 1u),
            .kind = kinds[i]
        };
        CHECK(kira_verifier_should_inject(&cfg, site_a, (uint32_t)(i + 1u)) == 1,
              "inject on matching callsite and nth_call");
        CHECK(kira_verifier_should_inject(&cfg, site_a, (uint32_t)(i + 2u)) == 0,
              "do not inject on non-matching call_index");
        CHECK(kira_verifier_should_inject(&cfg, site_b, (uint32_t)(i + 1u)) == 0,
              "do not inject on non-matching callsite");
    }

    /* Wildcard callsite_hash == 0 matches any callsite */
    kira_verifier_cfg_t wildcard = {
        .seed = seed,
        .callsite_hash = 0u,
        .nth_call = 3u,
        .kind = KIRA_FAULT_EINTR
    };
    CHECK(kira_verifier_should_inject(&wildcard, site_a, 3u) == 1,
          "wildcard matches site_a at nth_call");
    CHECK(kira_verifier_should_inject(&wildcard, site_b, 3u) == 1,
          "wildcard matches site_b at nth_call");
    CHECK(kira_verifier_should_inject(&wildcard, 0u, 3u) == 1,
          "wildcard matches hash 0 at nth_call");
    CHECK(kira_verifier_should_inject(&wildcard, site_a, 2u) == 0,
          "wildcard does not match wrong call_index");

    /* Invalid / disabled configurations */
    CHECK(kira_verifier_should_inject(NULL, site_a, 1u) == 0,
          "NULL cfg rejected");

    kira_verifier_cfg_t disabled = {
        .seed = seed,
        .callsite_hash = 0u,
        .nth_call = 1u,
        .kind = KIRA_FAULT_NONE
    };
    CHECK(kira_verifier_should_inject(&disabled, site_a, 1u) == 0,
          "KIRA_FAULT_NONE never injects");

    kira_verifier_cfg_t zero_nth = {
        .seed = seed,
        .callsite_hash = 0u,
        .nth_call = 0u,
        .kind = KIRA_FAULT_ENOMEM
    };
    CHECK(kira_verifier_should_inject(&zero_nth, site_a, 0u) == 0,
          "nth_call == 0 never injects even when call_index == 0");

    kira_verifier_cfg_t invalid_kind = {
        .seed = seed,
        .callsite_hash = 0u,
        .nth_call = 1u,
        .kind = (kira_fault_kind_t)42
    };
    CHECK(kira_verifier_should_inject(&invalid_kind, site_a, 1u) == 0,
          "out-of-range fault kind never injects");
}

static void test_format_json(void) {
    kira_verifier_cfg_t cfg = {
        .seed = 123456789ULL,
        .callsite_hash = 0xdeadbeefU,
        .nth_call = 7u,
        .kind = KIRA_FAULT_SHORT_READ
    };
    char buf[256];

    int n = kira_verifier_format_json(&cfg, 1, buf, sizeof(buf));
    const char *expected_true =
        "{\"seed\":123456789,\"callsite_hash\":3735928559,\"nth_call\":7,"
        "\"fault\":\"short-read\",\"injected\":true}";
    CHECK(n == (int)strlen(expected_true), "JSON true byte count matches");
    CHECK(strcmp(buf, expected_true) == 0, "JSON true payload exact match");

    cfg.kind = KIRA_FAULT_ENOSPC;
    n = kira_verifier_format_json(&cfg, 0, buf, sizeof(buf));
    const char *expected_false =
        "{\"seed\":123456789,\"callsite_hash\":3735928559,\"nth_call\":7,"
        "\"fault\":\"enospc\",\"injected\":false}";
    CHECK(n == (int)strlen(expected_false), "JSON false byte count matches");
    CHECK(strcmp(buf, expected_false) == 0, "JSON false payload exact match");

    /* Invalid JSON formatting inputs */
    CHECK(kira_verifier_format_json(NULL, 1, buf, sizeof(buf)) == -1,
          "format_json rejects NULL cfg");
    CHECK(kira_verifier_format_json(&cfg, 1, NULL, sizeof(buf)) == -1,
          "format_json rejects NULL out");
    CHECK(kira_verifier_format_json(&cfg, 1, buf, 0u) == -1,
          "format_json rejects zero capacity");

    char tiny[16];
    tiny[0] = 'X';
    CHECK(kira_verifier_format_json(&cfg, 1, tiny, sizeof(tiny)) == -1,
          "format_json rejects too-small buffer");
    CHECK(tiny[0] == '\0', "format_json clears buffer on truncation");
}

int main(void) {
    test_parse_and_name_all_faults();
    test_deterministic_seeding();
    test_should_inject_and_filtering();
    test_format_json();

    printf("test_verifier: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
