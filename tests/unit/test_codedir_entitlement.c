#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
/*
 * KiraOS CodeDirectory, Canonical DER Entitlements, Page Hash & JIT W^X
 * Unit and Adversarial Test Suite.
 *
 * Pure ISO C11, 0 B static .bss, zero heap allocations.
 */

#include "kira_sip_gate.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_sip_gate.c"
#endif

#include <stdio.h>
#include <string.h>

#define KIRA_TEST_ASSERT(cond)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static void make_cdhash(uint8_t out[KIRA_SIP_DIGEST_LEN], uint8_t seed) {
    for (size_t i = 0u; i < KIRA_SIP_DIGEST_LEN; ++i) {
        out[i] = (uint8_t)((seed * 29u + (uint8_t)i * 11u + 3u) & 0xFFu);
    }
}

/* Helper to append a canonical DER {UTF8String, BOOLEAN} pair SEQUENCE. */
static size_t append_der_pair(uint8_t *dst,
                              const char *key,
                              uint8_t der_bool_byte) {
    size_t klen = strlen(key);
    size_t pair_content_len = (2u + klen) + 3u;
    size_t p = 0u;

    dst[p++] = 0x30u;
    dst[p++] = (uint8_t)pair_content_len;
    dst[p++] = 0x0Cu;
    dst[p++] = (uint8_t)klen;
    memcpy(dst + p, key, klen);
    p += klen;
    dst[p++] = 0x01u;
    dst[p++] = 0x01u;
    dst[p++] = der_bool_byte;
    return p;
}

static int test_codedir_init_and_flags(void) {
    kira_codedir_ctx_t ctx;
    uint8_t cdhash[KIRA_SIP_DIGEST_LEN];
    uint8_t zero_hash[KIRA_SIP_DIGEST_LEN];
    make_cdhash(cdhash, 7u);
    memset(zero_hash, 0, sizeof(zero_hash));

    /* Reject NULL, all-zero cdhash, and unknown CS flags. */
    KIRA_TEST_ASSERT(kira_codedir_init(NULL, cdhash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, NULL, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, zero_hash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD | KIRA_CS_KILL | 0x80000000u) == KIRA_SIP_ERR_INVAL);

    /* Enforce KIRA_CS_HARD | KIRA_CS_KILL. */
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, 0u) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_KILL) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD | KIRA_CS_RESTRICT) == KIRA_SIP_ERR_DENIED);

    /* Valid initialization. */
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash,
                                       KIRA_CS_HARD | KIRA_CS_KILL | KIRA_CS_RESTRICT) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(ctx.page_size == KIRA_CODEDIR_PAGE_SIZE);
    KIRA_TEST_ASSERT(ctx.entitlement_count == 0u);
    KIRA_TEST_ASSERT(!ctx.der_parsed);
    KIRA_TEST_ASSERT(kira_sip_ct_digest_eq(ctx.cdhash, cdhash));
    return 0;
}

static int test_der_entitlements_canonical_and_adversarial(void) {
    kira_codedir_ctx_t ctx;
    uint8_t cdhash[KIRA_SIP_DIGEST_LEN];
    make_cdhash(cdhash, 13u);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_OK);

    /* 1. Valid canonical DER with 2 entries. */
    uint8_t der[256];
    uint8_t body[256];
    size_t blen = 0u;
    blen += append_der_pair(body + blen, "com.apple.security.cs.allow-jit", 0xFFu);
    blen += append_der_pair(body + blen, "com.apple.security.get-task-allow", 0x00u);

    der[0] = 0x30u;
    der[1] = (uint8_t)blen;
    memcpy(der + 2u, body, blen);
    size_t der_len = 2u + blen;

    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, der, der_len) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(ctx.der_parsed);
    KIRA_TEST_ASSERT(ctx.entitlement_count == 2u);
    KIRA_TEST_ASSERT(ctx.entitlements[0].key_hash ==
                     kira_codedir_hash_key((const uint8_t *)"com.apple.security.cs.allow-jit", 31u));
    KIRA_TEST_ASSERT(ctx.entitlements[0].bool_val == 1u);
    KIRA_TEST_ASSERT(ctx.entitlements[1].key_hash ==
                     kira_codedir_hash_key((const uint8_t *)"com.apple.security.get-task-allow", 33u));
    KIRA_TEST_ASSERT(ctx.entitlements[1].bool_val == 0u);

    /* 2. Reject BER indefinite length 0x80 (outer, pair, UTF8String, BOOLEAN). */
    const uint8_t ber_indef_outer[] = { 0x30u, 0x80u, 0x00u, 0x00u };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, ber_indef_outer, sizeof(ber_indef_outer)) == KIRA_SIP_ERR_INVAL);

    const uint8_t ber_indef_pair[] = { 0x30u, 0x04u, 0x30u, 0x80u, 0x00u, 0x00u };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, ber_indef_pair, sizeof(ber_indef_pair)) == KIRA_SIP_ERR_INVAL);

    const uint8_t ber_indef_str[] = { 0x30u, 0x06u, 0x30u, 0x04u, 0x0Cu, 0x80u, 0x00u, 0x00u };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, ber_indef_str, sizeof(ber_indef_str)) == KIRA_SIP_ERR_INVAL);

    /* 3. Reject non-minimal DER lengths (long form for < 128, and leading zero byte). */
    const uint8_t nonmin_short[] = {
        0x30u, 0x81u, 0x08u,
        0x30u, 0x06u, 0x0Cu, 0x01u, 'a', 0x01u, 0x01u, 0xFFu
    };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, nonmin_short, sizeof(nonmin_short)) == KIRA_SIP_ERR_INVAL);

    const uint8_t nonmin_leading_zero[] = {
        0x30u, 0x82u, 0x00u, 0x08u,
        0x30u, 0x06u, 0x0Cu, 0x01u, 'a', 0x01u, 0x01u, 0xFFu
    };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, nonmin_leading_zero, sizeof(nonmin_leading_zero)) == KIRA_SIP_ERR_INVAL);

    /* 4. Reject trailing bytes after outer SEQUENCE and inside pair SEQUENCE. */
    der[der_len] = 0x00u;
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, der, der_len + 1u) == KIRA_SIP_ERR_INVAL);

    const uint8_t trailing_in_pair[] = {
        0x30u, 0x09u,
        0x30u, 0x07u, 0x0Cu, 0x01u, 'a', 0x01u, 0x01u, 0xFFu, 0x00u
    };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, trailing_in_pair, sizeof(trailing_in_pair)) == KIRA_SIP_ERR_INVAL);

    /* 5. Reject non-canonical BOOLEAN values (anything other than 0x00 or 0xFF). */
    const uint8_t bad_bool_01[] = {
        0x30u, 0x08u,
        0x30u, 0x06u, 0x0Cu, 0x01u, 'k', 0x01u, 0x01u, 0x01u
    };
    const uint8_t bad_bool_fe[] = {
        0x30u, 0x08u,
        0x30u, 0x06u, 0x0Cu, 0x01u, 'k', 0x01u, 0x01u, 0xFEu
    };
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, bad_bool_01, sizeof(bad_bool_01)) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, bad_bool_fe, sizeof(bad_bool_fe)) == KIRA_SIP_ERR_INVAL);

    /* 6. Reject duplicate keys. */
    uint8_t dup_body[128];
    size_t dlen = 0u;
    dlen += append_der_pair(dup_body + dlen, "com.apple.security.app-sandbox", 0xFFu);
    dlen += append_der_pair(dup_body + dlen, "com.apple.security.app-sandbox", 0x00u);
    uint8_t dup_der[132];
    dup_der[0] = 0x30u;
    dup_der[1] = (uint8_t)dlen;
    memcpy(dup_der + 2u, dup_body, dlen);
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, dup_der, 2u + dlen) == KIRA_SIP_ERR_EXISTS);

    /* Verify transactional atomicity: prior valid 2-entry state remains intact. */
    KIRA_TEST_ASSERT(ctx.entitlement_count == 2u);

    /* 7. Valid canonical long-form outer SEQUENCE (>= 128 bytes). */
    uint8_t long_body[256];
    size_t llen = 0u;
    llen += append_der_pair(long_body + llen, "com.kira.entitlement.capability.alpha.one", 0xFFu);
    llen += append_der_pair(long_body + llen, "com.kira.entitlement.capability.beta.two", 0x00u);
    llen += append_der_pair(long_body + llen, "com.kira.entitlement.capability.gamma.three", 0xFFu);
    KIRA_TEST_ASSERT(llen >= 128u && llen < 256u);

    uint8_t long_der[260];
    long_der[0] = 0x30u;
    long_der[1] = 0x81u;
    long_der[2] = (uint8_t)llen;
    memcpy(long_der + 3u, long_body, llen);
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, long_der, 3u + llen) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(ctx.entitlement_count == 3u);

    return 0;
}

static int test_xml_der_parity(void) {
    kira_codedir_ctx_t ctx;
    uint8_t cdhash[KIRA_SIP_DIGEST_LEN];
    make_cdhash(cdhash, 21u);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_OK);

    /* Unparsed DER fails closed. */
    uint32_t k0 = kira_codedir_hash_key((const uint8_t *)"ent.jit", 7u);
    uint8_t v0 = 1u;
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, &k0, &v0, 1u) == KIRA_SIP_ERR_DENIED);

    uint8_t body[128];
    size_t blen = 0u;
    blen += append_der_pair(body + blen, "ent.jit", 0xFFu);
    blen += append_der_pair(body + blen, "ent.sandbox", 0xFFu);
    blen += append_der_pair(body + blen, "ent.debug", 0x00u);

    uint8_t der[132];
    der[0] = 0x30u;
    der[1] = (uint8_t)blen;
    memcpy(der + 2u, body, blen);
    KIRA_TEST_ASSERT(kira_codedir_parse_der_entitlements(&ctx, der, 2u + blen) == KIRA_SIP_OK);

    uint32_t h_jit = kira_codedir_hash_key((const uint8_t *)"ent.jit", 7u);
    uint32_t h_sbx = kira_codedir_hash_key((const uint8_t *)"ent.sandbox", 11u);
    uint32_t h_dbg = kira_codedir_hash_key((const uint8_t *)"ent.debug", 9u);
    uint32_t h_ext = kira_codedir_hash_key((const uint8_t *)"ent.extra", 9u);

    /* Exact match (reordered). */
    const uint32_t xml_ok_keys[3] = { h_dbg, h_jit, h_sbx };
    const uint8_t  xml_ok_vals[3] = { 0u, 1u, 1u };
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_ok_keys, xml_ok_vals, 3u) == KIRA_SIP_OK);

    /* Flipped boolean value -> DENIED. */
    const uint8_t xml_flip_vals[3] = { 1u, 1u, 1u };
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_ok_keys, xml_flip_vals, 3u) == KIRA_SIP_ERR_DENIED);

    /* Missing key -> DENIED. */
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_ok_keys, xml_ok_vals, 2u) == KIRA_SIP_ERR_DENIED);

    /* Extra key -> DENIED. */
    const uint32_t xml_extra_keys[4] = { h_dbg, h_jit, h_sbx, h_ext };
    const uint8_t  xml_extra_vals[4] = { 0u, 1u, 1u, 0u };
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_extra_keys, xml_extra_vals, 4u) == KIRA_SIP_ERR_DENIED);

    /* Substituted key -> DENIED. */
    const uint32_t xml_sub_keys[3] = { h_dbg, h_jit, h_ext };
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_sub_keys, xml_ok_vals, 3u) == KIRA_SIP_ERR_DENIED);

    /* Duplicate XML keys -> DENIED. */
    const uint32_t xml_dup_keys[3] = { h_jit, h_jit, h_sbx };
    const uint8_t  xml_dup_vals[3] = { 1u, 1u, 1u };
    KIRA_TEST_ASSERT(kira_codedir_verify_xml_der_parity(&ctx, xml_dup_keys, xml_dup_vals, 3u) == KIRA_SIP_ERR_DENIED);

    return 0;
}

static int test_page_fd_verification_and_tamper_kill(void) {
    kira_codedir_ctx_t ctx;
    uint8_t cdhash[KIRA_SIP_DIGEST_LEN];
    make_cdhash(cdhash, 33u);
    KIRA_TEST_ASSERT(kira_codedir_init(&ctx, cdhash, KIRA_CS_HARD | KIRA_CS_KILL) == KIRA_SIP_OK);

    /* 1. NIST FIPS 180-4 SHA-256("abc") vector check. */
    const uint8_t abc[3] = { 'a', 'b', 'c' };
    const uint8_t abc_sha256[KIRA_SIP_DIGEST_LEN] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    uint32_t action = 0xDEADBEEFu;
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, 3, true, abc, sizeof(abc),
                                                 abc_sha256, &action) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(action == 0u);

    /* 2. Full 4096-byte page SHA-256 verification. */
    uint8_t page[KIRA_CODEDIR_PAGE_SIZE];
    memset(page, 0, sizeof(page));
    const uint8_t zero_page_sha256[KIRA_SIP_DIGEST_LEN] = {
        0xad, 0x7f, 0xac, 0xb2, 0x58, 0x6f, 0xc6, 0xe9,
        0x66, 0xc0, 0x04, 0xd7, 0xd1, 0xd1, 0x6b, 0x02,
        0x4f, 0x58, 0x05, 0xff, 0x7c, 0xb4, 0x7c, 0x7a,
        0x85, 0xda, 0xbd, 0x8b, 0x48, 0x89, 0x2c, 0xa7
    };
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, 4, true, page, sizeof(page),
                                                 zero_page_sha256, &action) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(action == 0u);

    /* 3. 1-bit page tamper -> KIRA_SIP_ERR_DENIED + KIRA_CS_KILL. */
    page[2048] ^= 0x01u;
    action = 0u;
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, 4, true, page, sizeof(page),
                                                 zero_page_sha256, &action) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(action == KIRA_CS_KILL);
    page[2048] ^= 0x01u;

    /* 4. fd < 0 rejected with KIRA_CS_KILL. */
    action = 0u;
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, -1, true, page, sizeof(page),
                                                 zero_page_sha256, &action) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(action == KIRA_CS_KILL);

    /* 5. !verity_measured rejected with KIRA_CS_KILL. */
    action = 0u;
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, 4, false, page, sizeof(page),
                                                 zero_page_sha256, &action) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(action == KIRA_CS_KILL);

    /* 6. Invalid page length (0 or > 4096) rejected with KIRA_CS_KILL. */
    action = 0u;
    KIRA_TEST_ASSERT(kira_codedir_verify_page_fd(&ctx, 4, true, page, 0u,
                                                 zero_page_sha256, &action) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(action == KIRA_CS_KILL);

    return 0;
}

static int test_jit_wx_gate(void) {
    const uint32_t rwx = KIRA_PROT_READ | KIRA_PROT_WRITE | KIRA_PROT_EXEC;
    const uint32_t wx  = KIRA_PROT_WRITE | KIRA_PROT_EXEC;
    const uint32_t rx  = KIRA_PROT_READ | KIRA_PROT_EXEC;
    const uint32_t rw  = KIRA_PROT_READ | KIRA_PROT_WRITE;

    /* 1. Deny RWX and WX globally (even for first-party with all flags enabled). */
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT | KIRA_AMFI_ENT_PLATFORM_BINARY,
                                              rwx, true, true, false) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT,
                                              wx, true, true, true) == KIRA_SIP_ERR_DENIED);

    /* 2. Deny ALLOW_UNSIGNED_MEM for third-party bundles even without RWX. */
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT | KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM,
                                              rx, true, true, true) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM,
                                              rw, true, true, true) == KIRA_SIP_ERR_DENIED);

    /* 3. Allow first-party dual-memfd JIT RX (never W && X). */
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT | KIRA_AMFI_ENT_ALLOW_UNSIGNED_MEM,
                                              rx, true, true, false) == KIRA_SIP_OK);

    /* 4. Third-party JIT RX allowed ONLY with ALLOW_JIT + dual_memfd_alias + callback_allowlist_frozen. */
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT,
                                              rx, true, true, true) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT,
                                              rw, true, true, true) == KIRA_SIP_OK);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_NONE,
                                              rx, true, true, true) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT,
                                              rx, false, true, true) == KIRA_SIP_ERR_DENIED);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT,
                                              rx, true, false, true) == KIRA_SIP_ERR_DENIED);

    /* 5. Reject invalid entitlement or protection masks. */
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(1ULL << 60, rx, true, true, false) == KIRA_SIP_ERR_INVAL);
    KIRA_TEST_ASSERT(kira_codedir_jit_wx_gate(KIRA_AMFI_ENT_ALLOW_JIT, 0x80u, true, true, false) == KIRA_SIP_ERR_INVAL);

    return 0;
}

static int test_legacy_selftests_preserved(void) {
    KIRA_TEST_ASSERT(kira_sip_gate_selftest() == 0);
    KIRA_TEST_ASSERT(kira_seclave_sip_w48_selftest() == 0);
    return 0;
}

int main(void) {
    if (test_codedir_init_and_flags() != 0) { return 1; }
    if (test_der_entitlements_canonical_and_adversarial() != 0) { return 1; }
    if (test_xml_der_parity() != 0) { return 1; }
    if (test_page_fd_verification_and_tamper_kill() != 0) { return 1; }
    if (test_jit_wx_gate() != 0) { return 1; }
    if (test_legacy_selftests_preserved() != 0) { return 1; }

    printf("[test_codedir_entitlement] ALL PASS (6 suites)\n");
    return 0;
}
