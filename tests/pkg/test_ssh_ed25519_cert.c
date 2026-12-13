#include "kira_ssh_ed25519_cert.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void fill_pattern(uint8_t *buf, size_t len, uint8_t seed) {
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)((seed + i * 17U) & 0xFFU);
    }
}

static void build_sample_user_cert(kira_sshcert_t *c) {
    kira_sshcert_init(c);

    fill_pattern(c->nonce, 32U, 0x11U);
    c->nonce_len = 32U;

    fill_pattern(c->pubkey, KIRA_SSHCERT_ED25519_PK_LEN, 0x22U);
    c->serial = 0x0102030405060708ULL;
    c->cert_type = KIRA_SSHCERT_TYPE_USER;
    strcpy(c->key_id, "kira-admin-2026-12-07");

    strcpy(c->principals[0], "alice");
    strcpy(c->principals[1], "deploy");
    strcpy(c->principals[2], "kira-ops");
    c->principal_count = 3U;

    c->valid_after = 1796600000ULL;
    c->valid_before = 1796686400ULL;

    /* Lexically ordered critical options: force-command < source-address */
    strcpy(c->critical_options[0].name, "force-command");
    assert(kira_sshcert_encode_option_string(
        "/usr/bin/kira-deploy --safe",
        c->critical_options[0].data,
        sizeof(c->critical_options[0].data),
        &c->critical_options[0].data_len) == KIRA_SSHCERT_OK);

    strcpy(c->critical_options[1].name, "source-address");
    assert(kira_sshcert_encode_option_string(
        "10.0.0.0/8,192.168.1.0/24",
        c->critical_options[1].data,
        sizeof(c->critical_options[1].data),
        &c->critical_options[1].data_len) == KIRA_SSHCERT_OK);
    c->critical_option_count = 2U;

    /* Lexically ordered extensions (including one unknown vendor extension) */
    strcpy(c->extensions[0].name, "custom-audit@kiraos.dev");
    c->extensions[0].data_len = 0U;
    strcpy(c->extensions[1].name, "permit-agent-forwarding");
    c->extensions[1].data_len = 0U;
    strcpy(c->extensions[2].name, "permit-pty");
    c->extensions[2].data_len = 0U;
    c->extension_count = 3U;

    c->reserved_len = 0U;

    uint8_t ca_pk[KIRA_SSHCERT_ED25519_PK_LEN];
    fill_pattern(ca_pk, sizeof(ca_pk), 0xA5U);
    assert(kira_sshcert_build_ed25519_sigkey(
        ca_pk, c->signature_key, sizeof(c->signature_key), &c->signature_key_len) == KIRA_SSHCERT_OK);

    uint8_t sig_raw[KIRA_SSHCERT_ED25519_SIG_LEN];
    fill_pattern(sig_raw, sizeof(sig_raw), 0x5AU);
    assert(kira_sshcert_build_signature_blob(
        "ssh-ed25519", sig_raw, sizeof(sig_raw),
        c->signature, sizeof(c->signature), &c->signature_len) == KIRA_SSHCERT_OK);
}

static void test_user_cert_roundtrip_and_policy(void) {
    kira_sshcert_t orig;
    build_sample_user_cert(&orig);

    uint8_t wire[2048];
    size_t wire_len = 0U;
    assert(kira_sshcert_encode(&orig, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);
    assert(wire_len > 128U);

    /* Encoder rejects undersized output buffer */
    size_t dummy_len = 0U;
    assert(kira_sshcert_encode(&orig, wire, wire_len - 1U, &dummy_len) == KIRA_SSHCERT_ERR_BUFFER_TOO_SMALL);

    /* Re-encode into full buffer and parse back */
    assert(kira_sshcert_encode(&orig, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);

    kira_sshcert_t parsed;
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_OK);

    assert(parsed.nonce_len == orig.nonce_len);
    assert(memcmp(parsed.nonce, orig.nonce, orig.nonce_len) == 0);
    assert(memcmp(parsed.pubkey, orig.pubkey, KIRA_SSHCERT_ED25519_PK_LEN) == 0);
    assert(parsed.serial == orig.serial);
    assert(parsed.cert_type == KIRA_SSHCERT_TYPE_USER);
    assert(strcmp(parsed.key_id, orig.key_id) == 0);
    assert(parsed.principal_count == 3U);
    assert(strcmp(parsed.principals[0], "alice") == 0);
    assert(strcmp(parsed.principals[1], "deploy") == 0);
    assert(strcmp(parsed.principals[2], "kira-ops") == 0);
    assert(parsed.valid_after == orig.valid_after);
    assert(parsed.valid_before == orig.valid_before);
    assert(parsed.critical_option_count == 2U);
    assert(parsed.extension_count == 3U);
    assert(parsed.reserved_len == 0U);
    assert(parsed.ca_is_ed25519 == true);
    assert(strcmp(parsed.ca_key_type, "ssh-ed25519") == 0);

    uint8_t expected_ca_pk[KIRA_SSHCERT_ED25519_PK_LEN];
    fill_pattern(expected_ca_pk, sizeof(expected_ca_pk), 0xA5U);
    assert(memcmp(parsed.ca_ed25519_pubkey, expected_ca_pk, sizeof(expected_ca_pk)) == 0);

    assert(strcmp(parsed.sig_alg, "ssh-ed25519") == 0);
    assert(parsed.sig_blob_len == KIRA_SSHCERT_ED25519_SIG_LEN);
    assert(parsed.signed_len + 4U + parsed.signature_len == wire_len);

    /* Critical option payload decoding */
    const kira_sshcert_kv_t *fc = kira_sshcert_find_critical_option(&parsed, "force-command");
    assert(fc != NULL);
    char decoded[128];
    assert(kira_sshcert_decode_option_string(fc, decoded, sizeof(decoded)) == KIRA_SSHCERT_OK);
    assert(strcmp(decoded, "/usr/bin/kira-deploy --safe") == 0);

    const kira_sshcert_kv_t *sa = kira_sshcert_find_critical_option(&parsed, "source-address");
    assert(sa != NULL);
    assert(kira_sshcert_decode_option_string(sa, decoded, sizeof(decoded)) == KIRA_SSHCERT_OK);
    assert(strcmp(decoded, "10.0.0.0/8,192.168.1.0/24") == 0);

    assert(kira_sshcert_find_extension(&parsed, "permit-pty") != NULL);
    assert(kira_sshcert_find_extension(&parsed, "custom-audit@kiraos.dev") != NULL);
    assert(kira_sshcert_find_extension(&parsed, "permit-X11-forwarding") == NULL);

    /* Policy checks: valid boundaries & mid-window (unknown extension ignored!) */
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alice", parsed.valid_after) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "deploy", parsed.valid_after + 1000ULL) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "kira-ops", parsed.valid_before) == KIRA_SSHCERT_OK);

    /* Time window violations */
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alice", parsed.valid_after - 1ULL) == KIRA_SSHCERT_ERR_NOT_YET_VALID);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alice", parsed.valid_before + 1ULL) == KIRA_SSHCERT_ERR_EXPIRED);

    /* Certificate type mismatch */
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_HOST, "alice", parsed.valid_after) == KIRA_SSHCERT_ERR_TYPE_MISMATCH);

    /* Principal mismatch (exact match only: no prefix/suffix/case-fold) */
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "Alice", parsed.valid_after) == KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alic", parsed.valid_after) == KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alice2", parsed.valid_after) == KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "root", parsed.valid_after) == KIRA_SSHCERT_ERR_PRINCIPAL_MISMATCH);

    /* Exhaustive truncation check at every single byte offset */
    for (size_t cut = 0U; cut < wire_len; ++cut) {
        kira_sshcert_t tmp;
        assert(kira_sshcert_parse(wire, cut, &tmp) == KIRA_SSHCERT_ERR_TRUNCATED);
    }

    /* Trailing byte rejection */
    wire[wire_len] = 0x00U;
    kira_sshcert_t trailing;
    assert(kira_sshcert_parse(wire, wire_len + 1U, &trailing) == KIRA_SSHCERT_ERR_TRAILING_DATA);
}

static void test_host_cert_and_unknown_critical_options(void) {
    kira_sshcert_t host;
    build_sample_user_cert(&host);
    host.cert_type = KIRA_SSHCERT_TYPE_HOST;
    strcpy(host.key_id, "bastion.kiraos.internal");
    host.principal_count = 2U;
    strcpy(host.principals[0], "bastion.kiraos.internal");
    strcpy(host.principals[1], "10.20.30.40");
    host.valid_after = 0ULL;
    host.valid_before = KIRA_SSHCERT_VALID_FOREVER;
    host.critical_option_count = 0U;
    host.extension_count = 0U;

    uint8_t wire[1024];
    size_t wire_len = 0U;
    assert(kira_sshcert_encode(&host, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);

    kira_sshcert_t parsed;
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_HOST, "bastion.kiraos.internal", 1796650000ULL) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_HOST, "10.20.30.40", KIRA_SSHCERT_VALID_FOREVER) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "bastion.kiraos.internal", 1796650000ULL) == KIRA_SSHCERT_ERR_TYPE_MISMATCH);

    /* User-only critical option on a HOST cert must be rejected */
    strcpy(parsed.critical_options[0].name, "force-command");
    parsed.critical_options[0].data_len = 0U;
    parsed.critical_option_count = 1U;
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_HOST, "bastion.kiraos.internal", 1796650000ULL) ==
           KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION);

    /* Unknown critical option on a USER cert must be rejected */
    kira_sshcert_t user;
    build_sample_user_cert(&user);
    strcpy(user.critical_options[2].name, "x-require-tpm@kiraos.dev");
    user.critical_options[2].data_len = 0U;
    user.critical_option_count = 3U;

    assert(kira_sshcert_encode(&user, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_verify_policy(&parsed, KIRA_SSHCERT_TYPE_USER, "alice", parsed.valid_after) ==
           KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION);

    /* Inverted validity window & empty principals list */
    build_sample_user_cert(&user);
    user.valid_after = 2000ULL;
    user.valid_before = 1000ULL;
    assert(kira_sshcert_verify_policy(&user, KIRA_SSHCERT_TYPE_USER, "alice", 1500ULL) ==
           KIRA_SSHCERT_ERR_INVALID_WINDOW);

    build_sample_user_cert(&user);
    user.principal_count = 0U;
    assert(kira_sshcert_verify_policy(&user, KIRA_SSHCERT_TYPE_USER, "alice", user.valid_after) ==
           KIRA_SSHCERT_ERR_NO_PRINCIPALS);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >>  8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void test_strict_malformed_wire_cases(void) {
    kira_sshcert_t base;
    build_sample_user_cert(&base);

    uint8_t wire[2048];
    size_t wire_len = 0U;
    assert(kira_sshcert_encode(&base, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);

    /* 1. Mutate key type string -> KIRA_SSHCERT_ERR_BAD_KEY_TYPE */
    uint8_t bad_kt[2048];
    memcpy(bad_kt, wire, wire_len);
    bad_kt[8] = 'r'; /* "ssh-rd25519-cert-v01@openssh.com" */
    kira_sshcert_t parsed;
    assert(kira_sshcert_parse(bad_kt, wire_len, &parsed) == KIRA_SSHCERT_ERR_BAD_KEY_TYPE);

    /* 2. Bad Ed25519 public key length (31 bytes instead of 32) */
    uint8_t bad_pk[2048];
    /* key_type: 4 + 32 = 36, nonce: 4 + 32 = 36 -> pk length at offset 72 */
    memcpy(bad_pk, wire, 72U);
    put_be32(bad_pk + 72U, 31U);
    memcpy(bad_pk + 76U, wire + 76U, 31U);
    memcpy(bad_pk + 107U, wire + 108U, wire_len - 108U);
    assert(kira_sshcert_parse(bad_pk, wire_len - 1U, &parsed) == KIRA_SSHCERT_ERR_BAD_PUBKEY_LEN);

    /* 3. Bad cert_type (3) */
    uint8_t bad_type[2048];
    memcpy(bad_type, wire, wire_len);
    /* serial at offset 108..115, cert_type at 116..119 */
    put_be32(bad_type + 116U, 3U);
    assert(kira_sshcert_parse(bad_type, wire_len, &parsed) == KIRA_SSHCERT_ERR_BAD_CERT_TYPE);

    /* 4. Unsorted critical_options map (swap "force-command" and "source-address") */
    kira_sshcert_t unsorted = base;
    kira_sshcert_kv_t tmp_kv = unsorted.critical_options[0];
    unsorted.critical_options[0] = unsorted.critical_options[1];
    unsorted.critical_options[1] = tmp_kv;
    size_t dummy = 0U;
    assert(kira_sshcert_encode(&unsorted, wire, sizeof(wire), &dummy) == KIRA_SSHCERT_ERR_UNSORTED_MAP);

    /* Craft raw wire with unsorted critical options to verify parser rejects it too */
    /* Build a minimal cert with two critical options "a" and "b", then swap their first letters */
    kira_sshcert_t minc;
    build_sample_user_cert(&minc);
    minc.critical_option_count = 2U;
    strcpy(minc.critical_options[0].name, "a-opt");
    minc.critical_options[0].data_len = 0U;
    strcpy(minc.critical_options[1].name, "b-opt");
    minc.critical_options[1].data_len = 0U;
    minc.extension_count = 0U;
    assert(kira_sshcert_encode(&minc, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);

    uint8_t *pos_a = NULL;
    uint8_t *pos_b = NULL;
    for (size_t i = 0; i + 5U <= wire_len; ++i) {
        if (memcmp(wire + i, "a-opt", 5U) == 0) pos_a = wire + i;
        if (memcmp(wire + i, "b-opt", 5U) == 0) pos_b = wire + i;
    }
    assert(pos_a != NULL && pos_b != NULL);
    *pos_a = 'z'; /* now "z-opt" comes before "b-opt" -> unsorted */
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_ERR_UNSORTED_MAP);

    *pos_a = 'b'; /* now "b-opt" and "b-opt" -> duplicate key */
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_ERR_DUPLICATE_KEY);

    /* 5. Embedded NUL in key_id */
    assert(kira_sshcert_encode(&base, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);
    /* key_id starts at 120 (4B len) + 4 = 124 */
    wire[126] = '\0';
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_ERR_MALFORMED);

    /* 6. Invalid Ed25519 signature blob length (63 bytes instead of 64) */
    kira_sshcert_t bad_sig = base;
    uint8_t short_sig[63];
    fill_pattern(short_sig, sizeof(short_sig), 0x33U);
    assert(kira_sshcert_build_signature_blob(
        "ssh-ed25519", short_sig, sizeof(short_sig),
        bad_sig.signature, sizeof(bad_sig.signature), &bad_sig.signature_len) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_encode(&bad_sig, wire, sizeof(wire), &wire_len) == KIRA_SSHCERT_OK);
    assert(kira_sshcert_parse(wire, wire_len, &parsed) == KIRA_SSHCERT_ERR_MALFORMED);

    /* 7. Error string coverage */
    assert(strcmp(kira_sshcert_err_str(KIRA_SSHCERT_OK), "ok") == 0);
    assert(strcmp(kira_sshcert_err_str(KIRA_SSHCERT_ERR_UNKNOWN_CRITICAL_OPTION), "unknown critical option") == 0);
}

int main(void) {
    test_user_cert_roundtrip_and_policy();
    test_host_cert_and_unknown_critical_options();
    test_strict_malformed_wire_cases();

    printf("PASS: test_ssh_ed25519_cert (wire roundtrip, principal/window/critical-option policy, strict malformed & truncation checks)\n");
    return 0;
}
