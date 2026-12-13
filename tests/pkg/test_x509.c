#include "kira_x509.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond) do {                                                \
    g_tests_run++;                                                            \
    if (!(cond)) {                                                            \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);     \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_INT(expected, actual) do {                                  \
    int _e = (expected);                                                      \
    int _a = (actual);                                                        \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected %d (%s), got %d (%s)\n",      \
                __FILE__, __LINE__, _e, kira_x509_strerror(_e),               \
                _a, kira_x509_strerror(_a));                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_STR(expected, actual) do {                                  \
    const char *_e = (expected);                                              \
    const char *_a = (actual);                                                \
    g_tests_run++;                                                            \
    if (strcmp(_e, _a) != 0) {                                                \
        fprintf(stderr, "FAIL [%s:%d]: expected \"%s\", got \"%s\"\n",        \
                __FILE__, __LINE__, _e, _a);                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

/*
 * Real X.509 v3 RSA-2048 self-signed certificate fixture:
 *   Version:    3 (0x2)
 *   Serial:     4B49524100090001
 *   Issuer:     C=IN, O=KiraOS Foundation, CN=kiraos.local
 *   Subject:    C=IN, O=KiraOS Foundation, CN=kiraos.local
 *   Not Before: 2026-12-06T12:30:39Z (UTCTime)
 *   Not After:  2036-12-03T12:30:39Z (UTCTime)
 *   PubKey Alg: 1.2.840.113549.1.1.1 (rsaEncryption)
 *   Sig Alg:    1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
 */
static const char FIXTURE_RSA_V3_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDVTCCAj2gAwIBAgIIS0lSQQAJAAEwDQYJKoZIhvcNAQELBQAwQDELMAkGA1UE\n"
    "BhMCSU4xGjAYBgNVBAoMEUtpcmFPUyBGb3VuZGF0aW9uMRUwEwYDVQQDDAxraXJh\n"
    "b3MubG9jYWwwHhcNMjYxMjA2MTIzMDM5WhcNMzYxMjAzMTIzMDM5WjBAMQswCQYD\n"
    "VQQGEwJJTjEaMBgGA1UECgwRS2lyYU9TIEZvdW5kYXRpb24xFTATBgNVBAMMDGtp\n"
    "cmFvcy5sb2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMbOQHLp\n"
    "DEbNGbFWn4f+YAYo/0Zg79wZExp2O/V38chcEVDZ2u/ozpT0QIQfXFeRSluzRfyN\n"
    "kq7T7y3bSFPH6zqQFK3lrfsTeY3MaGJ6WA5LQJrZqsCgNpaCclXodvfj2isE7Jlx\n"
    "WzPhjD+rcdr3HjWKpfT6LWKLT4NhDF41I6VsZp92QxTAcRNZt6uGtl9byIQnfgUt\n"
    "TIhN0+894n1UB6XQ2sF/rt2lUY9+WkAwOjsOYduiGu9QeHVWslcXfVCB1pojwqzF\n"
    "dps+XwF8mPXN0GlvKN9qHlZUxri4ezjJhZa7GUd0f5Tvy9pDgOZTo2ZEVq+NumL9\n"
    "ciUkbhQ/rQg7bw0CAwEAAaNTMFEwHQYDVR0OBBYEFJ3dLRUdZWm08aF5fuj65j8M\n"
    "S5MmMB8GA1UdIwQYMBaAFJ3dLRUdZWm08aF5fuj65j8MS5MmMA8GA1UdEwEB/wQF\n"
    "MAMBAf8wDQYJKoZIhvcNAQELBQADggEBAEagYK6DfXIaBE4oQzkk0L4mxO2QD8pM\n"
    "JNGkPJFlMrwVUQ2eWQHZmRrfp11EZlXMyG3WV0MA/Bszaf2Cup4m1dyTT8AdCCDJ\n"
    "z0DObPrniKT8xtTjnufUPRR9h6w/AwsP/lZN9SixDLvQCOOBx2PAjdm5Z0q61RMI\n"
    "ikfI5iHccn2vHJ1FbAqBGVPfZOwNacRX78kCYaUbB3D+Yl6uNvdoyqOAeLNkQR2X\n"
    "SuNnv26mK3pyu9bnmgWxBjzha0qRHz+mzGXZEjhZ4rqLOzY1O7YkhmhR4Ly8CA0N\n"
    "ZsXH5in3nwUB5NZ6o99+rD2+hjXQlT4UZoOe3oYithA3v3wmfweP+2I=\n"
    "-----END CERTIFICATE-----\n";

/*
 * Real X.509 v1 ECDSA P-256 leaf certificate fixture (signed by kiraos.local):
 *   Version:    1 (implicit default, no [0] tag)
 *   Serial:     80F1E2D3C4B5A697 (high bit set -> DER leading 0x00 sign byte)
 *   Issuer:     C=IN, O=KiraOS Foundation, CN=kiraos.local
 *   Subject:    C=IN, O=KiraOS Edge, CN=api.kiraos.local
 *   Not Before: 2026-12-06T12:30:50Z (UTCTime)
 *   Not After:  2057-01-17T12:30:50Z (GeneralizedTime)
 *   PubKey Alg: 1.2.840.10045.2.1 (id-ecPublicKey) / 1.2.840.10045.3.1.7 (prime256v1)
 *   Sig Alg:    1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
 */
static const char FIXTURE_ECDSA_V1_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIICMTCCARkCCQCA8eLTxLWmlzANBgkqhkiG9w0BAQsFADBAMQswCQYDVQQGEwJJ\n"
    "TjEaMBgGA1UECgwRS2lyYU9TIEZvdW5kYXRpb24xFTATBgNVBAMMDGtpcmFvcy5s\n"
    "b2NhbDAgFw0yNjEyMDYxMjMwNTBaGA8yMDU3MDExNzEyMzA1MFowPjELMAkGA1UE\n"
    "BhMCSU4xFDASBgNVBAoMC0tpcmFPUyBFZGdlMRkwFwYDVQQDDBBhcGkua2lyYW9z\n"
    "LmxvY2FsMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwpO5rmV1JIJAuyE18p7a\n"
    "eCg3xdlRJtXhM7VjhFUhuKBVjS3ZRYHTfIMf2qkCSNb4UDn3VtlbgfCfq8oovfE9\n"
    "ODANBgkqhkiG9w0BAQsFAAOCAQEAsOvpJQaJ7xvgGLc99ZpAXogkh4DVcCH4QvIx\n"
    "b0WIpU1aqUmEY5iNgs/IHiCpqdDsMqmCqjhXWar58LFOUQwGLFwmbXZFhq0o+jkI\n"
    "k482O72o/9Mk/OfcdDeLhKFCo9TtJKLn8f7Ru04CKPsHIWF0m2TkwJw1tS0svGae\n"
    "Cu2kt6MXfh6CeHa7h7JH2/sSAuBtNyLfpjANX2S5D0DDX+a1FetYLoZGBqlxmy1D\n"
    "XOAflCQp7c1RUZ5eBv9BxY0xN4Uzgr4NXxs8h1nxuDUk9Q78XR7TxdvK6FYq4wC1\n"
    "xJItFs2tJiy3s2Wepvpl6aNX5R0WFzS6m67balwPsiI9URezEg==\n"
    "-----END CERTIFICATE-----\n";

static void test_valid_rsa_v3_pem_and_der(void) {
    kira_x509_cert_t cert;
    int rc = kira_x509_parse_pem(FIXTURE_RSA_V3_PEM, sizeof(FIXTURE_RSA_V3_PEM) - 1U, &cert);
    ASSERT_EQ_INT(KIRA_X509_OK, rc);
    ASSERT_EQ_INT(3, (int)cert.version);
    ASSERT_EQ_STR("4B49524100090001", cert.serial_hex);
    ASSERT_EQ_STR("kiraos.local", cert.issuer_cn);
    ASSERT_EQ_STR("KiraOS Foundation", cert.issuer_org);
    ASSERT_EQ_STR("kiraos.local", cert.subject_cn);
    ASSERT_EQ_STR("KiraOS Foundation", cert.subject_org);
    ASSERT_EQ_STR("2026-12-06T12:30:39Z", cert.not_before);
    ASSERT_EQ_STR("2036-12-03T12:30:39Z", cert.not_after);
    ASSERT_EQ_STR("1.2.840.113549.1.1.11", cert.sig_alg_oid);
    ASSERT_EQ_STR("1.2.840.113549.1.1.1", cert.pubkey_alg_oid);
    ASSERT_EQ_STR("rsaEncryption", kira_x509_oid_name(cert.pubkey_alg_oid));
    ASSERT_EQ_STR("sha256WithRSAEncryption", kira_x509_oid_name(cert.sig_alg_oid));
    ASSERT_TRUE(cert.pubkey_bit_len >= 2048U);
    ASSERT_TRUE(cert.der_len > 600U);

    /* Direct PEM -> DER -> parse_der round-trip must produce identical fields */
    uint8_t der[4096];
    size_t der_len = 0U;
    rc = kira_x509_pem_to_der(FIXTURE_RSA_V3_PEM, sizeof(FIXTURE_RSA_V3_PEM) - 1U,
                              der, sizeof(der), &der_len);
    ASSERT_EQ_INT(KIRA_X509_OK, rc);
    ASSERT_TRUE(der_len == cert.der_len);

    kira_x509_cert_t cert2;
    rc = kira_x509_parse_der(der, der_len, &cert2);
    ASSERT_EQ_INT(KIRA_X509_OK, rc);
    ASSERT_TRUE(memcmp(&cert, &cert2, sizeof(cert)) == 0);
}

static void test_valid_ecdsa_v1_generalized_time(void) {
    kira_x509_cert_t cert;
    int rc = kira_x509_parse_pem(FIXTURE_ECDSA_V1_PEM, sizeof(FIXTURE_ECDSA_V1_PEM) - 1U, &cert);
    ASSERT_EQ_INT(KIRA_X509_OK, rc);
    ASSERT_EQ_INT(1, (int)cert.version);
    ASSERT_EQ_STR("80F1E2D3C4B5A697", cert.serial_hex);
    ASSERT_EQ_STR("kiraos.local", cert.issuer_cn);
    ASSERT_EQ_STR("KiraOS Foundation", cert.issuer_org);
    ASSERT_EQ_STR("api.kiraos.local", cert.subject_cn);
    ASSERT_EQ_STR("KiraOS Edge", cert.subject_org);
    ASSERT_EQ_STR("2026-12-06T12:30:50Z", cert.not_before);
    ASSERT_EQ_STR("2057-01-17T12:30:50Z", cert.not_after);
    ASSERT_EQ_STR("1.2.840.10045.2.1", cert.pubkey_alg_oid);
    ASSERT_EQ_STR("1.2.840.10045.3.1.7", cert.pubkey_param_oid);
    ASSERT_EQ_STR("id-ecPublicKey", kira_x509_oid_name(cert.pubkey_alg_oid));
    ASSERT_EQ_STR("prime256v1", kira_x509_oid_name(cert.pubkey_param_oid));
    ASSERT_EQ_INT(520, (int)cert.pubkey_bit_len); /* 65-byte uncompressed P-256 point */
}

static void test_pem_with_preamble_and_crlf(void) {
    char buf[4096];
    const char *preamble = "Bag Attributes\r\n  friendlyName: KiraOS\r\n";
    size_t pos = 0U;
    size_t pre_len = strlen(preamble);
    memcpy(buf, preamble, pre_len);
    pos += pre_len;

    for (size_t i = 0U; FIXTURE_ECDSA_V1_PEM[i] != '\0'; i++) {
        if (FIXTURE_ECDSA_V1_PEM[i] == '\n') {
            buf[pos++] = '\r';
            buf[pos++] = '\n';
        } else {
            buf[pos++] = FIXTURE_ECDSA_V1_PEM[i];
        }
    }
    buf[pos] = '\0';

    kira_x509_cert_t cert;
    int rc = kira_x509_parse_pem(buf, pos, &cert);
    ASSERT_EQ_INT(KIRA_X509_OK, rc);
    ASSERT_EQ_STR("api.kiraos.local", cert.subject_cn);
}

static void test_pem_and_base64_rejection(void) {
    uint8_t out[64];
    size_t out_len = 0U;
    kira_x509_cert_t cert;

    /* Missing BEGIN / END markers */
    const char *no_begin = "MIIBIjAN\n-----END CERTIFICATE-----\n";
    ASSERT_EQ_INT(KIRA_X509_ERR_PEM_FORMAT,
                  kira_x509_pem_to_der(no_begin, strlen(no_begin), out, sizeof(out), &out_len));

    const char *no_end = "-----BEGIN CERTIFICATE-----\nMIIBIjAN\n";
    ASSERT_EQ_INT(KIRA_X509_ERR_PEM_FORMAT,
                  kira_x509_pem_to_der(no_end, strlen(no_end), out, sizeof(out), &out_len));

    /* Invalid Base64 character */
    const char *bad_char = "-----BEGIN CERTIFICATE-----\nMIIB!jAN\n-----END CERTIFICATE-----\n";
    ASSERT_EQ_INT(KIRA_X509_ERR_BASE64,
                  kira_x509_parse_pem(bad_char, strlen(bad_char), &cert));

    /* Non-multiple-of-4 length */
    ASSERT_EQ_INT(KIRA_X509_ERR_BASE64,
                  kira_x509_base64_decode("ABC", 3U, out, sizeof(out), &out_len));

    /* Non-zero unused bits before '==' padding (0x01 has lower 4 bits != 0) */
    ASSERT_EQ_INT(KIRA_X509_ERR_BASE64,
                  kira_x509_base64_decode("AB==", 4U, out, sizeof(out), &out_len));

    /* Trailing data after padding */
    ASSERT_EQ_INT(KIRA_X509_ERR_BASE64,
                  kira_x509_base64_decode("AA==AAAA", 8U, out, sizeof(out), &out_len));

    /* Output buffer too small */
    ASSERT_EQ_INT(KIRA_X509_ERR_BUF_TOO_SMALL,
                  kira_x509_base64_decode("AAAA", 4U, out, 2U, &out_len));
}

static void test_malformed_der_rejection(void) {
    uint8_t valid_der[4096];
    size_t valid_len = 0U;
    ASSERT_EQ_INT(KIRA_X509_OK,
                  kira_x509_pem_to_der(FIXTURE_RSA_V3_PEM, sizeof(FIXTURE_RSA_V3_PEM) - 1U,
                                       valid_der, sizeof(valid_der), &valid_len));

    kira_x509_cert_t cert;

    /* 1. NULL / zero-length args */
    ASSERT_EQ_INT(KIRA_X509_ERR_ARGS, kira_x509_parse_der(NULL, 10U, &cert));
    ASSERT_EQ_INT(KIRA_X509_ERR_ARGS, kira_x509_parse_der(valid_der, 0U, &cert));
    ASSERT_EQ_INT(KIRA_X509_ERR_ARGS, kira_x509_parse_der(valid_der, valid_len, NULL));

    /* 2. Truncated DER at multiple offsets */
    size_t cuts[] = { 1U, 2U, 4U, 16U, 64U, valid_len / 2U, valid_len - 1U };
    for (size_t i = 0U; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
        ASSERT_EQ_INT(KIRA_X509_ERR_DER_TRUNCATED,
                      kira_x509_parse_der(valid_der, cuts[i], &cert));
    }

    /* 3. Trailing garbage byte after valid Certificate SEQUENCE */
    uint8_t trailing[4096];
    memcpy(trailing, valid_der, valid_len);
    trailing[valid_len] = 0x00U;
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_TRAILING,
                  kira_x509_parse_der(trailing, valid_len + 1U, &cert));

    /* 4. BER indefinite length (0x80) */
    const uint8_t indef_len[] = { 0x30U, 0x80U, 0x02U, 0x01U, 0x01U, 0x00U, 0x00U };
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_LENGTH,
                  kira_x509_parse_der(indef_len, sizeof(indef_len), &cert));

    /* 5. Non-minimal long-form length (< 128 encoded with 0x81) */
    const uint8_t non_minimal_short[] = { 0x30U, 0x81U, 0x03U, 0x02U, 0x01U, 0x01U };
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_LENGTH,
                  kira_x509_parse_der(non_minimal_short, sizeof(non_minimal_short), &cert));

    /* 6. Non-minimal long-form length with leading 0x00 byte */
    const uint8_t leading_zero_len[] = { 0x30U, 0x82U, 0x00U, 0x80U, 0x00U };
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_LENGTH,
                  kira_x509_parse_der(leading_zero_len, sizeof(leading_zero_len), &cert));

    /* 7. Oversized length octet count (0x85 -> 5 length bytes) */
    const uint8_t huge_len_bytes[] = { 0x30U, 0x85U, 0x01U, 0x00U, 0x00U, 0x00U, 0x01U };
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_LENGTH,
                  kira_x509_parse_der(huge_len_bytes, sizeof(huge_len_bytes), &cert));

    /* 8. Wrong top-level tag (SET 0x31 instead of SEQUENCE 0x30) */
    uint8_t bad_tag[4096];
    memcpy(bad_tag, valid_der, valid_len);
    bad_tag[0] = 0x31U;
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_TAG,
                  kira_x509_parse_der(bad_tag, valid_len, &cert));

    /* 9. Unsupported high-tag-number (0x3F) */
    const uint8_t high_tag[] = { 0x3FU, 0x01U, 0x00U };
    ASSERT_EQ_INT(KIRA_X509_ERR_DER_TAG,
                  kira_x509_parse_der(high_tag, sizeof(high_tag), &cert));

    /* 10. Malformed OID encodings */
    char oid_buf[64];
    const uint8_t oid_empty[] = { 0x00U };
    ASSERT_EQ_INT(KIRA_X509_ERR_OID, kira_asn1_decode_oid(oid_empty, 0U, oid_buf, sizeof(oid_buf)));

    const uint8_t oid_trunc[] = { 0x2AU, 0x86U }; /* Continuation bit set at end */
    ASSERT_EQ_INT(KIRA_X509_ERR_OID,
                  kira_asn1_decode_oid(oid_trunc, sizeof(oid_trunc), oid_buf, sizeof(oid_buf)));

    const uint8_t oid_nonmin[] = { 0x2AU, 0x80U, 0x01U }; /* Leading 0x80 in VLQ */
    ASSERT_EQ_INT(KIRA_X509_ERR_OID,
                  kira_asn1_decode_oid(oid_nonmin, sizeof(oid_nonmin), oid_buf, sizeof(oid_buf)));

    /* 11. Unsupported X.509 version (mutate v3 byte 0x02 -> 0x03 i.e. v4) */
    uint8_t bad_ver[4096];
    memcpy(bad_ver, valid_der, valid_len);
    /* In RSA v3 cert: outer SEQ(4) + tbs SEQ(4) + [0](2) + INT tag/len(2) + ver byte at index 12 */
    ASSERT_TRUE(bad_ver[8] == 0xA0U && bad_ver[10] == 0x02U && bad_ver[12] == 0x02U);
    bad_ver[12] = 0x03U;
    ASSERT_EQ_INT(KIRA_X509_ERR_VERSION,
                  kira_x509_parse_der(bad_ver, valid_len, &cert));

    /* 12. Corrupted validity timestamp (mutate UTCTime 'Z' to 'X') */
    uint8_t bad_time[4096];
    memcpy(bad_time, valid_der, valid_len);
    bool found_utc = false;
    for (size_t i = 0U; i + 15U < valid_len; i++) {
        if (bad_time[i] == 0x17U && bad_time[i + 1U] == 0x0DU && bad_time[i + 14U] == 'Z') {
            bad_time[i + 14U] = 'X';
            found_utc = true;
            break;
        }
    }
    ASSERT_TRUE(found_utc);
    ASSERT_EQ_INT(KIRA_X509_ERR_TIME,
                  kira_x509_parse_der(bad_time, valid_len, &cert));

    /* 13. Outer vs. TBS signatureAlgorithm OID mismatch (RFC-W17-T1-B) */
    /* sha256WithRSAEncryption OID bytes: 06 09 2A 86 48 86 F7 0D 01 01 0B */
    uint8_t mismatch_oid[4096];
    memcpy(mismatch_oid, valid_der, valid_len);
    static const uint8_t sha256_rsa_oid[] = {
        0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x0BU
    };
    size_t oid_hits = 0U;
    size_t last_oid_pos = 0U;
    for (size_t i = 0U; i + sizeof(sha256_rsa_oid) <= valid_len; i++) {
        if (memcmp(mismatch_oid + i, sha256_rsa_oid, sizeof(sha256_rsa_oid)) == 0) {
            oid_hits++;
            last_oid_pos = i;
        }
    }
    ASSERT_EQ_INT(2, (int)oid_hits);
    /* Mutate outer signatureAlgorithm OID from sha256WithRSA (0x0B) to sha384WithRSA (0x0C) */
    mismatch_oid[last_oid_pos + sizeof(sha256_rsa_oid) - 1U] = 0x0CU;
    ASSERT_EQ_INT(KIRA_X509_ERR_STRUCTURE,
                  kira_x509_parse_der(mismatch_oid, valid_len, &cert));

    /* 14. Inverted validity window: not_before > not_after (RFC-W17-T1-B) */
    uint8_t inverted_time[4096];
    memcpy(inverted_time, valid_der, valid_len);
    size_t first_utc = 0U;
    size_t second_utc = 0U;
    for (size_t i = 0U; i + 15U <= valid_len; i++) {
        if (inverted_time[i] == 0x17U && inverted_time[i + 1U] == 0x0DU &&
            inverted_time[i + 14U] == 'Z') {
            if (first_utc == 0U) {
                first_utc = i;
            } else {
                second_utc = i;
                break;
            }
        }
    }
    ASSERT_TRUE(first_utc != 0U && second_utc != 0U);
    uint8_t tmp_utc[13];
    memcpy(tmp_utc, inverted_time + first_utc + 2U, 13U);
    memcpy(inverted_time + first_utc + 2U, inverted_time + second_utc + 2U, 13U);
    memcpy(inverted_time + second_utc + 2U, tmp_utc, 13U);
    ASSERT_EQ_INT(KIRA_X509_ERR_TIME,
                  kira_x509_parse_der(inverted_time, valid_len, &cert));
}

int main(void) {
    test_valid_rsa_v3_pem_and_der();
    test_valid_ecdsa_v1_generalized_time();
    test_pem_with_preamble_and_crlf();
    test_pem_and_base64_rejection();
    test_malformed_der_rejection();

    if (g_tests_failed > 0) {
        fprintf(stderr, "kira_x509 tests FAILED: %d/%d assertions failed\n",
                g_tests_failed, g_tests_run);
        return EXIT_FAILURE;
    }

    printf("kira_x509 tests PASSED: %d/%d assertions succeeded\n",
           g_tests_run, g_tests_run);
    return EXIT_SUCCESS;
}
