#include "kira_acme_jws.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks_passed = 0;

#define CHECK(cond, msg) do {                                      \
    if (!(cond)) {                                                 \
        fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);  \
        exit(1);                                                   \
    }                                                              \
    checks_passed++;                                               \
} while (0)

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t hex_to_bytes(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex);
    CHECK((n % 2u) == 0u && (n / 2u) <= cap, "hex vector length");
    for (size_t i = 0u; i < n / 2u; ++i) {
        int hi = hex_nibble(hex[2u * i]);
        int lo = hex_nibble(hex[2u * i + 1u]);
        CHECK(hi >= 0 && lo >= 0, "hex vector chars");
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2u;
}

static void test_sha256_vectors(void) {
    uint8_t digest[KIRA_JWS_SHA256_LEN];
    uint8_t expected[KIRA_JWS_SHA256_LEN];

    /* Empty string */
    kira_jws_sha256((const uint8_t *)"", 0u, digest);
    hex_to_bytes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 expected, sizeof(expected));
    CHECK(memcmp(digest, expected, sizeof(digest)) == 0, "SHA-256 empty");

    /* "abc" */
    kira_jws_sha256((const uint8_t *)"abc", 3u, digest);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                 expected, sizeof(expected));
    CHECK(memcmp(digest, expected, sizeof(digest)) == 0, "SHA-256 abc");

    /* Multi-block FIPS 180-4 vector */
    const char *msg2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_jws_sha256((const uint8_t *)msg2, strlen(msg2), digest);
    hex_to_bytes("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                 expected, sizeof(expected));
    CHECK(memcmp(digest, expected, sizeof(digest)) == 0, "SHA-256 2-block");
}

static void test_b64u_rfc4648(void) {
    static const struct {
        const char *raw;
        const char *b64u;
    } vectors[] = {
        { "",       ""         },
        { "f",      "Zg"       },
        { "fo",     "Zm8"      },
        { "foo",    "Zm9v"     },
        { "foob",   "Zm9vYg"   },
        { "fooba",  "Zm9vYmE"  },
        { "foobar", "Zm9vYmFy" }
    };

    char enc[64];
    uint8_t dec[64];
    size_t enc_len = 0u;
    size_t dec_len = 0u;

    for (size_t i = 0u; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
        size_t raw_len = strlen(vectors[i].raw);
        int rc = kira_jws_b64u_encode((const uint8_t *)vectors[i].raw, raw_len,
                                      enc, sizeof(enc), &enc_len);
        CHECK(rc == KIRA_JWS_OK, "b64u encode RFC 4648");
        CHECK(enc_len == strlen(vectors[i].b64u), "b64u encoded length");
        CHECK(strcmp(enc, vectors[i].b64u) == 0, "b64u encoded value");

        rc = kira_jws_b64u_decode(enc, enc_len, dec, sizeof(dec), &dec_len);
        CHECK(rc == KIRA_JWS_OK, "b64u decode RFC 4648");
        CHECK(dec_len == raw_len, "b64u decoded length");
        CHECK(raw_len == 0u || memcmp(dec, vectors[i].raw, raw_len) == 0,
              "b64u decoded value");
    }

    /* Exercise URL-safe '-' (62) and '_' (63) characters */
    const uint8_t url_bytes[3] = { 0xFBu, 0xFFu, 0xFEu };
    CHECK(kira_jws_b64u_encode(url_bytes, sizeof(url_bytes),
                               enc, sizeof(enc), &enc_len) == KIRA_JWS_OK,
          "b64u encode URL-safe bytes");
    CHECK(strcmp(enc, "-__-") == 0, "b64u uses '-' and '_'");
    CHECK(kira_jws_b64u_decode(enc, enc_len, dec, sizeof(dec), &dec_len) == KIRA_JWS_OK,
          "b64u decode URL-safe bytes");
    CHECK(dec_len == 3u && memcmp(dec, url_bytes, 3u) == 0,
          "b64u round-trip URL-safe bytes");
}

static void test_b64u_strict_rejections(void) {
    uint8_t out[32];
    size_t out_len = 0u;

    /* Invalid lengths (len % 4 == 1) */
    CHECK(kira_jws_b64u_decode("A", 1u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject len 1");
    CHECK(kira_jws_b64u_decode("Zm9vA", 5u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject len 5");
    CHECK(kira_jws_b64u_decode("Zm9vYmFyZ", 9u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject len 9");

    /* Padding '=' must be rejected */
    CHECK(kira_jws_b64u_decode("Zg==", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject '=' padding (2)");
    CHECK(kira_jws_b64u_decode("Zm8=", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject '=' padding (1)");

    /* Standard Base64 '+' and '/' must be rejected */
    CHECK(kira_jws_b64u_decode("ab+c", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject '+'");
    CHECK(kira_jws_b64u_decode("ab/c", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject '/'");

    /* Whitespace and embedded NUL must be rejected */
    CHECK(kira_jws_b64u_decode("Zm9 ", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject space");
    CHECK(kira_jws_b64u_decode("Zm\n9", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject newline");
    CHECK(kira_jws_b64u_decode("Zm\0v", 4u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject embedded NUL");

    /* Non-canonical trailing non-zero unused bits (RFC 4648 Section 3.5) */
    CHECK(kira_jws_b64u_decode("Zh", 2u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject non-zero trailing bits (rem 2)");
    CHECK(kira_jws_b64u_decode("Zm9", 3u, out, sizeof(out), &out_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject non-zero trailing bits (rem 3)");

    /* Buffer too small */
    char tiny[2];
    CHECK(kira_jws_b64u_encode((const uint8_t *)"f", 1u, tiny, sizeof(tiny), NULL) == KIRA_JWS_ERR_BUFFER_TOO_SMALL,
          "encode buffer too small");
    CHECK(kira_jws_b64u_decode("Zm9v", 4u, out, 2u, &out_len) == KIRA_JWS_ERR_BUFFER_TOO_SMALL,
          "decode buffer too small");
}

static void test_rfc7638_ed25519_thumbprint_and_acme(void) {
    /* RFC 8037 Appendix A.2 / A.3 Ed25519 OKP public key */
    uint8_t pub[KIRA_JWS_ED25519_PUBKEY_LEN];
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                 pub, sizeof(pub));

    char canon[128];
    size_t canon_len = 0u;
    int rc = kira_jws_okp_ed25519_jwk_canonical(pub, canon, sizeof(canon), &canon_len);
    CHECK(rc == KIRA_JWS_OK, "canonical OKP JWK");
    CHECK(canon_len == KIRA_JWS_OKP_JWK_CANON_LEN, "canonical JWK length 79");
    CHECK(strcmp(canon,
                 "{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}") == 0,
          "canonical OKP JWK JSON");

    char thumb[64];
    size_t thumb_len = 0u;
    rc = kira_jws_okp_ed25519_thumbprint(pub, thumb, sizeof(thumb), &thumb_len);
    CHECK(rc == KIRA_JWS_OK, "OKP Ed25519 thumbprint");
    CHECK(thumb_len == KIRA_JWS_THUMBPRINT_B64U_LEN, "thumbprint length 43");
    CHECK(strcmp(thumb, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k") == 0,
          "RFC 8037 A.3 thumbprint match");

    /* RFC 8555 Section 8.1 ACME Key Authorization & DNS-01 value */
    const char *token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    char key_authz[128];
    size_t ka_len = 0u;
    rc = kira_jws_acme_key_authorization(token, strlen(token), pub,
                                         key_authz, sizeof(key_authz), &ka_len);
    CHECK(rc == KIRA_JWS_OK, "ACME key authorization");
    CHECK(strcmp(key_authz,
                 "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA.kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k") == 0,
          "ACME key authorization value");

    char dns01[64];
    size_t dns01_len = 0u;
    rc = kira_jws_acme_dns01_value(token, strlen(token), pub,
                                   dns01, sizeof(dns01), &dns01_len);
    CHECK(rc == KIRA_JWS_OK, "ACME DNS-01 value");
    CHECK(dns01_len == 43u, "ACME DNS-01 length 43");
    CHECK(strcmp(dns01, "lAV291d372xyXVEZRY9j2FQ8g1TYpOaJr620CiahePA") == 0,
          "ACME DNS-01 digest match");

    /* Invalid token with '.' or '/' must be rejected */
    CHECK(kira_jws_acme_key_authorization("bad.token", 9u, pub,
                                          key_authz, sizeof(key_authz), &ka_len) == KIRA_JWS_ERR_INVALID_B64U,
          "reject invalid ACME token");
}

static void test_compact_jws_rfc7515(void) {
    /* RFC 7515 Appendix A.1 */
    const char *hdr = "{\"typ\":\"JWT\",\r\n \"alg\":\"HS256\"}";
    const char *pay = "{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";
    uint8_t sig[32];
    hex_to_bytes("7418dfb49799e0254ffa607dd8adbbba16d4254d69d6bff05b58055853848d79",
                 sig, sizeof(sig));

    const char *expected_compact =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ."
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const char *expected_si =
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9."
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

    char compact[512];
    size_t compact_len = 0u;
    int rc = kira_jws_compact_serialize((const uint8_t *)hdr, strlen(hdr),
                                        (const uint8_t *)pay, strlen(pay),
                                        sig, sizeof(sig),
                                        compact, sizeof(compact), &compact_len);
    CHECK(rc == KIRA_JWS_OK, "compact JWS serialize");
    CHECK(compact_len == strlen(expected_compact), "compact JWS length");
    CHECK(strcmp(compact, expected_compact) == 0, "RFC 7515 A.1 compact JWS match");

    /* Parse back and verify exact signing input and decoded buffers */
    uint8_t dec_hdr[128];
    uint8_t dec_pay[128];
    uint8_t dec_sig[64];
    kira_jws_compact_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.header        = dec_hdr;
    parsed.header_cap    = sizeof(dec_hdr);
    parsed.payload       = dec_pay;
    parsed.payload_cap   = sizeof(dec_pay);
    parsed.signature     = dec_sig;
    parsed.signature_cap = sizeof(dec_sig);

    rc = kira_jws_compact_parse(compact, compact_len, &parsed);
    CHECK(rc == KIRA_JWS_OK, "compact JWS parse");
    CHECK(parsed.signing_input_len == strlen(expected_si), "signing input length");
    CHECK(memcmp(parsed.signing_input, expected_si, parsed.signing_input_len) == 0,
          "signing input exact bytes");
    CHECK(parsed.header_len == strlen(hdr) &&
          memcmp(parsed.header, hdr, parsed.header_len) == 0,
          "decoded header match");
    CHECK(parsed.payload_len == strlen(pay) &&
          memcmp(parsed.payload, pay, parsed.payload_len) == 0,
          "decoded payload match");
    CHECK(parsed.signature_len == sizeof(sig) &&
          memcmp(parsed.signature, sig, sizeof(sig)) == 0,
          "decoded signature match");
}

static void test_compact_jws_acme_post_as_get_and_errors(void) {
    /* RFC 8555 Section 6.2 POST-as-GET: empty payload ("") */
    const char *hdr = "{\"alg\":\"EdDSA\",\"nonce\":\"oFvnlFP1wIhRlYS2jTaXbA\",\"url\":\"https://example.com/acme/order/1\"}";
    uint8_t sig[64];
    for (size_t i = 0u; i < sizeof(sig); ++i) {
        sig[i] = (uint8_t)(0xA0u + (i & 0x3Fu));
    }

    char compact[512];
    size_t compact_len = 0u;
    int rc = kira_jws_compact_serialize((const uint8_t *)hdr, strlen(hdr),
                                        NULL, 0u,
                                        sig, sizeof(sig),
                                        compact, sizeof(compact), &compact_len);
    CHECK(rc == KIRA_JWS_OK, "POST-as-GET empty payload serialize");
    CHECK(strstr(compact, "..") != NULL, "POST-as-GET has empty middle segment '..'");

    uint8_t dec_hdr[256];
    uint8_t dec_sig[64];
    kira_jws_compact_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.header        = dec_hdr;
    parsed.header_cap    = sizeof(dec_hdr);
    parsed.payload       = NULL;
    parsed.payload_cap   = 0u;
    parsed.signature     = dec_sig;
    parsed.signature_cap = sizeof(dec_sig);

    rc = kira_jws_compact_parse(compact, compact_len, &parsed);
    CHECK(rc == KIRA_JWS_OK, "POST-as-GET parse");
    CHECK(parsed.payload_len == 0u && parsed.payload_b64u_len == 0u,
          "POST-as-GET empty payload decoded");
    CHECK(parsed.header_len == strlen(hdr) &&
          memcmp(parsed.header, hdr, parsed.header_len) == 0,
          "POST-as-GET header decoded");
    CHECK(parsed.signature_len == sizeof(sig) &&
          memcmp(parsed.signature, sig, sizeof(sig)) == 0,
          "POST-as-GET signature decoded");

    /* Malformed compact tokens */
    uint8_t buf[64];
    parsed.header = buf;    parsed.header_cap = sizeof(buf);
    parsed.payload = buf;   parsed.payload_cap = sizeof(buf);
    parsed.signature = buf; parsed.signature_cap = sizeof(buf);

    CHECK(kira_jws_compact_parse("abc", 3u, &parsed) == KIRA_JWS_ERR_INVALID_FORMAT,
          "reject 0 dots");
    CHECK(kira_jws_compact_parse("Zm9v.Zm9v", 9u, &parsed) == KIRA_JWS_ERR_INVALID_FORMAT,
          "reject 1 dot");
    CHECK(kira_jws_compact_parse("Zm9v.Zm9v.Zm9v.Zm9v", 19u, &parsed) == KIRA_JWS_ERR_INVALID_FORMAT,
          "reject 3 dots");
    CHECK(kira_jws_compact_parse(".Zm9v.Zm9v", 10u, &parsed) == KIRA_JWS_ERR_INVALID_FORMAT,
          "reject empty header");
    CHECK(kira_jws_compact_parse("Zm9v.A.Zm9v", 11u, &parsed) == KIRA_JWS_ERR_INVALID_B64U,
          "reject bad b64u payload len");
    CHECK(kira_jws_compact_parse("Zm9v.Zm9v.Zg==", 14u, &parsed) == KIRA_JWS_ERR_INVALID_B64U,
          "reject padded signature");

    /* Error string helper check */
    CHECK(strcmp(kira_jws_err_str(KIRA_JWS_OK), "OK") == 0, "err_str OK");
}

int main(void) {
    test_sha256_vectors();
    test_b64u_rfc4648();
    test_b64u_strict_rejections();
    test_rfc7638_ed25519_thumbprint_and_acme();
    test_compact_jws_rfc7515();
    test_compact_jws_acme_post_as_get_and_errors();

    printf("PASS: test_acme_jws (%d checks: RFC 4648 Base64url, RFC 7638/8037 Ed25519 JWK thumbprint, RFC 8555 ACME keyAuthz/DNS-01, RFC 7515 Compact JWS)\n",
           checks_passed);
    return 0;
}
