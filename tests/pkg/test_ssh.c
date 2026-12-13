#include "kira_ssh.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* OpenSSH ssh-keygen -lf verified test vectors */
static const char *VEC_ED25519_B64 =
    "AAAAC3NzaC1lZDI1NTE5AAAAIBAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v";
static const char *VEC_ED25519_LINE =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v alice@kiraos";
static const char *VEC_ED25519_FP =
    "SHA256:92JdxjLFoAyn8ODCmcF0GRGj0e9rY7V34Q2XAh7CrUI";

static const char *VEC_ECDSA_LINE =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU= bob@kiraos-laptop";
static const char *VEC_ECDSA_FP =
    "SHA256:SFMVDOrhOSBssOVH9hIcK/Z2XVf1oSVMjNCL8u2aICY";

static const char *VEC_RSA_LINE =
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDDCzBVep/E6Q4zWH2ix+wRNluApcrvFDleg6jN8hc8YYar0PUaP2SJrtP4HUJnjLHW+yBFao+02f4jSG2St9wBJktwlbrfBClOc5i94gcsUXabwOUKL1R5nsPoDTJXfKHG6xA1Wn+kye4TOF2Cp8zxFjtgharP9Bk+Y4it0vccQWaLsNX6H0RpjrPY/SJHbJG22wAlSm+Uud4DKE1yl7zhBitQdZq/5AkuU3idwucMMVZ7oMXqDzRZfqPI7RI3XIGmy/AVOl+Eqc7zGD1ih6zR9htAZYqv1PkeQ2iNstf8IUZrkLXa/yRJbpO43QInTHGWu+AFKk90mb7jCC1Sd5wB deploy@build-node";
static const char *VEC_RSA_FP =
    "SHA256:Hr09ihd/Ga1rVQaZy3/5+q93TfXLsVSt5THLNb9eLDg";

static void digest_to_hex(const uint8_t digest[32], char out[65]) {
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0U; i < 32U; ++i) {
        out[i * 2U]      = HEX[(digest[i] >> 4) & 0x0FU];
        out[i * 2U + 1U] = HEX[digest[i] & 0x0FU];
    }
    out[64] = '\0';
}

static size_t append_ssh_str(uint8_t *buf, size_t pos, const uint8_t *data, size_t len) {
    buf[pos++] = (uint8_t)((len >> 24) & 0xFFU);
    buf[pos++] = (uint8_t)((len >> 16) & 0xFFU);
    buf[pos++] = (uint8_t)((len >> 8)  & 0xFFU);
    buf[pos++] = (uint8_t)(len & 0xFFU);
    if (len > 0U) {
        memcpy(buf + pos, data, len);
        pos += len;
    }
    return pos;
}

static void test_sha256_vectors(void) {
    uint8_t digest[32];
    char hex[65];

    /* NIST FIPS 180-4 empty string */
    kira_ssh_sha256((const uint8_t *)"", 0U, digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* NULL with len=0 */
    kira_ssh_sha256(NULL, 0U, digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    /* "abc" */
    kira_ssh_sha256((const uint8_t *)"abc", 3U, digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* 56-byte boundary (forces two final padding blocks) */
    const char *v448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    kira_ssh_sha256((const uint8_t *)v448, strlen(v448), digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    /* Multi-block (> 64 bytes) */
    const char *v896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
                       "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    kira_ssh_sha256((const uint8_t *)v896, strlen(v896), digest);
    digest_to_hex(digest, hex);
    assert(strcmp(hex, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1") == 0);

    printf("[PASS] Embedded FIPS 180-4 SHA-256 test vectors\n");
}

static void test_base64_vectors(void) {
    char enc[64];
    uint8_t dec[64];
    size_t len = 0U;

    /* RFC 4648 Section 10 vectors */
    const char *inputs[]   = { "", "f", "fo", "foo", "foob", "fooba", "foobar" };
    const char *expected[] = { "", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy" };
    const char *unpadded[] = { "", "Zg",   "Zm8",  "Zm9v", "Zm9vYg",   "Zm9vYmE",  "Zm9vYmFy" };

    for (size_t i = 0U; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        size_t in_len = strlen(inputs[i]);
        assert(kira_ssh_base64_encode((const uint8_t *)inputs[i], in_len,
                                      enc, sizeof(enc), true, &len) == KIRA_SSH_OK);
        assert(strcmp(enc, expected[i]) == 0);
        assert(len == strlen(expected[i]));

        assert(kira_ssh_base64_decode(enc, len, dec, sizeof(dec), &len) == KIRA_SSH_OK);
        assert(len == in_len);
        if (in_len > 0U) {
            assert(memcmp(dec, inputs[i], in_len) == 0);
        }

        assert(kira_ssh_base64_encode((const uint8_t *)inputs[i], in_len,
                                      enc, sizeof(enc), false, &len) == KIRA_SSH_OK);
        assert(strcmp(enc, unpadded[i]) == 0);

        assert(kira_ssh_base64_decode(enc, len, dec, sizeof(dec), &len) == KIRA_SSH_OK);
        assert(len == in_len);
    }

    /* Rejection cases */
    assert(kira_ssh_base64_decode("A", 1U, dec, sizeof(dec), &len) == KIRA_SSH_ERR_BASE64);
    assert(kira_ssh_base64_decode("Zg=", 3U, dec, sizeof(dec), &len) == KIRA_SSH_ERR_BASE64);
    assert(kira_ssh_base64_decode("Z===", 4U, dec, sizeof(dec), &len) == KIRA_SSH_ERR_BASE64);
    assert(kira_ssh_base64_decode("Zm9!", 4U, dec, sizeof(dec), &len) == KIRA_SSH_ERR_BASE64);
    assert(kira_ssh_base64_decode("Zh==", 4U, dec, sizeof(dec), &len) == KIRA_SSH_ERR_BASE64); /* non-zero trailing bits */
    assert(kira_ssh_base64_decode("Zm9vYmFy", 8U, dec, 2U, &len) == KIRA_SSH_ERR_BUFFER);
    assert(kira_ssh_base64_encode((const uint8_t *)"foobar", 6U, enc, 4U, true, &len) == KIRA_SSH_ERR_BUFFER);

    printf("[PASS] Embedded RFC 4648 Base64 encode/decode & strict validation\n");
}

static void test_parse_ed25519(void) {
    kira_ssh_key_t key;
    assert(kira_ssh_parse_key_line(VEC_ED25519_LINE, &key) == KIRA_SSH_OK);
    assert(key.type == KIRA_SSH_KEY_ED25519);
    assert(strcmp(kira_ssh_key_type_name(key.type), "ssh-ed25519") == 0);
    assert(key.bits == 256U);
    assert(key.blob_len == 51U);
    assert(strcmp(key.comment, "alice@kiraos") == 0);
    assert(key.options[0] == '\0');
    assert(strcmp(key.fingerprint, VEC_ED25519_FP) == 0);

    for (size_t i = 0U; i < 32U; ++i) {
        assert(key.material.ed25519.pubkey[i] == (uint8_t)(0x10U + i));
    }

    /* Without comment, with leading whitespace and CRLF */
    char no_cmt[256];
    snprintf(no_cmt, sizeof(no_cmt), "  \t ssh-ed25519 %s  \r\n", VEC_ED25519_B64);
    kira_ssh_key_t key2;
    assert(kira_ssh_parse_key_line(no_cmt, &key2) == KIRA_SSH_OK);
    assert(key2.comment[0] == '\0');
    assert(strcmp(key2.fingerprint, VEC_ED25519_FP) == 0);
    assert(kira_ssh_key_equals(&key, &key2));

    /* With authorized_keys options containing quoted spaces and multi-word comment */
    char with_opts[512];
    snprintf(with_opts, sizeof(with_opts),
             "no-port-forwarding,command=\"/usr/bin/kira-shell --user \\\"alice\\\"\" ssh-ed25519 %s Alice Workstation Key",
             VEC_ED25519_B64);
    kira_ssh_key_t key3;
    assert(kira_ssh_parse_key_line(with_opts, &key3) == KIRA_SSH_OK);
    assert(strcmp(key3.options, "no-port-forwarding,command=\"/usr/bin/kira-shell --user \\\"alice\\\"\"") == 0);
    assert(strcmp(key3.comment, "Alice Workstation Key") == 0);
    assert(strcmp(key3.fingerprint, VEC_ED25519_FP) == 0);
    assert(kira_ssh_key_equals(&key, &key3));

    /* Canonical round-trip formatting */
    char formatted[512];
    size_t fmt_len = 0U;
    assert(kira_ssh_format_key_line(&key3, formatted, sizeof(formatted), &fmt_len) == KIRA_SSH_OK);
    assert(strcmp(formatted, with_opts) == 0);

    printf("[PASS] ssh-ed25519 parsing, options, fingerprint & canonical formatting\n");
}

static void test_parse_ecdsa_p256(void) {
    kira_ssh_key_t key;
    assert(kira_ssh_parse_key_line(VEC_ECDSA_LINE, &key) == KIRA_SSH_OK);
    assert(key.type == KIRA_SSH_KEY_ECDSA_P256);
    assert(strcmp(kira_ssh_key_type_name(key.type), "ecdsa-sha2-nistp256") == 0);
    assert(key.bits == 256U);
    assert(key.blob_len == 104U);
    assert(key.material.ecdsa_p256.point[0] == 0x04U);
    assert(key.material.ecdsa_p256.point[1] == 0x6BU); /* Gx[0] */
    assert(key.material.ecdsa_p256.point[33] == 0x4FU); /* Gy[0] */
    assert(strcmp(key.comment, "bob@kiraos-laptop") == 0);
    assert(strcmp(key.fingerprint, VEC_ECDSA_FP) == 0);

    printf("[PASS] ecdsa-sha2-nistp256 parsing, SEC1 point & SHA256 fingerprint\n");
}

static void test_parse_rsa_2048(void) {
    kira_ssh_key_t key;
    assert(kira_ssh_parse_key_line(VEC_RSA_LINE, &key) == KIRA_SSH_OK);
    assert(key.type == KIRA_SSH_KEY_RSA);
    assert(strcmp(kira_ssh_key_type_name(key.type), "ssh-rsa") == 0);
    assert(key.bits == 2048U);
    assert(key.material.rsa.e_len == 3U);
    assert(key.blob[key.material.rsa.e_offset] == 0x01U);
    assert(key.blob[key.material.rsa.e_offset + 1U] == 0x00U);
    assert(key.blob[key.material.rsa.e_offset + 2U] == 0x01U);
    assert(key.material.rsa.n_len == 257U); /* leading 0x00 + 256 bytes */
    assert(strcmp(key.comment, "deploy@build-node") == 0);
    assert(strcmp(key.fingerprint, VEC_RSA_FP) == 0);

    printf("[PASS] ssh-rsa (2048-bit) parsing, mpint validation & SHA256 fingerprint\n");
}

static void test_malformed_and_adversarial(void) {
    kira_ssh_key_t key;

    /* Invalid arguments & empty/comment lines */
    assert(kira_ssh_parse_key_line(NULL, &key) == KIRA_SSH_ERR_INVAL);
    assert(kira_ssh_parse_key_line(VEC_ED25519_LINE, NULL) == KIRA_SSH_ERR_INVAL);
    assert(kira_ssh_parse_key_line("", &key) == KIRA_SSH_ERR_EMPTY);
    assert(kira_ssh_parse_key_line("   \t \r\n", &key) == KIRA_SSH_ERR_EMPTY);
    assert(kira_ssh_parse_key_line("   # authorized keys comment", &key) == KIRA_SSH_ERR_EMPTY);

    /* Unsupported key types */
    assert(kira_ssh_parse_key_line("ssh-dss AAAAB3NzaC1kc3MAAACB user@host", &key) == KIRA_SSH_ERR_UNSUPPORTED);
    assert(kira_ssh_parse_key_line("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5 user", &key) == KIRA_SSH_ERR_UNSUPPORTED);

    /* Format & Base64 errors */
    assert(kira_ssh_parse_key_line("ssh-ed25519", &key) == KIRA_SSH_ERR_FORMAT);
    assert(kira_ssh_parse_key_line("command=\"unclosed ssh-ed25519 AAAA", &key) == KIRA_SSH_ERR_FORMAT);
    assert(kira_ssh_parse_key_line("ssh-ed25519 !!!invalid!!! user", &key) == KIRA_SSH_ERR_BASE64);

    /* Mismatched key type prefix vs inner wire blob (RSA prefix with Ed25519 blob) */
    char mismatch[256];
    snprintf(mismatch, sizeof(mismatch), "ssh-rsa %s mismatch", VEC_ED25519_B64);
    assert(kira_ssh_parse_key_line(mismatch, &key) == KIRA_SSH_ERR_BLOB);

    /* Ed25519 blob with wrong key length (31 bytes instead of 32) */
    uint8_t bad_blob[256];
    size_t pos = 0U;
    uint8_t short_pk[31];
    memset(short_pk, 0x42, sizeof(short_pk));
    pos = append_ssh_str(bad_blob, pos, (const uint8_t *)"ssh-ed25519", 11U);
    pos = append_ssh_str(bad_blob, pos, short_pk, sizeof(short_pk));
    char b64[256];
    char line[320];
    assert(kira_ssh_base64_encode(bad_blob, pos, b64, sizeof(b64), true, NULL) == KIRA_SSH_OK);
    snprintf(line, sizeof(line), "ssh-ed25519 %s badlen", b64);
    assert(kira_ssh_parse_key_line(line, &key) == KIRA_SSH_ERR_BLOB);

    /* Ed25519 blob with trailing garbage byte */
    pos = 0U;
    uint8_t ok_pk[32];
    memset(ok_pk, 0x11, sizeof(ok_pk));
    pos = append_ssh_str(bad_blob, pos, (const uint8_t *)"ssh-ed25519", 11U);
    pos = append_ssh_str(bad_blob, pos, ok_pk, sizeof(ok_pk));
    bad_blob[pos++] = 0xFFU;
    assert(kira_ssh_base64_encode(bad_blob, pos, b64, sizeof(b64), true, NULL) == KIRA_SSH_OK);
    snprintf(line, sizeof(line), "ssh-ed25519 %s trailing", b64);
    assert(kira_ssh_parse_key_line(line, &key) == KIRA_SSH_ERR_BLOB);

    /* ECDSA-P256 compressed point (0x02 instead of uncompressed 0x04) */
    pos = 0U;
    uint8_t bad_q[65];
    memset(bad_q, 0x22, sizeof(bad_q));
    bad_q[0] = 0x02U;
    pos = append_ssh_str(bad_blob, pos, (const uint8_t *)"ecdsa-sha2-nistp256", 19U);
    pos = append_ssh_str(bad_blob, pos, (const uint8_t *)"nistp256", 8U);
    pos = append_ssh_str(bad_blob, pos, bad_q, sizeof(bad_q));
    assert(kira_ssh_base64_encode(bad_blob, pos, b64, sizeof(b64), true, NULL) == KIRA_SSH_OK);
    snprintf(line, sizeof(line), "ecdsa-sha2-nistp256 %s compressed", b64);
    assert(kira_ssh_parse_key_line(line, &key) == KIRA_SSH_ERR_BLOB);

    /* RSA weak 512-bit modulus rejected (< 1024-bit floor) */
    pos = 0U;
    uint8_t e_ok[3] = { 0x01U, 0x00U, 0x01U };
    uint8_t weak_n[64];
    memset(weak_n, 0x7FU, sizeof(weak_n));
    pos = append_ssh_str(bad_blob, pos, (const uint8_t *)"ssh-rsa", 7U);
    pos = append_ssh_str(bad_blob, pos, e_ok, sizeof(e_ok));
    pos = append_ssh_str(bad_blob, pos, weak_n, sizeof(weak_n));
    assert(kira_ssh_base64_encode(bad_blob, pos, b64, sizeof(b64), true, NULL) == KIRA_SSH_OK);
    snprintf(line, sizeof(line), "ssh-rsa %s weak512", b64);
    assert(kira_ssh_parse_key_line(line, &key) == KIRA_SSH_ERR_BLOB);

    printf("[PASS] Malformed, truncated, mismatched & adversarial key rejection\n");
}

static void test_authorized_keys_keystore_and_lookup(void) {
    char doc[4096];
    int n = snprintf(doc, sizeof(doc),
                     "# KiraOS v1.3.0 authorized_keys\n"
                     "\n"
                     "%s\n"
                     "   # Indented comment\n"
                     "%s\r\n"
                     "ssh-dss AAAAB3NzaC1kc3M= legacy@ignored\n"
                     "ssh-ed25519 NOT_BASE64! corrupted\n"
                     "%s\n"
                     "%s\n", /* Duplicate Ed25519 line */
                     VEC_ED25519_LINE,
                     VEC_ECDSA_LINE,
                     VEC_RSA_LINE,
                     VEC_ED25519_LINE);
    assert(n > 0 && (size_t)n < sizeof(doc));

    kira_ssh_keystore_t store;
    assert(kira_ssh_parse_authorized_keys(doc, (size_t)n, &store) == KIRA_SSH_OK);
    assert(store.count == 3U);
    assert(store.lines_parsed == 3U);
    assert(store.lines_skipped == 4U); /* 2 comments + 1 blank + 1 duplicate */
    assert(store.lines_invalid == 2U); /* 1 unsupported + 1 bad base64 */

    /* Fingerprint lookup */
    const kira_ssh_key_t *found_ed = kira_ssh_keystore_find_by_fingerprint(&store, VEC_ED25519_FP);
    assert(found_ed != NULL && found_ed->type == KIRA_SSH_KEY_ED25519);
    assert(strcmp(found_ed->comment, "alice@kiraos") == 0);

    const kira_ssh_key_t *found_ec = kira_ssh_keystore_find_by_fingerprint(&store, VEC_ECDSA_FP);
    assert(found_ec != NULL && found_ec->type == KIRA_SSH_KEY_ECDSA_P256);

    const kira_ssh_key_t *found_rsa = kira_ssh_keystore_find_by_fingerprint(&store, VEC_RSA_FP);
    assert(found_rsa != NULL && found_rsa->type == KIRA_SSH_KEY_RSA && found_rsa->bits == 2048U);

    assert(kira_ssh_keystore_find_by_fingerprint(&store, "SHA256:0000000000000000000000000000000000000000000") == NULL);
    assert(kira_ssh_keystore_find_by_fingerprint(&store, "SHA256:short") == NULL);

    /* Blob lookup & authorization */
    assert(kira_ssh_keystore_authorize_blob(&store, found_ed->blob, found_ed->blob_len));
    assert(kira_ssh_keystore_authorize_blob(&store, found_rsa->blob, found_rsa->blob_len));

    /* Flip 1 bit in Ed25519 blob -> must fail authorization */
    uint8_t tampered[KIRA_SSH_MAX_BLOB_SIZE];
    memcpy(tampered, found_ed->blob, found_ed->blob_len);
    tampered[found_ed->blob_len - 1U] ^= 0x01U;
    assert(!kira_ssh_keystore_authorize_blob(&store, tampered, found_ed->blob_len));

    /* Authorize by line with different comment (key material matches) */
    char alt_comment[256];
    snprintf(alt_comment, sizeof(alt_comment), "ssh-ed25519 %s different@host", VEC_ED25519_B64);
    assert(kira_ssh_keystore_authorize_line(&store, alt_comment));

    /* Direct duplicate add rejected */
    assert(kira_ssh_keystore_add(&store, found_ed) == KIRA_SSH_ERR_DUPLICATE);

    /* Capacity overflow test */
    kira_ssh_keystore_t full_store;
    kira_ssh_keystore_init(&full_store);
    for (size_t i = 0U; i < KIRA_SSH_MAX_KEYS + 1U; ++i) {
        uint8_t blob[64];
        uint8_t pk[32];
        memset(pk, (int)(i & 0xFFU), sizeof(pk));
        pk[0] = (uint8_t)(i >> 8);
        size_t blen = 0U;
        blen = append_ssh_str(blob, blen, (const uint8_t *)"ssh-ed25519", 11U);
        blen = append_ssh_str(blob, blen, pk, sizeof(pk));
        char b64[128];
        char kline[256];
        assert(kira_ssh_base64_encode(blob, blen, b64, sizeof(b64), true, NULL) == KIRA_SSH_OK);
        snprintf(kline, sizeof(kline), "ssh-ed25519 %s user%zu", b64, i);
        kira_ssh_key_t k;
        assert(kira_ssh_parse_key_line(kline, &k) == KIRA_SSH_OK);
        kira_ssh_err_t rc = kira_ssh_keystore_add(&full_store, &k);
        if (i < KIRA_SSH_MAX_KEYS) {
            assert(rc == KIRA_SSH_OK);
        } else {
            assert(rc == KIRA_SSH_ERR_OVERFLOW);
        }
    }
    assert(full_store.count == KIRA_SSH_MAX_KEYS);

    printf("[PASS] Multi-line authorized_keys, constant-time lookup, auth & overflow\n");
}

static void test_authorized_keys_file_io(void) {
    const char *tmp_path = "/tmp/kira_ssh_test_authorized_keys";
    FILE *fp = fopen(tmp_path, "wb");
    assert(fp != NULL);
    fprintf(fp, "# KiraOS file test\n%s\n%s\n", VEC_ED25519_LINE, VEC_ECDSA_LINE);
    fclose(fp);

    kira_ssh_keystore_t store;
    assert(kira_ssh_parse_authorized_keys_file(tmp_path, &store) == KIRA_SSH_OK);
    assert(store.count == 2U);
    assert(kira_ssh_keystore_find_by_fingerprint(&store, VEC_ED25519_FP) != NULL);
    assert(kira_ssh_keystore_find_by_fingerprint(&store, VEC_ECDSA_FP) != NULL);

    remove(tmp_path);

    assert(kira_ssh_parse_authorized_keys_file("/tmp/nonexistent_kira_ssh_keys_file", &store) == KIRA_SSH_ERR_IO);
    assert(strcmp(kira_ssh_err_str(KIRA_SSH_OK), "ok") == 0);
    assert(strcmp(kira_ssh_err_str(KIRA_SSH_ERR_BLOB), "invalid SSH key wire blob") == 0);

    printf("[PASS] File-based authorized_keys loading & I/O error handling\n");
}

int main(void) {
    printf("=== KiraOS v%s OpenSSH authorized_keys & Fingerprint Parser Tests ===\n",
           KIRA_SSH_VERSION);
    test_sha256_vectors();
    test_base64_vectors();
    test_parse_ed25519();
    test_parse_ecdsa_p256();
    test_parse_rsa_2048();
    test_malformed_and_adversarial();
    test_authorized_keys_keystore_and_lookup();
    test_authorized_keys_file_io();
    printf("ALL KIRA_SSH TESTS PASSED (8/8)\n");
    return 0;
}
