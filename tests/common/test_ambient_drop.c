#define _GNU_SOURCE

#include "kira_ambient_drop.h"
#include "kira_crypto.h"
#include "kira_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_failures = 0;

#define EXPECT(cond, msg)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            g_failures++;                                                     \
        }                                                                     \
    } while (0)

static void test_struct_and_constants(void)
{
    _Static_assert(sizeof(kira_drop_capsule_hdr_t) == 232U,
                   "kira_drop_capsule_hdr_t must be 232B");
    EXPECT(sizeof(kira_drop_capsule_hdr_t) == 232U,
           "kira_drop_capsule_hdr_t size == 232B");
    EXPECT(KIRA_UDS_FRAME_DROP_CAPSULE == 6U,
           "KIRA_UDS_FRAME_DROP_CAPSULE == 6U");
    EXPECT(KIRA_UDS_FRAME_INTENT_APPROVAL == 7U,
           "KIRA_UDS_FRAME_INTENT_APPROVAL == 7U");
}

static void test_origin_mime_validation(void)
{
    /* Mandatory security fix: untrusted text/uri-list MUST return -EACCES */
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/uri-list") == -EACCES,
           "untrusted text/uri-list rejected with -EACCES");

    /* Trusted local text/uri-list is allowed */
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "text/uri-list") == 0,
           "trusted local text/uri-list allowed");

    /* Safe text MIME types allowed from both origins */
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "text/plain") == 0,
           "trusted text/plain allowed");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/plain") == 0,
           "untrusted text/plain allowed");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "text/plain;charset=utf-8") == 0,
           "trusted text/plain;charset=utf-8 allowed");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/plain;charset=utf-8") == 0,
           "untrusted text/plain;charset=utf-8 allowed");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "text/markdown") == 0,
           "trusted text/markdown allowed");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/markdown") == 0,
           "untrusted text/markdown allowed");

    /* Disallowed MIME types and invalid inputs */
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, "application/octet-stream") == -EACCES,
           "disallowed MIME rejected");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_UNTRUSTED_EXT, "text/html") == -EACCES,
           "text/html rejected");
    EXPECT(kira_wldnd_validate_origin_mime(KIRA_PROV_TRUSTED_LOCAL, NULL) == -EINVAL,
           "NULL MIME rejected");
    EXPECT(kira_wldnd_validate_origin_mime(99U, "text/plain") == -EINVAL,
           "unknown origin rejected");
}

static void test_ingest_and_sealed_memfd(void)
{
    const uint8_t payload[] = "Hello from KiraAmbientDrop sealed memfd!";
    const size_t payload_len = sizeof(payload) - 1U;
    uint8_t expected_sha[32];
    kira_sha256(payload, payload_len, expected_sha);

    int memfd = -1;
    kira_drop_capsule_hdr_t hdr;

    /* Untrusted text/uri-list rejected during ingest */
    int rc = kira_ambient_drop_ingest_buf(payload, payload_len,
                                          KIRA_PROV_UNTRUSTED_EXT, "text/uri-list",
                                          10ULL, 5000ULL, &memfd, &hdr);
    EXPECT(rc == -EACCES, "ingest rejects untrusted text/uri-list with -EACCES");
    EXPECT(memfd == -1, "memfd remains -1 on failure");

    /* Empty and oversized payloads rejected */
    rc = kira_ambient_drop_ingest_buf(payload, 0U,
                                      KIRA_PROV_TRUSTED_LOCAL, "text/plain",
                                      10ULL, 5000ULL, &memfd, &hdr);
    EXPECT(rc == -EINVAL, "ingest rejects 0-byte payload");

    static uint8_t oversized[KIRA_DROP_MAX_PAYLOAD + 1U];
    oversized[0] = 'A';
    rc = kira_ambient_drop_ingest_buf(oversized, sizeof(oversized),
                                      KIRA_PROV_TRUSTED_LOCAL, "text/plain",
                                      10ULL, 5000ULL, &memfd, &hdr);
    EXPECT(rc == -EFBIG, "ingest rejects >256KiB payload");

    /* Valid ingest */
    rc = kira_ambient_drop_ingest_buf(payload, payload_len,
                                      KIRA_PROV_UNTRUSTED_EXT, "text/markdown",
                                      77ULL, 123456789ULL, &memfd, &hdr);
    EXPECT(rc == 0, "valid ingest succeeds");
    EXPECT(memfd >= 0, "valid ingest returns valid memfd");
    EXPECT(hdr.magic == KIRA_DROP_CAPSULE_MAGIC, "hdr.magic matches");
    EXPECT(hdr.version == KIRA_DROP_CAPSULE_VERSION, "hdr.version matches");
    EXPECT(hdr.session_epoch == 77ULL, "hdr.session_epoch matches");
    EXPECT(hdr.created_mono_ns == 123456789ULL, "hdr.created_mono_ns matches");
    EXPECT(hdr.origin_trust == KIRA_PROV_UNTRUSTED_EXT, "hdr.origin_trust matches");
    EXPECT(hdr.payload_len == (uint32_t)payload_len, "hdr.payload_len matches");
    EXPECT(strcmp(hdr.mime, "text/markdown") == 0, "hdr.mime matches");
    EXPECT(memcmp(hdr.capsule_sha256, expected_sha, 32U) == 0, "hdr.capsule_sha256 matches");

    /* Verify seals on memfd */
    int seals = fcntl(memfd, F_GET_SEALS);
    int req_seals = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL;
    EXPECT((seals & req_seals) == req_seals, "all four memfd seals applied");

    /* Sealed memfd write rejection (-EPERM) */
    const uint8_t tamper = 'Z';
    errno = 0;
    ssize_t wr = write(memfd, &tamper, 1U);
    int wr_rc = (wr < 0) ? -errno : 0;
    EXPECT(wr == -1 && wr_rc == -EPERM, "write to sealed memfd rejected with -EPERM");

    /* Rewound to 0 and readable */
    uint8_t buf[128];
    memset(buf, 0, sizeof(buf));
    ssize_t rd = read(memfd, buf, sizeof(buf));
    EXPECT(rd == (ssize_t)payload_len, "read from memfd returns full payload length");
    EXPECT(memcmp(buf, payload, payload_len) == 0, "read payload matches input");

    close(memfd);
}

static void test_intent_gate_hmac_and_arming(void)
{
    uint8_t key[32];
    for (size_t i = 0U; i < sizeof(key); ++i) {
        key[i] = (uint8_t)(0x31U + i);
    }

    kira_intent_approval_t req;
    memset(&req, 0, sizeof(req));
    kira_sha256((const uint8_t *)"capsule-data", 12U, req.capsule_sha256);
    kira_sha256((const uint8_t *)"{\"op\":\"open\"}", 13U, req.args_sha256);
    req.tool_id = 42U;
    req.session_epoch = 100ULL;
    req.shown_mono_ns = 2000000000ULL;
    req.approve_mono_ns = 2349999999ULL; /* 349,999,999 ns (< 350 ms) */
    req.exp_mono_ns = 10000000000ULL;
    req.input_serial = 555ULL;

    /* < 350 ms arming delay rejected with -EAGAIN */
    EXPECT(kira_intent_gate_sign(key, &req) == -EAGAIN,
           "<350ms arming delay rejected with -EAGAIN");

    /* Expired approval rejected */
    req.approve_mono_ns = 10000000001ULL;
    EXPECT(kira_intent_gate_sign(key, &req) == -ETIMEDOUT,
           "approve_mono_ns > exp_mono_ns rejected");

    /* Exact 350 ms arming delay succeeds */
    req.approve_mono_ns = 2350000000ULL;
    EXPECT(kira_intent_gate_sign(key, &req) == 0,
           "valid >=350ms sign succeeds");

    /* Valid verify succeeds */
    EXPECT(kira_intent_gate_verify(key, &req, 100ULL, 2500000000ULL) == 0,
           "valid verify succeeds");

    /* Wrong session epoch rejected */
    EXPECT(kira_intent_gate_verify(key, &req, 101ULL, 2500000000ULL) == -EACCES,
           "wrong epoch rejected");

    /* Expired now_ns rejected */
    EXPECT(kira_intent_gate_verify(key, &req, 100ULL, 10000000001ULL) == -ETIMEDOUT,
           "expired now_ns rejected");

    /* Tampered fields rejected */
    kira_intent_approval_t tampered = req;
    tampered.tool_id = 43U;
    EXPECT(kira_intent_gate_verify(key, &tampered, 100ULL, 2500000000ULL) == -EACCES,
           "tampered tool_id rejected");

    tampered = req;
    tampered.capsule_sha256[0] ^= 0x80U;
    EXPECT(kira_intent_gate_verify(key, &tampered, 100ULL, 2500000000ULL) == -EACCES,
           "tampered capsule_sha256 rejected");

    tampered = req;
    tampered.args_sha256[31] ^= 0x01U;
    EXPECT(kira_intent_gate_verify(key, &tampered, 100ULL, 2500000000ULL) == -EACCES,
           "tampered args_sha256 rejected");

    tampered = req;
    tampered.hmac_tag[15] ^= 0xFFU;
    EXPECT(kira_intent_gate_verify(key, &tampered, 100ULL, 2500000000ULL) == -EACCES,
           "tampered hmac_tag rejected");

    /* Wrong key rejected */
    uint8_t wrong_key[32];
    memcpy(wrong_key, key, sizeof(key));
    wrong_key[0] ^= 0x01U;
    EXPECT(kira_intent_gate_verify(wrong_key, &req, 100ULL, 2500000000ULL) == -EACCES,
           "wrong key rejected");
}

int main(void)
{
    test_struct_and_constants();
    test_origin_mime_validation();
    test_ingest_and_sealed_memfd();
    test_intent_gate_hmac_and_arming();
    EXPECT(kira_ambient_drop_selftest() == 0, "kira_ambient_drop_selftest() passes");

    if (g_failures != 0) {
        fprintf(stderr, "test_ambient_drop: %d failure(s)\n", g_failures);
        return 1;
    }

    printf("test_ambient_drop: ALL PASS\n");
    return 0;
}
