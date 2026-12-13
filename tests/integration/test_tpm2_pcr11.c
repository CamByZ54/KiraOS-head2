/*
 * KiraOS — Unit Tests for TPM 2.0 PCR-11 Rescue-Cap Builder & Prober
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_tpm2.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_pcr11_wire_format(void) {
    uint8_t digest[32];
    for (size_t i = 0; i < sizeof(digest); ++i) {
        digest[i] = (uint8_t)(0xA0u + i);
    }

    uint8_t buf[KIRA_TPM2_PCR11_EXTEND_CMD_SIZE];
    size_t len = 999u;
    int rc = kira_tpm2_build_pcr11_extend_cmd(digest, buf, sizeof(buf), &len);
    assert(rc == KIRA_TPM2_OK);
    assert(len == 65u);

    /* Expected 33-byte big-endian TPM2_CC_PCR_Extend prefix targeting PCR 11 */
    static const uint8_t expected_prefix[33] = {
        0x80, 0x02,             /* tag = TPM2_ST_SESSIONS (0x8002) */
        0x00, 0x00, 0x00, 0x41, /* commandSize = 65 (0x00000041) */
        0x00, 0x00, 0x01, 0x82, /* commandCode = TPM2_CC_PCR_Extend (0x00000182) */
        0x00, 0x00, 0x00, 0x0B, /* pcrHandle = PCR 11 (0x0000000B) */
        0x00, 0x00, 0x00, 0x09, /* authorizationSize = 9 */
        0x40, 0x00, 0x00, 0x09, /* sessionHandle = TPM_RS_PW (0x40000009) */
        0x00, 0x00,             /* nonceCaller.size = 0 */
        0x00,                   /* sessionAttributes = 0 */
        0x00, 0x00,             /* hmac.size = 0 (empty password) */
        0x00, 0x00, 0x00, 0x01, /* TPML_DIGEST_VALUES.count = 1 */
        0x00, 0x0B              /* hashAlg = TPM_ALG_SHA256 (0x000B) */
    };

    assert(memcmp(buf, expected_prefix, sizeof(expected_prefix)) == 0);
    assert(memcmp(buf + 33u, digest, 32u) == 0);
}

static void test_pcr11_bounds_and_null_guards(void) {
    uint8_t digest[32];
    memset(digest, 0x5Au, sizeof(digest));
    uint8_t buf[128];
    size_t len = 123u;

    assert(kira_tpm2_build_pcr11_extend_cmd(NULL, buf, sizeof(buf), &len) ==
           KIRA_TPM2_ERR_INVALID_ARG);
    assert(len == 0u);

    len = 123u;
    assert(kira_tpm2_build_pcr11_extend_cmd(digest, NULL, sizeof(buf), &len) ==
           KIRA_TPM2_ERR_INVALID_ARG);
    assert(len == 0u);

    assert(kira_tpm2_build_pcr11_extend_cmd(digest, buf, sizeof(buf), NULL) ==
           KIRA_TPM2_ERR_INVALID_ARG);

    len = 123u;
    assert(kira_tpm2_build_pcr11_extend_cmd(digest, buf, 0u, &len) ==
           KIRA_TPM2_ERR_BUF_TOO_SMALL);
    assert(len == 0u);

    len = 123u;
    assert(kira_tpm2_build_pcr11_extend_cmd(digest, buf, 64u, &len) ==
           KIRA_TPM2_ERR_BUF_TOO_SMALL);
    assert(len == 0u);

    assert(kira_tpm2_build_pcr11_extend_cmd(digest, buf, 65u, &len) ==
           KIRA_TPM2_OK);
    assert(len == 65u);
}

static void test_pcr11_exec_and_hardened_auth_bounds(void) {
    kira_tpm2_pcr_bank_t tpm;
    kira_tpm2_pcr_reset(&tpm);

    uint8_t cmd[128];
    uint8_t resp[128];

    int slen = kira_tpm2_build_startup(cmd, sizeof(cmd), TPM2_SU_CLEAR);
    assert(slen == 12);
    int rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)slen, resp, sizeof(resp));
    assert(rlen == 10);

    uint8_t cap_digest[32];
    kira_tpm2_sha256((const uint8_t *)"kiraos-pcr11-rescue-cap", 23u, cap_digest);

    size_t cmd_len = 0u;
    assert(kira_tpm2_build_pcr11_extend_cmd(cap_digest, cmd, sizeof(cmd), &cmd_len) ==
           KIRA_TPM2_OK);
    assert(cmd_len == 65u);

    rlen = kira_tpm2_exec_command(&tpm, cmd, cmd_len, resp, sizeof(resp));
    assert(rlen == 19);

    kira_tpm2_hdr_t rh;
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.tag == TPM2_ST_SESSIONS);
    assert(rh.code == TPM2_RC_SUCCESS);

    /* Verify PCR 11 = SHA256(0^32 || cap_digest), while neighbors remain zero */
    uint8_t combined[64];
    memset(combined, 0, 32u);
    memcpy(combined + 32u, cap_digest, 32u);
    uint8_t expected_pcr11[32];
    kira_tpm2_sha256(combined, sizeof(combined), expected_pcr11);

    uint8_t actual_pcr11[32];
    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));
    assert(kira_tpm2_pcr_read(&tpm, 11u, actual_pcr11) == KIRA_TPM2_OK);
    assert(memcmp(actual_pcr11, expected_pcr11, 32u) == 0);

    uint8_t neighbor[32];
    assert(kira_tpm2_pcr_read(&tpm, 10u, neighbor) == KIRA_TPM2_OK);
    assert(memcmp(neighbor, zeros, 32u) == 0);
    assert(kira_tpm2_pcr_read(&tpm, 12u, neighbor) == KIRA_TPM2_OK);
    assert(memcmp(neighbor, zeros, 32u) == 0);

    /* Hardening check: huge auth_sz (0xFFFFFFFF) must not wrap and must fail cleanly */
    cmd[14] = 0xFFu;
    cmd[15] = 0xFFu;
    cmd[16] = 0xFFu;
    cmd[17] = 0xFFu;
    rlen = kira_tpm2_exec_command(&tpm, cmd, cmd_len, resp, sizeof(resp));
    assert(rlen == 10);
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.code == KIRA_TPM2_RC_VALUE);
}

static void test_pcr11_prober_dev_and_missing_path(void) {
    uint8_t cap_digest[32];
    kira_tpm2_sha256((const uint8_t *)"kiraos-rescue-shell", 19u, cap_digest);

    /* Missing device path must fail cleanly with NOT_FOUND */
    uint32_t tpm_rc = 0u;
    assert(kira_tpm2_pcr11_probe_cap("/nonexistent/kira_tpmrm_missing", cap_digest, &tpm_rc) ==
           KIRA_TPM2_ERR_NOT_FOUND);
    assert(tpm_rc == KIRA_TPM2_RC_FAILURE);

    /* NULL digest must fail with INVALID_ARG */
    assert(kira_tpm2_pcr11_probe_cap("/nonexistent/kira_tpmrm_missing", NULL, &tpm_rc) ==
           KIRA_TPM2_ERR_INVALID_ARG);

    /* Loopback socketpair mock TPM2 responder */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        kira_tpm2_pcr_bank_t bank;
        kira_tpm2_pcr_reset(&bank);

        /* First request: bank not started -> TPM2_RC_INITIALIZE */
        for (int round = 0; round < 2; ++round) {
            if (round == 1) {
                bank.started = 1u;
            }
            uint8_t req[128];
            ssize_t n = read(sv[1], req, sizeof(req));
            if (n <= 0) {
                _exit(1);
            }
            uint8_t rsp[128];
            int rlen = kira_tpm2_exec_command(&bank, req, (size_t)n, rsp, sizeof(rsp));
            if (rlen <= 0) {
                _exit(2);
            }
            ssize_t w = write(sv[1], rsp, (size_t)rlen);
            if (w != (ssize_t)rlen) {
                _exit(3);
            }
        }
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    kira_tpm2_dev_t dev = { .fd = sv[0], .timeout_ms = 2000u };

    /* Round 0: uninitialized TPM returns TPM2_RC_INITIALIZE */
    tpm_rc = 0u;
    assert(kira_tpm2_pcr11_extend_dev(&dev, cap_digest, &tpm_rc) == KIRA_TPM2_ERR_IO);
    assert(tpm_rc == KIRA_TPM2_RC_INITIALIZE);

    /* Round 1: initialized TPM returns TPM2_RC_SUCCESS */
    tpm_rc = KIRA_TPM2_RC_FAILURE;
    assert(kira_tpm2_pcr11_extend_dev(&dev, cap_digest, &tpm_rc) == KIRA_TPM2_OK);
    assert(tpm_rc == KIRA_TPM2_RC_SUCCESS);

    kira_tpm2_dev_close(&dev);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    test_pcr11_wire_format();
    test_pcr11_bounds_and_null_guards();
    test_pcr11_exec_and_hardened_auth_bounds();
    test_pcr11_prober_dev_and_missing_path();
    printf("PASS: test_tpm2_pcr11 (PCR-11 extend wire packet, bounds/null guards, sw-TPM exec & device prober)\n");
    return 0;
}
