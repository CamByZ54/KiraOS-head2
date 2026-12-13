/*
 * KiraOS v2.6.0 — Unit Tests for TPM 2.0 Command/Response Framing Codec &
 * SHA-256 PCR Bank / Measured-Boot Event-Log Replay Verifier
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_tpm2.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void test_sha256_nist_vectors(void) {
    /* SHA-256("") */
    static const uint8_t exp_empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
        0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    /* SHA-256("abc") */
    static const uint8_t exp_abc[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };

    uint8_t out[32];
    kira_tpm2_sha256((const uint8_t *)"", 0u, out);
    assert(memcmp(out, exp_empty, 32u) == 0);

    kira_tpm2_sha256((const uint8_t *)"abc", 3u, out);
    assert(memcmp(out, exp_abc, 32u) == 0);
}

static void test_header_codec_big_endian(void) {
    uint8_t wire[16];
    kira_tpm2_hdr_t in = {
        .tag  = TPM2_ST_NO_SESSIONS,
        .size = 12u,
        .code = TPM2_CC_Startup
    };

    int n = kira_tpm2_hdr_encode(wire, sizeof(wire), &in);
    assert(n == 10);

    /* Verify exact big-endian wire bytes: 80 01 | 00 00 00 0C | 00 00 01 44 */
    static const uint8_t expected[10] = {
        0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x44
    };
    assert(memcmp(wire, expected, 10u) == 0);

    /* Truncated buffer must fail (header claims 12 bytes, only 10 given) */
    kira_tpm2_hdr_t out;
    assert(kira_tpm2_hdr_decode(wire, 10u, &out) == KIRA_TPM2_ERR_TRUNCATED);

    /* Full 12-byte buffer decodes cleanly */
    wire[10] = 0x00;
    wire[11] = 0x00;
    assert(kira_tpm2_hdr_decode(wire, 12u, &out) == KIRA_TPM2_OK);
    assert(out.tag == TPM2_ST_NO_SESSIONS);
    assert(out.size == 12u);
    assert(out.code == TPM2_CC_Startup);

    /* Invalid tag rejected */
    wire[0] = 0x99;
    assert(kira_tpm2_hdr_decode(wire, 12u, &out) == KIRA_TPM2_ERR_BAD_HEADER);

    /* Buffer too small rejected on encode */
    assert(kira_tpm2_hdr_encode(wire, 9u, &in) == KIRA_TPM2_ERR_BUF_TOO_SMALL);
}

static void test_command_builders_and_dispatcher(void) {
    kira_tpm2_pcr_bank_t tpm;
    kira_tpm2_pcr_reset(&tpm);

    uint8_t cmd[256];
    uint8_t resp[512];

    /* 1. Command before Startup must return TPM2_RC_INITIALIZE */
    int clen = kira_tpm2_build_get_random(cmd, sizeof(cmd), 16u);
    assert(clen == 12);
    int rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen == 10);
    kira_tpm2_hdr_t rh;
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.code == KIRA_TPM2_RC_INITIALIZE);

    /* 2. TPM2_Startup(TPM2_SU_CLEAR) */
    clen = kira_tpm2_build_startup(cmd, sizeof(cmd), TPM2_SU_CLEAR);
    assert(clen == 12);
    rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen == 10);
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.tag == TPM2_ST_NO_SESSIONS);
    assert(rh.code == TPM2_RC_SUCCESS);

    /* 3. TPM2_PCR_Extend on PCR 0 and PCR 7 */
    uint8_t d0[32], d7[32];
    kira_tpm2_sha256((const uint8_t *)"kiraos-uefi-crtm-v2.6", 21u, d0);
    kira_tpm2_sha256((const uint8_t *)"kiraos-secureboot-pk", 20u, d7);

    clen = kira_tpm2_build_pcr_extend(cmd, sizeof(cmd), 0u, d0);
    assert(clen == 65);
    rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen == 19);
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.tag == TPM2_ST_SESSIONS);
    assert(rh.code == TPM2_RC_SUCCESS);

    clen = kira_tpm2_build_pcr_extend(cmd, sizeof(cmd), 7u, d7);
    assert(clen == 65);
    rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen == 19);
    assert(kira_tpm2_hdr_decode(resp, (size_t)rlen, &rh) == KIRA_TPM2_OK);
    assert(rh.code == TPM2_RC_SUCCESS);

    /* 4. TPM2_PCR_Read for PCR 0 and PCR 7 (mask = (1<<0) | (1<<7)) */
    uint32_t mask = (1u << 0u) | (1u << 7u);
    clen = kira_tpm2_build_pcr_read(cmd, sizeof(cmd), mask);
    assert(clen == 20);
    rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen > 10);

    uint32_t upd_cnt = 0u, out_mask = 0u;
    uint8_t digests[4][32];
    int ndig = kira_tpm2_parse_pcr_read_resp(resp, (size_t)rlen,
                                             &upd_cnt, &out_mask, digests, 4u);
    assert(ndig == 2);
    assert(upd_cnt == 2u);
    assert(out_mask == mask);

    /* Verify PCR0 == SHA256(0^32 || d0) independently */
    uint8_t zero_concat[64];
    memset(zero_concat, 0, 32u);
    memcpy(zero_concat + 32u, d0, 32u);
    uint8_t expected_pcr0[32];
    kira_tpm2_sha256(zero_concat, 64u, expected_pcr0);
    assert(memcmp(digests[0], expected_pcr0, 32u) == 0);

    /* 5. TPM2_GetRandom(24) */
    clen = kira_tpm2_build_get_random(cmd, sizeof(cmd), 24u);
    assert(clen == 12);
    rlen = kira_tpm2_exec_command(&tpm, cmd, (size_t)clen, resp, sizeof(resp));
    assert(rlen == 10 + 2 + 24);
    uint8_t rnd[32];
    int nrnd = kira_tpm2_parse_get_random_resp(resp, (size_t)rlen, rnd, sizeof(rnd));
    assert(nrnd == 24);

    /* Ensure non-all-zero output */
    int nonzero = 0;
    for (int i = 0; i < 24; ++i) {
        if (rnd[i] != 0u) {
            nonzero = 1;
            break;
        }
    }
    assert(nonzero == 1);
}

static void test_pcr_bank_24_and_chaining(void) {
    kira_tpm2_pcr_bank_t bank;
    kira_tpm2_pcr_reset(&bank);

    uint8_t zeros[32];
    memset(zeros, 0, sizeof(zeros));

    /* All 24 banks start at all-zeros */
    for (uint32_t i = 0; i < KIRA_TPM2_PCR_COUNT; ++i) {
        uint8_t cur[32];
        assert(kira_tpm2_pcr_read(&bank, i, cur) == KIRA_TPM2_OK);
        assert(memcmp(cur, zeros, 32u) == 0);
        assert(bank.extend_count[i] == 0u);
    }

    /* Out-of-range PCR index rejected */
    assert(kira_tpm2_pcr_extend(&bank, 24u, zeros) == KIRA_TPM2_ERR_BAD_PCR);
    assert(kira_tpm2_pcr_read(&bank, 24u, zeros) == KIRA_TPM2_ERR_BAD_PCR);

    /* Chained extend on PCR 23: step1 then step2 */
    uint8_t m1[32], m2[32];
    kira_tpm2_sha256((const uint8_t *)"stage1", 6u, m1);
    kira_tpm2_sha256((const uint8_t *)"stage2", 6u, m2);

    assert(kira_tpm2_pcr_extend(&bank, 23u, m1) == KIRA_TPM2_OK);
    assert(kira_tpm2_pcr_extend(&bank, 23u, m2) == KIRA_TPM2_OK);
    assert(bank.extend_count[23] == 2u);

    /* Manual calculation of SHA256(SHA256(0^32 || m1) || m2) */
    uint8_t buf[64], p1[32], p2[32], actual[32];
    memset(buf, 0, 32u);
    memcpy(buf + 32u, m1, 32u);
    kira_tpm2_sha256(buf, 64u, p1);
    memcpy(buf, p1, 32u);
    memcpy(buf + 32u, m2, 32u);
    kira_tpm2_sha256(buf, 64u, p2);

    assert(kira_tpm2_pcr_read(&bank, 23u, actual) == KIRA_TPM2_OK);
    assert(memcmp(actual, p2, 32u) == 0);
}

static void test_measured_boot_replay_and_tamper_detection(void) {
    /* Simulate a 5-stage KiraOS Measured-Boot chain across PCR 0, 4, 7, 8 */
    static const char *const payloads[5] = {
        "CRTM-1.0.0-KiraOS-Firmware",
        "UEFI-SecureBoot-DB-v2.6",
        "KiraOS-Bootloader-EFI-Image",
        "KiraOS-Kernel-v2.6.0-Image",
        "KiraOS-Initramfs-dmverity-RootHash"
    };
    static const uint32_t pcrs[5] = { 0u, 7u, 4u, 8u, 8u };
    static const uint32_t ev_types[5] = {
        KIRA_TPM2_EV_S_CRTM_VERSION,
        KIRA_TPM2_EV_EFI_VARIABLE_BOOT,
        KIRA_TPM2_EV_EFI_BOOT_SERVICES_APPLICATION,
        KIRA_TPM2_EV_IPL,
        KIRA_TPM2_EV_IPL
    };

    kira_tpm2_pcr_bank_t golden;
    kira_tpm2_pcr_reset(&golden);

    kira_tpm2_event_t log[5];
    for (size_t i = 0; i < 5u; ++i) {
        size_t len = strlen(payloads[i]);
        log[i].pcr_index  = pcrs[i];
        log[i].event_type = ev_types[i];
        log[i].event_data = (const uint8_t *)payloads[i];
        log[i].event_size = len;
        kira_tpm2_sha256(log[i].event_data, len, log[i].digest);
        assert(kira_tpm2_pcr_extend(&golden, pcrs[i], log[i].digest) == KIRA_TPM2_OK);
    }

    /* 1. Clean event log replays identically and passes verification */
    kira_tpm2_replay_result_t res;
    int rc = kira_tpm2_replay_eventlog(log, 5u, &golden, 0u, &res);
    assert(rc == KIRA_TPM2_OK);
    assert(res.events_processed == 5u);
    assert(res.pcr_mask_mismatch == 0u);
    assert(res.first_bad_event == -1);

    /* 2. Tampered boot component (evil kernel image + updated digest): PCR 8 mismatch detected */
    kira_tpm2_event_t evil_kernel_log[5];
    memcpy(evil_kernel_log, log, sizeof(log));
    static const char evil_kernel[] = "KiraOS-Kernel-v2.6.0-ROOTKIT";
    evil_kernel_log[3].event_data = (const uint8_t *)evil_kernel;
    evil_kernel_log[3].event_size = strlen(evil_kernel);
    kira_tpm2_sha256(evil_kernel_log[3].event_data,
                     evil_kernel_log[3].event_size,
                     evil_kernel_log[3].digest);

    rc = kira_tpm2_replay_eventlog(evil_kernel_log, 5u, &golden, 0u, &res);
    assert(rc == KIRA_TPM2_ERR_TAMPERED);
    assert(res.pcr_mask_mismatch == (1u << 8u));
    assert(res.first_bad_event == -1);

    /* 3. Forged event log (payload modified without changing recorded digest): caught via first_bad_event */
    kira_tpm2_event_t forged_log[5];
    memcpy(forged_log, log, sizeof(log));
    forged_log[2].event_data = (const uint8_t *)"Tampered-Bootloader-Payload";
    forged_log[2].event_size = 27u;

    rc = kira_tpm2_replay_eventlog(forged_log, 5u, &golden, 0u, &res);
    assert(rc == KIRA_TPM2_ERR_TAMPERED);
    assert(res.first_bad_event == 2);
    assert(res.pcr_mask_mismatch == 0u);

    /* 4. Reordered events on PCR 8: SHA-256 extend is non-commutative, must fail */
    kira_tpm2_event_t reordered_log[5];
    memcpy(reordered_log, log, sizeof(log));
    reordered_log[3] = log[4];
    reordered_log[4] = log[3];

    rc = kira_tpm2_replay_eventlog(reordered_log, 5u, &golden, (1u << 8u), &res);
    assert(rc == KIRA_TPM2_ERR_TAMPERED);
    assert(res.pcr_mask_mismatch == (1u << 8u));
}


static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void test_tpm2_dev_and_tcg_eventlog(void) {
    /* 1. Nonexistent TPM device fails gracefully with non-colliding KIRA_TPM2_ERR_NOT_FOUND */
    kira_tpm2_dev_t dev;
    int rc = kira_tpm2_dev_open(&dev, "/dev/nonexistent_kira_tpmrm0");
    assert(rc == KIRA_TPM2_ERR_NOT_FOUND);
    assert(dev.fd == -1);
    kira_tpm2_dev_close(&dev);

    /* 2. Synthetic Spec ID Event03 + 1 TCG_PCR_EVENT2 SHA-256 entry */
    uint8_t blob[256];
    memset(blob, 0, sizeof(blob));
    size_t pos = 0;

    /* Legacy TCG_PCR_EVENT Spec ID Event03 header */
    put_le32(blob + pos, 0u); pos += 4;
    put_le32(blob + pos, KIRA_TPM2_EV_NO_ACTION); pos += 4;
    pos += 20; /* zero SHA-1 digest */
    put_le32(blob + pos, 16u); pos += 4;
    memcpy(blob + pos, "Spec ID Event03\0", 16u); pos += 16;

    /* TCG_PCR_EVENT2 record on PCR 7 */
    const uint8_t payload[] = "KiraOS-UKI-v0.1.0-alpha";
    size_t payload_len = sizeof(payload) - 1u;
    uint8_t dig[KIRA_TPM2_SHA256_SIZE];
    kira_tpm2_sha256(payload, payload_len, dig);

    put_le32(blob + pos, 7u); pos += 4;
    put_le32(blob + pos, KIRA_TPM2_EV_EFI_BOOT_SERVICES_APPLICATION); pos += 4;
    put_le32(blob + pos, 1u); pos += 4; /* 1 digest */
    put_le16(blob + pos, KIRA_TPM2_ALG_SHA256); pos += 2;
    memcpy(blob + pos, dig, KIRA_TPM2_SHA256_SIZE); pos += KIRA_TPM2_SHA256_SIZE;
    put_le32(blob + pos, (uint32_t)payload_len); pos += 4;
    memcpy(blob + pos, payload, payload_len); pos += payload_len;

    kira_tpm2_event_t parsed[4];
    size_t count = 0;
    rc = kira_tpm2_parse_tcg_eventlog(blob, pos, parsed, 4u, &count);
    assert(rc == KIRA_TPM2_OK);
    assert(count == 1u);
    assert(parsed[0].pcr_index == 7u);
    assert(memcmp(parsed[0].digest, dig, KIRA_TPM2_SHA256_SIZE) == 0);

    /* Replay parsed event into a golden bank */
    kira_tpm2_pcr_bank_t golden;
    kira_tpm2_pcr_reset(&golden);
    assert(kira_tpm2_pcr_extend(&golden, 7u, dig) == KIRA_TPM2_OK);
    kira_tpm2_replay_result_t rres;
    assert(kira_tpm2_replay_eventlog(parsed, count, &golden, (1u << 7u), &rres) == KIRA_TPM2_OK);

    /* 3. Truncated blob (1 byte short) must be rejected */
    rc = kira_tpm2_parse_tcg_eventlog(blob, pos - 1u, parsed, 4u, &count);
    assert(rc == KIRA_TPM2_ERR_TRUNCATED);
}

static void test_ev_no_action_skipped_and_replay_log_only(void) {
    static const char ev0_payload[] = "Spec ID Event03";
    static const char ev1_payload[] = "KiraOS-CRTM-v0.1.0-alpha";
    static const char ev2_payload[] = "StartupLocality=3";
    static const char ev3_payload[] = "KiraOS-Kernel-UKI";

    kira_tpm2_event_t events[4];
    memset(events, 0, sizeof(events));

    /* Event 0: EV_NO_ACTION with zero digest (must NOT be hashed or extended) */
    events[0].pcr_index  = 0u;
    events[0].event_type = KIRA_TPM2_EV_NO_ACTION;
    events[0].event_data = (const uint8_t *)ev0_payload;
    events[0].event_size = strlen(ev0_payload);

    /* Event 1: real measurement on PCR 0 */
    events[1].pcr_index  = 0u;
    events[1].event_type = KIRA_TPM2_EV_S_CRTM_VERSION;
    events[1].event_data = (const uint8_t *)ev1_payload;
    events[1].event_size = strlen(ev1_payload);
    kira_tpm2_sha256(events[1].event_data, events[1].event_size, events[1].digest);

    /* Event 2: EV_NO_ACTION with non-zero dummy digest (still MUST NOT extend PCR 0) */
    events[2].pcr_index  = 0u;
    events[2].event_type = KIRA_TPM2_EV_NO_ACTION;
    memset(events[2].digest, 0xAA, KIRA_TPM2_SHA256_SIZE);
    events[2].event_data = (const uint8_t *)ev2_payload;
    events[2].event_size = strlen(ev2_payload);

    /* Event 3: real measurement on PCR 7 */
    events[3].pcr_index  = 7u;
    events[3].event_type = KIRA_TPM2_EV_EFI_BOOT_SERVICES_APPLICATION;
    events[3].event_data = (const uint8_t *)ev3_payload;
    events[3].event_size = strlen(ev3_payload);
    kira_tpm2_sha256(events[3].event_data, events[3].event_size, events[3].digest);

    /* Golden bank has ONLY events[1] and events[3] extended */
    kira_tpm2_pcr_bank_t golden;
    kira_tpm2_pcr_reset(&golden);
    assert(kira_tpm2_pcr_extend(&golden, 0u, events[1].digest) == KIRA_TPM2_OK);
    assert(kira_tpm2_pcr_extend(&golden, 7u, events[3].digest) == KIRA_TPM2_OK);

    kira_tpm2_replay_result_t res;
    int rc = kira_tpm2_replay_eventlog(events, 4u, &golden, 0u, &res);
    assert(rc == KIRA_TPM2_OK);
    assert(res.events_processed == 4u);
    assert(res.replayed_bank.extend_count[0] == 1u);
    assert(res.replayed_bank.extend_count[7] == 1u);
    assert(res.pcr_mask_mismatch == 0u);
    assert(res.first_bad_event == -1);

    /* Offline / selftest replay without /dev/tpmrm0 */
    kira_tpm2_replay_result_t offline;
    rc = kira_tpm2_replay_log_only(events, 4u, &offline);
    assert(rc == KIRA_TPM2_OK);
    assert(offline.events_processed == 4u);
    assert(offline.pcr_mask_checked == 0u);
    assert(offline.pcr_mask_mismatch == 0u);
    assert(offline.first_bad_event == -1);
    assert(memcmp(offline.replayed_bank.pcrs[0], golden.pcrs[0], KIRA_TPM2_SHA256_SIZE) == 0);
    assert(memcmp(offline.replayed_bank.pcrs[7], golden.pcrs[7], KIRA_TPM2_SHA256_SIZE) == 0);

    /* Offline replay catches tampered payload on normal event */
    kira_tpm2_event_t tampered[4];
    memcpy(tampered, events, sizeof(events));
    tampered[3].event_data = (const uint8_t *)"Tampered-UKI";
    tampered[3].event_size = 12u;
    rc = kira_tpm2_replay_log_only(tampered, 4u, &offline);
    assert(rc == KIRA_TPM2_ERR_TAMPERED);
    assert(offline.first_bad_event == 3);

    /* Invalid args & bad PCR */
    assert(kira_tpm2_replay_log_only(events, 4u, NULL) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_replay_log_only(NULL, 1u, &offline) == KIRA_TPM2_ERR_INVALID_ARG);
    tampered[1].pcr_index = 24u;
    assert(kira_tpm2_replay_log_only(tampered, 4u, &offline) == KIRA_TPM2_ERR_BAD_PCR);
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec  = ms / 1000L;
    ts.tv_nsec = (ms % 1000L) * 1000000L;
    nanosleep(&ts, NULL);
}

static void test_dev_transceive_chunked_and_timeout(void) {
    /* 1. Chunked multi-read transceive across a UNIX socketpair */
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    uint8_t cmd[64];
    int clen = kira_tpm2_build_get_random(cmd, sizeof(cmd), 24u);
    assert(clen == 12);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        uint8_t rx[64];
        ssize_t n = read(sv[1], rx, sizeof(rx));
        if (n == clen) {
            kira_tpm2_pcr_bank_t swtpm;
            kira_tpm2_pcr_reset(&swtpm);
            swtpm.started = 1u;
            uint8_t tx[128];
            int tlen = kira_tpm2_exec_command(&swtpm, rx, (size_t)n, tx, sizeof(tx));
            if (tlen == 36) {
                /* Send response in 4 partial chunks spanning header and body */
                size_t chunks[4] = { 3u, 7u, 10u, 16u };
                size_t off = 0u;
                for (int i = 0; i < 4; ++i) {
                    ssize_t wr = write(sv[1], tx + off, chunks[i]);
                    (void)wr;
                    off += chunks[i];
                    sleep_ms(10L);
                }
            }
        }
        close(sv[1]);
        _exit(0);
    }

    close(sv[1]);
    kira_tpm2_dev_t dev = { .fd = sv[0], .timeout_ms = 1000u };
    uint8_t resp[128];
    size_t rlen = 0u;
    int rc = kira_tpm2_dev_transceive(&dev, cmd, (size_t)clen, resp, sizeof(resp), &rlen);
    assert(rc == KIRA_TPM2_OK);
    assert(rlen == 36u);
    uint8_t rnd[32];
    assert(kira_tpm2_parse_get_random_resp(resp, rlen, rnd, sizeof(rnd)) == 24);
    kira_tpm2_dev_close(&dev);
    int status = 0;
    waitpid(pid, &status, 0);

    /* 2. CLOCK_MONOTONIC timeout when peer stalls mid-header */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        uint8_t rx[64];
        ssize_t rr = read(sv[1], rx, sizeof(rx));
        (void)rr;
        static const uint8_t partial_hdr[4] = { 0x80, 0x01, 0x00, 0x00 };
        ssize_t wr = write(sv[1], partial_hdr, sizeof(partial_hdr));
        (void)wr;
        sleep_ms(300L);
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    dev.fd = sv[0];
    dev.timeout_ms = 80u;
    rc = kira_tpm2_dev_transceive(&dev, cmd, (size_t)clen, resp, sizeof(resp), &rlen);
    assert(rc == KIRA_TPM2_ERR_TIMEOUT);
    kira_tpm2_dev_close(&dev);
    waitpid(pid, &status, 0);

    /* 3. Premature EOF after 10-byte header claiming 36 bytes -> ERR_TRUNCATED */
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(sv[0]);
        uint8_t rx[64];
        ssize_t rr = read(sv[1], rx, sizeof(rx));
        (void)rr;
        static const uint8_t hdr_only[10] = {
            0x80, 0x01, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00
        };
        ssize_t wr = write(sv[1], hdr_only, sizeof(hdr_only));
        (void)wr;
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    dev.fd = sv[0];
    dev.timeout_ms = 500u;
    rc = kira_tpm2_dev_transceive(&dev, cmd, (size_t)clen, resp, sizeof(resp), &rlen);
    assert(rc == KIRA_TPM2_ERR_TRUNCATED);
    kira_tpm2_dev_close(&dev);
    waitpid(pid, &status, 0);
}


static void test_nv_antirollback_packet_encoding(void) {
    /* 1. Constants & packing helpers */
    assert(KIRA_TPM2_NV_ANTIRB_IDX == 0x01400401u);
    assert(KIRA_TPM2_CC_NV_READ == 0x0000014Eu);
    assert(KIRA_TPM2_CC_NV_WRITE == 0x00000137u);
    assert(KIRA_TPM2_CC_NV_WRITELOCK == 0x00000138u);

    uint32_t packed = KIRA_RB_PACK(0x1234u, 0x5678u);
    assert(packed == 0x12345678u);
    assert(KIRA_RB_KERNEL(packed) == 0x1234u);
    assert(KIRA_RB_PKG(packed) == 0x5678u);

    uint8_t buf[64];
    size_t len = 0u;

    /* 2. TPM2_NV_Read (35 bytes) exact big-endian wire encoding */
    assert(kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u, buf, sizeof(buf), &len) == KIRA_TPM2_OK);
    assert(len == 35u);
    static const uint8_t exp_read[35] = {
        0x80, 0x02,             /* tag = TPM2_ST_SESSIONS */
        0x00, 0x00, 0x00, 0x23, /* size = 35 */
        0x00, 0x00, 0x01, 0x4E, /* cc = TPM2_CC_NV_Read */
        0x01, 0x40, 0x04, 0x01, /* authHandle = NV index */
        0x01, 0x40, 0x04, 0x01, /* nvIndex */
        0x00, 0x00, 0x00, 0x09, /* authorizationSize = 9 */
        0x40, 0x00, 0x00, 0x09, /* sessionHandle = TPM_RS_PW */
        0x00, 0x00,             /* nonce.size = 0 */
        0x00,                   /* sessionAttributes = 0 */
        0x00, 0x00,             /* hmac.size = 0 */
        0x00, 0x04,             /* size = 4 */
        0x00, 0x00              /* offset = 0 */
    };
    assert(memcmp(buf, exp_read, sizeof(exp_read)) == 0);

    /* 3. TPM2_NV_Write (39 bytes) exact big-endian wire encoding */
    assert(kira_tpm2_build_nv_write(KIRA_TPM2_NV_ANTIRB_IDX, 0x00020007u, buf, sizeof(buf), &len) == KIRA_TPM2_OK);
    assert(len == 39u);
    static const uint8_t exp_write[39] = {
        0x80, 0x02,             /* tag = TPM2_ST_SESSIONS */
        0x00, 0x00, 0x00, 0x27, /* size = 39 */
        0x00, 0x00, 0x01, 0x37, /* cc = TPM2_CC_NV_Write */
        0x01, 0x40, 0x04, 0x01, /* authHandle */
        0x01, 0x40, 0x04, 0x01, /* nvIndex */
        0x00, 0x00, 0x00, 0x09, /* authorizationSize = 9 */
        0x40, 0x00, 0x00, 0x09, /* sessionHandle = TPM_RS_PW */
        0x00, 0x00,             /* nonce.size = 0 */
        0x00,                   /* sessionAttributes = 0 */
        0x00, 0x00,             /* hmac.size = 0 */
        0x00, 0x04,             /* data.size = 4 */
        0x00, 0x02, 0x00, 0x07, /* data = 0x00020007 */
        0x00, 0x00              /* offset = 0 */
    };
    assert(memcmp(buf, exp_write, sizeof(exp_write)) == 0);

    /* 4. TPM2_NV_WriteLock (31 bytes) exact big-endian wire encoding */
    assert(kira_tpm2_build_nv_writelock(KIRA_TPM2_NV_ANTIRB_IDX, buf, sizeof(buf), &len) == KIRA_TPM2_OK);
    assert(len == 31u);
    static const uint8_t exp_lock[31] = {
        0x80, 0x02,             /* tag = TPM2_ST_SESSIONS */
        0x00, 0x00, 0x00, 0x1F, /* size = 31 */
        0x00, 0x00, 0x01, 0x38, /* cc = TPM2_CC_NV_WriteLock */
        0x01, 0x40, 0x04, 0x01, /* authHandle */
        0x01, 0x40, 0x04, 0x01, /* nvIndex */
        0x00, 0x00, 0x00, 0x09, /* authorizationSize = 9 */
        0x40, 0x00, 0x00, 0x09, /* sessionHandle = TPM_RS_PW */
        0x00, 0x00,             /* nonce.size = 0 */
        0x00,                   /* sessionAttributes = 0 */
        0x00, 0x00              /* hmac.size = 0 */
    };
    assert(memcmp(buf, exp_lock, sizeof(exp_lock)) == 0);

    /* 5. Error paths: buffer too small and invalid arguments */
    assert(kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u, buf, 34u, &len) == KIRA_TPM2_ERR_BUF_TOO_SMALL);
    assert(kira_tpm2_build_nv_write(KIRA_TPM2_NV_ANTIRB_IDX, 1u, buf, 38u, &len) == KIRA_TPM2_ERR_BUF_TOO_SMALL);
    assert(kira_tpm2_build_nv_writelock(KIRA_TPM2_NV_ANTIRB_IDX, buf, 30u, &len) == KIRA_TPM2_ERR_BUF_TOO_SMALL);
    assert(kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 0u, buf, sizeof(buf), &len) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_build_nv_read(0u, 4u, buf, sizeof(buf), &len) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_build_nv_write(0u, 1u, buf, sizeof(buf), &len) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_build_nv_writelock(0u, buf, sizeof(buf), &len) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u, NULL, sizeof(buf), &len) == KIRA_TPM2_ERR_INVALID_ARG);
    assert(kira_tpm2_build_nv_read(KIRA_TPM2_NV_ANTIRB_IDX, 4u, buf, sizeof(buf), NULL) == KIRA_TPM2_ERR_INVALID_ARG);
}

static void test_nv_antirollback_mock_and_non_tpm(void) {
    /* 1. Non-TPM device ("nonexistent") degrades gracefully with tpm_present == false */
    uint32_t floor = 0xDEADBEEFu;
    bool present = true;
    int rc = kira_tpm2_nv_read_floor("nonexistent", &floor, &present);
    assert(rc == 0);
    assert(present == false);
    assert(floor == 0u);

    present = true;
    rc = kira_tpm2_nv_promote_and_lock("nonexistent", KIRA_RB_PACK(1u, 1u), &present);
    assert(rc == 0);
    assert(present == false);

    /* 2. "mock://nv" initial read returns floor == 0 and tpm_present == true */
    floor = 0xFFFFFFFFu;
    present = false;
    rc = kira_tpm2_nv_read_floor("mock://nv", &floor, &present);
    assert(rc == 0);
    assert(present == true);
    assert(floor == 0u);

    /* 3. Promote and WriteLock to (kernel=2, pkg=7) */
    uint32_t target = KIRA_RB_PACK(2u, 7u);
    present = false;
    rc = kira_tpm2_nv_promote_and_lock("mock://nv", target, &present);
    assert(rc == 0);
    assert(present == true);

    /* 4. Read back promoted floor */
    floor = 0u;
    present = false;
    rc = kira_tpm2_nv_read_floor("mock://nv", &floor, &present);
    assert(rc == 0);
    assert(present == true);
    assert(floor == target);
    assert(KIRA_RB_KERNEL(floor) == 2u);
    assert(KIRA_RB_PKG(floor) == 7u);

    /* 5. Downgrade denial (lower pkg or lower kernel) must fail with -EPERM */
    present = false;
    rc = kira_tpm2_nv_promote_and_lock("mock://nv", KIRA_RB_PACK(2u, 6u), &present);
    assert(rc == -EPERM);
    assert(present == true);

    present = false;
    rc = kira_tpm2_nv_promote_and_lock("mock://nv", KIRA_RB_PACK(1u, 99u), &present);
    assert(rc == -EPERM);
    assert(present == true);

    /* 6. Post-WriteLock write attempt (even higher version) denied with -EPERM */
    present = false;
    rc = kira_tpm2_nv_promote_and_lock("mock://nv", KIRA_RB_PACK(3u, 0u), &present);
    assert(rc == -EPERM);
    assert(present == true);

    /* Floor remains intact after denied writes */
    floor = 0u;
    rc = kira_tpm2_nv_read_floor("mock://nv", &floor, &present);
    assert(rc == 0);
    assert(present == true);
    assert(floor == target);

    /* 7. Invalid argument check */
    assert(kira_tpm2_nv_read_floor("mock://nv", NULL, &present) == KIRA_TPM2_ERR_INVALID_ARG);
}

int main(void) {
    test_sha256_nist_vectors();
    test_header_codec_big_endian();
    test_command_builders_and_dispatcher();
    test_pcr_bank_24_and_chaining();
    test_measured_boot_replay_and_tamper_detection();
    test_tpm2_dev_and_tcg_eventlog();
    test_ev_no_action_skipped_and_replay_log_only();
    test_dev_transceive_chunked_and_timeout();
    test_nv_antirollback_packet_encoding();
    test_nv_antirollback_mock_and_non_tpm();

    printf("PASS: test_tpm2 (SHA-256 vectors, TPM2 10B BE framing/commands, 24-bank PCR extend/read, Measured-Boot replay & tamper detection)\n");
    return 0;
}
