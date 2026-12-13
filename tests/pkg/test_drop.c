/*
 * KiraOS v1.3.0 — Unit Tests for KiraDrop P2P LAN File Transfer Protocol Engine
 *
 * Pure C11, 100% self-contained.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_drop.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void fill_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed;
    for (size_t i = 0U; i < len; ++i) {
        x = x * 1664525U + 1013904223U;
        buf[i] = (uint8_t)((x >> 16U) & 0xFFU);
    }
}

/* -------------------------------------------------------------------------
 * Test 1: IEEE 802.3 CRC32 Standard Vectors & Streaming API
 * ------------------------------------------------------------------------- */
static void test_crc32(void) {
    const uint8_t vec[] = "123456789";
    uint32_t c_empty = kira_drop_crc32(NULL, 0U);
    CHECK(c_empty == 0x00000000U, "CRC32 of empty buffer is 0x00000000");

    uint32_t c_vec = kira_drop_crc32(vec, 9U);
    CHECK(c_vec == 0xCBF43926U, "CRC32 of '123456789' matches 0xCBF43926");

    uint32_t stream = kira_drop_crc32_init();
    stream = kira_drop_crc32_update(stream, vec, 4U);
    stream = kira_drop_crc32_update(stream, vec + 4U, 5U);
    stream = kira_drop_crc32_final(stream);
    CHECK(stream == c_vec, "Streaming CRC32 matches one-shot CRC32");
}

/* -------------------------------------------------------------------------
 * Test 2: Filename Sanitization & Path Traversal Blocking
 * ------------------------------------------------------------------------- */
static void test_filename_sanitization(void) {
    char out[KIRA_DROP_MAX_FILENAME + 1U];

    const char *blocked[] = {
        "",
        "   ",
        ".",
        "..",
        "../secret.txt",
        "../../etc/passwd",
        "foo/../bar.txt",
        "subdir/file.txt",
        "/etc/shadow",
        "..\\windows\\system32\\cmd.exe",
        "dir\\nested.bin",
        "C:autoexec.bat",
        "D:\\evil.exe"
    };

    for (size_t i = 0U; i < sizeof(blocked) / sizeof(blocked[0]); ++i) {
        int rc = kira_drop_sanitize_filename(blocked[i], out, sizeof(out));
        CHECK(rc == KIRA_DROP_ERR_UNSAFE_FILENAME, "Blocks path traversal / unsafe path");
        CHECK(!kira_drop_is_filename_safe(blocked[i]), "is_filename_safe rejects unsafe path");
    }

    int rc = kira_drop_sanitize_filename("KiraOS_v1.3.0-release.tar.gz", out, sizeof(out));
    CHECK(rc == KIRA_DROP_OK, "Accepts clean filename");
    CHECK(strcmp(out, "KiraOS_v1.3.0-release.tar.gz") == 0, "Clean filename unchanged");
    CHECK(kira_drop_is_filename_safe(out), "Clean filename passes is_filename_safe");

    rc = kira_drop_sanitize_filename("  my:photo*2026?.png.  ", out, sizeof(out));
    CHECK(rc == KIRA_DROP_OK, "Sanitizes punctuation and trims spaces/trailing dots");
    CHECK(strcmp(out, "my_photo_2026_.png") == 0, "Punctuation replaced with '_' and dots trimmed");
    CHECK(kira_drop_is_filename_safe(out), "Sanitized output is safe");

    rc = kira_drop_sanitize_filename("CON.txt", out, sizeof(out));
    CHECK(rc == KIRA_DROP_OK, "Sanitizes Windows reserved device name");
    CHECK(strcmp(out, "_CON.txt") == 0, "Prefixes reserved device name with '_'");

    rc = kira_drop_sanitize_filename("nul", out, sizeof(out));
    CHECK(rc == KIRA_DROP_OK && strcmp(out, "_nul") == 0, "Prefixes lowercase reserved name 'nul'");

    rc = kira_drop_sanitize_filename("hello.txt", out, 4U);
    CHECK(rc == KIRA_DROP_ERR_BUFFER_TOO_SMALL, "Detects small output buffer");
}

/* -------------------------------------------------------------------------
 * Test 3: Binary Frame Encoder / Decoder & Wire Validation
 * ------------------------------------------------------------------------- */
static void test_frame_codec(void) {
    uint8_t payload[128];
    fill_pattern(payload, sizeof(payload), 0x1337U);

    kira_drop_frame_header_t in_hdr;
    memset(&in_hdr, 0, sizeof(in_hdr));
    in_hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    in_hdr.flags       = KIRA_DROP_FLAG_RESUME;
    in_hdr.transfer_id = 0xCAFEBABEU;
    in_hdr.offset      = 0x0000000100004000ULL;
    in_hdr.payload_len = (uint32_t)sizeof(payload);

    uint8_t wire[512];
    size_t written = 0U;
    int rc = kira_drop_frame_encode(&in_hdr, payload, wire, sizeof(wire), &written);
    CHECK(rc == KIRA_DROP_OK, "Frame encode succeeds");
    CHECK(written == KIRA_DROP_HEADER_SIZE + sizeof(payload), "Encoded frame size exact");

    kira_drop_frame_header_t out_hdr;
    const uint8_t *out_payload = NULL;
    size_t consumed = 0U;
    rc = kira_drop_frame_decode(wire, written, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_OK, "Frame decode succeeds");
    CHECK(consumed == written, "Consumed matches written");
    CHECK(out_hdr.magic == KIRA_DROP_MAGIC, "Decoded magic matches KDRP");
    CHECK(out_hdr.version == KIRA_DROP_PROTO_VERSION, "Decoded version matches");
    CHECK(out_hdr.type == (uint8_t)KIRA_DROP_FRAME_DATA, "Decoded type matches");
    CHECK(out_hdr.flags == KIRA_DROP_FLAG_RESUME, "Decoded flags match");
    CHECK(out_hdr.transfer_id == 0xCAFEBABEU, "Decoded transfer_id matches");
    CHECK(out_hdr.offset == 0x0000000100004000ULL, "Decoded 64-bit offset matches");
    CHECK(out_hdr.payload_len == sizeof(payload), "Decoded payload_len matches");
    CHECK(out_payload != NULL && memcmp(out_payload, payload, sizeof(payload)) == 0,
          "Decoded payload bytes match");

    /* Bit-flip in payload -> CRC32 mismatch */
    uint8_t bad_wire[512];
    memcpy(bad_wire, wire, written);
    bad_wire[KIRA_DROP_HEADER_SIZE + 17U] ^= 0x01U;
    rc = kira_drop_frame_decode(bad_wire, written, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_CRC_MISMATCH, "Bit-flip triggers CRC32 mismatch");

    /* Bad magic */
    memcpy(bad_wire, wire, written);
    bad_wire[0] = 0x00U;
    rc = kira_drop_frame_decode(bad_wire, written, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_BAD_MAGIC, "Corrupted magic rejected");

    /* Bad version */
    memcpy(bad_wire, wire, written);
    bad_wire[4] = 99U;
    rc = kira_drop_frame_decode(bad_wire, written, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_BAD_VERSION, "Unsupported version rejected");

    /* Bad type */
    memcpy(bad_wire, wire, written);
    bad_wire[5] = 0xFFU;
    rc = kira_drop_frame_decode(bad_wire, written, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_BAD_TYPE, "Invalid frame type rejected");

    /* Truncated frame */
    rc = kira_drop_frame_decode(wire, written - 1U, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_TRUNCATED, "Truncated payload rejected");
    rc = kira_drop_frame_decode(wire, KIRA_DROP_HEADER_SIZE - 1U, &out_hdr, &out_payload, &consumed);
    CHECK(rc == KIRA_DROP_ERR_TRUNCATED, "Truncated header rejected");

    /* Buffer too small */
    rc = kira_drop_frame_encode(&in_hdr, payload, wire, written - 1U, &written);
    CHECK(rc == KIRA_DROP_ERR_BUFFER_TOO_SMALL, "Encode rejects undersized buffer");
}

/* -------------------------------------------------------------------------
 * Test 4: State Machine Transition Matrix
 * ------------------------------------------------------------------------- */
static void test_state_machine_rules(void) {
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_IDLE, KIRA_DROP_STATE_OFFER),
          "IDLE -> OFFER allowed");
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_OFFER, KIRA_DROP_STATE_ACCEPTED),
          "OFFER -> ACCEPTED allowed");
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_OFFER, KIRA_DROP_STATE_REJECTED),
          "OFFER -> REJECTED allowed");
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_ACCEPTED, KIRA_DROP_STATE_TRANSFERRING),
          "ACCEPTED -> TRANSFERRING allowed");
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_TRANSFERRING, KIRA_DROP_STATE_COMPLETED),
          "TRANSFERRING -> COMPLETED allowed");
    CHECK(kira_drop_state_can_transition(KIRA_DROP_STATE_TRANSFERRING, KIRA_DROP_STATE_FAILED),
          "TRANSFERRING -> FAILED allowed");

    CHECK(!kira_drop_state_can_transition(KIRA_DROP_STATE_IDLE, KIRA_DROP_STATE_TRANSFERRING),
          "IDLE -> TRANSFERRING blocked");
    CHECK(!kira_drop_state_can_transition(KIRA_DROP_STATE_REJECTED, KIRA_DROP_STATE_ACCEPTED),
          "REJECTED is terminal");
    CHECK(!kira_drop_state_can_transition(KIRA_DROP_STATE_COMPLETED, KIRA_DROP_STATE_TRANSFERRING),
          "COMPLETED is terminal");
    CHECK(!kira_drop_state_can_transition(KIRA_DROP_STATE_FAILED, KIRA_DROP_STATE_OFFER),
          "FAILED is terminal");
}

/* -------------------------------------------------------------------------
 * Test 5: Full End-to-End AirDrop Transfer (OFFER -> ACCEPT -> DATA -> COMPLETE)
 * ------------------------------------------------------------------------- */
static void test_full_transfer(void) {
    const size_t file_size = 50000U;
    const uint32_t chunk_size = 4096U;
    uint8_t *src_data = (uint8_t *)malloc(file_size);
    uint8_t *dst_data = (uint8_t *)calloc(1U, file_size);
    CHECK(src_data != NULL && dst_data != NULL, "Allocate test file buffers");

    fill_pattern(src_data, file_size, 0x20261206U);
    uint32_t file_crc = kira_drop_crc32(src_data, file_size);

    kira_drop_session_t tx, rx;
    CHECK(kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 1001U, "KiraBook-Pro") == KIRA_DROP_OK,
          "Init sender session");
    CHECK(kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "KiraPhone") == KIRA_DROP_OK,
          "Init receiver session");

    uint8_t frame_buf[KIRA_DROP_HEADER_SIZE + 4096U];
    uint8_t reply_buf[256];
    size_t frame_len = 0U, reply_len = 0U, consumed = 0U;

    /* 1. Sender creates OFFER */
    int rc = kira_drop_sender_create_offer(&tx, "vacation_4k.mp4", file_size, chunk_size,
                                           true, file_crc, frame_buf, sizeof(frame_buf), &frame_len);
    CHECK(rc == KIRA_DROP_OK, "Sender creates OFFER");
    CHECK(tx.state == KIRA_DROP_STATE_OFFER, "Sender in OFFER state");

    /* 2. Receiver handles OFFER */
    rc = kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed);
    CHECK(rc == KIRA_DROP_OK && consumed == frame_len, "Receiver handles OFFER");
    CHECK(rx.state == KIRA_DROP_STATE_OFFER, "Receiver in OFFER state");
    CHECK(rx.transfer_id == 1001U, "Receiver adopted transfer_id");
    CHECK(strcmp(rx.filename, "vacation_4k.mp4") == 0, "Receiver parsed filename");
    CHECK(strcmp(rx.peer_name, "KiraBook-Pro") == 0, "Receiver parsed peer_name");
    CHECK(rx.total_size == file_size, "Receiver parsed total_size");

    /* 3. Receiver accepts OFFER from offset 0 */
    rc = kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len);
    CHECK(rc == KIRA_DROP_OK && rx.state == KIRA_DROP_STATE_ACCEPTED, "Receiver ACCEPTED");

    /* 4. Sender handles ACCEPT */
    rc = kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed);
    CHECK(rc == KIRA_DROP_OK && tx.state == KIRA_DROP_STATE_ACCEPTED, "Sender ACCEPTED");

    /* 5. Exchange DATA / ACK until COMPLETE */
    while (tx.bytes_transferred < tx.total_size) {
        size_t off = (size_t)tx.bytes_transferred;
        size_t to_send = file_size - off;
        if (to_send > chunk_size) {
            to_send = chunk_size;
        }
        rc = kira_drop_sender_next_chunk(&tx, src_data + off, to_send,
                                         frame_buf, sizeof(frame_buf), &frame_len);
        CHECK(rc == KIRA_DROP_OK, "Sender encodes DATA chunk");

        uint64_t rx_off = 0U;
        size_t rx_len = 0U;
        rc = kira_drop_receiver_handle_data(&rx, frame_buf, frame_len,
                                            dst_data + off, file_size - off,
                                            &rx_off, &rx_len,
                                            reply_buf, sizeof(reply_buf), &reply_len);
        CHECK(rc == KIRA_DROP_OK, "Receiver handles DATA chunk");
        CHECK(rx_off == off && rx_len == to_send, "Chunk offset and length match");

        rc = kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed);
        CHECK(rc == KIRA_DROP_OK, "Sender handles ACK/COMPLETE reply");
    }

    CHECK(rx.state == KIRA_DROP_STATE_COMPLETED, "Receiver reached COMPLETED");
    CHECK(tx.state == KIRA_DROP_STATE_COMPLETED, "Sender reached COMPLETED");
    CHECK(memcmp(src_data, dst_data, file_size) == 0, "Reconstructed file is byte-identical");
    CHECK(kira_drop_session_progress(&rx) == 100.0, "Receiver progress is 100.0%");

    char status[256];
    int sn = kira_drop_format_status(&rx, status, sizeof(status));
    CHECK(sn > 0 && strstr(status, "COMPLETED") != NULL && strstr(status, "vacation_4k.mp4") != NULL,
          "Status formatter outputs expected summary");

    free(src_data);
    free(dst_data);
}

/* -------------------------------------------------------------------------
 * Test 6: Resume Offset Tracking & Mid-Transfer CRC / Offset Recovery
 * ------------------------------------------------------------------------- */
static void test_resume_and_crc_recovery(void) {
    const size_t file_size = 25000U;
    const uint32_t chunk_size = 4096U;
    const uint64_t initial_resume = 12288U; /* 3 full chunks already on disk */

    uint8_t *src_data = (uint8_t *)malloc(file_size);
    uint8_t *dst_data = (uint8_t *)calloc(1U, file_size);
    fill_pattern(src_data, file_size, 0x99887766U);
    /* Pre-populate receiver's partial file up to initial_resume */
    memcpy(dst_data, src_data, (size_t)initial_resume);

    kira_drop_session_t tx, rx;
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 2002U, "NodeA");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "NodeB");

    uint8_t frame_buf[KIRA_DROP_HEADER_SIZE + 4096U];
    uint8_t reply_buf[256];
    size_t frame_len = 0U, reply_len = 0U, consumed = 0U;

    CHECK(kira_drop_sender_create_offer(&tx, "backup.img", file_size, chunk_size,
                                        false, 0U, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Create offer for resume test");
    CHECK(kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed) == KIRA_DROP_OK,
          "Receiver handles offer");

    /* Receiver accepts starting from initial_resume */
    CHECK(kira_drop_receiver_accept(&rx, initial_resume, reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver accepts with resume_offset=12288");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender handles ACCEPT with resume_offset");
    CHECK(tx.resume_offset == initial_resume && tx.bytes_transferred == initial_resume,
          "Sender synced to resume_offset=12288");

    /* Send first resumed chunk (12288..16384), then corrupt 1 bit on the wire! */
    size_t off = (size_t)tx.bytes_transferred;
    CHECK(kira_drop_sender_next_chunk(&tx, src_data + off, chunk_size,
                                      frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Sender builds chunk at 12288");
    frame_buf[KIRA_DROP_HEADER_SIZE + 42U] ^= 0x80U; /* Inject wire corruption */

    uint64_t rx_off = 0U;
    size_t rx_len = 0U;
    int rc = kira_drop_receiver_handle_data(&rx, frame_buf, frame_len,
                                            dst_data + off, file_size - off,
                                            &rx_off, &rx_len,
                                            reply_buf, sizeof(reply_buf), &reply_len);
    CHECK(rc == KIRA_DROP_ERR_CRC_MISMATCH, "Receiver detects corrupted chunk CRC32");
    CHECK(rx.crc_errors == 1U && rx.bytes_transferred == initial_resume,
          "Receiver increments crc_errors and holds offset");
    CHECK(reply_len == KIRA_DROP_HEADER_SIZE, "Receiver emits RESUME control frame");

    /* Sender handles RESUME frame -> rewinds to 12288 and increments retries */
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender processes RESUME frame");
    CHECK(tx.bytes_transferred == initial_resume && tx.retries == 1U,
          "Sender rewound offset to 12288 and recorded retry");

    /* Now finish transferring cleanly from 12288 to EOF */
    while (tx.bytes_transferred < tx.total_size) {
        off = (size_t)tx.bytes_transferred;
        size_t to_send = file_size - off;
        if (to_send > chunk_size) {
            to_send = chunk_size;
        }
        CHECK(kira_drop_sender_next_chunk(&tx, src_data + off, to_send,
                                          frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
              "Sender sends resumed chunk");
        CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len,
                                             dst_data + off, file_size - off,
                                             &rx_off, &rx_len,
                                             reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
              "Receiver accepts resumed chunk");
        CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
              "Sender handles ACK/COMPLETE");
    }

    CHECK(rx.state == KIRA_DROP_STATE_COMPLETED && tx.state == KIRA_DROP_STATE_COMPLETED,
          "Resumed transfer completed on both sides");
    CHECK(memcmp(src_data, dst_data, file_size) == 0,
          "Resumed file matches source byte-for-byte");

    free(src_data);
    free(dst_data);
}

/* -------------------------------------------------------------------------
 * Test 7: Rejection, Abort, Max-Retry Failure, Forged Traversal Offer & 0-Byte File
 * ------------------------------------------------------------------------- */
static void test_rejection_abort_and_security(void) {
    kira_drop_session_t tx, rx;
    uint8_t frame_buf[512];
    uint8_t reply_buf[256];
    size_t frame_len = 0U, reply_len = 0U, consumed = 0U;

    /* A. Rejection flow */
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 3003U, "Alice");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Bob");
    CHECK(kira_drop_sender_create_offer(&tx, "report.pdf", 1024U, 512U,
                                        false, 0U, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Offer created for rejection test");
    CHECK(kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed) == KIRA_DROP_OK,
          "Offer received");
    CHECK(kira_drop_receiver_reject(&rx, "Not enough space", reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver rejects offer");
    CHECK(rx.state == KIRA_DROP_STATE_REJECTED, "Receiver in REJECTED state");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender handles REJECT frame");
    CHECK(tx.state == KIRA_DROP_STATE_REJECTED, "Sender in REJECTED state");
    CHECK(strcmp(tx.fail_reason, "Not enough space") == 0, "Rejection reason propagated");

    /* B. Forged OFFER frame with path traversal filename rejected on wire */
    uint8_t evil_payload[64];
    memset(evil_payload, 0, sizeof(evil_payload));
    const char *evil_peer = "Mallory";
    const char *evil_name = "../../etc/passwd";
    size_t p_len = strlen(evil_peer);
    size_t n_len = strlen(evil_name);
    /* total_size=100, crc=0, chunk=512, peer_len, name_len */
    evil_payload[7]  = 100U;
    evil_payload[14] = 2U; /* 512 */
    evil_payload[17] = (uint8_t)p_len;
    evil_payload[19] = (uint8_t)n_len;
    memcpy(evil_payload + 20U, evil_peer, p_len);
    memcpy(evil_payload + 20U + p_len, evil_name, n_len);

    kira_drop_frame_header_t evil_hdr;
    memset(&evil_hdr, 0, sizeof(evil_hdr));
    evil_hdr.type        = (uint8_t)KIRA_DROP_FRAME_OFFER;
    evil_hdr.transfer_id = 666U;
    evil_hdr.offset      = 100U;
    evil_hdr.payload_len = (uint32_t)(20U + p_len + n_len);
    CHECK(kira_drop_frame_encode(&evil_hdr, evil_payload, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encoded forged OFFER frame");

    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Victim");
    CHECK(kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed) == KIRA_DROP_ERR_UNSAFE_FILENAME,
          "Receiver blocks forged path traversal OFFER");
    CHECK(rx.state == KIRA_DROP_STATE_IDLE, "Receiver remains IDLE after blocked OFFER");

    /* C. Max CRC retry exhaustion -> FAILED + ABORT */
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 4004U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    rx.max_retries = 2U;

    uint8_t chunk[64];
    fill_pattern(chunk, sizeof(chunk), 0x42U);
    kira_drop_sender_create_offer(&tx, "small.bin", sizeof(chunk), 64U,
                                  false, 0U, frame_buf, sizeof(frame_buf), &frame_len);
    kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed);
    kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len);
    kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed);
    kira_drop_sender_next_chunk(&tx, chunk, sizeof(chunk), frame_buf, sizeof(frame_buf), &frame_len);

    frame_buf[KIRA_DROP_HEADER_SIZE] ^= 0xFFU; /* Always corrupted */
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_CRC_MISMATCH,
          "1st corrupted chunk returns CRC mismatch");
    CHECK(rx.state == KIRA_DROP_STATE_ACCEPTED, "Still alive before max_retries");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_CRC_MISMATCH,
          "2nd corrupted chunk exhausts max_retries");
    CHECK(rx.state == KIRA_DROP_STATE_FAILED, "Receiver transitions to FAILED");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender processes ABORT from receiver");
    CHECK(tx.state == KIRA_DROP_STATE_FAILED, "Sender transitions to FAILED");

    /* D. Zero-byte file completes cleanly */
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 5005U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    CHECK(kira_drop_sender_create_offer(&tx, "empty.txt", 0U, 1024U,
                                        true, 0U, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Offer 0-byte file");
    CHECK(kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed) == KIRA_DROP_OK,
          "Receive 0-byte offer");
    CHECK(kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Accept 0-byte file");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender handles 0-byte accept");
    CHECK(kira_drop_sender_next_chunk(&tx, NULL, 0U, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Sender sends 0-byte final DATA frame");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver completes 0-byte file");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender handles 0-byte COMPLETE");
    CHECK(rx.state == KIRA_DROP_STATE_COMPLETED && tx.state == KIRA_DROP_STATE_COMPLETED,
          "0-byte file completed cleanly on both sides");

    /* E. Explicit abort */
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 6006U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    kira_drop_sender_create_offer(&tx, "cancel.zip", 4096U, 1024U,
                                  false, 0U, frame_buf, sizeof(frame_buf), &frame_len);
    kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed);
    kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len);
    kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed);
    CHECK(kira_drop_session_abort(&tx, "User cancelled", frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Sender aborts active session");
    CHECK(tx.state == KIRA_DROP_STATE_FAILED, "Sender FAILED after abort");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         NULL, 0U, NULL) == KIRA_DROP_ERR_ABORTED,
          "Receiver handles ABORT frame");
    CHECK(rx.state == KIRA_DROP_STATE_FAILED, "Receiver FAILED after sender abort");
}

/* -------------------------------------------------------------------------
 * Test 8: RFC-W19-T3-B Hardening (Dotfiles, Bidi, Reserved, Peer, openat,
 *         Retry-DoS, Transfer-ID/CRC Ordering, 0-Byte/Oversize DATA, CRC Reset)
 * ------------------------------------------------------------------------- */
static void test_rfc_w19_t3_b_hardening(void) {
    char out[KIRA_DROP_MAX_FILENAME + 1U];

    /* 1. Dotfile rejection */
    const char *dotfiles[] = {
        ".bashrc",
        "  .env  ",
        ".ssh",
        ".gitignore"
    };
    for (size_t i = 0U; i < sizeof(dotfiles) / sizeof(dotfiles[0]); ++i) {
        CHECK(!kira_drop_is_filename_safe(dotfiles[i]), "is_filename_safe rejects dotfile");
        CHECK(kira_drop_sanitize_filename(dotfiles[i], out, sizeof(out)) == KIRA_DROP_ERR_UNSAFE_FILENAME,
              "sanitize_filename rejects dotfile");
    }

    /* 2. UTF-8 Bidi override rejection (E2 80 AA..AE, E2 81 A6..A9) */
    const char *bidi_names[] = {
        "invoice\xE2\x80\xAEtxt.exe",
        "doc\xE2\x80\xAAname.pdf",
        "report\xE2\x80\xAC.doc",
        "file\xE2\x81\xA6test.txt",
        "file\xE2\x81\xA9test.txt"
    };
    for (size_t i = 0U; i < sizeof(bidi_names) / sizeof(bidi_names[0]); ++i) {
        CHECK(!kira_drop_is_filename_safe(bidi_names[i]), "is_filename_safe rejects UTF-8 Bidi override");
        CHECK(kira_drop_sanitize_filename(bidi_names[i], out, sizeof(out)) == KIRA_DROP_ERR_UNSAFE_FILENAME,
              "sanitize_filename rejects UTF-8 Bidi override");
    }

    /* 3. Reserved device names with trailing spaces before '.' */
    CHECK(!kira_drop_is_filename_safe("CON .txt"), "is_filename_safe rejects 'CON .txt'");
    CHECK(!kira_drop_is_filename_safe("COM1   .log"), "is_filename_safe rejects 'COM1   .log'");
    CHECK(kira_drop_sanitize_filename("CON .txt", out, sizeof(out)) == KIRA_DROP_OK,
          "sanitize_filename handles 'CON .txt'");
    CHECK(strcmp(out, "_CON .txt") == 0 && kira_drop_is_filename_safe(out),
          "sanitize_filename prefixes 'CON .txt' with '_'");
    CHECK(kira_drop_sanitize_filename("lpt9  .bin", out, sizeof(out)) == KIRA_DROP_OK &&
          strcmp(out, "_lpt9  .bin") == 0,
          "sanitize_filename prefixes 'lpt9  .bin' with '_'");

    /* 4. Control character sanitization in peer_name (init + wire OFFER) */
    kira_drop_session_t s_peer;
    CHECK(kira_drop_session_init(&s_peer, KIRA_DROP_ROLE_SENDER, 7001U,
                                 "\x1b[31mEvil\r\nPeer\x7f") == KIRA_DROP_OK,
          "Init session with control chars in peer_name");
    CHECK(strcmp(s_peer.peer_name, "[31mEvilPeer") == 0,
          "Control chars stripped from peer_name in session_init");

    CHECK(kira_drop_session_init(&s_peer, KIRA_DROP_ROLE_SENDER, 7002U,
                                 "\r\n\t\x07\x1b") == KIRA_DROP_OK,
          "Init session with control-only peer_name");
    CHECK(strcmp(s_peer.peer_name, "KiraPeer") == 0,
          "Control-only peer_name falls back to KiraPeer");

    /* Wire OFFER with control chars in peer_name */
    uint8_t offer_payload[64];
    memset(offer_payload, 0, sizeof(offer_payload));
    const char *ctrl_peer = "Mallory\r\n\x1b[2J";
    const char *ok_name = "hello.txt";
    size_t cp_len = strlen(ctrl_peer);
    size_t on_len = strlen(ok_name);
    offer_payload[7]  = 64U;
    offer_payload[15] = 64U;
    offer_payload[17] = (uint8_t)cp_len;
    offer_payload[19] = (uint8_t)on_len;
    memcpy(offer_payload + 20U, ctrl_peer, cp_len);
    memcpy(offer_payload + 20U + cp_len, ok_name, on_len);

    kira_drop_frame_header_t ohdr;
    memset(&ohdr, 0, sizeof(ohdr));
    ohdr.type        = (uint8_t)KIRA_DROP_FRAME_OFFER;
    ohdr.transfer_id = 7003U;
    ohdr.offset      = 64U;
    ohdr.payload_len = (uint32_t)(20U + cp_len + on_len);

    uint8_t frame_buf[512];
    uint8_t reply_buf[256];
    size_t frame_len = 0U, reply_len = 0U, consumed = 0U;
    CHECK(kira_drop_frame_encode(&ohdr, offer_payload, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encode OFFER with control-char peer_name");
    kira_drop_session_t rx_peer;
    kira_drop_session_init(&rx_peer, KIRA_DROP_ROLE_RECEIVER, 0U, "Victim");
    CHECK(kira_drop_receiver_handle_offer(&rx_peer, frame_buf, frame_len, &consumed) == KIRA_DROP_OK,
          "Receiver accepts OFFER and sanitizes peer_name");
    CHECK(strcmp(rx_peer.peer_name, "Mallory[2J") == 0,
          "Control chars stripped from wire peer_name");

    /* 5. kira_drop_open_recv_file() with openat(O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0600) */
    const char *test_dir = "./build/kira_drop_recv_test";
    (void)mkdir("./build", 0700);
    (void)mkdir(test_dir, 0700);
    int dirfd = open(test_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "Opened test receive directory");
    if (dirfd >= 0) {
        int fd = -1;
        CHECK(kira_drop_open_recv_file(dirfd, NULL, &fd) == KIRA_DROP_ERR_INVALID_ARG,
              "open_recv_file rejects NULL filename");
        CHECK(kira_drop_open_recv_file(dirfd, "ok.bin", NULL) == KIRA_DROP_ERR_INVALID_ARG,
              "open_recv_file rejects NULL out_fd");
        CHECK(kira_drop_open_recv_file(-99, "ok.bin", &fd) == KIRA_DROP_ERR_INVALID_ARG,
              "open_recv_file rejects invalid dirfd");
        CHECK(kira_drop_open_recv_file(dirfd, ".bashrc", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file rejects dotfile");
        CHECK(kira_drop_open_recv_file(dirfd, "../escape.bin", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file rejects path traversal");
        CHECK(kira_drop_open_recv_file(dirfd, "CON .txt", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file rejects reserved name with space");

        /* Create a clean file and verify 0600 + FD_CLOEXEC */
        (void)unlinkat(dirfd, "safe_recv.bin", 0);
        CHECK(kira_drop_open_recv_file(dirfd, "safe_recv.bin", &fd) == KIRA_DROP_OK && fd >= 0,
              "open_recv_file creates safe_recv.bin");
        if (fd >= 0) {
            struct stat st;
            CHECK(fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0600,
                  "open_recv_file sets mode 0600");
            int fdflags = fcntl(fd, F_GETFD);
            CHECK(fdflags >= 0 && (fdflags & FD_CLOEXEC) != 0,
                  "open_recv_file sets FD_CLOEXEC");
            close(fd);
        }

        /* Duplicate open must fail (O_EXCL) */
        fd = -1;
        CHECK(kira_drop_open_recv_file(dirfd, "safe_recv.bin", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file refuses to overwrite existing file (O_EXCL)");

        /* Symlink (both dangling and existing target) must fail (O_NOFOLLOW | O_EXCL) */
        (void)unlinkat(dirfd, "sym_link.bin", 0);
        CHECK(symlinkat("safe_recv.bin", dirfd, "sym_link.bin") == 0, "Created symlink to existing file");
        fd = -1;
        CHECK(kira_drop_open_recv_file(dirfd, "sym_link.bin", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file blocks symlink to existing file");

        (void)unlinkat(dirfd, "dangling_link.bin", 0);
        CHECK(symlinkat("nonexistent_target.bin", dirfd, "dangling_link.bin") == 0,
              "Created dangling symlink");
        fd = -1;
        CHECK(kira_drop_open_recv_file(dirfd, "dangling_link.bin", &fd) == KIRA_DROP_ERR_UNSAFE_FILENAME && fd == -1,
              "open_recv_file blocks dangling symlink");

        (void)unlinkat(dirfd, "safe_recv.bin", 0);
        (void)unlinkat(dirfd, "sym_link.bin", 0);
        (void)unlinkat(dirfd, "dangling_link.bin", 0);
        close(dirfd);
    }
    (void)rmdir(test_dir);

    /* 6. sender_handle_frame(): RESUME retry-DoS limit -> KIRA_DROP_ERR_ABORTED */
    kira_drop_session_t tx, rx;
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 8001U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    tx.max_retries = 2U;

    kira_drop_sender_create_offer(&tx, "retry_dos.bin", 256U, 64U,
                                  false, 0U, frame_buf, sizeof(frame_buf), &frame_len);
    kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed);
    kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len);
    kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed);

    kira_drop_frame_header_t rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    rhdr.type        = (uint8_t)KIRA_DROP_FRAME_RESUME;
    rhdr.flags       = KIRA_DROP_FLAG_RESUME;
    rhdr.transfer_id = 8001U;
    rhdr.offset      = 0U;
    rhdr.payload_len = 0U;
    CHECK(kira_drop_frame_encode(&rhdr, NULL, reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Encode RESUME frame");

    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "1st RESUME accepted below max_retries");
    CHECK(tx.retries == 1U && tx.state == KIRA_DROP_STATE_ACCEPTED,
          "Sender still active after 1st RESUME");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_ERR_ABORTED,
          "2nd RESUME reaches max_retries and returns KIRA_DROP_ERR_ABORTED");
    CHECK(tx.state == KIRA_DROP_STATE_FAILED && tx.last_error == KIRA_DROP_ERR_ABORTED,
          "Sender transitions to FAILED on RESUME retry exhaustion");

    /* 7. receiver_handle_data(): transfer_id checked BEFORE crc_errors++,
     *    offset mismatch max_retries, 0-byte DATA when remaining > 0, payload_len > chunk_size */
    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 8002U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    rx.max_retries = 2U;

    uint8_t data_payload[128];
    fill_pattern(data_payload, sizeof(data_payload), 0xABCDU);
    kira_drop_sender_create_offer(&tx, "rx_hard.bin", 128U, 64U,
                                  false, 0U, frame_buf, sizeof(frame_buf), &frame_len);
    kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed);
    kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len);

    /* 7a. Spoofed transfer_id with bad CRC must NOT increment rx.crc_errors */
    kira_drop_frame_header_t spoof_hdr;
    memset(&spoof_hdr, 0, sizeof(spoof_hdr));
    spoof_hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    spoof_hdr.transfer_id = 99999U; /* wrong transfer_id */
    spoof_hdr.offset      = 0U;
    spoof_hdr.payload_len = 64U;
    CHECK(kira_drop_frame_encode(&spoof_hdr, data_payload, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encode spoofed DATA frame");
    frame_buf[KIRA_DROP_HEADER_SIZE + 3U] ^= 0xFFU; /* corrupt CRC */

    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_TRANSFER_ID_MISMATCH,
          "Bad-CRC frame with wrong transfer_id returns TRANSFER_ID_MISMATCH");
    CHECK(rx.crc_errors == 0U && rx.state == KIRA_DROP_STATE_ACCEPTED,
          "Wrong transfer_id does not increment crc_errors or fail session");

    /* 7b. Reject 0-byte DATA when remaining > 0 */
    kira_drop_frame_header_t zero_hdr;
    memset(&zero_hdr, 0, sizeof(zero_hdr));
    zero_hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    zero_hdr.transfer_id = 8002U;
    zero_hdr.offset      = 0U;
    zero_hdr.payload_len = 0U;
    CHECK(kira_drop_frame_encode(&zero_hdr, NULL, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encode 0-byte DATA frame");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_INVALID_ARG,
          "Receiver rejects 0-byte DATA when remaining > 0");
    CHECK(rx.bytes_transferred == 0U, "Offset unchanged after 0-byte DATA rejection");

    /* 7c. Reject payload_len > chunk_size (chunk_size=64, payload_len=128) */
    kira_drop_frame_header_t big_hdr;
    memset(&big_hdr, 0, sizeof(big_hdr));
    big_hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    big_hdr.transfer_id = 8002U;
    big_hdr.offset      = 0U;
    big_hdr.payload_len = 128U;
    CHECK(kira_drop_frame_encode(&big_hdr, data_payload, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encode oversized DATA frame");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_CHUNK_TOO_LARGE,
          "Receiver rejects DATA with payload_len > chunk_size");

    /* 7d. Offset mismatch max_retries enforcement */
    kira_drop_frame_header_t off_hdr;
    memset(&off_hdr, 0, sizeof(off_hdr));
    off_hdr.type        = (uint8_t)KIRA_DROP_FRAME_DATA;
    off_hdr.transfer_id = 8002U;
    off_hdr.offset      = 64U; /* expected 0 */
    off_hdr.payload_len = 64U;
    CHECK(kira_drop_frame_encode(&off_hdr, data_payload, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Encode mismatched-offset DATA frame");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_OFFSET_MISMATCH,
          "1st offset mismatch returns OFFSET_MISMATCH");
    CHECK(rx.retries == 1U && rx.state == KIRA_DROP_STATE_ACCEPTED,
          "Receiver still alive after 1st offset mismatch");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, NULL, 0U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_ERR_OFFSET_MISMATCH,
          "2nd offset mismatch exhausts max_retries");
    CHECK(rx.retries == 2U && rx.state == KIRA_DROP_STATE_FAILED,
          "Receiver transitions to FAILED after offset mismatch exhaustion");

    /* 8. kira_drop_session_request_resume(..., 0, ...) resets running_crc_state */
    uint8_t full_file[128];
    uint8_t recv_file[128];
    fill_pattern(full_file, sizeof(full_file), 0x55AA1234U);
    memset(recv_file, 0, sizeof(recv_file));
    uint32_t expected_crc = kira_drop_crc32(full_file, sizeof(full_file));

    kira_drop_session_init(&tx, KIRA_DROP_ROLE_SENDER, 8003U, "Tx");
    kira_drop_session_init(&rx, KIRA_DROP_ROLE_RECEIVER, 0U, "Rx");
    CHECK(kira_drop_sender_create_offer(&tx, "crc_reset.bin", sizeof(full_file), 64U,
                                        true, expected_crc, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Offer file with whole-file CRC32");
    CHECK(kira_drop_receiver_handle_offer(&rx, frame_buf, frame_len, &consumed) == KIRA_DROP_OK,
          "Receiver handles CRC-reset offer");
    CHECK(kira_drop_receiver_accept(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver accepts CRC-reset offer");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender handles CRC-reset accept");

    /* Transfer first 64-byte chunk so running_crc_state is mutated */
    CHECK(kira_drop_sender_next_chunk(&tx, full_file, 64U, frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
          "Sender sends first 64B chunk");
    CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len, recv_file, 64U, NULL, NULL,
                                         reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver accepts first 64B chunk");
    CHECK(rx.running_crc_state != kira_drop_crc32_init(),
          "running_crc_state changed after first chunk");

    /* Request resume from offset 0 -> must reset running_crc_state */
    CHECK(kira_drop_session_request_resume(&rx, 0U, reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
          "Receiver requests resume from offset 0");
    CHECK(rx.running_crc_state == kira_drop_crc32_init(),
          "running_crc_state reset to crc32_init on resume_offset == 0");
    CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
          "Sender processes RESUME(0)");

    /* Now transfer both chunks cleanly from offset 0 and verify whole-file CRC passes */
    for (size_t off = 0U; off < sizeof(full_file); off += 64U) {
        CHECK(kira_drop_sender_next_chunk(&tx, full_file + off, 64U,
                                          frame_buf, sizeof(frame_buf), &frame_len) == KIRA_DROP_OK,
              "Sender resends chunk after RESUME(0)");
        CHECK(kira_drop_receiver_handle_data(&rx, frame_buf, frame_len,
                                             recv_file + off, sizeof(recv_file) - off, NULL, NULL,
                                             reply_buf, sizeof(reply_buf), &reply_len) == KIRA_DROP_OK,
              "Receiver accepts resent chunk after RESUME(0)");
        CHECK(kira_drop_sender_handle_frame(&tx, reply_buf, reply_len, &consumed) == KIRA_DROP_OK,
              "Sender handles ACK/COMPLETE after RESUME(0)");
    }
    CHECK(rx.state == KIRA_DROP_STATE_COMPLETED && tx.state == KIRA_DROP_STATE_COMPLETED,
          "Transfer completes with valid whole-file CRC32 after RESUME(0)");
    CHECK(memcmp(full_file, recv_file, sizeof(full_file)) == 0,
          "File matches byte-for-byte after RESUME(0)");
}

int main(void) {
    test_crc32();
    test_filename_sanitization();
    test_frame_codec();
    test_state_machine_rules();
    test_full_transfer();
    test_resume_and_crc_recovery();
    test_rejection_abort_and_security();
    test_rfc_w19_t3_b_hardening();

    printf("KiraDrop v%s test suite: %d passed, %d failed\n",
           KIRA_DROP_VERSION, g_pass, g_fail);
    return (g_fail == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
