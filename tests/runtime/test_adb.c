#include "kira_adb.h"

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
                __FILE__, __LINE__, _e, kira_adb_strerror(_e),                \
                _a, kira_adb_strerror(_a));                                   \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_U32(expected, actual) do {                                  \
    uint32_t _e = (uint32_t)(expected);                                       \
    uint32_t _a = (uint32_t)(actual);                                         \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected 0x%08X, got 0x%08X\n",        \
                __FILE__, __LINE__, _e, _a);                                  \
        g_tests_failed++;                                                     \
    }                                                                         \
} while (0)

#define ASSERT_EQ_SIZE(expected, actual) do {                                 \
    size_t _e = (size_t)(expected);                                           \
    size_t _a = (size_t)(actual);                                             \
    g_tests_run++;                                                            \
    if (_e != _a) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: expected %zu, got %zu\n",              \
                __FILE__, __LINE__, _e, _a);                                  \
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

/* -------------------------------------------------------------------------
 * 1. Command Identifiers, Names, and Magic Verification
 * ------------------------------------------------------------------------- */
static void test_command_constants_and_magic(void) {
    struct {
        uint32_t    cmd;
        const char *name;
        uint32_t    expected_magic;
    } cases[] = {
        { KIRA_ADB_CMD_CNXN, "CNXN", 0x4E584E43U ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_AUTH, "AUTH", 0x48545541U ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_OPEN, "OPEN", 0x4E45504FU ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_OKAY, "OKAY", 0x59414B4FU ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_WRTE, "WRTE", 0x45545257U ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_CLSE, "CLSE", 0x45534C43U ^ 0xFFFFFFFFU },
        { KIRA_ADB_CMD_SYNC, "SYNC", 0x434E5953U ^ 0xFFFFFFFFU }
    };

    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        ASSERT_TRUE(kira_adb_command_is_valid(cases[i].cmd));
        ASSERT_EQ_STR(cases[i].name, kira_adb_command_name(cases[i].cmd));
        ASSERT_EQ_U32(cases[i].expected_magic, kira_adb_command_magic(cases[i].cmd));

        /* Verify exact little-endian ASCII wire bytes */
        uint8_t hdr_bytes[KIRA_ADB_HEADER_SIZE];
        kira_adb_header_t hdr;
        ASSERT_EQ_INT(KIRA_ADB_OK,
                      kira_adb_header_init(&hdr, cases[i].cmd, 0U, 0U, NULL, 0U));
        ASSERT_EQ_INT(KIRA_ADB_OK, kira_adb_encode_header(&hdr, hdr_bytes));
        ASSERT_TRUE(memcmp(hdr_bytes, cases[i].name, 4U) == 0);
    }

    ASSERT_TRUE(!kira_adb_command_is_valid(0x00000000U));
    ASSERT_TRUE(!kira_adb_command_is_valid(0xDEADBEEFU));
    ASSERT_EQ_STR("UNKNOWN", kira_adb_command_name(0x12345678U));
}

/* -------------------------------------------------------------------------
 * 2. Wire-Level Little-Endian Layout & Unsigned Byte-Sum Checksum Vector
 * ------------------------------------------------------------------------- */
static void test_exact_wire_bytes_and_checksum(void) {
    /* Payload: "host::" -> 0x68+0x6F+0x73+0x74+0x3A+0x3A = 0x00000232 (562) */
    const uint8_t payload[] = { 'h', 'o', 's', 't', ':', ':' };
    ASSERT_EQ_U32(562U, kira_adb_checksum(payload, sizeof(payload)));
    ASSERT_EQ_U32(0U, kira_adb_checksum(NULL, 0U));
    ASSERT_EQ_U32(0U, kira_adb_checksum(payload, 0U));

    /* Checksum with high-bit bytes (> 0x7F) must treat bytes as unsigned */
    const uint8_t high_bytes[] = { 0xFFU, 0x80U, 0xFEU, 0x01U };
    ASSERT_EQ_U32(0xFFU + 0x80U + 0xFEU + 0x01U,
                  kira_adb_checksum(high_bytes, sizeof(high_bytes)));

    /* Encode CNXN(0x01000000, 0x00040000, "host::") and check exact 30 bytes */
    uint8_t wire[64];
    size_t written = 0U;
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_cnxn(KIRA_ADB_VERSION, KIRA_ADB_MAXDATA_DEFAULT,
                                      "host::", wire, sizeof(wire), &written));
    ASSERT_EQ_SIZE(30U, written);

    const uint8_t expected[30] = {
        /* command = "CNXN" (0x4E584E43 LE) */
        0x43, 0x4E, 0x58, 0x4E,
        /* arg0 = 0x01000000 LE */
        0x00, 0x00, 0x00, 0x01,
        /* arg1 = 0x00040000 (262144) LE */
        0x00, 0x00, 0x04, 0x00,
        /* data_length = 6 LE */
        0x06, 0x00, 0x00, 0x00,
        /* data_check = 562 (0x00000232) LE */
        0x32, 0x02, 0x00, 0x00,
        /* magic = CNXN ^ 0xFFFFFFFF = 0xB1A7B1BC LE */
        0xBC, 0xB1, 0xA7, 0xB1,
        /* payload = "host::" */
        'h', 'o', 's', 't', ':', ':'
    };
    ASSERT_TRUE(memcmp(wire, expected, sizeof(expected)) == 0);

    kira_adb_message_t msg;
    size_t consumed = 0U;
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(wire, written, KIRA_ADB_MAXDATA_DEFAULT,
                                        &msg, &consumed));
    ASSERT_EQ_SIZE(30U, consumed);
    ASSERT_EQ_U32(KIRA_ADB_CMD_CNXN, msg.header.command);
    ASSERT_EQ_U32(KIRA_ADB_VERSION, msg.header.arg0);
    ASSERT_EQ_U32(KIRA_ADB_MAXDATA_DEFAULT, msg.header.arg1);
    ASSERT_EQ_U32(6U, msg.header.data_length);
    ASSERT_EQ_U32(562U, msg.header.data_check);
    ASSERT_EQ_U32(0xB1A7B1BCU, msg.header.magic);
    ASSERT_TRUE(msg.payload != NULL);
    ASSERT_TRUE(memcmp(msg.payload, "host::", 6U) == 0);
}

/* -------------------------------------------------------------------------
 * 3. Round-Trip Across All 7 Standard ADB Commands
 * ------------------------------------------------------------------------- */
static void test_all_seven_commands_roundtrip(void) {
    uint8_t buf[512];
    size_t written = 0U;
    size_t consumed = 0U;
    kira_adb_message_t msg;

    /* 1. CNXN */
    const char *banner = "device::ro.product.name=kiraos;ro.product.model=KiraOS-v1.7;";
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_cnxn(KIRA_ADB_VERSION, KIRA_ADB_MAXDATA_MAX,
                                      banner, buf, sizeof(buf), &written));
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, KIRA_ADB_MAXDATA_MAX,
                                        &msg, &consumed));
    ASSERT_EQ_SIZE(written, consumed);
    ASSERT_EQ_U32(KIRA_ADB_CMD_CNXN, msg.header.command);
    ASSERT_EQ_SIZE(strlen(banner), msg.header.data_length);
    ASSERT_TRUE(memcmp(msg.payload, banner, msg.header.data_length) == 0);

    /* 2. AUTH (TOKEN, SIGNATURE, RSAPUBLICKEY) */
    const uint8_t token[20] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9,
        0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B
    };
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_auth(KIRA_ADB_AUTH_TOKEN, token, sizeof(token),
                                      buf, sizeof(buf), &written));
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_AUTH, msg.header.command);
    ASSERT_EQ_U32(KIRA_ADB_AUTH_TOKEN, msg.header.arg0);
    ASSERT_EQ_U32(0U, msg.header.arg1);
    ASSERT_EQ_U32(20U, msg.header.data_length);
    ASSERT_TRUE(memcmp(msg.payload, token, sizeof(token)) == 0);

    /* 3. OPEN (verifies trailing NUL included) */
    const char *dest = "shell:uname -a";
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_open(7U, dest, buf, sizeof(buf), &written));
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_OPEN, msg.header.command);
    ASSERT_EQ_U32(7U, msg.header.arg0);
    ASSERT_EQ_U32(0U, msg.header.arg1);
    ASSERT_EQ_U32((uint32_t)(strlen(dest) + 1U), msg.header.data_length);
    ASSERT_EQ_STR(dest, (const char *)msg.payload);
    ASSERT_TRUE(msg.payload[strlen(dest)] == '\0');

    /* 4. OKAY */
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_okay(42U, 7U, buf, sizeof(buf), &written));
    ASSERT_EQ_SIZE(KIRA_ADB_HEADER_SIZE, written);
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_OKAY, msg.header.command);
    ASSERT_EQ_U32(42U, msg.header.arg0);
    ASSERT_EQ_U32(7U, msg.header.arg1);
    ASSERT_EQ_U32(0U, msg.header.data_length);
    ASSERT_TRUE(msg.payload == NULL);

    /* 5. WRTE */
    const uint8_t body[] = "Linux kiraos 6.12.0-kira #1 SMP\n";
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_wrte(42U, 7U, body, sizeof(body) - 1U,
                                      buf, sizeof(buf), &written));
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_WRTE, msg.header.command);
    ASSERT_EQ_U32(42U, msg.header.arg0);
    ASSERT_EQ_U32(7U, msg.header.arg1);
    ASSERT_EQ_U32((uint32_t)(sizeof(body) - 1U), msg.header.data_length);
    ASSERT_TRUE(memcmp(msg.payload, body, sizeof(body) - 1U) == 0);

    /* 6. CLSE */
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_clse(42U, 7U, buf, sizeof(buf), &written));
    ASSERT_EQ_SIZE(KIRA_ADB_HEADER_SIZE, written);
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_CLSE, msg.header.command);
    ASSERT_EQ_U32(42U, msg.header.arg0);
    ASSERT_EQ_U32(7U, msg.header.arg1);
    ASSERT_EQ_U32(0U, msg.header.data_length);
    ASSERT_TRUE(msg.payload == NULL);

    /* 7. SYNC */
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_sync(1U, 0x12345678U, buf, sizeof(buf), &written));
    ASSERT_EQ_SIZE(KIRA_ADB_HEADER_SIZE, written);
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_decode_frame(buf, written, 0U, &msg, &consumed));
    ASSERT_EQ_U32(KIRA_ADB_CMD_SYNC, msg.header.command);
    ASSERT_EQ_U32(1U, msg.header.arg0);
    ASSERT_EQ_U32(0x12345678U, msg.header.arg1);
    ASSERT_EQ_U32(0U, msg.header.data_length);
    ASSERT_TRUE(msg.payload == NULL);
}

/* -------------------------------------------------------------------------
 * 4. Negative / Tampering / Protocol Validation Tests
 * ------------------------------------------------------------------------- */
static void test_error_detection_and_tampering(void) {
    uint8_t buf[128];
    size_t written = 0U;
    kira_adb_message_t msg;

    const uint8_t payload[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02 };
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_encode_frame(KIRA_ADB_CMD_WRTE, 1U, 2U,
                                        payload, sizeof(payload),
                                        buf, sizeof(buf), &written));

    /* Corrupt magic bit -> KIRA_ADB_ERR_BAD_MAGIC */
    buf[20] ^= 0x01U;
    ASSERT_EQ_INT(KIRA_ADB_ERR_BAD_MAGIC,
                  kira_adb_decode_frame(buf, written, 0U, &msg, NULL));
    buf[20] ^= 0x01U;

    /* Corrupt command -> KIRA_ADB_ERR_BAD_COMMAND */
    buf[0] = 'X';
    ASSERT_EQ_INT(KIRA_ADB_ERR_BAD_COMMAND,
                  kira_adb_decode_frame(buf, written, 0U, &msg, NULL));
    buf[0] = 'W';

    /* Corrupt payload byte -> KIRA_ADB_ERR_BAD_CHECKSUM */
    buf[KIRA_ADB_HEADER_SIZE + 2U] ^= 0x04U;
    ASSERT_EQ_INT(KIRA_ADB_ERR_BAD_CHECKSUM,
                  kira_adb_decode_frame(buf, written, 0U, &msg, NULL));
    buf[KIRA_ADB_HEADER_SIZE + 2U] ^= 0x04U;

    /* Corrupt header data_check field -> KIRA_ADB_ERR_BAD_CHECKSUM */
    buf[16] ^= 0x01U;
    ASSERT_EQ_INT(KIRA_ADB_ERR_BAD_CHECKSUM,
                  kira_adb_decode_frame(buf, written, 0U, &msg, NULL));
    buf[16] ^= 0x01U;

    /* Truncated header & truncated payload -> KIRA_ADB_ERR_INCOMPLETE */
    ASSERT_EQ_INT(KIRA_ADB_ERR_INCOMPLETE,
                  kira_adb_decode_frame(buf, 23U, 0U, &msg, NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_INCOMPLETE,
                  kira_adb_decode_frame(buf, written - 1U, 0U, &msg, NULL));

    /* Exceeds max_payload -> KIRA_ADB_ERR_PAYLOAD_TOO_LARGE */
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_decode_frame(buf, written, 4U, &msg, NULL));

    /* Output buffer too small */
    ASSERT_EQ_INT(KIRA_ADB_ERR_BUF_TOO_SMALL,
                  kira_adb_encode_frame(KIRA_ADB_CMD_WRTE, 1U, 2U,
                                        payload, sizeof(payload),
                                        buf, written - 1U, NULL));

    /* Invalid builder arguments */
    ASSERT_EQ_INT(KIRA_ADB_ERR_PROTOCOL,
                  kira_adb_build_auth(99U, payload, 4U, buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PROTOCOL,
                  kira_adb_build_open(0U, "shell:", buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PROTOCOL,
                  kira_adb_build_okay(0U, 1U, buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PROTOCOL,
                  kira_adb_build_clse(1U, 0U, buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_ARGS,
                  kira_adb_encode_frame(KIRA_ADB_CMD_WRTE, 1U, 2U,
                                        NULL, 5U, buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_BAD_COMMAND,
                  kira_adb_encode_frame(0x11223344U, 0U, 0U,
                                        NULL, 0U, buf, sizeof(buf), NULL));
}

/* -------------------------------------------------------------------------
 * 5. Security Hardening: Strict Payload Bounds & Control/Shell Injection
 * ------------------------------------------------------------------------- */
static void test_security_hardening(void) {
    uint8_t buf[256];
    kira_adb_header_t hdr;
    kira_adb_message_t msg;

    /* 1. Oversized payload length rejected on header_init & encode_frame */
    const uint8_t dummy = 0xAAU;
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_header_init(&hdr, KIRA_ADB_CMD_WRTE, 1U, 2U,
                                       &dummy, (size_t)KIRA_ADB_MAXDATA_MAX + 1U));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_encode_frame(KIRA_ADB_CMD_WRTE, 1U, 2U,
                                        &dummy, (size_t)KIRA_ADB_MAXDATA_MAX + 1U,
                                        buf, sizeof(buf), NULL));

    /* 2. Wire header with data_length > KIRA_ADB_MAXDATA_MAX rejected even when max_payload==0 */
    uint8_t oversized_hdr[KIRA_ADB_HEADER_SIZE];
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_header_init(&hdr, KIRA_ADB_CMD_WRTE, 1U, 2U, NULL, 0U));
    ASSERT_EQ_INT(KIRA_ADB_OK, kira_adb_encode_header(&hdr, oversized_hdr));
    /* Patch data_length (bytes 12..15 LE) to KIRA_ADB_MAXDATA_MAX + 1 (0x00100001) */
    oversized_hdr[12] = 0x01U;
    oversized_hdr[13] = 0x00U;
    oversized_hdr[14] = 0x10U;
    oversized_hdr[15] = 0x00U;

    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_decode_header(oversized_hdr, sizeof(oversized_hdr), &hdr));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_decode_frame(oversized_hdr, sizeof(oversized_hdr), 0U, &msg, NULL));

    uint8_t pbuf[64];
    kira_adb_stream_decoder_t dec;
    size_t consumed = 0U;
    ASSERT_EQ_INT(KIRA_ADB_OK, kira_adb_stream_init(&dec, pbuf, sizeof(pbuf)));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_stream_feed(&dec, oversized_hdr, sizeof(oversized_hdr),
                                       &consumed, &msg));

    /* 3. CNXN maxdata > KIRA_ADB_MAXDATA_MAX rejected */
    ASSERT_EQ_INT(KIRA_ADB_ERR_PROTOCOL,
                  kira_adb_build_cnxn(KIRA_ADB_VERSION, KIRA_ADB_MAXDATA_MAX + 1U,
                                      "host::", buf, sizeof(buf), NULL));

    /* 4. Control chars and shell metachars rejected in CNXN system_identity */
    const char *bad_ids[] = {
        "host::\ninjected",
        "host::\rbad",
        "host::\x01",
        "host::$(id)",
        "host::`whoami`",
        "host::a|b"
    };
    for (size_t i = 0U; i < sizeof(bad_ids) / sizeof(bad_ids[0]); ++i) {
        ASSERT_EQ_INT(KIRA_ADB_ERR_ARGS,
                      kira_adb_build_cnxn(KIRA_ADB_VERSION, KIRA_ADB_MAXDATA_DEFAULT,
                                          bad_ids[i], buf, sizeof(buf), NULL));
    }

    /* 5. Control chars and shell metachars rejected in OPEN destination */
    const char *bad_dests[] = {
        "shell:id\nwhoami",
        "shell:id\r",
        "host:transport:dev\x1b[0m",
        "shell:id;rm -rf /",
        "shell:id | cat /etc/passwd",
        "shell:id && whoami",
        "shell:$(id)",
        "shell:`id`"
    };
    for (size_t i = 0U; i < sizeof(bad_dests) / sizeof(bad_dests[0]); ++i) {
        ASSERT_EQ_INT(KIRA_ADB_ERR_ARGS,
                      kira_adb_build_open(1U, bad_dests[i], buf, sizeof(buf), NULL));
    }

    /* 6. Oversized CNXN/OPEN strings rejected cleanly */
    char huge[KIRA_ADB_MAXDATA_V1 + 16U];
    memset(huge, 'A', sizeof(huge) - 1U);
    huge[sizeof(huge) - 1U] = '\0';
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_build_cnxn(KIRA_ADB_VERSION, KIRA_ADB_MAXDATA_DEFAULT,
                                      huge, buf, sizeof(buf), NULL));
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_build_open(1U, huge, buf, sizeof(buf), NULL));
}

/* -------------------------------------------------------------------------
 * 6. Incremental Byte-Stream Decoder (1-byte chunks & back-to-back frames)
 * ------------------------------------------------------------------------- */
static void test_incremental_stream_decoder(void) {
    /* Concatenate 3 frames: OPEN ("shell:id"), OKAY (no payload), WRTE ("uid=0\n") */
    uint8_t stream[256];
    size_t pos = 0U;
    size_t w = 0U;

    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_open(1U, "shell:id",
                                      stream + pos, sizeof(stream) - pos, &w));
    pos += w;
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_okay(2U, 1U,
                                      stream + pos, sizeof(stream) - pos, &w));
    pos += w;
    const uint8_t out[] = "uid=0(root)\n";
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_build_wrte(2U, 1U, out, sizeof(out) - 1U,
                                      stream + pos, sizeof(stream) - pos, &w));
    pos += w;

    /* Feed 1 byte at a time to verify split header & split payload reassembly */
    uint8_t payload_buf[128];
    kira_adb_stream_decoder_t dec;
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_stream_init(&dec, payload_buf, sizeof(payload_buf)));

    int frames_decoded = 0;
    uint32_t expected_cmds[3] = {
        KIRA_ADB_CMD_OPEN, KIRA_ADB_CMD_OKAY, KIRA_ADB_CMD_WRTE
    };

    for (size_t i = 0U; i < pos; ++i) {
        size_t consumed = 0U;
        kira_adb_message_t msg;
        int rc = kira_adb_stream_feed(&dec, stream + i, 1U, &consumed, &msg);
        ASSERT_EQ_SIZE(1U, consumed);
        if (rc == KIRA_ADB_OK) {
            ASSERT_TRUE(frames_decoded < 3);
            if (frames_decoded < 3) {
                ASSERT_EQ_U32(expected_cmds[frames_decoded], msg.header.command);
                if (frames_decoded == 0) {
                    ASSERT_EQ_STR("shell:id", (const char *)msg.payload);
                } else if (frames_decoded == 1) {
                    ASSERT_TRUE(msg.payload == NULL);
                    ASSERT_EQ_U32(0U, msg.header.data_length);
                } else if (frames_decoded == 2) {
                    ASSERT_EQ_U32((uint32_t)(sizeof(out) - 1U),
                                  msg.header.data_length);
                    ASSERT_TRUE(memcmp(msg.payload, out, sizeof(out) - 1U) == 0);
                }
            }
            frames_decoded++;
        } else {
            ASSERT_EQ_INT(KIRA_ADB_ERR_INCOMPLETE, rc);
        }
    }
    ASSERT_EQ_INT(3, frames_decoded);

    /* Feed all 3 concatenated frames in one buffer in a loop */
    size_t offset = 0U;
    frames_decoded = 0;
    while (offset < pos) {
        size_t consumed = 0U;
        kira_adb_message_t msg;
        int rc = kira_adb_stream_feed(&dec, stream + offset, pos - offset,
                                      &consumed, &msg);
        ASSERT_EQ_INT(KIRA_ADB_OK, rc);
        ASSERT_TRUE(consumed > 0U);
        ASSERT_TRUE(frames_decoded < 3);
        if (frames_decoded < 3) {
            ASSERT_EQ_U32(expected_cmds[frames_decoded], msg.header.command);
        }
        offset += consumed;
        frames_decoded++;
    }
    ASSERT_EQ_SIZE(pos, offset);
    ASSERT_EQ_INT(3, frames_decoded);

    /* Stream decoder rejects payload exceeding payload_cap and resets cleanly */
    uint8_t tiny_buf[4];
    ASSERT_EQ_INT(KIRA_ADB_OK,
                  kira_adb_stream_init(&dec, tiny_buf, sizeof(tiny_buf)));
    size_t consumed = 0U;
    kira_adb_message_t msg;
    ASSERT_EQ_INT(KIRA_ADB_ERR_PAYLOAD_TOO_LARGE,
                  kira_adb_stream_feed(&dec, stream, pos, &consumed, &msg));
    ASSERT_EQ_SIZE(KIRA_ADB_HEADER_SIZE, consumed);
}

int main(void) {
    test_command_constants_and_magic();
    test_exact_wire_bytes_and_checksum();
    test_all_seven_commands_roundtrip();
    test_error_detection_and_tampering();
    test_security_hardening();
    test_incremental_stream_decoder();

    printf("KiraOS ADB Wire Protocol Framing Codec: %d/%d assertions passed.\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
