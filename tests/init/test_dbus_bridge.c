#include "kira_dbus_bridge.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                          \
        }                                                                      \
        ++g_checks;                                                            \
    } while (0)

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static size_t align8(size_t n) {
    return (n + 7U) & ~(size_t)7U;
}

static size_t append_le_str_field(uint8_t *buf, size_t pos, uint8_t code,
                                  char sig_ch, const char *val) {
    size_t slen = strlen(val);
    pos = align8(pos);
    buf[pos++] = code;
    buf[pos++] = 1U;
    buf[pos++] = (uint8_t)sig_ch;
    buf[pos++] = 0U;
    write_le32(buf + pos, (uint32_t)slen);
    pos += 4U;
    memcpy(buf + pos, val, slen);
    pos += slen;
    buf[pos++] = 0U;
    return pos;
}

static size_t append_le_sig_field(uint8_t *buf, size_t pos, uint8_t code,
                                  const char *sig_val) {
    size_t slen = strlen(sig_val);
    pos = align8(pos);
    buf[pos++] = code;
    buf[pos++] = 1U;
    buf[pos++] = (uint8_t)'g';
    buf[pos++] = 0U;
    buf[pos++] = (uint8_t)slen;
    memcpy(buf + pos, sig_val, slen);
    pos += slen;
    buf[pos++] = 0U;
    return pos;
}

static size_t append_le_u32_field(uint8_t *buf, size_t pos, uint8_t code,
                                  uint32_t val) {
    pos = align8(pos);
    buf[pos++] = code;
    buf[pos++] = 1U;
    buf[pos++] = (uint8_t)'u';
    buf[pos++] = 0U;
    write_le32(buf + pos, val);
    pos += 4U;
    return pos;
}

static int test_roundtrip_little_endian_all_fields(void) {
    kira_dbusb_header_t src;
    kira_dbusb_header_init(&src);

    src.endian = KIRA_DBUSB_ENDIAN_LITTLE;
    src.msg_type = KIRA_DBUSB_MSG_METHOD_CALL;
    src.flags = KIRA_DBUSB_FLAG_ALLOW_INTERACTIVE_AUTHORIZATION;
    src.protocol_version = KIRA_DBUSB_PROTOCOL_VERSION;
    src.body_len = 128U;
    src.serial = 42U;

    snprintf(src.path, sizeof(src.path), "/org/freedesktop/portal/desktop");
    snprintf(src.interface_name, sizeof(src.interface_name), "org.freedesktop.portal.FileChooser");
    snprintf(src.member, sizeof(src.member), "OpenFile");
    snprintf(src.destination, sizeof(src.destination), "org.freedesktop.portal.Desktop");
    snprintf(src.sender, sizeof(src.sender), ":1.77");
    snprintf(src.signature, sizeof(src.signature), "ssa{sv}");
    src.present_mask = KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_INTERFACE |
                       KIRA_DBUSB_HAS_MEMBER | KIRA_DBUSB_HAS_DESTINATION |
                       KIRA_DBUSB_HAS_SENDER | KIRA_DBUSB_HAS_SIGNATURE;

    uint8_t wire[1024];
    size_t wire_len = 0U;
    CHECK(kira_dbusb_build_header(&src, wire, sizeof(wire), &wire_len) == KIRA_DBUSB_OK);
    CHECK(wire_len >= KIRA_DBUSB_MIN_HEADER_LEN);
    CHECK((wire_len % 8U) == 0U);
    CHECK(wire[0] == (uint8_t)'l');
    CHECK(wire[1] == KIRA_DBUSB_MSG_METHOD_CALL);
    CHECK(wire[3] == 1U);

    kira_dbusb_header_t parsed;
    CHECK(kira_dbusb_parse_header(wire, wire_len, &parsed) == KIRA_DBUSB_OK);
    CHECK(parsed.endian == KIRA_DBUSB_ENDIAN_LITTLE);
    CHECK(parsed.msg_type == KIRA_DBUSB_MSG_METHOD_CALL);
    CHECK(parsed.flags == KIRA_DBUSB_FLAG_ALLOW_INTERACTIVE_AUTHORIZATION);
    CHECK(parsed.protocol_version == 1U);
    CHECK(parsed.body_len == 128U);
    CHECK(parsed.serial == 42U);
    CHECK(parsed.header_total_len == wire_len);
    CHECK(strcmp(parsed.path, "/org/freedesktop/portal/desktop") == 0);
    CHECK(strcmp(parsed.interface_name, "org.freedesktop.portal.FileChooser") == 0);
    CHECK(strcmp(parsed.member, "OpenFile") == 0);
    CHECK(strcmp(parsed.destination, "org.freedesktop.portal.Desktop") == 0);
    CHECK(strcmp(parsed.sender, ":1.77") == 0);
    CHECK(strcmp(parsed.signature, "ssa{sv}") == 0);
    CHECK((parsed.present_mask & KIRA_DBUSB_HAS_PATH) != 0U);
    CHECK((parsed.present_mask & KIRA_DBUSB_HAS_SIGNATURE) != 0U);
    return 0;
}

static int test_roundtrip_big_endian_error_and_reply(void) {
    kira_dbusb_header_t src;
    kira_dbusb_header_init(&src);

    src.endian = KIRA_DBUSB_ENDIAN_BIG;
    src.msg_type = KIRA_DBUSB_MSG_ERROR;
    src.flags = KIRA_DBUSB_FLAG_NO_REPLY_EXPECTED;
    src.body_len = 0x0000F203U;
    src.serial = 0x11223344U;
    src.reply_serial = 0xAABBCCDDU;
    snprintf(src.error_name, sizeof(src.error_name), "org.freedesktop.DBus.Error.AccessDenied");
    snprintf(src.destination, sizeof(src.destination), ":1.12");
    snprintf(src.signature, sizeof(src.signature), "s");
    src.present_mask = KIRA_DBUSB_HAS_ERROR_NAME | KIRA_DBUSB_HAS_REPLY_SERIAL |
                       KIRA_DBUSB_HAS_DESTINATION | KIRA_DBUSB_HAS_SIGNATURE;

    uint8_t wire[512];
    size_t wire_len = 0U;
    CHECK(kira_dbusb_build_header(&src, wire, sizeof(wire), &wire_len) == KIRA_DBUSB_OK);
    CHECK((wire_len % 8U) == 0U);
    /* Verify big-endian wire encoding of body_len and serial */
    CHECK(wire[0] == (uint8_t)'B');
    CHECK(wire[4] == 0x00U && wire[5] == 0x00U && wire[6] == 0xF2U && wire[7] == 0x03U);
    CHECK(wire[8] == 0x11U && wire[9] == 0x22U && wire[10] == 0x33U && wire[11] == 0x44U);

    kira_dbusb_header_t parsed;
    CHECK(kira_dbusb_parse_header(wire, wire_len, &parsed) == KIRA_DBUSB_OK);
    CHECK(parsed.endian == KIRA_DBUSB_ENDIAN_BIG);
    CHECK(parsed.msg_type == KIRA_DBUSB_MSG_ERROR);
    CHECK(parsed.body_len == 0x0000F203U);
    CHECK(parsed.serial == 0x11223344U);
    CHECK(parsed.reply_serial == 0xAABBCCDDU);
    CHECK(strcmp(parsed.error_name, "org.freedesktop.DBus.Error.AccessDenied") == 0);
    CHECK(strcmp(parsed.destination, ":1.12") == 0);
    CHECK(strcmp(parsed.signature, "s") == 0);
    return 0;
}

static int test_portal_translations(void) {
    struct {
        uint8_t             msg_type;
        uint8_t             flags;
        const char         *path;
        const char         *iface;
        const char         *member;
        kira_dbusb_portal_t exp_portal;
        const char         *exp_topic;
        const char         *exp_action;
        const char         *exp_full;
        bool                exp_reply;
    } cases[] = {
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser", "OpenFile",
            KIRA_DBUSB_PORTAL_FILE_CHOOSER,
            "portal.file_chooser", "open_file", "portal.file_chooser.open_file", true
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.FileChooser", "SaveFile",
            KIRA_DBUSB_PORTAL_FILE_CHOOSER,
            "portal.file_chooser", "save_file", "portal.file_chooser.save_file", true
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications", "Notify",
            KIRA_DBUSB_PORTAL_NOTIFICATIONS,
            "portal.notifications", "notify", "portal.notifications.notify", true
        },
        {
            KIRA_DBUSB_MSG_SIGNAL, 0U,
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications", "ActionInvoked",
            KIRA_DBUSB_PORTAL_NOTIFICATIONS,
            "portal.notifications", "action_invoked", "portal.notifications.action_invoked", false
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, KIRA_DBUSB_FLAG_NO_REPLY_EXPECTED,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Screenshot", "Screenshot",
            KIRA_DBUSB_PORTAL_SCREENSHOT,
            "portal.screenshot", "screenshot", "portal.screenshot.screenshot", false
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.Screenshot", "PickColor",
            KIRA_DBUSB_PORTAL_SCREENSHOT,
            "portal.screenshot", "pick_color", "portal.screenshot.pick_color", true
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI", "OpenURI",
            KIRA_DBUSB_PORTAL_OPEN_URI,
            "portal.open_uri", "open_uri", "portal.open_uri.open_uri", true
        },
        {
            KIRA_DBUSB_MSG_METHOD_CALL, 0U,
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI", "OpenDirectory",
            KIRA_DBUSB_PORTAL_OPEN_URI,
            "portal.open_uri", "open_directory", "portal.open_uri.open_directory", true
        }
    };

    for (size_t i = 0U; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        kira_dbusb_header_t hdr;
        kira_dbusb_header_init(&hdr);
        hdr.endian = (i % 2U == 0U) ? KIRA_DBUSB_ENDIAN_LITTLE : KIRA_DBUSB_ENDIAN_BIG;
        hdr.msg_type = cases[i].msg_type;
        hdr.flags = cases[i].flags;
        hdr.body_len = (uint32_t)(16U + i * 8U);
        hdr.serial = (uint32_t)(100U + i);
        snprintf(hdr.path, sizeof(hdr.path), "%s", cases[i].path);
        snprintf(hdr.interface_name, sizeof(hdr.interface_name), "%s", cases[i].iface);
        snprintf(hdr.member, sizeof(hdr.member), "%s", cases[i].member);

        uint8_t wire[512];
        size_t wire_len = 0U;
        CHECK(kira_dbusb_build_header(&hdr, wire, sizeof(wire), &wire_len) == KIRA_DBUSB_OK);

        kira_dbusb_header_t parsed;
        CHECK(kira_dbusb_parse_header(wire, wire_len, &parsed) == KIRA_DBUSB_OK);

        kira_dbusb_kirabus_route_t route;
        CHECK(kira_dbusb_translate_to_kirabus(&parsed, &route) == KIRA_DBUSB_OK);
        CHECK(route.portal == cases[i].exp_portal);
        CHECK(strcmp(route.topic, cases[i].exp_topic) == 0);
        CHECK(strcmp(route.action, cases[i].exp_action) == 0);
        CHECK(strcmp(route.full_topic, cases[i].exp_full) == 0);
        CHECK(route.serial == hdr.serial);
        CHECK(route.body_len == hdr.body_len);
        CHECK(route.expects_reply == cases[i].exp_reply);
    }

    return 0;
}

static int test_malformed_and_unsupported_inputs(void) {
    kira_dbusb_header_t parsed;
    uint8_t raw[64];
    memset(raw, 0, sizeof(raw));

    /* Truncated buffer */
    CHECK(kira_dbusb_parse_header(raw, 8U, &parsed) == KIRA_DBUSB_ERR_TRUNCATED);

    /* Bad endianness */
    raw[0] = (uint8_t)'X';
    raw[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    raw[3] = 1U;
    raw[8] = 1U;
    CHECK(kira_dbusb_parse_header(raw, 16U, &parsed) == KIRA_DBUSB_ERR_BAD_ENDIAN);

    /* Bad message type */
    raw[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    raw[1] = 9U;
    CHECK(kira_dbusb_parse_header(raw, 16U, &parsed) == KIRA_DBUSB_ERR_BAD_TYPE);

    /* Bad protocol version */
    raw[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    raw[3] = 2U;
    CHECK(kira_dbusb_parse_header(raw, 16U, &parsed) == KIRA_DBUSB_ERR_BAD_VERSION);

    /* Zero serial */
    raw[3] = 1U;
    raw[8] = 0U;
    CHECK(kira_dbusb_parse_header(raw, 16U, &parsed) == KIRA_DBUSB_ERR_ZERO_SERIAL);

    /* Unsupported portal interface */
    kira_dbusb_header_t unknown;
    kira_dbusb_header_init(&unknown);
    unknown.msg_type = KIRA_DBUSB_MSG_METHOD_CALL;
    unknown.serial = 99U;
    snprintf(unknown.interface_name, sizeof(unknown.interface_name), "org.example.CustomService");
    snprintf(unknown.member, sizeof(unknown.member), "DoWork");

    kira_dbusb_kirabus_route_t route;
    CHECK(kira_dbusb_translate_to_kirabus(&unknown, &route) == KIRA_DBUSB_ERR_UNSUPPORTED_PORTAL);

    /* Method return cannot be translated as a portal call */
    unknown.msg_type = KIRA_DBUSB_MSG_METHOD_RETURN;
    CHECK(kira_dbusb_translate_to_kirabus(&unknown, &route) == KIRA_DBUSB_ERR_BAD_TYPE);

    /* Diagnostic helpers return non-empty strings */
    CHECK(strcmp(kira_dbusb_status_str(KIRA_DBUSB_OK), "OK") == 0);
    CHECK(strcmp(kira_dbusb_msg_type_str(KIRA_DBUSB_MSG_SIGNAL), "SIGNAL") == 0);
    CHECK(strcmp(kira_dbusb_portal_str(KIRA_DBUSB_PORTAL_OPEN_URI), "OpenURI") == 0);

    return 0;
}

static int test_rfc_w19_t3_a_hardening(void) {
    kira_dbusb_header_t parsed;
    uint8_t wire[512];

    /* 1. Unknown flags bit rejected */
    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[2] = 0x08U; /* bit outside KIRA_DBUSB_VALID_FLAGS_MASK (0x07) */
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 1U);
    CHECK(kira_dbusb_parse_header(wire, 16U, &parsed) == KIRA_DBUSB_ERR_BAD_FLAGS);

    /* 2. Oversized body_len rejected (> KIRA_DBUSB_MAX_BODY_BYTES) */
    wire[2] = 0U;
    write_le32(wire + 4U, KIRA_DBUSB_MAX_BODY_BYTES + 1U);
    CHECK(kira_dbusb_parse_header(wire, 16U, &parsed) == KIRA_DBUSB_ERR_BODY_TOO_LARGE);

    /* 3. Duplicate header field rejected (header smuggling prevention) */
    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[2] = 0U;
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 7U);
    size_t pos = KIRA_DBUSB_MIN_HEADER_LEN;
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org/kira/safe");
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org/kira/spoofed");
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_MEMBER, 's', "OpenFile");
    write_le32(wire + 12U, (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN));
    size_t total = align8(pos);
    CHECK(kira_dbusb_parse_header(wire, total, &parsed) == KIRA_DBUSB_ERR_DUPLICATE_FIELD);

    /* 4. Excessive unix_fds rejected (> KIRA_DBUSB_MAX_UNIX_FDS) */
    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 8U);
    pos = KIRA_DBUSB_MIN_HEADER_LEN;
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org/kira/ok");
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_MEMBER, 's', "SendFds");
    pos = append_le_u32_field(wire, pos, KIRA_DBUSB_FIELD_UNIX_FDS, KIRA_DBUSB_MAX_UNIX_FDS + 1U);
    write_le32(wire + 12U, (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN));
    total = align8(pos);
    CHECK(kira_dbusb_parse_header(wire, total, &parsed) == KIRA_DBUSB_ERR_TOO_MANY_FDS);

    /* 5. Object path validation (direct & via parse_header) */
    CHECK(kira_dbusb_validate_object_path("/"));
    CHECK(kira_dbusb_validate_object_path("/org/freedesktop/portal/desktop"));
    CHECK(kira_dbusb_validate_object_path("/a_1/B_2/c3"));
    CHECK(!kira_dbusb_validate_object_path(NULL));
    CHECK(!kira_dbusb_validate_object_path(""));
    CHECK(!kira_dbusb_validate_object_path("relative/path"));
    CHECK(!kira_dbusb_validate_object_path("//"));
    CHECK(!kira_dbusb_validate_object_path("/org//double"));
    CHECK(!kira_dbusb_validate_object_path("/org/trailing/"));
    CHECK(!kira_dbusb_validate_object_path("/org/bad-dash"));
    CHECK(!kira_dbusb_validate_object_path("/org/../escape"));

    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 9U);
    pos = KIRA_DBUSB_MIN_HEADER_LEN;
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org//double");
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_MEMBER, 's', "OpenFile");
    write_le32(wire + 12U, (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN));
    total = align8(pos);
    CHECK(kira_dbusb_parse_header(wire, total, &parsed) == KIRA_DBUSB_ERR_BAD_PATH);

    /* 6. Signature validation (direct & via parse_header) */
    CHECK(kira_dbusb_validate_signature(""));
    CHECK(kira_dbusb_validate_signature("ssa{sv}"));
    CHECK(kira_dbusb_validate_signature("a(us)a{i(sd)}v"));
    CHECK(!kira_dbusb_validate_signature(NULL));
    CHECK(!kira_dbusb_validate_signature("z"));
    CHECK(!kira_dbusb_validate_signature("(is"));
    CHECK(!kira_dbusb_validate_signature("is)"));
    CHECK(!kira_dbusb_validate_signature("()"));
    CHECK(!kira_dbusb_validate_signature("{sv}"));
    CHECK(!kira_dbusb_validate_signature("a{vs}"));
    CHECK(!kira_dbusb_validate_signature("a{s}"));
    CHECK(!kira_dbusb_validate_signature("a"));

    /* Max depth 32 accepted, depth 33 rejected */
    char deep_ok[68];
    char deep_bad[70];
    memset(deep_ok, 'a', 32U);
    deep_ok[32U] = 'u';
    deep_ok[33U] = '\0';
    CHECK(kira_dbusb_validate_signature(deep_ok));

    memset(deep_bad, 'a', 33U);
    deep_bad[33U] = 'u';
    deep_bad[34U] = '\0';
    CHECK(!kira_dbusb_validate_signature(deep_bad));

    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 10U);
    pos = KIRA_DBUSB_MIN_HEADER_LEN;
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org/kira/ok");
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_MEMBER, 's', "Invoke");
    pos = append_le_sig_field(wire, pos, KIRA_DBUSB_FIELD_SIGNATURE, "a{sv");
    write_le32(wire + 12U, (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN));
    total = align8(pos);
    CHECK(kira_dbusb_parse_header(wire, total, &parsed) == KIRA_DBUSB_ERR_BAD_SIGNATURE);

    /* 7. Required fields enforcement per msg_type */
    memset(wire, 0, sizeof(wire));
    wire[0] = KIRA_DBUSB_ENDIAN_LITTLE;
    wire[1] = KIRA_DBUSB_MSG_METHOD_CALL;
    wire[3] = KIRA_DBUSB_PROTOCOL_VERSION;
    write_le32(wire + 8U, 11U);
    pos = KIRA_DBUSB_MIN_HEADER_LEN;
    pos = append_le_str_field(wire, pos, KIRA_DBUSB_FIELD_PATH, 'o', "/org/kira/only_path");
    write_le32(wire + 12U, (uint32_t)(pos - KIRA_DBUSB_MIN_HEADER_LEN));
    total = align8(pos);
    CHECK(kira_dbusb_parse_header(wire, total, &parsed) == KIRA_DBUSB_ERR_MISSING_FIELD);

    /* 8. SO_PEERCRED authoritative sender stamping overrides spoofed wire sender */
    kira_dbusb_header_t spoofed;
    kira_dbusb_header_init(&spoofed);
    spoofed.msg_type = KIRA_DBUSB_MSG_METHOD_CALL;
    spoofed.serial = 55U;
    snprintf(spoofed.path, sizeof(spoofed.path), "/org/freedesktop/portal/desktop");
    snprintf(spoofed.member, sizeof(spoofed.member), "OpenFile");
    snprintf(spoofed.sender, sizeof(spoofed.sender), ":1.0.root_spoof");
    spoofed.present_mask = KIRA_DBUSB_HAS_PATH | KIRA_DBUSB_HAS_MEMBER | KIRA_DBUSB_HAS_SENDER;

    kira_dbusb_stamp_peer_sender(&spoofed, 4242U, 1000U);
    CHECK((spoofed.present_mask & KIRA_DBUSB_HAS_SENDER) != 0U);
    CHECK(strcmp(spoofed.sender, ":1.1000.4242") == 0);

    return 0;
}

int main(void) {
    if (test_roundtrip_little_endian_all_fields() != 0) {
        return 1;
    }
    if (test_roundtrip_big_endian_error_and_reply() != 0) {
        return 1;
    }
    if (test_portal_translations() != 0) {
        return 1;
    }
    if (test_malformed_and_unsupported_inputs() != 0) {
        return 1;
    }
    if (test_rfc_w19_t3_a_hardening() != 0) {
        return 1;
    }

    printf("PASS: test_dbus_bridge (%d checks: LE/BE wire headers, a(yv) fields, 4 XDG portals -> KiraBus, RFC-W19-T3-A hardening)\n",
           g_checks);
    return 0;
}
