#include "kira_dbus_xml.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            exit(1);                                                         \
        }                                                                    \
        g_checks++;                                                          \
    } while (0)

static const char *k_dbus_portal_xml =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n"
    " \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<!-- XDG Desktop Portal FileChooser & Request Introspection -->\n"
    "<node name=\"/org/freedesktop/portal/desktop\">\n"
    "  <interface name=\"org.freedesktop.portal.FileChooser\">\n"
    "    <!-- OpenFile takes parent_window, title, options -> handle -->\n"
    "    <method name=\"OpenFile\">\n"
    "      <arg name=\"parent_window\" type=\"s\" direction=\"in\"/>\n"
    "      <arg name=\"title\" type=\"s\" direction=\"in\"/>\n"
    "      <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n"
    "      <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n"
    "    </method>\n"
    "    <method name=\"SaveFile\">\n"
    "      <arg name=\"parent_window\" type=\"s\"/>\n"
    "      <arg name=\"options\" type=\"a{sv}\" direction=\"in\"/>\n"
    "      <arg name=\"handle\" type=\"o\" direction=\"out\"/>\n"
    "    </method>\n"
    "    <method name=\"Ping\"/>\n"
    "    <property name=\"version\" type=\"u\" access=\"read\"/>\n"
    "  </interface>\n"
    "  <interface name=\"org.freedesktop.portal.Request\">\n"
    "    <method name=\"Close\"/>\n"
    "    <signal name=\"Response\">\n"
    "      <arg name=\"response\" type=\"u\"/>\n"
    "      <arg name=\"results\" type=\"a{sv}\"/>\n"
    "    </signal>\n"
    "  </interface>\n"
    "</node>\n";

static const char *k_wayland_proto_xml =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!-- Wayland xdg-shell excerpt -->\n"
    "<protocol name=\"xdg_shell\">\n"
    "  <copyright>Copyright (c) KiraOS</copyright>\n"
    "  <interface name=\"xdg_wm_base\" version=\"5\">\n"
    "    <description summary=\"create desktop-style surfaces\">Details</description>\n"
    "    <request name=\"destroy\" type=\"destructor\"/>\n"
    "    <request name=\"get_xdg_surface\">\n"
    "      <arg name=\"id\" type=\"new_id\" interface=\"xdg_surface\"/>\n"
    "      <arg name=\"surface\" type=\"object\" interface=\"wl_surface\"/>\n"
    "    </request>\n"
    "    <request name=\"pong\">\n"
    "      <arg name=\"serial\" type=\"uint\"/>\n"
    "    </request>\n"
    "    <event name=\"ping\">\n"
    "      <arg name=\"serial\" type=\"uint\"/>\n"
    "    </event>\n"
    "  </interface>\n"
    "  <interface name=\"xdg_toplevel\" version=\"5\">\n"
    "    <request name=\"set_title\">\n"
    "      <arg name=\"title\" type=\"string\" allow-null=\"true\"/>\n"
    "    </request>\n"
    "    <request name=\"set_parent\">\n"
    "      <arg name=\"parent\" type=\"object\" interface=\"xdg_toplevel\" allow-null=\"true\"/>\n"
    "    </request>\n"
    "    <event name=\"configure\" since=\"1\">\n"
    "      <arg name=\"width\" type=\"int\"/>\n"
    "      <arg name=\"height\" type=\"int\"/>\n"
    "      <arg name=\"states\" type=\"array\"/>\n"
    "    </event>\n"
    "    <event name=\"close\"/>\n"
    "  </interface>\n"
    "</protocol>\n";

static void test_dbus_introspection(void) {
    kira_dxml_doc_t *doc = (kira_dxml_doc_t *)calloc(1, sizeof(*doc));
    const kira_dxml_interface_t *fc;
    const kira_dxml_interface_t *req;
    const kira_dxml_member_t *m;

    CHECK(doc != NULL);
    CHECK(kira_dxml_parse(k_dbus_portal_xml, strlen(k_dbus_portal_xml), doc) == KIRA_DXML_OK);
    CHECK(strcmp(doc->protocol_name, "/org/freedesktop/portal/desktop") == 0);
    CHECK(doc->interface_count == 2U);
    CHECK(doc->comments_skipped == 2U);
    CHECK(doc->pi_skipped == 1U);

    fc = kira_dxml_find_interface(doc, "org.freedesktop.portal.FileChooser");
    CHECK(fc != NULL);
    CHECK(fc->member_count == 3U);
    CHECK(fc->method_count == 3U);
    CHECK(fc->signal_count == 0U);

    m = kira_dxml_find_member(fc, "OpenFile");
    CHECK(m != NULL);
    CHECK(m->kind == KIRA_DXML_MEMBER_METHOD);
    CHECK(m->arg_count == 4U);
    CHECK(strcmp(m->sig_in, "ssa{sv}") == 0);
    CHECK(strcmp(m->sig_out, "o") == 0);
    CHECK(strcmp(m->args[2].name, "options") == 0);
    CHECK(strcmp(m->args[2].type, "a{sv}") == 0);
    CHECK(m->args[2].direction == KIRA_DXML_DIR_IN);
    CHECK(m->args[3].direction == KIRA_DXML_DIR_OUT);

    /* Default direction="in" for method arg when omitted */
    m = kira_dxml_find_member(fc, "SaveFile");
    CHECK(m != NULL);
    CHECK(strcmp(m->sig_in, "sa{sv}") == 0);
    CHECK(strcmp(m->sig_out, "o") == 0);

    /* Self-closing method with no args */
    m = kira_dxml_find_member(fc, "Ping");
    CHECK(m != NULL);
    CHECK(m->arg_count == 0U);
    CHECK(strcmp(m->sig_in, "") == 0);
    CHECK(strcmp(m->sig_out, "") == 0);

    /* Default direction="out" for signal args when omitted */
    req = kira_dxml_find_interface(doc, "org.freedesktop.portal.Request");
    CHECK(req != NULL);
    m = kira_dxml_find_member(req, "Response");
    CHECK(m != NULL);
    CHECK(m->kind == KIRA_DXML_MEMBER_SIGNAL);
    CHECK(m->arg_count == 2U);
    CHECK(strcmp(m->sig_in, "") == 0);
    CHECK(strcmp(m->sig_out, "ua{sv}") == 0);
    CHECK(m->args[0].direction == KIRA_DXML_DIR_OUT);
    CHECK(m->args[1].direction == KIRA_DXML_DIR_OUT);

    CHECK(kira_dxml_find_interface(doc, "org.nonexistent.Iface") == NULL);
    CHECK(kira_dxml_find_member(fc, "DoesNotExist") == NULL);

    free(doc);
}

static void test_wayland_protocol(void) {
    kira_dxml_doc_t *doc = (kira_dxml_doc_t *)calloc(1, sizeof(*doc));
    const kira_dxml_interface_t *wm;
    const kira_dxml_interface_t *top;
    const kira_dxml_member_t *m;

    CHECK(doc != NULL);
    CHECK(kira_dxml_parse(k_wayland_proto_xml, strlen(k_wayland_proto_xml), doc) == KIRA_DXML_OK);
    CHECK(strcmp(doc->protocol_name, "xdg_shell") == 0);
    CHECK(doc->interface_count == 2U);

    wm = kira_dxml_find_interface(doc, "xdg_wm_base");
    CHECK(wm != NULL);
    CHECK(wm->version == 5U);
    CHECK(wm->request_count == 3U);
    CHECK(wm->event_count == 1U);

    m = kira_dxml_find_member_by_kind(wm, "get_xdg_surface", KIRA_DXML_MEMBER_REQUEST);
    CHECK(m != NULL);
    CHECK(m->opcode == 1U);
    CHECK(strcmp(m->sig_in, "no") == 0);
    CHECK(strcmp(m->sig_out, "") == 0);
    CHECK(strcmp(m->args[0].iface, "xdg_surface") == 0);
    CHECK(strcmp(m->args[1].iface, "wl_surface") == 0);

    m = kira_dxml_find_member_by_kind(wm, "ping", KIRA_DXML_MEMBER_EVENT);
    CHECK(m != NULL);
    CHECK(m->opcode == 0U);
    CHECK(strcmp(m->sig_out, "u") == 0);

    top = kira_dxml_find_interface(doc, "xdg_toplevel");
    CHECK(top != NULL);

    m = kira_dxml_find_member(top, "set_title");
    CHECK(m != NULL);
    CHECK(strcmp(m->sig_in, "?s") == 0);
    CHECK(m->args[0].allow_null == true);

    m = kira_dxml_find_member(top, "set_parent");
    CHECK(m != NULL);
    CHECK(strcmp(m->sig_in, "?o") == 0);
    CHECK(strcmp(m->args[0].iface, "xdg_toplevel") == 0);

    m = kira_dxml_find_member(top, "configure");
    CHECK(m != NULL);
    CHECK(m->kind == KIRA_DXML_MEMBER_EVENT);
    CHECK(m->since == 1U);
    CHECK(strcmp(m->sig_out, "iia") == 0);

    free(doc);
}

static void test_streaming_chunked(void) {
    static const size_t chunk_sizes[] = { 1U, 3U, 7U, 19U, 64U };
    size_t c;
    size_t total_len = strlen(k_dbus_portal_xml);
    kira_dxml_doc_t *doc = (kira_dxml_doc_t *)calloc(1, sizeof(*doc));

    CHECK(doc != NULL);

    for (c = 0U; c < sizeof(chunk_sizes) / sizeof(chunk_sizes[0]); c++) {
        kira_dxml_parser_t parser;
        size_t pos = 0U;
        const kira_dxml_interface_t *fc;
        const kira_dxml_member_t *m;

        CHECK(kira_dxml_parser_init(&parser, doc) == KIRA_DXML_OK);
        while (pos < total_len) {
            size_t step = chunk_sizes[c];
            if (pos + step > total_len) {
                step = total_len - pos;
            }
            CHECK(kira_dxml_parser_feed(&parser, k_dbus_portal_xml + pos, step) == KIRA_DXML_OK);
            pos += step;
        }
        CHECK(kira_dxml_parser_finish(&parser) == KIRA_DXML_OK);
        CHECK(parser.bytes_fed == total_len);

        fc = kira_dxml_find_interface(doc, "org.freedesktop.portal.FileChooser");
        CHECK(fc != NULL);
        m = kira_dxml_find_member(fc, "SaveFile");
        CHECK(m != NULL);
        CHECK(strcmp(m->sig_in, "sa{sv}") == 0);
        CHECK(strcmp(m->sig_out, "o") == 0);
    }

    free(doc);
}

static void test_error_handling(void) {
    kira_dxml_doc_t *doc = (kira_dxml_doc_t *)calloc(1, sizeof(*doc));
    const char *bad_mismatch = "<node><interface name=\"a\"></node>";
    const char *bad_comment = "<node><!-- unclosed comment";
    const char *bad_pi = "<?xml version=\"1.0\"";
    const char *bad_dir =
        "<node><interface name=\"x\"><method name=\"m\">"
        "<arg name=\"a\" type=\"s\" direction=\"sideways\"/>"
        "</method></interface></node>";
    const char *bad_unclosed = "<node><interface name=\"x\"><method name=\"m\">";

    CHECK(doc != NULL);
    CHECK(kira_dxml_parse(bad_mismatch, strlen(bad_mismatch), doc) == KIRA_DXML_ERR_MISMATCHED_TAG);
    CHECK(kira_dxml_parse(bad_comment, strlen(bad_comment), doc) == KIRA_DXML_ERR_UNCLOSED_COMMENT);
    CHECK(kira_dxml_parse(bad_pi, strlen(bad_pi), doc) == KIRA_DXML_ERR_UNCLOSED_PI);
    CHECK(kira_dxml_parse(bad_dir, strlen(bad_dir), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(bad_unclosed, strlen(bad_unclosed), doc) == KIRA_DXML_ERR_UNCLOSED_TAG);
    CHECK(kira_dxml_parse(NULL, 0U, doc) == KIRA_DXML_ERR_INVALID_ARG);
    CHECK(strcmp(kira_dxml_status_str(KIRA_DXML_OK), "OK") == 0);
    CHECK(strcmp(kira_dxml_member_kind_str(KIRA_DXML_MEMBER_REQUEST), "request") == 0);

    free(doc);
}

static void test_rfc_w19_t3_a_hardening(void) {
    kira_dxml_doc_t *doc = (kira_dxml_doc_t *)calloc(1, sizeof(*doc));
    const char *dtd_subset =
        "<!DOCTYPE node [ <!ENTITY xxe \"boom\"> ]><node/>";
    const char embedded_nul[] = "<node>\0</node>";
    const char *nested_iface =
        "<node><interface name=\"outer\"><interface name=\"inner\"/></interface></node>";
    const char *nested_method =
        "<node><interface name=\"a\"><method name=\"m1\">"
        "<method name=\"m2\"/></method></interface></node>";
    const char *nested_signal =
        "<node><interface name=\"a\"><signal name=\"s1\">"
        "<event name=\"e1\"/></signal></interface></node>";
    const char *nested_request =
        "<protocol><interface name=\"a\"><request name=\"r1\">"
        "<signal name=\"s2\"/></request></interface></protocol>";
    const char *u32_overflow_ver =
        "<protocol><interface name=\"a\" version=\"4294967296\"/></protocol>";
    const char *u32_overflow_since =
        "<protocol><interface name=\"a\" version=\"1\">"
        "<event name=\"e\" since=\"99999999999\"/></interface></protocol>";
    const char *u32_trailing_ver =
        "<protocol><interface name=\"a\" version=\"5abc\"/></protocol>";
    const char *u32_trailing_since =
        "<protocol><interface name=\"a\" version=\"1\">"
        "<event name=\"e\" since=\"1x\"/></interface></protocol>";
    const char *u32_max_ok =
        "<protocol><interface name=\"a\" version=\"4294967295\">"
        "<event name=\"e\" since=\"4294967295\"/></interface></protocol>";
    const char *long_tag =
        "<aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/>"; /* 32 chars >= KIRA_DXML_MAX_TAG_LEN */
    const char *long_attr_name =
        "<node aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=\"1\"/>"; /* 32 chars >= KIRA_DXML_MAX_ATTR_NAME_LEN */
    const char *long_entity =
        "<node name=\"&abcdefghijkl;\"/>"; /* 12 chars >= sizeof(entity_buf) */
    char long_attr_val[200];
    char *big_buf;
    const kira_dxml_interface_t *iface;
    const kira_dxml_member_t *mem;
    size_t prefix_len;
    size_t suffix_len;

    CHECK(doc != NULL);

    /* 1. DTD internal subset rejection */
    CHECK(kira_dxml_parse(dtd_subset, strlen(dtd_subset), doc) == KIRA_DXML_ERR_SYNTAX);

    /* 2. Embedded NUL byte rejection */
    CHECK(kira_dxml_parse(embedded_nul, sizeof(embedded_nul) - 1U, doc) == KIRA_DXML_ERR_SYNTAX);

    /* 3. >64 KiB cap (exact 64 KiB passes, 64 KiB + 1 fails) */
    big_buf = (char *)malloc(KIRA_DXML_MAX_INPUT_BYTES + 2U);
    CHECK(big_buf != NULL);
    prefix_len = strlen("<node>");
    suffix_len = strlen("</node>");
    memcpy(big_buf, "<node>", prefix_len);
    memset(big_buf + prefix_len, ' ', KIRA_DXML_MAX_INPUT_BYTES - prefix_len - suffix_len);
    memcpy(big_buf + KIRA_DXML_MAX_INPUT_BYTES - suffix_len, "</node>", suffix_len);
    CHECK(kira_dxml_parse(big_buf, KIRA_DXML_MAX_INPUT_BYTES, doc) == KIRA_DXML_OK);

    memset(big_buf + prefix_len, ' ', KIRA_DXML_MAX_INPUT_BYTES + 1U - prefix_len - suffix_len);
    memcpy(big_buf + KIRA_DXML_MAX_INPUT_BYTES + 1U - suffix_len, "</node>", suffix_len);
    CHECK(kira_dxml_parse(big_buf, KIRA_DXML_MAX_INPUT_BYTES + 1U, doc) == KIRA_DXML_ERR_LIMIT_EXCEEDED);
    free(big_buf);

    /* 4. Fail-closed token buffer overflows */
    CHECK(kira_dxml_parse(long_tag, strlen(long_tag), doc) == KIRA_DXML_ERR_LIMIT_EXCEEDED);
    CHECK(kira_dxml_parse(long_attr_name, strlen(long_attr_name), doc) == KIRA_DXML_ERR_LIMIT_EXCEEDED);
    CHECK(kira_dxml_parse(long_entity, strlen(long_entity), doc) == KIRA_DXML_ERR_LIMIT_EXCEEDED);

    memcpy(long_attr_val, "<node name=\"", 12U);
    memset(long_attr_val + 12U, 'x', KIRA_DXML_MAX_ATTR_VAL_LEN);
    memcpy(long_attr_val + 12U + KIRA_DXML_MAX_ATTR_VAL_LEN, "\"/>", 4U);
    CHECK(kira_dxml_parse(long_attr_val, strlen(long_attr_val), doc) == KIRA_DXML_ERR_LIMIT_EXCEEDED);

    /* 5. Nested <interface> and nested member elements */
    CHECK(kira_dxml_parse(nested_iface, strlen(nested_iface), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(nested_method, strlen(nested_method), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(nested_signal, strlen(nested_signal), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(nested_request, strlen(nested_request), doc) == KIRA_DXML_ERR_SYNTAX);

    /* 6. dxml_parse_u32 overflow, trailing non-digits, and UINT32_MAX boundary */
    CHECK(kira_dxml_parse(u32_overflow_ver, strlen(u32_overflow_ver), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(u32_overflow_since, strlen(u32_overflow_since), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(u32_trailing_ver, strlen(u32_trailing_ver), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(u32_trailing_since, strlen(u32_trailing_since), doc) == KIRA_DXML_ERR_SYNTAX);
    CHECK(kira_dxml_parse(u32_max_ok, strlen(u32_max_ok), doc) == KIRA_DXML_OK);
    iface = kira_dxml_find_interface(doc, "a");
    CHECK(iface != NULL);
    CHECK(iface->version == 4294967295U);
    mem = kira_dxml_find_member(iface, "e");
    CHECK(mem != NULL);
    CHECK(mem->since == 4294967295U);

    free(doc);
}

int main(void) {
    test_dbus_introspection();
    test_wayland_protocol();
    test_streaming_chunked();
    test_error_handling();
    test_rfc_w19_t3_a_hardening();

    printf("PASS: test_dbus_xml (%d checks: D-Bus portal, Wayland xdg-shell, 1..64B streaming, error validation, RFC-W19-T3-A hardening)\n",
           g_checks);
    return 0;
}
