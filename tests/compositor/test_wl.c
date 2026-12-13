#include "kira_wl.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(kira_wl_header_t) == KIRA_WL_HEADER_SIZE,
               "Wayland wire header must be exactly 8 bytes");

static int g_pass = 0;
static int g_fail = 0;

#define EXPECT_TRUE(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

#define EXPECT_EQ_INT(actual, expected, msg) do { \
    int _a = (actual); \
    int _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %d, expected %d)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_U32(actual, expected, msg) do { \
    uint32_t _a = (actual); \
    uint32_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %u, expected %u)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_EQ_SIZE(actual, expected, msg) do { \
    size_t _a = (actual); \
    size_t _e = (expected); \
    if (_a == _e) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got %zu, expected %zu)\n", \
                __FILE__, __LINE__, (msg), _a, _e); \
    } \
} while (0)

#define EXPECT_STREQ(actual, expected, msg) do { \
    const char *_a = (actual); \
    const char *_e = (expected); \
    if (_a != NULL && _e != NULL && strcmp(_a, _e) == 0) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: %s (got '%s', expected '%s')\n", \
                __FILE__, __LINE__, (msg), _a ? _a : "(null)", _e ? _e : "(null)"); \
    } \
} while (0)

static void test_header_and_primitives(void) {
    uint32_t packed = kira_wl_pack_size_opcode(24U, 3U);
    EXPECT_EQ_U32(kira_wl_header_size(packed), 24U, "header size unpack");
    EXPECT_EQ_U32(kira_wl_header_opcode(packed), 3U, "header opcode unpack");

    uint8_t buf[64];
    memset(buf, 0xAA, sizeof(buf));

    kira_wl_writer_t w;
    EXPECT_EQ_INT(kira_wl_writer_init(&w, buf, sizeof(buf), 7U, 2U), KIRA_WL_OK, "writer init");
    EXPECT_EQ_INT(kira_wl_write_u32(&w, 0xDEADBEEFU), KIRA_WL_OK, "write u32");
    EXPECT_EQ_INT(kira_wl_write_i32(&w, -123456), KIRA_WL_OK, "write i32");
    EXPECT_EQ_INT(kira_wl_write_fixed(&w, kira_wl_fixed_from_double(-12.5)), KIRA_WL_OK, "write fixed");

    size_t msg_len = 0U;
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &msg_len), KIRA_WL_OK, "writer finish");
    EXPECT_EQ_SIZE(msg_len, 20U, "header(8) + 3*4 bytes = 20");

    kira_wl_reader_t r;
    EXPECT_EQ_INT(kira_wl_reader_init(&r, buf, msg_len), KIRA_WL_OK, "reader init");
    EXPECT_EQ_U32(r.obj_id, 7U, "decoded obj_id");
    EXPECT_EQ_U32(r.opcode, 2U, "decoded opcode");
    EXPECT_EQ_SIZE(kira_wl_reader_remaining(&r), 12U, "remaining payload bytes");

    uint32_t u = 0U;
    int32_t s = 0;
    kira_wl_fixed_t f = 0;
    EXPECT_EQ_INT(kira_wl_read_u32(&r, &u), KIRA_WL_OK, "read u32");
    EXPECT_EQ_INT(kira_wl_read_i32(&r, &s), KIRA_WL_OK, "read i32");
    EXPECT_EQ_INT(kira_wl_read_fixed(&r, &f), KIRA_WL_OK, "read fixed");
    EXPECT_EQ_U32(u, 0xDEADBEEFU, "u32 roundtrip");
    EXPECT_EQ_INT((int)s, -123456, "i32 roundtrip");
    EXPECT_EQ_INT((int)kira_wl_fixed_to_int(f), -12, "fixed to int");
    EXPECT_TRUE(kira_wl_fixed_to_double(f) == -12.5, "fixed to double exact -12.5");
    EXPECT_EQ_SIZE(kira_wl_reader_remaining(&r), 0U, "no remaining bytes");
    EXPECT_EQ_INT(kira_wl_read_u32(&r, &u), KIRA_WL_ERR_BOUNDS, "read past end fails");
}

static void test_padded_strings_and_arrays(void) {
    uint8_t buf[256];
    memset(buf, 0xFF, sizeof(buf)); /* Fill with 0xFF to verify zero-padding */

    kira_wl_writer_t w;
    EXPECT_EQ_INT(kira_wl_writer_init(&w, buf, sizeof(buf), 10U, 1U), KIRA_WL_OK, "writer init");

    /* Strings of every alignment remainder + NULL + empty */
    EXPECT_EQ_INT(kira_wl_write_string(&w, NULL), KIRA_WL_OK, "write NULL string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, ""), KIRA_WL_OK, "write empty string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "a"), KIRA_WL_OK, "write len-1 string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "ab"), KIRA_WL_OK, "write len-2 string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "abc"), KIRA_WL_OK, "write len-3 string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "abcd"), KIRA_WL_OK, "write len-4 string");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "wl_compositor"), KIRA_WL_OK, "write interface string");

    /* Byte arrays of various lengths */
    const uint8_t arr1[1] = {0x42U};
    const uint8_t arr3[3] = {0x11U, 0x22U, 0x33U};
    const uint8_t arr4[4] = {0xAAU, 0xBBU, 0xCCU, 0xDDU};
    const uint8_t arr5[5] = {1U, 2U, 3U, 4U, 5U};

    EXPECT_EQ_INT(kira_wl_write_array(&w, NULL, 0U), KIRA_WL_OK, "write empty array");
    EXPECT_EQ_INT(kira_wl_write_array(&w, arr1, sizeof(arr1)), KIRA_WL_OK, "write 1-byte array");
    EXPECT_EQ_INT(kira_wl_write_array(&w, arr3, sizeof(arr3)), KIRA_WL_OK, "write 3-byte array");
    EXPECT_EQ_INT(kira_wl_write_array(&w, arr4, sizeof(arr4)), KIRA_WL_OK, "write 4-byte array");
    EXPECT_EQ_INT(kira_wl_write_array(&w, arr5, sizeof(arr5)), KIRA_WL_OK, "write 5-byte array");

    size_t msg_len = 0U;
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &msg_len), KIRA_WL_OK, "finish strings+arrays");
    EXPECT_EQ_SIZE(msg_len & 3U, 0U, "total message size is 4-byte aligned");

    /* Verify exact zero-padding on "a" (offset: 8 + 4(NULL) + 8("") + 4(len=2) = 24; 'a','\0',0,0) */
    EXPECT_EQ_U32(buf[24], (uint32_t)'a', "char 'a'");
    EXPECT_EQ_U32(buf[25], 0U, "NUL terminator");
    EXPECT_EQ_U32(buf[26], 0U, "zero pad byte 1");
    EXPECT_EQ_U32(buf[27], 0U, "zero pad byte 2");

    kira_wl_reader_t r;
    EXPECT_EQ_INT(kira_wl_reader_init(&r, buf, msg_len), KIRA_WL_OK, "reader init");

    char sbuf[64];
    bool is_null = false;
    size_t slen = 99U;

    EXPECT_EQ_INT(kira_wl_read_string(&r, sbuf, sizeof(sbuf), &is_null, &slen), KIRA_WL_OK, "read NULL");
    EXPECT_TRUE(is_null, "NULL string flag");
    EXPECT_EQ_SIZE(slen, 0U, "NULL string len");

    EXPECT_EQ_INT(kira_wl_read_string(&r, sbuf, sizeof(sbuf), &is_null, &slen), KIRA_WL_OK, "read empty");
    EXPECT_TRUE(!is_null, "empty string not NULL");
    EXPECT_EQ_SIZE(slen, 0U, "empty string len");
    EXPECT_STREQ(sbuf, "", "empty string content");

    const char *expected_strs[] = {"a", "ab", "abc", "abcd", "wl_compositor"};
    for (size_t i = 0U; i < 5U; i++) {
        EXPECT_EQ_INT(kira_wl_read_string(&r, sbuf, sizeof(sbuf), &is_null, &slen),
                      KIRA_WL_OK, "read string");
        EXPECT_TRUE(!is_null, "non-null string");
        EXPECT_EQ_SIZE(slen, strlen(expected_strs[i]), "string len match");
        EXPECT_STREQ(sbuf, expected_strs[i], "string content match");
    }

    uint8_t abuf[16];
    size_t alen = 99U;

    EXPECT_EQ_INT(kira_wl_read_array(&r, abuf, sizeof(abuf), &alen), KIRA_WL_OK, "read empty array");
    EXPECT_EQ_SIZE(alen, 0U, "empty array len");

    EXPECT_EQ_INT(kira_wl_read_array(&r, abuf, sizeof(abuf), &alen), KIRA_WL_OK, "read 1-byte array");
    EXPECT_EQ_SIZE(alen, 1U, "1-byte array len");
    EXPECT_TRUE(memcmp(abuf, arr1, 1U) == 0, "1-byte array data");

    EXPECT_EQ_INT(kira_wl_read_array(&r, abuf, sizeof(abuf), &alen), KIRA_WL_OK, "read 3-byte array");
    EXPECT_EQ_SIZE(alen, 3U, "3-byte array len");
    EXPECT_TRUE(memcmp(abuf, arr3, 3U) == 0, "3-byte array data");

    EXPECT_EQ_INT(kira_wl_read_array(&r, abuf, sizeof(abuf), &alen), KIRA_WL_OK, "read 4-byte array");
    EXPECT_EQ_SIZE(alen, 4U, "4-byte array len");
    EXPECT_TRUE(memcmp(abuf, arr4, 4U) == 0, "4-byte array data");

    EXPECT_EQ_INT(kira_wl_read_array(&r, abuf, sizeof(abuf), &alen), KIRA_WL_OK, "read 5-byte array");
    EXPECT_EQ_SIZE(alen, 5U, "5-byte array len");
    EXPECT_TRUE(memcmp(abuf, arr5, 5U) == 0, "5-byte array data");

    EXPECT_EQ_SIZE(kira_wl_reader_remaining(&r), 0U, "exact packet consumption");
}

static void test_bounds_and_malformed_packets(void) {
    uint8_t raw[32];
    memset(raw, 0, sizeof(raw));

    /* 1. Truncated header (< 8 bytes) */
    EXPECT_EQ_INT(kira_wl_parse_header(raw, 4U, NULL, NULL, NULL),
                  KIRA_WL_ERR_INCOMPLETE, "truncated header");

    /* 2. Null object ID */
    uint32_t obj0 = 0U;
    uint32_t sz8 = kira_wl_pack_size_opcode(8U, 0U);
    memcpy(raw, &obj0, 4U);
    memcpy(raw + 4U, &sz8, 4U);
    EXPECT_EQ_INT(kira_wl_parse_header(raw, 8U, NULL, NULL, NULL),
                  KIRA_WL_ERR_MALFORMED, "null object id rejected");

    /* 3. Size < 8 */
    uint32_t obj1 = 1U;
    uint32_t sz4 = kira_wl_pack_size_opcode(4U, 0U);
    memcpy(raw, &obj1, 4U);
    memcpy(raw + 4U, &sz4, 4U);
    EXPECT_EQ_INT(kira_wl_parse_header(raw, 8U, NULL, NULL, NULL),
                  KIRA_WL_ERR_MALFORMED, "size < 8 rejected");

    /* 4. Unaligned size (10 bytes) */
    uint32_t sz10 = kira_wl_pack_size_opcode(10U, 0U);
    memcpy(raw, &obj1, 4U);
    memcpy(raw + 4U, &sz10, 4U);
    EXPECT_EQ_INT(kira_wl_parse_header(raw, 16U, NULL, NULL, NULL),
                  KIRA_WL_ERR_MALFORMED, "unaligned size rejected");

    /* 5. Truncated payload (header says 16, only 12 bytes available) */
    uint32_t sz16 = kira_wl_pack_size_opcode(16U, 0U);
    memcpy(raw, &obj1, 4U);
    memcpy(raw + 4U, &sz16, 4U);
    EXPECT_EQ_INT(kira_wl_parse_header(raw, 12U, NULL, NULL, NULL),
                  KIRA_WL_ERR_INCOMPLETE, "truncated payload rejected");

    /* 6. Malformed string missing NUL terminator */
    uint32_t bad_str_len = 4U;
    memcpy(raw + 8U, &bad_str_len, 4U);
    raw[12] = 'A';
    raw[13] = 'B';
    raw[14] = 'C';
    raw[15] = 'D'; /* Missing NUL */
    kira_wl_reader_t r;
    EXPECT_EQ_INT(kira_wl_reader_init(&r, raw, 16U), KIRA_WL_OK, "reader init for bad string");
    char small_out[8];
    EXPECT_EQ_INT(kira_wl_read_string(&r, small_out, sizeof(small_out), NULL, NULL),
                  KIRA_WL_ERR_MALFORMED, "non-NUL-terminated string rejected");

    /* 7. Overflowing string length (0xFFFFFFFE) */
    uint32_t huge_len = 0xFFFFFFFEU;
    memcpy(raw + 8U, &huge_len, 4U);
    EXPECT_EQ_INT(kira_wl_reader_init(&r, raw, 16U), KIRA_WL_OK, "reader init for huge string");
    EXPECT_EQ_INT(kira_wl_read_string(&r, small_out, sizeof(small_out), NULL, NULL),
                  KIRA_WL_ERR_BOUNDS, "overflow string length rejected");
    EXPECT_EQ_INT(kira_wl_read_array(&r, (uint8_t *)small_out, sizeof(small_out), NULL),
                  KIRA_WL_ERR_BOUNDS, "overflow array length rejected");

    /* 8. Output buffer too small preserves reader cursor */
    uint8_t good_pkt[32];
    size_t good_len = 0U;
    kira_wl_writer_t w;
    EXPECT_EQ_INT(kira_wl_writer_init(&w, good_pkt, sizeof(good_pkt), 5U, 0U), KIRA_WL_OK, "w init");
    EXPECT_EQ_INT(kira_wl_write_string(&w, "xdg_wm_base"), KIRA_WL_OK, "write xdg_wm_base");
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &good_len), KIRA_WL_OK, "w finish");

    EXPECT_EQ_INT(kira_wl_reader_init(&r, good_pkt, good_len), KIRA_WL_OK, "r init");
    char tiny[4];
    EXPECT_EQ_INT(kira_wl_read_string(&r, tiny, sizeof(tiny), NULL, NULL),
                  KIRA_WL_ERR_BUFFER_SMALL, "small output buffer rejected");
    char ok_out[32];
    EXPECT_EQ_INT(kira_wl_read_string(&r, ok_out, sizeof(ok_out), NULL, NULL),
                  KIRA_WL_OK, "cursor preserved after BUFFER_SMALL");
    EXPECT_STREQ(ok_out, "xdg_wm_base", "retry read succeeds");

    /* 9. Writer buffer too small */
    uint8_t tiny_wbuf[10];
    EXPECT_EQ_INT(kira_wl_writer_init(&w, tiny_wbuf, sizeof(tiny_wbuf), 1U, 0U), KIRA_WL_OK, "tiny w init");
    EXPECT_EQ_INT(kira_wl_write_u32(&w, 123U), KIRA_WL_ERR_BUFFER_SMALL, "write past cap fails");
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, NULL), KIRA_WL_ERR_BUFFER_SMALL, "finish propagates error");
}

static void test_registry_handshake_and_dispatch(void) {
    kira_wl_server_t srv;
    EXPECT_EQ_INT(kira_wl_server_init(&srv), KIRA_WL_OK, "server init");

    /* Verify built-in display & core globals */
    const kira_wl_object_t *disp = kira_wl_server_find_object(&srv, KIRA_WL_DISPLAY_ID);
    EXPECT_TRUE(disp != NULL, "wl_display object present");
    EXPECT_STREQ(disp ? disp->interface : NULL, KIRA_WL_IFACE_DISPLAY, "id 1 is wl_display");

    const kira_wl_global_t *g_comp = kira_wl_server_find_global(&srv, KIRA_WL_IFACE_COMPOSITOR);
    const kira_wl_global_t *g_xdg = kira_wl_server_find_global(&srv, KIRA_WL_IFACE_XDG_WM_BASE);
    EXPECT_TRUE(g_comp != NULL && g_comp->version == KIRA_WL_VER_COMPOSITOR, "wl_compositor global");
    EXPECT_TRUE(g_xdg != NULL && g_xdg->version == KIRA_WL_VER_XDG_WM_BASE, "xdg_wm_base global");

    /* Register an additional custom global (wl_shm) */
    uint32_t shm_name = 0U;
    EXPECT_EQ_INT(kira_wl_server_add_global(&srv, "wl_shm", 1U, &shm_name), KIRA_WL_OK, "add wl_shm");
    EXPECT_TRUE(shm_name > 0U, "wl_shm got monotonic name");

    /* Step 1: Client sends wl_display::get_registry(2) + wl_display::sync(3) in one stream */
    uint8_t req_stream[256];
    size_t req_off = 0U;
    size_t n = 0U;

    EXPECT_EQ_INT(kira_wl_encode_display_get_registry(req_stream + req_off,
                                                      sizeof(req_stream) - req_off, 2U, &n),
                  KIRA_WL_OK, "encode get_registry");
    req_off += n;

    EXPECT_EQ_INT(kira_wl_encode_display_sync(req_stream + req_off,
                                              sizeof(req_stream) - req_off, 3U, &n),
                  KIRA_WL_OK, "encode sync");
    req_off += n;

    uint8_t evt_stream[1024];
    size_t consumed = 0U;
    size_t evt_len = 0U;
    EXPECT_EQ_INT(kira_wl_server_process_stream(&srv, req_stream, req_off,
                                                &consumed, evt_stream, sizeof(evt_stream), &evt_len),
                  KIRA_WL_OK, "process handshake stream");
    EXPECT_EQ_SIZE(consumed, req_off, "all request bytes consumed");
    EXPECT_TRUE(evt_len > 0U, "server produced events");

    /* Parse all returned events: 3 globals + callback::done + display::delete_id = 5 packets */
    size_t parse_off = 0U;
    kira_wl_packet_t pkt;
    int global_events = 0;
    bool saw_compositor = false;
    bool saw_xdg = false;
    bool saw_shm = false;
    bool saw_cb_done = false;
    bool saw_delete_cb = false;
    uint32_t comp_global_name = 0U;
    uint32_t xdg_global_name = 0U;

    while (parse_off < evt_len) {
        EXPECT_EQ_INT(kira_wl_next_packet(evt_stream, evt_len, &parse_off, &pkt),
                      KIRA_WL_OK, "parse server event");
        kira_wl_reader_t r;
        EXPECT_EQ_INT(kira_wl_reader_init(&r, pkt.raw, pkt.size), KIRA_WL_OK, "event reader init");

        if (pkt.header.obj_id == 2U && pkt.opcode == KIRA_WL_REGISTRY_EVT_GLOBAL) {
            uint32_t gname = 0U, gver = 0U;
            char giface[64];
            EXPECT_EQ_INT(kira_wl_read_u32(&r, &gname), KIRA_WL_OK, "read global name");
            EXPECT_EQ_INT(kira_wl_read_string(&r, giface, sizeof(giface), NULL, NULL),
                          KIRA_WL_OK, "read global iface");
            EXPECT_EQ_INT(kira_wl_read_u32(&r, &gver), KIRA_WL_OK, "read global ver");
            global_events++;
            if (strcmp(giface, KIRA_WL_IFACE_COMPOSITOR) == 0) {
                saw_compositor = true;
                comp_global_name = gname;
            } else if (strcmp(giface, KIRA_WL_IFACE_XDG_WM_BASE) == 0) {
                saw_xdg = true;
                xdg_global_name = gname;
            } else if (strcmp(giface, "wl_shm") == 0) {
                saw_shm = true;
            }
        } else if (pkt.header.obj_id == 3U && pkt.opcode == KIRA_WL_CALLBACK_EVT_DONE) {
            uint32_t serial = 0U;
            EXPECT_EQ_INT(kira_wl_read_u32(&r, &serial), KIRA_WL_OK, "read callback serial");
            EXPECT_TRUE(serial >= 1U, "valid callback serial");
            saw_cb_done = true;
        } else if (pkt.header.obj_id == KIRA_WL_DISPLAY_ID &&
                   pkt.opcode == KIRA_WL_DISPLAY_EVT_DELETE_ID) {
            uint32_t del_id = 0U;
            EXPECT_EQ_INT(kira_wl_read_u32(&r, &del_id), KIRA_WL_OK, "read delete_id");
            if (del_id == 3U) {
                saw_delete_cb = true;
            }
        }
    }

    EXPECT_EQ_INT(global_events, 3, "advertised 3 globals");
    EXPECT_TRUE(saw_compositor && saw_xdg && saw_shm, "saw wl_compositor, xdg_wm_base, wl_shm");
    EXPECT_TRUE(saw_cb_done && saw_delete_cb, "saw callback done + delete_id");

    /* Step 2: Bind wl_compositor (id=4) and xdg_wm_base (id=5), create surface (id=6),
     * create xdg_surface (id=7), and send pong (serial=42) */
    req_off = 0U;
    EXPECT_EQ_INT(kira_wl_encode_registry_bind(req_stream + req_off, sizeof(req_stream) - req_off,
                                               2U, comp_global_name, KIRA_WL_IFACE_COMPOSITOR,
                                               5U, 4U, &n),
                  KIRA_WL_OK, "encode bind compositor");
    req_off += n;

    EXPECT_EQ_INT(kira_wl_encode_registry_bind(req_stream + req_off, sizeof(req_stream) - req_off,
                                               2U, xdg_global_name, KIRA_WL_IFACE_XDG_WM_BASE,
                                               6U, 5U, &n),
                  KIRA_WL_OK, "encode bind xdg_wm_base");
    req_off += n;

    EXPECT_EQ_INT(kira_wl_encode_compositor_create_surface(req_stream + req_off,
                                                           sizeof(req_stream) - req_off,
                                                           4U, 6U, &n),
                  KIRA_WL_OK, "encode create_surface");
    req_off += n;

    EXPECT_EQ_INT(kira_wl_encode_xdg_get_surface(req_stream + req_off,
                                                 sizeof(req_stream) - req_off,
                                                 5U, 7U, 6U, &n),
                  KIRA_WL_OK, "encode get_xdg_surface");
    req_off += n;

    EXPECT_EQ_INT(kira_wl_encode_xdg_pong(req_stream + req_off,
                                          sizeof(req_stream) - req_off,
                                          5U, 42U, &n),
                  KIRA_WL_OK, "encode xdg_wm_base::pong");
    req_off += n;

    /* Append a trailing 5-byte partial packet to verify stream framing pauses cleanly */
    req_stream[req_off] = 0x06U;
    req_stream[req_off + 1U] = 0x00U;
    req_stream[req_off + 2U] = 0x00U;
    req_stream[req_off + 3U] = 0x00U;
    req_stream[req_off + 4U] = 0x00U;

    EXPECT_EQ_INT(kira_wl_server_process_stream(&srv, req_stream, req_off + 5U,
                                                &consumed, evt_stream, sizeof(evt_stream), &evt_len),
                  KIRA_WL_OK, "process bind/surface stream with trailing partial");
    EXPECT_EQ_SIZE(consumed, req_off, "trailing partial packet left unconsumed");

    const kira_wl_object_t *o_comp = kira_wl_server_find_object(&srv, 4U);
    const kira_wl_object_t *o_xdg = kira_wl_server_find_object(&srv, 5U);
    const kira_wl_object_t *o_surf = kira_wl_server_find_object(&srv, 6U);
    const kira_wl_object_t *o_xsurf = kira_wl_server_find_object(&srv, 7U);
    EXPECT_TRUE(o_comp != NULL && o_comp->version == 5U, "bound wl_compositor v5");
    EXPECT_TRUE(o_xdg != NULL && o_xdg->version == 6U, "bound xdg_wm_base v6");
    EXPECT_TRUE(o_surf != NULL && strcmp(o_surf->interface, KIRA_WL_IFACE_SURFACE) == 0,
                "created wl_surface id=6");
    EXPECT_TRUE(o_xsurf != NULL && o_xsurf->parent_id == 6U, "created xdg_surface id=7");
    EXPECT_EQ_U32(srv.last_pong_serial, 42U, "recorded xdg_wm_base::pong serial");

    /* Step 3: Commit & destroy surface */
    uint8_t commit_pkt[16];
    kira_wl_writer_t w;
    EXPECT_EQ_INT(kira_wl_writer_init(&w, commit_pkt, sizeof(commit_pkt),
                                      6U, KIRA_WL_SURFACE_REQ_COMMIT),
                  KIRA_WL_OK, "encode surface commit");
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &n), KIRA_WL_OK, "finish commit");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, commit_pkt, n, evt_stream, sizeof(evt_stream), &evt_len),
                  KIRA_WL_OK, "dispatch surface commit");
    EXPECT_EQ_U32(srv.surface_commit_count, 1U, "surface commit counted");

    uint8_t destroy_pkt[16];
    EXPECT_EQ_INT(kira_wl_writer_init(&w, destroy_pkt, sizeof(destroy_pkt),
                                      6U, KIRA_WL_SURFACE_REQ_DESTROY),
                  KIRA_WL_OK, "encode surface destroy");
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &n), KIRA_WL_OK, "finish destroy");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, destroy_pkt, n, evt_stream, sizeof(evt_stream), &evt_len),
                  KIRA_WL_OK, "dispatch surface destroy");
    EXPECT_TRUE(kira_wl_server_find_object(&srv, 6U) == NULL, "surface removed after destroy");
    EXPECT_TRUE(evt_len == 12U, "delete_id event emitted (12 bytes)");

    /* Remove custom global */
    EXPECT_EQ_INT(kira_wl_server_remove_global(&srv, shm_name), KIRA_WL_OK, "remove wl_shm");
    EXPECT_TRUE(kira_wl_server_find_global(&srv, "wl_shm") == NULL, "wl_shm removed");
}

static void test_protocol_errors(void) {
    kira_wl_server_t srv;
    EXPECT_EQ_INT(kira_wl_server_init(&srv), KIRA_WL_OK, "server init");

    uint8_t req[128];
    uint8_t evt[256];
    size_t req_len = 0U, evt_len = 0U;

    /* 1. Unknown object ID -> emits wl_display::error(INVALID_OBJECT) */
    kira_wl_writer_t w;
    EXPECT_EQ_INT(kira_wl_writer_init(&w, req, sizeof(req), 99U, 0U), KIRA_WL_OK, "req unknown obj");
    EXPECT_EQ_INT(kira_wl_writer_finish(&w, &req_len), KIRA_WL_OK, "finish unknown obj");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, req, req_len, evt, sizeof(evt), &evt_len),
                  KIRA_WL_ERR_NO_OBJECT, "unknown object rejected");
    EXPECT_TRUE(evt_len > KIRA_WL_HEADER_SIZE, "error event emitted");

    kira_wl_reader_t r;
    EXPECT_EQ_INT(kira_wl_reader_init(&r, evt, evt_len), KIRA_WL_OK, "read error event");
    EXPECT_EQ_U32(r.obj_id, KIRA_WL_DISPLAY_ID, "error event from wl_display");
    EXPECT_EQ_U32(r.opcode, KIRA_WL_DISPLAY_EVT_ERROR, "error event opcode 0");
    uint32_t err_obj = 0U, err_code = 99U;
    char err_msg[64];
    EXPECT_EQ_INT(kira_wl_read_u32(&r, &err_obj), KIRA_WL_OK, "read err obj");
    EXPECT_EQ_INT(kira_wl_read_u32(&r, &err_code), KIRA_WL_OK, "read err code");
    EXPECT_EQ_INT(kira_wl_read_string(&r, err_msg, sizeof(err_msg), NULL, NULL),
                  KIRA_WL_OK, "read err msg");
    EXPECT_EQ_U32(err_obj, 99U, "error points to obj 99");
    EXPECT_EQ_U32(err_code, KIRA_WL_DISPLAY_ERR_INVALID_OBJECT, "error code INVALID_OBJECT");

    /* 2. Bind registry (id=2), then test unsupported version (v99) and duplicate ID */
    EXPECT_EQ_INT(kira_wl_encode_display_get_registry(req, sizeof(req), 2U, &req_len),
                  KIRA_WL_OK, "encode get_registry");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, req, req_len, evt, sizeof(evt), &evt_len),
                  KIRA_WL_OK, "dispatch get_registry");

    const kira_wl_global_t *g_comp = kira_wl_server_find_global(&srv, KIRA_WL_IFACE_COMPOSITOR);
    EXPECT_TRUE(g_comp != NULL, "compositor global found");

    EXPECT_EQ_INT(kira_wl_encode_registry_bind(req, sizeof(req), 2U, g_comp->name,
                                               KIRA_WL_IFACE_COMPOSITOR, 99U, 10U, &req_len),
                  KIRA_WL_OK, "encode bad version bind");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, req, req_len, evt, sizeof(evt), &evt_len),
                  KIRA_WL_ERR_VERSION, "unsupported version rejected");

    /* Mismatched interface string for global name */
    EXPECT_EQ_INT(kira_wl_encode_registry_bind(req, sizeof(req), 2U, g_comp->name,
                                               KIRA_WL_IFACE_XDG_WM_BASE, 1U, 10U, &req_len),
                  KIRA_WL_OK, "encode mismatched interface bind");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, req, req_len, evt, sizeof(evt), &evt_len),
                  KIRA_WL_ERR_NO_GLOBAL, "mismatched interface rejected");

    /* Duplicate object ID (try binding to id=2 which is already wl_registry) */
    EXPECT_EQ_INT(kira_wl_encode_registry_bind(req, sizeof(req), 2U, g_comp->name,
                                               KIRA_WL_IFACE_COMPOSITOR, 1U, 2U, &req_len),
                  KIRA_WL_OK, "encode duplicate id bind");
    EXPECT_EQ_INT(kira_wl_server_dispatch(&srv, req, req_len, evt, sizeof(evt), &evt_len),
                  KIRA_WL_ERR_DUPLICATE_ID, "duplicate object id rejected");

    /* Diagnostics coverage */
    EXPECT_STREQ(kira_wl_strerror(KIRA_WL_OK), "ok", "strerror ok");
    EXPECT_STREQ(kira_wl_strerror(KIRA_WL_ERR_BOUNDS), "wire read out of bounds", "strerror bounds");
}

int main(void) {
    test_header_and_primitives();
    test_padded_strings_and_arrays();
    test_bounds_and_malformed_packets();
    test_registry_handshake_and_dispatch();
    test_protocol_errors();

    printf("test_wl: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
