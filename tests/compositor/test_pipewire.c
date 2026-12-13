#include "kira_pipewire.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_spa_pod_primitives_and_alignment(void) {
    uint8_t buf[512];
    kira_pw_pod_builder_t b;
    kira_pw_pod_builder_init(&b, buf, sizeof(buf));

    assert(kira_pw_pod_write_bool(&b, true) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 16U); /* 8 hdr + 4 val + 4 pad */

    assert(kira_pw_pod_write_id(&b, 0x00020001U) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 32U);

    assert(kira_pw_pod_write_int(&b, -48000) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 48U);

    assert(kira_pw_pod_write_long(&b, 0x1122334455667788LL) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 64U);

    assert(kira_pw_pod_write_float(&b, 0.75f) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 80U);

    /* "KiraOS" -> 6 chars + NUL = 7 bytes -> padded to 8 -> total 16 bytes */
    assert(kira_pw_pod_write_string(&b, "KiraOS") == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 96U);

    /* Check zero-padding byte after NUL terminator */
    assert(buf[80 + 8 + 6] == '\0');
    assert(buf[80 + 8 + 7] == 0x00U);

    kira_pw_rectangle_t rect = { 1920U, 1080U };
    assert(kira_pw_pod_write_rectangle(&b, rect) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 112U);

    kira_pw_fraction_t frac = { 256U, 48000U };
    assert(kira_pw_pod_write_fraction(&b, frac) == KIRA_PW_OK);
    assert(kira_pw_pod_builder_size(&b) == 128U);
    assert((kira_pw_pod_builder_size(&b) % 8U) == 0U);

    /* Decode all 8 primitive PODs back and verify exact round-trip */
    kira_pw_pod_parser_t p;
    kira_pw_pod_parser_init(&p, buf, kira_pw_pod_builder_size(&b));

    kira_pw_pod_value_t v;
    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Bool && v.raw_size == 4U && v.v.b == true);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Id && v.raw_size == 4U && v.v.id == 0x00020001U);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Int && v.raw_size == 4U && v.v.i32 == -48000);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Long && v.raw_size == 8U && v.v.i64 == 0x1122334455667788LL);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Float && v.raw_size == 4U && (v.v.f32 > 0.749999f && v.v.f32 < 0.750001f));

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_String && v.raw_size == 7U);
    assert(v.v.str.len == 6U && strcmp(v.v.str.ptr, "KiraOS") == 0);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Rectangle && v.v.rect.width == 1920U && v.v.rect.height == 1080U);

    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_OK);
    assert(v.type == KIRA_PW_SPA_TYPE_Fraction && v.v.frac.num == 256U && v.v.frac.denom == 48000U);

    assert(kira_pw_pod_parser_eof(&p));
    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_ERR_TRUNCATED);
}

static void test_spa_pod_error_handling(void) {
    uint8_t tiny[8];
    kira_pw_pod_builder_t b;
    kira_pw_pod_builder_init(&b, tiny, sizeof(tiny));
    assert(kira_pw_pod_write_int(&b, 42) == KIRA_PW_ERR_NO_SPACE);
    assert(b.overflow == true);

    /* Malformed non-NUL-terminated string POD */
    uint8_t bad_str[16];
    uint32_t sz = 4U;
    uint32_t ty = (uint32_t)KIRA_PW_SPA_TYPE_String;
    memcpy(bad_str, &sz, 4U);
    memcpy(bad_str + 4U, &ty, 4U);
    memcpy(bad_str + 8U, "ABCD", 4U);
    memset(bad_str + 12U, 0, 4U);

    kira_pw_pod_parser_t p;
    kira_pw_pod_parser_init(&p, bad_str, sizeof(bad_str));
    kira_pw_pod_value_t v;
    assert(kira_pw_pod_read_next(&p, &v) == KIRA_PW_ERR_MALFORMED);
}

static void test_graph_cycle_detection_and_topo_sort(void) {
    kira_pw_graph_t g;
    kira_pw_graph_init(&g);

    uint32_t n_src = 0, n_fx1 = 0, n_fx2 = 0, n_sink = 0;
    assert(kira_pw_graph_add_node(&g, "mic-in", KIRA_PW_NODE_AUDIO_SOURCE,
                                  KIRA_PW_TRANSPORT_INTERNAL, 100, 48000, 1, &n_src) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "denoise-stream", KIRA_PW_NODE_STREAM_INPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 1, &n_fx1) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "monitor-stream", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &n_fx2) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "internal-speakers", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_INTERNAL, 100, 48000, 2, &n_sink) == KIRA_PW_OK);

    assert(kira_pw_graph_add_link(&g, n_src, n_fx1, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_add_link(&g, n_fx1, n_fx2, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_add_link(&g, n_fx2, n_sink, NULL) == KIRA_PW_OK);

    /* Self-loop and back-edges must be rejected by DFS cycle detector */
    assert(kira_pw_graph_would_create_cycle(&g, n_fx1, n_fx1) == true);
    assert(kira_pw_graph_add_link(&g, n_fx1, n_fx1, NULL) == KIRA_PW_ERR_CYCLE);

    assert(kira_pw_graph_would_create_cycle(&g, n_sink, n_src) == true);
    assert(kira_pw_graph_add_link(&g, n_sink, n_src, NULL) == KIRA_PW_ERR_CYCLE);

    assert(kira_pw_graph_would_create_cycle(&g, n_fx2, n_src) == true);
    assert(kira_pw_graph_add_link(&g, n_fx2, n_src, NULL) == KIRA_PW_ERR_CYCLE);

    /* Duplicate link must be rejected */
    assert(kira_pw_graph_add_link(&g, n_src, n_fx1, NULL) == KIRA_PW_ERR_DUPLICATE);
    assert(kira_pw_graph_has_cycle(&g) == false);

    /* Topological order must place n_src -> n_fx1 -> n_fx2 -> n_sink */
    uint32_t order[8];
    size_t count = 0;
    assert(kira_pw_graph_topo_sort(&g, order, 8, &count) == KIRA_PW_OK);
    assert(count == 4U);
    assert(order[0] == n_src && order[1] == n_fx1 && order[2] == n_fx2 && order[3] == n_sink);
}

static void test_graph_hotplug_bt_usbc_and_default_sink_switching(void) {
    kira_pw_graph_t g;
    kira_pw_graph_init(&g);

    uint32_t spk_id = 0, hdmi_id = 0, music_id = 0, browser_id = 0, pinned_id = 0;
    assert(kira_pw_graph_add_node(&g, "Built-in Speakers", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_INTERNAL, 100, 48000, 2, &spk_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "HDMI-0 Audio", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_HDMI, 80, 48000, 2, &hdmi_id) == KIRA_PW_OK);
    assert(kira_pw_graph_get_default_sink(&g) == spk_id);

    /* Two streams following default + one pinned stream on HDMI */
    assert(kira_pw_graph_add_node(&g, "KiraMusic", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &music_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "KiraBrowser", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &browser_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "KiraCinema-Pinned", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &pinned_id) == KIRA_PW_OK);
    assert(kira_pw_graph_set_node_follow_default(&g, pinned_id, false) == KIRA_PW_OK);

    assert(kira_pw_graph_route_stream_to_default(&g, music_id, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_route_stream_to_default(&g, browser_id, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_add_link(&g, pinned_id, hdmi_id, NULL) == KIRA_PW_OK);

    /* Hot-plug USB-C DAC: becomes default, reroutes music + browser, leaves pinned on HDMI */
    uint32_t usbc_id = 0;
    size_t rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_connect(&g, "USB-C HiFi DAC",
                                              KIRA_PW_TRANSPORT_USBC, 200,
                                              96000, 2, &usbc_id, &rerouted) == KIRA_PW_OK);
    assert(kira_pw_graph_get_default_sink(&g) == usbc_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, music_id, usbc_id) != NULL);
    assert(kira_pw_graph_find_link(&g, browser_id, usbc_id) != NULL);
    assert(kira_pw_graph_find_link(&g, music_id, spk_id) == NULL);
    assert(kira_pw_graph_find_link(&g, pinned_id, hdmi_id) != NULL);

    /* Hot-plug Bluetooth headphones: overrides USB-C as default, reroutes both streams */
    uint32_t bt_id = 0;
    rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_connect(&g, "Sony WH-1000XM5 (LDAC)",
                                              KIRA_PW_TRANSPORT_BLUETOOTH, 300,
                                              48000, 2, &bt_id, &rerouted) == KIRA_PW_OK);
    assert(kira_pw_graph_get_default_sink(&g) == bt_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, music_id, bt_id) != NULL);
    assert(kira_pw_graph_find_link(&g, browser_id, bt_id) != NULL);
    assert(kira_pw_graph_find_link(&g, music_id, usbc_id) == NULL);

    /* Disconnect Bluetooth -> automatically falls back to USB-C (prio 200 > internal 100) */
    uint32_t fallback_sink = 0;
    rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_disconnect(&g, bt_id, &fallback_sink, &rerouted) == KIRA_PW_OK);
    assert(fallback_sink == usbc_id);
    assert(kira_pw_graph_get_default_sink(&g) == usbc_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, music_id, usbc_id) != NULL);
    assert(kira_pw_graph_find_link(&g, browser_id, usbc_id) != NULL);

    /* Disconnect USB-C -> automatically falls back to Built-in Speakers (prio 100 > HDMI 80) */
    fallback_sink = 0;
    rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_disconnect(&g, usbc_id, &fallback_sink, &rerouted) == KIRA_PW_OK);
    assert(fallback_sink == spk_id);
    assert(kira_pw_graph_get_default_sink(&g) == spk_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, music_id, spk_id) != NULL);
    assert(kira_pw_graph_find_link(&g, browser_id, spk_id) != NULL);

    /* Explicit default-sink switch to HDMI */
    rerouted = 0;
    assert(kira_pw_graph_set_default_sink(&g, hdmi_id, &rerouted) == KIRA_PW_OK);
    assert(kira_pw_graph_get_default_sink(&g) == hdmi_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, music_id, hdmi_id) != NULL);
    assert(kira_pw_graph_find_link(&g, browser_id, hdmi_id) != NULL);
    assert(kira_pw_graph_find_link(&g, pinned_id, hdmi_id) != NULL);
}

static void test_node_spa_pod_object_roundtrip(void) {
    kira_pw_graph_t g;
    kira_pw_graph_init(&g);

    uint32_t sink_id = 0;
    assert(kira_pw_graph_add_node(&g, "USB-C Studio DAC", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_USBC, 250, 96000, 2, &sink_id) == KIRA_PW_OK);
    const kira_pw_node_t *node = kira_pw_graph_find_node(&g, sink_id);
    assert(node != NULL);

    uint8_t pod_buf[512];
    size_t pod_len = 0;
    assert(kira_pw_node_encode_pod(node, pod_buf, sizeof(pod_buf), &pod_len) == KIRA_PW_OK);
    assert(pod_len > 0U && (pod_len % 8U) == 0U);

    kira_pw_pod_parser_t p;
    kira_pw_pod_parser_init(&p, pod_buf, pod_len);
    kira_pw_pod_value_t obj_val;
    assert(kira_pw_pod_read_next(&p, &obj_val) == KIRA_PW_OK);
    assert(obj_val.type == KIRA_PW_SPA_TYPE_Object);
    assert(obj_val.v.obj.object_type == KIRA_PW_SPA_OBJECT_Props);
    assert(obj_val.v.obj.object_id == KIRA_PW_SPA_PARAM_Props);
    assert(kira_pw_pod_parser_eof(&p));

    kira_pw_pod_object_iter_t it;
    kira_pw_pod_object_iter_init(&it, &obj_val.v.obj);

    int prop_count = 0;
    bool seen_name = false, seen_rate = false, seen_lat = false;
    while (!kira_pw_pod_object_iter_eof(&it)) {
        kira_pw_pod_prop_t prop;
        assert(kira_pw_pod_object_iter_next(&it, &prop) == KIRA_PW_OK);
        ++prop_count;
        if (prop.key == KIRA_PW_SPA_PROP_deviceName) {
            assert(prop.value.type == KIRA_PW_SPA_TYPE_String);
            assert(strcmp(prop.value.v.str.ptr, "USB-C Studio DAC") == 0);
            seen_name = true;
        } else if (prop.key == KIRA_PW_SPA_PROP_rate) {
            assert(prop.value.type == KIRA_PW_SPA_TYPE_Int);
            assert(prop.value.v.i32 == 96000);
            seen_rate = true;
        } else if (prop.key == KIRA_PW_SPA_PROP_latency) {
            assert(prop.value.type == KIRA_PW_SPA_TYPE_Fraction);
            assert(prop.value.v.frac.num == 256U && prop.value.v.frac.denom == 96000U);
            seen_lat = true;
        }
    }
    assert(prop_count == 7 && seen_name && seen_rate && seen_lat);
}


static void test_last_sink_unplug_virtual_null_sink_failover(void) {
    kira_pw_graph_t g;
    kira_pw_graph_init(&g);

    assert(kira_pw_graph_ensure_null_sink(NULL, NULL) == KIRA_PW_ERR_INVALID);

    uint32_t usbc_id = 0, game1_id = 0, game2_id = 0;
    assert(kira_pw_graph_add_node(&g, "USB-C Gaming DAC", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_USBC, 200, 48000, 2, &usbc_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "Cyberpunk-Game-Audio", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &game1_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "VoiceChat-Output", KIRA_PW_NODE_STREAM_OUTPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 2, &game2_id) == KIRA_PW_OK);

    assert(kira_pw_graph_route_stream_to_default(&g, game1_id, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_route_stream_to_default(&g, game2_id, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_find_link(&g, game1_id, usbc_id) != NULL);
    assert(kira_pw_graph_find_link(&g, game2_id, usbc_id) != NULL);

    /* Unplug the ONLY physical sink -> must auto-failover to virtual null sink */
    uint32_t fallback_sink = 0;
    size_t rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_disconnect(&g, usbc_id, &fallback_sink, &rerouted) == KIRA_PW_OK);
    assert(fallback_sink != 0U);
    assert(kira_pw_graph_get_default_sink(&g) == fallback_sink);
    assert(rerouted == 2U);

    const kira_pw_node_t *null_node = kira_pw_graph_find_node(&g, fallback_sink);
    assert(null_node != NULL);
    assert(null_node->type == KIRA_PW_NODE_AUDIO_SINK);
    assert(null_node->transport == KIRA_PW_TRANSPORT_VIRTUAL);
    assert(kira_pw_graph_find_link(&g, game1_id, fallback_sink) != NULL);
    assert(kira_pw_graph_find_link(&g, game2_id, fallback_sink) != NULL);

    /* Calling ensure_null_sink again must return the existing virtual null sink */
    uint32_t same_null_id = 0;
    assert(kira_pw_graph_ensure_null_sink(&g, &same_null_id) == KIRA_PW_OK);
    assert(same_null_id == fallback_sink);

    /* Reconnecting a physical sink preempts the null sink and reroutes both streams */
    uint32_t hdmi_id = 0;
    rerouted = 0;
    assert(kira_pw_graph_hotplug_sink_connect(&g, "HDMI-1 Speakers",
                                              KIRA_PW_TRANSPORT_HDMI, 80,
                                              48000, 2, &hdmi_id, &rerouted) == KIRA_PW_OK);
    assert(kira_pw_graph_get_default_sink(&g) == hdmi_id);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, game1_id, hdmi_id) != NULL);
    assert(kira_pw_graph_find_link(&g, game2_id, hdmi_id) != NULL);
}

static void test_custom_latency_frames_in_spa_pod(void) {
    kira_pw_node_t node;
    memset(&node, 0, sizeof(node));
    node.id = 7U;
    strncpy(node.name, "ProAudio-LowLatency", KIRA_PW_NAME_MAX - 1U);
    node.type = KIRA_PW_NODE_AUDIO_SINK;
    node.transport = KIRA_PW_TRANSPORT_USBC;
    node.priority = 300;
    node.sample_rate = 48000U;
    node.channels = 2U;
    node.latency_frames = 64U;
    node.volume = 1.0f;
    node.active = true;

    uint8_t pod_buf[512];
    size_t pod_len = 0;
    assert(kira_pw_node_encode_pod(&node, pod_buf, sizeof(pod_buf), &pod_len) == KIRA_PW_OK);

    kira_pw_pod_parser_t p;
    kira_pw_pod_parser_init(&p, pod_buf, pod_len);
    kira_pw_pod_value_t obj_val;
    assert(kira_pw_pod_read_next(&p, &obj_val) == KIRA_PW_OK);
    assert(obj_val.type == KIRA_PW_SPA_TYPE_Object);

    kira_pw_pod_object_iter_t it;
    kira_pw_pod_object_iter_init(&it, &obj_val.v.obj);
    bool seen_lat = false;
    while (!kira_pw_pod_object_iter_eof(&it)) {
        kira_pw_pod_prop_t prop;
        assert(kira_pw_pod_object_iter_next(&it, &prop) == KIRA_PW_OK);
        if (prop.key == KIRA_PW_SPA_PROP_latency) {
            assert(prop.value.type == KIRA_PW_SPA_TYPE_Fraction);
            assert(prop.value.v.frac.num == 64U && prop.value.v.frac.denom == 48000U);
            seen_lat = true;
        }
    }
    assert(seen_lat);

    /* Zero latency_frames must fall back to 256U */
    node.latency_frames = 0U;
    pod_len = 0;
    assert(kira_pw_node_encode_pod(&node, pod_buf, sizeof(pod_buf), &pod_len) == KIRA_PW_OK);
    kira_pw_pod_parser_init(&p, pod_buf, pod_len);
    assert(kira_pw_pod_read_next(&p, &obj_val) == KIRA_PW_OK);
    kira_pw_pod_object_iter_init(&it, &obj_val.v.obj);
    seen_lat = false;
    while (!kira_pw_pod_object_iter_eof(&it)) {
        kira_pw_pod_prop_t prop;
        assert(kira_pw_pod_object_iter_next(&it, &prop) == KIRA_PW_OK);
        if (prop.key == KIRA_PW_SPA_PROP_latency) {
            assert(prop.value.type == KIRA_PW_SPA_TYPE_Fraction);
            assert(prop.value.v.frac.num == 256U && prop.value.v.frac.denom == 48000U);
            seen_lat = true;
        }
    }
    assert(seen_lat);
}

static void test_hotplug_source_disconnect_rerouting(void) {
    kira_pw_graph_t g;
    kira_pw_graph_init(&g);

    uint32_t int_mic = 0, usb_mic = 0, spk_id = 0, voice_in = 0, obs_in = 0;
    assert(kira_pw_graph_add_node(&g, "Built-in Mic", KIRA_PW_NODE_AUDIO_SOURCE,
                                  KIRA_PW_TRANSPORT_INTERNAL, 100, 48000, 1, &int_mic) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "USB Condenser Mic", KIRA_PW_NODE_AUDIO_SOURCE,
                                  KIRA_PW_TRANSPORT_USBC, 250, 48000, 1, &usb_mic) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "Built-in Speakers", KIRA_PW_NODE_AUDIO_SINK,
                                  KIRA_PW_TRANSPORT_INTERNAL, 100, 48000, 2, &spk_id) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "Discord-Voice", KIRA_PW_NODE_STREAM_INPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 1, &voice_in) == KIRA_PW_OK);
    assert(kira_pw_graph_add_node(&g, "OBS-Capture", KIRA_PW_NODE_STREAM_INPUT,
                                  KIRA_PW_TRANSPORT_VIRTUAL, 50, 48000, 1, &obs_in) == KIRA_PW_OK);

    assert(kira_pw_graph_set_default_source(&g, usb_mic, NULL) == KIRA_PW_OK);
    assert(kira_pw_graph_find_link(&g, usb_mic, voice_in) != NULL);
    assert(kira_pw_graph_find_link(&g, usb_mic, obs_in) != NULL);

    /* Error validation */
    assert(kira_pw_graph_hotplug_source_disconnect(NULL, usb_mic, NULL, NULL) == KIRA_PW_ERR_INVALID);
    assert(kira_pw_graph_hotplug_source_disconnect(&g, 9999U, NULL, NULL) == KIRA_PW_ERR_NOT_FOUND);
    assert(kira_pw_graph_hotplug_source_disconnect(&g, spk_id, NULL, NULL) == KIRA_PW_ERR_WRONG_TYPE);

    /* Unplug USB mic -> falls back to Built-in Mic and reroutes both input streams */
    uint32_t new_def_src = 0;
    size_t rerouted = 0;
    assert(kira_pw_graph_hotplug_source_disconnect(&g, usb_mic, &new_def_src, &rerouted) == KIRA_PW_OK);
    assert(new_def_src == int_mic);
    assert(kira_pw_graph_get_default_source(&g) == int_mic);
    assert(rerouted == 2U);
    assert(kira_pw_graph_find_link(&g, int_mic, voice_in) != NULL);
    assert(kira_pw_graph_find_link(&g, int_mic, obs_in) != NULL);

    /* Unplug last remaining source -> default_source becomes 0, rerouted == 0 */
    new_def_src = 999U;
    rerouted = 999U;
    assert(kira_pw_graph_hotplug_source_disconnect(&g, int_mic, &new_def_src, &rerouted) == KIRA_PW_OK);
    assert(new_def_src == 0U);
    assert(kira_pw_graph_get_default_source(&g) == 0U);
    assert(rerouted == 0U);
}

static void test_bt_bap_lc3_split_route_and_quantum_clamping(void) {
    /* Enum values and quantum bounds constants */
    assert(KIRA_PW_MIN_QUANTUM == 64U);
    assert(KIRA_PW_MAX_QUANTUM == 1024U);
    assert(KIRA_BT_ROUTE_BAP_LC3_DUPLEX == 1);
    assert(KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC == 2);
    assert(KIRA_BT_ROUTE_HFP_MSBC_OPTIN == 3);

    /* Case 1: BAP/LC3 duplex available -> takes precedence even if HFP opt-in is set; no host mic badge */
    int show_badge = -1;
    assert(kira_pw_select_bt_route(1, 0, &show_badge) == KIRA_BT_ROUTE_BAP_LC3_DUPLEX);
    assert(show_badge == 0);

    show_badge = 1;
    assert(kira_pw_select_bt_route(1, 1, &show_badge) == KIRA_BT_ROUTE_BAP_LC3_DUPLEX);
    assert(show_badge == 0);

    /* Non-1 truthy values for has_bap_lc3_duplex */
    show_badge = 1;
    assert(kira_pw_select_bt_route(-3, 1, &show_badge) == KIRA_BT_ROUTE_BAP_LC3_DUPLEX);
    assert(show_badge == 0);

    /* Case 2: No BAP/LC3 duplex, user opted into HFP mSBC -> HFP route, no host mic badge */
    show_badge = 1;
    assert(kira_pw_select_bt_route(0, 1, &show_badge) == KIRA_BT_ROUTE_HFP_MSBC_OPTIN);
    assert(show_badge == 0);

    show_badge = 1;
    assert(kira_pw_select_bt_route(0, 42, &show_badge) == KIRA_BT_ROUTE_HFP_MSBC_OPTIN);
    assert(show_badge == 0);

    /* Case 3: No BAP/LC3 duplex, no HFP opt-in -> Split A2DP + Host Mic, mic badge MUST be shown */
    show_badge = 0;
    assert(kira_pw_select_bt_route(0, 0, &show_badge) == KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC);
    assert(show_badge == 1);

    /* NULL show_mic_badge_out pointer safety across all routes */
    assert(kira_pw_select_bt_route(1, 0, NULL) == KIRA_BT_ROUTE_BAP_LC3_DUPLEX);
    assert(kira_pw_select_bt_route(0, 1, NULL) == KIRA_BT_ROUTE_HFP_MSBC_OPTIN);
    assert(kira_pw_select_bt_route(0, 0, NULL) == KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC);

    /* Quantum clamping: below min, at min, interior, at max, above max, UINT32_MAX */
    assert(kira_pw_clamp_quantum(0U) == KIRA_PW_MIN_QUANTUM);
    assert(kira_pw_clamp_quantum(1U) == KIRA_PW_MIN_QUANTUM);
    assert(kira_pw_clamp_quantum(32U) == KIRA_PW_MIN_QUANTUM);
    assert(kira_pw_clamp_quantum(63U) == KIRA_PW_MIN_QUANTUM);
    assert(kira_pw_clamp_quantum(64U) == 64U);
    assert(kira_pw_clamp_quantum(128U) == 128U);
    assert(kira_pw_clamp_quantum(256U) == 256U);
    assert(kira_pw_clamp_quantum(512U) == 512U);
    assert(kira_pw_clamp_quantum(1024U) == 1024U);
    assert(kira_pw_clamp_quantum(1025U) == KIRA_PW_MAX_QUANTUM);
    assert(kira_pw_clamp_quantum(2048U) == KIRA_PW_MAX_QUANTUM);
    assert(kira_pw_clamp_quantum(UINT32_MAX) == KIRA_PW_MAX_QUANTUM);
}

int main(void) {
    test_spa_pod_primitives_and_alignment();
    test_spa_pod_error_handling();
    test_graph_cycle_detection_and_topo_sort();
    test_graph_hotplug_bt_usbc_and_default_sink_switching();
    test_node_spa_pod_object_roundtrip();
    test_last_sink_unplug_virtual_null_sink_failover();
    test_custom_latency_frames_in_spa_pod();
    test_hotplug_source_disconnect_rerouting();
    test_bt_bap_lc3_split_route_and_quantum_clamping();

    printf("PASS: test_pipewire (SPA-POD 8-byte binary codec, DFS cycle detection, topo sort, BT/USB-C hot-plug auto-rerouting, null-sink failover, per-node latency, source disconnect, BT BAP/LC3 split-route mic-badge policy & quantum clamping)\n");
    return 0;
}
