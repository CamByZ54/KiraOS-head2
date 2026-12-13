#ifndef KIRA_PIPEWIRE_H
#define KIRA_PIPEWIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * KiraOS v2.3.0 PipeWire SPA-POD Binary Property Codec &
 * Audio Graph Routing Planner
 *
 * Pure C11, self-contained (standard C11 library only, no external deps).
 * All public symbols are prefixed with kira_pw_ / KIRA_PW_ to avoid
 * collisions with kira_audio, kira_mixer, or kira_alsa.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status & Limits
 * ========================================================================= */

typedef enum {
    KIRA_PW_OK             =  0,
    KIRA_PW_ERR_INVALID    = -1,
    KIRA_PW_ERR_NO_SPACE   = -2,
    KIRA_PW_ERR_TRUNCATED  = -3,
    KIRA_PW_ERR_MALFORMED  = -4,
    KIRA_PW_ERR_NOT_FOUND  = -5,
    KIRA_PW_ERR_CYCLE      = -6,
    KIRA_PW_ERR_DUPLICATE  = -7,
    KIRA_PW_ERR_WRONG_TYPE = -8
} kira_pw_status_t;

#define KIRA_PW_MAX_NODES          64U
#define KIRA_PW_MAX_LINKS          128U
#define KIRA_PW_NAME_MAX           64U
#define KIRA_PW_POD_ALIGN          8U
#define KIRA_PW_POD_HEADER_SIZE    8U
#define KIRA_PW_POD_OBJ_BODY_HDR   8U
#define KIRA_PW_POD_PROP_HDR_SIZE  8U

/* =========================================================================
 * SPA-POD Binary Property Codec (8-byte aligned wire format)
 * ========================================================================= */

/* Standard PipeWire SPA_TYPE_* numeric identifiers */
typedef enum {
    KIRA_PW_SPA_TYPE_None      = 1U,
    KIRA_PW_SPA_TYPE_Bool      = 2U,
    KIRA_PW_SPA_TYPE_Id        = 3U,
    KIRA_PW_SPA_TYPE_Int       = 4U,
    KIRA_PW_SPA_TYPE_Long      = 5U,
    KIRA_PW_SPA_TYPE_Float     = 6U,
    KIRA_PW_SPA_TYPE_Double    = 7U,
    KIRA_PW_SPA_TYPE_String    = 8U,
    KIRA_PW_SPA_TYPE_Rectangle = 10U,
    KIRA_PW_SPA_TYPE_Fraction  = 11U,
    KIRA_PW_SPA_TYPE_Object    = 15U
} kira_pw_spa_type_t;

/* Common SPA Object & Property keys for PipeWire node/format metadata */
#define KIRA_PW_SPA_OBJECT_Props       0x40002U
#define KIRA_PW_SPA_PARAM_Props        2U
#define KIRA_PW_SPA_PROP_deviceName    0x10002U
#define KIRA_PW_SPA_PROP_mute          0x10004U
#define KIRA_PW_SPA_PROP_volume        0x10003U
#define KIRA_PW_SPA_PROP_rate          0x10009U
#define KIRA_PW_SPA_PROP_channels      0x1000AU
#define KIRA_PW_SPA_PROP_latency       0x1000BU
#define KIRA_PW_SPA_PROP_nodeType      0x1000CU

typedef struct {
    uint32_t size; /* Payload size in bytes (excluding 8-byte header & padding) */
    uint32_t type; /* kira_pw_spa_type_t */
} kira_pw_pod_header_t;

typedef struct {
    uint32_t width;
    uint32_t height;
} kira_pw_rectangle_t;

typedef struct {
    uint32_t num;
    uint32_t denom;
} kira_pw_fraction_t;

typedef struct {
    uint32_t       object_type;
    uint32_t       object_id;
    const uint8_t *body;      /* Points to first property entry inside object */
    size_t         body_size; /* Remaining bytes of property entries */
} kira_pw_pod_object_view_t;

typedef struct {
    kira_pw_spa_type_t type;
    uint32_t           raw_size;
    union {
        bool                      b;
        uint32_t                  id;
        int32_t                   i32;
        int64_t                   i64;
        float                     f32;
        double                    f64;
        struct {
            const char           *ptr; /* NUL-terminated view into source buffer */
            size_t                len; /* Length excluding NUL terminator */
        } str;
        kira_pw_rectangle_t       rect;
        kira_pw_fraction_t        frac;
        kira_pw_pod_object_view_t obj;
    } v;
} kira_pw_pod_value_t;

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   offset;
    bool     overflow;
} kira_pw_pod_builder_t;

typedef struct {
    size_t   header_offset;
    bool     active;
} kira_pw_pod_frame_t;

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         offset;
} kira_pw_pod_parser_t;

typedef struct {
    const uint8_t *buf;
    size_t         len;
    size_t         offset;
} kira_pw_pod_object_iter_t;

typedef struct {
    uint32_t            key;
    uint32_t            flags;
    kira_pw_pod_value_t value;
} kira_pw_pod_prop_t;

/* Alignment and metadata helpers */
size_t      kira_pw_pod_align8(size_t n);
const char *kira_pw_pod_type_name(kira_pw_spa_type_t type);

/* Builder API */
void             kira_pw_pod_builder_init(kira_pw_pod_builder_t *b, uint8_t *buf, size_t cap);
size_t           kira_pw_pod_builder_size(const kira_pw_pod_builder_t *b);
kira_pw_status_t kira_pw_pod_write_bool(kira_pw_pod_builder_t *b, bool val);
kira_pw_status_t kira_pw_pod_write_id(kira_pw_pod_builder_t *b, uint32_t val);
kira_pw_status_t kira_pw_pod_write_int(kira_pw_pod_builder_t *b, int32_t val);
kira_pw_status_t kira_pw_pod_write_long(kira_pw_pod_builder_t *b, int64_t val);
kira_pw_status_t kira_pw_pod_write_float(kira_pw_pod_builder_t *b, float val);
kira_pw_status_t kira_pw_pod_write_string(kira_pw_pod_builder_t *b, const char *str);
kira_pw_status_t kira_pw_pod_write_rectangle(kira_pw_pod_builder_t *b, kira_pw_rectangle_t rect);
kira_pw_status_t kira_pw_pod_write_fraction(kira_pw_pod_builder_t *b, kira_pw_fraction_t frac);

/* Object / Property container encoding */
kira_pw_status_t kira_pw_pod_object_begin(kira_pw_pod_builder_t *b,
                                          kira_pw_pod_frame_t *frame,
                                          uint32_t object_type,
                                          uint32_t object_id);
kira_pw_status_t kira_pw_pod_write_prop_header(kira_pw_pod_builder_t *b,
                                               uint32_t key,
                                               uint32_t flags);
kira_pw_status_t kira_pw_pod_object_end(kira_pw_pod_builder_t *b,
                                        kira_pw_pod_frame_t *frame);

/* Parser API */
void             kira_pw_pod_parser_init(kira_pw_pod_parser_t *p, const uint8_t *buf, size_t len);
bool             kira_pw_pod_parser_eof(const kira_pw_pod_parser_t *p);
kira_pw_status_t kira_pw_pod_read_next(kira_pw_pod_parser_t *p, kira_pw_pod_value_t *out);

/* Object property iteration */
void             kira_pw_pod_object_iter_init(kira_pw_pod_object_iter_t *it,
                                              const kira_pw_pod_object_view_t *obj);
bool             kira_pw_pod_object_iter_eof(const kira_pw_pod_object_iter_t *it);
kira_pw_status_t kira_pw_pod_object_iter_next(kira_pw_pod_object_iter_t *it,
                                              kira_pw_pod_prop_t *out_prop);

/* =========================================================================
 * PipeWire Audio Graph Routing Planner
 * ========================================================================= */

typedef enum {
    KIRA_PW_NODE_AUDIO_SINK    = 1,
    KIRA_PW_NODE_AUDIO_SOURCE  = 2,
    KIRA_PW_NODE_STREAM_OUTPUT = 3,
    KIRA_PW_NODE_STREAM_INPUT  = 4
} kira_pw_node_type_t;

typedef enum {
    KIRA_PW_TRANSPORT_INTERNAL  = 0,
    KIRA_PW_TRANSPORT_HDMI      = 1,
    KIRA_PW_TRANSPORT_USBC      = 2,
    KIRA_PW_TRANSPORT_BLUETOOTH = 3,
    KIRA_PW_TRANSPORT_VIRTUAL   = 4
} kira_pw_transport_t;

typedef struct {
    uint32_t            id;
    char                name[KIRA_PW_NAME_MAX];
    kira_pw_node_type_t type;
    kira_pw_transport_t transport;
    int32_t             priority;
    uint32_t            sample_rate;
    uint32_t            channels;
    uint32_t            latency_frames; /* Default 256U when 0 */
    float               volume;
    bool                muted;
    bool                follow_default; /* Streams follow default sink/source switches */
    bool                active;
} kira_pw_node_t;

typedef struct {
    uint32_t id;
    uint32_t src_node;
    uint32_t dst_node;
    bool     active;
} kira_pw_link_t;

typedef struct {
    kira_pw_node_t nodes[KIRA_PW_MAX_NODES];
    kira_pw_link_t links[KIRA_PW_MAX_LINKS];
    uint32_t       next_node_id;
    uint32_t       next_link_id;
    uint32_t       default_sink_id;
    uint32_t       default_source_id;
} kira_pw_graph_t;

/* Graph lifecycle & lookup */
void                  kira_pw_graph_init(kira_pw_graph_t *g);
const kira_pw_node_t *kira_pw_graph_find_node(const kira_pw_graph_t *g, uint32_t node_id);
const kira_pw_link_t *kira_pw_graph_find_link(const kira_pw_graph_t *g,
                                              uint32_t src_node,
                                              uint32_t dst_node);
size_t                kira_pw_graph_node_count(const kira_pw_graph_t *g);
size_t                kira_pw_graph_link_count(const kira_pw_graph_t *g);

/* Node & link management */
kira_pw_status_t kira_pw_graph_add_node(kira_pw_graph_t *g,
                                        const char *name,
                                        kira_pw_node_type_t type,
                                        kira_pw_transport_t transport,
                                        int32_t priority,
                                        uint32_t sample_rate,
                                        uint32_t channels,
                                        uint32_t *out_node_id);
kira_pw_status_t kira_pw_graph_set_node_follow_default(kira_pw_graph_t *g,
                                                       uint32_t node_id,
                                                       bool follow_default);
kira_pw_status_t kira_pw_graph_remove_node(kira_pw_graph_t *g, uint32_t node_id);

kira_pw_status_t kira_pw_graph_add_link(kira_pw_graph_t *g,
                                        uint32_t src_node,
                                        uint32_t dst_node,
                                        uint32_t *out_link_id);
kira_pw_status_t kira_pw_graph_remove_link(kira_pw_graph_t *g, uint32_t link_id);
kira_pw_status_t kira_pw_graph_remove_links_for_node(kira_pw_graph_t *g,
                                                     uint32_t node_id,
                                                     size_t *out_removed);

/* Cycle detection (DFS) & topological execution order */
bool             kira_pw_graph_has_cycle(const kira_pw_graph_t *g);
bool             kira_pw_graph_would_create_cycle(const kira_pw_graph_t *g,
                                                  uint32_t src_node,
                                                  uint32_t dst_node);
kira_pw_status_t kira_pw_graph_topo_sort(const kira_pw_graph_t *g,
                                         uint32_t *out_node_ids,
                                         size_t max_nodes,
                                         size_t *out_count);

/* Default-sink switching & hot-plug auto-rerouting (Bluetooth / USB-C) */
uint32_t         kira_pw_graph_get_default_sink(const kira_pw_graph_t *g);
uint32_t         kira_pw_graph_get_default_source(const kira_pw_graph_t *g);
kira_pw_status_t kira_pw_graph_set_default_sink(kira_pw_graph_t *g,
                                                uint32_t sink_id,
                                                size_t *out_rerouted);
kira_pw_status_t kira_pw_graph_set_default_source(kira_pw_graph_t *g,
                                                  uint32_t source_id,
                                                  size_t *out_rerouted);
kira_pw_status_t kira_pw_graph_route_stream_to_default(kira_pw_graph_t *g,
                                                       uint32_t stream_node_id,
                                                       uint32_t *out_link_id);

/*
 * Hot-plug a Bluetooth or USB-C (or any external) audio sink:
 * Adds the sink node, switches the default sink if the new sink has
 * >= priority or is a hot-plug external device (Bluetooth/USB-C), and
 * automatically reroutes active STREAM_OUTPUT nodes following default.
 */
kira_pw_status_t kira_pw_graph_hotplug_sink_connect(kira_pw_graph_t *g,
                                                    const char *name,
                                                    kira_pw_transport_t transport,
                                                    int32_t priority,
                                                    uint32_t sample_rate,
                                                    uint32_t channels,
                                                    uint32_t *out_sink_id,
                                                    size_t *out_rerouted);

/*
 * Disconnect a sink (e.g., Bluetooth headphones turned off or USB-C DAC unplugged):
 * Removes the sink and its links, selects the highest-priority remaining
 * active AUDIO_SINK as the new default sink, and automatically reroutes
 * displaced STREAM_OUTPUT nodes to the fallback default sink.
 */
kira_pw_status_t kira_pw_graph_hotplug_sink_disconnect(kira_pw_graph_t *g,
                                                       uint32_t sink_id,
                                                       uint32_t *out_new_default_sink,
                                                       size_t *out_rerouted);

/*
 * Ensure a KIRA_PW_TRANSPORT_VIRTUAL null sink exists in the graph:
 * Returns the existing virtual null sink ID if present, or creates one
 * (low priority, 48000 Hz stereo) and returns its node ID.
 */
kira_pw_status_t kira_pw_graph_ensure_null_sink(kira_pw_graph_t *g,
                                                uint32_t *out_sink_id);

/*
 * Disconnect an audio source (e.g., USB microphone unplugged):
 * Removes the source and its links, selects the highest-priority remaining
 * active AUDIO_SOURCE as the new default source, and automatically reroutes
 * displaced STREAM_INPUT nodes to the fallback default source.
 */
kira_pw_status_t kira_pw_graph_hotplug_source_disconnect(kira_pw_graph_t *g,
                                                         uint32_t source_id,
                                                         uint32_t *out_new_default_source,
                                                         size_t *out_rerouted);

/* Encode a graph node's properties into an 8-byte aligned SPA-POD Object */
kira_pw_status_t kira_pw_node_encode_pod(const kira_pw_node_t *node,
                                         uint8_t *buf,
                                         size_t cap,
                                         size_t *out_len);

/* =========================================================================
 * Bluetooth LE Audio (BAP/LC3 Duplex), Split-Route Mic-Badge Policy &
 * Quantum Clamping (RFC-W23-T2 Y6; pure userspace policy, no raw HCI)
 * ========================================================================= */

#define KIRA_PW_MIN_QUANTUM 64U
#define KIRA_PW_MAX_QUANTUM 1024U

typedef enum {
    KIRA_BT_ROUTE_BAP_LC3_DUPLEX      = 1,
    KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC = 2,
    KIRA_BT_ROUTE_HFP_MSBC_OPTIN      = 3
} kira_bt_audio_route_t;

/*
 * Select Bluetooth audio route policy without raw CAP_NET_RAW HCI sockets:
 *  - Returns KIRA_BT_ROUTE_BAP_LC3_DUPLEX when has_bap_lc3_duplex != 0.
 *  - Else returns KIRA_BT_ROUTE_HFP_MSBC_OPTIN when user_hfp_optin != 0.
 *  - Else returns KIRA_BT_ROUTE_SPLIT_A2DP_HOST_MIC and sets
 *    *show_mic_badge_out = 1 whenever the host microphone is activated
 *    (0 otherwise). Safely ignores NULL show_mic_badge_out.
 */
kira_bt_audio_route_t kira_pw_select_bt_route(int has_bap_lc3_duplex,
                                              int user_hfp_optin,
                                              int *show_mic_badge_out);

/* Clamp PipeWire graph quantum to [KIRA_PW_MIN_QUANTUM, KIRA_PW_MAX_QUANTUM]. */
uint32_t kira_pw_clamp_quantum(uint32_t q);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_PIPEWIRE_H */
