#ifndef KIRA_DRM_ATOMIC_H
#define KIRA_DRM_ATOMIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Resource capacity limits */
#define KIRA_DRMA_MAX_CRTCS         4u
#define KIRA_DRMA_MAX_CONNECTORS    8u
#define KIRA_DRMA_MAX_PLANES       16u
#define KIRA_DRMA_MAX_MODES        16u
#define KIRA_DRMA_MAX_FBS          32u
#define KIRA_DRMA_MAX_REQ_PROPS   128u

/* Scaling limits: max 4x upscale and 4x downscale */
#define KIRA_DRMA_MAX_SCALE_FACTOR  4u

/* 16.16 fixed-point helpers */
#define KIRA_DRMA_FP16_SHIFT       16u
#define KIRA_DRMA_FP16(v)          (((uint32_t)(v)) << KIRA_DRMA_FP16_SHIFT)
#define KIRA_DRMA_FP16_TO_INT(v)   (((uint32_t)(v)) >> KIRA_DRMA_FP16_SHIFT)

/* Atomic commit flags */
#define KIRA_DRMA_TEST_ONLY        (1u << 0)
#define KIRA_DRMA_NONBLOCK         (1u << 1)
#define KIRA_DRMA_ALLOW_MODESET    (1u << 2)
#define KIRA_DRMA_PAGE_FLIP_EVENT  (1u << 3)
#define KIRA_DRMA_PAGE_FLIP_ASYNC  (1u << 4)
#define KIRA_DRMA_FLAGS_MASK       (KIRA_DRMA_TEST_ONLY | KIRA_DRMA_NONBLOCK | \
                                    KIRA_DRMA_ALLOW_MODESET | KIRA_DRMA_PAGE_FLIP_EVENT | \
                                    KIRA_DRMA_PAGE_FLIP_ASYNC)

/* Plane rotation / reflection bitmask (matches DRM_MODE_ROTATE_* / REFLECT_*) */
#define KIRA_DRMA_ROTATE_0         (1u << 0)
#define KIRA_DRMA_ROTATE_90        (1u << 1)
#define KIRA_DRMA_ROTATE_180       (1u << 2)
#define KIRA_DRMA_ROTATE_270       (1u << 3)
#define KIRA_DRMA_ROTATE_MASK      (KIRA_DRMA_ROTATE_0 | KIRA_DRMA_ROTATE_90 | \
                                    KIRA_DRMA_ROTATE_180 | KIRA_DRMA_ROTATE_270)
#define KIRA_DRMA_REFLECT_X        (1u << 4)
#define KIRA_DRMA_REFLECT_Y        (1u << 5)
#define KIRA_DRMA_ROTATION_ALL     (KIRA_DRMA_ROTATE_MASK | KIRA_DRMA_REFLECT_X | KIRA_DRMA_REFLECT_Y)

/* Default opaque plane alpha (0x0000 = transparent, 0xFFFF = opaque) */
#define KIRA_DRMA_ALPHA_OPAQUE     0xFFFFu

/* Error codes (0 = success, negative = failure) */
typedef enum {
    KIRA_DRMA_OK                  =  0,
    KIRA_DRMA_ERR_INVALID_ARG     = -1,
    KIRA_DRMA_ERR_NO_SPACE        = -2,
    KIRA_DRMA_ERR_NOT_FOUND       = -3,
    KIRA_DRMA_ERR_INACTIVE_CRTC   = -4,
    KIRA_DRMA_ERR_OUT_OF_BOUNDS   = -5,
    KIRA_DRMA_ERR_INVALID_SCALE   = -6,
    KIRA_DRMA_ERR_DUPLICATE_ZPOS  = -7,
    KIRA_DRMA_ERR_UNSUPPORTED_ROT = -8,
    KIRA_DRMA_ERR_INCOMPAT_CRTC   = -9,
    KIRA_DRMA_ERR_MODESET_REQ     = -10,
    KIRA_DRMA_ERR_BUSY            = -11,
    KIRA_DRMA_ERR_FB_BOUNDS       = -12,
    KIRA_DRMA_ERR_DISCONNECTED    = -13,
    KIRA_DRMA_ERR_DUPLICATE_OBJ   = -14
} kira_drma_err_t;

typedef enum {
    KIRA_DRMA_PLANE_PRIMARY = 0,
    KIRA_DRMA_PLANE_OVERLAY = 1,
    KIRA_DRMA_PLANE_CURSOR  = 2
} kira_drma_plane_type_t;

typedef enum {
    KIRA_DRMA_CONN_HDMI    = 0,
    KIRA_DRMA_CONN_DP      = 1,
    KIRA_DRMA_CONN_EDP     = 2,
    KIRA_DRMA_CONN_DSI     = 3,
    KIRA_DRMA_CONN_VIRTUAL = 4
} kira_drma_conn_type_t;

typedef enum {
    KIRA_DRMA_PROP_FB_ID = 1,
    KIRA_DRMA_PROP_CRTC_ID,
    KIRA_DRMA_PROP_CRTC_X,
    KIRA_DRMA_PROP_CRTC_Y,
    KIRA_DRMA_PROP_CRTC_W,
    KIRA_DRMA_PROP_CRTC_H,
    KIRA_DRMA_PROP_SRC_X,
    KIRA_DRMA_PROP_SRC_Y,
    KIRA_DRMA_PROP_SRC_W,
    KIRA_DRMA_PROP_SRC_H,
    KIRA_DRMA_PROP_ZPOS,
    KIRA_DRMA_PROP_ALPHA,
    KIRA_DRMA_PROP_ROTATION,
    KIRA_DRMA_PROP_ACTIVE,
    KIRA_DRMA_PROP_MODE_ID
} kira_drma_prop_id_t;

typedef struct {
    uint32_t obj_id;
    uint32_t prop_id;
    uint64_t value;
} kira_drma_prop_entry_t;

typedef struct {
    uint32_t mode_id;
    char     name[32];
    uint32_t hdisplay;
    uint32_t vdisplay;
    uint32_t vrefresh_mhz;
    uint32_t clock_khz;
} kira_drma_mode_t;

typedef struct {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t fourcc;
    uint32_t pitch;
} kira_drma_fb_t;

typedef struct {
    uint32_t crtc_id;
    bool     active;
    kira_drma_mode_t mode;
    uint64_t vblank_seq;
    bool     flip_pending;
    bool     privacy_reserved;
    uint32_t privacy_plane_id;
    uint32_t privacy_zpos;
} kira_drma_crtc_t;

typedef struct {
    uint32_t              conn_id;
    kira_drma_conn_type_t type;
    bool                  connected;
    uint32_t              possible_crtcs;
    uint32_t              crtc_id;
    kira_drma_mode_t      modes[KIRA_DRMA_MAX_MODES];
    size_t                mode_count;
} kira_drma_connector_t;

typedef struct {
    uint32_t fb_id;
    uint32_t crtc_id;
    int32_t  crtc_x;
    int32_t  crtc_y;
    uint32_t crtc_w;
    uint32_t crtc_h;
    uint32_t src_x;     /* 16.16 fixed-point */
    uint32_t src_y;     /* 16.16 fixed-point */
    uint32_t src_w;     /* 16.16 fixed-point */
    uint32_t src_h;     /* 16.16 fixed-point */
    uint32_t zpos;
    uint16_t alpha;     /* 0x0000..0xFFFF */
    uint32_t rotation;  /* KIRA_DRMA_ROTATE_* | KIRA_DRMA_REFLECT_* */
} kira_drma_plane_state_t;

typedef struct {
    uint32_t                plane_id;
    kira_drma_plane_type_t  type;
    uint32_t                possible_crtcs;
    uint32_t                supported_rotations;
    uint32_t                min_zpos;
    uint32_t                max_zpos;
    bool                    privacy_reserved;
    uint32_t                privacy_crtc_id;
    kira_drma_plane_state_t state;
} kira_drma_plane_t;

/* Per-plane update payload passed to kira_drma_req_add_plane() */
typedef struct {
    uint32_t plane_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    int32_t  crtc_x;
    int32_t  crtc_y;
    uint32_t crtc_w;
    uint32_t crtc_h;
    uint32_t src_x;     /* 16.16 fixed-point */
    uint32_t src_y;     /* 16.16 fixed-point */
    uint32_t src_w;     /* 16.16 fixed-point */
    uint32_t src_h;     /* 16.16 fixed-point */
    uint32_t zpos;
    uint16_t alpha;
    uint32_t rotation;
} kira_drma_plane_cfg_t;

typedef struct {
    uint32_t         crtc_id;
    bool             active;
    bool             has_mode;
    kira_drma_mode_t mode;
} kira_drma_crtc_cfg_t;

typedef struct {
    uint32_t conn_id;
    uint32_t crtc_id;
} kira_drma_conn_cfg_t;

/* Atomic modesetting transaction request */
typedef struct {
    bool                   initialized;
    kira_drma_plane_cfg_t  planes[KIRA_DRMA_MAX_PLANES];
    size_t                 plane_count;
    kira_drma_crtc_cfg_t   crtcs[KIRA_DRMA_MAX_CRTCS];
    size_t                 crtc_count;
    kira_drma_conn_cfg_t   conns[KIRA_DRMA_MAX_CONNECTORS];
    size_t                 conn_count;
    kira_drma_prop_entry_t props[KIRA_DRMA_MAX_REQ_PROPS];
    size_t                 prop_count;
} kira_drma_req_t;

/* DRM/KMS atomic context holding live display pipeline state */
typedef struct {
    kira_drma_crtc_t      crtcs[KIRA_DRMA_MAX_CRTCS];
    size_t                crtc_count;
    kira_drma_connector_t conns[KIRA_DRMA_MAX_CONNECTORS];
    size_t                conn_count;
    kira_drma_plane_t     planes[KIRA_DRMA_MAX_PLANES];
    size_t                plane_count;
    kira_drma_fb_t        fbs[KIRA_DRMA_MAX_FBS];
    size_t                fb_count;
    uint64_t              commit_count;
    uint64_t              test_only_count;
    uint64_t              nonblock_count;
    int                   last_error;
    uint32_t              last_error_obj_id;
    bool                  vrr_enabled;
    uint64_t              fb_modifier;
    uint64_t              async_flip_count;
} kira_drma_ctx_t;

/* RFC-W13 explicit-sync, VRR & modifier extension payload */
typedef struct {
    int      in_fence_fd;       /* -1 if unused */
    int     *out_fence_fd_ptr;  /* NULL if unused */
    bool     vrr_enabled;
    uint64_t fb_modifier;       /* DRM_FORMAT_MOD_* */
} kira_drma_sync_ext_t;

/* RFC-W21-T2-A Max-zpos DRM Privacy Dot Plane + 0-Overlay Fallback */
#define KIRA_DRMA_PRIV_DEFAULT_TIMEOUT_MS 50u
#define KIRA_DRMA_PRIV_COLOR_NONE         0x00000000U
#define KIRA_DRMA_PRIV_COLOR_SYS_AUDIO    0xFFA855F7U
#define KIRA_DRMA_PRIV_COLOR_MIC          0xFFF97316U
#define KIRA_DRMA_PRIV_COLOR_CAMERA       0xFF22C55EU

typedef enum {
    KIRA_DRMA_PRIV_NONE      = 0,
    KIRA_DRMA_PRIV_SYS_AUDIO = 1u << 0,
    KIRA_DRMA_PRIV_MIC       = 1u << 1,
    KIRA_DRMA_PRIV_CAMERA    = 1u << 2
} kira_drma_privacy_src_t;

typedef struct {
    uint32_t crtc_id;
    uint32_t plane_id;
    uint32_t max_zpos;
    uint32_t active_mask;
    uint32_t timeout_ms;
    bool     reserved;
    bool     fallback_top_layer;
    uint64_t commit_seq;
} kira_drma_privacy_dot_t;

/* Context & resource registration API */
void kira_drma_ctx_init(kira_drma_ctx_t *ctx);
int  kira_drma_add_crtc(kira_drma_ctx_t *ctx, uint32_t crtc_id);
int  kira_drma_add_connector(kira_drma_ctx_t *ctx, uint32_t conn_id,
                             kira_drma_conn_type_t type,
                             uint32_t possible_crtcs, bool connected);
int  kira_drma_connector_add_mode(kira_drma_ctx_t *ctx, uint32_t conn_id,
                                  const kira_drma_mode_t *mode);
int  kira_drma_add_plane(kira_drma_ctx_t *ctx, uint32_t plane_id,
                         kira_drma_plane_type_t type,
                         uint32_t possible_crtcs,
                         uint32_t supported_rotations,
                         uint32_t min_zpos, uint32_t max_zpos);
int  kira_drma_register_fb(kira_drma_ctx_t *ctx, uint32_t fb_id,
                           uint32_t width, uint32_t height,
                           uint32_t fourcc, uint32_t pitch);
int  kira_drma_set_crtc_mode(kira_drma_ctx_t *ctx, uint32_t crtc_id,
                             uint32_t conn_id, const kira_drma_mode_t *mode,
                             bool active);

/* Atomic transaction builder & commit API */
int  kira_drma_req_begin(kira_drma_req_t *req);
int  kira_drma_req_set_crtc(kira_drma_req_t *req, uint32_t crtc_id,
                            bool active, const kira_drma_mode_t *mode);
int  kira_drma_req_set_connector(kira_drma_req_t *req, uint32_t conn_id,
                                 uint32_t crtc_id);
int  kira_drma_req_add_plane(kira_drma_req_t *req,
                             const kira_drma_plane_cfg_t *cfg);
int  kira_drma_req_disable_plane(kira_drma_req_t *req, uint32_t plane_id);
int  kira_drma_req_commit(kira_drma_ctx_t *ctx, const kira_drma_req_t *req,
                          uint32_t flags);
kira_drma_err_t kira_drma_req_commit_ex(kira_drma_ctx_t *ctx,
                                        const kira_drma_req_t *req,
                                        const kira_drma_sync_ext_t *sync,
                                        uint32_t flags);

/* Non-blocking page-flip completion (simulated VBLANK IRQ) */
int  kira_drma_finish_nonblock(kira_drma_ctx_t *ctx, uint32_t crtc_id);

/* Inspection & diagnostics */
const kira_drma_crtc_t      *kira_drma_get_crtc(const kira_drma_ctx_t *ctx, uint32_t crtc_id);
const kira_drma_connector_t *kira_drma_get_connector(const kira_drma_ctx_t *ctx, uint32_t conn_id);
const kira_drma_plane_t     *kira_drma_get_plane(const kira_drma_ctx_t *ctx, uint32_t plane_id);
size_t kira_drma_get_z_ordered_planes(const kira_drma_ctx_t *ctx, uint32_t crtc_id,
                                      uint32_t *out_plane_ids, size_t max_out);
const char *kira_drma_err_str(int err);

/* RFC-W21-T2-A Privacy Dot Plane API */
int      kira_drma_reserve_privacy_plane(kira_drma_ctx_t *ctx, uint32_t crtc_id,
                                         kira_drma_privacy_dot_t *dot);
uint32_t kira_drma_privacy_resolve_color(uint32_t active_mask);
int      kira_drma_privacy_commit(kira_drma_ctx_t *ctx,
                                  kira_drma_privacy_dot_t *dot,
                                  uint32_t src_mask,
                                  uint32_t elapsed_ms);

#ifdef __cplusplus
}
#endif

#endif /* KIRA_DRM_ATOMIC_H */
