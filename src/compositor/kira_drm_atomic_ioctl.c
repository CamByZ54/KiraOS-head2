#define _POSIX_C_SOURCE 200809L

#include "kira_drm_atomic_ioctl.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Self-contained Linux UAPI DRM/KMS ioctl ABI definitions
 * (Matches include/uapi/drm/drm.h and include/uapi/drm/drm_mode.h)
 * ------------------------------------------------------------------------- */
#define KIRA_DRM_IOCTL_BASE                'd'

#define KIRA_DRM_CAP_ASYNC_PAGE_FLIP       0x07ULL
#define KIRA_DRM_CAP_ADDFB2_MODIFIERS      0x10ULL
#define KIRA_DRM_CAP_ATOMIC_ASYNC_FLIP     0x15ULL

#define KIRA_DRM_CLIENT_CAP_UNIV_PLANES    2ULL
#define KIRA_DRM_CLIENT_CAP_ATOMIC         3ULL

#define KIRA_DRM_MODE_PAGE_FLIP_EVENT      0x0001u
#define KIRA_DRM_MODE_PAGE_FLIP_ASYNC      0x0002u
#define KIRA_DRM_MODE_ATOMIC_TEST_ONLY     0x0100u
#define KIRA_DRM_MODE_ATOMIC_NONBLOCK      0x0200u
#define KIRA_DRM_MODE_ATOMIC_ALLOW_MODESET 0x0400u
#define KIRA_DRM_MODE_FB_MODIFIERS         (1u << 1)

#define KIRA_DRM_MODE_OBJECT_CRTC          0xccccccccu
#define KIRA_DRM_MODE_OBJECT_CONNECTOR     0xc0c0c0c0u
#define KIRA_DRM_MODE_OBJECT_PLANE         0xeeeeeeeeu
#define KIRA_DRM_PROP_NAME_LEN             32u

#define KIRA_DRM_PLANE_TYPE_OVERLAY        0ULL
#define KIRA_DRM_PLANE_TYPE_PRIMARY        1ULL
#define KIRA_DRM_PLANE_TYPE_CURSOR         2ULL

#define KIRA_DRM_MAX_DISCOVER_PLANES       64u
#define KIRA_DRM_MAX_DISCOVER_PROPS        64u
#define KIRA_DRM_MAX_MARSHAL_OBJS          2u
#define KIRA_DRM_MAX_MARSHAL_PROPS         16u

struct kira_uapi_drm_get_cap {
    uint64_t capability;
    uint64_t value;
};

struct kira_uapi_drm_set_client_cap {
    uint64_t capability;
    uint64_t value;
};

struct kira_uapi_drm_gem_close {
    uint32_t handle;
    uint32_t pad;
};

struct kira_uapi_drm_prime_handle {
    uint32_t handle;
    uint32_t flags;
    int32_t  fd;
};

struct kira_uapi_drm_mode_card_res {
    uint64_t fb_id_ptr;
    uint64_t crtc_id_ptr;
    uint64_t connector_id_ptr;
    uint64_t encoder_id_ptr;
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width;
    uint32_t max_width;
    uint32_t min_height;
    uint32_t max_height;
};

struct kira_uapi_drm_mode_get_plane_res {
    uint64_t plane_id_ptr;
    uint32_t count_planes;
};

struct kira_uapi_drm_mode_get_plane {
    uint32_t plane_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t possible_crtcs;
    uint32_t gamma_size;
    uint32_t count_format_types;
    uint64_t format_type_ptr;
};

struct kira_uapi_drm_mode_obj_get_properties {
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint32_t count_props;
    uint32_t obj_id;
    uint32_t obj_type;
};

struct kira_uapi_drm_mode_get_property {
    uint64_t values_ptr;
    uint64_t enum_blob_ptr;
    uint32_t prop_id;
    uint32_t flags;
    char     name[KIRA_DRM_PROP_NAME_LEN];
    uint32_t count_values;
    uint32_t count_enum_blobs;
};

struct kira_uapi_drm_mode_fb_cmd2 {
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;
    uint32_t flags;
    uint32_t handles[4];
    uint32_t pitches[4];
    uint32_t offsets[4];
    uint64_t modifier[4];
};

struct kira_uapi_drm_mode_atomic {
    uint32_t flags;
    uint32_t count_objs;
    uint64_t objs_ptr;
    uint64_t count_props_ptr;
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint64_t reserved;
    uint64_t user_data;
};

#define KIRA_DRM_IOCTL_GEM_CLOSE \
    _IOW(KIRA_DRM_IOCTL_BASE, 0x09, struct kira_uapi_drm_gem_close)
#define KIRA_DRM_IOCTL_GET_CAP \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0x0c, struct kira_uapi_drm_get_cap)
#define KIRA_DRM_IOCTL_SET_CLIENT_CAP \
    _IOW(KIRA_DRM_IOCTL_BASE, 0x0d, struct kira_uapi_drm_set_client_cap)
#define KIRA_DRM_IOCTL_PRIME_FD_TO_HANDLE \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0x2e, struct kira_uapi_drm_prime_handle)
#define KIRA_DRM_IOCTL_MODE_GETRESOURCES \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xA0, struct kira_uapi_drm_mode_card_res)
#define KIRA_DRM_IOCTL_MODE_GETPROPERTY \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xAA, struct kira_uapi_drm_mode_get_property)
#define KIRA_DRM_IOCTL_MODE_GETPLANERESOURCES \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xB5, struct kira_uapi_drm_mode_get_plane_res)
#define KIRA_DRM_IOCTL_MODE_GETPLANE \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xB6, struct kira_uapi_drm_mode_get_plane)
#define KIRA_DRM_IOCTL_MODE_ADDFB2 \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xB8, struct kira_uapi_drm_mode_fb_cmd2)
#define KIRA_DRM_IOCTL_MODE_OBJ_GETPROPERTIES \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xB9, struct kira_uapi_drm_mode_obj_get_properties)
#define KIRA_DRM_IOCTL_MODE_ATOMIC \
    _IOWR(KIRA_DRM_IOCTL_BASE, 0xBC, struct kira_uapi_drm_mode_atomic)

/* Common DRM fourcc codes for minimum bytes-per-pixel stride checks */
#define KIRA_FOURCC_XRGB8888      0x34325258u
#define KIRA_FOURCC_ARGB8888      0x34325241u
#define KIRA_FOURCC_XBGR8888      0x34324258u
#define KIRA_FOURCC_ABGR8888      0x34324241u
#define KIRA_FOURCC_XRGB2101010   0x30335258u
#define KIRA_FOURCC_ARGB2101010   0x30335241u
#define KIRA_FOURCC_XBGR2101010   0x30334258u
#define KIRA_FOURCC_ABGR2101010   0x30334241u
#define KIRA_FOURCC_XRGB16161616F 0x48345258u
#define KIRA_FOURCC_ARGB16161616F 0x48345241u
#define KIRA_FOURCC_XBGR16161616F 0x48344258u
#define KIRA_FOURCC_ABGR16161616F 0x48344241u
#define KIRA_FOURCC_RGB565        0x36314752u

static int drm_ioctl_retry(int fd, unsigned long req, void *arg) {
    int rc;
    do {
        rc = ioctl(fd, req, arg);
    } while (rc == -1 && (errno == EINTR || errno == EAGAIN));
    return rc;
}

static uint32_t fourcc_min_bpp(uint32_t fourcc) {
    switch (fourcc) {
        case KIRA_FOURCC_XRGB16161616F:
        case KIRA_FOURCC_ARGB16161616F:
        case KIRA_FOURCC_XBGR16161616F:
        case KIRA_FOURCC_ABGR16161616F:
            return 8u;
        case KIRA_FOURCC_XRGB8888:
        case KIRA_FOURCC_ARGB8888:
        case KIRA_FOURCC_XBGR8888:
        case KIRA_FOURCC_ABGR8888:
        case KIRA_FOURCC_XRGB2101010:
        case KIRA_FOURCC_ARGB2101010:
        case KIRA_FOURCC_XBGR2101010:
        case KIRA_FOURCC_ABGR2101010:
            return 4u;
        case KIRA_FOURCC_RGB565:
            return 2u;
        default:
            return 1u;
    }
}

static int record_rollback(kira_drma_ioctl_ctx_t *ctx, int neg_err) {
    ctx->rollback_count++;
    ctx->last_error = neg_err;
    return neg_err;
}

static void ctx_reset_fields(kira_drma_ioctl_ctx_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->drm_fd = -1;
    ctx->last_out_fence_fd = -1;
}

static void ctx_clear_props(kira_drma_ioctl_ctx_t *ctx) {
    ctx->prop_fb_id = 0u;
    ctx->prop_crtc_id = 0u;
    ctx->prop_src_x = 0u;
    ctx->prop_src_y = 0u;
    ctx->prop_src_w = 0u;
    ctx->prop_src_h = 0u;
    ctx->prop_crtc_x = 0u;
    ctx->prop_crtc_y = 0u;
    ctx->prop_crtc_w = 0u;
    ctx->prop_crtc_h = 0u;
    ctx->prop_in_fence_fd = 0u;
    ctx->prop_out_fence_ptr = 0u;
    ctx->prop_vrr_enabled = 0u;
}

static int drm_query_obj_props(int fd,
                               uint32_t obj_id,
                               uint32_t obj_type,
                               uint32_t *props_out,
                               uint64_t *vals_out,
                               uint32_t cap,
                               uint32_t *out_count) {
    struct kira_uapi_drm_mode_obj_get_properties req;
    memset(&req, 0, sizeof(req));
    req.obj_id = obj_id;
    req.obj_type = obj_type;

    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &req) != 0) {
        return -1;
    }
    if (req.count_props == 0u) {
        *out_count = 0u;
        return 0;
    }

    uint32_t n = (req.count_props > cap) ? cap : req.count_props;
    req.count_props = n;
    req.props_ptr = (uint64_t)(uintptr_t)props_out;
    req.prop_values_ptr = (uint64_t)(uintptr_t)vals_out;
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &req) != 0) {
        return -1;
    }

    *out_count = (req.count_props < n) ? req.count_props : n;
    return 0;
}

static int drm_get_prop_name(int fd,
                             uint32_t prop_id,
                             char name_out[KIRA_DRM_PROP_NAME_LEN]) {
    struct kira_uapi_drm_mode_get_property prop;
    memset(&prop, 0, sizeof(prop));
    prop.prop_id = prop_id;
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_MODE_GETPROPERTY, &prop) != 0) {
        return -1;
    }
    memcpy(name_out, prop.name, KIRA_DRM_PROP_NAME_LEN);
    name_out[KIRA_DRM_PROP_NAME_LEN - 1u] = '\0';
    return 0;
}

static void append_prop(uint32_t *prop_ids,
                        uint64_t *prop_vals,
                        uint32_t *n_props,
                        uint32_t prop_id,
                        uint64_t value) {
    if (*n_props < KIRA_DRM_MAX_MARSHAL_PROPS && prop_id != 0u) {
        prop_ids[*n_props] = prop_id;
        prop_vals[*n_props] = value;
        (*n_props)++;
    }
}

int kira_drma_ioctl_discover_props(kira_drma_ioctl_ctx_t *ctx) {
    if (!ctx) {
        return -EINVAL;
    }

    ctx_clear_props(ctx);

    if (ctx->is_mock) {
        if (ctx->active_crtc_id == 0u) {
            ctx->active_crtc_id = 31u;
        }
        if (ctx->active_plane_id == 0u) {
            ctx->active_plane_id = 32u;
        }
        ctx->prop_fb_id         = 10u;
        ctx->prop_crtc_id       = 11u;
        ctx->prop_src_x         = 12u;
        ctx->prop_src_y         = 13u;
        ctx->prop_src_w         = 14u;
        ctx->prop_src_h         = 15u;
        ctx->prop_crtc_x        = 16u;
        ctx->prop_crtc_y        = 17u;
        ctx->prop_crtc_w        = 18u;
        ctx->prop_crtc_h        = 19u;
        ctx->prop_in_fence_fd   = 20u;
        ctx->prop_out_fence_ptr = 21u;
        ctx->prop_vrr_enabled   = ctx->vrr_capable ? 22u : 0u;
        ctx->last_error = 0;
        return 0;
    }

    if (ctx->drm_fd < 0) {
        ctx->last_error = -EBADF;
        return -EBADF;
    }

    uint32_t props[KIRA_DRM_MAX_DISCOVER_PROPS];
    uint64_t vals[KIRA_DRM_MAX_DISCOVER_PROPS];
    uint32_t count = 0u;
    char prop_name[KIRA_DRM_PROP_NAME_LEN];

    /* 1. Discover CRTC properties (OUT_FENCE_PTR, VRR_ENABLED) */
    if (ctx->active_crtc_id != 0u &&
        drm_query_obj_props(ctx->drm_fd, ctx->active_crtc_id,
                            KIRA_DRM_MODE_OBJECT_CRTC,
                            props, vals, KIRA_DRM_MAX_DISCOVER_PROPS,
                            &count) == 0) {
        for (uint32_t i = 0u; i < count; i++) {
            if (drm_get_prop_name(ctx->drm_fd, props[i], prop_name) != 0) {
                continue;
            }
            if (strcmp(prop_name, "OUT_FENCE_PTR") == 0) {
                ctx->prop_out_fence_ptr = props[i];
            } else if (strcmp(prop_name, "VRR_ENABLED") == 0) {
                ctx->prop_vrr_enabled = props[i];
                ctx->vrr_capable = true;
            }
        }
    }

    /* 2. Discover primary plane ID compatible with active CRTC (index 0) */
    if (ctx->active_plane_id == 0u) {
        struct kira_uapi_drm_mode_get_plane_res pres;
        memset(&pres, 0, sizeof(pres));
        if (drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_MODE_GETPLANERESOURCES,
                            &pres) == 0 && pres.count_planes > 0u) {
            uint32_t plane_ids[KIRA_DRM_MAX_DISCOVER_PLANES];
            uint32_t p_cap = (pres.count_planes > KIRA_DRM_MAX_DISCOVER_PLANES)
                                 ? KIRA_DRM_MAX_DISCOVER_PLANES
                                 : pres.count_planes;
            pres.count_planes = p_cap;
            pres.plane_id_ptr = (uint64_t)(uintptr_t)plane_ids;
            if (drm_ioctl_retry(ctx->drm_fd,
                                KIRA_DRM_IOCTL_MODE_GETPLANERESOURCES,
                                &pres) == 0) {
                uint32_t p_count = (pres.count_planes < p_cap)
                                       ? pres.count_planes
                                       : p_cap;
                uint32_t fallback_primary = 0u;
                uint32_t fallback_any = 0u;

                for (uint32_t i = 0u; i < p_count; i++) {
                    struct kira_uapi_drm_mode_get_plane pinfo;
                    memset(&pinfo, 0, sizeof(pinfo));
                    pinfo.plane_id = plane_ids[i];
                    if (drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_MODE_GETPLANE,
                                        &pinfo) != 0) {
                        continue;
                    }
                    if (fallback_any == 0u) {
                        fallback_any = pinfo.plane_id;
                    }

                    bool is_primary = false;
                    uint32_t p_nprops = 0u;
                    if (drm_query_obj_props(ctx->drm_fd, pinfo.plane_id,
                                            KIRA_DRM_MODE_OBJECT_PLANE,
                                            props, vals,
                                            KIRA_DRM_MAX_DISCOVER_PROPS,
                                            &p_nprops) == 0) {
                        for (uint32_t j = 0u; j < p_nprops; j++) {
                            if (drm_get_prop_name(ctx->drm_fd, props[j],
                                                  prop_name) == 0 &&
                                strcmp(prop_name, "type") == 0 &&
                                vals[j] == KIRA_DRM_PLANE_TYPE_PRIMARY) {
                                is_primary = true;
                                break;
                            }
                        }
                    }

                    if (is_primary) {
                        if ((pinfo.possible_crtcs & 1u) != 0u) {
                            ctx->active_plane_id = pinfo.plane_id;
                            break;
                        }
                        if (fallback_primary == 0u) {
                            fallback_primary = pinfo.plane_id;
                        }
                    }
                }

                if (ctx->active_plane_id == 0u) {
                    ctx->active_plane_id = (fallback_primary != 0u)
                                               ? fallback_primary
                                               : fallback_any;
                }
            }
        }
    }

    /* 3. Discover primary plane properties */
    if (ctx->active_plane_id != 0u &&
        drm_query_obj_props(ctx->drm_fd, ctx->active_plane_id,
                            KIRA_DRM_MODE_OBJECT_PLANE,
                            props, vals, KIRA_DRM_MAX_DISCOVER_PROPS,
                            &count) == 0) {
        for (uint32_t i = 0u; i < count; i++) {
            if (drm_get_prop_name(ctx->drm_fd, props[i], prop_name) != 0) {
                continue;
            }
            if (strcmp(prop_name, "FB_ID") == 0) {
                ctx->prop_fb_id = props[i];
            } else if (strcmp(prop_name, "CRTC_ID") == 0) {
                ctx->prop_crtc_id = props[i];
            } else if (strcmp(prop_name, "SRC_X") == 0) {
                ctx->prop_src_x = props[i];
            } else if (strcmp(prop_name, "SRC_Y") == 0) {
                ctx->prop_src_y = props[i];
            } else if (strcmp(prop_name, "SRC_W") == 0) {
                ctx->prop_src_w = props[i];
            } else if (strcmp(prop_name, "SRC_H") == 0) {
                ctx->prop_src_h = props[i];
            } else if (strcmp(prop_name, "CRTC_X") == 0) {
                ctx->prop_crtc_x = props[i];
            } else if (strcmp(prop_name, "CRTC_Y") == 0) {
                ctx->prop_crtc_y = props[i];
            } else if (strcmp(prop_name, "CRTC_W") == 0) {
                ctx->prop_crtc_w = props[i];
            } else if (strcmp(prop_name, "CRTC_H") == 0) {
                ctx->prop_crtc_h = props[i];
            } else if (strcmp(prop_name, "IN_FENCE_FD") == 0) {
                ctx->prop_in_fence_fd = props[i];
            }
        }
    }

    ctx->last_error = 0;
    return 0;
}

int kira_drma_ioctl_open(kira_drma_ioctl_ctx_t *ctx, const char *dev_path) {
    if (!ctx) {
        return -EINVAL;
    }
    ctx_reset_fields(ctx);

    const char *path = (dev_path && dev_path[0] != '\0')
                           ? dev_path
                           : KIRA_DRMA_IOCTL_DEFAULT_DEV;

    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        int err = (errno != 0) ? -errno : -EIO;
        ctx->last_error = err;
        return err;
    }

    /* Enforce character device node so regular files cannot be opened as DRM */
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        (void)close(fd);
        ctx->last_error = err;
        return err;
    }
    if (!S_ISCHR(st.st_mode)) {
        (void)close(fd);
        ctx->last_error = -ENOTTY;
        return -ENOTTY;
    }

    ctx->drm_fd = fd;
    ctx->is_mock = false;

    /* Negotiate universal planes & atomic KMS; degrade cleanly if unsupported */
    struct kira_uapi_drm_set_client_cap cap_univ = {
        .capability = KIRA_DRM_CLIENT_CAP_UNIV_PLANES,
        .value = 1ULL
    };
    (void)drm_ioctl_retry(fd, KIRA_DRM_IOCTL_SET_CLIENT_CAP, &cap_univ);

    struct kira_uapi_drm_set_client_cap cap_atomic = {
        .capability = KIRA_DRM_CLIENT_CAP_ATOMIC,
        .value = 1ULL
    };
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_SET_CLIENT_CAP, &cap_atomic) == 0) {
        ctx->atomic_capable = true;
    }

    /* Probe async page-flip capability (atomic or legacy) */
    struct kira_uapi_drm_get_cap get_cap;
    memset(&get_cap, 0, sizeof(get_cap));
    get_cap.capability = KIRA_DRM_CAP_ATOMIC_ASYNC_FLIP;
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_GET_CAP, &get_cap) == 0 &&
        get_cap.value != 0ULL) {
        ctx->async_flip_capable = true;
    } else {
        memset(&get_cap, 0, sizeof(get_cap));
        get_cap.capability = KIRA_DRM_CAP_ASYNC_PAGE_FLIP;
        if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_GET_CAP, &get_cap) == 0 &&
            get_cap.value != 0ULL) {
            ctx->async_flip_capable = true;
        }
    }

    /* Probe ADDFB2 framebuffer modifier capability */
    memset(&get_cap, 0, sizeof(get_cap));
    get_cap.capability = KIRA_DRM_CAP_ADDFB2_MODIFIERS;
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_GET_CAP, &get_cap) == 0 &&
        get_cap.value != 0ULL) {
        ctx->modifiers_capable = true;
    }

    /* Discover first CRTC ID when KMS resources are available */
    struct kira_uapi_drm_mode_card_res res;
    memset(&res, 0, sizeof(res));
    if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 &&
        res.count_crtcs > 0u) {
        uint32_t crtc_ids[KIRA_DRMA_MAX_CRTCS];
        uint32_t cap = (res.count_crtcs > KIRA_DRMA_MAX_CRTCS)
                           ? KIRA_DRMA_MAX_CRTCS
                           : res.count_crtcs;
        res.count_fbs = 0u;
        res.count_connectors = 0u;
        res.count_encoders = 0u;
        res.count_crtcs = cap;
        res.crtc_id_ptr = (uint64_t)(uintptr_t)crtc_ids;
        if (drm_ioctl_retry(fd, KIRA_DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 &&
            res.count_crtcs > 0u) {
            ctx->active_crtc_id = crtc_ids[0];
        }
    }

    /* Discover primary plane ID, VRR capability, and atomic property IDs */
    (void)kira_drma_ioctl_discover_props(ctx);

    ctx->last_error = 0;
    return 0;
}

int kira_drma_ioctl_init_mock(kira_drma_ioctl_ctx_t *ctx,
                              bool atomic_capable,
                              bool vrr_capable,
                              bool async_flip_capable) {
    if (!ctx) {
        return -EINVAL;
    }
    ctx_reset_fields(ctx);
    ctx->is_mock = true;
    ctx->atomic_capable = atomic_capable;
    ctx->vrr_capable = vrr_capable;
    ctx->async_flip_capable = async_flip_capable;
    ctx->modifiers_capable = true;
    ctx->active_crtc_id = 31u;
    ctx->active_plane_id = 32u;
    ctx->next_mock_fb_id = 100u;
    (void)kira_drma_ioctl_discover_props(ctx);
    ctx->last_error = 0;
    return 0;
}

int kira_drma_ioctl_import_dmabuf(kira_drma_ioctl_ctx_t *ctx,
                                  int dmabuf_fd,
                                  uint32_t width,
                                  uint32_t height,
                                  uint32_t stride,
                                  uint32_t fourcc,
                                  uint64_t fb_modifier,
                                  uint32_t *out_fb_id) {
    if (!ctx || !out_fb_id) {
        return -EINVAL;
    }
    if (!ctx->is_mock && ctx->drm_fd < 0) {
        ctx->last_error = -EBADF;
        return -EBADF;
    }
    if (dmabuf_fd < 0) {
        ctx->last_error = -EBADF;
        return -EBADF;
    }
    if (width == 0u || height == 0u ||
        width > KIRA_DRMA_IOCTL_MAX_DIM || height > KIRA_DRMA_IOCTL_MAX_DIM ||
        fourcc == 0u) {
        ctx->last_error = -EINVAL;
        return -EINVAL;
    }

    uint32_t bpp = fourcc_min_bpp(fourcc);
    uint64_t min_stride = (uint64_t)width * (uint64_t)bpp;
    if ((uint64_t)stride < min_stride) {
        ctx->last_error = -EINVAL;
        return -EINVAL;
    }

    /* Check stride * height overflow and maximum framebuffer allocation size */
    if (stride > UINT32_MAX / height) {
        ctx->last_error = -EOVERFLOW;
        return -EOVERFLOW;
    }
    uint64_t total_bytes = (uint64_t)stride * (uint64_t)height;
    if (total_bytes > KIRA_DRMA_IOCTL_MAX_FB_BYTES) {
        ctx->last_error = -EOVERFLOW;
        return -EOVERFLOW;
    }
    if (fb_modifier != 0ULL && !ctx->modifiers_capable) {
        ctx->last_error = -EOPNOTSUPP;
        return -EOPNOTSUPP;
    }

    if (ctx->is_mock) {
        uint32_t fb_id = ctx->next_mock_fb_id++;
        if (fb_id == 0u) {
            fb_id = 1u;
            ctx->next_mock_fb_id = 2u;
        }
        ctx->last_fb_id = fb_id;
        *out_fb_id = fb_id;
        ctx->last_error = 0;
        return 0;
    }

    /* Real DRM hardware path: PRIME_FD_TO_HANDLE -> MODE_ADDFB2 */
    struct kira_uapi_drm_prime_handle prime;
    memset(&prime, 0, sizeof(prime));
    prime.fd = dmabuf_fd;
    if (drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_PRIME_FD_TO_HANDLE, &prime) != 0) {
        int err = (errno != 0) ? -errno : -EIO;
        ctx->last_error = err;
        return err;
    }

    struct kira_uapi_drm_mode_fb_cmd2 cmd;
    memset(&cmd, 0, sizeof(cmd));
    cmd.width = width;
    cmd.height = height;
    cmd.pixel_format = fourcc;
    cmd.handles[0] = prime.handle;
    cmd.pitches[0] = stride;
    cmd.offsets[0] = 0u;
    if (fb_modifier != 0ULL) {
        cmd.flags = KIRA_DRM_MODE_FB_MODIFIERS;
        cmd.modifier[0] = fb_modifier;
    }

    int add_rc = drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_MODE_ADDFB2, &cmd);
    int add_err = (add_rc != 0) ? ((errno != 0) ? -errno : -EIO) : 0;

    /* Release temporary GEM handle reference (FB retains its own ref) */
    struct kira_uapi_drm_gem_close close_req;
    memset(&close_req, 0, sizeof(close_req));
    close_req.handle = prime.handle;
    (void)drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_GEM_CLOSE, &close_req);

    if (add_rc != 0) {
        ctx->last_error = add_err;
        return add_err;
    }

    ctx->last_fb_id = cmd.fb_id;
    *out_fb_id = cmd.fb_id;
    ctx->last_error = 0;
    return 0;
}

int kira_drma_ioctl_commit(kira_drma_ioctl_ctx_t *ctx,
                           const kira_drma_sync_ext_t *sync_ext,
                           const kira_frac_uv_t *uv,
                           uint32_t buf_w,
                           uint32_t buf_h,
                           uint32_t flags,
                           kira_frac_drm_src_t *out_src_rect) {
    if (!ctx) {
        return -EINVAL;
    }
    if (!ctx->is_mock && ctx->drm_fd < 0) {
        return record_rollback(ctx, -EBADF);
    }
    if (!ctx->is_mock && !ctx->atomic_capable) {
        return record_rollback(ctx, -EOPNOTSUPP);
    }

    /* Validate flags mask */
    if ((flags & ~KIRA_DRMA_FLAGS_MASK) != 0u) {
        return record_rollback(ctx, -EINVAL);
    }

    /* Validate buffer dimensions */
    if (buf_w == 0u || buf_h == 0u ||
        buf_w > KIRA_DRMA_IOCTL_MAX_DIM || buf_h > KIRA_DRMA_IOCTL_MAX_DIM) {
        return record_rollback(ctx, -EINVAL);
    }

    /* Validate ASYNC page-flip capability and modeset mutual exclusion */
    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u) {
        if ((flags & KIRA_DRMA_ALLOW_MODESET) != 0u) {
            return record_rollback(ctx, -EINVAL);
        }
        if (!ctx->async_flip_capable) {
            return record_rollback(ctx, -EOPNOTSUPP);
        }
    }

    /* Validate explicit sync & VRR fields */
    if (sync_ext) {
        if (sync_ext->in_fence_fd < -1) {
            return record_rollback(ctx, -EINVAL);
        }
        if (sync_ext->vrr_enabled && !ctx->vrr_capable) {
            return record_rollback(ctx, -EOPNOTSUPP);
        }
    }

    /* Convert normalized UV crop to DRM 16.16 fixed-point source rect */
    kira_frac_drm_src_t src_rect;
    memset(&src_rect, 0, sizeof(src_rect));
    if (uv) {
        int uv_rc = kira_frac_uv_to_drm_src_rect(uv, buf_w, buf_h, &src_rect);
        if (uv_rc != KIRA_FRAC_OK) {
            return record_rollback(ctx, -ERANGE);
        }
    } else {
        src_rect.src_x_16_16 = 0u;
        src_rect.src_y_16_16 = 0u;
        src_rect.src_w_16_16 = KIRA_DRMA_FP16(buf_w);
        src_rect.src_h_16_16 = KIRA_DRMA_FP16(buf_h);
    }

    bool is_test_only = ((flags & KIRA_DRMA_TEST_ONLY) != 0u);
    int32_t kernel_out_fence = -1;

    /* Initialize caller out-fence slot to -1 before ioctl on real commits */
    if (!is_test_only && sync_ext && sync_ext->out_fence_fd_ptr) {
        *sync_ext->out_fence_fd_ptr = -1;
    }

    /* Marshal CRTC and primary plane properties into UAPI atomic payload */
    uint32_t obj_ids[KIRA_DRM_MAX_MARSHAL_OBJS];
    uint32_t obj_prop_counts[KIRA_DRM_MAX_MARSHAL_OBJS];
    uint32_t prop_ids[KIRA_DRM_MAX_MARSHAL_PROPS];
    uint64_t prop_vals[KIRA_DRM_MAX_MARSHAL_PROPS];
    uint32_t n_objs = 0u;
    uint32_t n_props = 0u;

    /* CRTC object: VRR_ENABLED and OUT_FENCE_PTR */
    if (ctx->active_crtc_id != 0u) {
        uint32_t crtc_start = n_props;
        if (sync_ext && ctx->vrr_capable && ctx->prop_vrr_enabled != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_vrr_enabled,
                        sync_ext->vrr_enabled ? 1ULL : 0ULL);
        }
        if (!is_test_only && sync_ext && sync_ext->out_fence_fd_ptr &&
            ctx->prop_out_fence_ptr != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_out_fence_ptr,
                        (uint64_t)(uintptr_t)&kernel_out_fence);
        }
        if (n_props > crtc_start && n_objs < KIRA_DRM_MAX_MARSHAL_OBJS) {
            obj_ids[n_objs] = ctx->active_crtc_id;
            obj_prop_counts[n_objs] = n_props - crtc_start;
            n_objs++;
        }
    }

    /* Primary plane object: FB_ID, CRTC_ID, SRC_*, CRTC_*, IN_FENCE_FD */
    if (ctx->active_plane_id != 0u) {
        uint32_t plane_start = n_props;
        if (ctx->prop_fb_id != 0u && ctx->last_fb_id != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_fb_id, (uint64_t)ctx->last_fb_id);
        }
        if (ctx->prop_crtc_id != 0u && ctx->active_crtc_id != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_crtc_id, (uint64_t)ctx->active_crtc_id);
        }
        if (ctx->prop_src_x != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_src_x, (uint64_t)src_rect.src_x_16_16);
        }
        if (ctx->prop_src_y != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_src_y, (uint64_t)src_rect.src_y_16_16);
        }
        if (ctx->prop_src_w != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_src_w, (uint64_t)src_rect.src_w_16_16);
        }
        if (ctx->prop_src_h != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_src_h, (uint64_t)src_rect.src_h_16_16);
        }
        if (ctx->prop_crtc_x != 0u) {
            append_prop(prop_ids, prop_vals, &n_props, ctx->prop_crtc_x, 0ULL);
        }
        if (ctx->prop_crtc_y != 0u) {
            append_prop(prop_ids, prop_vals, &n_props, ctx->prop_crtc_y, 0ULL);
        }
        if (ctx->prop_crtc_w != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_crtc_w, (uint64_t)buf_w);
        }
        if (ctx->prop_crtc_h != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_crtc_h, (uint64_t)buf_h);
        }
        if (sync_ext && sync_ext->in_fence_fd >= 0 &&
            ctx->prop_in_fence_fd != 0u) {
            append_prop(prop_ids, prop_vals, &n_props,
                        ctx->prop_in_fence_fd,
                        (uint64_t)(uint32_t)sync_ext->in_fence_fd);
        }
        if (n_props > plane_start && n_objs < KIRA_DRM_MAX_MARSHAL_OBJS) {
            obj_ids[n_objs] = ctx->active_plane_id;
            obj_prop_counts[n_objs] = n_props - plane_start;
            n_objs++;
        }
    }

    uint32_t drm_flags = 0u;
    if (is_test_only) {
        drm_flags |= KIRA_DRM_MODE_ATOMIC_TEST_ONLY;
    }
    if ((flags & KIRA_DRMA_NONBLOCK) != 0u) {
        drm_flags |= KIRA_DRM_MODE_ATOMIC_NONBLOCK;
    }
    if ((flags & KIRA_DRMA_ALLOW_MODESET) != 0u) {
        drm_flags |= KIRA_DRM_MODE_ATOMIC_ALLOW_MODESET;
    }
    if ((flags & KIRA_DRMA_PAGE_FLIP_EVENT) != 0u) {
        drm_flags |= KIRA_DRM_MODE_PAGE_FLIP_EVENT;
    }
    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u) {
        drm_flags |= KIRA_DRM_MODE_PAGE_FLIP_ASYNC;
    }

    struct kira_uapi_drm_mode_atomic atomic_req;
    memset(&atomic_req, 0, sizeof(atomic_req));
    atomic_req.flags = drm_flags;
    if (n_objs > 0u && n_props > 0u) {
        atomic_req.count_objs      = n_objs;
        atomic_req.objs_ptr        = (uint64_t)(uintptr_t)obj_ids;
        atomic_req.count_props_ptr = (uint64_t)(uintptr_t)obj_prop_counts;
        atomic_req.props_ptr       = (uint64_t)(uintptr_t)prop_ids;
        atomic_req.prop_values_ptr = (uint64_t)(uintptr_t)prop_vals;
    }

    /* Issue hardware atomic ioctl when open on an atomic-capable DRM node */
    if (!ctx->is_mock && ctx->drm_fd >= 0 && ctx->atomic_capable) {
        if (drm_ioctl_retry(ctx->drm_fd, KIRA_DRM_IOCTL_MODE_ATOMIC, &atomic_req) != 0) {
            int err = (errno != 0) ? -errno : -EIO;
            return record_rollback(ctx, err);
        }
    }

    ctx->last_marshaled_objs = atomic_req.count_objs;
    ctx->last_marshaled_props = n_props;

    if (out_src_rect) {
        *out_src_rect = src_rect;
    }

    /* TEST_ONLY: validate and roll back without mutating committed state */
    if (is_test_only) {
        ctx->test_only_count++;
        ctx->last_error = 0;
        return 0;
    }

    /* Commit staged state atomically */
    ctx->commit_count++;
    if ((flags & KIRA_DRMA_PAGE_FLIP_ASYNC) != 0u) {
        ctx->async_flip_count++;
    }
    ctx->committed_src_rect = src_rect;

    if (sync_ext) {
        ctx->vrr_enabled = sync_ext->vrr_enabled;
        ctx->committed_fb_modifier = sync_ext->fb_modifier;
        if (sync_ext->out_fence_fd_ptr) {
            *sync_ext->out_fence_fd_ptr = (int)kernel_out_fence;
        }
    }

    ctx->last_error = 0;
    return 0;
}

int kira_drma_ioctl_wait_flip(kira_drma_ioctl_ctx_t *ctx,
                              int out_fence_fd,
                              uint32_t timeout_ms) {
    if (!ctx) {
        return -EINVAL;
    }
    if (out_fence_fd == -1) {
        return 0;
    }
    if (out_fence_fd < -1) {
        ctx->last_error = -EBADF;
        return -EBADF;
    }

    struct pollfd pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.fd = out_fence_fd;
    pfd.events = POLLIN;

    struct timespec deadline;
    bool have_deadline = (clock_gettime(CLOCK_MONOTONIC, &deadline) == 0);
    if (have_deadline) {
        uint64_t add_sec = (uint64_t)timeout_ms / 1000ULL;
        uint64_t add_nsec = ((uint64_t)timeout_ms % 1000ULL) * 1000000ULL;
        deadline.tv_sec += (time_t)add_sec;
        deadline.tv_nsec += (long)add_nsec;
        if (deadline.tv_nsec >= 1000000000L) {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1000000000L;
        }
    }

    int rc;
    for (;;) {
        int poll_timeout;
        if (timeout_ms == 0u) {
            poll_timeout = 0;
        } else if (have_deadline) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
                int64_t sec_diff = (int64_t)deadline.tv_sec - (int64_t)now.tv_sec;
                int64_t nsec_diff = (int64_t)deadline.tv_nsec - (int64_t)now.tv_nsec;
                if (nsec_diff < 0) {
                    sec_diff -= 1;
                    nsec_diff += 1000000000LL;
                }
                if (sec_diff < 0 || (sec_diff == 0 && nsec_diff <= 0)) {
                    rc = 0;
                    break;
                }
                if (sec_diff > (int64_t)(INT_MAX / 1000)) {
                    poll_timeout = INT_MAX;
                } else {
                    int64_t rem_ms = sec_diff * 1000LL + (nsec_diff + 999999LL) / 1000000LL;
                    poll_timeout = (rem_ms > (int64_t)INT_MAX) ? INT_MAX : (int)rem_ms;
                }
            } else {
                poll_timeout = (timeout_ms > (uint32_t)INT_MAX)
                                   ? INT_MAX
                                   : (int)timeout_ms;
            }
        } else {
            poll_timeout = (timeout_ms > (uint32_t)INT_MAX)
                               ? INT_MAX
                               : (int)timeout_ms;
        }

        rc = poll(&pfd, 1u, poll_timeout);
        if (rc == -1 && errno == EINTR) {
            continue;
        }
        break;
    }

    if (rc == 0) {
        ctx->last_error = -ETIMEDOUT;
        return -ETIMEDOUT;
    }
    if (rc < 0) {
        int err = (errno != 0) ? -errno : -EIO;
        ctx->last_error = err;
        return err;
    }
    if ((pfd.revents & POLLNVAL) != 0) {
        ctx->last_error = -EBADF;
        return -EBADF;
    }
    if ((pfd.revents & POLLERR) != 0) {
        ctx->last_error = -EIO;
        return -EIO;
    }

    ctx->last_error = 0;
    return 0;
}

void kira_drma_ioctl_close(kira_drma_ioctl_ctx_t *ctx) {
    if (!ctx) {
        return;
    }
    if (ctx->drm_fd >= 0) {
        (void)close(ctx->drm_fd);
        ctx->drm_fd = -1;
    }
    if (ctx->last_out_fence_fd >= 0) {
        (void)close(ctx->last_out_fence_fd);
        ctx->last_out_fence_fd = -1;
    }
    ctx->atomic_capable = false;
    ctx->vrr_capable = false;
    ctx->async_flip_capable = false;
    ctx->modifiers_capable = false;
    ctx->is_mock = false;
}

void kira_drma_async_policy_init(kira_drma_async_policy_t *p) {
    if (!p) {
        return;
    }
    memset(p, 0, sizeof(*p));
    p->hint = KIRA_DRMA_TEARING_VSYNC;
    p->in_formats_async_ok = false;
    p->fullscreen_direct_scanout = false;
    p->async_einval_backoff = false;
    p->einval_count = 0u;
}

bool kira_drma_can_async_flip(const kira_drma_async_policy_t *p) {
    if (!p) {
        return false;
    }
    return p->hint == KIRA_DRMA_TEARING_ASYNC &&
           p->in_formats_async_ok &&
           p->fullscreen_direct_scanout &&
           !p->async_einval_backoff;
}

void kira_drma_record_flip_result(kira_drma_async_policy_t *p, int rc) {
    if (!p) {
        return;
    }
    if (rc == -EINVAL) {
        p->async_einval_backoff = true;
        if (p->einval_count < UINT32_MAX) {
            p->einval_count++;
        }
    }
}

void kira_drma_reset_async_backoff(kira_drma_async_policy_t *p) {
    if (!p) {
        return;
    }
    p->async_einval_backoff = false;
}
