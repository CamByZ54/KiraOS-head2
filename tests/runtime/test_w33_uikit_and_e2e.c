#include "kira_darwin_abi.h"
#include "kira_ios_sandbox.h"
#include "kira_ios_uikit_bridge.h"
#include "kira_metal_vk.h"
#include "kira_plist.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void test_uikit_bridge_selftest_and_cametal(void) {
    /* 1. Built-in module self-test */
    CHECK(kira_ios_uikit_bridge_selftest() == 0,
          "uikit_bridge: kira_ios_uikit_bridge_selftest() passes");

    /* 2. Positive CAMetalLayer 1920x1080 ARGB8888 surface */
    kira_cametal_surface_t surf = {
        .width         = 1920U,
        .height        = 1080U,
        .stride        = 1920U * 4U,
        .drm_fourcc    = KIRA_CAMETAL_FOURCC_ARGB8888,
        .dmabuf_fd     = 3,
        .present_count = 1ULL,
        .opaque        = true,
        .sdr_nits      = 250U
    };
    CHECK(kira_cametal_validate_surface(&surf) == 0,
          "cametal: positive 1920x1080 ARGB8888 surface accepted");

    /* Positive: padded stride and other valid FourCCs + 8192x8192 max bound */
    kira_cametal_surface_t padded = surf;
    padded.stride = 1920U * 4U + 256U;
    padded.drm_fourcc = KIRA_CAMETAL_FOURCC_XRGB8888;
    CHECK(kira_cametal_validate_surface(&padded) == 0,
          "cametal: positive padded stride XRGB8888 surface accepted");

    kira_cametal_surface_t max_surf = surf;
    max_surf.width = KIRA_CAMETAL_MAX_DIM;
    max_surf.height = KIRA_CAMETAL_MAX_DIM;
    max_surf.stride = KIRA_CAMETAL_MAX_DIM * 4U;
    max_surf.drm_fourcc = KIRA_CAMETAL_FOURCC_ABGR8888;
    CHECK(kira_cametal_validate_surface(&max_surf) == 0,
          "cametal: positive 8192x8192 ABGR8888 max boundary accepted");

    /* 3. Adversarial rejections: NULL, zero dims, over-max dims, under-stride, overflow, bad FourCC, bad fd */
    CHECK(kira_cametal_validate_surface(NULL) == -EINVAL,
          "cametal: NULL surface rejected with -EINVAL");

    kira_cametal_surface_t bad = surf;
    bad.width = 0U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: zero width rejected with -EINVAL");

    bad = surf;
    bad.height = 0U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: zero height rejected with -EINVAL");

    bad = surf;
    bad.width = KIRA_CAMETAL_MAX_DIM + 1U;
    bad.stride = bad.width * 4U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: width > 8192 rejected with -EINVAL");

    bad = surf;
    bad.height = KIRA_CAMETAL_MAX_DIM + 1U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: height > 8192 rejected with -EINVAL");

    bad = surf;
    bad.stride = 1920U * 4U - 1U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: stride < width*4 rejected with -EINVAL");

    bad = surf;
    bad.stride = UINT32_MAX;
    CHECK(kira_cametal_validate_surface(&bad) == -EOVERFLOW,
          "cametal: UINT32_MAX stride overflow rejected with -EOVERFLOW");

    bad = surf;
    bad.stride = (UINT32_MAX / 1080U) + 1U;
    CHECK(kira_cametal_validate_surface(&bad) == -EOVERFLOW,
          "cametal: stride*height > UINT32_MAX overflow rejected with -EOVERFLOW");

    bad = surf;
    bad.drm_fourcc = KIRA_CAMETAL_FOURCC('N', 'V', '1', '2');
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: unsupported NV12 FourCC rejected with -EINVAL");

    bad = surf;
    bad.drm_fourcc = 0U;
    CHECK(kira_cametal_validate_surface(&bad) == -EINVAL,
          "cametal: zero FourCC rejected with -EINVAL");

    bad = surf;
    bad.dmabuf_fd = -1;
    CHECK(kira_cametal_validate_surface(&bad) == -EBADF,
          "cametal: negative dmabuf_fd rejected with -EBADF");
}

static void test_uitouch_to_wayland(void) {
    kira_wl_touch_msg_t msg;
    kira_uitouch_event_t ev = {
        .touch_id     = 0U,
        .x_q16        = (100 << 16) + 0x8000, /* 100.5 */
        .y_q16        = (200 << 16) + 0x4000, /* 200.25 */
        .pressure_q16 = 65536U,
        .phase        = KIRA_UITOUCH_PHASE_BEGAN,
        .timestamp_ms = 1001U
    };

    /* Phase mapping: BEGAN -> DOWN + Q16.16 -> wl_fixed 24.8 accuracy */
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == 0 &&
          msg.wl_opcode == WL_TOUCH_DOWN &&
          msg.id == 0 &&
          msg.x_fixed24_8 == ((100 << 8) + 128) &&
          msg.y_fixed24_8 == ((200 << 8) + 64) &&
          msg.time_ms == 1001U,
          "uitouch: BEGAN->DOWN & exact Q16.16->24.8 (100.5, 200.25)");

    /* MOVED -> MOTION + rounding half-LSB accuracy */
    ev.touch_id     = 4U;
    ev.x_q16        = (640 << 16) + 0xC080; /* 640.75 + 0.5/256 -> rounds to +193 */
    ev.y_q16        = (360 << 16) + 0x007F; /* 360 + 127/65536 -> rounds to +0 */
    ev.phase        = KIRA_UITOUCH_PHASE_MOVED;
    ev.timestamp_ms = 1017U;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == 0 &&
          msg.wl_opcode == WL_TOUCH_MOTION &&
          msg.id == 4 &&
          msg.x_fixed24_8 == ((640 << 8) + 193) &&
          msg.y_fixed24_8 == (360 << 8) &&
          msg.time_ms == 1017U,
          "uitouch: MOVED->MOTION & half-LSB rounding accuracy");

    /* STATIONARY -> MOTION */
    ev.phase = KIRA_UITOUCH_PHASE_STATIONARY;
    ev.timestamp_ms = 1033U;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == 0 &&
          msg.wl_opcode == WL_TOUCH_MOTION &&
          msg.time_ms == 1033U,
          "uitouch: STATIONARY->MOTION");

    /* ENDED -> UP + max valid touch_id (9) + coordinate clamping */
    ev.touch_id     = KIRA_UITOUCH_MAX_ID; /* 9 */
    ev.x_q16        = -(25 << 16);         /* clamps to 0 */
    ev.y_q16        = (4000 << 16);        /* clamps to 1080 */
    ev.phase        = KIRA_UITOUCH_PHASE_ENDED;
    ev.timestamp_ms = 1050U;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == 0 &&
          msg.wl_opcode == WL_TOUCH_UP &&
          msg.id == 9 &&
          msg.x_fixed24_8 == 0 &&
          msg.y_fixed24_8 == (1080 << 8),
          "uitouch: ENDED->UP, touch_id=9 accepted, out-of-range coords clamped");

    /* CANCELLED -> CANCEL */
    ev.touch_id     = 2U;
    ev.x_q16        = (1920 << 16);
    ev.y_q16        = 0;
    ev.phase        = KIRA_UITOUCH_PHASE_CANCELLED;
    ev.timestamp_ms = 1066U;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == 0 &&
          msg.wl_opcode == WL_TOUCH_CANCEL &&
          msg.id == 2 &&
          msg.x_fixed24_8 == (1920 << 8) &&
          msg.y_fixed24_8 == 0,
          "uitouch: CANCELLED->CANCEL with exact boundary coords");

    /* Invalid touch_id >= 10 rejected */
    ev.touch_id = 10U;
    ev.phase    = KIRA_UITOUCH_PHASE_BEGAN;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == -EINVAL,
          "uitouch: touch_id=10 rejected with -EINVAL");

    ev.touch_id = 255U;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == -EINVAL,
          "uitouch: touch_id=255 rejected with -EINVAL");

    ev.touch_id = UINT32_MAX;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == -EINVAL,
          "uitouch: touch_id=UINT32_MAX rejected with -EINVAL");

    /* Invalid phase, surface dimensions, and NULL pointers rejected */
    ev.touch_id = 0U;
    ev.phase    = (kira_uitouch_phase_t)42;
    CHECK(kira_uikit_translate_touch(&ev, 1920U, 1080U, &msg) == -EINVAL,
          "uitouch: invalid phase rejected with -EINVAL");

    ev.phase = KIRA_UITOUCH_PHASE_BEGAN;
    CHECK(kira_uikit_translate_touch(&ev, 0U, 1080U, &msg) == -EINVAL &&
          kira_uikit_translate_touch(&ev, 1920U, 0U, &msg) == -EINVAL &&
          kira_uikit_translate_touch(&ev, 8193U, 1080U, &msg) == -EINVAL,
          "uitouch: invalid surface dimensions rejected with -EINVAL");

    CHECK(kira_uikit_translate_touch(NULL, 1920U, 1080U, &msg) == -EINVAL &&
          kira_uikit_translate_touch(&ev, 1920U, 1080U, NULL) == -EINVAL,
          "uitouch: NULL input/output pointers rejected with -EINVAL");
}

static void test_apple_e2e_pipeline(void) {
    /* Stage 1: Parse iOS Info.plist XML */
    static const char k_ios_plist[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\">\n"
        "<dict>\n"
        "  <key>CFBundleIdentifier</key>\n"
        "  <string>com.kiraos.ios.MetalDemo</string>\n"
        "  <key>CFBundleExecutable</key>\n"
        "  <string>MetalDemo</string>\n"
        "  <key>CFBundleShortVersionString</key>\n"
        "  <string>2.1.0</string>\n"
        "  <key>MinimumOSVersion</key>\n"
        "  <string>17.0</string>\n"
        "</dict>\n"
        "</plist>\n";

    kira_plist_info_t plist;
    int rc = kira_plist_parse_buf((const uint8_t *)k_ios_plist,
                                  strlen(k_ios_plist),
                                  &plist);
    CHECK(rc == KIRA_PLIST_OK &&
          !plist.is_binary &&
          strcmp(plist.bundle_id, "com.kiraos.ios.MetalDemo") == 0 &&
          strcmp(plist.executable, "MetalDemo") == 0 &&
          strcmp(plist.short_version, "2.1.0") == 0 &&
          strcmp(plist.min_os_version, "17.0") == 0 &&
          plist.entry_count == 4U,
          "e2e[1/5]: XML Info.plist parsed into bundle metadata");

    /* Stage 2: Map iOS entitlements -> Landlock-V6 + UserNS + KiraPortalFD with deny-dominant intersection */
    kira_ios_sandbox_policy_t app_pol;
    kira_ios_sandbox_policy_t host_pol;
    kira_ios_sandbox_policy_t eff_pol;

    const kira_ios_entitlement_kv_t app_ents[] = {
        { "com.apple.security.app-sandbox",                   true },
        { "com.apple.security.network.client",                true },
        { "com.apple.security.device.camera",                 true },
        { "com.apple.security.files.user-selected.read-only", true }
    };
    const kira_ios_entitlement_kv_t host_ents[] = {
        { "com.apple.security.app-sandbox",                   true  },
        { "com.apple.security.network.client",                true  },
        { "com.apple.security.device.camera",                 false }, /* host denies camera */
        { "com.apple.security.files.user-selected.read-only", true  }
    };

    CHECK(kira_ios_sandbox_init_default(&app_pol) == KIRA_IOS_SB_OK &&
          kira_ios_sandbox_init_default(&host_pol) == KIRA_IOS_SB_OK &&
          kira_ios_sandbox_apply_entitlements(&app_pol, app_ents, 4U) == KIRA_IOS_SB_OK &&
          kira_ios_sandbox_apply_entitlements(&host_pol, host_ents, 4U) == KIRA_IOS_SB_OK,
          "e2e[2/5]: app & host iOS entitlement policies initialized");

    CHECK(kira_ios_sandbox_intersect(&app_pol, &host_pol, &eff_pol) == KIRA_IOS_SB_OK &&
          eff_pol.sandbox_enforced &&
          eff_pol.landlock_abi_version == KIRA_IOS_LANDLOCK_ABI_V6 &&
          (eff_pol.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL &&
          (eff_pol.portal_cap_allow & KIRA_IOS_PORTAL_NET_CLIENT) != 0U &&
          (eff_pol.portal_cap_allow & KIRA_IOS_PORTAL_FILES_RO_FD) != 0U &&
          (eff_pol.portal_cap_deny & KIRA_IOS_PORTAL_CAMERA_FD) != 0U &&
          (eff_pol.portal_cap_allow & KIRA_IOS_PORTAL_CAMERA_FD) == 0U &&
          (eff_pol.userns_isolation & KIRA_IOS_USERNS_BASE_ISOLATION) == KIRA_IOS_USERNS_BASE_ISOLATION,
          "e2e[2/5]: deny-dominant intersection preserves allowed net/files and strips denied camera");

    CHECK(kira_ios_sandbox_apply_entitlement(&eff_pol, "com.apple.security.app-sandbox", false) ==
              KIRA_IOS_SB_ERR_SANDBOX_REQUIRED &&
          kira_ios_sandbox_apply_entitlement(&eff_pol, "com.apple.private.unlisted-entitlement", true) ==
              KIRA_IOS_SB_ERR_UNKNOWN_KEY,
          "e2e[2/5]: sandbox fail-closed rejects sandbox disable & unknown entitlements");

    /* Stage 3: Metal-to-Vulkan descriptor mapping, sync2 barrier, llvmpipe fallback & HW Vulkan cache key */
    const kira_metal_binding_t air_bindings[] = {
        { KIRA_METAL_RES_BUFFER,  0U, KIRA_SHADER_STAGE_VERTEX | KIRA_SHADER_STAGE_FRAGMENT, 1U, false },
        { KIRA_METAL_RES_TEXTURE, 0U, KIRA_SHADER_STAGE_FRAGMENT,                            1U, false },
        { KIRA_METAL_RES_SAMPLER, 0U, KIRA_SHADER_STAGE_FRAGMENT,                            1U, false }
    };
    kira_metal_vk_layout_t vk_layout;
    CHECK(kira_metal_vk_map_descriptors(air_bindings, 3U, &vk_layout) == KIRA_METAL_OK &&
          vk_layout.api == KIRA_SHADER_API_METAL_VK &&
          vk_layout.binding_count == 3U &&
          vk_layout.set_counts[KIRA_METAL_VK_SET_BUFFERS] == 1U &&
          vk_layout.set_counts[KIRA_METAL_VK_SET_TEXTURES] == 1U &&
          vk_layout.set_counts[KIRA_METAL_VK_SET_SAMPLERS] == 1U,
          "e2e[3/5]: AIR-to-SPIR-V descriptor layout mapped across Vulkan sets 0..2");

    kira_metal_vk_barrier_t barrier;
    CHECK(kira_metal_vk_translate_barrier(KIRA_METAL_STAGE_COMPUTE,
                                          KIRA_METAL_ACCESS_WRITE,
                                          KIRA_METAL_STAGE_FRAGMENT,
                                          KIRA_METAL_ACCESS_SAMPLED,
                                          &barrier) == KIRA_METAL_OK &&
          (barrier.src_stage_mask & KIRA_VK_STAGE2_COMPUTE_SHADER) != 0ULL &&
          (barrier.src_access_mask & KIRA_VK_ACCESS2_SHADER_WRITE) != 0ULL &&
          (barrier.dst_stage_mask & KIRA_VK_STAGE2_FRAGMENT_SHADER) != 0ULL &&
          (barrier.dst_access_mask & KIRA_VK_ACCESS2_SAMPLED_READ) != 0ULL,
          "e2e[3/5]: Metal compute->fragment barrier translated to Vulkan sync2");

    kira_metal_fn_entry_t fn;
    memset(&fn, 0, sizeof(fn));
    snprintf(fn.name, sizeof(fn.name), "%.48s_fragMain", plist.executable);
    fn.type = KIRA_METAL_FN_FRAGMENT;
    fn.bitcode_off = 128ULL;
    fn.bitcode_size = 4096ULL;
    fn.has_hash = true;
    for (size_t i = 0U; i < 32U; i++) {
        fn.air_hash[i] = (uint8_t)(0xA0U + i);
    }

    kira_metal_vk_cache_key_t sw_key;
    kira_metal_vk_cache_key_t hw_key;
    kira_metal_vk_cache_key_t hw_key_repeat;

    CHECK(kira_metal_vk_is_software_renderer(KIRA_GPU_VENDOR_LLVMPIPE, "llvmpipe") &&
          !kira_metal_vk_is_software_renderer(0x1002U, "radv"),
          "e2e[3/5]: software renderer detection distinguishes llvmpipe from hardware Vulkan radv");

    CHECK(kira_metal_vk_derive_cache_key(&fn, &vk_layout,
                                         KIRA_GPU_VENDOR_LLVMPIPE, 0x00180001U, "llvmpipe",
                                         &sw_key) == KIRA_METAL_OK &&
          sw_key.api == KIRA_SHADER_API_METAL_VK &&
          sw_key.llvmpipe_gl_fallback &&
          sw_key.l1_fnv1a != 0ULL,
          "e2e[3/5]: llvmpipe fallback cache key derived with llvmpipe_gl_fallback=true");

    CHECK(kira_metal_vk_derive_cache_key(&fn, &vk_layout,
                                         0x1002U, 0x00180001U, "radv",
                                         &hw_key) == KIRA_METAL_OK &&
          kira_metal_vk_derive_cache_key(&fn, &vk_layout,
                                         0x1002U, 0x00180001U, "radv",
                                         &hw_key_repeat) == KIRA_METAL_OK &&
          hw_key.api == KIRA_SHADER_API_METAL_VK &&
          !hw_key.llvmpipe_gl_fallback &&
          hw_key.l1_fnv1a == hw_key_repeat.l1_fnv1a &&
          memcmp(hw_key.l2_digest, hw_key_repeat.l2_digest, sizeof(hw_key.l2_digest)) == 0 &&
          hw_key.l1_fnv1a == sw_key.l1_fnv1a &&
          memcmp(hw_key.l2_digest, sw_key.l2_digest, sizeof(hw_key.l2_digest)) != 0,
          "e2e[3/5]: hardware Vulkan cache key is deterministic, non-fallback, and distinct from llvmpipe");

    /* Stage 4: Darwin ABI BSD & Mach syscall translation + SUD dispatch gating */
    int32_t linux_nr = -1;
    uint16_t flags = 0U;
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 4U, &linux_nr, &flags) == KIRA_DARWIN_OK &&
          linux_nr == 1 && flags == KIRA_DARWIN_SC_DIRECT,
          "e2e[4/5]: Darwin BSD write(4) -> Linux x86_64 write(1)");

    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 197U, &linux_nr, &flags) == KIRA_DARWIN_OK &&
          linux_nr == 9 && (flags & KIRA_DARWIN_SC_FLAGS_SHIM) != 0U,
          "e2e[4/5]: Darwin BSD mmap(197) -> Linux x86_64 mmap(9) with FLAGS_SHIM");

    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 363U, &linux_nr, &flags) == KIRA_DARWIN_OK &&
          linux_nr == 232 && (flags & KIRA_DARWIN_SC_EMULATED) != 0U,
          "e2e[4/5]: Darwin BSD kevent(363) -> Linux x86_64 epoll_wait(232) EMULATED");

    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_MACH | 27U, &linux_nr, &flags) == KIRA_DARWIN_OK &&
          linux_nr == 186 && (flags & KIRA_DARWIN_SC_MACH) != 0U,
          "e2e[4/5]: Darwin Mach mach_thread_self(27) -> Linux x86_64 gettid(186) MACH");

    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 999U, &linux_nr, &flags) ==
              KIRA_DARWIN_ERR_UNKNOWN_SYSCALL,
          "e2e[4/5]: unknown Darwin syscall fails closed");

    volatile uint8_t sud_sel = KIRA_SUD_FILTER_ALLOW;
    kira_sud_region_t sud;
    CHECK(kira_sud_region_init(&sud, (uintptr_t)0x7F100000U, 0x8000U, &sud_sel) == KIRA_DARWIN_OK &&
          kira_sud_set_selector(&sud, KIRA_SUD_FILTER_BLOCK) == KIRA_DARWIN_OK &&
          kira_sud_should_trap(&sud, (uintptr_t)0x00401234U) &&
          !kira_sud_should_trap(&sud, (uintptr_t)0x7F101000U),
          "e2e[4/5]: SUD region traps guest Mach-O RIP and bypasses native Linux exclusion window");

    /* Stage 5: UIKit CAMetalLayer present + UITouch lifecycle bound to the sandboxed app */
    kira_cametal_surface_t app_surf = {
        .width         = 1920U,
        .height        = 1080U,
        .stride        = 1920U * 4U,
        .drm_fourcc    = KIRA_CAMETAL_FOURCC_ARGB8888,
        .dmabuf_fd     = 7,
        .present_count = 42ULL,
        .opaque        = true,
        .sdr_nits      = 300U
    };
    kira_uitouch_event_t tap = {
        .touch_id     = 1U,
        .x_q16        = (960 << 16) + 0x8000, /* 960.5 */
        .y_q16        = (540 << 16),          /* 540.0 */
        .pressure_q16 = 32768U,
        .phase        = KIRA_UITOUCH_PHASE_BEGAN,
        .timestamp_ms = 5000U
    };
    kira_wl_touch_msg_t wl_msg;
    CHECK(kira_cametal_validate_surface(&app_surf) == 0 &&
          kira_uikit_translate_touch(&tap, app_surf.width, app_surf.height, &wl_msg) == 0 &&
          wl_msg.wl_opcode == WL_TOUCH_DOWN &&
          wl_msg.id == 1 &&
          wl_msg.x_fixed24_8 == ((960 << 8) + 128) &&
          wl_msg.y_fixed24_8 == (540 << 8),
          "e2e[5/5]: CAMetalLayer surface validated and center UITouch translated to wl_touch");
}

int main(void) {
    test_uikit_bridge_selftest_and_cametal();
    test_uitouch_to_wayland();
    test_apple_e2e_pipeline();

    printf("\n=== test_w33_uikit_and_e2e: %d passed, %d failed (%d total) ===\n",
           g_pass, g_fail, g_pass + g_fail);
    return (g_fail == 0) ? 0 : 1;
}
