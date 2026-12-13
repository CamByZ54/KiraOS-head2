#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "kira_w45_iosurface.h"
#include "kira_w45_coreaudio_hal.h"
#include "kira_w45_continuity.h"
#include "kira_w45_android_input.h"
#include "kira_w45_t2_bridge.h"
#include "kira_w45_render_polish.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s\n", (msg));                             \
        }                                                                      \
    } while (0)

int main(void) {
    /* 1. N185 IOSurface */
    CHECK(kira_w45_iosurf_selftest() == 0, "N185 kira_w45_iosurf_selftest");
    {
        kira_w45_iosurf_registry_t reg;
        uint32_t handle = 0u;
        uint64_t gen = 0u;
        CHECK(kira_w45_iosurf_init(&reg) == 0, "N185 init");
        CHECK(kira_w45_iosurf_create(&reg, 1001u, 0u, 1080u, 4u, &handle) != 0, "N185 reject width=0");
        CHECK(kira_w45_iosurf_create(&reg, 1001u, 100000u, 1080u, 4u, &handle) != 0, "N185 reject width=100000");
        CHECK(kira_w45_iosurf_create(&reg, 1001u, 1920u, 1080u, 0u, &handle) != 0, "N185 reject bpp=0");
        CHECK(kira_w45_iosurf_create(&reg, 1001u, 1920u, 1080u, 4u, &handle) == 0, "N185 valid create");
        CHECK(kira_w45_iosurf_lock(&reg, handle, 9999u, &gen) != 0, "N185 reject wrong caller_pid");
        CHECK(kira_w45_iosurf_lock(&reg, handle, 1001u, &gen) == 0, "N185 valid owner lock");
        CHECK(kira_w45_iosurf_unlock(&reg, handle, 1001u, 0u, 0u, 100u, 100u) == 0, "N185 valid owner unlock");
        CHECK(kira_w45_iosurf_destroy(&reg, handle, 1001u) == 0, "N185 valid destroy");
    }

    /* 2. N184 CoreAudio HAL */
    CHECK(kira_w45_cahal_selftest() == 0, "N184 kira_w45_cahal_selftest");
    {
        kira_w45_cahal_engine_t eng;
        CHECK(kira_w45_cahal_init(&eng, 12345u, 2u) != 0, "N184 reject invalid sample rate");
        CHECK(kira_w45_cahal_init(&eng, 48000u, 0u) != 0, "N184 reject channels=0");
        CHECK(kira_w45_cahal_init(&eng, 48000u, 2u) == 0, "N184 valid 48kHz stereo init");
    }

    /* 3. N192 Aluminium Continuity */
    CHECK(kira_w45_cont_selftest() == 0, "N192 kira_w45_cont_selftest");
    {
        kira_w45_cont_engine_t eng;
        const uint8_t payload[] = "kiraos-continuity-clip";
        uint8_t out[64];
        size_t out_len = 0u;
        CHECK(kira_w45_cont_init(&eng) == 0, "N192 init");
        CHECK(kira_w45_cont_clip_push(&eng, 42u, payload, sizeof(payload), 1000u, 5000u) != 0,
              "N192 reject unauthenticated peer clip_push");
        CHECK(kira_w45_cont_pair_peer(&eng, 77u, 0xCAFEBABE12345678ULL) == 0, "N192 pair peer 77");
        CHECK(kira_w45_cont_revoke_peer(&eng, 77u) == 0, "N192 revoke peer 77");
        CHECK(kira_w45_cont_clip_push(&eng, 77u, payload, sizeof(payload), 1000u, 5000u) != 0,
              "N192 reject revoked peer clip_push");
        CHECK(kira_w45_cont_pair_peer(&eng, 88u, 0x1122334455667788ULL) == 0, "N192 pair peer 88");
        CHECK(kira_w45_cont_clip_push(&eng, 88u, payload, sizeof(payload), 1000u, 200u) == 0,
              "N192 valid clip_push");
        CHECK(kira_w45_cont_clip_read(&eng, 88u, out, sizeof(out), &out_len, 2000u) != 0,
              "N192 reject expired clipboard TTL");
    }

    /* 4. N190 Android Desktop Input */
    CHECK(kira_w45_inmux_selftest() == 0, "N190 kira_w45_inmux_selftest");
    {
        kira_w45_inmux_t mux;
        CHECK(kira_w45_inmux_init(&mux) == 0, "N190 init");
        CHECK(kira_w45_inmux_register_window(&mux, 10u, 0, 0, 800u, 600u, 256u, 1u, 1u) == 0, "N190 reg win 10");
        CHECK(kira_w45_inmux_register_window(&mux, 20u, 100, 100, 800u, 600u, 512u, 2u, 3u) == 0, "N190 reg win 20");
        CHECK(kira_w45_inmux_request_focus(&mux, 10u, 5000u, true) == 0, "N190 initial focus win 10");
        CHECK(kira_w45_inmux_request_focus(&mux, 20u, 4000u, false) != 0,
              "N190 deny stale-timestamp focus steal");
    }

    /* 5. Bridge & Render Polish */
    CHECK(kira_w45_t2_run_selftest() == 0, "Bridge kira_w45_t2_run_selftest");
    {
        char jbuf[384];
        char badge[128];
        CHECK(kira_w45_t2_status_json(jbuf, sizeof(jbuf)) == 0, "Bridge status JSON rc=0");
        CHECK(strstr(jbuf, "\"wave\":45") != NULL && strstr(jbuf, "\"team\":2") != NULL &&
              strstr(jbuf, "\"all_ok\":true") != NULL, "Bridge JSON schema valid");
        CHECK(kira_w45_t2_hud_badge(badge, sizeof(badge)) == 0 && strstr(badge, "W45:") != NULL,
              "Bridge HUD badge valid");
    }
    CHECK(kira_w45_render_polish_selftest() == 0, "Render polish selftest");
    CHECK(kira_w45_sdf_kern_delta('A', 'V') < 0, "SDF kerning AV < 0");

    printf("Wave 45 Team 2 QA Summary: PASS=%d FAIL=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
