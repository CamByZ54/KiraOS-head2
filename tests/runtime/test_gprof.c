/*
 * KiraOS v1.9.0 Per-Game Proton/FSR/Controller Profile Matcher Test Suite
 */

#include "kira_gprof.h"

#include <stdio.h>
#include <string.h>

static int g_tests_run    = 0;
static int g_tests_failed = 0;

static void check_cond(const char *label, int cond) {
    g_tests_run++;
    if (!cond) {
        g_tests_failed++;
        fprintf(stderr, "[FAIL] %s\n", label);
    } else {
        printf("[PASS] %s\n", label);
    }
}

/* 1. Default initialization and fallback matching on empty store */
static void test_default_fallback(void) {
    kira_gprof_store_t store;
    kira_gprof_match_result_t res;
    kira_gprof_profile_t def;

    kira_gprof_init(&store);
    check_cond("Empty store has count 0", kira_gprof_count(&store) == 0U);
    check_cond("Get default succeeds",
               kira_gprof_get_default(&store, &def) == KIRA_GPROF_OK &&
               def.fps_cap == 60U &&
               def.fsr_mode == KIRA_GPROF_FSR_OFF &&
               def.mangohud_level == KIRA_GPROF_MANGOHUD_OFF &&
               def.proton_channel == KIRA_GPROF_PROTON_STABLE &&
               def.vsync == KIRA_GPROF_VSYNC_ON &&
               def.gamepad_preset == KIRA_GPROF_PAD_DEFAULT);

    check_cond("Empty store falls back to default profile",
               kira_gprof_match(&store, 1245620U, "eldenring.exe", &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_DEFAULT &&
               res.profile_index == -1 &&
               res.profile.fps_cap == 60U);

    /* Customize default profile */
    kira_gprof_profile_init_default(&def);
    snprintf(def.name, sizeof(def.name), "Handheld Battery Saver");
    def.fps_cap        = 40U;
    def.fsr_mode       = KIRA_GPROF_FSR_BALANCED;
    def.fsr_sharpness  = 3U;
    def.mangohud_level = KIRA_GPROF_MANGOHUD_FPS_ONLY;
    def.proton_channel = KIRA_GPROF_PROTON_EXPERIMENTAL;
    def.vsync          = KIRA_GPROF_VSYNC_ADAPTIVE;
    def.gamepad_preset = KIRA_GPROF_PAD_XBOX;

    check_cond("Set custom default profile",
               kira_gprof_set_default(&store, &def) == KIRA_GPROF_OK);
    check_cond("Fallback returns customized default profile",
               kira_gprof_match(&store, 0U, NULL, &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_DEFAULT &&
               res.profile.fps_cap == 40U &&
               res.profile.fsr_mode == KIRA_GPROF_FSR_BALANCED &&
               res.profile.fsr_sharpness == 3U &&
               res.profile.mangohud_level == KIRA_GPROF_MANGOHUD_FPS_ONLY &&
               res.profile.proton_channel == KIRA_GPROF_PROTON_EXPERIMENTAL &&
               res.profile.vsync == KIRA_GPROF_VSYNC_ADAPTIVE &&
               res.profile.gamepad_preset == KIRA_GPROF_PAD_XBOX);
}

/* 2. Basename extraction across Unix and Windows paths */
static void test_basename_extraction(void) {
    char buf[KIRA_GPROF_EXE_MAX];

    check_cond("Extract Unix path basename",
               kira_gprof_extract_basename(
                   "/home/kira/.local/share/Steam/steamapps/common/Elden Ring/Game/eldenring.exe",
                   buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strcmp(buf, "eldenring.exe") == 0);

    check_cond("Extract Windows path basename",
               kira_gprof_extract_basename(
                   "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe",
                   buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strcmp(buf, "Cyberpunk2077.exe") == 0);

    check_cond("Extract bare filename",
               kira_gprof_extract_basename("hollow_knight.x86_64",
                                           buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strcmp(buf, "hollow_knight.x86_64") == 0);

    check_cond("Strip trailing slashes",
               kira_gprof_extract_basename("/opt/games/celeste///",
                                           buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strcmp(buf, "celeste") == 0);

    check_cond("Reject empty and dot paths",
               kira_gprof_extract_basename("", buf, sizeof(buf)) == KIRA_GPROF_ERR_INVALID &&
               kira_gprof_extract_basename("///", buf, sizeof(buf)) == KIRA_GPROF_ERR_INVALID &&
               kira_gprof_extract_basename("/a/b/.", buf, sizeof(buf)) == KIRA_GPROF_ERR_INVALID &&
               kira_gprof_extract_basename("/a/b/..", buf, sizeof(buf)) == KIRA_GPROF_ERR_INVALID);

    check_cond("Reject small output buffer",
               kira_gprof_extract_basename("/games/eldenring.exe",
                                           buf, 6U) == KIRA_GPROF_ERR_BUFSIZE);
}

/* 3. Matching priority: Steam AppID > Exe basename (case-insensitive) > Default */
static void test_matching_priority(void) {
    kira_gprof_store_t store;
    kira_gprof_profile_t p;
    kira_gprof_match_result_t res;

    kira_gprof_init(&store);

    /* Profile A: keyed by Steam AppID only (Cyberpunk 2077 = 1091500) */
    kira_gprof_profile_init_default(&p);
    snprintf(p.name, sizeof(p.name), "Cyberpunk 2077");
    p.steam_appid    = 1091500U;
    p.fps_cap        = 45U;
    p.fsr_mode       = KIRA_GPROF_FSR_PERFORMANCE;
    p.fsr_sharpness  = 4U;
    p.mangohud_level = KIRA_GPROF_MANGOHUD_HORIZONTAL;
    p.proton_channel = KIRA_GPROF_PROTON_GE;
    p.vsync          = KIRA_GPROF_VSYNC_OFF;
    p.gamepad_preset = KIRA_GPROF_PAD_DUALSENSE;
    p.flags          = KIRA_GPROF_FLAG_GAMEMODE | KIRA_GPROF_FLAG_HDR;
    check_cond("Insert Cyberpunk AppID profile",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    /* Profile B: keyed by executable basename only (with full path normalization) */
    kira_gprof_profile_init_default(&p);
    snprintf(p.name, sizeof(p.name), "Elden Ring");
    snprintf(p.exe_basename, sizeof(p.exe_basename),
             "C:\\Games\\EldenRing\\Game\\EldenRing.exe");
    p.fps_cap        = 60U;
    p.fsr_mode       = KIRA_GPROF_FSR_QUALITY;
    p.fsr_sharpness  = 2U;
    p.mangohud_level = KIRA_GPROF_MANGOHUD_EXTENDED;
    p.proton_channel = KIRA_GPROF_PROTON_EXPERIMENTAL;
    p.vsync          = KIRA_GPROF_VSYNC_MAILBOX;
    p.gamepad_preset = KIRA_GPROF_PAD_XBOX;
    check_cond("Insert Elden Ring exe profile",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    /* Profile C: keyed by BOTH AppID and exe basename (DOOM Eternal = 782330) */
    kira_gprof_profile_init_default(&p);
    snprintf(p.name, sizeof(p.name), "DOOM Eternal");
    p.steam_appid    = 782330U;
    snprintf(p.exe_basename, sizeof(p.exe_basename), "DOOMEternalx64vk.exe");
    p.fps_cap        = 120U;
    p.fsr_mode       = KIRA_GPROF_FSR_OFF;
    p.mangohud_level = KIRA_GPROF_MANGOHUD_FPS_ONLY;
    p.proton_channel = KIRA_GPROF_PROTON_HOTFIX;
    p.vsync          = KIRA_GPROF_VSYNC_OFF;
    p.gamepad_preset = KIRA_GPROF_PAD_FPS_GYRO;
    check_cond("Insert DOOM Eternal dual-key profile",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    check_cond("Store contains 3 profiles", kira_gprof_count(&store) == 3U);

    /* AppID takes precedence over exe basename if both match different profiles */
    check_cond("Steam AppID match beats exe basename match",
               kira_gprof_match(&store, 1091500U, "/games/eldenring.exe", &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_APPID &&
               res.profile_index == 0 &&
               strcmp(res.profile.name, "Cyberpunk 2077") == 0);

    /* Case-insensitive exe basename match from full Linux path */
    check_cond("Case-insensitive exe basename match works",
               kira_gprof_match(&store, 999999U,
                                "/mnt/nvme/steam/ELDENRING.EXE", &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_EXE &&
               res.profile_index == 1 &&
               strcmp(res.profile.name, "Elden Ring") == 0 &&
               strcmp(res.profile.exe_basename, "EldenRing.exe") == 0);

    /* Dual-key profile matches by exe when AppID is 0 */
    check_cond("Dual-key profile matches by exe when AppID is 0",
               kira_gprof_match(&store, 0U, "doometernalx64vk.exe", &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_EXE &&
               res.profile.steam_appid == 782330U &&
               res.profile.fps_cap == 120U &&
               res.profile.gamepad_preset == KIRA_GPROF_PAD_FPS_GYRO);

    /* Unmatched falls back to default */
    check_cond("Unknown game falls back to default",
               kira_gprof_match(&store, 424242U, "unknown_game.exe", &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_DEFAULT &&
               res.profile_index == -1);
}

/* 4. Upsert updates, conflict detection, removal, and capacity limits */
static void test_upsert_remove_and_limits(void) {
    kira_gprof_store_t store;
    kira_gprof_profile_t p;
    kira_gprof_match_result_t res;

    kira_gprof_init(&store);

    kira_gprof_profile_init_default(&p);
    p.steam_appid = 570U;
    snprintf(p.name, sizeof(p.name), "Dota 2");
    p.fps_cap = 144U;
    p.proton_channel = KIRA_GPROF_PROTON_NATIVE;
    check_cond("Insert Dota 2", kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    /* Update existing profile in place by AppID */
    p.fps_cap = 240U;
    snprintf(p.exe_basename, sizeof(p.exe_basename), "dota2");
    check_cond("Upsert updates existing Dota 2 profile in place",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK &&
               kira_gprof_count(&store) == 1U);
    check_cond("Updated Dota 2 fields reflected",
               kira_gprof_match(&store, 570U, NULL, &res) == KIRA_GPROF_OK &&
               res.profile.fps_cap == 240U &&
               strcmp(res.profile.exe_basename, "dota2") == 0);

    /* Insert second profile keyed by exe */
    kira_gprof_profile_init_default(&p);
    snprintf(p.exe_basename, sizeof(p.exe_basename), "hades.exe");
    p.fps_cap = 90U;
    check_cond("Insert Hades by exe", kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    /* Conflict: AppID 570 + exe hades.exe collides with two distinct entries */
    kira_gprof_profile_init_default(&p);
    p.steam_appid = 570U;
    snprintf(p.exe_basename, sizeof(p.exe_basename), "HADES.EXE");
    check_cond("Detect key conflict across two existing profiles",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_ERR_CONFLICT);

    /* Remove by exe and AppID */
    check_cond("Remove Hades by path",
               kira_gprof_remove_by_exe(&store, "/games/HADES.EXE") == KIRA_GPROF_OK &&
               kira_gprof_count(&store) == 1U);
    check_cond("Removing missing exe returns NOT_FOUND",
               kira_gprof_remove_by_exe(&store, "hades.exe") == KIRA_GPROF_ERR_NOT_FOUND);
    check_cond("Remove Dota 2 by AppID",
               kira_gprof_remove_by_appid(&store, 570U) == KIRA_GPROF_OK &&
               kira_gprof_count(&store) == 0U);
    check_cond("Removing missing AppID returns NOT_FOUND",
               kira_gprof_remove_by_appid(&store, 570U) == KIRA_GPROF_ERR_NOT_FOUND);

    /* Fill to capacity and verify ERR_FULL */
    for (uint32_t i = 0U; i < KIRA_GPROF_MAX_PROFILES; i++) {
        kira_gprof_profile_init_default(&p);
        p.steam_appid = 10000U + i;
        if (kira_gprof_upsert(&store, &p) != KIRA_GPROF_OK) {
            check_cond("Fill store to max capacity", 0);
            return;
        }
    }
    check_cond("Store reached max capacity",
               kira_gprof_count(&store) == KIRA_GPROF_MAX_PROFILES);

    kira_gprof_profile_init_default(&p);
    p.steam_appid = 999999U;
    check_cond("Reject insert beyond max capacity",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_ERR_FULL);

    /* Verify kira_gprof_get_at bounds */
    check_cond("get_at valid index succeeds",
               kira_gprof_get_at(&store, 0U, &p) == KIRA_GPROF_OK &&
               p.steam_appid == 10000U);
    check_cond("get_at out-of-range returns NOT_FOUND",
               kira_gprof_get_at(&store, KIRA_GPROF_MAX_PROFILES, &p) == KIRA_GPROF_ERR_NOT_FOUND);
}

/* 5. Environment variable export and formatting */
static void test_env_export_and_formatting(void) {
    kira_gprof_profile_t p;
    kira_gprof_env_list_t env;
    char buf[1024];

    /* Case A: FSR OFF, MangoHud OFF, uncapped FPS */
    kira_gprof_profile_init_default(&p);
    p.fps_cap        = 0U;
    p.fsr_mode       = KIRA_GPROF_FSR_OFF;
    p.mangohud_level = KIRA_GPROF_MANGOHUD_OFF;
    p.proton_channel = KIRA_GPROF_PROTON_STABLE;
    p.vsync          = KIRA_GPROF_VSYNC_OFF;
    p.gamepad_preset = KIRA_GPROF_PAD_FIGHTING;

    check_cond("Export env for FSR OFF / MangoHud OFF",
               kira_gprof_export_env(&p, &env) == KIRA_GPROF_OK);
    check_cond("DXVK_FRAME_RATE=0 when uncapped",
               strcmp(kira_gprof_env_get(&env, "DXVK_FRAME_RATE"), "0") == 0);
    check_cond("WINE_FULLSCREEN_FSR=0 when FSR OFF",
               strcmp(kira_gprof_env_get(&env, "WINE_FULLSCREEN_FSR"), "0") == 0);
    check_cond("WINE_FULLSCREEN_FSR_MODE omitted when FSR OFF",
               kira_gprof_env_get(&env, "WINE_FULLSCREEN_FSR_MODE") == NULL);
    check_cond("MANGOHUD=0 when MangoHud OFF",
               strcmp(kira_gprof_env_get(&env, "MANGOHUD"), "0") == 0);
    check_cond("MANGOHUD_CONFIG omitted when MangoHud OFF",
               kira_gprof_env_get(&env, "MANGOHUD_CONFIG") == NULL);
    check_cond("MESA_VK_WSI_PRESENT_MODE=immediate for VSYNC_OFF",
               strcmp(kira_gprof_env_get(&env, "MESA_VK_WSI_PRESENT_MODE"), "immediate") == 0);
    check_cond("KIRA_GAMEPAD_PRESET=fighting",
               strcmp(kira_gprof_env_get(&env, "KIRA_GAMEPAD_PRESET"), "fighting") == 0);

    /* Case B: FSR PERFORMANCE, MangoHud FULL, 60 FPS cap, flags enabled */
    kira_gprof_profile_init_default(&p);
    p.fps_cap        = 60U;
    p.fsr_mode       = KIRA_GPROF_FSR_PERFORMANCE;
    p.fsr_sharpness  = 5U;
    p.mangohud_level = KIRA_GPROF_MANGOHUD_FULL;
    p.proton_channel = KIRA_GPROF_PROTON_GE;
    p.vsync          = KIRA_GPROF_VSYNC_MAILBOX;
    p.gamepad_preset = KIRA_GPROF_PAD_DUALSENSE;
    p.flags          = KIRA_GPROF_FLAG_GAMEMODE |
                       KIRA_GPROF_FLAG_HDR |
                       KIRA_GPROF_FLAG_DISABLE_ESYNC |
                       KIRA_GPROF_FLAG_DISABLE_FSYNC;

    check_cond("Export env for FSR PERFORMANCE / MangoHud FULL / flags",
               kira_gprof_export_env(&p, &env) == KIRA_GPROF_OK);
    check_cond("DXVK_FRAME_RATE=60",
               strcmp(kira_gprof_env_get(&env, "DXVK_FRAME_RATE"), "60") == 0);
    check_cond("WINE_FULLSCREEN_FSR=1",
               strcmp(kira_gprof_env_get(&env, "WINE_FULLSCREEN_FSR"), "1") == 0);
    check_cond("WINE_FULLSCREEN_FSR_MODE=performance",
               strcmp(kira_gprof_env_get(&env, "WINE_FULLSCREEN_FSR_MODE"), "performance") == 0);
    check_cond("WINE_FULLSCREEN_FSR_STRENGTH=5",
               strcmp(kira_gprof_env_get(&env, "WINE_FULLSCREEN_FSR_STRENGTH"), "5") == 0);
    check_cond("MANGOHUD=1",
               strcmp(kira_gprof_env_get(&env, "MANGOHUD"), "1") == 0);
    check_cond("MANGOHUD_CONFIG=full",
               strcmp(kira_gprof_env_get(&env, "MANGOHUD_CONFIG"), "full") == 0);
    check_cond("KIRA_PROTON_CHANNEL=ge",
               strcmp(kira_gprof_env_get(&env, "KIRA_PROTON_CHANNEL"), "ge") == 0);
    check_cond("KIRA_VSYNC_MODE=mailbox and WSI=mailbox",
               strcmp(kira_gprof_env_get(&env, "KIRA_VSYNC_MODE"), "mailbox") == 0 &&
               strcmp(kira_gprof_env_get(&env, "MESA_VK_WSI_PRESENT_MODE"), "mailbox") == 0);
    check_cond("Optional flag env vars exported",
               strcmp(kira_gprof_env_get(&env, "KIRA_GAMEMODE"), "1") == 0 &&
               strcmp(kira_gprof_env_get(&env, "DXVK_HDR"), "1") == 0 &&
               strcmp(kira_gprof_env_get(&env, "PROTON_NO_ESYNC"), "1") == 0 &&
               strcmp(kira_gprof_env_get(&env, "PROTON_NO_FSYNC"), "1") == 0);

    /* Verify line and inline formatters */
    check_cond("Format env lines succeeds",
               kira_gprof_format_env_lines(&env, buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strstr(buf, "DXVK_FRAME_RATE=60\n") != NULL &&
               strstr(buf, "WINE_FULLSCREEN_FSR=1\n") != NULL &&
               strstr(buf, "MANGOHUD=1\n") != NULL);

    check_cond("Format env inline succeeds",
               kira_gprof_format_env_inline(&env, buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strstr(buf, "DXVK_FRAME_RATE=60 WINE_FULLSCREEN_FSR=1") != NULL &&
               strstr(buf, "MANGOHUD=1") != NULL);

    check_cond("Format env rejects undersized buffer",
               kira_gprof_format_env_lines(&env, buf, 16U) == KIRA_GPROF_ERR_BUFSIZE);

    /* Verify summary formatter */
    kira_gprof_match_result_t res;
    res.profile = p;
    snprintf(res.profile.name, sizeof(res.profile.name), "Starfield");
    res.profile.steam_appid = 1716740U;
    snprintf(res.profile.exe_basename, sizeof(res.profile.exe_basename), "Starfield.exe");
    res.source = KIRA_GPROF_MATCH_APPID;
    res.profile_index = 0;

    check_cond("Format summary succeeds",
               kira_gprof_format_summary(&res, buf, sizeof(buf)) == KIRA_GPROF_OK &&
               strstr(buf, "[appid] Starfield") != NULL &&
               strstr(buf, "fsr=performance") != NULL &&
               strstr(buf, "proton=ge") != NULL);
}

/* 6. Validation and error handling */
static void test_validation_and_errors(void) {
    kira_gprof_store_t store;
    kira_gprof_profile_t p;
    kira_gprof_env_list_t env;

    kira_gprof_init(&store);
    kira_gprof_profile_init_default(&p);

    check_cond("Reject NULL args",
               kira_gprof_upsert(NULL, &p) == KIRA_GPROF_ERR_ARGS &&
               kira_gprof_upsert(&store, NULL) == KIRA_GPROF_ERR_ARGS &&
               kira_gprof_match(&store, 0U, NULL, NULL) == KIRA_GPROF_ERR_ARGS &&
               kira_gprof_export_env(NULL, &env) == KIRA_GPROF_ERR_ARGS);

    /* Missing both AppID and exe_basename */
    check_cond("Reject profile with neither AppID nor exe basename",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_ERR_INVALID);

    /* Out-of-range FSR sharpness */
    p.steam_appid = 1234U;
    p.fsr_sharpness = 9U;
    check_cond("Reject out-of-range FSR sharpness",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_ERR_INVALID);

    /* Out-of-range enum */
    p.fsr_sharpness = 2U;
    p.fsr_mode = (kira_gprof_fsr_mode_t)99;
    check_cond("Reject invalid FSR mode enum",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_ERR_INVALID &&
               kira_gprof_export_env(&p, &env) == KIRA_GPROF_ERR_INVALID);

    /* String helpers */
    check_cond("Enum and error string helpers work",
               strcmp(kira_gprof_fsr_mode_str(KIRA_GPROF_FSR_QUALITY), "quality") == 0 &&
               strcmp(kira_gprof_fsr_mode_str(KIRA_GPROF_FSR_BALANCED), "balanced") == 0 &&
               strcmp(kira_gprof_mangohud_str(KIRA_GPROF_MANGOHUD_EXTENDED), "extended") == 0 &&
               strcmp(kira_gprof_proton_channel_str(KIRA_GPROF_PROTON_HOTFIX), "hotfix") == 0 &&
               strcmp(kira_gprof_vsync_str(KIRA_GPROF_VSYNC_ADAPTIVE), "adaptive") == 0 &&
               strcmp(kira_gprof_gamepad_preset_str(KIRA_GPROF_PAD_NINTENDO), "nintendo") == 0 &&
               strcmp(kira_gprof_match_source_str(KIRA_GPROF_MATCH_EXE), "exe") == 0 &&
               strcmp(kira_gprof_strerror(KIRA_GPROF_OK), "ok") == 0 &&
               strcmp(kira_gprof_strerror(KIRA_GPROF_ERR_CONFLICT), "profile key conflict") == 0);
}

/* 7. Adversarial bounds, corrupted counts, and NUL-termination hardening */
static void test_adversarial_bounds_and_truncation(void) {
    kira_gprof_store_t store;
    kira_gprof_profile_t p;
    kira_gprof_match_result_t res;
    kira_gprof_env_list_t env;
    char buf[64];

    kira_gprof_init(&store);
    kira_gprof_profile_init_default(&p);
    p.steam_appid = 4242U;
    check_cond("Insert valid profile before corruption test",
               kira_gprof_upsert(&store, &p) == KIRA_GPROF_OK);

    /* Corrupted store.count beyond KIRA_GPROF_MAX_PROFILES must clamp safely */
    store.count = KIRA_GPROF_MAX_PROFILES + 50U;
    check_cond("Clamped store count never exceeds KIRA_GPROF_MAX_PROFILES",
               kira_gprof_count(&store) == KIRA_GPROF_MAX_PROFILES);
    check_cond("get_at rejects index >= KIRA_GPROF_MAX_PROFILES when count corrupted",
               kira_gprof_get_at(&store, KIRA_GPROF_MAX_PROFILES, &p) == KIRA_GPROF_ERR_NOT_FOUND);
    check_cond("match remains safe when store.count is corrupted",
               kira_gprof_match(&store, 4242U, NULL, &res) == KIRA_GPROF_OK &&
               res.source == KIRA_GPROF_MATCH_APPID);

    /* Corrupted env.count rejected by formatters and clamped in env_get */
    memset(&env, 0, sizeof(env));
    env.count = KIRA_GPROF_MAX_ENV_VARS + 10U;
    check_cond("format_env_lines rejects corrupted env.count",
               kira_gprof_format_env_lines(&env, buf, sizeof(buf)) == KIRA_GPROF_ERR_INVALID &&
               buf[0] == '\0');
    check_cond("env_get handles corrupted env.count without OOB",
               kira_gprof_env_get(&env, "NONEXISTENT") == NULL);

    /* Partial env formatting on undersized buffer stays NUL-terminated */
    kira_gprof_profile_init_default(&p);
    check_cond("export default env succeeds",
               kira_gprof_export_env(&p, &env) == KIRA_GPROF_OK);
    memset(buf, 'X', sizeof(buf));
    check_cond("undersized env buffer returns ERR_BUFSIZE and NUL-terminates",
               kira_gprof_format_env_lines(&env, buf, 24U) == KIRA_GPROF_ERR_BUFSIZE &&
               strlen(buf) < 24U);

    /* Non-NUL-terminated profile strings handled safely in format_summary */
    memset(&res, 0, sizeof(res));
    memset(res.profile.name, 'A', sizeof(res.profile.name));
    memset(res.profile.exe_basename, 'B', sizeof(res.profile.exe_basename));
    res.source = KIRA_GPROF_MATCH_EXE;
    char sum_buf[512];
    check_cond("format_summary handles non-NUL-terminated name/exe safely",
               kira_gprof_format_summary(&res, sum_buf, sizeof(sum_buf)) == KIRA_GPROF_OK &&
               strstr(sum_buf, "[exe] ") != NULL);
}

int main(void) {
    printf("=== KiraOS v1.9.0 Per-Game Profile Matcher Test Suite ===\n");

    test_default_fallback();
    test_basename_extraction();
    test_matching_priority();
    test_upsert_remove_and_limits();
    test_env_export_and_formatting();
    test_validation_and_errors();
    test_adversarial_bounds_and_truncation();

    printf("\nSummary: %d/%d tests passed", g_tests_run - g_tests_failed, g_tests_run);
    if (g_tests_failed > 0) {
        printf(" (%d FAILED)\n", g_tests_failed);
        return 1;
    }
    printf(" (100%% PASS)\n");
    return 0;
}
