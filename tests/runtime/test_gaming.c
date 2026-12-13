#define _POSIX_C_SOURCE 200809L

#include "kira_gaming.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define ASSERT_TRUE(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                   \
    do {                                                                      \
        int _va = (int)(a);                                                   \
        int _vb = (int)(b);                                                   \
        if (_va != _vb) {                                                     \
            fprintf(stderr, "FAIL [%s:%d]: %s (%d) != %s (%d)\n",             \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                    \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define ASSERT_STR_EQ(a, b)                                                   \
    do {                                                                      \
        const char *_sa = (a);                                                \
        const char *_sb = (b);                                                \
        if (!_sa || !_sb || strcmp(_sa, _sb) != 0) {                          \
            fprintf(stderr, "FAIL [%s:%d]: '%s' != '%s'\n",                   \
                    __FILE__, __LINE__, _sa ? _sa : "(null)",                 \
                    _sb ? _sb : "(null)");                                    \
            return 1;                                                         \
        }                                                                     \
    } while (0)

#define RUN_TEST(fn)                                                          \
    do {                                                                      \
        g_tests_run++;                                                        \
        if (fn() == 0) {                                                      \
            g_tests_passed++;                                                 \
            printf("  [PASS] %s\n", #fn);                                     \
        } else {                                                              \
            printf("  [FAIL] %s\n", #fn);                                     \
        }                                                                     \
    } while (0)

static void remove_tree(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        (void)unlink(path);
        return;
    }
    DIR *dir = opendir(path);
    if (!dir) {
        return;
    }
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[512];
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n > 0 && (size_t)n < sizeof(child)) {
            remove_tree(child);
        }
    }
    closedir(dir);
    (void)rmdir(path);
}

static int write_text_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    fputs(content, fp);
    fclose(fp);
    return 0;
}

static int make_executable_stub(const char *dir, const char *name) {
    char path[256];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        return -1;
    }
    if (write_text_file(path, "#!/bin/sh\nexit 0\n") != 0) {
        return -1;
    }
    return chmod(path, 0755);
}

static int create_mock_pci_dev(const char *pci_root, const char *bdf,
                               const char *class_hex, const char *vendor_hex,
                               const char *device_hex) {
    char dev_dir[256];
    char fpath[320];
    int n = snprintf(dev_dir, sizeof(dev_dir), "%s/%s", pci_root, bdf);
    if (n < 0 || (size_t)n >= sizeof(dev_dir)) {
        return -1;
    }
    if (mkdir(dev_dir, 0755) != 0) {
        return -1;
    }

    snprintf(fpath, sizeof(fpath), "%s/class", dev_dir);
    if (write_text_file(fpath, class_hex) != 0) {
        return -1;
    }
    snprintf(fpath, sizeof(fpath), "%s/vendor", dev_dir);
    if (write_text_file(fpath, vendor_hex) != 0) {
        return -1;
    }
    snprintf(fpath, sizeof(fpath), "%s/device", dev_dir);
    if (write_text_file(fpath, device_hex) != 0) {
        return -1;
    }
    return 0;
}

static bool plan_has_env(const kira_launch_plan_t *plan, const char *entry) {
    for (size_t i = 0; i < plan->env_count; ++i) {
        if (strcmp(plan->env[i], entry) == 0) {
            return true;
        }
    }
    return false;
}

static bool plan_has_env_prefix(const kira_launch_plan_t *plan, const char *prefix) {
    size_t plen = strlen(prefix);
    for (size_t i = 0; i < plan->env_count; ++i) {
        if (strncmp(plan->env[i], prefix, plen) == 0) {
            return true;
        }
    }
    return false;
}

static int test_vendor_mapping(void) {
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x10de), KIRA_GPU_VENDOR_NVIDIA);
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x1002), KIRA_GPU_VENDOR_AMD);
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x8086), KIRA_GPU_VENDOR_INTEL);
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x1af4), KIRA_GPU_VENDOR_VIRTIO);
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x1234), KIRA_GPU_VENDOR_QEMU);
    ASSERT_EQ_INT(kira_gpu_vendor_from_id(0x9999), KIRA_GPU_VENDOR_UNKNOWN);

    ASSERT_STR_EQ(kira_gpu_vendor_name(KIRA_GPU_VENDOR_NVIDIA), "NVIDIA");
    ASSERT_STR_EQ(kira_gpu_vendor_name(KIRA_GPU_VENDOR_AMD), "AMD");
    ASSERT_STR_EQ(kira_gpu_vendor_name(KIRA_GPU_VENDOR_INTEL), "Intel");
    ASSERT_STR_EQ(kira_gpu_vendor_name(KIRA_GPU_VENDOR_VIRTIO), "VirtIO");
    ASSERT_STR_EQ(kira_gpu_vendor_name(KIRA_GPU_VENDOR_QEMU), "QEMU");
    return 0;
}

static int test_mock_pci_and_vulkan_and_proton_plan(void) {
    (void)mkdir("build", 0755);
    char tmp_root[] = "build/test_gaming_nv_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmp_root) != NULL);

    char pci_dir[256];
    char icd_dir[256];
    char bin_dir[256];
    snprintf(pci_dir, sizeof(pci_dir), "%s/pci", tmp_root);
    snprintf(icd_dir, sizeof(icd_dir), "%s/icd", tmp_root);
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin", tmp_root);

    ASSERT_EQ_INT(mkdir(pci_dir, 0755), 0);
    ASSERT_EQ_INT(mkdir(icd_dir, 0755), 0);
    ASSERT_EQ_INT(mkdir(bin_dir, 0755), 0);

    /* Non-GPU host bridge (must be ignored) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:00:00.0", "0x060000\n", "0x8086\n", "0x0d57\n"), 0);
    /* Intel iGPU (VGA 0x0300) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:00:02.0", "0x030000\n", "0x8086\n", "0x9a49\n"), 0);
    /* NVIDIA dGPU (3D controller 0x0302) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:01:00.0", "0x030200\n", "0x10de\n", "0x2684\n"), 0);
    /* AMD VGA controller (0x0300) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:02:00.0", "0x030000\n", "0x1002\n", "0x744c\n"), 0);
    /* VirtIO GPU (0x0300) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:03:00.0", "0x030000\n", "0x1af4\n", "0x1050\n"), 0);
    /* QEMU VGA (0x0300) */
    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:04:00.0", "0x030000\n", "0x1234\n", "0x1111\n"), 0);

    /* Mock Vulkan ICDs */
    char icd_path[320];
    snprintf(icd_path, sizeof(icd_path), "%s/nvidia_icd.json", icd_dir);
    ASSERT_EQ_INT(write_text_file(icd_path,
        "{\n  \"ICD\": {\n    \"api_version\": \"1.3.280\",\n"
        "    \"library_path\": \"libGLX_nvidia.so.0\"\n  }\n}\n"), 0);

    snprintf(icd_path, sizeof(icd_path), "%s/radeon_icd.x86_64.json", icd_dir);
    ASSERT_EQ_INT(write_text_file(icd_path,
        "{\n  \"ICD\": {\n    \"api_version\": \"1.3.274\",\n"
        "    \"library_path\": \"/usr/lib/libvulkan_radeon.so\"\n  }\n}\n"), 0);

    snprintf(icd_path, sizeof(icd_path), "%s/lvp_icd.x86_64.json", icd_dir);
    ASSERT_EQ_INT(write_text_file(icd_path,
        "{\n  \"ICD\": {\n    \"api_version\": \"1.3.255\",\n"
        "    \"library_path\": \"/usr/lib/libvulkan_lvp.so\"\n  }\n}\n"), 0);

    /* Mock executables */
    ASSERT_EQ_INT(make_executable_stub(bin_dir, "proton"), 0);
    ASSERT_EQ_INT(make_executable_stub(bin_dir, "wine"), 0);
    ASSERT_EQ_INT(make_executable_stub(bin_dir, "gamemoderun"), 0);

    kira_gaming_probe_cfg_t cfg = {
        .pci_sysfs_dir = pci_dir,
        .vulkan_icd_dir = icd_dir,
        .bin_search_path = bin_dir
    };
    kira_gaming_env_t env;
    ASSERT_EQ_INT(kira_gaming_detect(&cfg, &env), KIRA_GAMING_OK);

    ASSERT_EQ_INT((int)env.gpu_count, 5);
    ASSERT_TRUE(env.primary_gpu_index >= 0);
    ASSERT_EQ_INT(env.gpus[env.primary_gpu_index].vendor, KIRA_GPU_VENDOR_NVIDIA);
    ASSERT_TRUE(env.gpus[env.primary_gpu_index].is_3d_controller);
    ASSERT_EQ_INT(env.gpus[env.primary_gpu_index].device_id, 0x2684);

    ASSERT_EQ_INT((int)env.icd_count, 3);
    ASSERT_TRUE(env.has_vulkan);
    ASSERT_TRUE(env.has_hw_vulkan);
    ASSERT_TRUE(env.tools.has_proton);
    ASSERT_TRUE(env.tools.has_wine);
    ASSERT_TRUE(env.tools.has_gamemode);

    /* Generate Proton + GameMode launch plan for a Windows .exe */
    kira_game_launch_req_t req = {
        .exe_path = "/games/KiraLegends/Game.exe",
        .game_args = { "-fullscreen", "-dx12" },
        .game_arg_count = 2,
        .compat_data_dir = "/var/lib/kira/compatdata/1001",
        .prefer_proton = true,
        .use_gamemode = true,
        .enable_dxvk = true,
        .enable_esync = true,
        .enable_fsync = true
    };
    kira_launch_plan_t plan;
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &req, &plan), KIRA_GAMING_OK);

    ASSERT_EQ_INT(plan.runner, KIRA_RUNNER_PROTON);
    ASSERT_TRUE(plan.uses_gamemode);
    ASSERT_TRUE(plan.uses_vulkan);
    ASSERT_TRUE(!plan.uses_wined3d_fallback);
    ASSERT_EQ_INT((int)plan.argc, 6);
    ASSERT_TRUE(strstr(plan.argv[0], "gamemoderun") != NULL);
    ASSERT_TRUE(strstr(plan.argv[1], "proton") != NULL);
    ASSERT_STR_EQ(plan.argv[2], "run");
    ASSERT_STR_EQ(plan.argv[3], "/games/KiraLegends/Game.exe");
    ASSERT_STR_EQ(plan.argv[4], "-fullscreen");
    ASSERT_STR_EQ(plan.argv[5], "-dx12");

    ASSERT_TRUE(plan_has_env(&plan, "STEAM_COMPAT_DATA_PATH=/var/lib/kira/compatdata/1001"));
    ASSERT_TRUE(plan_has_env(&plan, "__NV_PRIME_RENDER_OFFLOAD=1"));
    ASSERT_TRUE(plan_has_env(&plan, "__GLX_VENDOR_LIBRARY_NAME=nvidia"));
    ASSERT_TRUE(plan_has_env(&plan, "PROTON_ENABLE_NVAPI=1"));
    ASSERT_TRUE(plan_has_env(&plan, "WINEESYNC=1"));
    ASSERT_TRUE(plan_has_env(&plan, "WINEFSYNC=1"));
    ASSERT_TRUE(plan_has_env_prefix(&plan, "VK_ICD_FILENAMES="));
    ASSERT_TRUE(strstr(env.icds[plan.icd_index].filename, "nvidia") != NULL);

    /* Formatting smoke check */
    char report_buf[2048];
    char plan_buf[2048];
    ASSERT_EQ_INT(kira_gaming_format_report(&env, report_buf, sizeof(report_buf)), KIRA_GAMING_OK);
    ASSERT_EQ_INT(kira_gaming_format_plan(&plan, plan_buf, sizeof(plan_buf)), KIRA_GAMING_OK);
    ASSERT_TRUE(strstr(report_buf, "NVIDIA") != NULL);
    ASSERT_TRUE(strstr(plan_buf, "Runner: Proton") != NULL);

    remove_tree(tmp_root);
    return 0;
}

static int test_amd_wine_and_sw_vulkan_fallback(void) {
    (void)mkdir("build", 0755);
    char tmp_root[] = "build/test_gaming_wine_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmp_root) != NULL);

    char pci_dir[256];
    char icd_dir[256];
    char bin_dir[256];
    snprintf(pci_dir, sizeof(pci_dir), "%s/pci", tmp_root);
    snprintf(icd_dir, sizeof(icd_dir), "%s/icd", tmp_root);
    snprintf(bin_dir, sizeof(bin_dir), "%s/bin", tmp_root);

    ASSERT_EQ_INT(mkdir(pci_dir, 0755), 0);
    ASSERT_EQ_INT(mkdir(icd_dir, 0755), 0);
    ASSERT_EQ_INT(mkdir(bin_dir, 0755), 0);

    ASSERT_EQ_INT(create_mock_pci_dev(pci_dir, "0000:03:00.0", "0x030000\n", "0x1002\n", "0x73bf\n"), 0);

    /* Software-only Vulkan ICD (Lavapipe) */
    char icd_path[320];
    snprintf(icd_path, sizeof(icd_path), "%s/lvp_icd.x86_64.json", icd_dir);
    ASSERT_EQ_INT(write_text_file(icd_path,
        "{\n  \"ICD\": {\n    \"api_version\": \"1.3.230\",\n"
        "    \"library_path\": \"/usr/lib/libvulkan_lvp.so\"\n  }\n}\n"), 0);

    /* Only wine available, no proton, no gamemoderun */
    ASSERT_EQ_INT(make_executable_stub(bin_dir, "wine"), 0);

    kira_gaming_probe_cfg_t cfg = {
        .pci_sysfs_dir = pci_dir,
        .vulkan_icd_dir = icd_dir,
        .bin_search_path = bin_dir
    };
    kira_gaming_env_t env;
    ASSERT_EQ_INT(kira_gaming_detect(&cfg, &env), KIRA_GAMING_OK);

    ASSERT_EQ_INT((int)env.gpu_count, 1);
    ASSERT_EQ_INT(env.gpus[0].vendor, KIRA_GPU_VENDOR_AMD);
    ASSERT_TRUE(env.has_vulkan);
    ASSERT_TRUE(!env.has_hw_vulkan);
    ASSERT_TRUE(!env.tools.has_proton);
    ASSERT_TRUE(env.tools.has_wine);
    ASSERT_TRUE(!env.tools.has_gamemode);

    kira_game_launch_req_t req = {
        .exe_path = "/games/ClassicRPG.EXE",
        .game_arg_count = 0,
        .compat_data_dir = "/home/kira/.wine",
        .prefer_proton = true,
        .use_gamemode = true,
        .enable_dxvk = true,
        .enable_esync = true,
        .enable_fsync = false
    };
    kira_launch_plan_t plan;
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &req, &plan), KIRA_GAMING_OK);

    ASSERT_EQ_INT(plan.runner, KIRA_RUNNER_WINE);
    ASSERT_TRUE(!plan.uses_gamemode);
    ASSERT_TRUE(!plan.uses_vulkan);
    ASSERT_TRUE(plan.uses_wined3d_fallback);
    ASSERT_EQ_INT((int)plan.argc, 2);
    ASSERT_TRUE(strstr(plan.argv[0], "wine") != NULL);
    ASSERT_STR_EQ(plan.argv[1], "/games/ClassicRPG.EXE");
    ASSERT_TRUE(plan_has_env(&plan, "WINEPREFIX=/home/kira/.wine"));
    ASSERT_TRUE(plan_has_env(&plan, "WINEESYNC=1"));

    remove_tree(tmp_root);
    return 0;
}

static int test_error_handling(void) {
    kira_gaming_env_t empty_env;
    memset(&empty_env, 0, sizeof(empty_env));
    empty_env.primary_gpu_index = -1;

    kira_game_launch_req_t bad_ext = {
        .exe_path = "/games/native_linux.bin",
        .prefer_proton = true
    };
    kira_launch_plan_t plan;
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&empty_env, &bad_ext, &plan),
                  KIRA_GAMING_ERR_NOT_EXE);

    kira_game_launch_req_t valid_exe = {
        .exe_path = "/games/app.exe",
        .prefer_proton = true
    };
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&empty_env, &valid_exe, &plan),
                  KIRA_GAMING_ERR_NO_RUNNER);

    ASSERT_EQ_INT(kira_gaming_detect(NULL, NULL), KIRA_GAMING_ERR_INVALID_ARG);
    return 0;
}

static int test_oob_args_control_chars_and_icd_symlink(void) {
    kira_gaming_env_t env;
    memset(&env, 0, sizeof(env));
    env.primary_gpu_index = -1;
    env.tools.has_wine = true;
    snprintf(env.tools.wine_path, sizeof(env.tools.wine_path), "/usr/bin/wine");

    kira_launch_plan_t plan;

    /* RFC-W18-T3-B: game_arg_count = 9 (> 8) must fail without OOB read */
    kira_game_launch_req_t oob_req = {
        .exe_path = "/games/app.exe",
        .game_args = { "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h" },
        .game_arg_count = 9,
        .prefer_proton = false
    };
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &oob_req, &plan),
                  KIRA_GAMING_ERR_INVALID_ARG);

    /* Control characters (< 0x20 or 0x7F) rejected in game_args, exe_path, compat_data_dir */
    kira_game_launch_req_t ctrl_arg_req = {
        .exe_path = "/games/app.exe",
        .game_args = { "-fullscreen", "-bad\narg" },
        .game_arg_count = 2
    };
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &ctrl_arg_req, &plan),
                  KIRA_GAMING_ERR_INVALID_ARG);

    ctrl_arg_req.game_args[1] = "-del\x7f" "arg";
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &ctrl_arg_req, &plan),
                  KIRA_GAMING_ERR_INVALID_ARG);

    kira_game_launch_req_t ctrl_exe_req = {
        .exe_path = "/games/bad\x1f/app.exe",
        .game_arg_count = 0
    };
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &ctrl_exe_req, &plan),
                  KIRA_GAMING_ERR_INVALID_ARG);

    kira_game_launch_req_t ctrl_compat_req = {
        .exe_path = "/games/app.exe",
        .compat_data_dir = "/var/lib/kira/compat\rbad",
        .game_arg_count = 0
    };
    ASSERT_EQ_INT(kira_gaming_build_launch_plan(&env, &ctrl_compat_req, &plan),
                  KIRA_GAMING_ERR_INVALID_ARG);

    /* Vulkan ICD scanner must reject symlinks via O_NOFOLLOW + S_ISREG */
    (void)mkdir("build", 0755);
    char tmp_root[] = "build/test_gaming_sym_XXXXXX";
    ASSERT_TRUE(mkdtemp(tmp_root) != NULL);

    char real_json[320];
    char link_json[320];
    snprintf(real_json, sizeof(real_json), "%s/real_target.txt", tmp_root);
    snprintf(link_json, sizeof(link_json), "%s/evil_icd.json", tmp_root);
    ASSERT_EQ_INT(write_text_file(real_json,
        "{\n  \"ICD\": {\n    \"api_version\": \"1.3.280\",\n"
        "    \"library_path\": \"/usr/lib/libvulkan_radeon.so\"\n  }\n}\n"), 0);
    ASSERT_EQ_INT(symlink("real_target.txt", link_json), 0);

    kira_vulkan_icd_t icds[4];
    size_t found = kira_gaming_scan_vulkan_icds(tmp_root, icds, 4);
    ASSERT_EQ_INT((int)found, 0);

    remove_tree(tmp_root);
    return 0;
}

static int test_live_host_probe(void) {
    kira_gaming_env_t env;
    ASSERT_EQ_INT(kira_gaming_detect(NULL, &env), KIRA_GAMING_OK);

    char report[4096];
    ASSERT_EQ_INT(kira_gaming_format_report(&env, report, sizeof(report)), KIRA_GAMING_OK);
    ASSERT_TRUE(strstr(report, "KiraOS Gaming Runtime Report") != NULL);

    /* Ensure host scan succeeded cleanly without crashing or corrupting counts */
    ASSERT_TRUE(env.gpu_count <= KIRA_GAMING_MAX_GPUS);
    ASSERT_TRUE(env.icd_count <= KIRA_GAMING_MAX_ICDS);
    printf("    Live host probe: gpus=%zu, vulkan_icds=%zu (hw=%s), proton=%s, wine=%s, gamemode=%s\n",
           env.gpu_count, env.icd_count, env.has_hw_vulkan ? "yes" : "no",
           env.tools.has_proton ? "yes" : "no",
           env.tools.has_wine ? "yes" : "no",
           env.tools.has_gamemode ? "yes" : "no");
    return 0;
}

static int test_sync_backend_selection_and_naming(void) {
    /* Prefer NTSYNC whenever /dev/ntsync is available */
    ASSERT_EQ_INT(kira_gaming_select_sync_backend(1, 1), KIRA_SYNC_NTSYNC);
    ASSERT_EQ_INT(kira_gaming_select_sync_backend(1, 0), KIRA_SYNC_NTSYNC);
    /* Fall back to FSYNC when futex_waitv is supported without /dev/ntsync */
    ASSERT_EQ_INT(kira_gaming_select_sync_backend(0, 1), KIRA_SYNC_FSYNC);
    /* Fall back to ESYNC when neither is available */
    ASSERT_EQ_INT(kira_gaming_select_sync_backend(0, 0), KIRA_SYNC_ESYNC);

    /* Backend naming */
    ASSERT_STR_EQ(kira_gaming_sync_backend_name(KIRA_SYNC_NTSYNC), "ntsync");
    ASSERT_STR_EQ(kira_gaming_sync_backend_name(KIRA_SYNC_FSYNC), "fsync");
    ASSERT_STR_EQ(kira_gaming_sync_backend_name(KIRA_SYNC_ESYNC), "esync");
    ASSERT_STR_EQ(kira_gaming_sync_backend_name((kira_sync_backend_t)99), "unknown");
    return 0;
}

static int test_cache_path_validation(void) {
    /* Valid shader/compat cache paths */
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira/shaders/1001"), KIRA_GAMING_OK);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/home/kira/.cache/mesa_shader_cache"), KIRA_GAMING_OK);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("cache/dxvk-2.4/game_1.dxvk-cache"), KIRA_GAMING_OK);

    /* NULL and empty */
    ASSERT_EQ_INT(kira_gaming_validate_cache_path(NULL), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path(""), KIRA_GAMING_ERR_INVALID_ARG);

    /* Path traversal */
    ASSERT_EQ_INT(kira_gaming_validate_cache_path(".."), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("../etc/passwd"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira/../etc"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira/.."), KIRA_GAMING_ERR_INVALID_ARG);

    /* Control characters */
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira\nbad"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira\rbad"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira\tbad"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira\x1f""bad"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira\x7f""bad"), KIRA_GAMING_ERR_INVALID_ARG);

    /* Shell metacharacters */
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira;rm -rf /"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira|cat"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/kira&id"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/$HOME"), KIRA_GAMING_ERR_INVALID_ARG);
    ASSERT_EQ_INT(kira_gaming_validate_cache_path("/var/cache/`id`"), KIRA_GAMING_ERR_INVALID_ARG);
    return 0;
}

static int test_w29_shader_cache_path_hardening(void) {
    /* NULL, empty, and relative paths must be rejected with -EINVAL */
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path(NULL), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path(""), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("cache/shaders"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("./shaders"), -EINVAL);

    /* Path traversal segments must be rejected with -EINVAL */
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/.."), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/../etc/passwd"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/home/kira/.cache/../etc"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/home/kira/.cache/.."), -EINVAL);

    /* World-writable /tmp and /var/tmp prefixes must be rejected with -EINVAL */
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/tmp"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/tmp/shaders"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("//tmp/shaders"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/var/tmp"), -EINVAL);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/var/tmp/mesa_cache"), -EINVAL);

    /* Valid user cache paths (including non-traversal double-dots inside a filename) */
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/home/kira/.cache/mesa_shader_cache"), 0);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/var/cache/kira/shaders/1001"), 0);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path("/home/kira/.cache/dxvk..v2"), 0);

    /* Existing directory accepted; existing symlink rejected with -ELOOP */
    char cwd[256];
    ASSERT_TRUE(getcwd(cwd, sizeof(cwd)) != NULL);
    (void)mkdir("build", 0755);
    char rel_root[] = "build/test_w29_sc_XXXXXX";
    ASSERT_TRUE(mkdtemp(rel_root) != NULL);

    char abs_dir[512];
    char abs_link[512];
    int n1 = snprintf(abs_dir, sizeof(abs_dir), "%s/%s/real_cache", cwd, rel_root);
    int n2 = snprintf(abs_link, sizeof(abs_link), "%s/%s/sym_cache", cwd, rel_root);
    ASSERT_TRUE(n1 > 0 && (size_t)n1 < sizeof(abs_dir));
    ASSERT_TRUE(n2 > 0 && (size_t)n2 < sizeof(abs_link));

    ASSERT_EQ_INT(mkdir(abs_dir, 0755), 0);
    ASSERT_EQ_INT(symlink(abs_dir, abs_link), 0);

    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path(abs_dir), 0);
    ASSERT_EQ_INT(kira_gaming_validate_shader_cache_path(abs_link), -ELOOP);

    remove_tree(rel_root);

    /* Built-in Wave 29 selftest */
    ASSERT_EQ_INT(kira_gaming_w29_selftest(), 0);
    return 0;
}

int main(void) {
    printf("Running KiraOS v0.5.0 Gaming Runtime Detector Tests...\n");
    RUN_TEST(test_vendor_mapping);
    RUN_TEST(test_mock_pci_and_vulkan_and_proton_plan);
    RUN_TEST(test_amd_wine_and_sw_vulkan_fallback);
    RUN_TEST(test_error_handling);
    RUN_TEST(test_oob_args_control_chars_and_icd_symlink);
    RUN_TEST(test_live_host_probe);
    RUN_TEST(test_sync_backend_selection_and_naming);
    RUN_TEST(test_cache_path_validation);
    RUN_TEST(test_w29_shader_cache_path_hardening);

    printf("Results: %d/%d passed\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
