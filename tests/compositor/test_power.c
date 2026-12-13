#define _POSIX_C_SOURCE 200809L

#include "kira_power.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run    = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg)                                                      \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));     \
            return 1;                                                               \
        }                                                                           \
    } while (0)

#define RUN_TEST(fn)                                                                \
    do {                                                                            \
        g_tests_run++;                                                              \
        if ((fn)() == 0) {                                                          \
            g_tests_passed++;                                                       \
            printf("  [PASS] %s\n", #fn);                                           \
        } else {                                                                    \
            printf("  [FAIL] %s\n", #fn);                                           \
        }                                                                           \
    } while (0)

static int make_dir(const char *path) {
    if (mkdir(path, 0755) == 0 || errno == EEXIST) {
        return 0;
    }
    return -1;
}

static int write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    int ok = (fputs(content, fp) >= 0);
    if (fclose(fp) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static int read_file_trimmed(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    if (!fgets(buf, (int)cap, fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) {
        buf[--len] = '\0';
    }
    return 0;
}

static int build_mock_sysfs(const char *root) {
    char p[512];

    if (make_dir(root) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/AC0", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0", root);
    if (make_dir(p) != 0) return -1;

    snprintf(p, sizeof(p), "%s/class/thermal", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone0", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone1", root);
    if (make_dir(p) != 0) return -1;

    snprintf(p, sizeof(p), "%s/devices", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0", root);
    if (make_dir(p) != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq", root);
    if (make_dir(p) != 0) return -1;

    /* AC0 */
    snprintf(p, sizeof(p), "%s/class/power_supply/AC0/type", root);
    if (write_file(p, "Mains\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/AC0/online", root);
    if (write_file(p, "1\n") != 0) return -1;

    /* BAT0 */
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/type", root);
    if (write_file(p, "Battery\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/capacity", root);
    if (write_file(p, "78\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/status", root);
    if (write_file(p, "Charging\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/voltage_now", root);
    if (write_file(p, "12450000\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/power_now", root);
    if (write_file(p, "15200000\n") != 0) return -1;

    /* Thermal zones */
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone0/type", root);
    if (write_file(p, "acpitz\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone0/temp", root);
    if (write_file(p, "48500\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone1/type", root);
    if (write_file(p, "x86_pkg_temp\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone1/temp", root);
    if (write_file(p, "56000\n") != 0) return -1;

    /* CPUFreq */
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq/scaling_governor", root);
    if (write_file(p, "schedutil\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq/scaling_available_governors", root);
    if (write_file(p, "powersave schedutil performance\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", root);
    if (write_file(p, "2400000\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq/scaling_min_freq", root);
    if (write_file(p, "800000\n") != 0) return -1;
    snprintf(p, sizeof(p), "%s/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", root);
    if (write_file(p, "4200000\n") != 0) return -1;

    return 0;
}

static void cleanup_mock_sysfs(const char *root) {
    char p[512];
    const char *files[] = {
        "class/power_supply/AC0/type",
        "class/power_supply/AC0/online",
        "class/power_supply/BAT0/type",
        "class/power_supply/BAT0/capacity",
        "class/power_supply/BAT0/status",
        "class/power_supply/BAT0/voltage_now",
        "class/power_supply/BAT0/power_now",
        "class/thermal/thermal_zone0/type",
        "class/thermal/thermal_zone0/temp",
        "class/thermal/thermal_zone1/type",
        "class/thermal/thermal_zone1/temp",
        "devices/system/cpu/cpu0/cpufreq/scaling_governor",
        "devices/system/cpu/cpu0/cpufreq/scaling_available_governors",
        "devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        "devices/system/cpu/cpu0/cpufreq/scaling_min_freq",
        "devices/system/cpu/cpu0/cpufreq/scaling_max_freq"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", root, files[i]);
        unlink(p);
    }
    const char *dirs[] = {
        "class/power_supply/AC0",
        "class/power_supply/BAT0",
        "class/power_supply",
        "class/thermal/thermal_zone0",
        "class/thermal/thermal_zone1",
        "class/thermal",
        "class",
        "devices/system/cpu/cpu0/cpufreq",
        "devices/system/cpu/cpu0",
        "devices/system/cpu",
        "devices/system",
        "devices"
    };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", root, dirs[i]);
        rmdir(p);
    }
    rmdir(root);
}

static int test_real_sysfs_probe_and_fallback(void) {
    kira_power_mgr_t mgr;
    TEST_ASSERT(kira_power_init(&mgr) == 0, "kira_power_init should succeed on live host/VM");
    TEST_ASSERT(mgr.active_profile == BALANCED, "default active profile should be BALANCED");

    char status[256];
    int n = kira_power_format_status(&mgr, status, sizeof(status));
    TEST_ASSERT(n > 0, "format_status should succeed on live host/VM");
    printf("    [live /sys] %s\n", status);

    /* Explicit non-existent sysfs root must trigger graceful VM/container fallback */
    kira_power_mgr_t vm_mgr;
    TEST_ASSERT(kira_power_init_with_root(&vm_mgr, "/tmp/kira_nonexistent_sysfs_050") == 0,
                "init with missing sysfs should succeed gracefully");
    TEST_ASSERT(vm_mgr.fallback_mode == true, "fallback_mode should be true when sysfs is missing");
    TEST_ASSERT(vm_mgr.battery.available == false, "battery should be unavailable in fallback");
    TEST_ASSERT(vm_mgr.battery.ac_online == true, "fallback should assume AC online");
    TEST_ASSERT(vm_mgr.battery.capacity_pct == -1, "fallback capacity should be -1");
    TEST_ASSERT(vm_mgr.thermal.available == false, "thermal should be unavailable in fallback");
    TEST_ASSERT(vm_mgr.thermal.state == KIRA_THERMAL_UNAVAILABLE, "thermal state UNAVAILABLE");
    TEST_ASSERT(vm_mgr.cpufreq.available == false, "cpufreq should be unavailable in fallback");
    TEST_ASSERT(strcmp(vm_mgr.cpufreq.governor, "unavailable") == 0, "governor should be unavailable");

    /* Profile transitions still work logically in fallback mode */
    TEST_ASSERT(kira_power_set_profile(&vm_mgr, GAME_MODE) == 0, "set GAME_MODE in fallback");
    TEST_ASSERT(vm_mgr.active_profile == GAME_MODE, "active profile should be GAME_MODE");
    TEST_ASSERT(vm_mgr.governor_applied == false, "governor write cannot succeed in missing sysfs");
    return 0;
}

static int test_mock_sysfs_telemetry_and_profiles(void) {
    char root[128];
    snprintf(root, sizeof(root), "/tmp/kira_power_test_%ld", (long)getpid());
    TEST_ASSERT(build_mock_sysfs(root) == 0, "failed to create mock sysfs tree");

    kira_power_mgr_t mgr;
    TEST_ASSERT(kira_power_init_with_root(&mgr, root) == 0, "init with mock sysfs should succeed");
    TEST_ASSERT(mgr.fallback_mode == false, "fallback_mode should be false with mock sysfs");

    /* Verify battery & AC probing */
    TEST_ASSERT(mgr.battery.available == true, "battery subsystem available");
    TEST_ASSERT(mgr.battery.ac_present == true, "AC0 detected");
    TEST_ASSERT(mgr.battery.ac_online == true, "AC0 online");
    TEST_ASSERT(mgr.battery.battery_present == true, "BAT0 detected");
    TEST_ASSERT(mgr.battery.capacity_pct == 78, "BAT0 capacity == 78%");
    TEST_ASSERT(mgr.battery.status == KIRA_BATTERY_STATUS_CHARGING, "BAT0 status == Charging");
    TEST_ASSERT(mgr.battery.voltage_uv == 12450000, "BAT0 voltage_now parsed");
    TEST_ASSERT(mgr.battery.power_uw == 15200000, "BAT0 power_now parsed");

    /* Verify thermal probing */
    TEST_ASSERT(mgr.thermal.available == true, "thermal subsystem available");
    TEST_ASSERT(mgr.thermal.zone_count == 2, "2 thermal zones detected");
    TEST_ASSERT(mgr.thermal.max_temp_mc == 56000, "max temp == 56000 mC");
    TEST_ASSERT(mgr.thermal.avg_temp_mc == 52250, "avg temp == 52250 mC");
    TEST_ASSERT(mgr.thermal.state == KIRA_THERMAL_NORMAL, "thermal state == NORMAL");

    /* Verify cpufreq probing */
    TEST_ASSERT(mgr.cpufreq.available == true, "cpufreq subsystem available");
    TEST_ASSERT(strcmp(mgr.cpufreq.governor, "schedutil") == 0, "governor == schedutil");
    TEST_ASSERT(mgr.cpufreq.cur_freq_khz == 2400000, "cur_freq == 2400000 kHz");
    TEST_ASSERT(mgr.cpufreq.min_freq_khz == 800000, "min_freq == 800000 kHz");
    TEST_ASSERT(mgr.cpufreq.max_freq_khz == 4200000, "max_freq == 4200000 kHz");

    /* Verify profile state machine writes scaling_governor */
    char gov_path[512];
    char gov_read[64];
    snprintf(gov_path, sizeof(gov_path),
             "%s/devices/system/cpu/cpu0/cpufreq/scaling_governor", root);

    TEST_ASSERT(kira_power_set_profile(&mgr, GAME_MODE) == 0, "switch to GAME_MODE");
    TEST_ASSERT(mgr.active_profile == GAME_MODE, "active == GAME_MODE");
    TEST_ASSERT(mgr.previous_profile == BALANCED, "previous == BALANCED");
    TEST_ASSERT(mgr.transition_count == 1, "transition_count == 1");
    TEST_ASSERT(mgr.governor_applied == true, "governor written to mock sysfs");
    TEST_ASSERT(read_file_trimmed(gov_path, gov_read, sizeof(gov_read)) == 0, "read governor");
    TEST_ASSERT(strcmp(gov_read, "performance") == 0, "GAME_MODE sets performance governor");

    TEST_ASSERT(kira_power_set_profile(&mgr, POWER_SAVER) == 0, "switch to POWER_SAVER");
    TEST_ASSERT(mgr.active_profile == POWER_SAVER, "active == POWER_SAVER");
    TEST_ASSERT(mgr.previous_profile == GAME_MODE, "previous == GAME_MODE");
    TEST_ASSERT(mgr.transition_count == 2, "transition_count == 2");
    TEST_ASSERT(read_file_trimmed(gov_path, gov_read, sizeof(gov_read)) == 0, "read governor");
    TEST_ASSERT(strcmp(gov_read, "powersave") == 0, "POWER_SAVER sets powersave governor");

    TEST_ASSERT(kira_power_set_profile(&mgr, BALANCED) == 0, "switch to BALANCED");
    TEST_ASSERT(mgr.active_profile == BALANCED, "active == BALANCED");
    TEST_ASSERT(read_file_trimmed(gov_path, gov_read, sizeof(gov_read)) == 0, "read governor");
    TEST_ASSERT(strcmp(gov_read, "schedutil") == 0, "BALANCED sets schedutil governor");

    cleanup_mock_sysfs(root);
    return 0;
}

static int test_thermal_and_low_battery_policy(void) {
    char root[128];
    snprintf(root, sizeof(root), "/tmp/kira_power_policy_%ld", (long)getpid());
    TEST_ASSERT(build_mock_sysfs(root) == 0, "failed to create mock sysfs tree");

    kira_power_mgr_t mgr;
    TEST_ASSERT(kira_power_init_with_root(&mgr, root) == 0, "init mock sysfs");
    TEST_ASSERT(kira_power_set_profile(&mgr, GAME_MODE) == 0, "request GAME_MODE");

    char p[512];
    /* Step 1: Hot temperature (88 C) steps GAME_MODE down to BALANCED */
    snprintf(p, sizeof(p), "%s/class/thermal/thermal_zone1/temp", root);
    TEST_ASSERT(write_file(p, "88000\n") == 0, "set 88 C");
    TEST_ASSERT(kira_power_probe_thermal(&mgr) == 0, "re-probe thermal");
    TEST_ASSERT(mgr.thermal.state == KIRA_THERMAL_HOT, "state == HOT");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate hot policy");
    TEST_ASSERT(mgr.active_profile == BALANCED, "HOT steps GAME_MODE down to BALANCED");
    TEST_ASSERT(mgr.thermal_throttled == true, "thermal_throttled flag set");

    /* Step 2: Critical temperature (96 C) forces POWER_SAVER */
    TEST_ASSERT(write_file(p, "96000\n") == 0, "set 96 C");
    TEST_ASSERT(kira_power_probe_thermal(&mgr) == 0, "re-probe thermal");
    TEST_ASSERT(mgr.thermal.state == KIRA_THERMAL_CRITICAL, "state == CRITICAL");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate critical policy");
    TEST_ASSERT(mgr.active_profile == POWER_SAVER, "CRITICAL forces POWER_SAVER");

    /* Step 3: Hysteresis holds POWER_SAVER at 80 C (> 75 C recover threshold) */
    TEST_ASSERT(write_file(p, "80000\n") == 0, "set 80 C");
    TEST_ASSERT(kira_power_probe_thermal(&mgr) == 0, "re-probe thermal");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate hysteresis");
    TEST_ASSERT(mgr.active_profile == POWER_SAVER, "hysteresis holds POWER_SAVER at 80 C");

    /* Step 4: Cool down to 65 C restores requested GAME_MODE */
    TEST_ASSERT(write_file(p, "65000\n") == 0, "set 65 C");
    TEST_ASSERT(kira_power_probe_thermal(&mgr) == 0, "re-probe thermal");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate recovery");
    TEST_ASSERT(mgr.active_profile == GAME_MODE, "cooling restores GAME_MODE");
    TEST_ASSERT(mgr.thermal_throttled == false, "thermal_throttled cleared");

    /* Step 5: Unplug AC and drop battery to 15% -> forces POWER_SAVER */
    snprintf(p, sizeof(p), "%s/class/power_supply/AC0/online", root);
    TEST_ASSERT(write_file(p, "0\n") == 0, "unplug AC0");
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/status", root);
    TEST_ASSERT(write_file(p, "Discharging\n") == 0, "set BAT0 Discharging");
    snprintf(p, sizeof(p), "%s/class/power_supply/BAT0/capacity", root);
    TEST_ASSERT(write_file(p, "15\n") == 0, "set BAT0 15%");

    TEST_ASSERT(kira_power_probe_battery(&mgr) == 0, "re-probe battery");
    TEST_ASSERT(mgr.battery.ac_online == false, "AC offline");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate low battery policy");
    TEST_ASSERT(mgr.active_profile == POWER_SAVER, "low battery forces POWER_SAVER");
    TEST_ASSERT(mgr.low_battery_forced == true, "low_battery_forced flag set");

    /* Step 6: Plug AC back in -> restores requested GAME_MODE */
    snprintf(p, sizeof(p), "%s/class/power_supply/AC0/online", root);
    TEST_ASSERT(write_file(p, "1\n") == 0, "plug AC0 back in");
    TEST_ASSERT(kira_power_probe_battery(&mgr) == 0, "re-probe battery");
    TEST_ASSERT(kira_power_evaluate_policy(&mgr) == 0, "evaluate AC restore");
    TEST_ASSERT(mgr.active_profile == GAME_MODE, "AC online restores GAME_MODE");
    TEST_ASSERT(mgr.low_battery_forced == false, "low_battery_forced cleared");

    cleanup_mock_sysfs(root);
    return 0;
}

static int test_helpers_and_validation(void) {
    kira_power_profile_t prof = BALANCED;
    TEST_ASSERT(kira_power_profile_from_name("POWER_SAVER", &prof) && prof == POWER_SAVER,
                "parse POWER_SAVER");
    TEST_ASSERT(kira_power_profile_from_name("balanced", &prof) && prof == BALANCED,
                "parse balanced");
    TEST_ASSERT(kira_power_profile_from_name("game-mode", &prof) && prof == GAME_MODE,
                "parse game-mode");
    TEST_ASSERT(!kira_power_profile_from_name("TURBO", &prof), "reject unknown profile");

    TEST_ASSERT(strcmp(kira_power_profile_name(POWER_SAVER), "POWER_SAVER") == 0, "name POWER_SAVER");
    TEST_ASSERT(strcmp(kira_power_profile_name(BALANCED), "BALANCED") == 0, "name BALANCED");
    TEST_ASSERT(strcmp(kira_power_profile_name(GAME_MODE), "GAME_MODE") == 0, "name GAME_MODE");

    TEST_ASSERT(kira_power_init(NULL) == -1, "NULL mgr init rejected");
    TEST_ASSERT(kira_power_set_profile(NULL, BALANCED) == -1, "NULL mgr set_profile rejected");

    kira_power_mgr_t mgr;
    TEST_ASSERT(kira_power_init_with_root(&mgr, "/tmp/kira_nonexistent_sysfs_050") == 0, "init");
    TEST_ASSERT(kira_power_set_profile(&mgr, (kira_power_profile_t)99) == -1,
                "invalid enum value rejected");
    return 0;
}

int main(void) {
    printf("=== KiraOS v0.5.0 Power, Battery & Thermal Manager Tests ===\n");
    RUN_TEST(test_real_sysfs_probe_and_fallback);
    RUN_TEST(test_mock_sysfs_telemetry_and_profiles);
    RUN_TEST(test_thermal_and_low_battery_policy);
    RUN_TEST(test_helpers_and_validation);
    printf("Summary: %d/%d tests passed.\n", g_tests_passed, g_tests_run);
    return (g_tests_passed == g_tests_run) ? 0 : 1;
}
