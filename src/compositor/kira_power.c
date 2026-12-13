#define _POSIX_C_SOURCE 200809L

#include "kira_power.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void kira_copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void kira_trim_trailing(char *s) {
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' ||
                       s[len - 1] == ' '  || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static bool kira_str_ieq(const char *a, const char *b) {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool kira_read_sysfs_str(const char *path, char *buf, size_t cap) {
    if (!path || !buf || cap == 0) {
        return false;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    if (!fgets(buf, (int)cap, fp)) {
        fclose(fp);
        buf[0] = '\0';
        return false;
    }
    fclose(fp);
    kira_trim_trailing(buf);
    return true;
}

static bool kira_read_sysfs_i64(const char *path, int64_t *out_val) {
    char buf[64];
    if (!out_val || !kira_read_sysfs_str(path, buf, sizeof(buf)) || buf[0] == '\0') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    long long v = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf || (*end != '\0' && !isspace((unsigned char)*end))) {
        return false;
    }
    *out_val = (int64_t)v;
    return true;
}

static bool kira_write_sysfs_str(const char *path, const char *val) {
    if (!path || !val) {
        return false;
    }
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return false;
    }
    int ok = (fputs(val, fp) >= 0);
    if (fclose(fp) != 0) {
        ok = 0;
    }
    return ok != 0;
}

static kira_battery_status_t kira_parse_battery_status(const char *s) {
    if (!s || s[0] == '\0') {
        return KIRA_BATTERY_STATUS_UNKNOWN;
    }
    if (kira_str_ieq(s, "Charging")) {
        return KIRA_BATTERY_STATUS_CHARGING;
    }
    if (kira_str_ieq(s, "Discharging")) {
        return KIRA_BATTERY_STATUS_DISCHARGING;
    }
    if (kira_str_ieq(s, "Not charging")) {
        return KIRA_BATTERY_STATUS_NOT_CHARGING;
    }
    if (kira_str_ieq(s, "Full")) {
        return KIRA_BATTERY_STATUS_FULL;
    }
    return KIRA_BATTERY_STATUS_UNKNOWN;
}

static kira_thermal_state_t kira_classify_thermal(int32_t max_temp_mc) {
    if (max_temp_mc >= KIRA_THERMAL_CRITICAL_MC) {
        return KIRA_THERMAL_CRITICAL;
    }
    if (max_temp_mc >= KIRA_THERMAL_HOT_MC) {
        return KIRA_THERMAL_HOT;
    }
    if (max_temp_mc >= KIRA_THERMAL_WARM_MC) {
        return KIRA_THERMAL_WARM;
    }
    return KIRA_THERMAL_NORMAL;
}

static bool kira_governor_in_list(const char *list, const char *gov) {
    if (!list || list[0] == '\0' || !gov || gov[0] == '\0') {
        return false;
    }
    size_t gov_len = strlen(gov);
    const char *p = list;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) {
            p++;
        }
        size_t tok_len = (size_t)(p - start);
        if (tok_len == gov_len && strncmp(start, gov, gov_len) == 0) {
            return true;
        }
    }
    return false;
}

static void kira_apply_profile_transition(kira_power_mgr_t *mgr,
                                          kira_power_profile_t next_profile) {
    if (mgr->active_profile != next_profile) {
        mgr->previous_profile = mgr->active_profile;
        mgr->active_profile   = next_profile;
        mgr->transition_count++;
    }

    kira_power_profile_spec_t spec = kira_power_get_profile_spec(next_profile);
    const char *gov = spec.target_governor;

    /* For BALANCED, fall back to ondemand or powersave if schedutil is not listed. */
    if (next_profile == BALANCED && mgr->cpufreq.available_governors[0] != '\0') {
        if (!kira_governor_in_list(mgr->cpufreq.available_governors, gov)) {
            if (kira_governor_in_list(mgr->cpufreq.available_governors, "ondemand")) {
                gov = "ondemand";
            } else if (kira_governor_in_list(mgr->cpufreq.available_governors, "powersave")) {
                gov = "powersave";
            }
        }
    }

    char gov_path[KIRA_POWER_PATH_MAX + 96];
    int n = snprintf(gov_path, sizeof(gov_path),
                     "%s/devices/system/cpu/cpu0/cpufreq/scaling_governor",
                     mgr->sysfs_root);
    if (n > 0 && (size_t)n < sizeof(gov_path) && kira_write_sysfs_str(gov_path, gov)) {
        mgr->governor_applied = true;
        kira_copy_str(mgr->cpufreq.governor, sizeof(mgr->cpufreq.governor), gov);
    } else {
        mgr->governor_applied = false;
    }
}

int kira_power_init_with_root(kira_power_mgr_t *mgr, const char *sysfs_root) {
    if (!mgr) {
        return -1;
    }
    memset(mgr, 0, sizeof(*mgr));
    kira_copy_str(mgr->sysfs_root, sizeof(mgr->sysfs_root),
                  (sysfs_root && sysfs_root[0] != '\0') ? sysfs_root : "/sys");

    mgr->active_profile    = BALANCED;
    mgr->requested_profile = BALANCED;
    mgr->previous_profile  = BALANCED;
    mgr->battery.capacity_pct = -1;
    mgr->battery.voltage_uv   = -1;
    mgr->battery.power_uw     = -1;
    mgr->battery.ac_online    = true;
    mgr->battery.status       = KIRA_BATTERY_STATUS_UNAVAILABLE;
    kira_copy_str(mgr->battery.status_text, sizeof(mgr->battery.status_text), "Unavailable");
    kira_copy_str(mgr->cpufreq.governor, sizeof(mgr->cpufreq.governor), "unavailable");

    return kira_power_probe_all(mgr);
}

int kira_power_init(kira_power_mgr_t *mgr) {
    return kira_power_init_with_root(mgr, "/sys");
}

int kira_power_probe_battery(kira_power_mgr_t *mgr) {
    if (!mgr) {
        return -1;
    }

    kira_battery_info_t info;
    memset(&info, 0, sizeof(info));
    info.capacity_pct = -1;
    info.voltage_uv   = -1;
    info.power_uw     = -1;
    info.status       = KIRA_BATTERY_STATUS_UNAVAILABLE;
    kira_copy_str(info.status_text, sizeof(info.status_text), "Unavailable (VM/Container)");

    char dir_path[KIRA_POWER_PATH_MAX + 64];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/class/power_supply", mgr->sysfs_root);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) {
        info.ac_online = true;
        mgr->battery = info;
        return 0;
    }

    DIR *dir = opendir(dir_path);
    if (!dir) {
        /* Graceful fallback in VM/container without /sys/class/power_supply */
        info.ac_online = true;
        mgr->battery = info;
        return 0;
    }

    bool any_ac_online = false;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }

        char type_path[KIRA_POWER_PATH_MAX + 320];
        int n = snprintf(type_path, sizeof(type_path), "%s/%s/type", dir_path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(type_path)) {
            continue;
        }

        char type_buf[64];
        if (!kira_read_sysfs_str(type_path, type_buf, sizeof(type_buf))) {
            continue;
        }

        if (kira_str_ieq(type_buf, "Mains") || kira_str_ieq(type_buf, "USB") ||
            kira_str_ieq(type_buf, "AC")) {
            info.available  = true;
            info.ac_present = true;
            char online_path[KIRA_POWER_PATH_MAX + 320];
            n = snprintf(online_path, sizeof(online_path), "%s/%s/online", dir_path, ent->d_name);
            int64_t online_val = 0;
            if (n > 0 && (size_t)n < sizeof(online_path) &&
                kira_read_sysfs_i64(online_path, &online_val) && online_val > 0) {
                any_ac_online = true;
            }
        } else if (kira_str_ieq(type_buf, "Battery") && !info.battery_present) {
            info.available       = true;
            info.battery_present = true;
            kira_copy_str(info.supply_name, sizeof(info.supply_name), ent->d_name);

            char node_path[KIRA_POWER_PATH_MAX + 320];
            int64_t val = 0;

            n = snprintf(node_path, sizeof(node_path), "%s/%s/capacity", dir_path, ent->d_name);
            if (n > 0 && (size_t)n < sizeof(node_path) && kira_read_sysfs_i64(node_path, &val)) {
                if (val < 0) val = 0;
                if (val > 100) val = 100;
                info.capacity_pct = (int32_t)val;
            }

            n = snprintf(node_path, sizeof(node_path), "%s/%s/voltage_now", dir_path, ent->d_name);
            if (n > 0 && (size_t)n < sizeof(node_path) && kira_read_sysfs_i64(node_path, &val)) {
                info.voltage_uv = val;
            }

            n = snprintf(node_path, sizeof(node_path), "%s/%s/power_now", dir_path, ent->d_name);
            if (n > 0 && (size_t)n < sizeof(node_path) && kira_read_sysfs_i64(node_path, &val)) {
                info.power_uw = val;
            }

            n = snprintf(node_path, sizeof(node_path), "%s/%s/status", dir_path, ent->d_name);
            char status_buf[64];
            if (n > 0 && (size_t)n < sizeof(node_path) &&
                kira_read_sysfs_str(node_path, status_buf, sizeof(status_buf))) {
                info.status = kira_parse_battery_status(status_buf);
                kira_copy_str(info.status_text, sizeof(info.status_text), status_buf);
            } else {
                info.status = KIRA_BATTERY_STATUS_UNKNOWN;
                kira_copy_str(info.status_text, sizeof(info.status_text), "Unknown");
            }
        }
    }
    closedir(dir);

    if (info.ac_present) {
        info.ac_online = any_ac_online;
    } else if (info.battery_present) {
        info.ac_online = (info.status == KIRA_BATTERY_STATUS_CHARGING ||
                          info.status == KIRA_BATTERY_STATUS_FULL);
    } else {
        /* Desktop or VM with empty /sys/class/power_supply: assume mains power */
        info.ac_online = true;
    }

    if (info.ac_present && !info.battery_present) {
        kira_copy_str(info.status_text, sizeof(info.status_text),
                      info.ac_online ? "AC Only (Online)" : "AC Only (Offline)");
    }

    mgr->battery = info;
    return 0;
}

int kira_power_probe_thermal(kira_power_mgr_t *mgr) {
    if (!mgr) {
        return -1;
    }

    kira_thermal_info_t info;
    memset(&info, 0, sizeof(info));
    info.state = KIRA_THERMAL_UNAVAILABLE;

    char dir_path[KIRA_POWER_PATH_MAX + 64];
    int dn = snprintf(dir_path, sizeof(dir_path), "%s/class/thermal", mgr->sysfs_root);
    if (dn <= 0 || (size_t)dn >= sizeof(dir_path)) {
        mgr->thermal = info;
        return 0;
    }

    DIR *dir = opendir(dir_path);
    if (!dir) {
        mgr->thermal = info;
        return 0;
    }

    int64_t sum_temp = 0;
    int32_t max_temp = INT32_MIN;
    struct dirent *ent = NULL;

    while ((ent = readdir(dir)) != NULL && info.zone_count < KIRA_POWER_MAX_THERMAL_ZONES) {
        if (strncmp(ent->d_name, "thermal_zone", 12) != 0) {
            continue;
        }

        char temp_path[KIRA_POWER_PATH_MAX + 320];
        int n = snprintf(temp_path, sizeof(temp_path), "%s/%s/temp", dir_path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(temp_path)) {
            continue;
        }

        int64_t temp_val = 0;
        if (!kira_read_sysfs_i64(temp_path, &temp_val)) {
            continue;
        }

        kira_thermal_zone_t *z = &info.zones[info.zone_count++];
        kira_copy_str(z->name, sizeof(z->name), ent->d_name);
        z->temp_mc = (int32_t)temp_val;

        char type_path[KIRA_POWER_PATH_MAX + 320];
        n = snprintf(type_path, sizeof(type_path), "%s/%s/type", dir_path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(type_path) ||
            !kira_read_sysfs_str(type_path, z->type, sizeof(z->type))) {
            kira_copy_str(z->type, sizeof(z->type), "unknown");
        }

        sum_temp += z->temp_mc;
        if (z->temp_mc > max_temp) {
            max_temp = z->temp_mc;
        }
    }
    closedir(dir);

    if (info.zone_count > 0) {
        info.available   = true;
        info.max_temp_mc = max_temp;
        info.avg_temp_mc = (int32_t)(sum_temp / (int64_t)info.zone_count);
        info.state       = kira_classify_thermal(info.max_temp_mc);
    }

    mgr->thermal = info;
    return 0;
}

int kira_power_probe_cpufreq(kira_power_mgr_t *mgr) {
    if (!mgr) {
        return -1;
    }

    kira_cpufreq_info_t info;
    memset(&info, 0, sizeof(info));
    kira_copy_str(info.governor, sizeof(info.governor), "unavailable");

    char base[KIRA_POWER_PATH_MAX + 64];
    int bn = snprintf(base, sizeof(base), "%s/devices/system/cpu/cpu0/cpufreq", mgr->sysfs_root);
    if (bn <= 0 || (size_t)bn >= sizeof(base)) {
        mgr->cpufreq = info;
        return 0;
    }

    char path[KIRA_POWER_PATH_MAX + 128];
    int n = 0;

    n = snprintf(path, sizeof(path), "%s/scaling_governor", base);
    if (n > 0 && (size_t)n < sizeof(path) &&
        kira_read_sysfs_str(path, info.governor, sizeof(info.governor)) &&
        info.governor[0] != '\0') {
        info.available = true;
    }

    n = snprintf(path, sizeof(path), "%s/scaling_available_governors", base);
    if (n > 0 && (size_t)n < sizeof(path)) {
        kira_read_sysfs_str(path, info.available_governors, sizeof(info.available_governors));
    }

    int64_t freq = 0;
    n = snprintf(path, sizeof(path), "%s/scaling_cur_freq", base);
    if (n > 0 && (size_t)n < sizeof(path) && kira_read_sysfs_i64(path, &freq) && freq > 0) {
        info.cur_freq_khz = (uint32_t)freq;
        info.available = true;
    }

    n = snprintf(path, sizeof(path), "%s/scaling_min_freq", base);
    if (n > 0 && (size_t)n < sizeof(path) && kira_read_sysfs_i64(path, &freq) && freq > 0) {
        info.min_freq_khz = (uint32_t)freq;
    }

    n = snprintf(path, sizeof(path), "%s/scaling_max_freq", base);
    if (n > 0 && (size_t)n < sizeof(path) && kira_read_sysfs_i64(path, &freq) && freq > 0) {
        info.max_freq_khz = (uint32_t)freq;
    }

    mgr->cpufreq = info;
    return 0;
}

int kira_power_probe_all(kira_power_mgr_t *mgr) {
    if (!mgr) {
        return -1;
    }
    kira_power_probe_battery(mgr);
    kira_power_probe_thermal(mgr);
    kira_power_probe_cpufreq(mgr);
    mgr->fallback_mode = (!mgr->battery.available &&
                          !mgr->thermal.available &&
                          !mgr->cpufreq.available);
    return 0;
}

kira_power_profile_spec_t kira_power_get_profile_spec(kira_power_profile_t profile) {
    kira_power_profile_spec_t spec;
    switch (profile) {
        case POWER_SAVER:
            spec.profile            = POWER_SAVER;
            spec.target_governor    = "powersave";
            spec.brightness_cap_pct = 60;
            spec.thermal_ceiling_mc = 75000;
            break;
        case GAME_MODE:
            spec.profile            = GAME_MODE;
            spec.target_governor    = "performance";
            spec.brightness_cap_pct = 100;
            spec.thermal_ceiling_mc = 95000;
            break;
        case BALANCED:
        default:
            spec.profile            = BALANCED;
            spec.target_governor    = "schedutil";
            spec.brightness_cap_pct = 85;
            spec.thermal_ceiling_mc = 85000;
            break;
    }
    return spec;
}

int kira_power_set_profile(kira_power_mgr_t *mgr, kira_power_profile_t profile) {
    if (!mgr) {
        return -1;
    }
    if (profile != POWER_SAVER && profile != BALANCED && profile != GAME_MODE) {
        return -1;
    }
    mgr->requested_profile  = profile;
    mgr->thermal_throttled  = false;
    mgr->low_battery_forced = false;
    kira_apply_profile_transition(mgr, profile);
    return 0;
}

int kira_power_evaluate_policy(kira_power_mgr_t *mgr) {
    if (!mgr) {
        return -1;
    }

    kira_power_profile_t target = mgr->requested_profile;
    bool thermal_override = false;
    bool battery_override = false;

    /* 1. Thermal safety checks */
    if (mgr->thermal.available) {
        if (mgr->thermal.max_temp_mc >= KIRA_THERMAL_CRITICAL_MC) {
            target = POWER_SAVER;
            thermal_override = true;
        } else if (mgr->thermal.max_temp_mc >= KIRA_THERMAL_HOT_MC) {
            if (target == GAME_MODE) {
                target = BALANCED;
                thermal_override = true;
            }
        } else if (mgr->thermal_throttled &&
                   mgr->thermal.max_temp_mc > KIRA_THERMAL_RECOVER_MC) {
            /* Hold throttled state until temperature drops below hysteresis threshold */
            target = mgr->active_profile;
            thermal_override = true;
        }
    }

    /* 2. Low-battery protection (overrides GAME_MODE/BALANCED when unplugged) */
    if (mgr->battery.battery_present && !mgr->battery.ac_online &&
        mgr->battery.capacity_pct >= 0) {
        if (mgr->battery.capacity_pct <= KIRA_BATTERY_LOW_PCT) {
            target = POWER_SAVER;
            battery_override = true;
        } else if (mgr->low_battery_forced &&
                   mgr->battery.capacity_pct < KIRA_BATTERY_RECOVER_PCT) {
            target = POWER_SAVER;
            battery_override = true;
        }
    }

    mgr->thermal_throttled  = thermal_override;
    mgr->low_battery_forced = battery_override;

    if (target != mgr->active_profile) {
        kira_apply_profile_transition(mgr, target);
    }
    return 0;
}

const char *kira_power_profile_name(kira_power_profile_t profile) {
    switch (profile) {
        case POWER_SAVER: return "POWER_SAVER";
        case BALANCED:    return "BALANCED";
        case GAME_MODE:   return "GAME_MODE";
        default:          return "UNKNOWN";
    }
}

bool kira_power_profile_from_name(const char *name, kira_power_profile_t *out_profile) {
    if (!name || !out_profile) {
        return false;
    }
    if (kira_str_ieq(name, "POWER_SAVER") || kira_str_ieq(name, "power-saver")) {
        *out_profile = POWER_SAVER;
        return true;
    }
    if (kira_str_ieq(name, "BALANCED")) {
        *out_profile = BALANCED;
        return true;
    }
    if (kira_str_ieq(name, "GAME_MODE") || kira_str_ieq(name, "game-mode")) {
        *out_profile = GAME_MODE;
        return true;
    }
    return false;
}

const char *kira_thermal_state_name(kira_thermal_state_t state) {
    switch (state) {
        case KIRA_THERMAL_UNAVAILABLE: return "UNAVAILABLE";
        case KIRA_THERMAL_NORMAL:      return "NORMAL";
        case KIRA_THERMAL_WARM:        return "WARM";
        case KIRA_THERMAL_HOT:         return "HOT";
        case KIRA_THERMAL_CRITICAL:    return "CRITICAL";
        default:                       return "UNKNOWN";
    }
}

const char *kira_battery_status_name(kira_battery_status_t status) {
    switch (status) {
        case KIRA_BATTERY_STATUS_CHARGING:     return "Charging";
        case KIRA_BATTERY_STATUS_DISCHARGING:  return "Discharging";
        case KIRA_BATTERY_STATUS_NOT_CHARGING: return "Not charging";
        case KIRA_BATTERY_STATUS_FULL:         return "Full";
        case KIRA_BATTERY_STATUS_UNAVAILABLE:  return "Unavailable";
        case KIRA_BATTERY_STATUS_UNKNOWN:
        default:                               return "Unknown";
    }
}

int kira_power_format_status(const kira_power_mgr_t *mgr, char *buf, size_t cap) {
    if (!mgr || !buf || cap == 0) {
        return -1;
    }

    char batt_str[96];
    if (mgr->battery.battery_present && mgr->battery.capacity_pct >= 0) {
        snprintf(batt_str, sizeof(batt_str), "%d%% (%s, AC=%s)",
                 mgr->battery.capacity_pct,
                 mgr->battery.status_text,
                 mgr->battery.ac_online ? "online" : "offline");
    } else if (mgr->battery.ac_present) {
        snprintf(batt_str, sizeof(batt_str), "AC=%s (no battery)",
                 mgr->battery.ac_online ? "online" : "offline");
    } else {
        snprintf(batt_str, sizeof(batt_str), "fallback (AC=online)");
    }

    char therm_str[64];
    if (mgr->thermal.available) {
        int32_t whole = mgr->thermal.max_temp_mc / 1000;
        int32_t frac  = abs(mgr->thermal.max_temp_mc % 1000) / 100;
        snprintf(therm_str, sizeof(therm_str), "%d.%dC (%s, %zu zones)",
                 whole, frac, kira_thermal_state_name(mgr->thermal.state),
                 mgr->thermal.zone_count);
    } else {
        snprintf(therm_str, sizeof(therm_str), "unavailable");
    }

    char cpu_str[96];
    if (mgr->cpufreq.available) {
        snprintf(cpu_str, sizeof(cpu_str), "gov=%s freq=%uMHz",
                 mgr->cpufreq.governor, mgr->cpufreq.cur_freq_khz / 1000U);
    } else {
        snprintf(cpu_str, sizeof(cpu_str), "gov=unavailable");
    }

    int n = snprintf(buf, cap,
                     "profile=%s(req=%s) fallback=%s battery=[%s] thermal=[%s] cpu=[%s]",
                     kira_power_profile_name(mgr->active_profile),
                     kira_power_profile_name(mgr->requested_profile),
                     mgr->fallback_mode ? "yes" : "no",
                     batt_str, therm_str, cpu_str);
    return (n >= 0 && (size_t)n < cap) ? n : -1;
}
