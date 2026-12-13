#include "kira_wifi.h"

#include <stdio.h>
#include <string.h>

/* --- Internal helpers --- */

static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0;
    while (n < max_len && s[n] != '\0') {
        n++;
    }
    return n;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool bssid_is_zero(const uint8_t bssid[KIRA_WIFI_BSSID_LEN]) {
    for (size_t i = 0; i < KIRA_WIFI_BSSID_LEN; i++) {
        if (bssid[i] != 0) {
            return false;
        }
    }
    return true;
}

static bool is_valid_hex_psk(const char *s, size_t len) {
    if (len != 64) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (hex_nibble(s[i]) < 0) {
            return false;
        }
    }
    return true;
}

static int find_best_matching_profile(const kira_wifi_engine_t *eng,
                                      const kira_wifi_ap_t *ap) {
    int best_idx = -1;
    int32_t best_prio = INT32_MIN;

    for (size_t i = 0; i < eng->profile_count; i++) {
        const kira_wifi_profile_t *p = &eng->profiles[i];
        if (!kira_wifi_profile_matches_ap(p, ap)) {
            continue;
        }
        if (best_idx < 0 || p->priority > best_prio ||
            (p->priority == best_prio && p->security > eng->profiles[best_idx].security)) {
            best_idx = (int)i;
            best_prio = p->priority;
        }
    }
    return best_idx;
}

static int compare_ranked_aps(const kira_wifi_ranked_ap_t *a,
                              const kira_wifi_ranked_ap_t *b) {
    if (a->score != b->score) {
        return (a->score > b->score) ? -1 : 1;
    }
    if (a->ap.security != b->ap.security) {
        return (a->ap.security > b->ap.security) ? -1 : 1;
    }
    if (a->ap.band != b->ap.band) {
        return (a->ap.band > b->ap.band) ? -1 : 1;
    }
    if (a->ap.rssi_dbm != b->ap.rssi_dbm) {
        return (a->ap.rssi_dbm > b->ap.rssi_dbm) ? -1 : 1;
    }
    return memcmp(a->ap.bssid, b->ap.bssid, KIRA_WIFI_BSSID_LEN);
}

/* --- Classification & Conversion Helpers --- */

kira_wifi_band_t kira_wifi_freq_to_band(uint32_t freq_mhz) {
    if (freq_mhz >= 2412 && freq_mhz <= 2484) {
        return KIRA_WIFI_BAND_2GHZ;
    }
    if (freq_mhz >= 5150 && freq_mhz <= 5895) {
        return KIRA_WIFI_BAND_5GHZ;
    }
    if (freq_mhz >= 5925 && freq_mhz <= 7125) {
        return KIRA_WIFI_BAND_6GHZ;
    }
    return KIRA_WIFI_BAND_UNKNOWN;
}

uint16_t kira_wifi_freq_to_channel(uint32_t freq_mhz) {
    if (freq_mhz == 2484) {
        return 14;
    }
    if (freq_mhz >= 2412 && freq_mhz <= 2472 && ((freq_mhz - 2407) % 5 == 0)) {
        return (uint16_t)((freq_mhz - 2407) / 5);
    }
    if (freq_mhz >= 5150 && freq_mhz <= 5895 && ((freq_mhz - 5000) % 5 == 0)) {
        return (uint16_t)((freq_mhz - 5000) / 5);
    }
    if (freq_mhz == 5935) {
        return 2; /* IEEE 802.11ax 6 GHz channel 2 special case */
    }
    if (freq_mhz >= 5955 && freq_mhz <= 7115 && ((freq_mhz - 5950) % 5 == 0)) {
        return (uint16_t)((freq_mhz - 5950) / 5);
    }
    return 0;
}

uint8_t kira_wifi_rssi_to_bars(int32_t rssi_dbm) {
    if (rssi_dbm >= -55) {
        return 4;
    }
    if (rssi_dbm >= -67) {
        return 3;
    }
    if (rssi_dbm >= -76) {
        return 2;
    }
    if (rssi_dbm >= -85) {
        return 1;
    }
    return 0;
}

const char *kira_wifi_band_name(kira_wifi_band_t band) {
    switch (band) {
        case KIRA_WIFI_BAND_2GHZ: return "2.4 GHz";
        case KIRA_WIFI_BAND_5GHZ: return "5 GHz";
        case KIRA_WIFI_BAND_6GHZ: return "6 GHz";
        default:                  return "Unknown";
    }
}

const char *kira_wifi_security_name(kira_wifi_security_t sec) {
    switch (sec) {
        case KIRA_WIFI_SEC_OPEN:     return "OPEN";
        case KIRA_WIFI_SEC_WPA2:     return "WPA2";
        case KIRA_WIFI_SEC_WPA3_SAE: return "WPA3-SAE";
        default:                     return "UNKNOWN";
    }
}

const char *kira_wifi_phy_name(kira_wifi_phy_t phy) {
    switch (phy) {
        case KIRA_WIFI_PHY_LEGACY: return "802.11a/b/g";
        case KIRA_WIFI_PHY_WIFI4:  return "Wi-Fi 4";
        case KIRA_WIFI_PHY_WIFI5:  return "Wi-Fi 5";
        case KIRA_WIFI_PHY_WIFI6:  return "Wi-Fi 6";
        case KIRA_WIFI_PHY_WIFI6E: return "Wi-Fi 6E";
        case KIRA_WIFI_PHY_WIFI7:  return "Wi-Fi 7";
        default:                   return "Unknown";
    }
}

int kira_wifi_format_bssid(const uint8_t bssid[KIRA_WIFI_BSSID_LEN],
                           char *buf,
                           size_t cap) {
    if (!bssid || !buf || cap < KIRA_WIFI_BSSID_STR_LEN) {
        return -1;
    }
    int n = snprintf(buf, cap, "%02X:%02X:%02X:%02X:%02X:%02X",
                     bssid[0], bssid[1], bssid[2],
                     bssid[3], bssid[4], bssid[5]);
    if (n != 17) {
        return -1;
    }
    return n;
}

int kira_wifi_parse_bssid(const char *str,
                          uint8_t out_bssid[KIRA_WIFI_BSSID_LEN]) {
    if (!str || !out_bssid) {
        return -1;
    }
    if (strlen(str) != 17) {
        return -1;
    }
    uint8_t tmp[KIRA_WIFI_BSSID_LEN];
    for (size_t i = 0; i < KIRA_WIFI_BSSID_LEN; i++) {
        size_t pos = i * 3;
        int hi = hex_nibble(str[pos]);
        int lo = hex_nibble(str[pos + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        if (i < 5 && str[pos + 2] != ':') {
            return -1;
        }
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    memcpy(out_bssid, tmp, KIRA_WIFI_BSSID_LEN);
    return 0;
}

int kira_wifi_format_ap_summary(const kira_wifi_ap_t *ap,
                                char *buf,
                                size_t cap) {
    if (!ap || !buf || cap == 0) {
        return -1;
    }
    char bssid_str[KIRA_WIFI_BSSID_STR_LEN];
    if (kira_wifi_format_bssid(ap->bssid, bssid_str, sizeof(bssid_str)) < 0) {
        return -1;
    }
    const char *ssid_disp = (ap->ssid[0] != '\0') ? ap->ssid : "<hidden>";
    int n = snprintf(buf, cap, "%s [%s] %s ch%u (%u MHz) %d dBm (%u/4) %s %s",
                     ssid_disp,
                     bssid_str,
                     kira_wifi_band_name(ap->band),
                     (unsigned)ap->channel,
                     (unsigned)ap->freq_mhz,
                     (int)ap->rssi_dbm,
                     (unsigned)ap->signal_bars,
                     kira_wifi_security_name(ap->security),
                     kira_wifi_phy_name(ap->phy));
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

/* --- Engine Lifecycle & Scan Management --- */

int kira_wifi_init(kira_wifi_engine_t *eng) {
    if (!eng) {
        return -1;
    }
    memset(eng, 0, sizeof(*eng));
    return 0;
}

void kira_wifi_scan_clear(kira_wifi_engine_t *eng) {
    if (!eng) {
        return;
    }
    eng->scan_count = 0;
    memset(eng->scan_aps, 0, sizeof(eng->scan_aps));
}

int kira_wifi_scan_upsert(kira_wifi_engine_t *eng, const kira_wifi_ap_t *ap) {
    if (!eng || !ap) {
        return -1;
    }
    if (bssid_is_zero(ap->bssid)) {
        return -1;
    }
    if (!ap->hidden && ap->ssid[0] == '\0') {
        return -1;
    }

    kira_wifi_band_t band = kira_wifi_freq_to_band(ap->freq_mhz);
    if (band == KIRA_WIFI_BAND_UNKNOWN) {
        return -1;
    }

    kira_wifi_ap_t normalized = *ap;
    normalized.ssid[KIRA_WIFI_MAX_SSID_LEN] = '\0';
    normalized.band = band;
    normalized.channel = kira_wifi_freq_to_channel(ap->freq_mhz);
    normalized.signal_bars = kira_wifi_rssi_to_bars(ap->rssi_dbm);

    /* Default channel width to 20 MHz if caller left it 0 */
    if (normalized.channel_width_mhz == 0) {
        normalized.channel_width_mhz = 20;
    }

    /* 6 GHz mandates at least Wi-Fi 6E PHY if not specified as Wi-Fi 7 */
    if (band == KIRA_WIFI_BAND_6GHZ && normalized.phy < KIRA_WIFI_PHY_WIFI6E) {
        normalized.phy = KIRA_WIFI_PHY_WIFI6E;
    }

    /* Update existing entry with matching BSSID */
    for (size_t i = 0; i < eng->scan_count; i++) {
        if (memcmp(eng->scan_aps[i].bssid, normalized.bssid, KIRA_WIFI_BSSID_LEN) == 0) {
            eng->scan_aps[i] = normalized;
            return 0;
        }
    }

    if (eng->scan_count >= KIRA_WIFI_MAX_SCAN_APS) {
        return -1;
    }

    eng->scan_aps[eng->scan_count++] = normalized;
    return 0;
}

/* --- WPA3 / Saved Profile Management --- */

bool kira_wifi_profile_validate(const kira_wifi_profile_t *prof) {
    if (!prof) {
        return false;
    }
    size_t ssid_len = bounded_strlen(prof->ssid, KIRA_WIFI_MAX_SSID_LEN + 1);
    if (ssid_len == 0 || ssid_len > KIRA_WIFI_MAX_SSID_LEN) {
        return false;
    }

    size_t psk_len = bounded_strlen(prof->passphrase, KIRA_WIFI_MAX_PSK_LEN + 1);
    if (psk_len > KIRA_WIFI_MAX_PSK_LEN) {
        return false;
    }

    switch (prof->security) {
        case KIRA_WIFI_SEC_OPEN:
            return psk_len == 0;
        case KIRA_WIFI_SEC_WPA2:
            if (psk_len == 64) {
                return is_valid_hex_psk(prof->passphrase, psk_len);
            }
            if (psk_len < 8 || psk_len > 63) {
                return false;
            }
            for (size_t i = 0; i < psk_len; i++) {
                unsigned char ch = (unsigned char)prof->passphrase[i];
                if (ch < 32 || ch > 126) {
                    return false;
                }
            }
            return true;
        case KIRA_WIFI_SEC_WPA3_SAE:
            if (psk_len < 8 || psk_len > KIRA_WIFI_MAX_PSK_LEN) {
                return false;
            }
            for (size_t i = 0; i < psk_len; i++) {
                unsigned char ch = (unsigned char)prof->passphrase[i];
                if (ch < 32 || ch > 126) {
                    return false;
                }
            }
            return true;
        default:
            return false;
    }
}

int kira_wifi_profile_add(kira_wifi_engine_t *eng, const kira_wifi_profile_t *prof) {
    if (!eng || !kira_wifi_profile_validate(prof)) {
        return -1;
    }

    kira_wifi_profile_t clean = *prof;
    clean.ssid[KIRA_WIFI_MAX_SSID_LEN] = '\0';
    clean.passphrase[KIRA_WIFI_MAX_PSK_LEN] = '\0';

    /* Update existing profile with same SSID and security */
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, clean.ssid) == 0 &&
            eng->profiles[i].security == clean.security) {
            eng->profiles[i] = clean;
            return 0;
        }
    }

    if (eng->profile_count >= KIRA_WIFI_MAX_PROFILES) {
        return -1;
    }

    eng->profiles[eng->profile_count++] = clean;
    return 0;
}

int kira_wifi_profile_remove(kira_wifi_engine_t *eng, const char *ssid) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return -1;
    }
    int removed = 0;
    size_t dst = 0;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            removed++;
        } else {
            if (dst != i) {
                eng->profiles[dst] = eng->profiles[i];
            }
            dst++;
        }
    }
    if (dst < eng->profile_count) {
        memset(&eng->profiles[dst], 0,
               (eng->profile_count - dst) * sizeof(eng->profiles[0]));
    }
    eng->profile_count = dst;
    return removed;
}

const kira_wifi_profile_t *kira_wifi_profile_find(const kira_wifi_engine_t *eng,
                                                  const char *ssid) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return NULL;
    }
    const kira_wifi_profile_t *best = NULL;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            if (!best || eng->profiles[i].priority > best->priority ||
                (eng->profiles[i].priority == best->priority &&
                 eng->profiles[i].security > best->security)) {
                best = &eng->profiles[i];
            }
        }
    }
    return best;
}

int kira_wifi_profile_set_priority(kira_wifi_engine_t *eng,
                                   const char *ssid,
                                   int32_t priority) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return -1;
    }
    bool found = false;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            eng->profiles[i].priority = priority;
            found = true;
        }
    }
    return found ? 0 : -1;
}

int kira_wifi_profile_set_autoconnect(kira_wifi_engine_t *eng,
                                      const char *ssid,
                                      bool enabled) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return -1;
    }
    bool found = false;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            eng->profiles[i].auto_connect = enabled;
            found = true;
        }
    }
    return found ? 0 : -1;
}

int kira_wifi_profile_record_failure(kira_wifi_engine_t *eng, const char *ssid) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return -1;
    }
    bool found = false;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            if (eng->profiles[i].auth_failures < UINT32_MAX) {
                eng->profiles[i].auth_failures++;
            }
            found = true;
        }
    }
    return found ? 0 : -1;
}

int kira_wifi_profile_reset_failures(kira_wifi_engine_t *eng, const char *ssid) {
    if (!eng || !ssid || ssid[0] == '\0') {
        return -1;
    }
    bool found = false;
    for (size_t i = 0; i < eng->profile_count; i++) {
        if (strcmp(eng->profiles[i].ssid, ssid) == 0) {
            eng->profiles[i].auth_failures = 0;
            found = true;
        }
    }
    return found ? 0 : -1;
}

bool kira_wifi_profile_matches_ap(const kira_wifi_profile_t *prof,
                                  const kira_wifi_ap_t *ap) {
    if (!prof || !ap) {
        return false;
    }
    if (strcmp(prof->ssid, ap->ssid) != 0) {
        return false;
    }
    if (prof->has_pinned_bssid &&
        memcmp(prof->pinned_bssid, ap->bssid, KIRA_WIFI_BSSID_LEN) != 0) {
        return false;
    }

    /* Security compatibility:
     * - Exact match always allowed.
     * - Upgrading a saved WPA2 profile to WPA3-SAE is allowed (same passphrase).
     * - Downgrading WPA3-SAE -> WPA2 is blocked unless allow_downgrade is true.
     * - OPEN never matches WPA2/WPA3 and encrypted profiles never downgrade to OPEN. */
    if (prof->security == ap->security) {
        return true;
    }
    if (prof->security == KIRA_WIFI_SEC_WPA2 && ap->security == KIRA_WIFI_SEC_WPA3_SAE) {
        return true;
    }
    if (prof->security == KIRA_WIFI_SEC_WPA3_SAE && ap->security == KIRA_WIFI_SEC_WPA2) {
        return prof->allow_downgrade;
    }
    return false;
}

/* --- Scoring, Ranking & Auto-Connect Selection --- */

int32_t kira_wifi_score_ap(const kira_wifi_ap_t *ap,
                           const kira_wifi_profile_t *prof) {
    if (!ap) {
        return INT32_MIN;
    }

    int32_t score = 0;

    /* 1. Security preference: WPA3-SAE > WPA2 > OPEN */
    switch (ap->security) {
        case KIRA_WIFI_SEC_WPA3_SAE: score += 300; break;
        case KIRA_WIFI_SEC_WPA2:     score += 150; break;
        case KIRA_WIFI_SEC_OPEN:     score += 0;   break;
        default:                     score -= 100; break;
    }

    /* 2. Band preference: 6 GHz > 5 GHz > 2.4 GHz */
    kira_wifi_band_t band = (ap->band != KIRA_WIFI_BAND_UNKNOWN)
                                ? ap->band
                                : kira_wifi_freq_to_band(ap->freq_mhz);
    switch (band) {
        case KIRA_WIFI_BAND_6GHZ: score += 220; break;
        case KIRA_WIFI_BAND_5GHZ: score += 180; break;
        case KIRA_WIFI_BAND_2GHZ: score += 60;  break;
        default:                  score -= 200; break;
    }

    /* 3. Wi-Fi generation & channel width bonus */
    switch (ap->phy) {
        case KIRA_WIFI_PHY_WIFI7:  score += 60; break;
        case KIRA_WIFI_PHY_WIFI6E: score += 45; break;
        case KIRA_WIFI_PHY_WIFI6:  score += 30; break;
        case KIRA_WIFI_PHY_WIFI5:  score += 15; break;
        case KIRA_WIFI_PHY_WIFI4:  score += 5;  break;
        default:                   break;
    }
    if (ap->phy == KIRA_WIFI_PHY_WIFI7 && ap->mlo_capable) {
        score += 20;
    }
    if (ap->channel_width_mhz >= 320) {
        score += 30;
    } else if (ap->channel_width_mhz >= 160) {
        score += 20;
    } else if (ap->channel_width_mhz >= 80) {
        score += 12;
    } else if (ap->channel_width_mhz >= 40) {
        score += 6;
    }

    /* 4. RSSI contribution: clamped to [-100, -30], 6 pts per dBm (0..420) */
    int32_t clamped_rssi = ap->rssi_dbm;
    if (clamped_rssi < -100) {
        clamped_rssi = -100;
    } else if (clamped_rssi > -30) {
        clamped_rssi = -30;
    }
    score += (clamped_rssi + 100) * 6;

    /* Heavy penalty for unusable signal (< -85 dBm / 0 bars) */
    if (ap->rssi_dbm < -85) {
        score -= 400;
    }

    /* 5. Saved profile priority weighting */
    if (prof) {
        int32_t prio = prof->priority;
        if (prio < -1000) {
            prio = -1000;
        } else if (prio > 1000) {
            prio = 1000;
        }
        score += prio * 20;

        /* Pinned BSSID bonus */
        if (prof->has_pinned_bssid &&
            memcmp(prof->pinned_bssid, ap->bssid, KIRA_WIFI_BSSID_LEN) == 0) {
            score += 100;
        }
    }

    return score;
}

size_t kira_wifi_rank_scan(const kira_wifi_engine_t *eng,
                           kira_wifi_ranked_ap_t *out,
                           size_t max_out) {
    if (!eng || !out || max_out == 0 || eng->scan_count == 0) {
        return 0;
    }

    kira_wifi_ranked_ap_t ranked[KIRA_WIFI_MAX_SCAN_APS];
    size_t count = eng->scan_count;

    for (size_t i = 0; i < count; i++) {
        const kira_wifi_ap_t *ap = &eng->scan_aps[i];
        int prof_idx = find_best_matching_profile(eng, ap);
        const kira_wifi_profile_t *prof = (prof_idx >= 0) ? &eng->profiles[prof_idx] : NULL;

        ranked[i].ap = *ap;
        ranked[i].has_profile = (prof != NULL);
        ranked[i].profile_index = prof_idx;
        ranked[i].score = kira_wifi_score_ap(ap, prof);
        ranked[i].eligible_autoconnect =
            (prof != NULL) &&
            prof->auto_connect &&
            (prof->auth_failures < KIRA_WIFI_MAX_AUTH_FAILURES) &&
            (ap->rssi_dbm >= KIRA_WIFI_MIN_CONNECT_RSSI);
    }

    /* Deterministic insertion sort (N <= 128) */
    for (size_t i = 1; i < count; i++) {
        kira_wifi_ranked_ap_t key = ranked[i];
        size_t j = i;
        while (j > 0 && compare_ranked_aps(&key, &ranked[j - 1]) < 0) {
            ranked[j] = ranked[j - 1];
            j--;
        }
        ranked[j] = key;
    }

    size_t to_copy = (count < max_out) ? count : max_out;
    memcpy(out, ranked, to_copy * sizeof(out[0]));
    return to_copy;
}

int kira_wifi_select_best_autoconnect(const kira_wifi_engine_t *eng,
                                      kira_wifi_ranked_ap_t *out) {
    if (!eng || !out || eng->scan_count == 0) {
        return -1;
    }

    kira_wifi_ranked_ap_t ranked[KIRA_WIFI_MAX_SCAN_APS];
    size_t n = kira_wifi_rank_scan(eng, ranked, KIRA_WIFI_MAX_SCAN_APS);
    for (size_t i = 0; i < n; i++) {
        if (ranked[i].eligible_autoconnect) {
            *out = ranked[i];
            return 0;
        }
    }
    return -1;
}

int kira_wifi_roam_check(const kira_wifi_engine_t *eng,
                         const uint8_t current_bssid[KIRA_WIFI_BSSID_LEN],
                         kira_wifi_ranked_ap_t *out_target) {
    if (!eng || !current_bssid || !out_target || eng->scan_count == 0) {
        return -1;
    }

    kira_wifi_ranked_ap_t ranked[KIRA_WIFI_MAX_SCAN_APS];
    size_t n = kira_wifi_rank_scan(eng, ranked, KIRA_WIFI_MAX_SCAN_APS);

    int cur_idx = -1;
    int best_idx = -1;

    for (size_t i = 0; i < n; i++) {
        if (cur_idx < 0 &&
            memcmp(ranked[i].ap.bssid, current_bssid, KIRA_WIFI_BSSID_LEN) == 0) {
            cur_idx = (int)i;
        }
        if (best_idx < 0 && ranked[i].eligible_autoconnect) {
            best_idx = (int)i;
        }
    }

    if (best_idx < 0) {
        return -1;
    }

    /* If current BSSID vanished from scan, roam immediately to best eligible AP */
    if (cur_idx < 0) {
        *out_target = ranked[best_idx];
        return 0;
    }

    if (best_idx == cur_idx) {
        return -1;
    }

    if (ranked[best_idx].score >= ranked[cur_idx].score + KIRA_WIFI_ROAM_HYSTERESIS) {
        *out_target = ranked[best_idx];
        return 0;
    }

    return -1;
}
