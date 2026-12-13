#include "kira_wifi.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static kira_wifi_ap_t make_ap(const char *ssid,
                              const char *bssid_str,
                              uint32_t freq_mhz,
                              int32_t rssi_dbm,
                              kira_wifi_security_t sec,
                              kira_wifi_phy_t phy,
                              uint16_t width_mhz,
                              bool mlo) {
    kira_wifi_ap_t ap;
    memset(&ap, 0, sizeof(ap));
    if (ssid) {
        snprintf(ap.ssid, sizeof(ap.ssid), "%s", ssid);
    }
    assert(kira_wifi_parse_bssid(bssid_str, ap.bssid) == 0);
    ap.freq_mhz = freq_mhz;
    ap.rssi_dbm = rssi_dbm;
    ap.security = sec;
    ap.phy = phy;
    ap.channel_width_mhz = width_mhz;
    ap.mlo_capable = mlo;
    ap.last_seen_ms = 1000;
    return ap;
}

static kira_wifi_profile_t make_profile(const char *ssid,
                                        kira_wifi_security_t sec,
                                        const char *passphrase,
                                        int32_t priority,
                                        bool auto_connect) {
    kira_wifi_profile_t p;
    memset(&p, 0, sizeof(p));
    snprintf(p.ssid, sizeof(p.ssid), "%s", ssid);
    p.security = sec;
    if (passphrase) {
        snprintf(p.passphrase, sizeof(p.passphrase), "%s", passphrase);
    }
    p.priority = priority;
    p.auto_connect = auto_connect;
    return p;
}

static void test_freq_band_channel_and_bars(void) {
    /* 2.4 GHz */
    assert(kira_wifi_freq_to_band(2412) == KIRA_WIFI_BAND_2GHZ);
    assert(kira_wifi_freq_to_channel(2412) == 1);
    assert(kira_wifi_freq_to_channel(2437) == 6);
    assert(kira_wifi_freq_to_channel(2462) == 11);
    assert(kira_wifi_freq_to_channel(2484) == 14);

    /* 5 GHz */
    assert(kira_wifi_freq_to_band(5180) == KIRA_WIFI_BAND_5GHZ);
    assert(kira_wifi_freq_to_channel(5180) == 36);
    assert(kira_wifi_freq_to_channel(5745) == 149);
    assert(kira_wifi_freq_to_band(5885) == KIRA_WIFI_BAND_5GHZ);

    /* 6 GHz (Wi-Fi 6E / Wi-Fi 7) */
    assert(kira_wifi_freq_to_band(5935) == KIRA_WIFI_BAND_6GHZ);
    assert(kira_wifi_freq_to_channel(5935) == 2);
    assert(kira_wifi_freq_to_band(5955) == KIRA_WIFI_BAND_6GHZ);
    assert(kira_wifi_freq_to_channel(5955) == 1);
    assert(kira_wifi_freq_to_channel(6135) == 37);
    assert(kira_wifi_freq_to_channel(7115) == 233);

    /* Out of range */
    assert(kira_wifi_freq_to_band(900) == KIRA_WIFI_BAND_UNKNOWN);
    assert(kira_wifi_freq_to_band(5000) == KIRA_WIFI_BAND_UNKNOWN);
    assert(kira_wifi_freq_to_channel(5000) == 0);

    /* RSSI dBm -> 0..4 signal bars */
    assert(kira_wifi_rssi_to_bars(-35) == 4);
    assert(kira_wifi_rssi_to_bars(-55) == 4);
    assert(kira_wifi_rssi_to_bars(-56) == 3);
    assert(kira_wifi_rssi_to_bars(-67) == 3);
    assert(kira_wifi_rssi_to_bars(-68) == 2);
    assert(kira_wifi_rssi_to_bars(-76) == 2);
    assert(kira_wifi_rssi_to_bars(-77) == 1);
    assert(kira_wifi_rssi_to_bars(-85) == 1);
    assert(kira_wifi_rssi_to_bars(-86) == 0);
    assert(kira_wifi_rssi_to_bars(-105) == 0);

    /* BSSID parsing & formatting */
    uint8_t mac[KIRA_WIFI_BSSID_LEN];
    char mac_str[KIRA_WIFI_BSSID_STR_LEN];
    assert(kira_wifi_parse_bssid("aa:bb:cc:11:22:ff", mac) == 0);
    assert(kira_wifi_format_bssid(mac, mac_str, sizeof(mac_str)) == 17);
    assert(strcmp(mac_str, "AA:BB:CC:11:22:FF") == 0);
    assert(kira_wifi_parse_bssid("invalid-mac", mac) == -1);
    assert(kira_wifi_parse_bssid("AA-BB-CC-DD-EE-FF", mac) == -1);

    printf("  [PASS] freq -> band/channel, RSSI -> bars, BSSID codec\n");
}

static void test_scan_upsert_and_dedup(void) {
    kira_wifi_engine_t eng;
    assert(kira_wifi_init(&eng) == 0);

    kira_wifi_ap_t ap1 = make_ap("KiraLab-6E", "00:11:22:33:44:55", 6135, -62,
                                 KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_LEGACY, 160, false);
    assert(kira_wifi_scan_upsert(&eng, &ap1) == 0);
    assert(eng.scan_count == 1);
    assert(eng.scan_aps[0].band == KIRA_WIFI_BAND_6GHZ);
    assert(eng.scan_aps[0].channel == 37);
    assert(eng.scan_aps[0].signal_bars == 3);
    /* 6 GHz auto-promotes unset/legacy PHY to Wi-Fi 6E */
    assert(eng.scan_aps[0].phy == KIRA_WIFI_PHY_WIFI6E);

    /* Upsert same BSSID updates RSSI in place */
    ap1.rssi_dbm = -48;
    assert(kira_wifi_scan_upsert(&eng, &ap1) == 0);
    assert(eng.scan_count == 1);
    assert(eng.scan_aps[0].rssi_dbm == -48);
    assert(eng.scan_aps[0].signal_bars == 4);

    /* Summary formatting */
    char summary[256];
    int len = kira_wifi_format_ap_summary(&eng.scan_aps[0], summary, sizeof(summary));
    assert(len > 0);
    assert(strstr(summary, "KiraLab-6E") != NULL);
    assert(strstr(summary, "6 GHz") != NULL);
    assert(strstr(summary, "WPA3-SAE") != NULL);
    assert(strstr(summary, "4/4") != NULL);

    /* Invalid zero BSSID rejected */
    kira_wifi_ap_t bad = ap1;
    memset(bad.bssid, 0, sizeof(bad.bssid));
    assert(kira_wifi_scan_upsert(&eng, &bad) == -1);

    kira_wifi_scan_clear(&eng);
    assert(eng.scan_count == 0);

    printf("  [PASS] scan upsert, BSSID dedup, summary formatting\n");
}

static void test_profile_validation_and_wpa3_anti_downgrade(void) {
    kira_wifi_engine_t eng;
    assert(kira_wifi_init(&eng) == 0);

    /* Valid OPEN profile */
    kira_wifi_profile_t p_open = make_profile("CafeFree", KIRA_WIFI_SEC_OPEN, "", 10, true);
    assert(kira_wifi_profile_validate(&p_open));
    assert(kira_wifi_profile_add(&eng, &p_open) == 0);

    /* OPEN with non-empty passphrase must fail */
    kira_wifi_profile_t p_open_bad = make_profile("CafeBad", KIRA_WIFI_SEC_OPEN, "secret123", 10, true);
    assert(!kira_wifi_profile_validate(&p_open_bad));
    assert(kira_wifi_profile_add(&eng, &p_open_bad) == -1);

    /* WPA3-SAE with short passphrase (<8) must fail */
    kira_wifi_profile_t p_short = make_profile("Home6E", KIRA_WIFI_SEC_WPA3_SAE, "1234567", 50, true);
    assert(!kira_wifi_profile_validate(&p_short));

    /* Valid WPA3-SAE profile */
    kira_wifi_profile_t p_wpa3 = make_profile("Home6E", KIRA_WIFI_SEC_WPA3_SAE, "SuperSecureWPA3!", 50, true);
    assert(kira_wifi_profile_add(&eng, &p_wpa3) == 0);

    /* Anti-downgrade check: rogue WPA2 or OPEN AP with same SSID must NOT match WPA3 profile */
    kira_wifi_ap_t ap_wpa3 = make_ap("Home6E", "AA:00:00:00:00:01", 6135, -58,
                                     KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI6E, 160, false);
    kira_wifi_ap_t ap_rogue_wpa2 = make_ap("Home6E", "AA:00:00:00:00:02", 5180, -40,
                                           KIRA_WIFI_SEC_WPA2, KIRA_WIFI_PHY_WIFI6, 80, false);
    kira_wifi_ap_t ap_rogue_open = make_ap("Home6E", "AA:00:00:00:00:03", 2437, -35,
                                           KIRA_WIFI_SEC_OPEN, KIRA_WIFI_PHY_WIFI4, 20, false);

    assert(kira_wifi_profile_matches_ap(&p_wpa3, &ap_wpa3));
    assert(!kira_wifi_profile_matches_ap(&p_wpa3, &ap_rogue_wpa2));
    assert(!kira_wifi_profile_matches_ap(&p_wpa3, &ap_rogue_open));

    /* When allow_downgrade is explicitly enabled, WPA2 is allowed, but OPEN is still blocked */
    p_wpa3.allow_downgrade = true;
    assert(kira_wifi_profile_matches_ap(&p_wpa3, &ap_rogue_wpa2));
    assert(!kira_wifi_profile_matches_ap(&p_wpa3, &ap_rogue_open));

    /* Profile priority update & removal */
    assert(kira_wifi_profile_set_priority(&eng, "Home6E", 90) == 0);
    const kira_wifi_profile_t *found = kira_wifi_profile_find(&eng, "Home6E");
    assert(found != NULL && found->priority == 90);
    assert(kira_wifi_profile_remove(&eng, "CafeFree") == 1);
    assert(kira_wifi_profile_find(&eng, "CafeFree") == NULL);

    printf("  [PASS] profile validation & WPA3 anti-downgrade protection\n");
}

static void test_ranking_band_security_rssi_and_autoconnect(void) {
    kira_wifi_engine_t eng;
    assert(kira_wifi_init(&eng) == 0);

    /* Save a single enterprise/home WPA3 profile */
    kira_wifi_profile_t p_home = make_profile("KiraMesh", KIRA_WIFI_SEC_WPA3_SAE, "KiraMeshPass2026", 50, true);
    assert(kira_wifi_profile_add(&eng, &p_home) == 0);

    /* Same SSID across 2.4 GHz, 5 GHz, and 6 GHz Wi-Fi 7 */
    kira_wifi_ap_t ap_24 = make_ap("KiraMesh", "10:00:00:00:00:01", 2437, -50,
                                   KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI6, 40, false);
    kira_wifi_ap_t ap_5  = make_ap("KiraMesh", "10:00:00:00:00:02", 5180, -55,
                                   KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI6, 80, false);
    kira_wifi_ap_t ap_6  = make_ap("KiraMesh", "10:00:00:00:00:03", 6135, -56,
                                   KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI7, 320, true);
    /* Weak unusable 6 GHz AP (-91 dBm) */
    kira_wifi_ap_t ap_6_dead = make_ap("KiraMesh", "10:00:00:00:00:04", 6535, -91,
                                       KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI7, 320, true);

    assert(kira_wifi_scan_upsert(&eng, &ap_24) == 0);
    assert(kira_wifi_scan_upsert(&eng, &ap_5) == 0);
    assert(kira_wifi_scan_upsert(&eng, &ap_6) == 0);
    assert(kira_wifi_scan_upsert(&eng, &ap_6_dead) == 0);

    kira_wifi_ranked_ap_t ranked[8];
    size_t n = kira_wifi_rank_scan(&eng, ranked, 8);
    assert(n == 4);

    /* Expected order: 6 GHz Wi-Fi 7 MLO (-56) > 5 GHz (-55) > 2.4 GHz (-50) > dead 6 GHz (-91) */
    assert(ranked[0].ap.band == KIRA_WIFI_BAND_6GHZ && ranked[0].ap.rssi_dbm == -56);
    assert(ranked[1].ap.band == KIRA_WIFI_BAND_5GHZ);
    assert(ranked[2].ap.band == KIRA_WIFI_BAND_2GHZ);
    assert(ranked[3].ap.rssi_dbm == -91);
    assert(!ranked[3].eligible_autoconnect);

    kira_wifi_ranked_ap_t best;
    assert(kira_wifi_select_best_autoconnect(&eng, &best) == 0);
    assert(memcmp(best.ap.bssid, ap_6.bssid, KIRA_WIFI_BSSID_LEN) == 0);

    /* Security preference test (unprofiled APs at identical band & RSSI) */
    kira_wifi_ap_t sec_open = make_ap("Pub", "20:00:00:00:00:01", 5180, -60,
                                      KIRA_WIFI_SEC_OPEN, KIRA_WIFI_PHY_WIFI6, 80, false);
    kira_wifi_ap_t sec_wpa2 = make_ap("Pub", "20:00:00:00:00:02", 5180, -60,
                                      KIRA_WIFI_SEC_WPA2, KIRA_WIFI_PHY_WIFI6, 80, false);
    kira_wifi_ap_t sec_wpa3 = make_ap("Pub", "20:00:00:00:00:03", 5180, -60,
                                      KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI6, 80, false);
    assert(kira_wifi_score_ap(&sec_wpa3, NULL) > kira_wifi_score_ap(&sec_wpa2, NULL));
    assert(kira_wifi_score_ap(&sec_wpa2, NULL) > kira_wifi_score_ap(&sec_open, NULL));

    printf("  [PASS] AP ranking (6/5/2.4 GHz, WPA3 > WPA2 > OPEN, RSSI, dead-AP filter)\n");
}

static void test_priority_failures_and_roaming(void) {
    kira_wifi_engine_t eng;
    assert(kira_wifi_init(&eng) == 0);

    kira_wifi_profile_t p_work = make_profile("CorpNet", KIRA_WIFI_SEC_WPA3_SAE, "CorpSecret99!", 100, true);
    kira_wifi_profile_t p_guest = make_profile("GuestWiFi", KIRA_WIFI_SEC_OPEN, "", 10, true);
    assert(kira_wifi_profile_add(&eng, &p_work) == 0);
    assert(kira_wifi_profile_add(&eng, &p_guest) == 0);

    kira_wifi_ap_t ap_work = make_ap("CorpNet", "30:00:00:00:00:01", 5220, -66,
                                     KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI6, 80, false);
    kira_wifi_ap_t ap_guest = make_ap("GuestWiFi", "30:00:00:00:00:02", 5180, -45,
                                      KIRA_WIFI_SEC_OPEN, KIRA_WIFI_PHY_WIFI6, 80, false);
    assert(kira_wifi_scan_upsert(&eng, &ap_work) == 0);
    assert(kira_wifi_scan_upsert(&eng, &ap_guest) == 0);

    /* Higher-priority CorpNet wins over stronger GuestWiFi */
    kira_wifi_ranked_ap_t best;
    assert(kira_wifi_select_best_autoconnect(&eng, &best) == 0);
    assert(strcmp(best.ap.ssid, "CorpNet") == 0);

    /* After 3 consecutive auth failures, CorpNet backs off and GuestWiFi is selected */
    for (int i = 0; i < KIRA_WIFI_MAX_AUTH_FAILURES; i++) {
        assert(kira_wifi_profile_record_failure(&eng, "CorpNet") == 0);
    }
    assert(kira_wifi_select_best_autoconnect(&eng, &best) == 0);
    assert(strcmp(best.ap.ssid, "GuestWiFi") == 0);

    /* Reset failures -> CorpNet eligible again */
    assert(kira_wifi_profile_reset_failures(&eng, "CorpNet") == 0);
    assert(kira_wifi_select_best_autoconnect(&eng, &best) == 0);
    assert(strcmp(best.ap.ssid, "CorpNet") == 0);

    /* Roaming check: currently on weak 2.4 GHz CorpNet -> should roam to 5 GHz CorpNet */
    kira_wifi_ap_t ap_work_24 = make_ap("CorpNet", "30:00:00:00:00:09", 2412, -78,
                                        KIRA_WIFI_SEC_WPA3_SAE, KIRA_WIFI_PHY_WIFI4, 20, false);
    assert(kira_wifi_scan_upsert(&eng, &ap_work_24) == 0);

    kira_wifi_ranked_ap_t roam_target;
    assert(kira_wifi_roam_check(&eng, ap_work_24.bssid, &roam_target) == 0);
    assert(memcmp(roam_target.ap.bssid, ap_work.bssid, KIRA_WIFI_BSSID_LEN) == 0);

    /* Already on best AP -> no roam */
    assert(kira_wifi_roam_check(&eng, ap_work.bssid, &roam_target) == -1);

    /* Disable auto-connect on both -> no eligible AP */
    assert(kira_wifi_profile_set_autoconnect(&eng, "CorpNet", false) == 0);
    assert(kira_wifi_profile_set_autoconnect(&eng, "GuestWiFi", false) == 0);
    assert(kira_wifi_select_best_autoconnect(&eng, &best) == -1);

    printf("  [PASS] profile priority, auth-failure backoff, roaming hysteresis\n");
}

int main(void) {
    printf("=== KiraOS v1.8.0 Wi-Fi 6E/7 Scan Ranker & WPA3 Profile Engine Tests ===\n");
    test_freq_band_channel_and_bars();
    test_scan_upsert_and_dedup();
    test_profile_validation_and_wpa3_anti_downgrade();
    test_ranking_band_security_rssi_and_autoconnect();
    test_priority_failures_and_roaming();
    printf("All Wi-Fi 6E/7 & WPA3 profile tests passed!\n");
    return 0;
}
