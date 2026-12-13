#ifndef KIRA_WIFI_H
#define KIRA_WIFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Capacity & protocol limits (IEEE 802.11 / Wi-Fi 6E / Wi-Fi 7) */
#define KIRA_WIFI_MAX_SSID_LEN       32
#define KIRA_WIFI_MAX_PSK_LEN        64
#define KIRA_WIFI_BSSID_LEN          6
#define KIRA_WIFI_BSSID_STR_LEN      18 /* "AA:BB:CC:DD:EE:FF\0" */
#define KIRA_WIFI_MAX_SCAN_APS       128
#define KIRA_WIFI_MAX_PROFILES       64
#define KIRA_WIFI_MIN_CONNECT_RSSI   (-88)
#define KIRA_WIFI_MAX_AUTH_FAILURES  3
#define KIRA_WIFI_ROAM_HYSTERESIS    120

typedef enum {
    KIRA_WIFI_BAND_UNKNOWN = 0,
    KIRA_WIFI_BAND_2GHZ    = 1, /* 2412..2484 MHz (ch 1..14) */
    KIRA_WIFI_BAND_5GHZ    = 2, /* 5150..5895 MHz (ch 32..177) */
    KIRA_WIFI_BAND_6GHZ    = 3  /* 5925..7125 MHz (Wi-Fi 6E/7, ch 1..233) */
} kira_wifi_band_t;

typedef enum {
    KIRA_WIFI_SEC_OPEN     = 0, /* Unencrypted / Enhanced Open */
    KIRA_WIFI_SEC_WPA2     = 1, /* WPA2-Personal (PSK / CCMP) */
    KIRA_WIFI_SEC_WPA3_SAE = 2  /* WPA3-Personal (SAE / GCMP-256) */
} kira_wifi_security_t;

typedef enum {
    KIRA_WIFI_PHY_LEGACY = 0, /* 802.11a/b/g */
    KIRA_WIFI_PHY_WIFI4  = 1, /* 802.11n */
    KIRA_WIFI_PHY_WIFI5  = 2, /* 802.11ac */
    KIRA_WIFI_PHY_WIFI6  = 3, /* 802.11ax (2.4/5 GHz) */
    KIRA_WIFI_PHY_WIFI6E = 4, /* 802.11ax (6 GHz) */
    KIRA_WIFI_PHY_WIFI7  = 5  /* 802.11be (EHT / 320 MHz / MLO) */
} kira_wifi_phy_t;

typedef struct {
    char                 ssid[KIRA_WIFI_MAX_SSID_LEN + 1];
    uint8_t              bssid[KIRA_WIFI_BSSID_LEN];
    uint32_t             freq_mhz;
    kira_wifi_band_t     band;              /* Auto-derived from freq_mhz */
    uint16_t             channel;           /* Auto-derived from freq_mhz */
    uint16_t             channel_width_mhz; /* 20, 40, 80, 160, or 320 */
    int32_t              rssi_dbm;          /* Typically -100 .. -20 dBm */
    uint8_t              signal_bars;       /* 0 .. 4, auto-derived from rssi_dbm */
    kira_wifi_security_t security;
    kira_wifi_phy_t      phy;
    bool                 mlo_capable;       /* Wi-Fi 7 Multi-Link Operation */
    bool                 hidden;            /* Hidden SSID broadcast */
    uint64_t             last_seen_ms;
} kira_wifi_ap_t;

typedef struct {
    char                 ssid[KIRA_WIFI_MAX_SSID_LEN + 1];
    kira_wifi_security_t security;
    char                 passphrase[KIRA_WIFI_MAX_PSK_LEN + 1];
    int32_t              priority;          /* Higher value = higher preference */
    bool                 auto_connect;
    bool                 allow_downgrade;   /* Default false: WPA3 refuses WPA2/OPEN */
    bool                 has_pinned_bssid;
    uint8_t              pinned_bssid[KIRA_WIFI_BSSID_LEN];
    uint32_t             auth_failures;     /* Consecutive failed auth attempts */
} kira_wifi_profile_t;

typedef struct {
    kira_wifi_ap_t ap;
    int32_t        score;
    bool           has_profile;
    int32_t        profile_index;           /* Index into engine profiles[], or -1 */
    bool           eligible_autoconnect;
} kira_wifi_ranked_ap_t;

typedef struct {
    kira_wifi_ap_t      scan_aps[KIRA_WIFI_MAX_SCAN_APS];
    size_t              scan_count;
    kira_wifi_profile_t profiles[KIRA_WIFI_MAX_PROFILES];
    size_t              profile_count;
} kira_wifi_engine_t;

/* --- Classification & Conversion Helpers --- */

/* Maps center frequency (MHz) to 2.4 / 5 / 6 GHz band (or UNKNOWN). */
kira_wifi_band_t kira_wifi_freq_to_band(uint32_t freq_mhz);

/* Maps center frequency (MHz) to IEEE 802.11 channel number, or 0 if invalid. */
uint16_t kira_wifi_freq_to_channel(uint32_t freq_mhz);

/* Maps RSSI in dBm to 0..4 signal bars. */
uint8_t kira_wifi_rssi_to_bars(int32_t rssi_dbm);

/* Human-readable enum label helpers. */
const char *kira_wifi_band_name(kira_wifi_band_t band);
const char *kira_wifi_security_name(kira_wifi_security_t sec);
const char *kira_wifi_phy_name(kira_wifi_phy_t phy);

/* Formats a 6-byte BSSID as uppercase "AA:BB:CC:DD:EE:FF".
 * Returns characters written (17) or -1 on error. */
int kira_wifi_format_bssid(const uint8_t bssid[KIRA_WIFI_BSSID_LEN],
                           char *buf,
                           size_t cap);

/* Parses "AA:BB:CC:DD:EE:FF" (case-insensitive) into 6 bytes.
 * Returns 0 on success, -1 on invalid input. */
int kira_wifi_parse_bssid(const char *str,
                          uint8_t out_bssid[KIRA_WIFI_BSSID_LEN]);

/* Formats a single-line human-readable AP summary.
 * Returns characters written (excluding NUL), or -1 on error. */
int kira_wifi_format_ap_summary(const kira_wifi_ap_t *ap,
                                char *buf,
                                size_t cap);

/* --- Engine Lifecycle & Scan Management --- */

/* Initializes (zeroes) a Wi-Fi engine instance. Returns 0 on success, -1 on NULL. */
int kira_wifi_init(kira_wifi_engine_t *eng);

/* Clears all scanned AP entries while preserving saved profiles. */
void kira_wifi_scan_clear(kira_wifi_engine_t *eng);

/* Inserts or updates a scanned AP (deduplicated by BSSID).
 * Automatically populates band, channel, signal_bars, and infers 6E PHY on 6 GHz if unset.
 * Returns 0 on success, -1 on invalid input or full scan table. */
int kira_wifi_scan_upsert(kira_wifi_engine_t *eng, const kira_wifi_ap_t *ap);

/* --- WPA3 / Saved Profile Management --- */

/* Validates profile fields (SSID non-empty, passphrase rules per security mode).
 * Returns true if valid, false otherwise. */
bool kira_wifi_profile_validate(const kira_wifi_profile_t *prof);

/* Adds or updates a saved profile (matched by SSID + security).
 * Returns 0 on success, -1 on invalid profile or full store. */
int kira_wifi_profile_add(kira_wifi_engine_t *eng, const kira_wifi_profile_t *prof);

/* Removes all saved profiles matching ssid. Returns number removed (0 if none), -1 on error. */
int kira_wifi_profile_remove(kira_wifi_engine_t *eng, const char *ssid);

/* Finds the highest-priority saved profile for ssid (or NULL if none). */
const kira_wifi_profile_t *kira_wifi_profile_find(const kira_wifi_engine_t *eng,
                                                  const char *ssid);

/* Updates priority for all profiles matching ssid. Returns 0 on success, -1 if not found. */
int kira_wifi_profile_set_priority(kira_wifi_engine_t *eng,
                                   const char *ssid,
                                   int32_t priority);

/* Enables or disables auto-connect for profiles matching ssid. Returns 0 on success, -1 if not found. */
int kira_wifi_profile_set_autoconnect(kira_wifi_engine_t *eng,
                                      const char *ssid,
                                      bool enabled);

/* Increments or resets consecutive authentication failures for a saved profile. */
int kira_wifi_profile_record_failure(kira_wifi_engine_t *eng, const char *ssid);
int kira_wifi_profile_reset_failures(kira_wifi_engine_t *eng, const char *ssid);

/* Checks whether a scanned AP is security- and BSSID-compatible with a saved profile.
 * Enforces WPA3 anti-downgrade unless prof->allow_downgrade is explicitly true. */
bool kira_wifi_profile_matches_ap(const kira_wifi_profile_t *prof,
                                  const kira_wifi_ap_t *ap);

/* --- Scoring, Ranking & Auto-Connect Selection --- */

/* Computes deterministic ranking score for an AP (optionally weighted by a matched profile). */
int32_t kira_wifi_score_ap(const kira_wifi_ap_t *ap,
                           const kira_wifi_profile_t *prof);

/* Ranks all scanned APs in descending score order into out[0..max_out-1].
 * Returns total number of ranked APs written (up to max_out). */
size_t kira_wifi_rank_scan(const kira_wifi_engine_t *eng,
                           kira_wifi_ranked_ap_t *out,
                           size_t max_out);

/* Selects the best eligible AP for automatic connection.
 * Returns 0 and writes *out on match, or -1 if no eligible AP is available. */
int kira_wifi_select_best_autoconnect(const kira_wifi_engine_t *eng,
                                      kira_wifi_ranked_ap_t *out);

/* Evaluates whether roaming from current_bssid to a better eligible AP is worthwhile
 * (requires score improvement >= KIRA_WIFI_ROAM_HYSTERESIS).
 * Returns 0 and populates *out_target if roaming is recommended, -1 otherwise. */
int kira_wifi_roam_check(const kira_wifi_engine_t *eng,
                         const uint8_t current_bssid[KIRA_WIFI_BSSID_LEN],
                         kira_wifi_ranked_ap_t *out_target);

#endif /* KIRA_WIFI_H */
