#include "kira_locale.h"

#include <stdio.h>
#include <string.h>

/* --------------------------------------------------------------------------
 * Internal ASCII Helpers (Pure C11, Locale-Independent)
 * -------------------------------------------------------------------------- */

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static int ascii_casecmp(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return (a == b) ? 0 : (a == NULL ? -1 : 1);
    }
    while (*a != '\0' && *b != '\0') {
        char ca = ascii_tolower(*a);
        char cb = ascii_tolower(*b);
        if (ca != cb) {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
        a++;
        b++;
    }
    return (int)(unsigned char)ascii_tolower(*a) -
           (int)(unsigned char)ascii_tolower(*b);
}

static bool ascii_isdigit(char c) {
    return (c >= '0' && c <= '9');
}

static bool valid_tz_offset(int16_t offset_min) {
    return (offset_min >= KIRA_TZ_OFFSET_MIN && offset_min <= KIRA_TZ_OFFSET_MAX);
}

/* --------------------------------------------------------------------------
 * Static Locale Metadata Table
 * -------------------------------------------------------------------------- */

static const kira_locale_info_t g_locale_info[KIRA_LOCALE_COUNT] = {
    [KIRA_LOCALE_EN_US] = {
        .id            = KIRA_LOCALE_EN_US,
        .posix_code    = "en_US",
        .bcp47_tag     = "en-US",
        .english_name  = "English (United States)",
        .native_name   = "English (US)",
        .currency_sym  = "$",
        .decimal_sep   = '.',
        .thousands_sep = ',',
        .default_clock = KIRA_CLOCK_12H,
        .default_units = KIRA_UNIT_IMPERIAL,
        .default_tz    = "UTC",
        .is_rtl        = false
    },
    [KIRA_LOCALE_HI_IN] = {
        .id            = KIRA_LOCALE_HI_IN,
        .posix_code    = "hi_IN",
        .bcp47_tag     = "hi-IN",
        .english_name  = "Hindi (India)",
        .native_name   = "हिन्दी (भारत)",
        .currency_sym  = "₹",
        .decimal_sep   = '.',
        .thousands_sep = ',',
        .default_clock = KIRA_CLOCK_12H,
        .default_units = KIRA_UNIT_METRIC,
        .default_tz    = "IST",
        .is_rtl        = false
    }
};

/* --------------------------------------------------------------------------
 * Bilingual UI String Catalogs (en_US + hi_IN UTF-8)
 * -------------------------------------------------------------------------- */

static const char *const g_str_keys[KIRA_STR_COUNT] = {
    [KIRA_STR_OS_NAME]          = "os_name",
    [KIRA_STR_WELCOME]          = "welcome",
    [KIRA_STR_SETTINGS]         = "settings",
    [KIRA_STR_FILES]            = "files",
    [KIRA_STR_TERMINAL]         = "terminal",
    [KIRA_STR_APP_STORE]        = "app_store",
    [KIRA_STR_MEDIA_PLAYER]     = "media_player",
    [KIRA_STR_AI_ASSISTANT]     = "ai_assistant",
    [KIRA_STR_SEARCH]           = "search",
    [KIRA_STR_NOTIFICATIONS]    = "notifications",
    [KIRA_STR_LOCK_SCREEN]      = "lock_screen",
    [KIRA_STR_POWER_OFF]        = "power_off",
    [KIRA_STR_RESTART]          = "restart",
    [KIRA_STR_SLEEP]            = "sleep",
    [KIRA_STR_SIGN_OUT]         = "sign_out",
    [KIRA_STR_OK]               = "ok",
    [KIRA_STR_CANCEL]           = "cancel",
    [KIRA_STR_APPLY]            = "apply",
    [KIRA_STR_SAVE]             = "save",
    [KIRA_STR_DELETE]           = "delete",
    [KIRA_STR_CLOSE]            = "close",
    [KIRA_STR_BACK]             = "back",
    [KIRA_STR_NEXT]             = "next",
    [KIRA_STR_RETRY]            = "retry",
    [KIRA_STR_YES]              = "yes",
    [KIRA_STR_NO]               = "no",
    [KIRA_STR_BATTERY]          = "battery",
    [KIRA_STR_CHARGING]         = "charging",
    [KIRA_STR_WIFI]             = "wifi",
    [KIRA_STR_BLUETOOTH]        = "bluetooth",
    [KIRA_STR_VOLUME]           = "volume",
    [KIRA_STR_BRIGHTNESS]       = "brightness",
    [KIRA_STR_CONNECTED]        = "connected",
    [KIRA_STR_DISCONNECTED]     = "disconnected",
    [KIRA_STR_LOADING]          = "loading",
    [KIRA_STR_NO_RESULTS]       = "no_results",
    [KIRA_STR_UPDATE_AVAILABLE] = "update_available",
    [KIRA_STR_UP_TO_DATE]       = "up_to_date",
    [KIRA_STR_LANGUAGE]         = "language",
    [KIRA_STR_TIMEZONE]         = "timezone",
    [KIRA_STR_DATE_TIME]        = "date_time",
    [KIRA_STR_UNITS]            = "units",
    [KIRA_STR_AM]               = "am",
    [KIRA_STR_PM]               = "pm",
    [KIRA_STR_TODAY]            = "today",
    [KIRA_STR_YESTERDAY]        = "yesterday",
    [KIRA_STR_TOMORROW]         = "tomorrow"
};

static const char *const g_catalog[KIRA_LOCALE_COUNT][KIRA_STR_COUNT] = {
    [KIRA_LOCALE_EN_US] = {
        [KIRA_STR_OS_NAME]          = "KiraOS",
        [KIRA_STR_WELCOME]          = "Welcome to KiraOS",
        [KIRA_STR_SETTINGS]         = "Settings",
        [KIRA_STR_FILES]            = "Files",
        [KIRA_STR_TERMINAL]         = "Terminal",
        [KIRA_STR_APP_STORE]        = "App Store",
        [KIRA_STR_MEDIA_PLAYER]     = "Media Player",
        [KIRA_STR_AI_ASSISTANT]     = "KiraAI Assistant",
        [KIRA_STR_SEARCH]           = "Search",
        [KIRA_STR_NOTIFICATIONS]    = "Notifications",
        [KIRA_STR_LOCK_SCREEN]      = "Lock Screen",
        [KIRA_STR_POWER_OFF]        = "Power Off",
        [KIRA_STR_RESTART]          = "Restart",
        [KIRA_STR_SLEEP]            = "Sleep",
        [KIRA_STR_SIGN_OUT]         = "Sign Out",
        [KIRA_STR_OK]               = "OK",
        [KIRA_STR_CANCEL]           = "Cancel",
        [KIRA_STR_APPLY]            = "Apply",
        [KIRA_STR_SAVE]             = "Save",
        [KIRA_STR_DELETE]           = "Delete",
        [KIRA_STR_CLOSE]            = "Close",
        [KIRA_STR_BACK]             = "Back",
        [KIRA_STR_NEXT]             = "Next",
        [KIRA_STR_RETRY]            = "Retry",
        [KIRA_STR_YES]              = "Yes",
        [KIRA_STR_NO]               = "No",
        [KIRA_STR_BATTERY]          = "Battery",
        [KIRA_STR_CHARGING]         = "Charging",
        [KIRA_STR_WIFI]             = "Wi-Fi",
        [KIRA_STR_BLUETOOTH]        = "Bluetooth",
        [KIRA_STR_VOLUME]           = "Volume",
        [KIRA_STR_BRIGHTNESS]       = "Brightness",
        [KIRA_STR_CONNECTED]        = "Connected",
        [KIRA_STR_DISCONNECTED]     = "Disconnected",
        [KIRA_STR_LOADING]          = "Loading...",
        [KIRA_STR_NO_RESULTS]       = "No results found",
        [KIRA_STR_UPDATE_AVAILABLE] = "Update Available",
        [KIRA_STR_UP_TO_DATE]       = "System is up to date",
        [KIRA_STR_LANGUAGE]         = "Language",
        [KIRA_STR_TIMEZONE]         = "Time Zone",
        [KIRA_STR_DATE_TIME]        = "Date & Time",
        [KIRA_STR_UNITS]            = "Units",
        [KIRA_STR_AM]               = "AM",
        [KIRA_STR_PM]               = "PM",
        [KIRA_STR_TODAY]            = "Today",
        [KIRA_STR_YESTERDAY]        = "Yesterday",
        [KIRA_STR_TOMORROW]         = "Tomorrow"
    },
    [KIRA_LOCALE_HI_IN] = {
        [KIRA_STR_OS_NAME]          = "किराओएस",
        [KIRA_STR_WELCOME]          = "किराओएस में आपका स्वागत है",
        [KIRA_STR_SETTINGS]         = "सेटिंग्स",
        [KIRA_STR_FILES]            = "फ़ाइलें",
        [KIRA_STR_TERMINAL]         = "टर्मिनल",
        [KIRA_STR_APP_STORE]        = "ऐप स्टोर",
        [KIRA_STR_MEDIA_PLAYER]     = "मीडिया प्लेयर",
        [KIRA_STR_AI_ASSISTANT]     = "किराएआई सहायक",
        [KIRA_STR_SEARCH]           = "खोजें",
        [KIRA_STR_NOTIFICATIONS]    = "सूचनाएँ",
        [KIRA_STR_LOCK_SCREEN]      = "लॉक स्क्रीन",
        [KIRA_STR_POWER_OFF]        = "बंद करें",
        [KIRA_STR_RESTART]          = "पुनः आरंभ करें",
        [KIRA_STR_SLEEP]            = "स्लीप",
        [KIRA_STR_SIGN_OUT]         = "साइन आउट",
        [KIRA_STR_OK]               = "ठीक है",
        [KIRA_STR_CANCEL]           = "रद्द करें",
        [KIRA_STR_APPLY]            = "लागू करें",
        [KIRA_STR_SAVE]             = "सहेजें",
        [KIRA_STR_DELETE]           = "हटाएँ",
        [KIRA_STR_CLOSE]            = "बंद करें",
        [KIRA_STR_BACK]             = "पीछे",
        [KIRA_STR_NEXT]             = "आगे",
        [KIRA_STR_RETRY]            = "पुनः प्रयास करें",
        [KIRA_STR_YES]              = "हाँ",
        [KIRA_STR_NO]               = "नहीं",
        [KIRA_STR_BATTERY]          = "बैटरी",
        [KIRA_STR_CHARGING]         = "चार्ज हो रहा है",
        [KIRA_STR_WIFI]             = "वाई-फ़ाई",
        [KIRA_STR_BLUETOOTH]        = "ब्लूटूथ",
        [KIRA_STR_VOLUME]           = "आवाज़",
        [KIRA_STR_BRIGHTNESS]       = "चमक",
        [KIRA_STR_CONNECTED]        = "कनेक्टेड",
        [KIRA_STR_DISCONNECTED]     = "डिस्कनेक्टेड",
        [KIRA_STR_LOADING]          = "लोड हो रहा है...",
        [KIRA_STR_NO_RESULTS]       = "कोई परिणाम नहीं मिला",
        [KIRA_STR_UPDATE_AVAILABLE] = "अपडेट उपलब्ध है",
        [KIRA_STR_UP_TO_DATE]       = "सिस्टम अप टू डेट है",
        [KIRA_STR_LANGUAGE]         = "भाषा",
        [KIRA_STR_TIMEZONE]         = "समय क्षेत्र",
        [KIRA_STR_DATE_TIME]        = "दिनांक और समय",
        [KIRA_STR_UNITS]            = "इकाइयाँ",
        [KIRA_STR_AM]               = "पूर्वाह्न",
        [KIRA_STR_PM]               = "अपराह्न",
        [KIRA_STR_TODAY]            = "आज",
        [KIRA_STR_YESTERDAY]        = "कल (बीता हुआ)",
        [KIRA_STR_TOMORROW]         = "कल (आने वाला)"
    }
};

/* --------------------------------------------------------------------------
 * Weekday & Month Name Tables (UTF-8)
 * -------------------------------------------------------------------------- */

static const char *const g_weekdays_full[KIRA_LOCALE_COUNT][7] = {
    [KIRA_LOCALE_EN_US] = {
        "Sunday", "Monday", "Tuesday", "Wednesday",
        "Thursday", "Friday", "Saturday"
    },
    [KIRA_LOCALE_HI_IN] = {
        "रविवार", "सोमवार", "मंगलवार", "बुधवार",
        "गुरुवार", "शुक्रवार", "शनिवार"
    }
};

static const char *const g_weekdays_short[KIRA_LOCALE_COUNT][7] = {
    [KIRA_LOCALE_EN_US] = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
    },
    [KIRA_LOCALE_HI_IN] = {
        "रवि", "सोम", "मंगल", "बुध", "गुरु", "शुक्र", "शनि"
    }
};

static const char *const g_months_full[KIRA_LOCALE_COUNT][12] = {
    [KIRA_LOCALE_EN_US] = {
        "January", "February", "March", "April",
        "May", "June", "July", "August",
        "September", "October", "November", "December"
    },
    [KIRA_LOCALE_HI_IN] = {
        "जनवरी", "फ़रवरी", "मार्च", "अप्रैल",
        "मई", "जून", "जुलाई", "अगस्त",
        "सितंबर", "अक्तूबर", "नवंबर", "दिसंबर"
    }
};

static const char *const g_months_short[KIRA_LOCALE_COUNT][12] = {
    [KIRA_LOCALE_EN_US] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    },
    [KIRA_LOCALE_HI_IN] = {
        "जन॰", "फ़र॰", "मार्च", "अप्रै॰", "मई", "जून",
        "जुला॰", "अग॰", "सित॰", "अक्तू॰", "नव॰", "दिस॰"
    }
};

/* --------------------------------------------------------------------------
 * Built-in Timezone Database
 * -------------------------------------------------------------------------- */

static const kira_tz_info_t g_tz_db[] = {
    { "UTC",  "Etc/UTC",             "Coordinated Universal Time",   0   },
    { "GMT",  "Europe/London",       "Greenwich Mean Time",          0   },
    { "BST",  "Europe/London",       "British Summer Time",         60   },
    { "CET",  "Europe/Berlin",       "Central European Time",       60   },
    { "CEST", "Europe/Berlin",       "Central European Summer Time", 120 },
    { "GST",  "Asia/Dubai",          "Gulf Standard Time",          240  },
    { "IST",  "Asia/Kolkata",        "India Standard Time",         330  },
    { "NPT",  "Asia/Kathmandu",      "Nepal Time",                  345  },
    { "SGT",  "Asia/Singapore",      "Singapore Time",              480  },
    { "JST",  "Asia/Tokyo",          "Japan Standard Time",         540  },
    { "AEST", "Australia/Sydney",    "Australian Eastern Time",     600  },
    { "NZST", "Pacific/Auckland",    "New Zealand Standard Time",   720  },
    { "EST",  "America/New_York",    "Eastern Standard Time",      -300  },
    { "EDT",  "America/New_York",    "Eastern Daylight Time",      -240  },
    { "CST",  "America/Chicago",     "Central Standard Time",      -360  },
    { "MST",  "America/Denver",      "Mountain Standard Time",     -420  },
    { "PST",  "America/Los_Angeles", "Pacific Standard Time",      -480  },
    { "PDT",  "America/Los_Angeles", "Pacific Daylight Time",      -420  }
};

static const size_t g_tz_db_count = sizeof(g_tz_db) / sizeof(g_tz_db[0]);

/* --------------------------------------------------------------------------
 * Context Lifecycle & Configuration
 * -------------------------------------------------------------------------- */

bool kira_locale_init(kira_locale_ctx_t *ctx, kira_locale_id_t locale) {
    if (ctx == NULL || locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->locale = locale;
    ctx->byte_std = KIRA_BYTES_IEC;
    kira_locale_apply_defaults(ctx);
    return true;
}

bool kira_locale_parse(const char *code, kira_locale_id_t *out_locale) {
    if (code == NULL || out_locale == NULL) {
        return false;
    }
    if (ascii_casecmp(code, "en_US") == 0 ||
        ascii_casecmp(code, "en-US") == 0 ||
        ascii_casecmp(code, "en") == 0) {
        *out_locale = KIRA_LOCALE_EN_US;
        return true;
    }
    if (ascii_casecmp(code, "hi_IN") == 0 ||
        ascii_casecmp(code, "hi-IN") == 0 ||
        ascii_casecmp(code, "hi") == 0) {
        *out_locale = KIRA_LOCALE_HI_IN;
        return true;
    }
    return false;
}

const kira_locale_info_t *kira_locale_get_info(kira_locale_id_t locale) {
    if (locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        return NULL;
    }
    return &g_locale_info[locale];
}

bool kira_locale_set_locale(kira_locale_ctx_t *ctx, kira_locale_id_t locale) {
    if (ctx == NULL || locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        return false;
    }
    ctx->locale = locale;
    return true;
}

void kira_locale_apply_defaults(kira_locale_ctx_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    const kira_locale_info_t *info = kira_locale_get_info(ctx->locale);
    if (info == NULL) {
        ctx->locale = KIRA_LOCALE_EN_US;
        info = &g_locale_info[KIRA_LOCALE_EN_US];
    }
    ctx->clock_fmt = info->default_clock;
    ctx->unit_sys  = info->default_units;
    (void)kira_locale_set_tz_by_name(ctx, info->default_tz);
}

void kira_locale_set_clock(kira_locale_ctx_t *ctx, kira_clock_fmt_t fmt) {
    if (ctx == NULL) {
        return;
    }
    if (fmt == KIRA_CLOCK_12H || fmt == KIRA_CLOCK_24H) {
        ctx->clock_fmt = fmt;
    }
}

void kira_locale_set_units(kira_locale_ctx_t *ctx, kira_unit_sys_t units) {
    if (ctx == NULL) {
        return;
    }
    if (units == KIRA_UNIT_METRIC || units == KIRA_UNIT_IMPERIAL) {
        ctx->unit_sys = units;
    }
}

void kira_locale_set_byte_std(kira_locale_ctx_t *ctx, kira_byte_std_t std) {
    if (ctx == NULL) {
        return;
    }
    if (std == KIRA_BYTES_IEC || std == KIRA_BYTES_SI) {
        ctx->byte_std = std;
    }
}

bool kira_locale_set_tz_offset(kira_locale_ctx_t *ctx, int16_t offset_min,
                               const char *abbr) {
    if (ctx == NULL || !valid_tz_offset(offset_min)) {
        return false;
    }
    ctx->tz_offset_min = offset_min;
    if (abbr != NULL && abbr[0] != '\0') {
        snprintf(ctx->tz_abbr, sizeof(ctx->tz_abbr), "%s", abbr);
    } else {
        (void)kira_tz_format_offset(offset_min, ctx->tz_abbr, sizeof(ctx->tz_abbr));
    }
    return true;
}

bool kira_locale_set_tz_by_name(kira_locale_ctx_t *ctx, const char *name_or_offset) {
    if (ctx == NULL || name_or_offset == NULL || name_or_offset[0] == '\0') {
        return false;
    }
    const kira_tz_info_t *tz = kira_tz_find(name_or_offset);
    if (tz != NULL) {
        return kira_locale_set_tz_offset(ctx, tz->offset_min, tz->abbr);
    }
    int16_t offset_min = 0;
    if (kira_tz_parse_offset(name_or_offset, &offset_min)) {
        return kira_locale_set_tz_offset(ctx, offset_min, NULL);
    }
    return false;
}

/* --------------------------------------------------------------------------
 * String Catalog & Calendar Name Lookups
 * -------------------------------------------------------------------------- */

const char *kira_locale_tr_for(kira_locale_id_t locale, kira_str_id_t id) {
    if (id < 0 || id >= KIRA_STR_COUNT) {
        return "";
    }
    if (locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        locale = KIRA_LOCALE_EN_US;
    }
    const char *s = g_catalog[locale][id];
    if (s == NULL || s[0] == '\0') {
        s = g_catalog[KIRA_LOCALE_EN_US][id];
    }
    return (s != NULL) ? s : "";
}

const char *kira_locale_tr(const kira_locale_ctx_t *ctx, kira_str_id_t id) {
    kira_locale_id_t loc = (ctx != NULL) ? ctx->locale : KIRA_LOCALE_EN_US;
    return kira_locale_tr_for(loc, id);
}

const char *kira_locale_tr_key(const kira_locale_ctx_t *ctx, const char *key) {
    if (key == NULL || key[0] == '\0') {
        return NULL;
    }
    for (int i = 0; i < (int)KIRA_STR_COUNT; i++) {
        if (ascii_casecmp(g_str_keys[i], key) == 0) {
            return kira_locale_tr(ctx, (kira_str_id_t)i);
        }
    }
    return NULL;
}

const char *kira_locale_str_key(kira_str_id_t id) {
    if (id < 0 || id >= KIRA_STR_COUNT) {
        return NULL;
    }
    return g_str_keys[id];
}

const char *kira_locale_weekday_name(kira_locale_id_t locale, uint8_t weekday,
                                     bool abbreviated) {
    if (weekday > 6) {
        return "";
    }
    if (locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        locale = KIRA_LOCALE_EN_US;
    }
    return abbreviated ? g_weekdays_short[locale][weekday]
                       : g_weekdays_full[locale][weekday];
}

const char *kira_locale_month_name(kira_locale_id_t locale, uint8_t month,
                                   bool abbreviated) {
    if (month < 1 || month > 12) {
        return "";
    }
    if (locale < 0 || locale >= KIRA_LOCALE_COUNT) {
        locale = KIRA_LOCALE_EN_US;
    }
    return abbreviated ? g_months_short[locale][month - 1]
                       : g_months_full[locale][month - 1];
}

/* --------------------------------------------------------------------------
 * UTF-8 Validation & Codepoint Utilities (RFC 3629)
 * -------------------------------------------------------------------------- */

size_t kira_loc_utf8_decode_next(const char *s, size_t len, uint32_t *out_cp) {
    if (s == NULL || len == 0) {
        return 0;
    }
    const uint8_t b0 = (uint8_t)s[0];
    if (b0 <= 0x7FU) {
        if (out_cp != NULL) {
            *out_cp = (uint32_t)b0;
        }
        return 1;
    }
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (len < 2) {
            return 0;
        }
        const uint8_t b1 = (uint8_t)s[1];
        if ((b1 & 0xC0U) != 0x80U) {
            return 0;
        }
        if (out_cp != NULL) {
            *out_cp = ((uint32_t)(b0 & 0x1FU) << 6) | (uint32_t)(b1 & 0x3FU);
        }
        return 2;
    }
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        if (len < 3) {
            return 0;
        }
        const uint8_t b1 = (uint8_t)s[1];
        const uint8_t b2 = (uint8_t)s[2];
        if ((b1 & 0xC0U) != 0x80U || (b2 & 0xC0U) != 0x80U) {
            return 0;
        }
        if (b0 == 0xE0U && b1 < 0xA0U) {
            return 0; /* Overlong encoding */
        }
        if (b0 == 0xEDU && b1 >= 0xA0U) {
            return 0; /* UTF-16 surrogate U+D800..U+DFFF */
        }
        if (out_cp != NULL) {
            *out_cp = ((uint32_t)(b0 & 0x0FU) << 12) |
                      ((uint32_t)(b1 & 0x3FU) << 6) |
                      (uint32_t)(b2 & 0x3FU);
        }
        return 3;
    }
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        if (len < 4) {
            return 0;
        }
        const uint8_t b1 = (uint8_t)s[1];
        const uint8_t b2 = (uint8_t)s[2];
        const uint8_t b3 = (uint8_t)s[3];
        if ((b1 & 0xC0U) != 0x80U ||
            (b2 & 0xC0U) != 0x80U ||
            (b3 & 0xC0U) != 0x80U) {
            return 0;
        }
        if (b0 == 0xF0U && b1 < 0x90U) {
            return 0; /* Overlong encoding */
        }
        if (b0 == 0xF4U && b1 > 0x8FU) {
            return 0; /* > U+10FFFF */
        }
        if (out_cp != NULL) {
            *out_cp = ((uint32_t)(b0 & 0x07U) << 18) |
                      ((uint32_t)(b1 & 0x3FU) << 12) |
                      ((uint32_t)(b2 & 0x3FU) << 6) |
                      (uint32_t)(b3 & 0x3FU);
        }
        return 4;
    }
    return 0;
}

bool kira_loc_utf8_validate(const char *s, size_t len) {
    if (s == NULL) {
        return false;
    }
    size_t i = 0;
    while (i < len) {
        size_t consumed = kira_loc_utf8_decode_next(s + i, len - i, NULL);
        if (consumed == 0) {
            return false;
        }
        i += consumed;
    }
    return true;
}

size_t kira_loc_utf8_strlen(const char *s) {
    if (s == NULL) {
        return 0;
    }
    size_t len = strlen(s);
    size_t i = 0;
    size_t count = 0;
    while (i < len) {
        size_t consumed = kira_loc_utf8_decode_next(s + i, len - i, NULL);
        if (consumed == 0) {
            return 0;
        }
        i += consumed;
        count++;
    }
    return count;
}

size_t kira_loc_utf8_encode(uint32_t cp, char out[4]) {
    if (out == NULL) {
        return 0;
    }
    if (cp <= 0x7FU) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp <= 0x7FFU) {
        out[0] = (char)(0xC0U | (cp >> 6));
        out[1] = (char)(0x80U | (cp & 0x3FU));
        return 2;
    }
    if (cp >= 0xD800U && cp <= 0xDFFFU) {
        return 0; /* Surrogate range invalid in UTF-8 */
    }
    if (cp <= 0xFFFFU) {
        out[0] = (char)(0xE0U | (cp >> 12));
        out[1] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        out[2] = (char)(0x80U | (cp & 0x3FU));
        return 3;
    }
    if (cp <= 0x10FFFFU) {
        out[0] = (char)(0xF0U | (cp >> 18));
        out[1] = (char)(0x80U | ((cp >> 12) & 0x3FU));
        out[2] = (char)(0x80U | ((cp >> 6) & 0x3FU));
        out[3] = (char)(0x80U | (cp & 0x3FU));
        return 4;
    }
    return 0;
}

/* --------------------------------------------------------------------------
 * Timezone Database & Offset Parsing/Formatting
 * -------------------------------------------------------------------------- */

size_t kira_tz_count(void) {
    return g_tz_db_count;
}

const kira_tz_info_t *kira_tz_get(size_t index) {
    if (index >= g_tz_db_count) {
        return NULL;
    }
    return &g_tz_db[index];
}

const kira_tz_info_t *kira_tz_find(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return NULL;
    }
    for (size_t i = 0; i < g_tz_db_count; i++) {
        if (ascii_casecmp(g_tz_db[i].abbr, name) == 0 ||
            ascii_casecmp(g_tz_db[i].iana_name, name) == 0) {
            return &g_tz_db[i];
        }
    }
    return NULL;
}

bool kira_tz_parse_offset(const char *str, int16_t *out_offset_min) {
    if (str == NULL || out_offset_min == NULL || str[0] == '\0') {
        return false;
    }
    const char *p = str;

    if (ascii_casecmp(p, "Z") == 0 ||
        ascii_casecmp(p, "UTC") == 0 ||
        ascii_casecmp(p, "GMT") == 0) {
        *out_offset_min = 0;
        return true;
    }

    /* Optional "UTC" or "GMT" prefix */
    if ((ascii_tolower(p[0]) == 'u' && ascii_tolower(p[1]) == 't' &&
         ascii_tolower(p[2]) == 'c') ||
        (ascii_tolower(p[0]) == 'g' && ascii_tolower(p[1]) == 'm' &&
         ascii_tolower(p[2]) == 't')) {
        p += 3;
    }

    int sign = 0;
    if (*p == '+') {
        sign = 1;
        p++;
    } else if (*p == '-') {
        sign = -1;
        p++;
    } else {
        return false;
    }

    if (!ascii_isdigit(p[0]) || !ascii_isdigit(p[1])) {
        return false;
    }
    int hours = (p[0] - '0') * 10 + (p[1] - '0');
    p += 2;

    int mins = 0;
    if (*p == ':') {
        p++;
        if (!ascii_isdigit(p[0]) || !ascii_isdigit(p[1])) {
            return false;
        }
        mins = (p[0] - '0') * 10 + (p[1] - '0');
        p += 2;
    } else if (*p != '\0') {
        if (!ascii_isdigit(p[0]) || !ascii_isdigit(p[1])) {
            return false;
        }
        mins = (p[0] - '0') * 10 + (p[1] - '0');
        p += 2;
    }

    if (*p != '\0' || mins < 0 || mins >= 60 || hours > 14) {
        return false;
    }

    int total = sign * (hours * 60 + mins);
    if (total < KIRA_TZ_OFFSET_MIN || total > KIRA_TZ_OFFSET_MAX) {
        return false;
    }
    *out_offset_min = (int16_t)total;
    return true;
}

int kira_tz_format_offset(int16_t offset_min, char *buf, size_t buf_size) {
    if (buf == NULL || buf_size == 0 || !valid_tz_offset(offset_min)) {
        return -1;
    }
    char sign = (offset_min < 0) ? '-' : '+';
    int abs_min = (offset_min < 0) ? -(int)offset_min : (int)offset_min;
    int hours = abs_min / 60;
    int mins  = abs_min % 60;
    int n = snprintf(buf, buf_size, "%c%02d:%02d", sign, hours, mins);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

/* --------------------------------------------------------------------------
 * Pure C11 Civil Calendar Math (Howard Hinnant's Algorithms)
 * -------------------------------------------------------------------------- */

static bool is_leap_year(int32_t y) {
    return ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
}

static uint8_t days_in_month(int32_t y, uint8_t m) {
    static const uint8_t mdays[12] = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    if (m < 1 || m > 12) {
        return 0;
    }
    if (m == 2 && is_leap_year(y)) {
        return 29;
    }
    return mdays[m - 1];
}

/* Days since 1970-01-01 -> (year, month 1..12, day 1..31). */
static void civil_from_days(int64_t z, int32_t *out_y, uint8_t *out_m,
                            uint8_t *out_d) {
    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const uint64_t doe = (uint64_t)(z - era * 146097);
    const uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = (int64_t)yoe + era * 400;
    const uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const uint64_t mp = (5 * doy + 2) / 153;
    const uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    const uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2) ? 1 : 0;

    *out_y = (int32_t)y;
    *out_m = (uint8_t)m;
    *out_d = (uint8_t)d;
}

/* (year, month 1..12, day 1..31) -> days since 1970-01-01. */
static int64_t days_from_civil(int32_t y, uint8_t m, uint8_t d) {
    int64_t yr = (int64_t)y - ((m <= 2) ? 1 : 0);
    const int64_t era = (yr >= 0 ? yr : yr - 399) / 400;
    const uint64_t yoe = (uint64_t)(yr - era * 400);
    const uint64_t doy = (153 * (uint64_t)(m > 2 ? m - 3 : m + 9) + 2) / 5 +
                         (uint64_t)d - 1;
    const uint64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

bool kira_locale_unix_to_datetime(int64_t unix_sec, int16_t tz_offset_min,
                                  kira_datetime_t *out) {
    if (out == NULL || !valid_tz_offset(tz_offset_min)) {
        return false;
    }
    int64_t local_sec = unix_sec + (int64_t)tz_offset_min * 60;
    int64_t days = local_sec / 86400;
    int64_t rem  = local_sec % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }

    civil_from_days(days, &out->year, &out->month, &out->day);
    out->hour   = (uint8_t)(rem / 3600);
    rem %= 3600;
    out->minute = (uint8_t)(rem / 60);
    out->second = (uint8_t)(rem % 60);

    int64_t wd = (days + 4) % 7; /* 1970-01-01 was Thursday (4) */
    if (wd < 0) {
        wd += 7;
    }
    out->weekday = (uint8_t)wd;
    out->tz_offset_min = tz_offset_min;
    return true;
}

bool kira_locale_datetime_to_unix(const kira_datetime_t *dt,
                                  int64_t *out_unix_sec) {
    if (dt == NULL || out_unix_sec == NULL || !valid_tz_offset(dt->tz_offset_min)) {
        return false;
    }
    if (dt->month < 1 || dt->month > 12) {
        return false;
    }
    uint8_t max_day = days_in_month(dt->year, dt->month);
    if (dt->day < 1 || dt->day > max_day ||
        dt->hour > 23 || dt->minute > 59 || dt->second > 59) {
        return false;
    }

    int64_t days = days_from_civil(dt->year, dt->month, dt->day);
    int64_t local_sec = days * 86400 +
                        (int64_t)dt->hour * 3600 +
                        (int64_t)dt->minute * 60 +
                        (int64_t)dt->second;
    *out_unix_sec = local_sec - (int64_t)dt->tz_offset_min * 60;
    return true;
}

bool kira_locale_apply_tz(int64_t unix_sec, const kira_locale_ctx_t *ctx,
                          kira_datetime_t *out) {
    if (ctx == NULL || out == NULL) {
        return false;
    }
    return kira_locale_unix_to_datetime(unix_sec, ctx->tz_offset_min, out);
}

/* --------------------------------------------------------------------------
 * Clock, Date & ISO-8601 Formatting
 * -------------------------------------------------------------------------- */

int kira_locale_format_time(const kira_locale_ctx_t *ctx,
                            const kira_datetime_t *dt,
                            bool include_seconds,
                            char *buf, size_t buf_size) {
    if (ctx == NULL || dt == NULL || buf == NULL || buf_size == 0) {
        return -1;
    }
    if (dt->hour > 23 || dt->minute > 59 || dt->second > 59) {
        return -1;
    }

    int n = -1;
    if (ctx->clock_fmt == KIRA_CLOCK_24H) {
        if (include_seconds) {
            n = snprintf(buf, buf_size, "%02u:%02u:%02u",
                         (unsigned)dt->hour, (unsigned)dt->minute,
                         (unsigned)dt->second);
        } else {
            n = snprintf(buf, buf_size, "%02u:%02u",
                         (unsigned)dt->hour, (unsigned)dt->minute);
        }
    } else {
        bool is_pm = (dt->hour >= 12);
        unsigned h12 = (unsigned)(dt->hour % 12);
        if (h12 == 0) {
            h12 = 12;
        }
        const char *meridiem = kira_locale_tr(
            ctx, is_pm ? KIRA_STR_PM : KIRA_STR_AM);
        if (include_seconds) {
            n = snprintf(buf, buf_size, "%u:%02u:%02u %s",
                         h12, (unsigned)dt->minute, (unsigned)dt->second,
                         meridiem);
        } else {
            n = snprintf(buf, buf_size, "%u:%02u %s",
                         h12, (unsigned)dt->minute, meridiem);
        }
    }

    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

int kira_locale_format_date(const kira_locale_ctx_t *ctx,
                            const kira_datetime_t *dt,
                            bool include_weekday,
                            char *buf, size_t buf_size) {
    if (ctx == NULL || dt == NULL || buf == NULL || buf_size == 0) {
        return -1;
    }
    if (dt->month < 1 || dt->month > 12 || dt->day < 1 || dt->day > 31 ||
        dt->weekday > 6) {
        return -1;
    }

    const char *mon = kira_locale_month_name(ctx->locale, dt->month, true);
    const char *wd  = kira_locale_weekday_name(ctx->locale, dt->weekday, true);
    int n = -1;

    if (ctx->locale == KIRA_LOCALE_HI_IN) {
        if (include_weekday) {
            n = snprintf(buf, buf_size, "%s, %u %s %d",
                         wd, (unsigned)dt->day, mon, (int)dt->year);
        } else {
            n = snprintf(buf, buf_size, "%u %s %d",
                         (unsigned)dt->day, mon, (int)dt->year);
        }
    } else {
        if (include_weekday) {
            n = snprintf(buf, buf_size, "%s, %s %u, %d",
                         wd, mon, (unsigned)dt->day, (int)dt->year);
        } else {
            n = snprintf(buf, buf_size, "%s %u, %d",
                         mon, (unsigned)dt->day, (int)dt->year);
        }
    }

    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

int kira_locale_format_iso8601(const kira_datetime_t *dt,
                               char *buf, size_t buf_size) {
    if (dt == NULL || buf == NULL || buf_size == 0) {
        return -1;
    }
    char tz_buf[16];
    if (kira_tz_format_offset(dt->tz_offset_min, tz_buf, sizeof(tz_buf)) < 0) {
        return -1;
    }
    int n = snprintf(buf, buf_size, "%04d-%02u-%02uT%02u:%02u:%02u%s",
                     (int)dt->year, (unsigned)dt->month, (unsigned)dt->day,
                     (unsigned)dt->hour, (unsigned)dt->minute,
                     (unsigned)dt->second, tz_buf);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

/* --------------------------------------------------------------------------
 * Temperature & Byte Formatting
 * -------------------------------------------------------------------------- */

double kira_temp_c_to_f(double celsius) {
    return (celsius * 9.0 / 5.0) + 32.0;
}

double kira_temp_f_to_c(double fahrenheit) {
    return (fahrenheit - 32.0) * 5.0 / 9.0;
}

int kira_locale_format_temp(const kira_locale_ctx_t *ctx,
                            double celsius,
                            int decimals,
                            char *buf, size_t buf_size) {
    if (ctx == NULL || buf == NULL || buf_size == 0) {
        return -1;
    }
    if (decimals < 0) {
        decimals = 0;
    } else if (decimals > 4) {
        decimals = 4;
    }

    bool imperial = (ctx->unit_sys == KIRA_UNIT_IMPERIAL);
    double val = imperial ? kira_temp_c_to_f(celsius) : celsius;

    /* Avoid rendering "-0.0 °C" for negative zero or tiny negative epsilon. */
    if (val > -1e-9 && val <= 0.0) {
        val = 0.0;
    }

    /* UTF-8 degree sign U+00B0 is "\xC2\xB0" */
    const char *unit = imperial ? "\xC2\xB0" "F" : "\xC2\xB0" "C";
    int n = snprintf(buf, buf_size, "%.*f %s", decimals, val, unit);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

int kira_locale_format_bytes_std(uint64_t bytes,
                                 kira_byte_std_t std,
                                 int decimals,
                                 char *buf, size_t buf_size) {
    static const char *const iec_units[] = {
        "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"
    };
    static const char *const si_units[] = {
        "B", "KB", "MB", "GB", "TB", "PB", "EB"
    };

    if (buf == NULL || buf_size == 0) {
        return -1;
    }
    if (decimals < 0) {
        decimals = 0;
    } else if (decimals > 4) {
        decimals = 4;
    }

    const double base = (std == KIRA_BYTES_SI) ? 1000.0 : 1024.0;
    const uint64_t threshold = (std == KIRA_BYTES_SI) ? 1000ULL : 1024ULL;
    const char *const *units = (std == KIRA_BYTES_SI) ? si_units : iec_units;
    const size_t max_idx = 6;

    if (bytes < threshold) {
        int n = snprintf(buf, buf_size, "%llu %s",
                         (unsigned long long)bytes, units[0]);
        if (n < 0 || (size_t)n >= buf_size) {
            return -1;
        }
        return n;
    }

    double val = (double)bytes;
    size_t idx = 0;
    while (val >= base && idx < max_idx) {
        val /= base;
        idx++;
    }

    int n = snprintf(buf, buf_size, "%.*f %s", decimals, val, units[idx]);
    if (n < 0 || (size_t)n >= buf_size) {
        return -1;
    }
    return n;
}

int kira_locale_format_bytes(const kira_locale_ctx_t *ctx,
                             uint64_t bytes,
                             int decimals,
                             char *buf, size_t buf_size) {
    kira_byte_std_t std = (ctx != NULL) ? ctx->byte_std : KIRA_BYTES_IEC;
    return kira_locale_format_bytes_std(bytes, std, decimals, buf, buf_size);
}
