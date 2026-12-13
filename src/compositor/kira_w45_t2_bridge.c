#include "kira_w45_t2_bridge.h"

#include <stdio.h>

#include "kira_w45_iosurface.h"
#include "kira_w45_coreaudio_hal.h"
#include "kira_w45_continuity.h"
#include "kira_w45_android_input.h"

int kira_w45_t2_run_selftest(void) {
    int r_iosurf = kira_w45_iosurf_selftest();
    int r_cahal  = kira_w45_cahal_selftest();
    int r_cont   = kira_w45_cont_selftest();
    int r_inmux  = kira_w45_inmux_selftest();

    if (r_iosurf == 0 && r_cahal == 0 && r_cont == 0 && r_inmux == 0) {
        return 0;
    }
    return -1;
}

int kira_w45_t2_status_json(char *buf, size_t cap) {
    if (buf == NULL || cap < 16U) {
        return -1;
    }

    int iosurf_ok = (kira_w45_iosurf_selftest() == 0);
    int cahal_ok  = (kira_w45_cahal_selftest() == 0);
    int cont_ok   = (kira_w45_cont_selftest() == 0);
    int inmux_ok  = (kira_w45_inmux_selftest() == 0);
    int all_ok    = (iosurf_ok && cahal_ok && cont_ok && inmux_ok);

    int written = snprintf(
        buf,
        cap,
        "{\"wave\":45,\"team\":2,\"modules\":4,"
        "\"iosurface\":%s,"
        "\"coreaudio_hal\":%s,"
        "\"continuity\":%s,"
        "\"android_input\":%s,"
        "\"all_ok\":%s}",
        iosurf_ok ? "true" : "false",
        cahal_ok  ? "true" : "false",
        cont_ok   ? "true" : "false",
        inmux_ok  ? "true" : "false",
        all_ok    ? "true" : "false");

    if (written < 0 || (size_t)written >= cap) {
        return -1;
    }

    return all_ok ? 0 : -1;
}

int kira_w45_t2_hud_badge(char *buf, size_t cap) {
    if (buf == NULL || cap == 0U) {
        return -1;
    }

    int all_ok = (kira_w45_t2_run_selftest() == 0);
    const char *badge = all_ok
        ? "W45: IOSurf+CAHAL+Cont+InMux OK"
        : "W45: DEGRADED";

    int written = snprintf(buf, cap, "%s", badge);
    if (written < 0 || (size_t)written >= cap) {
        return -1;
    }

    return 0;
}
