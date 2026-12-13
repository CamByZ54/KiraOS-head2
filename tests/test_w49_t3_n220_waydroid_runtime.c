/*
 * KiraOS v0.1.0-alpha — Wave 49 Team 3 N220 Android PrivacySandbox & WorkProfile QA
 * Pure ISO C11 | Zero heap allocations | Zero static .bss | -Wvla
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "kira_waydroid.h"
#include "../src/runtime/android/kira_waydroid.c"

static int g_pass = 0;
static int g_fail = 0;

static void chk(int cond, const char *msg)
{
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

int main(void)
{
    kira_android_profile_t personal;
    kira_android_profile_t work;
    kira_android_profile_t priv;
    uint32_t evict = 0U;

    chk(kira_w48_android_profile_selftest() == 0, "n220 selftest passes");

    chk(kira_android_profile_init(&personal, 0U, KIRA_ANDROID_PROFILE_PERSONAL) == 0 &&
        kira_android_profile_init(&work, 2U, KIRA_ANDROID_PROFILE_WORK) == 0 &&
        kira_android_profile_init(&priv, 3U, KIRA_ANDROID_PROFILE_PRIVATE) == 0,
        "init personal, work, and private profiles");

    chk(work.host_uid_base == 600000U && work.mls_cat == 102U &&
        priv.host_uid_base == 800000U && priv.mls_cat == 103U,
        "200k UID stride and s0:c100+slot MLS separation");

    /* Cross-profile binder/clipboard/loopback hard-denied even when cross IPC open */
    personal.allowed_cross_ipc = KIRA_ANDROID_IPC_ALL_MASK;
    work.allowed_cross_ipc = KIRA_ANDROID_IPC_ALL_MASK;
    priv.allowed_cross_ipc = KIRA_ANDROID_IPC_ALL_MASK;

    chk(!kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_BINDER) &&
        !kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_CLIPBOARD) &&
        !kira_android_profile_ipc_allowed(&personal, &work, KIRA_ANDROID_IPC_LOOPBACK),
        "hard-deny cross-profile binder, clipboard, and loopback");

    chk(!kira_android_profile_ipc_allowed(&personal, &priv, KIRA_ANDROID_IPC_INTENT),
        "hard-deny all cross-profile intents to Private Space");

    /* Lock evicts surfaces, clipboard, notifications, cgroup freeze, and CE key on Private Space */
    chk(kira_android_profile_set_locked(&priv, true, &evict) == 0 &&
        (evict & KIRA_ANDROID_EVICT_CE_KEY) != 0U &&
        !kira_android_profile_ipc_allowed(&priv, &priv, KIRA_ANDROID_IPC_BINDER),
        "lock Private Space revokes CE key and blocks IPC");

    printf("test_w49_t3_n220_waydroid_runtime: PASS=%d FAIL=%d\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
