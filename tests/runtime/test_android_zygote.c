#include "kira_android_zygote.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_parse_spawn_args_full(void) {
    /* 1. Standard AOSP Zygote request with leading argc header */
    const char *req_with_argc =
        "12\n"
        "--runtime-args\n"
        "--setuid=10123\n"
        "--setgid=10123\n"
        "--runtime-flags=0x00000103\n"
        "--mount-external-android-writable\n"
        "--target-sdk-version=34\n"
        "--setgroups=3003,9997,20123,50123\n"
        "--nice-name=com.example.waydroidapp\n"
        "--seinfo=default:targetSdkVersion=34:complete\n"
        "--package-name=com.example.waydroidapp\n"
        "--app-data-dir=/data/user/0/com.example.waydroidapp\n"
        "android.app.ActivityThread\n";

    kira_zygote_spawn_req_t req;
    assert(kira_zygote_parse_spawn_args(req_with_argc, strlen(req_with_argc), &req) ==
           KIRA_ZYGOTE_OK);
    assert(req.has_uid && req.uid == 10123U);
    assert(req.has_gid && req.gid == 10123U);
    assert(req.has_runtime_flags && req.runtime_flags == 0x00000103U);
    assert(req.has_target_sdk && req.target_sdk_version == 34U);
    assert(req.mount_external == KIRA_ZYGOTE_MOUNT_EXTERNAL_ANDROID_WRITABLE);
    assert(req.group_count == 4U);
    assert(req.groups[0] == 3003U);
    assert(req.groups[1] == 9997U);
    assert(req.groups[2] == 20123U);
    assert(req.groups[3] == 50123U);
    assert(strcmp(req.nice_name, "com.example.waydroidapp") == 0);
    assert(strcmp(req.package_name, "com.example.waydroidapp") == 0);
    assert(strcmp(req.seinfo, "default:targetSdkVersion=34:complete") == 0);
    assert(strcmp(req.app_data_dir, "/data/user/0/com.example.waydroidapp") == 0);
    assert(strcmp(req.entry_class, "android.app.ActivityThread") == 0);
    assert(req.parsed_arg_count == 12U);

    /* 2. Raw newline-delimited request without argc header + CRLF + decimal flags */
    const char *req_raw =
        "--setuid=1010042\r\n"
        "--setgid=1010042\r\n"
        "--setgroups=\r\n"
        "--nice-name=org.kira.notes:bg\r\n"
        "--package-name=org.kira.notes\r\n"
        "--target-sdk-version=32\r\n"
        "--runtime-flags=4\r\n"
        "--seinfo=default:targetSdkVersion=32:complete\r\n"
        "--instruction-set=arm64\r\n"
        "--is-top-app\r\n";

    assert(kira_zygote_parse_spawn_args(req_raw, strlen(req_raw), &req) == KIRA_ZYGOTE_OK);
    assert(req.uid == 1010042U);
    assert(req.gid == 1010042U);
    assert(req.group_count == 0U);
    assert(req.target_sdk_version == 32U);
    assert(req.runtime_flags == 4U);
    assert(strcmp(req.nice_name, "org.kira.notes:bg") == 0);
    assert(strcmp(req.package_name, "org.kira.notes") == 0);
    assert(strcmp(req.instruction_set, "arm64") == 0);
    assert(req.is_top_app);
    assert(req.parsed_arg_count == 10U);
}

static void test_parse_spawn_args_errors(void) {
    kira_zygote_spawn_req_t req;

    /* NULL / empty */
    assert(kira_zygote_parse_spawn_args(NULL, 10, &req) == KIRA_ZYGOTE_ERR_INVAL);
    assert(kira_zygote_parse_spawn_args("--setuid=10000\n", 0, &req) == KIRA_ZYGOTE_ERR_INVAL);
    assert(kira_zygote_parse_spawn_args("--setuid=10000\n", 15, NULL) == KIRA_ZYGOTE_ERR_INVAL);

    /* Embedded NUL byte injection */
    const char nul_payload[] = "--setuid=10001\n--nice-name=foo\0bar\n";
    assert(kira_zygote_parse_spawn_args(nul_payload, sizeof(nul_payload) - 1, &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);

    /* Argc mismatch */
    const char *bad_argc = "3\n--setuid=10001\n--setgid=10001\n";
    assert(kira_zygote_parse_spawn_args(bad_argc, strlen(bad_argc), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);

    /* Duplicate security flags */
    const char *dup_uid = "--setuid=10001\n--setuid=10002\n";
    const char *dup_seinfo = "--seinfo=default\n--seinfo=privapp\n";
    const char *dup_groups = "--setgroups=3003\n--setgroups=3003,9997\n";
    const char *dup_caps = "--capabilities=0,0\n--capabilities=1,1\n";
    const char *dup_rflags = "--runtime-flags=0\n--runtime-flags=1\n";
    const char *dup_mount = "--mount-external-default\n--mount-external-full\n";
    const char *dup_datadir = "--app-data-dir=/data/user/0/a\n--app-data-dir=/data/user/0/b\n";
    assert(kira_zygote_parse_spawn_args(dup_uid, strlen(dup_uid), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_seinfo, strlen(dup_seinfo), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_groups, strlen(dup_groups), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_caps, strlen(dup_caps), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_rflags, strlen(dup_rflags), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_mount, strlen(dup_mount), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dup_datadir, strlen(dup_datadir), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);

    /* Path traversal '..' segments in --app-data-dir= */
    const char *dotdot1 = "--setuid=10001\n--app-data-dir=/data/user/0/../system\n";
    const char *dotdot2 = "--setuid=10001\n--app-data-dir=../escape\n";
    const char *dotdot3 = "--setuid=10001\n--app-data-dir=/data/user/0/..\n";
    assert(kira_zygote_parse_spawn_args(dotdot1, strlen(dotdot1), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dotdot2, strlen(dotdot2), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(dotdot3, strlen(dotdot3), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);

    /* Malformed groups (empty element, trailing comma, non-numeric) */
    const char *bad_grp1 = "--setgroups=3003,,9997\n";
    const char *bad_grp2 = "--setgroups=3003,\n";
    const char *bad_grp3 = "--setgroups=3003,root\n";
    assert(kira_zygote_parse_spawn_args(bad_grp1, strlen(bad_grp1), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(bad_grp2, strlen(bad_grp2), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(bad_grp3, strlen(bad_grp3), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);

    /* Invalid negative UID / SDK out of range */
    const char *neg_uid = "--setuid=-1\n";
    const char *zero_sdk = "--target-sdk-version=0\n";
    assert(kira_zygote_parse_spawn_args(neg_uid, strlen(neg_uid), &req) ==
           KIRA_ZYGOTE_ERR_SYNTAX);
    assert(kira_zygote_parse_spawn_args(zero_sdk, strlen(zero_sdk), &req) ==
           KIRA_ZYGOTE_ERR_RANGE);
}

static void test_multiuser_uid_allocator(void) {
    uint32_t uid = 0U;
    uint32_t user_id = 0U;
    uint32_t app_id = 0U;
    bool is_app = false;
    char name[KIRA_ZYGOTE_MAX_UID_NAME_LEN];

    /* Canonical formula: uid = user_id * 100000 + 10000 + app_id */
    assert(kira_zygote_uid_compose(0U, 123U, &uid) == KIRA_ZYGOTE_OK);
    assert(uid == 10123U);
    assert(kira_zygote_format_uid_name(uid, name, sizeof(name)) > 0);
    assert(strcmp(name, "u0_a123") == 0);

    assert(kira_zygote_uid_compose(10U, 42U, &uid) == KIRA_ZYGOTE_OK);
    assert(uid == 1010042U);
    assert(kira_zygote_format_uid_name(uid, name, sizeof(name)) > 0);
    assert(strcmp(name, "u10_a42") == 0);

    assert(kira_zygote_uid_decompose(1010042U, &user_id, &app_id, &is_app) == KIRA_ZYGOTE_OK);
    assert(user_id == 10U && app_id == 42U && is_app);

    /* Reject privileged UIDs < 10000 for untrusted apps (user 0 and multi-user) */
    assert(kira_zygote_uid_validate_untrusted(0U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_validate_untrusted(1000U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_validate_untrusted(2000U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_validate_untrusted(9999U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_validate_untrusted(100000U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_validate_untrusted(101000U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_format_uid_name(0U, name, sizeof(name)) ==
           KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_format_uid_name(1000U, name, sizeof(name)) ==
           KIRA_ZYGOTE_ERR_PRIVILEGED_UID);

    /* Reject out-of-range user_id / app_id */
    assert(kira_zygote_uid_compose(0U, 10000U, &uid) == KIRA_ZYGOTE_ERR_RANGE);
    assert(kira_zygote_uid_compose(KIRA_ZYGOTE_MAX_USER_ID + 1U, 0U, &uid) ==
           KIRA_ZYGOTE_ERR_RANGE);
    assert(kira_zygote_uid_validate_untrusted(25000U) == KIRA_ZYGOTE_ERR_RANGE);

    /* Isolated service UID formatting */
    assert(kira_zygote_format_uid_name(99005U, name, sizeof(name)) > 0);
    assert(strcmp(name, "u0_i5") == 0);
    assert(kira_zygote_format_uid_name(1099007U, name, sizeof(name)) > 0);
    assert(strcmp(name, "u10_i7") == 0);

    /* Bitmap allocator lifecycle for user 0 and user 11 */
    kira_zygote_uid_allocator_t alloc0;
    kira_zygote_uid_allocator_t alloc11;
    assert(kira_zygote_uid_alloc_init(&alloc0, 0U) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_uid_alloc_init(&alloc11, 11U) == KIRA_ZYGOTE_OK);

    uint32_t u0_first = 0U, u0_second = 0U, u11_first = 0U;
    assert(kira_zygote_uid_alloc(&alloc0, &u0_first) == KIRA_ZYGOTE_OK);
    assert(u0_first == 10000U);
    assert(kira_zygote_uid_alloc(&alloc0, &u0_second) == KIRA_ZYGOTE_OK);
    assert(u0_second == 10001U);

    assert(kira_zygote_uid_reserve(&alloc0, 10123U) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_uid_reserve(&alloc0, 10123U) == KIRA_ZYGOTE_ERR_ALREADY_ALLOC);
    assert(kira_zygote_uid_reserve(&alloc0, 1000U) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);
    assert(kira_zygote_uid_reserve(&alloc0, 1110000U) == KIRA_ZYGOTE_ERR_RANGE);

    assert(kira_zygote_uid_free(&alloc0, 10000U) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_uid_free(&alloc0, 10000U) == KIRA_ZYGOTE_ERR_NOT_ALLOC);

    uint32_t u0_reused = 0U;
    assert(kira_zygote_uid_alloc(&alloc0, &u0_reused) == KIRA_ZYGOTE_OK);
    assert(u0_reused == 10000U);

    assert(kira_zygote_uid_alloc(&alloc11, &u11_first) == KIRA_ZYGOTE_OK);
    assert(u11_first == 1110000U);
    assert(kira_zygote_format_uid_name(u11_first, name, sizeof(name)) > 0);
    assert(strcmp(name, "u11_a0") == 0);
}

static void test_sandbox_capability_drop_planner(void) {
    /* 1. Regular .apk requesting dangerous capabilities & privileged groups */
    const char *hostile_apk_cmd =
        "--setuid=10123\n"
        "--setgid=10123\n"
        "--setgroups=0,1000,3003,3004,3005,9997,20123,50123,110123\n"
        "--nice-name=com.untrusted.game\n"
        "--package-name=com.untrusted.game\n"
        "--target-sdk-version=34\n"
        "--runtime-flags=0\n"
        "--seinfo=default:targetSdkVersion=34:complete\n"
        "--capabilities=0xffffffffffffffff,0xffffffffffffffff\n"
        "--mount-external-default\n";

    kira_zygote_spawn_req_t req;
    kira_zygote_sandbox_plan_t plan;
    assert(kira_zygote_parse_spawn_args(hostile_apk_cmd, strlen(hostile_apk_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(req.has_requested_caps);

    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_OK);
    assert(plan.uid == 10123U && plan.gid == 10123U);
    assert(plan.user_id == 0U && plan.app_id == 123U);
    assert(strcmp(plan.uid_name, "u0_a123") == 0);
    assert(plan.proc_class == KIRA_ZYGOTE_PROC_UNTRUSTED_APP);
    assert(strcmp(plan.selinux_domain, "untrusted_app") == 0);

    /* Zero capabilities across all 5 Linux capability sets */
    assert(plan.cap_effective == 0U);
    assert(plan.cap_permitted == 0U);
    assert(plan.cap_inheritable == 0U);
    assert(plan.cap_ambient == 0U);
    assert(plan.cap_bounding == 0U);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_ADMIN)) == 0U);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_RAW)) == 0U);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_DAC_OVERRIDE)) == 0U);
    assert((plan.cap_dropped_mask & KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK) ==
           KIRA_ZYGOTE_CAP_CRITICAL_FORBIDDEN_MASK);
    assert(plan.no_new_privs);
    assert(plan.seccomp_enabled);
    assert(!plan.dumpable);
    assert(plan.mount_ns_private);
    assert(kira_zygote_plan_verify_unprivileged(&plan));

    /* Privileged/cross-user GIDs (0, 1000, 3004, 3005, 110123) stripped; safe GIDs kept */
    assert(plan.allowed_group_count == 4U);
    assert(plan.dropped_group_count == 5U);
    assert(plan.allowed_groups[0] == 3003U);
    assert(plan.allowed_groups[1] == 9997U);
    assert(plan.allowed_groups[2] == 20123U);
    assert(plan.allowed_groups[3] == 50123U);

    /* 2. Reject privileged UID (< 10000) for regular APK */
    const char *root_apk_cmd =
        "--setuid=0\n"
        "--setgid=10123\n"
        "--nice-name=com.evil.root\n"
        "--package-name=com.evil.root\n";
    assert(kira_zygote_parse_spawn_args(root_apk_cmd, strlen(root_apk_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);

    /* 3. Reject system UID (1000) without --start-system-server */
    const char *sys_spoof_cmd =
        "--setuid=1000\n"
        "--setgid=1000\n"
        "--nice-name=com.evil.spoof\n"
        "--package-name=com.evil.spoof\n";
    assert(kira_zygote_parse_spawn_args(sys_spoof_cmd, strlen(sys_spoof_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_PRIVILEGED_UID);

    /* 4. Reject privileged GID (< 10000) and cross-user UID/GID mismatch */
    const char *priv_gid_cmd =
        "--setuid=10123\n"
        "--setgid=0\n"
        "--nice-name=com.evil.gid\n";
    assert(kira_zygote_parse_spawn_args(priv_gid_cmd, strlen(priv_gid_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_PRIVILEGED_GID);

    const char *cross_user_cmd =
        "--setuid=10123\n"
        "--setgid=110123\n"
        "--nice-name=com.evil.cross\n";
    assert(kira_zygote_parse_spawn_args(cross_user_cmd, strlen(cross_user_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_POLICY_DENIED);

    /* 5. Isolated app service gets zero groups, isolated_app domain, no external mount, dumpable=false */
    const char *iso_cmd =
        "--setuid=1099007\n"
        "--setgid=1099007\n"
        "--setgroups=3003,9997\n"
        "--nice-name=com.example.web:sandboxed_process0\n"
        "--package-name=com.example.web\n"
        "--mount-external-full\n"
        "--runtime-flags=0x00000181\n"
        "--target-sdk-version=34\n"
        "--seinfo=default:targetSdkVersion=34:complete\n";
    assert(kira_zygote_parse_spawn_args(iso_cmd, strlen(iso_cmd), &req) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_OK);
    assert(plan.proc_class == KIRA_ZYGOTE_PROC_ISOLATED_APP);
    assert(strcmp(plan.uid_name, "u10_i7") == 0);
    assert(strcmp(plan.selinux_domain, "isolated_app") == 0);
    assert(plan.allowed_group_count == 0U);
    assert(plan.dropped_group_count == 2U);
    assert(!plan.dumpable); /* Enforced false for isolated apps even with JDWP/debug flags */
    assert(plan.mount_external == KIRA_ZYGOTE_MOUNT_EXTERNAL_NONE);
    assert(kira_zygote_plan_verify_unprivileged(&plan));

    /* 5b. Isolated app with mismatched local_gid != local_uid rejected */
    const char *iso_bad_gid =
        "--setuid=1099007\n"
        "--setgid=1099008\n"
        "--nice-name=com.example.web:sandboxed_process1\n"
        "--package-name=com.example.web\n";
    assert(kira_zygote_parse_spawn_args(iso_bad_gid, strlen(iso_bad_gid), &req) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_POLICY_DENIED);

    /* 6. Privileged APK (--seinfo=privapp): denied by default, allowed only with allow_priv_app=true */
    const char *privapp_cmd =
        "--setuid=10050\n"
        "--setgid=10050\n"
        "--setgroups=3003,3009\n"
        "--nice-name=com.android.settings\n"
        "--package-name=com.android.settings\n"
        "--target-sdk-version=34\n"
        "--runtime-flags=1\n"
        "--seinfo=platform:privapp:targetSdkVersion=34:complete\n";
    assert(kira_zygote_parse_spawn_args(privapp_cmd, strlen(privapp_cmd), &req) == KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_ERR_POLICY_DENIED);
    assert(kira_zygote_plan_sandbox_policy(&req, false, &plan) == KIRA_ZYGOTE_ERR_POLICY_DENIED);
    assert(kira_zygote_plan_sandbox_policy(&req, true, &plan) == KIRA_ZYGOTE_OK);
    assert(plan.proc_class == KIRA_ZYGOTE_PROC_PRIV_APP);
    assert(strcmp(plan.selinux_domain, "priv_app") == 0);
    assert(plan.allowed_group_count == 2U);
    assert(plan.dumpable); /* JDWP debug flag set */
    assert(kira_zygote_plan_verify_unprivileged(&plan));

    /* 6b. Manually crafted struct with out-of-bounds group_count clamped & '..' app_data_dir rejected */
    kira_zygote_spawn_req_t crafted;
    memset(&crafted, 0, sizeof(crafted));
    crafted.uid = 10123U;
    crafted.gid = 10123U;
    crafted.has_uid = true;
    crafted.has_gid = true;
    (void)snprintf(crafted.nice_name, sizeof(crafted.nice_name), "com.crafted.app");
    crafted.group_count = KIRA_ZYGOTE_MAX_GROUPS + 20U;
    for (size_t i = 0; i < KIRA_ZYGOTE_MAX_GROUPS; ++i) {
        crafted.groups[i] = 3003U;
    }
    assert(kira_zygote_plan_sandbox(&crafted, &plan) == KIRA_ZYGOTE_OK);
    assert(plan.allowed_group_count == 1U);

    (void)snprintf(crafted.app_data_dir, sizeof(crafted.app_data_dir), "/data/user/0/../root");
    assert(kira_zygote_plan_sandbox(&crafted, &plan) == KIRA_ZYGOTE_ERR_POLICY_DENIED);

    /* 7. Explicit system_server spawn never gets CAP_SYS_ADMIN or CAP_DAC_OVERRIDE */
    const char *sys_server_cmd =
        "--start-system-server\n"
        "--setuid=1000\n"
        "--setgid=1000\n"
        "--nice-name=system_server\n"
        "--capabilities=0xffffffffffffffff,0xffffffffffffffff\n";
    assert(kira_zygote_parse_spawn_args(sys_server_cmd, strlen(sys_server_cmd), &req) ==
           KIRA_ZYGOTE_OK);
    assert(kira_zygote_plan_sandbox(&req, &plan) == KIRA_ZYGOTE_OK);
    assert(plan.proc_class == KIRA_ZYGOTE_PROC_SYSTEM_SERVER);
    assert(strcmp(plan.selinux_domain, "system_server") == 0);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_SYS_ADMIN)) == 0U);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_DAC_OVERRIDE)) == 0U);
    assert((plan.cap_effective & KIRA_ZYGOTE_CAP_BIT(KIRA_ZYGOTE_CAP_NET_RAW)) == 0U);
    assert(!kira_zygote_plan_verify_unprivileged(&plan));
}

int main(void) {
    test_parse_spawn_args_full();
    test_parse_spawn_args_errors();
    test_multiuser_uid_allocator();
    test_sandbox_capability_drop_planner();

    printf("PASS: test_android_zygote (parser, multi-user UID allocator, capability sandbox planner, RFC-W17-T3-B)\n");
    return 0;
}
