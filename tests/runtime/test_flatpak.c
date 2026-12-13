#define _POSIX_C_SOURCE 200809L

#include "kira_flatpak.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void test_parse_ref_valid(void) {
    kira_flatpak_ref_t ref;
    char formatted[KIRA_FLATPAK_REF_MAX];

    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86_64/stable", &ref) == KIRA_FLATPAK_OK);
    assert(ref.kind == KIRA_FLATPAK_REF_APP);
    assert(strcmp(ref.app_id, "com.valvesoftware.Steam") == 0);
    assert(strcmp(ref.arch, "x86_64") == 0);
    assert(strcmp(ref.branch, "stable") == 0);
    assert(ref.id_segments == 3);
    assert(strcmp(kira_flatpak_kind_str(ref.kind), "app") == 0);
    assert(kira_flatpak_format_ref(&ref, formatted, sizeof(formatted)) == KIRA_FLATPAK_OK);
    assert(strcmp(formatted, "app/com.valvesoftware.Steam/x86_64/stable") == 0);

    assert(kira_flatpak_parse_ref("runtime/org.freedesktop.Platform/x86_64/24.08", &ref) == KIRA_FLATPAK_OK);
    assert(ref.kind == KIRA_FLATPAK_REF_RUNTIME);
    assert(strcmp(ref.app_id, "org.freedesktop.Platform") == 0);
    assert(strcmp(ref.arch, "x86_64") == 0);
    assert(strcmp(ref.branch, "24.08") == 0);
    assert(ref.id_segments == 3);
    assert(strcmp(kira_flatpak_kind_str(ref.kind), "runtime") == 0);

    assert(kira_flatpak_parse_ref("app/io.github.kiraos.Terminal/aarch64/beta-1", &ref) == KIRA_FLATPAK_OK);
    assert(ref.kind == KIRA_FLATPAK_REF_APP);
    assert(strcmp(ref.app_id, "io.github.kiraos.Terminal") == 0);
    assert(strcmp(ref.arch, "aarch64") == 0);
    assert(strcmp(ref.branch, "beta-1") == 0);
    assert(ref.id_segments == 4);
}

static void test_parse_ref_invalid(void) {
    kira_flatpak_ref_t ref;

    assert(kira_flatpak_parse_ref(NULL, &ref) == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86_64/stable", NULL) == KIRA_FLATPAK_ERR_ARGS);

    /* Invalid kind */
    assert(kira_flatpak_parse_ref("ext/com.valvesoftware.Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    /* Fewer than 3 dot segments */
    assert(kira_flatpak_parse_ref("app/com.Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    /* Empty segments / malformed dots */
    assert(kira_flatpak_parse_ref("app/com..Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/.com.valvesoftware.Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam./x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    /* Missing or extra slash components */
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86_64", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86_64/stable/extra", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam//stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    /* Invalid characters in arch / branch / app_id */
    assert(kira_flatpak_parse_ref("app/1com.valvesoftware.Steam/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86 64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.valvesoftware.Steam/x86_64/st able", &ref) == KIRA_FLATPAK_ERR_FORMAT);
}

static void test_parse_metadata_and_eval_standard(void) {
    const char *ini =
        "# KiraOS Flatpak manifest\r\n"
        "[Application]\r\n"
        "name = com.valvesoftware.Steam\r\n"
        "runtime = org.freedesktop.Platform/x86_64/24.08\r\n"
        "sdk = org.freedesktop.Sdk/x86_64/24.08\r\n"
        "command = steam-wrapper\r\n"
        "\r\n"
        "; Sandbox permissions\r\n"
        "[Context]\r\n"
        "shared=network;ipc;\r\n"
        "sockets=wayland;pulseaudio;\r\n"
        "devices=dri;\r\n"
        "filesystems=home:ro;xdg-download;\r\n";

    kira_flatpak_meta_t meta;
    assert(kira_flatpak_parse_metadata(ini, &meta) == KIRA_FLATPAK_OK);
    assert(!meta.is_runtime);
    assert(meta.has_application_section);
    assert(meta.has_context_section);
    assert(strcmp(meta.name, "com.valvesoftware.Steam") == 0);
    assert(strcmp(meta.runtime, "org.freedesktop.Platform/x86_64/24.08") == 0);
    assert(strcmp(meta.sdk, "org.freedesktop.Sdk/x86_64/24.08") == 0);
    assert(strcmp(meta.command, "steam-wrapper") == 0);

    assert(meta.shared_count == 2);
    assert(strcmp(meta.shared[0], "network") == 0);
    assert(strcmp(meta.shared[1], "ipc") == 0);

    assert(meta.sockets_count == 2);
    assert(strcmp(meta.sockets[0], "wayland") == 0);
    assert(strcmp(meta.sockets[1], "pulseaudio") == 0);

    assert(meta.devices_count == 1);
    assert(strcmp(meta.devices[0], "dri") == 0);

    assert(meta.filesystems_count == 2);
    assert(strcmp(meta.filesystems[0].path, "home") == 0);
    assert(meta.filesystems[0].mode == KIRA_FLATPAK_FS_MODE_RO);
    assert(!meta.filesystems[0].negated);
    assert(strcmp(meta.filesystems[1].path, "xdg-download") == 0);
    assert(meta.filesystems[1].mode == KIRA_FLATPAK_FS_MODE_RW);
    assert(!meta.filesystems[1].negated);

    kira_flatpak_sandbox_t sb;
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_OK);
    assert(sb.allow_net);
    assert(sb.allow_ipc);
    assert(sb.allow_wayland);
    assert(!sb.allow_x11);
    assert(sb.allow_gpu_dri);
    assert(sb.allow_audio);
    assert(!sb.allow_all_devices);
    assert(!sb.allow_flatpak_spawn);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_HOME_RO);
    assert(strcmp(kira_flatpak_fs_level_str(sb.fs_access_level), "home:ro") == 0);
    /* net(10) + ipc(5) + wayland(3) + audio(3) + dri(5) + home:ro(15) = 41 */
    assert(sb.risk_score == 41);
    assert(sb.risk_tier == KIRA_FLATPAK_RISK_MODERATE);
    assert(strcmp(kira_flatpak_risk_tier_str(sb.risk_tier), "MODERATE") == 0);
}

static void test_sandbox_tiers_and_negations(void) {
    /* 1. Tightly sandboxed Wayland app (LOW risk) */
    const char *tight_ini =
        "[Application]\n"
        "name=org.kiraos.Notes\n"
        "runtime=org.freedesktop.Platform/x86_64/24.08\n"
        "command=kira-notes\n"
        "[Context]\n"
        "sockets=wayland;pipewire;\n"
        "devices=dri;\n";

    kira_flatpak_meta_t meta;
    kira_flatpak_sandbox_t sb;
    assert(kira_flatpak_parse_metadata(tight_ini, &meta) == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_OK);
    assert(!sb.allow_net);
    assert(sb.allow_wayland);
    assert(!sb.allow_x11);
    assert(sb.allow_audio);
    assert(sb.allow_gpu_dri);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_NONE);
    /* wayland(3) + audio(3) + dri(5) = 11 */
    assert(sb.risk_score == 11);
    assert(sb.risk_tier == KIRA_FLATPAK_RISK_LOW);

    /* 2. Negations & fallback-x11 override */
    const char *override_ini =
        "[Context]\n"
        "shared=network;ipc;!network;\n"
        "sockets=wayland;fallback-x11;\n"
        "filesystems=home;xdg-documents:ro;!home;\n";

    assert(kira_flatpak_parse_metadata(override_ini, &meta) == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_OK);
    assert(!sb.allow_net);
    assert(sb.allow_ipc);
    assert(sb.allow_wayland);
    assert(sb.allow_x11);
    assert(sb.allow_x11_fallback_only);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_XDG_RO);
    /* ipc(5) + wayland(3) + fallback-x11(8) + xdg:ro(5) = 21 */
    assert(sb.risk_score == 21);
    assert(sb.risk_tier == KIRA_FLATPAK_RISK_LOW);

    /* 3. Over-privileged app (CRITICAL risk, clamped to 100) */
    const char *danger_ini =
        "[Application]\n"
        "name=com.example.Unconfined\n"
        "command=unconfined\n"
        "[Context]\n"
        "shared=network;ipc;\n"
        "sockets=x11;session-bus;system-bus;\n"
        "devices=all;\n"
        "filesystems=host;\n"
        "[Session Bus Policy]\n"
        "org.freedesktop.Flatpak=talk\n";

    assert(kira_flatpak_parse_metadata(danger_ini, &meta) == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_OK);
    assert(sb.allow_net);
    assert(sb.allow_x11);
    assert(!sb.allow_x11_fallback_only);
    assert(sb.allow_all_devices);
    assert(sb.allow_gpu_dri); /* implied by devices=all */
    assert(sb.allow_session_bus);
    assert(sb.allow_system_bus);
    assert(sb.allow_flatpak_spawn);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_HOST_RW);
    assert(sb.risk_score == 100);
    assert(sb.risk_tier == KIRA_FLATPAK_RISK_CRITICAL);
}

static void test_parse_metadata_invalid(void) {
    kira_flatpak_meta_t meta;
    kira_flatpak_sandbox_t sb;

    assert(kira_flatpak_parse_metadata(NULL, &meta) == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_parse_metadata("[Context]\n", NULL) == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_eval_sandbox(NULL, &sb) == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_eval_sandbox(&meta, NULL) == KIRA_FLATPAK_ERR_ARGS);

    /* Key outside section */
    assert(kira_flatpak_parse_metadata("name=foo\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    /* Unclosed section header */
    assert(kira_flatpak_parse_metadata("[Application\nname=foo\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    /* Line without '=' */
    assert(kira_flatpak_parse_metadata("[Application]\ninvalid_line\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    /* Empty / comments only */
    assert(kira_flatpak_parse_metadata("# only comment\n\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
}

static void test_traversal_and_control_char_rejection(void) {
    kira_flatpak_ref_t ref;
    kira_flatpak_meta_t meta;
    kira_flatpak_sandbox_t sb;
    char formatted[KIRA_FLATPAK_REF_MAX];

    /* 1. App ID traversal & control-char rejection */
    assert(!kira_flatpak_validate_app_id("../etc/passwd", NULL));
    assert(!kira_flatpak_validate_app_id("com.example..App", NULL));
    assert(!kira_flatpak_validate_app_id("com.example.App\x1b", NULL));
    assert(!kira_flatpak_validate_app_id("com.example.App\x7f", NULL));
    assert(!kira_flatpak_validate_app_id("com.example.\tApp", NULL));
    assert(!kira_flatpak_validate_app_id("com.example.App\n", NULL));

    /* 2. Runtime/app ref traversal (including branch "..") & control-char rejection */
    assert(kira_flatpak_parse_ref("runtime/org.freedesktop.Platform/x86_64/..", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("runtime/org.freedesktop.Platform/x86_64/.", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("runtime/org.freedesktop.Platform/x86_64/24..08", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/../../etc/passwd", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.example.App/x86_64/stable\x07", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.example.App/x86_64/stable\x7f", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.example.App/x86_64\x01/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);

    /* format_ref must reject crafted struct with traversal/control chars */
    memset(&ref, 0, sizeof(ref));
    ref.kind = KIRA_FLATPAK_REF_RUNTIME;
    strcpy(ref.app_id, "org.freedesktop.Platform");
    strcpy(ref.arch, "x86_64");
    strcpy(ref.branch, "..");
    assert(kira_flatpak_format_ref(&ref, formatted, sizeof(formatted)) == KIRA_FLATPAK_ERR_FORMAT);

    /* 3. Metadata [Application] app ID / runtime ref / command traversal & control chars */
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.evil..App\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=../etc/passwd\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.evil.App\x1b[31m\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.example.App\nruntime=org.freedesktop.Platform/x86_64/..\n",
        &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.example.App\nruntime=../../etc/passwd\n",
        &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.example.App\nsdk=org.freedesktop.Sdk/x86_64/24.08\x7f\n",
        &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Application]\nname=com.example.App\ncommand=../../bin/sh\n",
        &meta) == KIRA_FLATPAK_ERR_FORMAT);

    /* 4. Filesystem override traversal & malformed entries */
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=home/../etc;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=xdg-config/../../etc/shadow:ro;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=!home/../etc;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=..;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=/../etc/passwd:rw;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=home\\..\\etc;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=:ro;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=!!home;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=home:ro\x01;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nfilesystems=home\x7f:ro;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);

    /* 5. Control chars & invalid tokens in sockets/devices/shared */
    assert(kira_flatpak_parse_metadata(
        "[Context]\nsockets=wayland\x1b;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\ndevices=dri\x7f;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nshared=network\x0b;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\nsockets=../x11;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata(
        "[Context]\ndevices=!;\n", &meta) == KIRA_FLATPAK_ERR_FORMAT);

    /* 6. Direct struct injection into kira_flatpak_eval_sandbox */
    memset(&meta, 0, sizeof(meta));
    meta.has_context_section = true;
    meta.filesystems_count = 1;
    strcpy(meta.filesystems[0].path, "home/../etc");
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_ERR_FORMAT);

    memset(&meta, 0, sizeof(meta));
    meta.has_context_section = true;
    meta.sockets_count = KIRA_FLATPAK_MAX_ITEMS + 1;
    assert(kira_flatpak_eval_sandbox(&meta, &sb) == KIRA_FLATPAK_ERR_OVERFLOW);

    /* 7. Overflow guard on > KIRA_FLATPAK_MAX_ITEMS entries in [Context] */
    const char *too_many_fs =
        "[Context]\nfilesystems="
        "a1;a2;a3;a4;a5;a6;a7;a8;a9;a10;a11;a12;a13;a14;a15;a16;a17;\n";
    assert(kira_flatpak_parse_metadata(too_many_fs, &meta) == KIRA_FLATPAK_ERR_OVERFLOW);

    const char *too_many_sockets =
        "[Context]\nsockets="
        "s1;s2;s3;s4;s5;s6;s7;s8;s9;s10;s11;s12;s13;s14;s15;s16;s17;\n";
    assert(kira_flatpak_parse_metadata(too_many_sockets, &meta) == KIRA_FLATPAK_ERR_OVERFLOW);
}

static void test_parse_metadata_file_hardening(void) {
    const char *good_path = "./build/test_flatpak_meta.ini";
    const char *link_path = "./build/test_flatpak_meta.link";
    const char *big_path  = "./build/test_flatpak_meta_big.ini";
    kira_flatpak_meta_t meta;

    const char *content =
        "[Application]\n"
        "name=org.kiraos.TestApp\n"
        "runtime=org.freedesktop.Platform/x86_64/24.08\n"
        "[Context]\n"
        "sockets=wayland;\n"
        "filesystems=xdg-documents:ro;\n";

    unlink(good_path);
    unlink(link_path);
    unlink(big_path);

    int fd = open(good_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    ssize_t w = write(fd, content, strlen(content));
    assert(w == (ssize_t)strlen(content));
    close(fd);

    /* Valid regular file succeeds */
    assert(kira_flatpak_parse_metadata_file(good_path, &meta) == KIRA_FLATPAK_OK);
    assert(strcmp(meta.name, "org.kiraos.TestApp") == 0);
    assert(meta.filesystems_count == 1);

    /* Symlink must be rejected (O_NOFOLLOW) */
    assert(symlink("test_flatpak_meta.ini", link_path) == 0);
    assert(kira_flatpak_parse_metadata_file(link_path, &meta) == KIRA_FLATPAK_ERR_IO);

    /* Directory (non-regular S_ISREG) must be rejected */
    assert(kira_flatpak_parse_metadata_file("./build", &meta) == KIRA_FLATPAK_ERR_FORMAT);

    /* Traversal & control chars in file path must be rejected */
    assert(kira_flatpak_parse_metadata_file("./build/../build/test_flatpak_meta.ini", &meta) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata_file("./build/test\x1b.ini", &meta) == KIRA_FLATPAK_ERR_FORMAT);

    /* Oversized file (> KIRA_FLATPAK_METADATA_MAX_BYTES) must be rejected */
    fd = open(big_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(fd >= 0);
    char chunk[1024];
    memset(chunk, ' ', sizeof(chunk));
    chunk[sizeof(chunk) - 1] = '\n';
    for (size_t i = 0; i < (KIRA_FLATPAK_METADATA_MAX_BYTES / sizeof(chunk)) + 2u; i++) {
        w = write(fd, chunk, sizeof(chunk));
        assert(w == (ssize_t)sizeof(chunk));
    }
    close(fd);
    assert(kira_flatpak_parse_metadata_file(big_path, &meta) == KIRA_FLATPAK_ERR_OVERFLOW);

    unlink(good_path);
    unlink(link_path);
    unlink(big_path);
}

static void test_sandbox_escape_audit_and_strict_mode(void) {
    kira_flatpak_meta_t meta;
    kira_flatpak_sandbox_t sb;
    uint32_t flags = 0;
    int status = KIRA_FLATPAK_OK;

    /* 1. Clean tightly sandboxed app passes audit in both permissive and strict modes */
    const char *clean_ini =
        "[Application]\n"
        "name=org.kiraos.SafeEditor\n"
        "runtime=org.freedesktop.Platform/x86_64/24.08\n"
        "command=safe-editor\n"
        "[Context]\n"
        "shared=network;\n"
        "sockets=wayland;pipewire;\n"
        "devices=dri;\n"
        "filesystems=xdg-documents:ro;home:ro;\n";

    assert(kira_flatpak_parse_metadata(clean_ini, &meta) == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(status == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_OK);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(sb.allow_wayland && sb.allow_gpu_dri && sb.allow_audio);

    /* 2. Individual escape: host filesystem (host, host:ro, host-os, /) */
    const char *host_cases[] = {
        "[Context]\nfilesystems=host;\n",
        "[Context]\nfilesystems=host:ro;\n",
        "[Context]\nfilesystems=host-os;\n",
        "[Context]\nfilesystems=/;\n"
    };
    for (size_t i = 0; i < sizeof(host_cases) / sizeof(host_cases[0]); i++) {
        assert(kira_flatpak_parse_metadata(host_cases[i], &meta) == KIRA_FLATPAK_OK);
        flags = kira_flatpak_audit_permissions(&meta, false, &status);
        assert(flags == KIRA_FLATPAK_RISK_FLAG_HOST_FS);
        assert(status == KIRA_FLATPAK_OK);

        flags = kira_flatpak_audit_permissions(&meta, true, &status);
        assert(flags == KIRA_FLATPAK_RISK_FLAG_HOST_FS);
        assert(status == KIRA_FLATPAK_ERR_POLICY);

        assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_ERR_POLICY);
        assert(flags == KIRA_FLATPAK_RISK_FLAG_HOST_FS);
        assert(sb.fs_access_level == KIRA_FLATPAK_FS_NONE);
        assert(sb.risk_score == 0);
    }

    /* 3. Individual escape: session-bus socket */
    assert(kira_flatpak_parse_metadata("[Context]\nsockets=wayland;session-bus;\n", &meta) == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, false, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_SESSION_BUS);
    assert(status == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_SESSION_BUS);
    assert(status == KIRA_FLATPAK_ERR_POLICY);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_ERR_POLICY);
    assert(!sb.allow_session_bus);

    /* 4. Individual escape: devices=all */
    assert(kira_flatpak_parse_metadata("[Context]\ndevices=all;\n", &meta) == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, false, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL);
    assert(status == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL);
    assert(status == KIRA_FLATPAK_ERR_POLICY);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_ERR_POLICY);
    assert(!sb.allow_all_devices);

    /* 5. Individual escape: org.freedesktop.Flatpak talk / own / wildcard */
    const char *flatpak_talk_cases[] = {
        "[Context]\nsockets=wayland;\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\n",
        "[Context]\nsockets=wayland;\n[Session Bus Policy]\norg.freedesktop.Flatpak=own\n",
        "[Context]\nsockets=wayland;\n[Session Bus Policy]\norg.freedesktop.Flatpak.*=talk\n"
    };
    for (size_t i = 0; i < sizeof(flatpak_talk_cases) / sizeof(flatpak_talk_cases[0]); i++) {
        assert(kira_flatpak_parse_metadata(flatpak_talk_cases[i], &meta) == KIRA_FLATPAK_OK);
        flags = kira_flatpak_audit_permissions(&meta, false, &status);
        assert(flags == KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK);
        assert(status == KIRA_FLATPAK_OK);
        flags = kira_flatpak_audit_permissions(&meta, true, &status);
        assert(flags == KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK);
        assert(status == KIRA_FLATPAK_ERR_POLICY);
        assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_ERR_POLICY);
        assert(!sb.allow_flatpak_spawn);
    }

    /* 6. Combined all-4 escapes manifest */
    const char *all_escapes_ini =
        "[Application]\n"
        "name=com.example.AllEscapes\n"
        "command=escape\n"
        "[Context]\n"
        "sockets=session-bus;\n"
        "devices=all;\n"
        "filesystems=host;\n"
        "[Session Bus Policy]\n"
        "org.freedesktop.Flatpak=talk\n";

    uint32_t expected_all = KIRA_FLATPAK_RISK_FLAG_HOST_FS |
                            KIRA_FLATPAK_RISK_FLAG_SESSION_BUS |
                            KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL |
                            KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK;

    assert(kira_flatpak_parse_metadata(all_escapes_ini, &meta) == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, false, &status);
    assert(flags == expected_all);
    assert(status == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox_strict(&meta, false, &sb, &flags) == KIRA_FLATPAK_OK);
    assert(flags == expected_all);
    assert(sb.risk_tier == KIRA_FLATPAK_RISK_CRITICAL);

    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == expected_all);
    assert(status == KIRA_FLATPAK_ERR_POLICY);
    assert(kira_flatpak_audit_permissions(&meta, true, NULL) == expected_all);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_ERR_POLICY);
    assert(flags == expected_all);
    assert(sb.risk_score == 0);

    /* 7. Negated / revoked escapes must pass strict mode cleanly */
    const char *negated_ini =
        "[Context]\n"
        "sockets=wayland;session-bus;!session-bus;\n"
        "devices=all;!all;dri;\n"
        "filesystems=host;!host;xdg-documents:ro;\n"
        "[Session Bus Policy]\n"
        "org.freedesktop.Flatpak=talk\n"
        "org.freedesktop.Flatpak=none\n";

    assert(kira_flatpak_parse_metadata(negated_ini, &meta) == KIRA_FLATPAK_OK);
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(status == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &flags) == KIRA_FLATPAK_OK);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(sb.allow_wayland && sb.allow_gpu_dri);
    assert(!sb.allow_session_bus && !sb.allow_all_devices && !sb.allow_flatpak_spawn);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_XDG_RO);

    /* 8. Error handling: NULL args and malformed struct injection */
    flags = kira_flatpak_audit_permissions(NULL, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(status == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_eval_sandbox_strict(NULL, true, &sb, &flags) == KIRA_FLATPAK_ERR_ARGS);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, NULL, &flags) == KIRA_FLATPAK_ERR_ARGS);

    memset(&meta, 0, sizeof(meta));
    meta.has_context_section = true;
    meta.filesystems_count = 1;
    strcpy(meta.filesystems[0].path, "host/../etc");
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(status == KIRA_FLATPAK_ERR_FORMAT);

    memset(&meta, 0, sizeof(meta));
    meta.has_context_section = true;
    meta.devices_count = KIRA_FLATPAK_MAX_ITEMS + 1;
    flags = kira_flatpak_audit_permissions(&meta, true, &status);
    assert(flags == KIRA_FLATPAK_RISK_FLAG_NONE);
    assert(status == KIRA_FLATPAK_ERR_OVERFLOW);
}

int main(void) {
    test_parse_ref_valid();
    test_parse_ref_invalid();
    test_parse_metadata_and_eval_standard();
    test_sandbox_tiers_and_negations();
    test_parse_metadata_invalid();
    test_traversal_and_control_char_rejection();
    test_parse_metadata_file_hardening();
    test_sandbox_escape_audit_and_strict_mode();

    printf("PASS: test_flatpak (8 suites: app/runtime ref, reverse-DNS validation, INI metadata, sandbox flags, risk scoring, traversal/control-char hardening, safe file reader, sandbox escape audit & strict mode)\n");
    return 0;
}
