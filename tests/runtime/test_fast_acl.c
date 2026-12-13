#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_fast_acl.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_deny_first_capability_acl(void) {
    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1001U, KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE | KIRA_ACL_CAP_EXEC,
                        "org.kiraos.editor");
    assert(kira_acl_token_add_group(&tok, 200U) == KIRA_ACL_OK);
    assert(kira_acl_token_add_group(&tok, 200U) == KIRA_ACL_OK); /* idempotent */
    assert(kira_acl_token_add_group(&tok, 300U) == KIRA_ACL_OK);

    kira_acl_t acl;
    kira_acl_init(&acl, KIRA_ACL_DENY_FIRST);

    /* Default deny on empty ACL */
    uint32_t granted = 0xFFFFFFFFU;
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_READ, &granted) ==
           KIRA_ACL_DECISION_DENY_DEFAULT);
    assert(granted == 0U);

    /* Allow READ|WRITE via group 200 */
    assert(kira_acl_add_ace(&acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_GROUP,
                            200U, KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE) == KIRA_ACL_OK);
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE, &granted) ==
           KIRA_ACL_DECISION_ALLOW);
    assert(granted == (KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE));

    /* Add explicit DENY AFTER ALLOW — deny-first must still override! */
    assert(kira_acl_add_ace(&acl, KIRA_ACL_EFFECT_DENY, KIRA_ACL_MATCH_PRINCIPAL,
                            1001U, KIRA_ACL_CAP_WRITE) == KIRA_ACL_OK);
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_WRITE, &granted) ==
           KIRA_ACL_DECISION_DENY_EXPLICIT);
    assert(granted == 0U);
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_READ | KIRA_ACL_CAP_WRITE, &granted) ==
           KIRA_ACL_DECISION_DENY_EXPLICIT);

    /* Non-denied READ bit remains allowed */
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_READ, &granted) ==
           KIRA_ACL_DECISION_ALLOW);
    assert(granted == KIRA_ACL_CAP_READ);

    /* Restricted token ceiling blocks ADMIN even if MATCH_ANY ALLOW grants it */
    assert(kira_acl_add_ace(&acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_ANY,
                            0U, KIRA_ACL_CAP_ALL) == KIRA_ACL_OK);
    assert(kira_acl_evaluate(&acl, &tok, KIRA_ACL_CAP_ADMIN, &granted) ==
           KIRA_ACL_DECISION_DENY_RESTRICTED);
    assert(granted == 0U);

    /* Invalid inputs fail closed */
    assert(kira_acl_evaluate(NULL, &tok, KIRA_ACL_CAP_READ, NULL) ==
           KIRA_ACL_DECISION_DENY_INVALID);
    assert(kira_acl_evaluate(&acl, NULL, KIRA_ACL_CAP_READ, NULL) ==
           KIRA_ACL_DECISION_DENY_INVALID);
    assert(kira_acl_evaluate(&acl, &tok, 0U, NULL) ==
           KIRA_ACL_DECISION_DENY_INVALID);
    assert(kira_acl_evaluate(&acl, &tok, 0x80000000U, NULL) ==
           KIRA_ACL_DECISION_DENY_INVALID);
}

static void test_unix_socket_residual_gate(void) {
    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1000U, KIRA_ACL_CAP_ALL, "org.kiraos.browser");

    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);

    /* Even with wildcard ALLOW on "/" and full UNIX_CONNECT cap,
     * Landlock ABI 6 residual sockets MUST be blocked! */
    assert(kira_acl_add_ace(&gate.acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_ANY,
                            0U, KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_UNIX_BIND) ==
           KIRA_ACL_OK);
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_ALLOW, "/",
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);

    /* 1. Docker, containerd, podman, systemd, system dbus sockets blocked */
    const char *blocked_socks[] = {
        "/var/run/docker.sock",
        "/run/docker.sock",
        "//var///run/./docker.sock",
        "/var/run/containerd/containerd.sock",
        "/run/containerd/containerd.sock",
        "/var/run/podman/podman.sock",
        "/run/systemd/private",
        "/run/dbus/system_bus_socket",
        "/tmp/ssh-aBc123/agent.4242",
        "/run/user/1000/ssh-agent.socket",
        "/run/user/1000/openssh_agent",
        "/run/user/1000/keyring/ssh",
        "/run/user/1000/gcr/ssh",
        "/run/user/1000/gnupg/S.gpg-agent",
        "/run/user/1000/gpg-agent.extra"
    };
    size_t blocked_cnt = sizeof(blocked_socks) / sizeof(blocked_socks[0]);
    for (size_t i = 0U; i < blocked_cnt; ++i) {
        kira_acl_decision_t dec = kira_acl_check_unix_socket(
            &gate, &tok, blocked_socks[i], KIRA_ACL_CAP_UNIX_CONNECT);
        assert(dec == KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK);
    }

    /* 2. '..' traversal rejected */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/../docker.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_TRAVERSAL);
    assert(kira_acl_check_unix_socket(&gate, &tok, "/../etc/passwd",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_TRAVERSAL);

    /* 3. Relative and control-char paths rejected */
    assert(kira_acl_check_unix_socket(&gate, &tok, "var/run/docker.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_INVALID);
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/\nwayland-0",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_INVALID);

    /* 4. Custom DENY socket rule overrides ALLOW "/" */
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_DENY, "/run/user/1000/secret",
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/secret/ipc.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_EXPLICIT);

    /* 5. Legitimate Wayland socket allowed */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/wayland-0",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_ALLOW);

    /* 6. Unpermitted BIND cap denied by default (only CONNECT rule added) */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/1000/wayland-0",
                                      KIRA_ACL_CAP_UNIX_BIND) ==
           KIRA_ACL_DECISION_DENY_DEFAULT);
}

static void test_symlink_rejection(void) {
    char tmp_dir[] = "/tmp/kira_fast_acl_sym_XXXXXX";
    assert(mkdtemp(tmp_dir) != NULL);

    char sym_path[KIRA_ACL_MAX_PATH_LEN];
    char nested_path[KIRA_ACL_MAX_PATH_LEN];
    assert(snprintf(sym_path, sizeof(sym_path), "%s/sneaky.sock", tmp_dir) < (int)sizeof(sym_path));
    assert(snprintf(nested_path, sizeof(nested_path), "%s/dir_link/child.sock", tmp_dir) < (int)sizeof(nested_path));

    char dir_link[KIRA_ACL_MAX_PATH_LEN];
    assert(snprintf(dir_link, sizeof(dir_link), "%s/dir_link", tmp_dir) < (int)sizeof(dir_link));

    assert(symlink("/var/run/docker.sock", sym_path) == 0);
    assert(symlink("/var/run", dir_link) == 0);

    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1000U, KIRA_ACL_CAP_ALL, "org.kiraos.app");

    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);
    assert(kira_acl_add_ace(&gate.acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_ANY,
                            0U, KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_ALLOW, tmp_dir,
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);

    /* Direct symlink to docker.sock rejected as SYMLINK */
    assert(kira_acl_check_unix_socket(&gate, &tok, sym_path, KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_SYMLINK);

    /* Parent directory symlink rejected even for non-existent child */
    assert(kira_acl_check_unix_socket(&gate, &tok, nested_path, KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_SYMLINK);

    /* Clean up temporary directory */
    unlink(sym_path);
    unlink(dir_link);
    rmdir(tmp_dir);
}

static void test_cross_app_preference_isolation(void) {
    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 1000U, KIRA_ACL_CAP_ALL, "org.kiraos.notes");

    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);
    assert(kira_acl_add_ace(&gate.acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_PRINCIPAL,
                            1000U, KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_PREF_READ) ==
           KIRA_ACL_OK);
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_ALLOW, "/run/kira/prefs",
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);

    /* Centralized cfprefsd socket always blocked */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/var/run/cfprefsd",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_PREF_DOMAIN);

    /* Cross-app preference socket blocked */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/kira/prefs/org.kiraos.vault.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_DENY_PREF_DOMAIN);

    /* Own app preference socket allowed */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/kira/prefs/org.kiraos.notes.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) ==
           KIRA_ACL_DECISION_ALLOW);

    /* Direct preference domain API: cross-app blocked, own-app READ allowed, WRITE default-denied */
    assert(kira_acl_check_pref_domain(&gate.acl, &tok, "com.apple.safari",
                                      KIRA_ACL_CAP_PREF_READ) ==
           KIRA_ACL_DECISION_DENY_PREF_DOMAIN);
    assert(kira_acl_check_pref_domain(&gate.acl, &tok, "org.kiraos.notes",
                                      KIRA_ACL_CAP_PREF_READ) ==
           KIRA_ACL_DECISION_ALLOW);
    assert(kira_acl_check_pref_domain(&gate.acl, &tok, "org.kiraos.notes",
                                      KIRA_ACL_CAP_PREF_WRITE) ==
           KIRA_ACL_DECISION_DENY_DEFAULT);
    assert(kira_acl_check_pref_domain(&gate.acl, &tok, "../evil",
                                      KIRA_ACL_CAP_PREF_READ) ==
           KIRA_ACL_DECISION_DENY_INVALID);
}

int main(void) {
    test_deny_first_capability_acl();
    test_unix_socket_residual_gate();
    test_symlink_rejection();
    test_cross_app_preference_isolation();
    assert(kira_fast_acl_selftest() == 0);
    printf("PASS: test_fast_acl (all N134 assertions passed)\n");
    return 0;
}
