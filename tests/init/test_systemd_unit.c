#include "kira_systemd_unit.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_full_service_parse_and_translate(void) {
    const char *unit_txt =
        "# PostgreSQL-backed API daemon\n"
        "; Semi-colon comment should also be ignored\n"
        "[Unit]\n"
        "Description=KiraOS Third-Party Web API Daemon\n"
        "After=network-online.target local-fs.target postgresql.service\n"
        "Requires=network.target postgresql.service\n"
        "Wants=dbus.service syslog.target\n"
        "\n"
        "[Service]\n"
        "Type=notify\n"
        "User=www-data\n"
        "WorkingDirectory=/srv/api\n"
        "Environment=NODE_ENV=production PORT=8080\n"
        "Environment=\"API_TITLE=KiraOS Zero Systemd\"\n"
        "ExecStart=/usr/bin/api-server --bind 0.0.0.0:8080\n"
        "ExecStop=/usr/bin/api-server --graceful-stop\n"
        "Restart=on-failure\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n";

    kira_sdunit_t u;
    int rc = kira_sdunit_parse(unit_txt, strlen(unit_txt), &u);
    assert(rc == KIRA_SDUNIT_OK);
    assert(u.comments_skipped == 2U);
    assert(strcmp(u.description, "KiraOS Third-Party Web API Daemon") == 0);
    assert(u.after_count == 3U);
    assert(strcmp(u.after[0], "network-online.target") == 0);
    assert(strcmp(u.after[1], "local-fs.target") == 0);
    assert(strcmp(u.after[2], "postgresql.service") == 0);
    assert(u.requires_count == 2U);
    assert(u.wants_count == 2U);

    assert(u.has_type && u.type == KIRA_SDUNIT_TYPE_NOTIFY);
    assert(u.has_restart && u.restart == KIRA_SDUNIT_RESTART_ON_FAILURE);
    assert(strcmp(u.user, "www-data") == 0);
    assert(strcmp(u.working_directory, "/srv/api") == 0);
    assert(strcmp(u.exec_start, "/usr/bin/api-server --bind 0.0.0.0:8080") == 0);
    assert(strcmp(u.exec_stop, "/usr/bin/api-server --graceful-stop") == 0);
    assert(u.env_count == 3U);
    assert(strcmp(u.envs[0].key, "NODE_ENV") == 0 && strcmp(u.envs[0].value, "production") == 0);
    assert(strcmp(u.envs[1].key, "PORT") == 0 && strcmp(u.envs[1].value, "8080") == 0);
    assert(strcmp(u.envs[2].key, "API_TITLE") == 0 && strcmp(u.envs[2].value, "KiraOS Zero Systemd") == 0);

    assert(u.wanted_by_count == 1U);
    assert(strcmp(u.wanted_by[0], "multi-user.target") == 0);

    char conf1[2048];
    char conf2[2048];
    size_t len1 = 0, len2 = 0;
    rc = kira_sdunit_to_kirainit_conf(&u, "web-api.service", conf1, sizeof(conf1), &len1);
    assert(rc == KIRA_SDUNIT_OK);
    assert(len1 == strlen(conf1));

    /* Determinism check: repeated translation yields byte-identical output */
    rc = kira_sdunit_to_kirainit_conf(&u, "web-api.service", conf2, sizeof(conf2), &len2);
    assert(rc == KIRA_SDUNIT_OK);
    assert(len1 == len2 && memcmp(conf1, conf2, len1) == 0);

    /* Verify key translated fields */
    assert(strstr(conf1, "name = web-api\n") != NULL);
    assert(strstr(conf1, "mode = notify\n") != NULL);
    assert(strstr(conf1, "restart = on-failure\n") != NULL);
    assert(strstr(conf1, "notify_ready = true\n") != NULL);
    assert(strstr(conf1, "requires = kira-net,postgresql\n") != NULL);
    assert(strstr(conf1, "after = kira-net,kira-vfs,postgresql\n") != NULL);
    assert(strstr(conf1, "wants = kira-dbus-bridge,kira-logd\n") != NULL);
    assert(strstr(conf1, "wanted_by = kira-boot\n") != NULL);
    assert(strstr(conf1, "seccomp = default-strict\n") != NULL);
    assert(strstr(conf1, "capabilities = none\n") != NULL);
    assert(strstr(conf1, "API_TITLE = KiraOS Zero Systemd\n") != NULL);
}

static void test_defaults_and_service_types(void) {
    const char *oneshot_txt =
        "[Unit]\r\n"
        "Description=One-shot bootstrap task\r\n"
        "[Service]\r\n"
        "Type=oneshot\r\n"
        "ExecStart=/usr/libexec/kira-bootstrap \\\r\n"
        "  --init --quiet\r\n";

    kira_sdunit_t u;
    assert(kira_sdunit_parse(oneshot_txt, strlen(oneshot_txt), &u) == KIRA_SDUNIT_OK);
    assert(u.type == KIRA_SDUNIT_TYPE_ONESHOT);
    assert(u.restart == KIRA_SDUNIT_RESTART_NO);
    assert(strcmp(u.exec_start, "/usr/libexec/kira-bootstrap --init --quiet") == 0);

    char conf[1024];
    size_t len = 0;
    assert(kira_sdunit_to_kirainit_conf(&u, "bootstrap", conf, sizeof(conf), &len) == KIRA_SDUNIT_OK);
    assert(strstr(conf, "mode = oneshot\n") != NULL);
    assert(strstr(conf, "restart = never\n") != NULL);
    assert(strstr(conf, "max_restarts = 0\n") != NULL);
    assert(strstr(conf, "user = nobody\n") != NULL);
    assert(strstr(conf, "workdir = /\n") != NULL);
    assert(strstr(conf, "wanted_by = kira-boot\n") != NULL);

    /* Test forking + always + root capabilities */
    const char *forking_txt =
        "[Service]\n"
        "Type=forking\n"
        "Restart=always\n"
        "User=root\n"
        "ExecStart=/usr/sbin/legacy-daemon -d\n";
    assert(kira_sdunit_parse(forking_txt, strlen(forking_txt), &u) == KIRA_SDUNIT_OK);
    assert(u.type == KIRA_SDUNIT_TYPE_FORKING);
    assert(u.restart == KIRA_SDUNIT_RESTART_ALWAYS);
    assert(kira_sdunit_to_kirainit_conf(&u, "legacy-daemon", conf, sizeof(conf), &len) == KIRA_SDUNIT_OK);
    assert(strstr(conf, "mode = forking\n") != NULL);
    assert(strstr(conf, "restart = always\n") != NULL);
    assert(strstr(conf, "max_restarts = 5\n") != NULL);
    assert(strstr(conf, "capabilities = minimal\n") != NULL);
}

static void test_env_override_and_list_reset(void) {
    const char *txt =
        "[Unit]\n"
        "After=a.service b.service\n"
        "After=\n"
        "After=graphical.target sound.target\n"
        "[Service]\n"
        "Type=simple\n"
        "Environment=FOO=1 BAR=2\n"
        "Environment=FOO=updated\n"
        "ExecStart=/bin/app\n";

    kira_sdunit_t u;
    assert(kira_sdunit_parse(txt, strlen(txt), &u) == KIRA_SDUNIT_OK);
    assert(u.after_count == 2U);
    assert(strcmp(u.after[0], "graphical.target") == 0);
    assert(strcmp(u.after[1], "sound.target") == 0);
    assert(u.env_count == 2U);
    assert(strcmp(u.envs[0].key, "FOO") == 0 && strcmp(u.envs[0].value, "updated") == 0);
    assert(strcmp(u.envs[1].key, "BAR") == 0 && strcmp(u.envs[1].value, "2") == 0);

    char conf[1024];
    assert(kira_sdunit_to_kirainit_conf(&u, "app", conf, sizeof(conf), NULL) == KIRA_SDUNIT_OK);
    assert(strstr(conf, "after = kira-display,kira-audio\n") != NULL);
    assert(strstr(conf, "FOO = updated\n") != NULL);
}

static void test_error_handling(void) {
    kira_sdunit_t u;

    /* Invalid Type value */
    const char *bad_type = "[Service]\nType=dbus\nExecStart=/bin/true\n";
    assert(kira_sdunit_parse(bad_type, strlen(bad_type), &u) == KIRA_SDUNIT_ERR_INVALID_VALUE);
    assert(u.error_line == 2U);

    /* Invalid Restart value */
    const char *bad_restart = "[Service]\nRestart=sometimes\nExecStart=/bin/true\n";
    assert(kira_sdunit_parse(bad_restart, strlen(bad_restart), &u) == KIRA_SDUNIT_ERR_INVALID_VALUE);
    assert(u.error_line == 2U);

    /* Directive before any section */
    const char *no_sec = "ExecStart=/bin/true\n";
    assert(kira_sdunit_parse(no_sec, strlen(no_sec), &u) == KIRA_SDUNIT_ERR_SYNTAX);
    assert(u.error_line == 1U);

    /* Unclosed section header */
    const char *bad_sec = "[Service\nExecStart=/bin/true\n";
    assert(kira_sdunit_parse(bad_sec, strlen(bad_sec), &u) == KIRA_SDUNIT_ERR_SYNTAX);
    assert(u.error_line == 1U);

    /* Missing ExecStart during translation */
    const char *no_exec = "[Unit]\nDescription=No exec\n[Service]\nRestart=no\n";
    assert(kira_sdunit_parse(no_exec, strlen(no_exec), &u) == KIRA_SDUNIT_OK);
    char small[32];
    assert(kira_sdunit_to_kirainit_conf(&u, "noexec", small, sizeof(small), NULL) == KIRA_SDUNIT_ERR_MISSING_EXEC);

    /* Buffer too small reports required length */
    const char *valid = "[Service]\nExecStart=/bin/true\n";
    assert(kira_sdunit_parse(valid, strlen(valid), &u) == KIRA_SDUNIT_OK);
    size_t needed = 0;
    assert(kira_sdunit_to_kirainit_conf(&u, "true-svc", small, sizeof(small), &needed) == KIRA_SDUNIT_ERR_BUF_TOO_SMALL);
    assert(needed > sizeof(small));
}

int main(void) {
    test_full_service_parse_and_translate();
    test_defaults_and_service_types();
    test_env_override_and_list_reset();
    test_error_handling();
    printf("PASS: test_systemd_unit (4 suites: parse/translate, types/defaults, env/reset, errors)\n");
    return 0;
}
