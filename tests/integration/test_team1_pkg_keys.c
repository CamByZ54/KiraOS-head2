/*
 * test_team1_pkg_keys.c — KiraOS v0.1.0-alpha Cryptographic Trust-Root Test
 *
 * Standalone C11 test exercising ./build/kira-pkg relative to CWD in an
 * isolated mkdtemp("/tmp/kira_pkg_keys_XXXXXX") workspace (cleaned up on exit):
 *   Test 1: keygen <dir>/keyA and keygen <dir>/keyB -> verify kira.key (32B)
 *           and kira.pub (32B) exist, are non-zero, and are distinct.
 *   Test 2: pack a .kira v2 bundle signed with --key <dir>/keyA/kira.key.
 *   Test 3: verify bundle with --pubkey <dir>/keyA/kira.pub -> MUST PASS (exit 0).
 *   Test 4: verify bundle with --pubkey <dir>/keyB/kira.pub -> MUST FAIL (non-zero).
 *   Test 5: install with --pubkey <dir>/keyA/kira.pub -> list -> remove ->
 *           verify removed cleanly from active store and list output.
 */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define KIRA_PKG_BIN       "./build/kira-pkg"
#define KIRA_KEY_BYTES     32U
#define KIRA_HDR_MAGIC_OFF 0U
#define KIRA_HDR_PUB_OFF   100U
#define KIRA_HDR_SIZE      196U
#define CMD_OUT_CAP        65536U

static int g_checks_run = 0;
static int g_checks_failed = 0;

static void record_check(bool ok, const char *func, int line, const char *detail) {
    g_checks_run++;
    if (!ok) {
        g_checks_failed++;
        fprintf(stderr, "FAIL [%s:%d]: %s\n", func, line, detail);
    }
}

#define CHECK(cond, msg) record_check((cond), __func__, __LINE__, (msg))

static bool join_path(char *dst, size_t cap, const char *dir, const char *name) {
    if (!dst || cap == 0 || !dir || !name) return false;
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    return n > 0 && (size_t)n < cap;
}

static bool write_bytes_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return false;
    bool ok = (len == 0 || fwrite(data, 1, len, fp) == len);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool read_exact_file(const char *path, uint8_t *buf, size_t expected_len) {
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        return false;
    }
    if ((uint64_t)st.st_size != (uint64_t)expected_len) {
        return false;
    }
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    bool ok = (fread(buf, 1, expected_len, fp) == expected_len);
    if (fclose(fp) != 0) ok = false;
    return ok;
}

static bool is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

static bool is_usage_only_output(const char *out) {
    if (!out) return false;
    return strstr(out, "Usage: kira-pkg") != NULL;
}

static int rm_rf(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *dir = opendir(path);
    if (!dir) return -1;

    int rc = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char child[PATH_MAX];
        if (!join_path(child, sizeof(child), path, ent->d_name)) {
            rc = -1;
            continue;
        }
        if (rm_rf(child) != 0) {
            rc = -1;
        }
    }
    closedir(dir);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

/*
 * Run an executable via fork()+execv(), capturing combined stdout+stderr
 * into out_buf and storing the child exit code (or 128+sig) in exit_code_out.
 */
static int run_cmd_capture(const char *const argv[],
                           char *out_buf,
                           size_t out_cap,
                           int *exit_code_out) {
    if (!argv || !argv[0] || !out_buf || out_cap == 0 || !exit_code_out) {
        return -1;
    }
    out_buf[0] = '\0';
    *exit_code_out = -1;

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pipefd[0]);
        (void)dup2(pipefd[1], STDOUT_FILENO);
        (void)dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        char *exec_argv[16];
        size_t i = 0;
        while (argv[i] != NULL && i + 1 < (sizeof(exec_argv) / sizeof(exec_argv[0]))) {
            exec_argv[i] = (char *)(uintptr_t)argv[i];
            i++;
        }
        exec_argv[i] = NULL;

        execv(exec_argv[0], exec_argv);
        _exit(127);
    }

    close(pipefd[1]);
    size_t total = 0;
    for (;;) {
        char chunk[1024];
        ssize_t n = read(pipefd[0], chunk, sizeof(chunk));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (total + 1 < out_cap) {
            size_t avail = out_cap - 1 - total;
            size_t copy = ((size_t)n < avail) ? (size_t)n : avail;
            memcpy(out_buf + total, chunk, copy);
            total += copy;
        }
    }
    out_buf[total] = '\0';
    close(pipefd[0]);

    int status = 0;
    pid_t w;
    do {
        w = waitpid(pid, &status, 0);
    } while (w < 0 && errno == EINTR);
    if (w < 0) {
        return -1;
    }

    if (WIFEXITED(status)) {
        *exit_code_out = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        *exit_code_out = 128 + WTERMSIG(status);
    } else {
        *exit_code_out = -1;
    }
    return 0;
}

typedef enum {
    OPT_POS_TRAILING = 0,
    OPT_POS_LEADING  = 1
} opt_pos_t;

static bool run_keygen_dir(const char *key_dir, char *out, size_t out_cap) {
    const char *argv_bare[] = { KIRA_PKG_BIN, "keygen", key_dir, NULL };
    int rc = -1;
    if (run_cmd_capture(argv_bare, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }

    /* Fallback if keygen requires directory to exist beforehand or uses --keygen */
    (void)mkdir(key_dir, 0700);
    if (run_cmd_capture(argv_bare, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }

    const char *argv_dash[] = { KIRA_PKG_BIN, "--keygen", key_dir, NULL };
    if (run_cmd_capture(argv_dash, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }
    return false;
}

static bool run_pack_with_key(const char *app_id,
                              const char *payload_path,
                              const char *bundle_path,
                              const char *key_path,
                              char *out,
                              size_t out_cap,
                              opt_pos_t *detected_pos) {
    const char *argv_trail[] = {
        KIRA_PKG_BIN, "--pack", app_id, payload_path, bundle_path,
        "--key", key_path, NULL
    };
    int rc = -1;
    struct stat st;
    if (run_cmd_capture(argv_trail, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out) &&
        stat(bundle_path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        if (detected_pos) *detected_pos = OPT_POS_TRAILING;
        return true;
    }

    const char *argv_lead[] = {
        KIRA_PKG_BIN, "--key", key_path, "--pack", app_id, payload_path, bundle_path, NULL
    };
    if (run_cmd_capture(argv_lead, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out) &&
        stat(bundle_path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
        if (detected_pos) *detected_pos = OPT_POS_LEADING;
        return true;
    }
    return false;
}

static int run_verify_with_pubkey(const char *bundle_path,
                                  const char *pubkey_path,
                                  opt_pos_t pos,
                                  char *out,
                                  size_t out_cap) {
    int rc = -1;
    if (pos == OPT_POS_LEADING) {
        const char *argv[] = {
            KIRA_PKG_BIN, "--pubkey", pubkey_path, "--verify", bundle_path, NULL
        };
        if (run_cmd_capture(argv, out, out_cap, &rc) != 0) return -1;
    } else {
        const char *argv[] = {
            KIRA_PKG_BIN, "--verify", bundle_path, "--pubkey", pubkey_path, NULL
        };
        if (run_cmd_capture(argv, out, out_cap, &rc) != 0) return -1;
    }
    return rc;
}

static bool run_install_with_pubkey(const char *bundle_path,
                                    const char *store_dir,
                                    const char *pubkey_path,
                                    opt_pos_t preferred_pos,
                                    char *out,
                                    size_t out_cap) {
    int rc = -1;
    if (preferred_pos == OPT_POS_LEADING) {
        const char *argv_lead[] = {
            KIRA_PKG_BIN, "--pubkey", pubkey_path, "install", bundle_path, store_dir, NULL
        };
        if (run_cmd_capture(argv_lead, out, out_cap, &rc) == 0 &&
            rc == 0 && !is_usage_only_output(out)) {
            return true;
        }
    }

    const char *argv_trail[] = {
        KIRA_PKG_BIN, "install", bundle_path, store_dir, "--pubkey", pubkey_path, NULL
    };
    if (run_cmd_capture(argv_trail, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }

    if (preferred_pos != OPT_POS_LEADING) {
        const char *argv_lead[] = {
            KIRA_PKG_BIN, "--pubkey", pubkey_path, "install", bundle_path, store_dir, NULL
        };
        if (run_cmd_capture(argv_lead, out, out_cap, &rc) == 0 &&
            rc == 0 && !is_usage_only_output(out)) {
            return true;
        }
    }
    return false;
}

static bool run_list(const char *store_dir, char *out, size_t out_cap) {
    const char *argv[] = { KIRA_PKG_BIN, "list", store_dir, NULL };
    int rc = -1;
    return run_cmd_capture(argv, out, out_cap, &rc) == 0 &&
           rc == 0 && !is_usage_only_output(out);
}

static bool run_remove(const char *app_id, const char *store_dir, char *out, size_t out_cap) {
    const char *argv_bare[] = { KIRA_PKG_BIN, "remove", app_id, store_dir, NULL };
    int rc = -1;
    if (run_cmd_capture(argv_bare, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }

    const char *argv_dash[] = { KIRA_PKG_BIN, "--remove", app_id, store_dir, NULL };
    if (run_cmd_capture(argv_dash, out, out_cap, &rc) == 0 &&
        rc == 0 && !is_usage_only_output(out)) {
        return true;
    }
    return false;
}

int main(void) {
    struct stat bin_st;
    CHECK(stat(KIRA_PKG_BIN, &bin_st) == 0 && S_ISREG(bin_st.st_mode),
          "./build/kira-pkg binary exists relative to CWD");
    if (g_checks_failed > 0) {
        return 1;
    }

    char tmpdir[] = "/tmp/kira_pkg_keys_XXXXXX";
    if (mkdtemp(tmpdir) == NULL) {
        fprintf(stderr, "FAIL: mkdtemp(%s) failed (errno=%d)\n", tmpdir, errno);
        return 1;
    }

    char *out = (char *)malloc(CMD_OUT_CAP);
    if (!out) {
        fprintf(stderr, "FAIL: malloc(%u) failed\n", CMD_OUT_CAP);
        (void)rm_rf(tmpdir);
        return 1;
    }

    const char *app_id = "org.kiraos.trustroot.test";
    const char *payload_data = "KIRAOS_V010_ED25519_TRUST_ROOT_PINNED_PAYLOAD\n";
    const size_t payload_len = strlen(payload_data);

    char keyA_dir[PATH_MAX], keyB_dir[PATH_MAX];
    char keyA_priv_path[PATH_MAX], keyA_pub_path[PATH_MAX];
    char keyB_priv_path[PATH_MAX], keyB_pub_path[PATH_MAX];
    char payload_path[PATH_MAX], bundle_path[PATH_MAX], store_dir[PATH_MAX];
    char active_link[PATH_MAX], active_payload[PATH_MAX];

    bool paths_ok =
        join_path(keyA_dir, sizeof(keyA_dir), tmpdir, "keyA") &&
        join_path(keyB_dir, sizeof(keyB_dir), tmpdir, "keyB") &&
        join_path(keyA_priv_path, sizeof(keyA_priv_path), keyA_dir, "kira.key") &&
        join_path(keyA_pub_path, sizeof(keyA_pub_path), keyA_dir, "kira.pub") &&
        join_path(keyB_priv_path, sizeof(keyB_priv_path), keyB_dir, "kira.key") &&
        join_path(keyB_pub_path, sizeof(keyB_pub_path), keyB_dir, "kira.pub") &&
        join_path(payload_path, sizeof(payload_path), tmpdir, "payload.bin") &&
        join_path(bundle_path, sizeof(bundle_path), tmpdir, "signed_by_A.kira") &&
        join_path(store_dir, sizeof(store_dir), tmpdir, "store") &&
        (snprintf(active_link, sizeof(active_link), "%s/active/%s", store_dir, app_id) < (int)sizeof(active_link)) &&
        (snprintf(active_payload, sizeof(active_payload), "%s/active/%s/payload.bin", store_dir, app_id) < (int)sizeof(active_payload));
    CHECK(paths_ok, "constructed all temporary workspace paths");
    if (!paths_ok) goto cleanup;

    /* ------------------------------------------------------------------
     * Test 1: keygen <dir>/keyA and keygen <dir>/keyB
     * ------------------------------------------------------------------ */
    bool kg_a = run_keygen_dir(keyA_dir, out, CMD_OUT_CAP);
    CHECK(kg_a, "Test 1: kira-pkg keygen <dir>/keyA exited 0");

    bool kg_b = run_keygen_dir(keyB_dir, out, CMD_OUT_CAP);
    CHECK(kg_b, "Test 1: kira-pkg keygen <dir>/keyB exited 0");

    uint8_t keyA_priv[KIRA_KEY_BYTES];
    uint8_t keyA_pub[KIRA_KEY_BYTES];
    uint8_t keyB_priv[KIRA_KEY_BYTES];
    uint8_t keyB_pub[KIRA_KEY_BYTES];

    bool r_a_priv = read_exact_file(keyA_priv_path, keyA_priv, KIRA_KEY_BYTES);
    bool r_a_pub  = read_exact_file(keyA_pub_path,  keyA_pub,  KIRA_KEY_BYTES);
    bool r_b_priv = read_exact_file(keyB_priv_path, keyB_priv, KIRA_KEY_BYTES);
    bool r_b_pub  = read_exact_file(keyB_pub_path,  keyB_pub,  KIRA_KEY_BYTES);

    CHECK(r_a_priv, "Test 1: keyA/kira.key exists and is exactly 32 bytes");
    CHECK(r_a_pub,  "Test 1: keyA/kira.pub exists and is exactly 32 bytes");
    CHECK(r_b_priv, "Test 1: keyB/kira.key exists and is exactly 32 bytes");
    CHECK(r_b_pub,  "Test 1: keyB/kira.pub exists and is exactly 32 bytes");

    if (!r_a_priv || !r_a_pub || !r_b_priv || !r_b_pub) {
        goto cleanup;
    }

    CHECK(!is_all_zero(keyA_priv, KIRA_KEY_BYTES), "Test 1: keyA/kira.key is non-zero");
    CHECK(!is_all_zero(keyA_pub,  KIRA_KEY_BYTES), "Test 1: keyA/kira.pub is non-zero");
    CHECK(!is_all_zero(keyB_priv, KIRA_KEY_BYTES), "Test 1: keyB/kira.key is non-zero");
    CHECK(!is_all_zero(keyB_pub,  KIRA_KEY_BYTES), "Test 1: keyB/kira.pub is non-zero");
    CHECK(memcmp(keyA_priv, keyB_priv, KIRA_KEY_BYTES) != 0,
          "Test 1: keyA/kira.key and keyB/kira.key are distinct");
    CHECK(memcmp(keyA_pub, keyB_pub, KIRA_KEY_BYTES) != 0,
          "Test 1: keyA/kira.pub and keyB/kira.pub are distinct");
    CHECK(memcmp(keyA_priv, keyA_pub, KIRA_KEY_BYTES) != 0,
          "Test 1: keyA private and public keys differ");
    CHECK(memcmp(keyB_priv, keyB_pub, KIRA_KEY_BYTES) != 0,
          "Test 1: keyB private and public keys differ");

    /* ------------------------------------------------------------------
     * Test 2: Pack a bundle signed with --key <dir>/keyA/kira.key
     * ------------------------------------------------------------------ */
    CHECK(write_bytes_file(payload_path, payload_data, payload_len),
          "Test 2: wrote sample payload file");

    opt_pos_t opt_pos = OPT_POS_TRAILING;
    bool packed = run_pack_with_key(app_id, payload_path, bundle_path,
                                    keyA_priv_path, out, CMD_OUT_CAP, &opt_pos);
    CHECK(packed, "Test 2: kira-pkg --pack with --key <dir>/keyA/kira.key succeeded");
    if (!packed) goto cleanup;

    {
        uint8_t hdr_buf[KIRA_HDR_SIZE];
        FILE *bf = fopen(bundle_path, "rb");
        bool hdr_ok = (bf != NULL && fread(hdr_buf, 1, sizeof(hdr_buf), bf) == sizeof(hdr_buf));
        if (bf) (void)fclose(bf);
        CHECK(hdr_ok && memcmp(hdr_buf + KIRA_HDR_MAGIC_OFF, "KIRA", 4) == 0,
              "Test 2: packed bundle has valid KIRA header magic");
        CHECK(hdr_ok && memcmp(hdr_buf + KIRA_HDR_PUB_OFF, keyA_pub, KIRA_KEY_BYTES) == 0,
              "Test 2: packed bundle header embeds keyA public key");
    }

    /* ------------------------------------------------------------------
     * Test 3: Verify with --pubkey <dir>/keyA/kira.pub -> MUST PASS (exit 0)
     * ------------------------------------------------------------------ */
    int verify_a_rc = run_verify_with_pubkey(bundle_path, keyA_pub_path, opt_pos, out, CMD_OUT_CAP);
    if (verify_a_rc != 0 || is_usage_only_output(out)) {
        opt_pos_t alt_pos = (opt_pos == OPT_POS_TRAILING) ? OPT_POS_LEADING : OPT_POS_TRAILING;
        int alt_rc = run_verify_with_pubkey(bundle_path, keyA_pub_path, alt_pos, out, CMD_OUT_CAP);
        if (alt_rc == 0 && !is_usage_only_output(out)) {
            opt_pos = alt_pos;
            verify_a_rc = alt_rc;
        }
    }
    CHECK(verify_a_rc == 0 && !is_usage_only_output(out),
          "Test 3: kira-pkg --verify with --pubkey <dir>/keyA/kira.pub passed (exit 0)");

    /* ------------------------------------------------------------------
     * Test 4: Verify with --pubkey <dir>/keyB/kira.pub -> MUST FAIL (non-zero)
     * Uses the exact same option position proven in Test 3 so failure proves
     * real Ed25519 trust-root pinning rather than CLI syntax rejection.
     * ------------------------------------------------------------------ */
    int verify_b_rc = run_verify_with_pubkey(bundle_path, keyB_pub_path, opt_pos, out, CMD_OUT_CAP);
    CHECK(verify_b_rc != 0 && !is_usage_only_output(out),
          "Test 4: kira-pkg --verify with --pubkey <dir>/keyB/kira.pub rejected (non-zero exit)");

    /* ------------------------------------------------------------------
     * Test 5: Install with --pubkey <dir>/keyA/kira.pub -> list -> remove
     *         -> verify removed cleanly
     * ------------------------------------------------------------------ */
    bool installed = run_install_with_pubkey(bundle_path, store_dir, keyA_pub_path,
                                             opt_pos, out, CMD_OUT_CAP);
    CHECK(installed, "Test 5: kira-pkg install with --pubkey <dir>/keyA/kira.pub succeeded");
    if (!installed) goto cleanup;

    {
        uint8_t inst_buf[128];
        bool payload_ok = (payload_len <= sizeof(inst_buf)) &&
                          read_exact_file(active_payload, inst_buf, payload_len) &&
                          (memcmp(inst_buf, payload_data, payload_len) == 0);
        CHECK(payload_ok, "Test 5: installed active payload matches packed payload");
    }

    bool list_before = run_list(store_dir, out, CMD_OUT_CAP);
    CHECK(list_before && strstr(out, app_id) != NULL,
          "Test 5: kira-pkg list reports installed package");

    bool removed = run_remove(app_id, store_dir, out, CMD_OUT_CAP);
    CHECK(removed, "Test 5: kira-pkg remove <app_id> <store_root> exited 0");

    {
        struct stat st;
        bool active_gone = (lstat(active_link, &st) != 0 && errno == ENOENT);
        CHECK(active_gone, "Test 5: active symlink removed after kira-pkg remove");
    }

    bool list_after = run_list(store_dir, out, CMD_OUT_CAP);
    CHECK(list_after && strstr(out, app_id) == NULL,
          "Test 5: kira-pkg list no longer shows removed package");

cleanup:
    free(out);
    int clean_rc = rm_rf(tmpdir);
    CHECK(clean_rc == 0, "cleaned up temporary directory /tmp/kira_pkg_keys_XXXXXX");

    if (g_checks_failed == 0) {
        printf("PASS: test_team1_pkg_keys (%d/%d checks: keygen A/B 32B distinct, --key pack, "
               "--pubkey A pass, --pubkey B pin-reject, install/list/remove clean)\n",
               g_checks_run, g_checks_run);
        return 0;
    }

    fprintf(stderr, "FAIL: test_team1_pkg_keys (%d/%d checks failed)\n",
            g_checks_failed, g_checks_run);
    return 1;
}
