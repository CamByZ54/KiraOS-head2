/*
 * test_team1_w24_e2e.c — KiraOS v0.1.0-alpha Team 1 Wave 24 End-to-End Integration Test
 *
 * Covers all four Team 1 Wave 24 modules via direct C11 public API contracts AND
 * live CLI binary invocations (when built with Wave 24 flags):
 *   1. kira_rescue16k: selftest, init, dispatch_key ('F' A->B->A flip, unknown key
 *      rejection, dry_run=true 'R'/'P' safety), status JSON.
 *   2. kira_txpkg: selftest, init, cas_put, stage_gen, commit_swap, rollback,
 *      gc_sweep in ./build/w24_e2e_tmp (cleaned up on exit).
 *   3. kira_net_iso: selftest, parse_manifest (valid + invalid enum rejection),
 *      build_nft_batch (add/del), render_rules (port 53/853 drop + @vpn_ifaces).
 *   4. kira_kabi612: selftest, probe_caps, build_uring_cve_filter (verified via
 *      BPF VM evaluation that io_uring_register(fd == -1) is blocked with EPERM).
 *   5. Live CLI binaries: ./build/kira-init (--rescue-selftest, --kabi-audit),
 *      ./build/kira-pkg (--tx-selftest, --validate-net-manifest),
 *      ./build/kira-ctl (kabi-audit).
 *
 * Compiles standalone cleanly via scripts/kira-qa-suite.sh:
 *   gcc -std=c11 -O2 -Wall -Wextra -Werror -Iinclude tests/test_team1_w24_e2e.c -lm -o build/t_w24_e2e
 */

#define _GNU_SOURCE

#include "kira_rescue16k.h"
#include "kira_txpkg.h"
#include "kira_net_iso.h"
#include "kira_kabi612.h"

/*
 * Include module implementations for standalone intg:* compilation in
 * scripts/kira-qa-suite.sh. Include kira_kabi612.c first so <linux/pidfd.h>
 * is parsed cleanly before glibc <fcntl.h>; guard <linux/fcntl.h> if needed.
 */
#include <fcntl.h>
#define _LINUX_FCNTL_H
#include "../../src/common/kira_kabi612.c"
#include "../../src/common/kira_rescue16k.c"
#include "../../src/pkg/kira_txpkg.c"
#include "../../src/common/kira_net_iso.c"

#include <dirent.h>
#include <errno.h>
#include <linux/filter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define W24_TMP_DIR "./build/w24_e2e_tmp"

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

/* --------------------------------------------------------------------------
 * Recursive cleanup helper for ./build/w24_e2e_tmp
 * -------------------------------------------------------------------------- */

static int rm_rf_path(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) {
        return (errno == ENOENT) ? 0 : -1;
    }

    if (!S_ISDIR(st.st_mode)) {
        return unlink(path);
    }

    DIR *d = opendir(path);
    if (d == NULL) {
        return -1;
    }

    int rc = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        char child[1024];
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            rc = -1;
            continue;
        }
        if (rm_rf_path(child) != 0) {
            rc = -1;
        }
    }
    closedir(d);

    if (rmdir(path) != 0) {
        rc = -1;
    }
    return rc;
}

static void cleanup_w24_tmp(void) {
    (void)rm_rf_path(W24_TMP_DIR);
}

/* --------------------------------------------------------------------------
 * Minimal cBPF evaluator for verifying seccomp filter semantics
 * -------------------------------------------------------------------------- */

static uint32_t eval_seccomp_bpf(const struct sock_filter *insns, size_t count,
                                 const struct seccomp_data *sd) {
    uint32_t acc = 0U;
    size_t pc = 0U;

    while (pc < count) {
        const struct sock_filter *f = &insns[pc];
        switch (f->code) {
            case (BPF_LD | BPF_W | BPF_ABS): {
                if ((size_t)f->k + sizeof(uint32_t) > sizeof(*sd)) {
                    return 0U;
                }
                memcpy(&acc, ((const uint8_t *)sd) + f->k, sizeof(uint32_t));
                pc++;
                break;
            }
            case (BPF_JMP | BPF_JEQ | BPF_K): {
                pc += 1U + ((acc == f->k) ? (size_t)f->jt : (size_t)f->jf);
                break;
            }
            case (BPF_JMP | BPF_JGE | BPF_K): {
                pc += 1U + ((acc >= f->k) ? (size_t)f->jt : (size_t)f->jf);
                break;
            }
            case (BPF_RET | BPF_K): {
                return f->k;
            }
            default:
                return 0U;
        }
    }
    return 0U;
}

/* --------------------------------------------------------------------------
 * Live CLI subprocess helper using popen()
 * -------------------------------------------------------------------------- */

static int run_cmd_capture(const char *cmd, char *out_buf, size_t out_cap) {
    if (out_buf != NULL && out_cap > 0U) {
        out_buf[0] = '\0';
    }

    FILE *fp = popen(cmd, "r");
    if (fp == NULL) {
        return -1;
    }

    size_t used = 0U;
    if (out_buf != NULL && out_cap > 1U) {
        char chunk[512];
        size_t n;
        while ((n = fread(chunk, 1U, sizeof(chunk), fp)) > 0U) {
            size_t avail = (out_cap - 1U) - used;
            size_t copy = (n < avail) ? n : avail;
            if (copy > 0U) {
                memcpy(out_buf + used, chunk, copy);
                used += copy;
            }
        }
        out_buf[used] = '\0';
    }

    int status = pclose(fp);
    if (status == -1) {
        return -1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return -1;
}

/* --------------------------------------------------------------------------
 * Suite 1: kira_rescue16k E2E
 * -------------------------------------------------------------------------- */

static void test_rescue16k_e2e(void) {
    CHECK(kira_rescue16k_selftest() == 0, "kira_rescue16k_selftest() returns 0");

    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'A');
    CHECK(st.active_slot == 'A', "rescue init sets active_slot='A'");
    CHECK(st.flip_count == 0U, "rescue init sets flip_count=0");
    CHECK(st.rejected_keys == 0U, "rescue init sets rejected_keys=0");

    /* 'F' flips 'A' -> 'B' -> 'A' */
    kira_rescue_action_t a1 = kira_rescue16k_dispatch_key(&st, 'F', true);
    CHECK(a1 == KIRA_RESCUE_KEY_FLIP_AB, "dispatch 'F' returns FLIP_AB (A->B)");
    CHECK(st.active_slot == 'B', "active_slot flipped A->B");
    CHECK(st.flip_count == 1U, "flip_count incremented to 1");

    kira_rescue_action_t a2 = kira_rescue16k_dispatch_key(&st, 'F', true);
    CHECK(a2 == KIRA_RESCUE_KEY_FLIP_AB, "dispatch 'F' returns FLIP_AB (B->A)");
    CHECK(st.active_slot == 'A', "active_slot flipped B->A");
    CHECK(st.flip_count == 2U, "flip_count incremented to 2");

    /* Unknown keys rejected */
    CHECK(kira_rescue16k_dispatch_key(&st, 'X', true) == KIRA_RESCUE_KEY_NONE,
          "unknown key 'X' rejected");
    CHECK(kira_rescue16k_dispatch_key(&st, 'q', true) == KIRA_RESCUE_KEY_NONE,
          "unknown key 'q' rejected");
    CHECK(kira_rescue16k_dispatch_key(&st, '\n', true) == KIRA_RESCUE_KEY_NONE,
          "unknown key '\\n' rejected");
    CHECK(st.rejected_keys == 3U, "rejected_keys incremented to 3");
    CHECK(st.active_slot == 'A', "active_slot unchanged after unknown keys");

    /* dry_run=true 'R'/'P' safe */
    CHECK(kira_rescue16k_dispatch_key(&st, 'R', true) == KIRA_RESCUE_KEY_REBOOT,
          "dry_run=true 'R' returns REBOOT safely");
    CHECK(kira_rescue16k_dispatch_key(&st, 'P', true) == KIRA_RESCUE_KEY_POWEROFF,
          "dry_run=true 'P' returns POWEROFF safely");
    CHECK(st.active_slot == 'A', "active_slot unchanged after dry_run R/P");

    char json[256];
    int jn = kira_rescue16k_format_status_json(&st, json, sizeof(json));
    CHECK(jn > 0 && strstr(json, "\"active_slot\":\"A\"") != NULL,
          "format_status_json reports active_slot A");
}

/* --------------------------------------------------------------------------
 * Suite 2: kira_txpkg E2E (under ./build/w24_e2e_tmp, cleaned up on exit)
 * -------------------------------------------------------------------------- */

static void test_txpkg_e2e(void) {
    CHECK(kira_txpkg_selftest() == 0, "kira_txpkg_selftest() returns 0");

    /* Ensure parent ./build exists and start from a clean W24_TMP_DIR */
    (void)mkdir("./build", 0755);
    cleanup_w24_tmp();

    kira_txpkg_store_t store;
    memset(&store, 0, sizeof(store));
    CHECK(kira_txpkg_init(&store, W24_TMP_DIR) == 0,
          "kira_txpkg_init succeeds in ./build/w24_e2e_tmp");

    const char *p1 = "kiraos-w24-payload-gen1\n";
    const char *p2 = "kiraos-w24-payload-gen2\n";
    const char *p3 = "kiraos-w24-payload-gen3\n";
    char h1[65], h1_dup[65], h2[65], h3[65];

    CHECK(kira_txpkg_cas_put(&store, p1, strlen(p1), h1) == 0 &&
          strlen(h1) == KIRA_TXPKG_HASH_HEX_LEN,
          "cas_put payload 1 produces 64-char sha256");
    CHECK(kira_txpkg_cas_put(&store, p1, strlen(p1), h1_dup) == 0 &&
          strcmp(h1, h1_dup) == 0,
          "cas_put deduplicates identical payload");
    CHECK(kira_txpkg_cas_put(&store, p2, strlen(p2), h2) == 0 &&
          strcmp(h1, h2) != 0,
          "cas_put payload 2 produces distinct sha256");
    CHECK(kira_txpkg_cas_put(&store, p3, strlen(p3), h3) == 0 &&
          strcmp(h2, h3) != 0,
          "cas_put payload 3 produces distinct sha256");

    /* Stage + commit gen 1 -> gen 2 -> gen 3 */
    CHECK(kira_txpkg_stage_gen(&store, 1ULL, "bin/hello", h1) == 0,
          "stage_gen 1 succeeds");
    CHECK(kira_txpkg_commit_swap(&store, 1ULL) == 0 && store.current_gen == 1ULL,
          "commit_swap gen 1 succeeds");

    CHECK(kira_txpkg_stage_gen(&store, 2ULL, "bin/hello", h2) == 0,
          "stage_gen 2 succeeds");
    CHECK(kira_txpkg_commit_swap(&store, 2ULL) == 0 &&
          store.current_gen == 2ULL && store.previous_gen == 1ULL,
          "commit_swap gen 2 succeeds (prev=1)");

    CHECK(kira_txpkg_stage_gen(&store, 3ULL, "bin/hello", h3) == 0,
          "stage_gen 3 succeeds");
    CHECK(kira_txpkg_commit_swap(&store, 3ULL) == 0 &&
          store.current_gen == 3ULL && store.previous_gen == 2ULL,
          "commit_swap gen 3 succeeds (prev=2)");

    /* GC sweep should reclaim unreachable gen 1 CAS object (h1) */
    uint32_t removed = 0U;
    CHECK(kira_txpkg_gc_sweep(&store, &removed) == 0 && removed >= 1U,
          "gc_sweep reclaims unreachable gen 1 CAS object");

    /* Rollback swaps current(3) <-> previous(2) */
    CHECK(kira_txpkg_rollback(&store) == 0 &&
          store.current_gen == 2ULL && store.previous_gen == 3ULL,
          "rollback swaps current=2 and previous=3");

    /* Clean up temp dir and verify removal */
    cleanup_w24_tmp();
    struct stat st;
    CHECK(lstat(W24_TMP_DIR, &st) != 0 && errno == ENOENT,
          "./build/w24_e2e_tmp cleaned up cleanly");
}

/* --------------------------------------------------------------------------
 * Suite 3: kira_net_iso E2E
 * -------------------------------------------------------------------------- */

static void test_net_iso_e2e(void) {
    CHECK(kira_net_iso_selftest() == 0, "kira_net_iso_selftest() returns 0");

    /* Valid manifest */
    const char *valid_ini =
        "[net]\n"
        "mode = vpn-strict\n"
        "dns = encrypted-only\n"
        "vpn_iface = wg0\n";
    kira_net_policy_t pol;
    char err[256];
    memset(&pol, 0, sizeof(pol));
    memset(err, 0, sizeof(err));

    CHECK(kira_net_iso_parse_manifest(valid_ini, &pol, err, sizeof(err)) == 0,
          "parse_manifest accepts valid [net] manifest");
    CHECK(pol.mode == KIRA_NET_MODE_VPN_STRICT, "parsed mode is VPN_STRICT");
    CHECK(pol.dns == KIRA_DNS_MODE_ENCRYPTED_ONLY, "parsed dns is ENCRYPTED_ONLY");
    CHECK((pol.flags & KIRA_NET_FLAG_VPN_STRICT) != 0U &&
          (pol.flags & KIRA_NET_FLAG_DNS_STRICT) != 0U,
          "parsed policy flags include VPN_STRICT and DNS_STRICT");
    CHECK(strcmp(pol.vpn_iface, "wg0") == 0, "parsed vpn_iface is wg0");

    /* Invalid enum rejected fail-closed */
    const char *bad_mode_ini =
        "[net]\n"
        "mode = open-wide-invalid\n"
        "dns = encrypted-only\n";
    memset(err, 0, sizeof(err));
    CHECK(kira_net_iso_parse_manifest(bad_mode_ini, &pol, err, sizeof(err)) != 0 &&
          err[0] != '\0',
          "parse_manifest rejects invalid mode enum with diagnostic");

    const char *bad_dns_ini =
        "[net]\n"
        "mode = direct\n"
        "dns = plaintext-invalid\n";
    memset(err, 0, sizeof(err));
    CHECK(kira_net_iso_parse_manifest(bad_dns_ini, &pol, err, sizeof(err)) != 0 &&
          err[0] != '\0',
          "parse_manifest rejects invalid dns enum with diagnostic");

    /* Re-parse valid policy for rules & batch checks */
    CHECK(kira_net_iso_parse_manifest(valid_ini, &pol, err, sizeof(err)) == 0,
          "re-parse valid manifest succeeds");

    /* Netlink batch builder (add & del) */
    uint8_t batch[512];
    size_t batch_len = 0U;
    CHECK(kira_net_iso_build_nft_batch(0x1122334455667788ULL, true, "cg_vpn_strict",
                                       batch, sizeof(batch), &batch_len) == 0 &&
          batch_len >= sizeof(struct nlmsghdr) * 3U,
          "build_nft_batch(add) succeeds with valid netlink batch");
    struct nlmsghdr first_hdr;
    memcpy(&first_hdr, batch, sizeof(first_hdr));
    CHECK(first_hdr.nlmsg_type == (uint16_t)NFNL_MSG_BATCH_BEGIN,
          "netlink batch starts with NFNL_MSG_BATCH_BEGIN");

    size_t del_len = 0U;
    CHECK(kira_net_iso_build_nft_batch(0x1122334455667788ULL, false, "cg_vpn_strict",
                                       batch, sizeof(batch), &del_len) == 0 &&
          del_len == batch_len,
          "build_nft_batch(del) succeeds with matching batch length");

    /* Render nftables rules: verify port 53/853 drop + @vpn_ifaces */
    char rules[4096];
    int rn = kira_net_iso_render_rules(&pol, rules, sizeof(rules));
    CHECK(rn > 0, "render_rules succeeds");
    CHECK(strstr(rules, "table inet kira_net") != NULL,
          "rendered rules contain table inet kira_net");
    CHECK(strstr(rules, "@vpn_ifaces") != NULL &&
          strstr(rules, "oifname != @vpn_ifaces") != NULL,
          "rendered rules enforce @vpn_ifaces TunnelVision defense");
    CHECK(strstr(rules, "{ 53, 853 }") != NULL &&
          strstr(rules, "drop") != NULL,
          "rendered rules drop cleartext/DoT DNS ports 53 and 853");
}

/* --------------------------------------------------------------------------
 * Suite 4: kira_kabi612 E2E
 * -------------------------------------------------------------------------- */

static void test_kabi612_e2e(void) {
    CHECK(kira_kabi_selftest() == 0, "kira_kabi_selftest() returns 0");

    kira_kabi_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    CHECK(kira_kabi_probe_caps(&caps) == 0, "kira_kabi_probe_caps() returns 0");
    CHECK(caps.blocks_uring_blind_reg, "probe_caps reports blocks_uring_blind_reg=true");
    CHECK(caps.bpf_insn_count > 0U && caps.bpf_insn_count <= 16U,
          "probe_caps reports valid bpf_insn_count");

    struct sock_filter insns[16];
    size_t count = 0U;
    CHECK(kira_kabi_build_uring_cve_filter(insns, 16U, &count) == 0 &&
          count == (size_t)caps.bpf_insn_count,
          "build_uring_cve_filter produces expected instruction count");

    /* Verify BPF program blocks io_uring_register(fd == -1) with EPERM */
    struct seccomp_data sd_block;
    memset(&sd_block, 0, sizeof(sd_block));
    sd_block.arch = AUDIT_ARCH_X86_64;
    sd_block.nr = __NR_io_uring_register;
    sd_block.args[0] = (uint64_t)(int64_t)-1;
    uint32_t ret_block = eval_seccomp_bpf(insns, count, &sd_block);
    CHECK(ret_block == (uint32_t)(SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
          "BPF filter blocks io_uring_register(fd == -1) with EPERM");

    /* Verify BPF program allows io_uring_register(fd >= 0) */
    struct seccomp_data sd_allow_fd;
    memset(&sd_allow_fd, 0, sizeof(sd_allow_fd));
    sd_allow_fd.arch = AUDIT_ARCH_X86_64;
    sd_allow_fd.nr = __NR_io_uring_register;
    sd_allow_fd.args[0] = 3ULL;
    uint32_t ret_allow_fd = eval_seccomp_bpf(insns, count, &sd_allow_fd);
    CHECK(ret_allow_fd == (uint32_t)SECCOMP_RET_ALLOW,
          "BPF filter allows io_uring_register(fd == 3)");

    /* Verify BPF program allows unrelated syscalls even with arg0 == -1 */
    struct seccomp_data sd_other;
    memset(&sd_other, 0, sizeof(sd_other));
    sd_other.arch = AUDIT_ARCH_X86_64;
    sd_other.nr = __NR_getpid;
    sd_other.args[0] = (uint64_t)(int64_t)-1;
    uint32_t ret_other = eval_seccomp_bpf(insns, count, &sd_other);
    CHECK(ret_other == (uint32_t)SECCOMP_RET_ALLOW,
          "BPF filter allows unrelated syscall with arg0 == -1");
}

/* --------------------------------------------------------------------------
 * Suite 5: Live CLI Binaries E2E (when built with Wave 24 flags)
 * -------------------------------------------------------------------------- */

static void test_live_cli_e2e(void) {
    char out[4096];

    /* kira-init */
    if (access("./build/kira-init", X_OK) == 0) {
        char help[4096];
        (void)run_cmd_capture("./build/kira-init --help 2>&1", help, sizeof(help));
        if (strstr(help, "--rescue-selftest") != NULL) {
            int rc1 = run_cmd_capture("./build/kira-init --rescue-selftest 2>&1",
                                      out, sizeof(out));
            CHECK(rc1 == 0 && strstr(out, "PASS") != NULL,
                  "live ./build/kira-init --rescue-selftest exits 0 with PASS");

            int rc2 = run_cmd_capture("./build/kira-init --kabi-audit 2>&1",
                                      out, sizeof(out));
            CHECK(rc2 == 0 && strstr(out, "blocks_uring_blind_reg") != NULL,
                  "live ./build/kira-init --kabi-audit exits 0 with JSON");
        }
    }

    /* kira-pkg */
    if (access("./build/kira-pkg", X_OK) == 0) {
        char help[4096];
        (void)run_cmd_capture("./build/kira-pkg --help 2>&1", help, sizeof(help));
        if (strstr(help, "--tx-selftest") != NULL) {
            int rc1 = run_cmd_capture("./build/kira-pkg --tx-selftest 2>&1",
                                      out, sizeof(out));
            CHECK(rc1 == 0 && strstr(out, "PASS") != NULL,
                  "live ./build/kira-pkg --tx-selftest exits 0 with PASS");

            (void)mkdir("./build", 0755);
            (void)mkdir(W24_TMP_DIR, 0755);
            const char *mpath = W24_TMP_DIR "/valid_net.ini";
            FILE *mf = fopen(mpath, "w");
            CHECK(mf != NULL, "create temp valid_net.ini for kira-pkg CLI test");
            if (mf != NULL) {
                fputs("[net]\nmode = vpn-strict\ndns = encrypted-only\nvpn_iface = wg0\n", mf);
                fclose(mf);

                char cmd[512];
                snprintf(cmd, sizeof(cmd),
                         "./build/kira-pkg --validate-net-manifest %s 2>&1", mpath);
                int rc2 = run_cmd_capture(cmd, out, sizeof(out));
                CHECK(rc2 == 0 && strstr(out, "vpn-strict") != NULL,
                      "live ./build/kira-pkg --validate-net-manifest exits 0");
            }
            cleanup_w24_tmp();
        }
    }

    /* kira-ctl */
    if (access("./build/kira-ctl", X_OK) == 0) {
        char help[4096];
        (void)run_cmd_capture("./build/kira-ctl --help 2>&1", help, sizeof(help));
        if (strstr(help, "kabi-audit") != NULL) {
            int rc = run_cmd_capture("./build/kira-ctl kabi-audit 2>&1",
                                     out, sizeof(out));
            CHECK(rc == 0 && strstr(out, "blocks_uring_blind_reg") != NULL,
                  "live ./build/kira-ctl kabi-audit exits 0 with JSON");
        }
    }
}

int main(void) {
    atexit(cleanup_w24_tmp);

    test_rescue16k_e2e();
    test_txpkg_e2e();
    test_net_iso_e2e();
    test_kabi612_e2e();
    test_live_cli_e2e();

    printf("[test_team1_w24_e2e] checks=%d failed=%d\n", g_checks_run, g_checks_failed);
    return (g_checks_failed == 0) ? 0 : 1;
}
