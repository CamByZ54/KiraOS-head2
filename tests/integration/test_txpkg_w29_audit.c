#define _GNU_SOURCE

#include "kira_txpkg.h"
#include "kira_reloccas.h"
#include "kira_crypto.h"
#include "kira_ed25519.h"
#include "kira_lz4.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;
static int g_audit_findings = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t rd32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -errno;
    }
    ssize_t n = read(fd, buf, cap - 1U);
    close(fd);
    if (n < 0) {
        return -errno;
    }
    buf[n] = '\0';
    return (int)n;
}

static void rm_tree_tmp(const char *path) {
    if (!path || strncmp(path, "/tmp/kira_w29_audit_", 20) != 0) {
        return;
    }
    char cmd[320];
    int n = snprintf(cmd, sizeof(cmd), "rm -rf -- '%s'", path);
    if (n > 0 && (size_t)n < sizeof(cmd)) {
        int sys_rc = system(cmd);
        (void)sys_rc;
    }
}

/* =========================================================================
 * 1. kira_txpkg: Ed25519 / SHA-256 Tamper Rejection
 * ========================================================================= */
static void test_txpkg_ed25519_sha256_tamper(void) {
    char tmpl[] = "/tmp/kira_w29_audit_crypto_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp for crypto test");
    if (!root) {
        return;
    }

    kira_txpkg_store_t st;
    CHECK(kira_txpkg_init(&st, root) == 0, "txpkg_init succeeds");

    /* Put payload and cross-check SHA-256 against kira_crypto */
    const char *payload = "kira-w29-signed-pkg-payload-v1";
    size_t plen = strlen(payload);
    char cas_hex[65];
    CHECK(kira_txpkg_cas_put(&st, payload, plen, cas_hex) == 0, "cas_put payload");

    uint8_t digest[KIRA_SHA256_DIGEST_SIZE];
    char expected_hex[KIRA_SHA256_HEX_SIZE];
    kira_sha256((const uint8_t *)payload, plen, digest);
    kira_sha256_hex(digest, expected_hex);
    CHECK(strcmp(cas_hex, expected_hex) == 0, "cas_put SHA-256 matches kira_crypto");

    /* Empty payload SHA-256 vector & NULL-with-nonzero-len rejection */
    char empty_hex[65];
    CHECK(kira_txpkg_cas_put(&st, NULL, 0U, empty_hex) == 0, "cas_put empty blob");
    CHECK(strcmp(empty_hex,
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
          "empty SHA-256 matches FIPS 180-4");
    CHECK(kira_txpkg_cas_put(&st, NULL, 16U, empty_hex) == -EINVAL,
          "cas_put rejects NULL with len > 0");

    /* Ed25519 manifest signing & adversarial tamper rejection */
    uint8_t seed[KIRA_ED25519_SEED_SIZE];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0xA1U ^ (uint8_t)(i * 17U));
    }
    uint8_t pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    uint8_t sig[KIRA_ED25519_SIGNATURE_SIZE];
    kira_ed25519_derive_public(seed, pk);

    char manifest[256];
    int mlen = snprintf(manifest, sizeof(manifest), "gen=1\npath=bin/kira\nsha256=%s\n", cas_hex);
    CHECK(mlen > 0 && (size_t)mlen < sizeof(manifest), "manifest format");

    kira_ed25519_sign(seed, pk, (const uint8_t *)manifest, (size_t)mlen, sig);
    CHECK(kira_ed25519_verify(pk, (const uint8_t *)manifest, (size_t)mlen, sig) == 1,
          "Ed25519 valid manifest signature verifies");

    /* Tamper 1: 1-bit flip in manifest SHA-256 */
    char bad_manifest[256];
    memcpy(bad_manifest, manifest, (size_t)mlen + 1U);
    bad_manifest[mlen - 2] ^= 0x01;
    CHECK(kira_ed25519_verify(pk, (const uint8_t *)bad_manifest, (size_t)mlen, sig) == 0,
          "Ed25519 rejects 1-bit manifest tamper");

    /* Tamper 2: 1-bit flip in signature R and S */
    uint8_t bad_sig[KIRA_ED25519_SIGNATURE_SIZE];
    memcpy(bad_sig, sig, sizeof(sig));
    bad_sig[0] ^= 0x80U;
    CHECK(kira_ed25519_verify(pk, (const uint8_t *)manifest, (size_t)mlen, bad_sig) == 0,
          "Ed25519 rejects 1-bit signature R tamper");

    memcpy(bad_sig, sig, sizeof(sig));
    bad_sig[32] ^= 0x01U;
    CHECK(kira_ed25519_verify(pk, (const uint8_t *)manifest, (size_t)mlen, bad_sig) == 0,
          "Ed25519 rejects 1-bit signature S tamper");

    /* Tamper 3: non-canonical scalar S >= L (set top bits of S) */
    memcpy(bad_sig, sig, sizeof(sig));
    bad_sig[63] |= 0xF0U;
    CHECK(kira_ed25519_verify(pk, (const uint8_t *)manifest, (size_t)mlen, bad_sig) == 0,
          "Ed25519 rejects non-canonical S >= L");

    /* Tamper 4: wrong public key and all-zero public key */
    uint8_t bad_pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    memcpy(bad_pk, pk, sizeof(pk));
    bad_pk[15] ^= 0x04U;
    CHECK(kira_ed25519_verify(bad_pk, (const uint8_t *)manifest, (size_t)mlen, sig) == 0,
          "Ed25519 rejects wrong public key");

    uint8_t zero_pk[KIRA_ED25519_PUBLIC_KEY_SIZE];
    memset(zero_pk, 0, sizeof(zero_pk));
    CHECK(kira_ed25519_verify(zero_pk, (const uint8_t *)manifest, (size_t)mlen, sig) == 0,
          "Ed25519 rejects all-zero public key");

    kira_ed25519_memzero(seed, sizeof(seed));

    /* SHA-256 digest tamper / malformed hex rejection in stage_gen */
    char mutated_hex[65];
    memcpy(mutated_hex, cas_hex, 65U);
    mutated_hex[0] = (mutated_hex[0] == 'a') ? 'b' : 'a';
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/kira", mutated_hex) == -ENOENT,
          "stage_gen rejects nonexistent 1-char mutated SHA-256");

    char upper_hex[65];
    memcpy(upper_hex, cas_hex, 65U);
    for (size_t i = 0; i < 64U; i++) {
        if (upper_hex[i] >= 'a' && upper_hex[i] <= 'f') {
            upper_hex[i] = (char)(upper_hex[i] - 'a' + 'A');
            break;
        }
    }
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/kira", upper_hex) == -EINVAL,
          "stage_gen rejects uppercase SHA-256 hex");
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/kira", "deadbeef") == -EINVAL,
          "stage_gen rejects short SHA-256 hex");
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/kira", NULL) == -EINVAL,
          "stage_gen rejects NULL SHA-256 hex");
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/kira",
          "../etc/passwd000000000000000000000000000000000000000000000000000") == -EINVAL,
          "stage_gen rejects traversal in SHA-256 hex");

    /*
     * Adversarial on-disk CAS tamper probe:
     * Corrupt cas/<hex> in-place while preserving exact file size, then check
     * whether kira_txpkg_cas_put and kira_txpkg_stage_gen detect the digest mismatch.
     */
    char cas_path[384];
    snprintf(cas_path, sizeof(cas_path), "%s/cas/%s", root, cas_hex);
    if (chmod(cas_path, 0644) == 0) {
        int cfd = open(cas_path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (cfd >= 0) {
            const char *evil = "EVIL-w29-tampered-blob-data-v1"; /* same len == 30 */
            ssize_t wn = write(cfd, evil, plen);
            close(cfd);
            (void)chmod(cas_path, 0444);
            if (wn == (ssize_t)plen) {
                char re_hex[65];
                int put_rc = kira_txpkg_cas_put(&st, payload, plen, re_hex);
                int stg_rc = kira_txpkg_stage_gen(&st, 77U, "bin/tampered_probe", cas_hex);
                char staged_path[384];
                char staged_buf[64];
                snprintf(staged_path, sizeof(staged_path), "%s/staging/gen-77/bin/tampered_probe", root);
                if (stg_rc == 0 && read_file_str(staged_path, staged_buf, sizeof(staged_buf)) > 0 &&
                    strcmp(staged_buf, evil) == 0) {
                    g_audit_findings++;
                    fprintf(stderr,
                            "[AUDIT FINDING #1] src/kira_txpkg.c: on-disk same-size CAS tamper NOT detected! "
                            "cas_put(rc=%d) trusted st_size==len without re-hashing, and "
                            "stage_gen(rc=%d) materialized corrupted CAS blob without SHA-256 verification.\n",
                            put_rc, stg_rc);
                }
            }
        }
    }

    rm_tree_tmp(root);
}

/* =========================================================================
 * 2. kira_txpkg: Path-Traversal & Symlink Escape Rejection
 * ========================================================================= */
static void test_txpkg_path_traversal(void) {
    char tmpl[] = "/tmp/kira_w29_audit_trav_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp for traversal test");
    if (!root) {
        return;
    }

    kira_txpkg_store_t st;
    CHECK(kira_txpkg_init(&st, root) == 0, "txpkg_init for traversal");

    char h1[65];
    CHECK(kira_txpkg_cas_put(&st, "safe-blob", 9U, h1) == 0, "cas_put safe-blob");

    const char *bad_paths[] = {
        "../escape",
        "../../etc/passwd",
        "bin/../escape",
        "bin/../../escape",
        "a/b/..",
        "..",
        ".",
        "./bin/app",
        "bin/./app",
        "bin/.",
        "/etc/passwd",
        "/abs",
        "",
        "bin/",
        "bin//app",
        "///triple",
    };

    for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
        int rc = kira_txpkg_stage_gen(&st, 1U, bad_paths[i], h1);
        CHECK(rc == -EINVAL, "stage_gen rejects traversal/malformed rel_name");
    }
    CHECK(kira_txpkg_stage_gen(&st, 1U, NULL, h1) == -EINVAL,
          "stage_gen rejects NULL rel_name");
    CHECK(kira_txpkg_stage_gen(&st, 0U, "bin/app", h1) == -EINVAL,
          "stage_gen rejects gen_id == 0");

    /* Overlong path (> 512 bytes) and overlong component (> 255 bytes) */
    char long_path[600];
    memset(long_path, 'a', sizeof(long_path) - 1U);
    long_path[sizeof(long_path) - 1U] = '\0';
    CHECK(kira_txpkg_stage_gen(&st, 1U, long_path, h1) == -EINVAL,
          "stage_gen rejects rel_name > 512 bytes");

    char long_comp[270];
    memset(long_comp, 'b', 260U);
    long_comp[260] = '\0';
    CHECK(kira_txpkg_stage_gen(&st, 1U, long_comp, h1) == -EINVAL,
          "stage_gen rejects path component > 255 bytes");

    /* Verify no escape file materialized at root/escape */
    char esc_path[320];
    snprintf(esc_path, sizeof(esc_path), "%s/escape", root);
    struct stat ust;
    CHECK(lstat(esc_path, &ust) != 0 && errno == ENOENT,
          "no escaped file created in store root");

    /* Symlink intermediate directory attack (must be blocked by O_NOFOLLOW) */
    char ext_tmpl[] = "/tmp/kira_w29_audit_symtgt_XXXXXX";
    char *ext_dir = mkdtemp(ext_tmpl);
    CHECK(ext_dir != NULL, "mkdtemp for symlink target");
    if (ext_dir) {
        char gen_dir[320];
        char sym_dir[360];
        snprintf(gen_dir, sizeof(gen_dir), "%s/staging/gen-42", root);
        CHECK(mkdir(gen_dir, 0755) == 0, "create staging/gen-42");
        snprintf(sym_dir, sizeof(sym_dir), "%s/linkdir", gen_dir);
        CHECK(symlink(ext_dir, sym_dir) == 0, "plant symlink in staging/gen-42");

        int rc = kira_txpkg_stage_gen(&st, 42U, "linkdir/pwned", h1);
        CHECK(rc < 0, "stage_gen rejects symlink intermediate dir");

        char pwn_path[360];
        snprintf(pwn_path, sizeof(pwn_path), "%s/pwned", ext_dir);
        CHECK(lstat(pwn_path, &ust) != 0 && errno == ENOENT,
              "symlink target directory untouched");
        rm_tree_tmp(ext_dir);
    }

    rm_tree_tmp(root);
}

/* =========================================================================
 * 3. kira_txpkg: Atomic Rollback, GC & TrainGuard Journal Invariants
 * ========================================================================= */
static void test_txpkg_atomic_rollback_invariants(void) {
    char tmpl[] = "/tmp/kira_w29_audit_roll_XXXXXX";
    char *root = mkdtemp(tmpl);
    CHECK(root != NULL, "mkdtemp for rollback test");
    if (!root) {
        return;
    }

    kira_txpkg_store_t st;
    CHECK(kira_txpkg_init(&st, root) == 0, "txpkg_init rollback");
    CHECK(st.current_gen == 0U && st.previous_gen == 0U, "initial gens are 0");

    char h_v1[65], h_v2[65], h_cfg[65], h_orphan[65];
    CHECK(kira_txpkg_cas_put(&st, "app-version-1", 13U, h_v1) == 0, "cas_put v1");
    CHECK(kira_txpkg_cas_put(&st, "app-version-2", 13U, h_v2) == 0, "cas_put v2");
    CHECK(kira_txpkg_cas_put(&st, "conf-v2", 7U, h_cfg) == 0, "cas_put cfg");
    CHECK(kira_txpkg_cas_put(&st, "unreferenced-orphan", 19U, h_orphan) == 0, "cas_put orphan");

    /* Rollback before any previous generation exists must fail cleanly */
    CHECK(kira_txpkg_rollback(&st) == -ENOENT, "rollback with previous_gen==0 returns -ENOENT");

    /* Commit gen 1 */
    CHECK(kira_txpkg_stage_gen(&st, 1U, "bin/app", h_v1) == 0, "stage gen 1");
    CHECK(kira_txpkg_commit_swap(&st, 1U) == 0, "commit gen 1");
    CHECK(st.current_gen == 1U && st.previous_gen == 0U, "gen 1 active, prev 0");

    /* Rollback still fails because previous_gen == 0 */
    CHECK(kira_txpkg_rollback(&st) == -ENOENT, "rollback after only gen 1 returns -ENOENT");

    /* Commit of unstaged gen must fail without mutating active generation */
    CHECK(kira_txpkg_commit_swap(&st, 999U) == -ENOENT, "commit unstaged gen returns -ENOENT");
    CHECK(st.current_gen == 1U && st.previous_gen == 0U, "failed commit preserves gen state");

    /* Commit gen 2 with two files */
    CHECK(kira_txpkg_stage_gen(&st, 2U, "bin/app", h_v2) == 0, "stage gen 2 bin/app");
    CHECK(kira_txpkg_stage_gen(&st, 2U, "etc/app.conf", h_cfg) == 0, "stage gen 2 etc/app.conf");
    CHECK(kira_txpkg_commit_swap(&st, 2U) == 0, "commit gen 2");
    CHECK(st.current_gen == 2U && st.previous_gen == 1U, "gen 2 active, prev 1");

    char cur_app[320], cur_cfg[320], prev_app[320], buf[64];
    snprintf(cur_app, sizeof(cur_app), "%s/current/bin/app", root);
    snprintf(cur_cfg, sizeof(cur_cfg), "%s/current/etc/app.conf", root);
    snprintf(prev_app, sizeof(prev_app), "%s/previous/bin/app", root);

    CHECK(read_file_str(cur_app, buf, sizeof(buf)) > 0 && strcmp(buf, "app-version-2") == 0,
          "current/bin/app is v2");
    CHECK(read_file_str(cur_cfg, buf, sizeof(buf)) > 0 && strcmp(buf, "conf-v2") == 0,
          "current/etc/app.conf is conf-v2");
    CHECK(read_file_str(prev_app, buf, sizeof(buf)) > 0 && strcmp(buf, "app-version-1") == 0,
          "previous/bin/app is v1");

    /* Atomic rollback gen 2 -> gen 1 */
    CHECK(kira_txpkg_rollback(&st) == 0, "atomic rollback gen 2 -> gen 1");
    CHECK(st.current_gen == 1U && st.previous_gen == 2U, "gen state swapped to 1/2");
    CHECK(read_file_str(cur_app, buf, sizeof(buf)) > 0 && strcmp(buf, "app-version-1") == 0,
          "after rollback current/bin/app is v1");
    struct stat ust;
    CHECK(lstat(cur_cfg, &ust) != 0 && errno == ENOENT,
          "after rollback gen-2-only file absent from current");
    CHECK(read_file_str(prev_app, buf, sizeof(buf)) > 0 && strcmp(buf, "app-version-2") == 0,
          "after rollback previous/bin/app is v2");

    /* Reopen store to verify persisted .kira_state durability */
    kira_txpkg_store_t reopened;
    CHECK(kira_txpkg_init(&reopened, root) == 0, "reopen store");
    CHECK(reopened.current_gen == 1U && reopened.previous_gen == 2U,
          "persisted state matches 1/2 across reopen");

    /* GC sweep reclaims only orphan, keeps reachable current + previous blobs */
    uint32_t removed = 0U;
    CHECK(kira_txpkg_gc_sweep(&reopened, &removed) == 0, "gc_sweep succeeds");
    CHECK(removed == 1U && reopened.cas_objects == 3U, "gc removes only 1 orphan");

    /* Double rollback restores gen 2 cleanly */
    CHECK(kira_txpkg_rollback(&reopened) == 0, "second rollback restores gen 2");
    CHECK(reopened.current_gen == 2U && reopened.previous_gen == 1U, "gen state back to 2/1");
    CHECK(read_file_str(cur_app, buf, sizeof(buf)) > 0 && strcmp(buf, "app-version-2") == 0,
          "current/bin/app restored to v2");

    /* K5a TrainGuard journal CRC32C tamper, truncation, symlink, epoch floor & denylist */
    char journal[320];
    snprintf(journal, sizeof(journal), "%s/train.journal", root);

    kira_train_state_t ts;
    memset(&ts, 0, sizeof(ts));
    ts.version = 1U;
    ts.active_gen = 2U;
    ts.prev_gen = 1U;
    ts.security_epoch_floor = 100ULL;
    ts.phase = KIRA_TRAIN_PENDING_HEALTH;
    CHECK(kira_txpkg_denylist_add(&ts, 42U) == 0, "denylist add gen 42");
    CHECK(kira_txpkg_denylist_contains(&ts, 42U), "denylist contains gen 42");
    CHECK(kira_txpkg_check_epoch_floor(&ts, 99ULL, 3U) == -EACCES,
          "epoch floor rejects downgrade epoch 99 < 100");
    CHECK(kira_txpkg_check_epoch_floor(&ts, 100ULL, 42U) == -EACCES,
          "epoch floor rejects denylisted gen 42");
    CHECK(kira_txpkg_check_epoch_floor(&ts, 100ULL, 3U) == 0,
          "epoch floor allows valid epoch 100 gen 3");

    CHECK(kira_txpkg_train_save(journal, &ts) == 0, "train_save valid journal");
    kira_train_state_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    CHECK(kira_txpkg_train_load(journal, &loaded) == 0, "train_load valid journal");
    CHECK(loaded.active_gen == 2U && loaded.security_epoch_floor == 100ULL,
          "loaded train journal matches saved fields");

    /* Flip 1 bit in journal payload -> CRC32C tamper rejection */
    int jfd = open(journal, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    CHECK(jfd >= 0, "open journal for tamper");
    if (jfd >= 0) {
        uint8_t b = 0;
        CHECK(pread(jfd, &b, 1U, 16) == 1, "pread journal byte");
        b ^= 0x01U;
        CHECK(pwrite(jfd, &b, 1U, 16) == 1, "pwrite tampered byte");
        close(jfd);
    }
    CHECK(kira_txpkg_train_load(journal, &loaded) == -EBADMSG,
          "train_load rejects 1-bit journal tamper");

    /* Truncated journal (255 bytes) -> -EBADMSG */
    CHECK(truncate(journal, (off_t)(sizeof(kira_train_state_t) - 1U)) == 0, "truncate journal");
    CHECK(kira_txpkg_train_load(journal, &loaded) == -EBADMSG,
          "train_load rejects truncated journal");

    /* Symlink journal -> rejected via O_NOFOLLOW */
    char sym_j[320];
    snprintf(sym_j, sizeof(sym_j), "%s/train.sym", root);
    CHECK(kira_txpkg_train_save(journal, &ts) == 0, "re-save valid journal");
    CHECK(symlink(journal, sym_j) == 0, "create symlink to journal");
    CHECK(kira_txpkg_train_load(sym_j, &loaded) == -ELOOP,
          "train_load rejects symlink journal");

    rm_tree_tmp(root);
}

/* =========================================================================
 * 4. kira_reloccas: BCJ x86 E8/E9 Round-Trip Fidelity & Exact-Bounds Safety
 * ========================================================================= */
static void test_reloccas_bcj_x86_fidelity(void) {
    /* Null and sub-instruction lengths must be no-ops without crashing */
    kira_rcas_bcj_x86_encode(NULL, 0U, 0U);
    kira_rcas_bcj_x86_decode(NULL, 0U, 0U);
    kira_rcas_bcj_x86_encode(NULL, 16U, 0x401000U);
    kira_rcas_bcj_x86_decode(NULL, 16U, 0x401000U);

    /* Known arithmetic check: CALL (E8) + JMP (E9) + 32-bit wraparound */
    uint8_t vec[10];
    vec[0] = 0xE8U;
    wr32_le(vec + 1, 0x00000100U);
    vec[5] = 0xE9U;
    wr32_le(vec + 6, 0xFFFFFFF0U);

    uint8_t orig_vec[10];
    memcpy(orig_vec, vec, sizeof(vec));

    const uint32_t vaddr = 0xFFFFF000U;
    kira_rcas_bcj_x86_encode(vec, sizeof(vec), vaddr);
    CHECK(vec[0] == 0xE8U && vec[5] == 0xE9U, "BCJ preserves E8/E9 opcodes");
    CHECK(rd32_le(vec + 1) == (uint32_t)(0x00000100U + vaddr + 5U),
          "BCJ E8 abs_v matches rel + base + pos + 5");
    CHECK(rd32_le(vec + 6) == (uint32_t)(0xFFFFFFF0U + vaddr + 10U),
          "BCJ E9 abs_v matches wraparound arithmetic");

    kira_rcas_bcj_x86_decode(vec, sizeof(vec), vaddr);
    CHECK(memcmp(vec, orig_vec, sizeof(vec)) == 0,
          "BCJ wraparound round-trip is bit-exact");

    /*
     * Exact-size heap allocations (ASan-sensitive) across boundary lengths:
     * 0..16, 31..33, 63..65, 4095..4097, 65536 with adversarial patterns:
     * all-E8, all-E9, alternating E8/E9, trailing E8/E9 at len-4..len-1, PRNG.
     */
    const size_t lens[] = {
        0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U, 10U,
        15U, 16U, 31U, 32U, 63U, 64U, 65U, 4095U, 4096U, 4097U, KIRA_RCAS_FRAME_SZ
    };

    uint32_t rng = 0xCAFEBABEU;
    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t len = lens[li];
        for (int mode = 0; mode < 4; mode++) {
            uint8_t *orig = (uint8_t *)malloc(len > 0U ? len : 1U);
            uint8_t *work = (uint8_t *)malloc(len > 0U ? len : 1U);
            CHECK(orig != NULL && work != NULL, "malloc exact-size BCJ buffer");
            if (!orig || !work) {
                free(orig);
                free(work);
                continue;
            }
            for (size_t i = 0; i < len; i++) {
                if (mode == 0) {
                    orig[i] = 0xE8U;
                } else if (mode == 1) {
                    orig[i] = 0xE9U;
                } else if (mode == 2) {
                    orig[i] = (i & 1U) ? 0xE9U : 0xE8U;
                } else {
                    rng = rng * 1664525U + 1013904223U;
                    orig[i] = (uint8_t)(rng >> 24);
                }
            }
            /* Force trailing E8/E9 near the end of buffer to stress pos+5<=len */
            if (len >= 1U) orig[len - 1U] = 0xE8U;
            if (len >= 2U) orig[len - 2U] = 0xE9U;
            if (len >= 3U) orig[len - 3U] = 0xE8U;
            if (len >= 4U) orig[len - 4U] = 0xE9U;

            memcpy(work, orig, len);
            kira_rcas_bcj_x86_encode(work, len, 0x00401000U + (uint32_t)li);
            if (len < 5U) {
                CHECK(memcmp(work, orig, len) == 0, "BCJ len<5 leaves bytes unchanged");
            }
            kira_rcas_bcj_x86_decode(work, len, 0x00401000U + (uint32_t)li);
            CHECK(memcmp(work, orig, len) == 0, "BCJ encode/decode exact round-trip");

            free(orig);
            free(work);
        }
    }

    /* Full 64 KiB frame encode + apply round-trip with BCJ enabled & disabled */
    uint8_t *base = (uint8_t *)malloc(KIRA_RCAS_FRAME_SZ);
    uint8_t *target = (uint8_t *)malloc(KIRA_RCAS_FRAME_SZ);
    uint8_t *out = (uint8_t *)malloc(KIRA_RCAS_FRAME_SZ);
    size_t delta_cap = kira_lz4_compress_bound(KIRA_RCAS_FRAME_SZ);
    uint8_t *delta = (uint8_t *)malloc(delta_cap);
    CHECK(base && target && out && delta, "malloc 64KiB RCAS frame buffers");

    if (base && target && out && delta) {
        for (size_t i = 0; i < KIRA_RCAS_FRAME_SZ; i++) {
            base[i] = (uint8_t)((i * 53U + 7U) & 0xFFU);
            target[i] = base[i];
        }
        for (size_t i = 0; i + 5U <= KIRA_RCAS_FRAME_SZ; i += 64U) {
            uint32_t abs_t = 0x00100000U + (uint32_t)((i / 64U) & 15U) * 128U;
            base[i] = (i & 64U) ? 0xE9U : 0xE8U;
            wr32_le(base + i + 1U, abs_t - (uint32_t)(i + 5U));
            target[i] = base[i];
            wr32_le(target + i + 1U, abs_t - (uint32_t)(i + 5U));
        }

        /* Probe sparse 64 KiB diff (16 bytes changed): encode succeeds, apply trips 64x cap */
        target[4096] ^= 0xAAU;
        kira_rcas_frame_hdr_t sparse_hdr;
        if (kira_rcas_encode_frame(base, KIRA_RCAS_FRAME_SZ,
                                   target, KIRA_RCAS_FRAME_SZ,
                                   76ULL, true, &sparse_hdr, delta, delta_cap) == 0) {
            int sparse_rc = kira_rcas_apply_frame(base, KIRA_RCAS_FRAME_SZ, &sparse_hdr,
                                                  delta, sparse_hdr.delta_lz4_len, 76ULL,
                                                  out, KIRA_RCAS_FRAME_SZ);
            if (sparse_rc == KIRA_LZ4_ERR_BOMB) {
                g_audit_findings++;
                fprintf(stderr,
                        "[AUDIT FINDING #2] src/kira_reloccas.c: legitimate 1-byte sparse diff on 64KiB frame "
                        "encoded to %uB LZ4 (>64x ratio) and was rejected by apply_frame with KIRA_LZ4_ERR_BOMB (%d).\n",
                        sparse_hdr.delta_lz4_len, sparse_rc);
            }
        }

        /* Introduce 2048 bytes of pseudo-random diff across multiple 4 KiB Merkle leaves */
        uint32_t drng = 0x9E3779B9U;
        for (size_t i = 0; i < 2048U; i++) {
            drng = drng * 1664525U + 1013904223U;
            target[4090U + i] ^= (uint8_t)(drng >> 24);
        }

        kira_rcas_frame_hdr_t hdr;
        CHECK(kira_rcas_encode_frame(base, KIRA_RCAS_FRAME_SZ,
                                     target, KIRA_RCAS_FRAME_SZ,
                                     77ULL, true, &hdr, delta, delta_cap) == 0,
              "64KiB RCAS encode_frame with BCJ");
        CHECK((hdr.flags & KIRA_RCAS_FLAG_BCJ_X86) != 0U, "BCJ flag set");
        CHECK(kira_rcas_apply_frame(base, KIRA_RCAS_FRAME_SZ, &hdr,
                                    delta, hdr.delta_lz4_len, 77ULL,
                                    out, KIRA_RCAS_FRAME_SZ) == 0,
              "64KiB RCAS apply_frame with BCJ");
        CHECK(memcmp(out, target, KIRA_RCAS_FRAME_SZ) == 0,
              "64KiB RCAS BCJ round-trip bit-exact");

        /* Empty base (base=NULL, base_len=0) -> non-empty target */
        memset(out, 0, KIRA_RCAS_FRAME_SZ);
        CHECK(kira_rcas_encode_frame(NULL, 0U, target, 1025U,
                                     10ULL, true, &hdr, delta, delta_cap) == 0,
              "RCAS encode_frame with empty base");
        CHECK(kira_rcas_apply_frame(NULL, 0U, &hdr, delta, hdr.delta_lz4_len,
                                    10ULL, out, 1025U) == 0,
              "RCAS apply_frame with empty base");
        CHECK(memcmp(out, target, 1025U) == 0, "empty-base round-trip bit-exact");
    }

    free(base);
    free(target);
    free(out);
    free(delta);
}

/* =========================================================================
 * 5. kira_reloccas: Truncated & Malformed Buffer Bounds Rejection (Zero OOB)
 * ========================================================================= */
static void test_reloccas_malformed_bounds(void) {
    uint8_t base[512];
    uint8_t target[512];
    for (size_t i = 0; i < sizeof(base); i++) {
        base[i] = (uint8_t)(i * 13U + 3U);
        target[i] = (uint8_t)(base[i] ^ ((i >= 100U && i < 200U) ? 0x3CU : 0x00U));
    }
    target[0] = 0xE8U;
    target[128] = 0xE9U;

    uint8_t delta[2048];
    kira_rcas_frame_hdr_t hdr;
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, sizeof(target),
                                 50ULL, true, &hdr, delta, sizeof(delta)) == 0,
          "encode baseline frame for malformed tests");

    /* Invalid encode_frame bounds */
    CHECK(kira_rcas_encode_frame(base, sizeof(base), NULL, sizeof(target),
                                 50ULL, true, &hdr, delta, sizeof(delta)) < 0,
          "encode rejects NULL target");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, 0U,
                                 50ULL, true, &hdr, delta, sizeof(delta)) < 0,
          "encode rejects target_len == 0");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, KIRA_RCAS_FRAME_SZ + 1U,
                                 50ULL, true, &hdr, delta, sizeof(delta)) < 0,
          "encode rejects target_len > 64KiB");
    CHECK(kira_rcas_encode_frame(NULL, 16U, target, sizeof(target),
                                 50ULL, true, &hdr, delta, sizeof(delta)) < 0,
          "encode rejects NULL base with base_len > 0");
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, sizeof(target),
                                 50ULL, true, &hdr, delta, 1U) < 0,
          "encode rejects undersized out_cap");

    /* Prepare output buffer with canary to verify zero writes on any rejection */
    uint8_t out[512];
    uint8_t canary[512];
    memset(canary, 0xCC, sizeof(canary));

    /* Re-encode clean header */
    CHECK(kira_rcas_encode_frame(base, sizeof(base), target, sizeof(target),
                                 50ULL, true, &hdr, delta, sizeof(delta)) == 0,
          "re-encode clean frame");

    /* Header field tampering & bounds checks */
    kira_rcas_frame_hdr_t bad = hdr;
    memset(out, 0xCC, sizeof(out));
    bad.magic ^= 1U;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects bad magic");
    CHECK(memcmp(out, canary, sizeof(out)) == 0, "bad magic leaves out untouched");

    bad = hdr;
    bad.version = 2U;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects bad version");

    bad = hdr;
    bad.flags = 0x0002U;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects unknown flags");

    bad = hdr;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                51ULL, out, sizeof(out)) < 0,
          "apply rejects epoch downgrade");

    bad = hdr;
    bad.target_size = 0U;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects target_size == 0");

    bad = hdr;
    bad.target_size = KIRA_RCAS_FRAME_SZ + 1U;
    CHECK(kira_rcas_apply_frame(base, sizeof(base), &bad, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects target_size > 64KiB");

    CHECK(kira_rcas_apply_frame(base, sizeof(base), &hdr, delta, hdr.delta_lz4_len,
                                50ULL, out, sizeof(out) - 1U) < 0,
          "apply rejects out_cap < target_size");

    CHECK(kira_rcas_apply_frame(base, sizeof(base), &hdr, delta, 0U,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects delta_len == 0");

    CHECK(kira_rcas_apply_frame(base, sizeof(base), &hdr, delta, hdr.delta_lz4_len - 1U,
                                50ULL, out, sizeof(out)) < 0,
          "apply rejects delta_len != hdr.delta_lz4_len");

    /* Truncated LZ4 delta at every prefix length 1 .. delta_lz4_len - 1 (exact heap alloc) */
    for (size_t tlen = 1U; tlen < hdr.delta_lz4_len; tlen++) {
        uint8_t *trunc_buf = (uint8_t *)malloc(tlen);
        CHECK(trunc_buf != NULL, "malloc truncated delta");
        if (!trunc_buf) {
            break;
        }
        memcpy(trunc_buf, delta, tlen);
        bad = hdr;
        bad.delta_lz4_len = (uint32_t)tlen;
        memset(out, 0xCC, sizeof(out));
        int rc = kira_rcas_apply_frame(base, sizeof(base), &bad, trunc_buf, tlen,
                                       50ULL, out, sizeof(out));
        CHECK(rc < 0, "apply rejects truncated LZ4 delta without OOB");
        CHECK(memcmp(out, canary, sizeof(out)) == 0, "truncated delta leaves out untouched");
        free(trunc_buf);
    }

    /* Crafted malformed LZ4 payloads (exact heap allocs for ASan verification) */
    const uint8_t malformed_1[] = { 0xF0U, 0xFFU, 0xFFU, 0xFFU }; /* truncated literal varint */
    const uint8_t malformed_2[] = { 0x10U, 0x41U, 0x00U, 0x00U }; /* match offset == 0 */
    const uint8_t malformed_3[] = { 0x10U, 0x41U, 0xFFU, 0xFFU }; /* match offset > out_pos */
    const uint8_t malformed_4[] = { 0x1FU, 0x41U, 0x01U, 0x00U, 0xFFU, 0xFFU }; /* truncated match varint */
    const uint8_t malformed_5[] = { 0x50U, 0x01U, 0x02U }; /* literal length > remaining src */
    const uint8_t malformed_6[] = { 0x10U, 0xAAU }; /* valid 1-byte LZ4, but dec_len != target_size */

    const struct {
        const uint8_t *buf;
        size_t len;
        const char *label;
    } crafted[] = {
        { malformed_1, sizeof(malformed_1), "truncated literal varint" },
        { malformed_2, sizeof(malformed_2), "zero match offset" },
        { malformed_3, sizeof(malformed_3), "OOB back-reference offset" },
        { malformed_4, sizeof(malformed_4), "truncated match varint" },
        { malformed_5, sizeof(malformed_5), "literal length exceeds input" },
        { malformed_6, sizeof(malformed_6), "decompressed size mismatch" },
    };

    for (size_t i = 0; i < sizeof(crafted) / sizeof(crafted[0]); i++) {
        uint8_t *heap_in = (uint8_t *)malloc(crafted[i].len);
        CHECK(heap_in != NULL, "malloc crafted LZ4 buffer");
        if (!heap_in) {
            continue;
        }
        memcpy(heap_in, crafted[i].buf, crafted[i].len);
        bad = hdr;
        bad.delta_lz4_len = (uint32_t)crafted[i].len;
        memset(out, 0xCC, sizeof(out));
        int rc = kira_rcas_apply_frame(base, sizeof(base), &bad, heap_in,
                                       crafted[i].len, 50ULL, out, sizeof(out));
        CHECK(rc < 0, crafted[i].label);
        CHECK(memcmp(out, canary, sizeof(out)) == 0, "malformed LZ4 leaves out untouched");
        free(heap_in);
    }

    /* 64x Delta-bomb rejection */
    uint8_t *zeros = (uint8_t *)calloc(1U, KIRA_RCAS_FRAME_SZ);
    uint8_t *bomb_out = (uint8_t *)malloc(KIRA_RCAS_FRAME_SZ);
    uint8_t *bomb_delta = (uint8_t *)malloc(kira_lz4_compress_bound(KIRA_RCAS_FRAME_SZ));
    CHECK(zeros && bomb_out && bomb_delta, "malloc delta-bomb buffers");
    if (zeros && bomb_out && bomb_delta) {
        kira_rcas_frame_hdr_t bhdr;
        CHECK(kira_rcas_encode_frame(zeros, KIRA_RCAS_FRAME_SZ,
                                     zeros, KIRA_RCAS_FRAME_SZ,
                                     1ULL, false, &bhdr, bomb_delta,
                                     kira_lz4_compress_bound(KIRA_RCAS_FRAME_SZ)) == 0,
              "encode 64KiB zero-diff bomb frame");
        CHECK(kira_rcas_apply_frame(zeros, KIRA_RCAS_FRAME_SZ, &bhdr,
                                    bomb_delta, bhdr.delta_lz4_len, 1ULL,
                                    bomb_out, KIRA_RCAS_FRAME_SZ) == KIRA_LZ4_ERR_BOMB,
              "apply rejects >64x delta bomb with KIRA_LZ4_ERR_BOMB");
    }
    free(zeros);
    free(bomb_out);
    free(bomb_delta);
}

int main(void) {
    CHECK(kira_txpkg_selftest() == 0, "kira_txpkg_selftest passes");
    CHECK(kira_rcas_selftest() == 0, "kira_rcas_selftest passes");

    test_txpkg_ed25519_sha256_tamper();
    test_txpkg_path_traversal();
    test_txpkg_atomic_rollback_invariants();
    test_reloccas_bcj_x86_fidelity();
    test_reloccas_malformed_bounds();

    printf("test_txpkg_w29_audit: %d passed, %d failed, %d audit findings\n",
           g_pass, g_fail, g_audit_findings);
    return (g_fail == 0) ? 0 : 1;
}
