#define _GNU_SOURCE

#include "kira_mglru_psi.h"
#include "kira_portal_fd.h"
#include "kira_waydroid.h"
#include "kira_gaming.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
            printf("[PASS] %s\n", (msg));                                      \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

_Static_assert(sizeof(kira_picker_lease_t) == 64U,
               "kira_picker_lease_t must be exactly 64 bytes");

static int write_file_at(int dirfd, const char *name, const void *data, size_t len) {
    int fd = openat(dirfd, name, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -errno;
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

/* =========================================================================
 * Test Suite 1: P5 Part A — Scoped URI-FD Media Picker
 * ========================================================================= */
static void test_suite1_media_picker(void) {
    CHECK(sizeof(kira_picker_lease_t) == 64U,
          "P5-A: sizeof(kira_picker_lease_t) == 64U");
    CHECK(KIRA_PICKER_MAX_LEASES == 16U,
          "P5-A: KIRA_PICKER_MAX_LEASES == 16U");

    char tmpdir[128];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_test_w30_t3_p5a_XXXXXX");
    CHECK(mkdtemp(tmpdir) != NULL, "P5-A: mkdtemp sandbox root");

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "P5-A: open root dirfd");
    if (dirfd < 0) {
        rmdir(tmpdir);
        return;
    }

    static const uint8_t kJpeg[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01
    };
    static const uint8_t kPng[] = {
        0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D
    };
    static const uint8_t kWebp[] = {
        'R', 'I', 'F', 'F', 0x24, 0x00, 0x00, 0x00, 'W', 'E', 'B', 'P'
    };
    static const uint8_t kIsobmff[] = {
        0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2'
    };
    static const char kText[] = "plain text not a valid media file\n";

    CHECK(write_file_at(dirfd, "sample.jpg", kJpeg, sizeof(kJpeg)) == 0,
          "P5-A: create sample.jpg");
    CHECK(write_file_at(dirfd, "sample.png", kPng, sizeof(kPng)) == 0,
          "P5-A: create sample.png");
    CHECK(write_file_at(dirfd, "sample.webp", kWebp, sizeof(kWebp)) == 0,
          "P5-A: create sample.webp");
    CHECK(write_file_at(dirfd, "sample.mp4", kIsobmff, sizeof(kIsobmff)) == 0,
          "P5-A: create sample.mp4 (ISOBMFF)");
    CHECK(write_file_at(dirfd, "notes.txt", kText, sizeof(kText) - 1U) == 0,
          "P5-A: create notes.txt");
    CHECK(mkdirat(dirfd, "subdir", 0700) == 0,
          "P5-A: create subdir");
    CHECK(symlinkat("sample.jpg", dirfd, "sym.jpg") == 0,
          "P5-A: create symlink sym.jpg");

    uint32_t my_uid = (uint32_t)getuid();
    char uri[64];
    kira_media_kind_t kind = KIRA_MEDIA_UNKNOWN;

    kira_picker_reset_all();

    /* Magic byte detection for JPEG, PNG, WebP, ISOBMFF */
    CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 60U, 1U, uri, &kind) == 0 &&
          kind == KIRA_MEDIA_JPEG && strncmp(uri, "kira-media://", 13) == 0 &&
          strlen(uri) == 45U,
          "P5-A: JPEG magic bytes detected");

    kind = KIRA_MEDIA_UNKNOWN;
    CHECK(kira_picker_mint_uri(dirfd, "sample.png", my_uid, 60U, 1U, uri, &kind) == 0 &&
          kind == KIRA_MEDIA_PNG,
          "P5-A: PNG magic bytes detected");

    kind = KIRA_MEDIA_UNKNOWN;
    CHECK(kira_picker_mint_uri(dirfd, "sample.webp", my_uid, 60U, 1U, uri, &kind) == 0 &&
          kind == KIRA_MEDIA_WEBP,
          "P5-A: WebP magic bytes detected");

    kind = KIRA_MEDIA_UNKNOWN;
    CHECK(kira_picker_mint_uri(dirfd, "sample.mp4", my_uid, 60U, 1U, uri, &kind) == 0 &&
          kind == KIRA_MEDIA_ISOBMFF,
          "P5-A: ISOBMFF magic bytes detected");

    /* Unknown / text file rejected with -EINVAL */
    CHECK(kira_picker_mint_uri(dirfd, "notes.txt", my_uid, 60U, 1U, uri, &kind) == -EINVAL,
          "P5-A: unknown/text file rejected -EINVAL");

    /* Symlink, directory, traversal, and invalid argument rejections */
    CHECK(kira_picker_mint_uri(dirfd, "sym.jpg", my_uid, 60U, 1U, uri, NULL) < 0,
          "P5-A: symlink rejected");
    CHECK(kira_picker_mint_uri(dirfd, "subdir", my_uid, 60U, 1U, uri, NULL) < 0,
          "P5-A: directory rejected");
    CHECK(kira_picker_mint_uri(dirfd, "../sample.jpg", my_uid, 60U, 1U, uri, NULL) < 0,
          "P5-A: .. traversal rejected");
    CHECK(kira_picker_mint_uri(dirfd, "subdir/../sample.jpg", my_uid, 60U, 1U, uri, NULL) < 0,
          "P5-A: nested .. traversal rejected");
    CHECK(kira_picker_mint_uri(dirfd, "/etc/passwd", my_uid, 60U, 1U, uri, NULL) < 0,
          "P5-A: absolute path rejected");
    CHECK(kira_picker_mint_uri(-1, "sample.jpg", my_uid, 60U, 1U, uri, NULL) == -EINVAL,
          "P5-A: negative dirfd rejected -EINVAL");
    CHECK(kira_picker_mint_uri(dirfd, NULL, my_uid, 60U, 1U, uri, NULL) == -EINVAL,
          "P5-A: NULL rel_path rejected -EINVAL");
    CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 0U, 1U, uri, NULL) == -EINVAL,
          "P5-A: ttl_sec=0 rejected -EINVAL");
    CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 121U, 1U, uri, NULL) == -EINVAL,
          "P5-A: ttl_sec=121 rejected -EINVAL");
    CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 60U, 1U, NULL, NULL) == -EINVAL,
          "P5-A: NULL uri_out rejected -EINVAL");

    /* Real socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) mint/redeem */
    kira_picker_reset_all();
    int sv[2] = { -1, -1 };
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0,
          "P5-A: socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv)");

    if (sv[0] >= 0 && sv[1] >= 0) {
        char sshot_uri[64];
        CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 60U, 1U, sshot_uri, &kind) == 0,
              "P5-A: mint single-shot JPEG lease");
        CHECK(kira_picker_redeem_fd(sv[0], sshot_uri) == 0,
              "P5-A: redeem single-shot lease over SEQPACKET");

        kira_portal_grant_t grant;
        memset(&grant, 0, sizeof(grant));
        grant.fd = -1;
        CHECK(kira_portal_recv_fd(sv[1], &grant) == 0 && grant.fd >= 0,
              "P5-A: recv granted FD via SCM_RIGHTS");
        if (grant.fd >= 0) {
            int fl = fcntl(grant.fd, F_GETFL);
            CHECK(fl >= 0 && (fl & O_ACCMODE) == O_RDONLY,
                  "P5-A: received FD has (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY");

            uint8_t rbuf[16];
            ssize_t rn = read(grant.fd, rbuf, sizeof(rbuf));
            CHECK(rn == (ssize_t)sizeof(kJpeg) && memcmp(rbuf, kJpeg, sizeof(kJpeg)) == 0,
                  "P5-A: received FD reads exact JPEG bytes");

            errno = 0;
            ssize_t wn = write(grant.fd, "X", 1);
            CHECK(wn < 0 && errno == EBADF,
                  "P5-A: write() on O_RDONLY received FD fails with EBADF");
            close(grant.fd);
        }

        /* Single-shot replay rejected -ENOENT */
        CHECK(kira_picker_redeem_fd(sv[0], sshot_uri) == -ENOENT,
              "P5-A: single-shot replay rejected -ENOENT");

        /* Malformed URI rejected -EINVAL */
        CHECK(kira_picker_redeem_fd(sv[0], "kira-media://short") == -EINVAL,
              "P5-A: malformed short URI rejected -EINVAL");
        CHECK(kira_picker_redeem_fd(sv[0], "http://0123456789abcdef0123456789abcdef") == -EINVAL,
              "P5-A: wrong scheme URI rejected -EINVAL");

        /* Wrong-UID SO_PEERCRED rejected -EACCES */
        char wrong_uid_uri[64];
        uint32_t other_uid = (my_uid == UINT32_MAX) ? 0U : (my_uid + 1U);
        CHECK(kira_picker_mint_uri(dirfd, "sample.png", other_uid, 60U, 1U, wrong_uid_uri, NULL) == 0,
              "P5-A: mint lease bound to different peer_uid");
        CHECK(kira_picker_redeem_fd(sv[0], wrong_uid_uri) == -EACCES,
              "P5-A: wrong-UID SO_PEERCRED rejected -EACCES");

        /* Sweep expired reclaims leases when now_ns >= expires_ns */
        kira_picker_sweep_expired(UINT64_MAX);
        CHECK(kira_picker_redeem_fd(sv[0], wrong_uid_uri) == -ENOENT,
              "P5-A: expired lease swept and returns -ENOENT");

        close(sv[0]);
        close(sv[1]);
    }

    /* 17th concurrent lease rejected -ENOSPC */
    kira_picker_reset_all();
    bool all16_ok = true;
    for (size_t i = 0U; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 60U, 0U, uri, NULL) != 0) {
            all16_ok = false;
            break;
        }
    }
    CHECK(all16_ok, "P5-A: 16 concurrent leases minted");
    CHECK(kira_picker_mint_uri(dirfd, "sample.jpg", my_uid, 60U, 0U, uri, NULL) == -ENOSPC,
          "P5-A: 17th concurrent lease rejected -ENOSPC");

    kira_picker_reset_all();

    /* Built-in selftest */
    CHECK(kira_picker_w30_selftest() == 0,
          "P5-A: kira_picker_w30_selftest() == 0");

    unlinkat(dirfd, "sym.jpg", 0);
    unlinkat(dirfd, "notes.txt", 0);
    unlinkat(dirfd, "sample.mp4", 0);
    unlinkat(dirfd, "sample.webp", 0);
    unlinkat(dirfd, "sample.png", 0);
    unlinkat(dirfd, "sample.jpg", 0);
    unlinkat(dirfd, "subdir", AT_REMOVEDIR);
    close(dirfd);
    rmdir(tmpdir);
}

/* =========================================================================
 * Test Suite 2: P5 Part B — PSI-v2 Throttled Readahead
 * ========================================================================= */
static void test_suite2_psi_readahead(void) {
    /* Exact kira_psi_classify_bp() boundary checks */
    CHECK(kira_psi_classify_bp(0U, 0U) == KIRA_MGLRU_PSI_NONE,
          "P5-B: kira_psi_classify_bp(0, 0) == NONE");
    CHECK(kira_psi_classify_bp(1499U, 199U) == KIRA_MGLRU_PSI_NONE,
          "P5-B: kira_psi_classify_bp(1499, 199) == NONE");
    CHECK(kira_psi_classify_bp(1500U, 0U) == KIRA_MGLRU_PSI_ELEVATED,
          "P5-B: kira_psi_classify_bp(1500, 0) == ELEVATED");
    CHECK(kira_psi_classify_bp(0U, 200U) == KIRA_MGLRU_PSI_ELEVATED,
          "P5-B: kira_psi_classify_bp(0, 200) == ELEVATED");
    CHECK(kira_psi_classify_bp(4999U, 999U) == KIRA_MGLRU_PSI_ELEVATED,
          "P5-B: kira_psi_classify_bp(4999, 999) == ELEVATED");
    CHECK(kira_psi_classify_bp(5000U, 0U) == KIRA_MGLRU_PSI_CRITICAL,
          "P5-B: kira_psi_classify_bp(5000, 0) == CRITICAL");
    CHECK(kira_psi_classify_bp(0U, 1000U) == KIRA_MGLRU_PSI_CRITICAL,
          "P5-B: kira_psi_classify_bp(0, 1000) == CRITICAL");

    char tmpdir[128];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_test_w30_t3_p5b_XXXXXX");
    CHECK(mkdtemp(tmpdir) != NULL, "P5-B: mkdtemp sandbox root");

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "P5-B: open base_dirfd");
    if (dirfd < 0) {
        rmdir(tmpdir);
        return;
    }

    /* Mock PSI files: NONE, ELEVATED, CRITICAL, malformed */
    const char *psi_none =
        "some avg10=1.25 avg60=0.50 avg300=0.10 total=1000\n"
        "full avg10=0.05 avg60=0.01 avg300=0.00 total=10\n";
    const char *psi_elev =
        "some avg10=22.50 avg60=12.00 avg300=5.00 total=5000\n"
        "full avg10=3.40 avg60=1.20 avg300=0.50 total=300\n";
    const char *psi_crit =
        "some avg10=55.00 avg60=40.00 avg300=20.00 total=90000\n"
        "full avg10=12.75 avg60=8.00 avg300=4.00 total=12000\n";
    const char *psi_bad = "garbage content without psi lines\n";

    CHECK(write_file_at(dirfd, "psi_none", psi_none, strlen(psi_none)) == 0,
          "P5-B: write mock psi_none");
    CHECK(write_file_at(dirfd, "psi_elev", psi_elev, strlen(psi_elev)) == 0,
          "P5-B: write mock psi_elev");
    CHECK(write_file_at(dirfd, "psi_crit", psi_crit, strlen(psi_crit)) == 0,
          "P5-B: write mock psi_crit");
    CHECK(write_file_at(dirfd, "psi_bad", psi_bad, strlen(psi_bad)) == 0,
          "P5-B: write mock psi_bad");

    char p_none[256], p_elev[256], p_crit[256], p_bad[256];
    snprintf(p_none, sizeof(p_none), "%s/psi_none", tmpdir);
    snprintf(p_elev, sizeof(p_elev), "%s/psi_elev", tmpdir);
    snprintf(p_crit, sizeof(p_crit), "%s/psi_crit", tmpdir);
    snprintf(p_bad, sizeof(p_bad), "%s/psi_bad", tmpdir);

    uint32_t s_bp = 0U, f_bp = 0U;
    kira_psi_level_t lvl = KIRA_MGLRU_PSI_CRITICAL;

    CHECK(kira_wd_probe_psi_mem(p_none, &s_bp, &f_bp, &lvl) == 0 &&
          s_bp == 125U && f_bp == 5U && lvl == KIRA_MGLRU_PSI_NONE,
          "P5-B: kira_wd_probe_psi_mem parses NONE (125/5 bp)");

    CHECK(kira_wd_probe_psi_mem(p_elev, &s_bp, &f_bp, &lvl) == 0 &&
          s_bp == 2250U && f_bp == 340U && lvl == KIRA_MGLRU_PSI_ELEVATED,
          "P5-B: kira_wd_probe_psi_mem parses ELEVATED (2250/340 bp)");

    CHECK(kira_wd_probe_psi_mem(p_crit, &s_bp, &f_bp, &lvl) == 0 &&
          s_bp == 5500U && f_bp == 1275U && lvl == KIRA_MGLRU_PSI_CRITICAL,
          "P5-B: kira_wd_probe_psi_mem parses CRITICAL (5500/1275 bp)");

    CHECK(kira_wd_probe_psi_mem(p_bad, &s_bp, &f_bp, &lvl) == -EINVAL,
          "P5-B: kira_wd_probe_psi_mem rejects malformed file -EINVAL");

    CHECK(kira_wd_probe_psi_mem("/nonexistent/kira_w30_psi_missing", &s_bp, &f_bp, &lvl) == -ENOENT,
          "P5-B: kira_wd_probe_psi_mem returns -ENOENT for missing file");

    /* Create 512 KiB target file, subdirectory, and symlink */
    int dfd = openat(dirfd, "art_profile.bin", O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    CHECK(dfd >= 0 && ftruncate(dfd, 512 * 1024) == 0,
          "P5-B: create 512 KiB art_profile.bin");
    if (dfd >= 0) {
        close(dfd);
    }
    CHECK(mkdirat(dirfd, "sub", 0700) == 0, "P5-B: create sub directory");
    CHECK(symlinkat("art_profile.bin", dirfd, "lnk_profile.bin") == 0,
          "P5-B: create symlink lnk_profile.bin");

    kira_prefetch_extent_t ex[2] = {
        { 0U, 256U * 1024U, 0U },
        { 256U * 1024U, 256U * 1024U, 0U }
    };
    size_t queued = 12345U;

    /* CRITICAL skips prefetch (0 B queued) */
    CHECK(kira_wd_prefetch_profile(dirfd, "art_profile.bin", ex, 2U,
                                   KIRA_MGLRU_PSI_CRITICAL, &queued) == 0 &&
          queued == 0U,
          "P5-B: kira_wd_prefetch_profile skips (0 B) at CRITICAL");

    /* ELEVATED caps each extent at <= 64 KiB */
    queued = 0U;
    CHECK(kira_wd_prefetch_profile(dirfd, "art_profile.bin", ex, 1U,
                                   KIRA_MGLRU_PSI_ELEVATED, &queued) == 0 &&
          queued <= 65536U && queued == 65536U,
          "P5-B: kira_wd_prefetch_profile caps 1 extent <= 64 KiB at ELEVATED");

    queued = 0U;
    CHECK(kira_wd_prefetch_profile(dirfd, "art_profile.bin", ex, 2U,
                                   KIRA_MGLRU_PSI_ELEVATED, &queued) == 0 &&
          queued <= 2U * 65536U && queued == 131072U,
          "P5-B: kira_wd_prefetch_profile caps 2 extents <= 64 KiB/ext at ELEVATED");

    /* NONE allows full 256 KiB/ext */
    queued = 0U;
    CHECK(kira_wd_prefetch_profile(dirfd, "art_profile.bin", ex, 2U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == 0 &&
          queued == 524288U,
          "P5-B: kira_wd_prefetch_profile queues 512 KiB at NONE");

    /* Adversarial rejections: n_ext > 8, symlink, dir, traversal, absolute path */
    kira_prefetch_extent_t nine_ext[KIRA_PREFETCH_MAX_EXTENTS + 1U];
    memset(nine_ext, 0, sizeof(nine_ext));
    CHECK(kira_wd_prefetch_profile(dirfd, "art_profile.bin", nine_ext, 9U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects n_ext > 8 with -EINVAL");
    CHECK(kira_wd_prefetch_profile(dirfd, "lnk_profile.bin", ex, 1U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects symlink with -EINVAL");
    CHECK(kira_wd_prefetch_profile(dirfd, "sub", ex, 1U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects directory with -EINVAL");
    CHECK(kira_wd_prefetch_profile(dirfd, "../art_profile.bin", ex, 1U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects .. traversal with -EINVAL");
    CHECK(kira_wd_prefetch_profile(dirfd, "/art_profile.bin", ex, 1U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects absolute path with -EINVAL");
    CHECK(kira_wd_prefetch_profile(-1, "art_profile.bin", ex, 1U,
                                   KIRA_MGLRU_PSI_NONE, &queued) == -EINVAL,
          "P5-B: rejects negative base_dirfd with -EINVAL");

    /* Built-in selftest */
    CHECK(kira_wd_w30_selftest() == 0,
          "P5-B: kira_wd_w30_selftest() == 0");

    unlinkat(dirfd, "lnk_profile.bin", 0);
    unlinkat(dirfd, "art_profile.bin", 0);
    unlinkat(dirfd, "psi_bad", 0);
    unlinkat(dirfd, "psi_crit", 0);
    unlinkat(dirfd, "psi_elev", 0);
    unlinkat(dirfd, "psi_none", 0);
    unlinkat(dirfd, "sub", AT_REMOVEDIR);
    close(dirfd);
    rmdir(tmpdir);
}

/* =========================================================================
 * Test Suite 3: P1 Gaming Slice — Bounded futex_waitv
 * ========================================================================= */
static void test_suite3_gaming_futex_waitv(void) {
    uint32_t word = 0U;
    kira_futex_waitv_t w = {
        .val = 1ULL,
        .uaddr = (uint64_t)(uintptr_t)&word,
        .flags = 2U | 128U, /* FUTEX_32 | FUTEX_PRIVATE_FLAG */
        .reserved = 0U
    };

    CHECK(kira_gaming_futex_waitv_bounded(NULL, 1U, 10U) == -EINVAL,
          "P1: kira_gaming_futex_waitv_bounded rejects NULL with -EINVAL");
    CHECK(kira_gaming_futex_waitv_bounded(&w, 0U, 10U) == -EINVAL,
          "P1: kira_gaming_futex_waitv_bounded rejects nr=0 with -EINVAL");
    CHECK(kira_gaming_futex_waitv_bounded(&w, 17U, 10U) == -EINVAL,
          "P1: kira_gaming_futex_waitv_bounded rejects nr=17 with -EINVAL");
    CHECK(kira_gaming_futex_waitv_bounded(&w, 1U, 0U) == -EINVAL,
          "P1: kira_gaming_futex_waitv_bounded rejects max_ms=0 with -EINVAL");
    CHECK(kira_gaming_futex_waitv_bounded(&w, 1U, 5001U) == -EINVAL,
          "P1: kira_gaming_futex_waitv_bounded rejects max_ms=5001 with -EINVAL");

    int probe = kira_gaming_probe_futex_waitv();
    CHECK(probe == 0 || probe == 1,
          "P1: kira_gaming_probe_futex_waitv() returns 0 or 1");

    if (probe == 1) {
        int rc = kira_gaming_futex_waitv_bounded(&w, 1U, 1U);
        CHECK(rc == -EAGAIN || rc == -ETIMEDOUT,
              "P1: live futex_waitv_bounded returns -EAGAIN or -ETIMEDOUT");
    }

    CHECK(kira_gaming_w30_selftest() == 0,
          "P1: kira_gaming_w30_selftest() == 0");
}

int main(void) {
    test_suite1_media_picker();
    test_suite2_psi_readahead();
    test_suite3_gaming_futex_waitv();

    printf("test_w30_t3: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
