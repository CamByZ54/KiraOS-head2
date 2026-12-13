#define _GNU_SOURCE

#include "kira_charge.h"
#include "kira_fs_atomic.h"
#include "kira_kabi612.h"
#include "kira_ns.h"
#include "kira_quorum_probe.h"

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

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            g_pass++;                                                          \
        } else {                                                               \
            g_fail++;                                                          \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

_Static_assert(sizeof(kira_objpin_t) == 96U,
               "kira_objpin_t must be exactly 96 bytes");
_Static_assert(KIRA_MARK_MAX_SLOTS == 16U,
               "KIRA_MARK_MAX_SLOTS must be 16");
_Static_assert(sizeof(kira_mount_lease_t) == 128U,
               "kira_mount_lease_t must be exactly 128 bytes");

/* =========================================================================
 * Helper: write an entire regular file under dirfd
 * ========================================================================= */
static int write_file_at(int dirfd, const char *name, const char *data) {
    int fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return -errno;
    }
    size_t len = strlen(data);
    ssize_t wr = write(fd, data, len);
    int saved = errno;
    close(fd);
    if (wr < 0 || (size_t)wr != len) {
        return (wr < 0) ? -saved : -EIO;
    }
    return 0;
}

/* =========================================================================
 * 1. N71 Kira-ObjPin (kira_fs_atomic.h)
 * ========================================================================= */
static void test_w30_objpin(void) {
    char tmpdir[] = "/tmp/kira_w30_t1_objpin_XXXXXX";
    CHECK(mkdtemp(tmpdir) != NULL, "ObjPin mkdtemp succeeds");

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(dirfd >= 0, "ObjPin open temp dirfd succeeds");
    if (dirfd < 0) {
        (void)rmdir(tmpdir);
        return;
    }

    /* Capture + Verify on regular file */
    const char *orig_payload = "kira-w30-t1-objpin-initial-payload\n";
    CHECK(write_file_at(dirfd, "pinned.txt", orig_payload) == 0,
          "ObjPin create pinned.txt");

    int fd = openat(dirfd, "pinned.txt", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    CHECK(fd >= 0, "ObjPin open pinned.txt O_RDONLY|O_NOFOLLOW");

    kira_objpin_t pin;
    memset(&pin, 0, sizeof(pin));
    if (fd >= 0) {
        CHECK(kira_objpin_capture_fd(fd, &pin) == 0,
              "kira_objpin_capture_fd succeeds on regular file");
        CHECK(pin.size_u64 == strlen(orig_payload),
              "ObjPin captured exact file size");
        CHECK(kira_objpin_verify_fd(fd, &pin, KIRA_PIN_POL_VERIFY_SHA) == 0,
              "kira_objpin_verify_fd succeeds with matching content");

        int pfd = kira_objpin_open_pinned(dirfd, "pinned.txt", &pin,
                                          O_RDONLY, KIRA_PIN_POL_VERIFY_SHA);
        CHECK(pfd >= 0, "kira_objpin_open_pinned opens verified file");
        if (pfd >= 0) {
            close(pfd);
        }

        /* Content tamper in-place (same inode, mutated byte) -> -EILSEQ */
        int wfd = openat(dirfd, "pinned.txt", O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        CHECK(wfd >= 0, "ObjPin open pinned.txt for in-place tamper");
        if (wfd >= 0) {
            ssize_t pw = pwrite(wfd, "Z", 1, 0);
            CHECK(pw == 1, "ObjPin tamper first byte in-place");
            close(wfd);
        }
        CHECK(kira_objpin_verify_fd(fd, &pin, KIRA_PIN_POL_VERIFY_SHA) == -EILSEQ,
              "ObjPin detects in-place content tamper with -EILSEQ");
        close(fd);
    }

    /* Symlink-swap (GhostApproval) -> -ELOOP */
    CHECK(write_file_at(dirfd, "victim.txt", "victim-secret-v1\n") == 0,
          "ObjPin create victim.txt");
    CHECK(write_file_at(dirfd, "decoy.txt", "victim-secret-v1\n") == 0,
          "ObjPin create decoy.txt");

    int vfd = openat(dirfd, "victim.txt", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    kira_objpin_t vpin;
    memset(&vpin, 0, sizeof(vpin));
    CHECK(vfd >= 0 && kira_objpin_capture_fd(vfd, &vpin) == 0,
          "ObjPin capture victim.txt pin");
    if (vfd >= 0) {
        close(vfd);
    }
    CHECK(unlinkat(dirfd, "victim.txt", 0) == 0, "ObjPin unlink victim.txt");
    CHECK(symlinkat("decoy.txt", dirfd, "victim.txt") == 0,
          "ObjPin replace victim.txt with symlink to decoy.txt");
    CHECK(kira_objpin_open_pinned(dirfd, "victim.txt", &vpin,
                                  O_RDONLY, KIRA_PIN_POL_VERIFY_SHA) == -ELOOP,
          "ObjPin rejects symlink-swap with -ELOOP");

    /* Rename heal via kira_objpin_heal_in_dir */
    CHECK(write_file_at(dirfd, "before_rename.txt", "rename-heal-data-w30\n") == 0,
          "ObjPin create before_rename.txt");
    int rfd = openat(dirfd, "before_rename.txt", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    kira_objpin_t rpin;
    memset(&rpin, 0, sizeof(rpin));
    CHECK(rfd >= 0 && kira_objpin_capture_fd(rfd, &rpin) == 0,
          "ObjPin capture before_rename.txt pin");
    if (rfd >= 0) {
        close(rfd);
    }
    CHECK(renameat(dirfd, "before_rename.txt", dirfd, "after_rename.txt") == 0,
          "ObjPin rename before_rename.txt -> after_rename.txt");
    CHECK(kira_objpin_open_pinned(dirfd, "before_rename.txt", &rpin,
                                  O_RDONLY, KIRA_PIN_POL_VERIFY_SHA) == -ENOENT,
          "ObjPin open_pinned on old name returns -ENOENT");

    char healed_name[128];
    memset(healed_name, 0, sizeof(healed_name));
    int healed_fd = -1;
    CHECK(kira_objpin_heal_in_dir(dirfd, &rpin, 64U,
                                  healed_name, sizeof(healed_name),
                                  &healed_fd) == 0,
          "kira_objpin_heal_in_dir recovers renamed file");
    CHECK(strcmp(healed_name, "after_rename.txt") == 0,
          "ObjPin healed_name matches after_rename.txt");
    CHECK(healed_fd >= 0, "ObjPin heal_in_dir returns valid healed_fd");
    if (healed_fd >= 0) {
        CHECK(kira_objpin_verify_fd(healed_fd, &rpin, KIRA_PIN_POL_VERIFY_SHA) == 0,
              "ObjPin verify_fd passes on healed_fd");
        close(healed_fd);
    }

    /* Built-in W30 selftest */
    CHECK(kira_objpin_w30_selftest() == 0, "kira_objpin_w30_selftest() == 0");

    /* Cleanup */
    (void)unlinkat(dirfd, "pinned.txt", 0);
    (void)unlinkat(dirfd, "victim.txt", 0);
    (void)unlinkat(dirfd, "decoy.txt", 0);
    (void)unlinkat(dirfd, "after_rename.txt", 0);
    close(dirfd);
    (void)rmdir(tmpdir);
}

/* =========================================================================
 * 2. N69 Kira-MountArk (kira_quorum_probe.h + kira_ns.h)
 * ========================================================================= */
static void test_w30_mountark(void) {
    CHECK(KIRA_MARK_MAX_SLOTS == 16U, "KIRA_MARK_MAX_SLOTS == 16U");
    CHECK(sizeof(kira_mount_lease_t) == 128U, "sizeof(kira_mount_lease_t) == 128U");

    /* Built-in lease table selftest */
    CHECK(kira_mountark_w30_selftest() == 0, "kira_mountark_w30_selftest() == 0");

    /* Slot-name validation (valid vs traversal / absolute / empty / NULL) */
    CHECK(kira_ns_mountark_validate_slot_name("ext4-a1b2c3d4-1") == 0,
          "MountArk accepts valid slot name ext4-a1b2c3d4-1");
    CHECK(kira_ns_mountark_validate_slot_name("usb_slot_01") == 0,
          "MountArk accepts valid slot name usb_slot_01");
    CHECK(kira_ns_mountark_validate_slot_name("../evil") == -EINVAL,
          "MountArk rejects traversal slot name ../evil");
    CHECK(kira_ns_mountark_validate_slot_name("/etc") == -EINVAL,
          "MountArk rejects absolute slot name /etc");
    CHECK(kira_ns_mountark_validate_slot_name("") == -EINVAL,
          "MountArk rejects empty slot name");
    CHECK(kira_ns_mountark_validate_slot_name(NULL) == -EINVAL,
          "MountArk rejects NULL slot name");

    /* Built-in namespace MountArk selftest */
    CHECK(kira_ns_mountark_w30_selftest() == 0,
          "kira_ns_mountark_w30_selftest() == 0");
}

/* =========================================================================
 * 3. P1 Trimmed MDWE & PIDFD Safe Reap (kira_kabi612.h)
 * ========================================================================= */
static void test_w30_kabi612_p1(void) {
    kira_mdwe_mode_t mode = KIRA_MDWE_INHERIT;
    int rc = kira_kabi_mdwe_harden_self(true, &mode);
    CHECK(rc == 0 || rc < 0,
          "kira_kabi_mdwe_harden_self(true, &mode) returns valid status");
    CHECK(mode != KIRA_MDWE_INHERIT,
          "kira_kabi_mdwe_harden_self(true, &mode) never returns KIRA_MDWE_INHERIT");
    CHECK(mode == KIRA_MDWE_NONE || mode == KIRA_MDWE_SELF_ONLY,
          "kira_kabi_mdwe_harden_self(true, &mode) reports NONE or SELF_ONLY");

    CHECK(kira_kabi612_w30_selftest() == 0,
          "kira_kabi612_w30_selftest() == 0");
}

/* =========================================================================
 * 4. Live Cherry-Pick #3: Ordered Charge Thresholds (kira_charge.h)
 * ========================================================================= */
typedef struct {
    char    paths[4][128];
    uint8_t vals[4];
    int     count;
    uint8_t cur_start;
    uint8_t cur_end;
} w30_charge_mock_t;

static int w30_charge_mock_write(const char *path, uint8_t val, void *ctx) {
    w30_charge_mock_t *m = (w30_charge_mock_t *)ctx;
    if (m == NULL || path == NULL) {
        return -EINVAL;
    }
    if (m->count < 4) {
        snprintf(m->paths[m->count], sizeof(m->paths[m->count]), "%s", path);
        m->vals[m->count] = val;
    }
    m->count++;

    if (strstr(path, "/charge_control_start_threshold") != NULL) {
        if (val >= m->cur_end) {
            return -EINVAL;
        }
        m->cur_start = val;
        return 0;
    }
    if (strstr(path, "/charge_control_end_threshold") != NULL) {
        if (val <= m->cur_start) {
            return -EINVAL;
        }
        m->cur_end = val;
        return 0;
    }
    return -ENOENT;
}

static void test_w30_charge_ordered(void) {
    w30_charge_mock_t m;

    /* Lowering: 75/80 -> 50/60 must write start=50 BEFORE end=60 */
    memset(&m, 0, sizeof(m));
    m.cur_start = 75U;
    m.cur_end   = 80U;
    CHECK(kira_charge_apply_thresholds_ordered("BAT0", 75U, 50U, 60U,
                                               w30_charge_mock_write, &m) == 0,
          "Charge lowering 75/80 -> 50/60 succeeds");
    CHECK(m.count == 2, "Charge lowering performs exactly 2 writes");
    CHECK(strstr(m.paths[0], "charge_control_start_threshold") != NULL &&
          m.vals[0] == 50U,
          "Charge lowering writes start=50 before end");
    CHECK(strstr(m.paths[1], "charge_control_end_threshold") != NULL &&
          m.vals[1] == 60U,
          "Charge lowering writes end=60 second");
    CHECK(m.cur_start == 50U && m.cur_end == 60U,
          "Charge lowering final state is 50/60");

    /* Raising: 40/50 -> 75/80 must write end=80 BEFORE start=75 */
    memset(&m, 0, sizeof(m));
    m.cur_start = 40U;
    m.cur_end   = 50U;
    CHECK(kira_charge_apply_thresholds_ordered("BAT0", 40U, 75U, 80U,
                                               w30_charge_mock_write, &m) == 0,
          "Charge raising 40/50 -> 75/80 succeeds");
    CHECK(m.count == 2, "Charge raising performs exactly 2 writes");
    CHECK(strstr(m.paths[0], "charge_control_end_threshold") != NULL &&
          m.vals[0] == 80U,
          "Charge raising writes end=80 before start");
    CHECK(strstr(m.paths[1], "charge_control_start_threshold") != NULL &&
          m.vals[1] == 75U,
          "Charge raising writes start=75 second");
    CHECK(m.cur_start == 75U && m.cur_end == 80U,
          "Charge raising final state is 75/80");
}

int main(void) {
    test_w30_objpin();
    test_w30_mountark();
    test_w30_kabi612_p1();
    test_w30_charge_ordered();

    printf("test_w30_t1: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
