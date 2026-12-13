#define _POSIX_C_SOURCE 200809L

#include "kira_fstab.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

#define ASSERT_TRUE(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b) do { \
    long long _va = (long long)(a); \
    long long _vb = (long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_EQ_U32(a, b) do { \
    unsigned long _va = (unsigned long)(a); \
    unsigned long _vb = (unsigned long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lu) != %s (%lu)\n", \
                __FILE__, __LINE__, #a, _va, #b, _vb); \
        g_failed++; \
        return; \
    } \
} while (0)

#define ASSERT_STR_EQ(a, b) do { \
    const char *_sa = (a); \
    const char *_sb = (b); \
    if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) { \
        fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n", \
                __FILE__, __LINE__, _sa ? _sa : "(null)", _sb ? _sb : "(null)"); \
        g_failed++; \
        return; \
    } \
} while (0)

#define RUN_TEST(fn) do { \
    int _before = g_failed; \
    fn(); \
    if (g_failed == _before) { \
        g_passed++; \
        printf("[PASS] %s\n", #fn); \
    } else { \
        printf("[FAIL] %s\n", #fn); \
    } \
} while (0)

static void test_parse_standard_fstab_and_specs(void) {
    const char *sample =
        "# KiraOS v1.3.0 /etc/fstab\n"
        "\n"
        "   # Indented comment line\n"
        "UUID=550e8400-e29b-41d4-a716-446655440000  /          ext4   defaults,noatime,errors=remount-ro  0  1\n"
        "PARTUUID=12345678-01                       /boot/efi  vfat   ro,noexec,nosuid,nodev              0  2\n"
        "LABEL=\"KiraHome\"                          /home      ext4   rw,relatime,discard                 0  2\n"
        "/dev/nvme0n1p3                             none       swap   sw                                  0  0\n"
        "tmpfs                                      /tmp       tmpfs  nosuid,nodev,size=512M              0  0\n"
        "10.0.0.5:/srv/share                        /mnt/nfs   nfs4   ro,_netdev,nofail,noauto            0  0\n";

    kira_fstab_table_t tbl;
    ASSERT_EQ_INT(kira_fstab_parse_string(sample, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate(&tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(tbl.count, 6);

    /* Entry 0: UUID root */
    ASSERT_EQ_INT(tbl.entries[0].spec_type, KIRA_FSTAB_SPEC_UUID);
    ASSERT_STR_EQ(tbl.entries[0].spec_value, "550e8400-e29b-41d4-a716-446655440000");
    ASSERT_STR_EQ(tbl.entries[0].mountpoint, "/");
    ASSERT_STR_EQ(tbl.entries[0].fstype, "ext4");
    ASSERT_EQ_U32(tbl.entries[0].dump, 0U);
    ASSERT_EQ_U32(tbl.entries[0].pass, 1U);
    ASSERT_EQ_U32(tbl.entries[0].line_number, 4U);
    ASSERT_TRUE((tbl.entries[0].flags & KIRA_FSTAB_OPT_DEFAULTS) != 0U);
    ASSERT_TRUE((tbl.entries[0].flags & KIRA_FSTAB_OPT_RW) != 0U);
    ASSERT_TRUE((tbl.entries[0].flags & KIRA_FSTAB_OPT_NOATIME) != 0U);
    ASSERT_TRUE(kira_fstab_entry_has_option(&tbl.entries[0], "errors"));

    char err_opt[64];
    ASSERT_EQ_INT(kira_fstab_entry_get_option(&tbl.entries[0], "errors", err_opt, sizeof(err_opt)),
                  KIRA_FSTAB_OK);
    ASSERT_STR_EQ(err_opt, "remount-ro");

    /* Entry 1: PARTUUID /boot/efi */
    ASSERT_EQ_INT(tbl.entries[1].spec_type, KIRA_FSTAB_SPEC_PARTUUID);
    ASSERT_STR_EQ(tbl.entries[1].spec_value, "12345678-01");
    ASSERT_STR_EQ(tbl.entries[1].mountpoint, "/boot/efi");
    ASSERT_TRUE((tbl.entries[1].flags & KIRA_FSTAB_OPT_RO) != 0U);
    ASSERT_TRUE((tbl.entries[1].flags & KIRA_FSTAB_OPT_NOEXEC) != 0U);
    ASSERT_TRUE((tbl.entries[1].flags & KIRA_FSTAB_OPT_NOSUID) != 0U);
    ASSERT_TRUE((tbl.entries[1].flags & KIRA_FSTAB_OPT_NODEV) != 0U);
    ASSERT_EQ_U32(tbl.entries[1].pass, 2U);

    /* Entry 2: LABEL with quotes stripped */
    ASSERT_EQ_INT(tbl.entries[2].spec_type, KIRA_FSTAB_SPEC_LABEL);
    ASSERT_STR_EQ(tbl.entries[2].spec_value, "KiraHome");
    ASSERT_TRUE((tbl.entries[2].flags & KIRA_FSTAB_OPT_DISCARD) != 0U);

    /* Entry 3: Device swap */
    ASSERT_EQ_INT(tbl.entries[3].spec_type, KIRA_FSTAB_SPEC_DEVICE);
    ASSERT_STR_EQ(tbl.entries[3].mountpoint, "none");
    ASSERT_STR_EQ(tbl.entries[3].fstype, "swap");

    /* Entry 4: Pseudo tmpfs */
    ASSERT_EQ_INT(tbl.entries[4].spec_type, KIRA_FSTAB_SPEC_PSEUDO);
    char size_opt[32];
    ASSERT_EQ_INT(kira_fstab_entry_get_option(&tbl.entries[4], "size", size_opt, sizeof(size_opt)),
                  KIRA_FSTAB_OK);
    ASSERT_STR_EQ(size_opt, "512M");

    /* Entry 5: Network NFS */
    ASSERT_EQ_INT(tbl.entries[5].spec_type, KIRA_FSTAB_SPEC_NETWORK);
    ASSERT_TRUE((tbl.entries[5].flags & KIRA_FSTAB_OPT_NETDEV) != 0U);
    ASSERT_TRUE((tbl.entries[5].flags & KIRA_FSTAB_OPT_NOFAIL) != 0U);
    ASSERT_TRUE((tbl.entries[5].flags & KIRA_FSTAB_OPT_NOAUTO) != 0U);
}

static void test_option_precedence_and_helpers(void) {
    uint32_t f1 = kira_fstab_parse_options("defaults,ro,noatime,nosuid,noexec");
    ASSERT_TRUE((f1 & KIRA_FSTAB_OPT_RO) != 0U);
    ASSERT_TRUE((f1 & KIRA_FSTAB_OPT_RW) == 0U);
    ASSERT_TRUE((f1 & KIRA_FSTAB_OPT_NOATIME) != 0U);
    ASSERT_TRUE((f1 & KIRA_FSTAB_OPT_NOSUID) != 0U);
    ASSERT_TRUE((f1 & KIRA_FSTAB_OPT_NOEXEC) != 0U);

    uint32_t f2 = kira_fstab_parse_options("ro,rw,noexec,exec,noauto,auto");
    ASSERT_TRUE((f2 & KIRA_FSTAB_OPT_RW) != 0U);
    ASSERT_TRUE((f2 & KIRA_FSTAB_OPT_RO) == 0U);
    ASSERT_TRUE((f2 & KIRA_FSTAB_OPT_NOEXEC) == 0U);
    ASSERT_TRUE((f2 & KIRA_FSTAB_OPT_NOAUTO) == 0U);

    ASSERT_STR_EQ(kira_fstab_spec_type_name(KIRA_FSTAB_SPEC_UUID), "UUID");
    ASSERT_STR_EQ(kira_fstab_spec_type_name(KIRA_FSTAB_SPEC_PARTUUID), "PARTUUID");
    ASSERT_STR_EQ(kira_fstab_spec_type_name(KIRA_FSTAB_SPEC_LABEL), "LABEL");
    ASSERT_STR_EQ(kira_fstab_action_name(KIRA_FSTAB_ACTION_MOUNT), "MOUNT");
    ASSERT_STR_EQ(kira_fstab_action_name(KIRA_FSTAB_ACTION_SWAPON), "SWAPON");
}

static void test_octal_escapes_and_normalization(void) {
    const char *sample =
        "UUID=abcd-1234 /mnt/My\\040Drive// ext4 defaults 0 2\n"
        "PARTLABEL=Data ///data/// xfs rw,noatime\n";

    kira_fstab_table_t tbl;
    ASSERT_EQ_INT(kira_fstab_parse_string(sample, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(tbl.count, 2);
    ASSERT_STR_EQ(tbl.entries[0].mountpoint, "/mnt/My Drive");
    ASSERT_STR_EQ(tbl.entries[1].mountpoint, "/data");
    ASSERT_EQ_INT(tbl.entries[1].spec_type, KIRA_FSTAB_SPEC_PARTLABEL);
    ASSERT_STR_EQ(tbl.entries[1].spec_value, "Data");
    /* Omitted dump/pass default to 0 per fstab(5) */
    ASSERT_EQ_U32(tbl.entries[1].dump, 0U);
    ASSERT_EQ_U32(tbl.entries[1].pass, 0U);

    const kira_fstab_entry_t *found = kira_fstab_find_by_mountpoint(&tbl, "/data/");
    ASSERT_TRUE(found != NULL);
    ASSERT_STR_EQ(found->fstype, "xfs");
}

static void test_duplicate_mountpoint_validation(void) {
    const char *dup_fstab =
        "UUID=aaa /     ext4 defaults 0 1\n"
        "UUID=bbb /home ext4 defaults 0 2\n"
        "UUID=ccc /home/ ext4 ro      0 2\n";

    kira_fstab_table_t tbl;
    ASSERT_EQ_INT(kira_fstab_parse_string(dup_fstab, &tbl), KIRA_FSTAB_OK);

    size_t i1 = 99, i2 = 99;
    ASSERT_TRUE(kira_fstab_has_duplicate_mountpoints(&tbl, &i1, &i2));
    ASSERT_EQ_INT(i1, 1);
    ASSERT_EQ_INT(i2, 2);

    ASSERT_EQ_INT(kira_fstab_validate(&tbl), KIRA_FSTAB_ERR_DUPLICATE);
    ASSERT_EQ_U32(tbl.error_line, 3U);

    /* Multiple swap entries with mountpoint "none" or "swap" are valid */
    const char *multi_swap =
        "UUID=aaa /    ext4 defaults 0 1\n"
        "/dev/sda2 none swap sw      0 0\n"
        "/swapfile none swap sw      0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(multi_swap, &tbl), KIRA_FSTAB_OK);
    ASSERT_TRUE(!kira_fstab_has_duplicate_mountpoints(&tbl, NULL, NULL));
    ASSERT_EQ_INT(kira_fstab_validate(&tbl), KIRA_FSTAB_OK);
}

static void test_syntax_and_invalid_inputs(void) {
    kira_fstab_table_t tbl;

    ASSERT_EQ_INT(kira_fstab_parse_string(NULL, &tbl), KIRA_FSTAB_ERR_INVALID);
    ASSERT_EQ_INT(kira_fstab_parse_string("", NULL), KIRA_FSTAB_ERR_INVALID);

    /* Too few fields */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 / ext4\n", &tbl), KIRA_FSTAB_ERR_SYNTAX);
    ASSERT_EQ_U32(tbl.error_line, 1U);

    /* Non-numeric dump */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 / ext4 defaults abc 1\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);

    /* Non-numeric pass */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 / ext4 defaults 0 -1\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);

    /* Relative mountpoint fails validation */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 relative/path ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate(&tbl), KIRA_FSTAB_ERR_INVALID);
}

static void test_sort_mount_order(void) {
    const char *unsorted =
        "UUID=4 /var/log  ext4  defaults 0 2\n"
        "UUID=3 /home     ext4  defaults 0 2\n"
        "UUID=5 /mnt/bak  ext4  defaults 0 3\n"
        "UUID=2 /boot     ext4  defaults 0 1\n"
        "tmpfs  /tmp      tmpfs nosuid   0 0\n"
        "UUID=1 /         ext4  defaults 0 1\n"
        "UUID=6 /var      ext4  defaults 0 2\n";

    kira_fstab_table_t tbl;
    ASSERT_EQ_INT(kira_fstab_parse_string(unsorted, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_sort_mount_order(&tbl), KIRA_FSTAB_OK);

    /* Expected order:
     * 0: /         (root always first)
     * 1: /tmp      (pass 0)
     * 2: /boot     (pass 1)
     * 3: /home     (pass 2, depth 1)
     * 4: /var      (pass 2, depth 1)
     * 5: /var/log  (pass 2, depth 2)
     * 6: /mnt/bak  (pass 3) */
    ASSERT_STR_EQ(tbl.entries[0].mountpoint, "/");
    ASSERT_STR_EQ(tbl.entries[1].mountpoint, "/tmp");
    ASSERT_STR_EQ(tbl.entries[2].mountpoint, "/boot");
    ASSERT_STR_EQ(tbl.entries[3].mountpoint, "/home");
    ASSERT_STR_EQ(tbl.entries[4].mountpoint, "/var");
    ASSERT_STR_EQ(tbl.entries[5].mountpoint, "/var/log");
    ASSERT_STR_EQ(tbl.entries[6].mountpoint, "/mnt/bak");
}

static void test_mount_planner_parent_deps_and_noauto(void) {
    const char *fstab =
        "tmpfs   /var/cache/kira tmpfs defaults,nosuid,noexec 0 0\n"
        "UUID=2  /var            ext4  defaults,noatime       0 2\n"
        "UUID=1  /               ext4  defaults,noatime       0 1\n"
        "/srv/a  /var/bind_a     none  bind                   0 0\n"
        "/dev/vdb none           swap  sw                     0 0\n"
        "UUID=9  /mnt/usb        vfat  noauto,nofail,ro       0 0\n";

    kira_fstab_table_t tbl;
    kira_fstab_plan_t plan;
    ASSERT_EQ_INT(kira_fstab_parse_string(fstab, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_plan_mounts(&tbl, false, &plan), KIRA_FSTAB_OK);

    ASSERT_EQ_INT(plan.count, 5);
    ASSERT_EQ_INT(plan.skipped_noauto, 1);
    ASSERT_EQ_INT(plan.mount_count, 3);
    ASSERT_EQ_INT(plan.bind_count, 1);
    ASSERT_EQ_INT(plan.swap_count, 1);
    ASSERT_EQ_INT(plan.fsck_count, 2); /* / and /var */

    /* Root is always step 0 */
    ASSERT_TRUE(plan.steps[0].is_root);
    ASSERT_STR_EQ(plan.steps[0].entry.mountpoint, "/");
    ASSERT_TRUE(plan.steps[0].fsck_required);

    /* /var (pass=2) MUST precede /var/cache/kira (pass=0) and /var/bind_a (pass=0) */
    int idx_var = -1, idx_cache = -1, idx_bind = -1;
    for (size_t i = 0; i < plan.count; i++) {
        if (strcmp(plan.steps[i].entry.mountpoint, "/var") == 0) {
            idx_var = (int)i;
        } else if (strcmp(plan.steps[i].entry.mountpoint, "/var/cache/kira") == 0) {
            idx_cache = (int)i;
        } else if (strcmp(plan.steps[i].entry.mountpoint, "/var/bind_a") == 0) {
            idx_bind = (int)i;
            ASSERT_EQ_INT(plan.steps[i].action, KIRA_FSTAB_ACTION_BIND);
        }
    }
    ASSERT_TRUE(idx_var > 0 && idx_cache > idx_var && idx_bind > idx_var);

    char report[2048];
    int written = kira_fstab_format_plan(&plan, report, sizeof(report));
    ASSERT_TRUE(written > 0);
    ASSERT_TRUE(strstr(report, "KiraOS Mount Plan: 5 steps") != NULL);
    ASSERT_TRUE(strstr(report, "SWAPON") != NULL);

    /* Including noauto mounts should include /mnt/usb */
    ASSERT_EQ_INT(kira_fstab_plan_mounts(&tbl, true, &plan), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(plan.count, 6);
    ASSERT_EQ_INT(plan.skipped_noauto, 0);
}

static void test_parse_file_roundtrip(void) {
    const char *path = "/tmp/kira_fstab_unit_test.fstab";
    FILE *fp = fopen(path, "w");
    ASSERT_TRUE(fp != NULL);
    fputs("# Temp fstab test file\r\n"
          "UUID=1111-2222 / ext4 defaults,noatime 0 1\r\n"
          "LABEL=BOOT /boot vfat ro,nosuid,noexec 0 2\r\n", fp);
    fclose(fp);

    kira_fstab_table_t tbl;
    ASSERT_EQ_INT(kira_fstab_parse_file(path, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate(&tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(tbl.count, 2);
    ASSERT_STR_EQ(tbl.entries[0].mountpoint, "/");
    ASSERT_STR_EQ(tbl.entries[1].mountpoint, "/boot");

    remove(path);

    /* Missing file returns IO error */
    ASSERT_EQ_INT(kira_fstab_parse_file("/tmp/kira_fstab_does_not_exist_999.fstab", &tbl),
                  KIRA_FSTAB_ERR_IO);
}

static void test_parse_file_symlink_and_size_cap_rejection(void) {
    const char *target = "/tmp/kira_fstab_symlink_target.fstab";
    const char *link_path = "/tmp/kira_fstab_symlink_link.fstab";
    const char *big_path = "/tmp/kira_fstab_oversized.fstab";

    unlink(link_path);
    unlink(target);
    unlink(big_path);

    FILE *fp = fopen(target, "w");
    ASSERT_TRUE(fp != NULL);
    fputs("UUID=1111 / ext4 defaults 0 1\n", fp);
    fclose(fp);

    ASSERT_EQ_INT(symlink(target, link_path), 0);

    kira_fstab_table_t tbl;
    /* Regular file succeeds, symlink is rejected via O_NOFOLLOW */
    ASSERT_EQ_INT(kira_fstab_parse_file(target, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_parse_file(link_path, &tbl), KIRA_FSTAB_ERR_IO);
    ASSERT_TRUE(strstr(tbl.error_msg, "symlink") != NULL);

    /* Directory is not a regular file (S_ISREG fails) */
    ASSERT_EQ_INT(kira_fstab_parse_file("/tmp", &tbl), KIRA_FSTAB_ERR_IO);

    /* File exceeding 256 KiB cap is rejected with OVERFLOW */
    fp = fopen(big_path, "w");
    ASSERT_TRUE(fp != NULL);
    for (size_t i = 0; i < (KIRA_FSTAB_MAX_FILE_BYTES / 64U) + 2U; i++) {
        fputs("# 0123456789012345678901234567890123456789012345678901234567890\n", fp);
    }
    fclose(fp);
    ASSERT_EQ_INT(kira_fstab_parse_file(big_path, &tbl), KIRA_FSTAB_ERR_OVERFLOW);

    unlink(link_path);
    unlink(target);
    unlink(big_path);
}

static void test_control_char_escape_injection_rejection(void) {
    kira_fstab_table_t tbl;

    /* \012 (newline) injection in mountpoint */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\\012/evil ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);
    ASSERT_EQ_U32(tbl.error_line, 1U);

    /* \012 (newline) injection in spec */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1\\012evil /mnt/a ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);

    /* Other control chars: \011 (tab), \000 (NUL), \033 (ESC), \177 (DEL) */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\\011b ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\\000b ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\\033b ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\\177b ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);

    /* Raw control byte (0x07 BEL) inside mountpoint */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/a\x07" "b ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_SYNTAX);
}

static void test_mountpoint_dot_traversal_rejection(void) {
    kira_fstab_table_t tbl;

    /* Reject '..' and '.' path components */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/../etc ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_INVALID);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/./data ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_INVALID);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/.. ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_INVALID);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /. ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_INVALID);
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 .. ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_ERR_INVALID);

    /* Valid dot-prefixed directory name is still accepted */
    ASSERT_EQ_INT(kira_fstab_parse_string("UUID=1 /mnt/.config/app.d ext4 defaults 0 2\n", &tbl),
                  KIRA_FSTAB_OK);
    ASSERT_STR_EQ(tbl.entries[0].mountpoint, "/mnt/.config/app.d");
}

static void test_security_policy_validation(void) {
    kira_fstab_table_t tbl;
    char err[160];

    /* NULL table */
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(NULL, err, sizeof(err)),
                  KIRA_FSTAB_ERR_INVALID);

    /* Compliant table: hardened /tmp + clean overlay */
    const char *good =
        "UUID=1 / ext4 defaults,noatime 0 1\n"
        "tmpfs /tmp tmpfs nosuid,nodev,noexec,size=512M 0 0\n"
        "overlay /merged overlay lowerdir=/ro1:/ro2,upperdir=/rw/up,workdir=/rw/wk 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(good, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_OK);
    ASSERT_STR_EQ(err, "");

    /* Overlay lowerdir traversal */
    const char *bad_lower =
        "overlay /merged overlay lowerdir=/ro1:/ro2/../etc,upperdir=/rw/up,workdir=/rw/wk 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(bad_lower, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);
    ASSERT_TRUE(strstr(err, "lowerdir") != NULL);

    /* Overlay upperdir traversal */
    const char *bad_upper =
        "overlay /merged overlay lowerdir=/ro1,upperdir=/rw/../etc,workdir=/rw/wk 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(bad_upper, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);
    ASSERT_TRUE(strstr(err, "upperdir") != NULL);

    /* Overlay workdir traversal */
    const char *bad_work =
        "overlay /merged overlay lowerdir=/ro1,upperdir=/rw/up,workdir=../wk 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(bad_work, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);
    ASSERT_TRUE(strstr(err, "workdir") != NULL);

    /* /tmp missing noexec */
    const char *tmp_no_noexec =
        "tmpfs /tmp tmpfs nosuid,nodev,size=512M 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(tmp_no_noexec, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);
    ASSERT_TRUE(strstr(err, "/tmp") != NULL);

    /* /tmp overriding nosuid with suid */
    const char *tmp_suid =
        "tmpfs /tmp tmpfs nosuid,nodev,noexec,suid 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(tmp_suid, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);

    /* /tmp overriding nodev with dev */
    const char *tmp_dev =
        "tmpfs /tmp tmpfs nosuid,nodev,noexec,dev 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(tmp_dev, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, err, sizeof(err)), KIRA_FSTAB_ERR_POLICY);

    /* /tmp overriding noexec with exec (NULL err_buf also safe) */
    const char *tmp_exec =
        "tmpfs /tmp tmpfs nosuid,nodev,noexec,exec 0 0\n";
    ASSERT_EQ_INT(kira_fstab_parse_string(tmp_exec, &tbl), KIRA_FSTAB_OK);
    ASSERT_EQ_INT(kira_fstab_validate_security_policy(&tbl, NULL, 0), KIRA_FSTAB_ERR_POLICY);
}

int main(void) {
    RUN_TEST(test_parse_standard_fstab_and_specs);
    RUN_TEST(test_option_precedence_and_helpers);
    RUN_TEST(test_octal_escapes_and_normalization);
    RUN_TEST(test_duplicate_mountpoint_validation);
    RUN_TEST(test_syntax_and_invalid_inputs);
    RUN_TEST(test_sort_mount_order);
    RUN_TEST(test_mount_planner_parent_deps_and_noauto);
    RUN_TEST(test_parse_file_roundtrip);
    RUN_TEST(test_parse_file_symlink_and_size_cap_rejection);
    RUN_TEST(test_control_char_escape_injection_rejection);
    RUN_TEST(test_mountpoint_dot_traversal_rejection);
    RUN_TEST(test_security_policy_validation);

    printf("\nSummary: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}
