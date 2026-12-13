#include "kira_initramfs.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void populate_valid_manifest(kira_initrd_manifest_t *m) {
    assert(kira_initrd_manifest_init(m, 32ULL * 1024ULL * 1024ULL) == KIRA_INITRD_OK);

    assert(kira_initrd_manifest_add_entry(
               m, "/init", KIRA_INITRD_IFREG | 0755U, 0U, 0U, 24576U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/dev", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/dev/console", KIRA_INITRD_IFCHR | 0600U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/dev/null", KIRA_INITRD_IFCHR | 0666U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/proc", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/sys", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/run", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/newroot", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/bin", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/bin/busybox", KIRA_INITRD_IFREG | 0755U, 0U, 0U, 1048576U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/bin/sh", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 7U, "busybox") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/sbin", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/sbin/switch_root", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 12U,
               "../bin/busybox") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/lib/modules/6.12.0-kira/kernel/fs/btrfs/btrfs.ko.zst",
               KIRA_INITRD_IFREG | 0644U, 0U, 0U, 1850000U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/lib/modules/6.12.0-kira/kernel/drivers/nvme/host/nvme.ko.zst",
               KIRA_INITRD_IFREG | 0644U, 0U, 0U, 210000U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               m, "/lib/modules/6.12.0-kira/kernel/drivers/md/dm_crypt.ko.xz",
               KIRA_INITRD_IFREG | 0644U, 0U, 0U, 95000U, NULL) == KIRA_INITRD_OK);

    assert(kira_initrd_manifest_add_required_module(m, "btrfs") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_required_module(m, "nvme") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_required_module(m, "dm-crypt") == KIRA_INITRD_OK);
}

static void test_registry_and_valid_audit(void) {
    kira_initrd_manifest_t m;
    populate_valid_manifest(&m);

    /* Duplicate entry rejection & path normalization */
    assert(kira_initrd_manifest_add_entry(
               &m, "//bin/./busybox", KIRA_INITRD_IFREG | 0755U, 0U, 0U, 100U, NULL) ==
           KIRA_INITRD_ERR_DUPLICATE);

    /* Symlink without target is rejected */
    assert(kira_initrd_manifest_add_entry(
               &m, "/bin/badlink", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 0U, NULL) ==
           KIRA_INITRD_ERR_INVALID);

    const kira_initrd_entry_t *init_e = kira_initrd_manifest_find(&m, "/init");
    assert(init_e != NULL);
    assert(init_e->is_executable);
    assert((init_e->mode & KIRA_INITRD_PERM_MASK) == 0755U);

    const kira_initrd_entry_t *run_e = kira_initrd_manifest_find(&m, "/run");
    assert(run_e != NULL);
    assert((run_e->mode & KIRA_INITRD_IFMT) == KIRA_INITRD_IFDIR);

    const kira_initrd_entry_t *mod_e = kira_initrd_manifest_find(
        &m, "/lib/modules/6.12.0-kira/kernel/fs/btrfs/btrfs.ko.zst");
    assert(mod_e != NULL);
    assert(!mod_e->is_executable);

    /* Relative symlink resolution */
    char resolved[KIRA_INITRD_PATH_MAX];
    assert(kira_initrd_manifest_resolve_symlink(&m, "/sbin/switch_root",
                                                resolved, sizeof(resolved)) == KIRA_INITRD_OK);
    assert(strcmp(resolved, "/bin/busybox") == 0);

    /* Full boot-readiness audit passes cleanly */
    kira_initrd_audit_report_t report;
    assert(kira_initrd_audit(&m, &report) == KIRA_INITRD_OK);
    assert(report.boot_ready);
    assert(report.error_flags == KIRA_INITRD_AUDIT_OK);
    assert(report.warning_flags == KIRA_INITRD_AUDIT_WARN_NONE);
    assert(report.broken_symlink_count == 0U);
    assert(report.missing_module_count == 0U);
    assert(report.total_uncompressed_bytes == m.total_uncompressed_bytes);
    assert(report.total_uncompressed_bytes < m.memory_budget_bytes);
}

static void test_audit_invariants_failures(void) {
    /* 1. Missing /init & mandatory dirs (/dev, /proc, /sys, /run, /newroot) */
    kira_initrd_manifest_t empty;
    assert(kira_initrd_manifest_init(&empty, 16ULL * 1024ULL * 1024ULL) == KIRA_INITRD_OK);
    kira_initrd_audit_report_t r;
    assert(kira_initrd_audit(&empty, &r) == KIRA_INITRD_OK);
    assert(!r.boot_ready);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_INIT) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_DEV) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_PROC) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_SYS) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_RUN) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_NEWROOT) != 0U);

    /* 2. Non-executable /init (0644) and non-root UID */
    kira_initrd_manifest_t bad_init;
    assert(kira_initrd_manifest_init(&bad_init, 16ULL * 1024ULL * 1024ULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/init", KIRA_INITRD_IFREG | 0644U, 1000U, 1000U, 4096U, NULL) ==
           KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/dev", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/proc", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/sys", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/run", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_init, "/newroot", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_audit(&bad_init, &r) == KIRA_INITRD_OK);
    assert(!r.boot_ready);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_INIT_PERM) != 0U);
    assert((r.warning_flags & KIRA_INITRD_AUDIT_WARN_INIT_NONROOT_UID) != 0U);

    /* 3. Symlink /init pointing to valid 0755 regular file MUST be rejected (S_ISREG required) */
    kira_initrd_manifest_t symlink_init;
    assert(kira_initrd_manifest_init(&symlink_init, 16ULL * 1024ULL * 1024ULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/bin", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/bin/busybox", KIRA_INITRD_IFREG | 0755U, 0U, 0U, 1024U, NULL) ==
           KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/init", KIRA_INITRD_IFLNK | 0755U, 0U, 0U, 12U, "/bin/busybox") ==
           KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/dev", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/proc", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/sys", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/run", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &symlink_init, "/newroot", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_audit(&symlink_init, &r) == KIRA_INITRD_OK);
    assert(!r.boot_ready);
    assert(r.error_flags == KIRA_INITRD_AUDIT_ERR_INIT_NOT_REG);
    assert(r.broken_symlink_count == 0U);

    /* 4. Missing /run or non-directory /newroot fails audit consistently */
    kira_initrd_manifest_t bad_dirs;
    assert(kira_initrd_manifest_init(&bad_dirs, 16ULL * 1024ULL * 1024ULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/init", KIRA_INITRD_IFREG | 0755U, 0U, 0U, 4096U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/dev", KIRA_INITRD_IFDIR | 0755U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/proc", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/sys", KIRA_INITRD_IFDIR | 0555U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/run", KIRA_INITRD_IFREG | 0644U, 0U, 0U, 0U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &bad_dirs, "/newroot", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 4U, "/sys") == KIRA_INITRD_OK);
    assert(kira_initrd_audit(&bad_dirs, &r) == KIRA_INITRD_OK);
    assert(!r.boot_ready);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_RUN) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_NEWROOT) != 0U);

    /* 5. Broken symlink, symlink loop, budget exceeded, and missing module */
    kira_initrd_manifest_t broken;
    populate_valid_manifest(&broken);
    broken.memory_budget_bytes = 1024ULL * 1024ULL; /* 1 MiB < ~3.2 MiB */
    assert(kira_initrd_manifest_add_entry(
               &broken, "/bin/dangling", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 12U,
               "/bin/missing") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &broken, "/bin/loop_a", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 11U,
               "/bin/loop_b") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_entry(
               &broken, "/bin/loop_b", KIRA_INITRD_IFLNK | 0777U, 0U, 0U, 11U,
               "/bin/loop_a") == KIRA_INITRD_OK);
    assert(kira_initrd_manifest_add_required_module(&broken, "virtio_blk") == KIRA_INITRD_OK);

    assert(kira_initrd_audit(&broken, &r) == KIRA_INITRD_OK);
    assert(!r.boot_ready);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_BROKEN_SYMLINK) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_SYMLINK_LOOP) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_BUDGET_EXCEEDED) != 0U);
    assert((r.error_flags & KIRA_INITRD_AUDIT_ERR_MISSING_MODULE) != 0U);
    assert(r.broken_symlink_count == 3U);
    assert(r.missing_module_count == 1U);
}

static void test_cmdline_and_switch_root_plan(void) {
    kira_initrd_switch_root_plan_t plan;
    const char *cmdline =
        "root=UUID=550e8400-e29b-41d4-a716-446655440000 rootfstype=btrfs ro quiet kira.slot=A";

    assert(kira_initrd_parse_cmdline(cmdline, &plan) == KIRA_INITRD_OK);
    assert(plan.valid);
    assert(plan.cmdline.root_kind == KIRA_INITRD_ROOT_UUID);
    assert(strcmp(plan.cmdline.root_value, "550e8400-e29b-41d4-a716-446655440000") == 0);
    assert(strcmp(plan.cmdline.rootfstype, "btrfs") == 0);
    assert(plan.cmdline.read_only);
    assert(plan.cmdline.quiet);
    assert(plan.cmdline.slot == KIRA_INITRD_SLOT_A);
    assert(!plan.cmdline.has_roothash);
    assert(plan.cmdline.roothash[0] == '\0');
    assert(strcmp(plan.newroot_path, "/newroot") == 0);
    assert(strcmp(plan.cmdline.init_path, "/system/bin/kira-init") == 0);
    assert(strcmp(plan.target_init, "/system/bin/kira-init") == 0);

    /* Verify deterministic step sequence:
     * 1-4:  mount /dev, /proc, /sys, /run
     * 5:    modprobe btrfs
     * 6:    mount root -> /newroot (ro,subvol=@slot_a)
     * 7-10: MS_MOVE /dev, /proc, /sys, /run -> /newroot/...
     * 11:   switch_root /newroot -> /system/bin/kira-init
     */
    assert(plan.step_count == 11U);
    assert(plan.steps[0].action == KIRA_INITRD_STEP_MOUNT_PSEUDO);
    assert(strcmp(plan.steps[0].target, "/dev") == 0);
    assert(plan.steps[3].action == KIRA_INITRD_STEP_MOUNT_PSEUDO);
    assert(strcmp(plan.steps[3].target, "/run") == 0);
    assert(strcmp(plan.steps[3].fstype, "tmpfs") == 0);
    assert(plan.steps[4].action == KIRA_INITRD_STEP_MODPROBE);
    assert(strcmp(plan.steps[4].source, "btrfs") == 0);
    assert(plan.steps[5].action == KIRA_INITRD_STEP_MOUNT_ROOT);
    assert(strcmp(plan.steps[5].target, "/newroot") == 0);
    assert(strcmp(plan.steps[5].fstype, "btrfs") == 0);
    assert(strcmp(plan.steps[5].options, "ro,subvol=@slot_a") == 0);
    assert(plan.steps[6].action == KIRA_INITRD_STEP_MOVE_MOUNT);
    assert(strcmp(plan.steps[6].target, "/newroot/dev") == 0);
    assert(plan.steps[9].action == KIRA_INITRD_STEP_MOVE_MOUNT);
    assert(strcmp(plan.steps[9].source, "/run") == 0);
    assert(strcmp(plan.steps[9].target, "/newroot/run") == 0);
    assert(plan.steps[10].action == KIRA_INITRD_STEP_SWITCH_ROOT);
    assert(strcmp(plan.steps[10].source, "/newroot") == 0);
    assert(strcmp(plan.steps[10].target, "/system/bin/kira-init") == 0);

    /* Cross-validate plan against valid manifest */
    kira_initrd_manifest_t m;
    populate_valid_manifest(&m);
    char err_buf[KIRA_INITRD_MSG_MAX];
    assert(kira_initrd_validate_plan(&m, &plan, err_buf, sizeof(err_buf)) == KIRA_INITRD_OK);

    /* Format plan output */
    char formatted[2048];
    assert(kira_initrd_format_plan(&plan, formatted, sizeof(formatted)) == KIRA_INITRD_OK);
    assert(strstr(formatted, "UUID") != NULL);
    assert(strstr(formatted, "/run") != NULL);
    assert(strstr(formatted, "/newroot/run") != NULL);
    assert(strstr(formatted, "/system/bin/kira-init") != NULL);
    assert(strstr(formatted, "SWITCH_ROOT") != NULL);

    /* Test Slot B, quoted rootflags, rw override, rootwait, rootdelay, custom init */
    const char *cmdline_b =
        "root=PARTUUID=deadbeef-02 rootfstype=btrfs rootflags=\"compress=zstd,noatime\" "
        "ro rw rootwait rootdelay=5 kira.slot=B kira.verity=0 "
        "init=/usr/lib/systemd/systemd console=ttyS0,115200";
    assert(kira_initrd_parse_cmdline(cmdline_b, &plan) == KIRA_INITRD_OK);
    assert(plan.valid);
    assert(plan.cmdline.root_kind == KIRA_INITRD_ROOT_PARTUUID);
    assert(!plan.cmdline.read_only);
    assert(plan.cmdline.rootwait);
    assert(plan.cmdline.rootdelay_sec == 5U);
    assert(plan.cmdline.slot == KIRA_INITRD_SLOT_B);
    assert(!plan.cmdline.kira_verity);
    assert(!plan.cmdline.has_roothash);
    assert(strcmp(plan.target_init, "/usr/lib/systemd/systemd") == 0);
    assert(plan.step_count == 12U); /* includes WAIT_ROOT step */
    assert(plan.steps[5].action == KIRA_INITRD_STEP_WAIT_ROOT);
    assert(plan.steps[5].timeout_sec == 5U);
    assert(strcmp(plan.steps[6].options, "rw,compress=zstd,noatime,subvol=@slot_b") == 0);

    /* Plan requiring missing filesystem module (xfs) fails manifest cross-validation */
    const char *cmdline_xfs = "root=/dev/nvme0n1p2 rootfstype=xfs ro";
    assert(kira_initrd_parse_cmdline(cmdline_xfs, &plan) == KIRA_INITRD_OK);
    assert(plan.cmdline.root_kind == KIRA_INITRD_ROOT_DEVICE);
    assert(kira_initrd_validate_plan(&m, &plan, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_NOT_FOUND);
    assert(strstr(err_buf, "xfs") != NULL);

    /* Syntax error cases */
    assert(kira_initrd_parse_cmdline("quiet ro kira.slot=A", &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);
    assert(kira_initrd_parse_cmdline("root=UUID=1234 kira.slot=C", &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(kira_initrd_parse_cmdline("root=UUID=1234 rootflags=\"unterminated", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
    assert(kira_initrd_parse_cmdline("root=UUID=1234 init=relative/init", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
    assert(kira_initrd_parse_cmdline("root=UUID=1234 rootdelay=abc", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
}

static void test_roothash_parsing(void) {
    kira_initrd_switch_root_plan_t plan;

    /* Valid 64-char lowercase hex SHA-256 roothash */
    const char *hash_lower =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const char *cmd_lower =
        "root=/dev/nvme0n1p2 ro "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(kira_initrd_parse_cmdline(cmd_lower, &plan) == KIRA_INITRD_OK);
    assert(plan.valid);
    assert(plan.cmdline.has_roothash);
    assert(plan.cmdline.kira_verity);
    assert(strcmp(plan.cmdline.roothash, hash_lower) == 0);
    assert(strcmp(plan.target_init, "/system/bin/kira-init") == 0);

    char formatted[2048];
    assert(kira_initrd_format_plan(&plan, formatted, sizeof(formatted)) == KIRA_INITRD_OK);
    assert(strstr(formatted, hash_lower) != NULL);

    /* Valid 64-char uppercase/mixed hex SHA-256 roothash */
    const char *hash_mixed =
        "ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";
    const char *cmd_mixed =
        "root=PARTUUID=cafe-01 ro "
        "roothash=ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789";
    assert(kira_initrd_parse_cmdline(cmd_mixed, &plan) == KIRA_INITRD_OK);
    assert(plan.valid);
    assert(plan.cmdline.has_roothash);
    assert(plan.cmdline.kira_verity);
    assert(strcmp(plan.cmdline.roothash, hash_mixed) == 0);

    /* Malformed roothash= rejections */
    /* Empty value */
    assert(kira_initrd_parse_cmdline("root=/dev/vda2 roothash=", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);

    /* Too short (63 hex chars) */
    assert(kira_initrd_parse_cmdline(
               "root=/dev/vda2 roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);

    /* Too long (65 hex chars) */
    assert(kira_initrd_parse_cmdline(
               "root=/dev/vda2 roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);

    /* Non-hex char ('g') in 64-char string */
    assert(kira_initrd_parse_cmdline(
               "root=/dev/vda2 roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);

    /* Non-hex char ('Z') at start of 64-char string */
    assert(kira_initrd_parse_cmdline(
               "root=/dev/vda2 roothash=Z123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);

    /* Non-hex separator ('-') in 64-char string */
    assert(kira_initrd_parse_cmdline(
               "root=/dev/vda2 roothash=0123456789abcdef-123456789abcdef0123456789abcdef0123456789abcdef",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);
}

static void test_verity_fail_closed(void) {
    kira_initrd_switch_root_plan_t plan;

    /* kira.verity=1 without roothash= MUST fail closed without emitting MOUNT_ROOT */
    assert(kira_initrd_parse_cmdline("root=/dev/nvme0n1p2 ro kira.verity=1", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);
    assert(plan.step_count == 0U);
    assert(strstr(plan.error_msg, "roothash") != NULL);

    /* Other truthy kira.verity= forms without roothash= MUST also fail closed */
    assert(kira_initrd_parse_cmdline(
               "root=UUID=550e8400-e29b-41d4-a716-446655440000 ro kira.verity=enforce",
               &plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);
    assert(plan.step_count == 0U);

    assert(kira_initrd_parse_cmdline("root=/dev/vda2 ro kira.verity=true", &plan) ==
           KIRA_INITRD_ERR_SYNTAX);
    assert(!plan.valid);
    assert(plan.step_count == 0U);

    /* kira.verity=0 without roothash= remains valid (verity disabled) */
    assert(kira_initrd_parse_cmdline("root=/dev/nvme0n1p2 ro kira.verity=0", &plan) ==
           KIRA_INITRD_OK);
    assert(plan.valid);
    assert(!plan.cmdline.kira_verity);
    assert(!plan.cmdline.has_roothash);

    /* kira.verity=1 WITH a valid 64-hex roothash= passes parse and plan validation */
    const char *cmd_verity_ok =
        "root=/dev/nvme0n1p2 rootfstype=btrfs ro kira.verity=1 "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(kira_initrd_parse_cmdline(cmd_verity_ok, &plan) == KIRA_INITRD_OK);
    assert(plan.valid);
    assert(plan.cmdline.kira_verity);
    assert(plan.cmdline.has_roothash);

    /* rw combined with kira.verity=1 (even with valid roothash) MUST be rejected */
    const char *cmd_verity_rw =
        "root=/dev/nvme0n1p2 rootfstype=btrfs rw kira.verity=1 "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    kira_initrd_switch_root_plan_t bad_plan;
    assert(kira_initrd_parse_cmdline(cmd_verity_rw, &bad_plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!bad_plan.valid);
    assert(bad_plan.step_count == 0U);
    assert(strstr(bad_plan.error_msg, "rw") != NULL);

    /* ro followed by rw with kira.verity=enforce MUST be rejected */
    const char *cmd_verity_ro_rw =
        "root=/dev/nvme0n1p2 ro rw kira.verity=enforce "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(kira_initrd_parse_cmdline(cmd_verity_ro_rw, &bad_plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!bad_plan.valid);

    /* rw via rootflags= with kira.verity=1 MUST be rejected */
    const char *cmd_verity_rootflags_rw =
        "root=/dev/nvme0n1p2 ro rootflags=noatime,rw kira.verity=1 "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(kira_initrd_parse_cmdline(cmd_verity_rootflags_rw, &bad_plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!bad_plan.valid);

    /* rw with implicit verity via roothash= MUST be rejected */
    const char *cmd_roothash_rw =
        "root=/dev/nvme0n1p2 rw "
        "roothash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(kira_initrd_parse_cmdline(cmd_roothash_rw, &bad_plan) == KIRA_INITRD_ERR_SYNTAX);
    assert(!bad_plan.valid);

    /* Verified boot requires dm_verity + overlay kernel modules in initramfs */
    kira_initrd_manifest_t m;
    populate_valid_manifest(&m);
    char err_buf[KIRA_INITRD_MSG_MAX];

    /* Missing dm_verity fails validate_plan */
    assert(kira_initrd_validate_plan(&m, &plan, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_NOT_FOUND);
    assert(strstr(err_buf, "dm_verity") != NULL);

    /* Add dm-verity.ko.zst only -> missing overlay fails validate_plan */
    assert(kira_initrd_manifest_add_entry(
               &m, "/lib/modules/6.12.0-kira/kernel/drivers/md/dm-verity.ko.zst",
               KIRA_INITRD_IFREG | 0644U, 0U, 0U, 88000U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_validate_plan(&m, &plan, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_NOT_FOUND);
    assert(strstr(err_buf, "overlay") != NULL);

    /* Add overlay.ko.zst -> verified boot plan validation now succeeds */
    assert(kira_initrd_manifest_add_entry(
               &m, "/lib/modules/6.12.0-kira/kernel/fs/overlayfs/overlay.ko.zst",
               KIRA_INITRD_IFREG | 0644U, 0U, 0U, 124000U, NULL) == KIRA_INITRD_OK);
    assert(kira_initrd_validate_plan(&m, &plan, err_buf, sizeof(err_buf)) == KIRA_INITRD_OK);

    /* Direct validate_plan() fail-closed check if a plan has kira_verity with rw */
    kira_initrd_switch_root_plan_t tampered = plan;
    tampered.cmdline.read_only = false;
    assert(kira_initrd_validate_plan(&m, &tampered, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_INVALID);
    assert(strstr(err_buf, "rw") != NULL);

    /* Direct validate_plan() fail-closed check if a plan has kira_verity without roothash */
    tampered = plan;
    tampered.cmdline.has_roothash = false;
    tampered.cmdline.roothash[0] = '\0';
    assert(kira_initrd_validate_plan(&m, &tampered, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_INVALID);
    assert(strstr(err_buf, "roothash") != NULL);

    /* Direct validate_plan() fail-closed check if roothash is malformed */
    tampered = plan;
    tampered.cmdline.has_roothash = true;
    strcpy(tampered.cmdline.roothash, "deadbeef");
    assert(kira_initrd_validate_plan(&m, &tampered, err_buf, sizeof(err_buf)) ==
           KIRA_INITRD_ERR_INVALID);
    assert(strstr(err_buf, "roothash") != NULL);
}

int main(void) {
    test_registry_and_valid_audit();
    test_audit_invariants_failures();
    test_cmdline_and_switch_root_plan();
    test_roothash_parsing();
    test_verity_fail_closed();

    printf("PASS: test_initramfs (registry, boot-readiness audit, /run & /newroot checks, symlink /init rejection, roothash= parser, fail-closed kira.verity, default /system/bin/kira-init switch_root planner)\n");
    return 0;
}
