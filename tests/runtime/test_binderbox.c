#include "kira_binderbox.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

int main(void) {
    CHECK(kira_binderbox_selftest() == 0, "built-in binderbox selftest");

    CHECK(kira_bbox_validate_binderfs_path("/dev/binderfs/waydroid0") == KIRA_BBOX_OK,
          "allow valid binderfs node");
    CHECK(kira_bbox_validate_binderfs_path("/dev/anbox-binder") == KIRA_BBOX_OK,
          "allow /dev/anbox-binder");
    CHECK(kira_bbox_validate_binderfs_path("/etc/passwd") == KIRA_BBOX_ERR_PATH_UNSAFE,
          "reject non-binderfs path");
    CHECK(kira_bbox_validate_binderfs_path("/dev/binderfs/bad\nnode") == KIRA_BBOX_ERR_PATH_UNSAFE,
          "reject control chars in path");

    uint32_t flags = 0u;
    CHECK(kira_bbox_select_transport(512u, &flags) == KIRA_BBOX_OK && flags == 0u,
          "small parcel uses inline transport");
    CHECK(kira_bbox_select_transport(4096u, &flags) == KIRA_BBOX_OK && flags == KIRA_BBOX_TF_MEMFD_ZC,
          "4 KiB parcel switches to memfd zero-copy");

    uint8_t junk[64];
    memset(junk, 0, sizeof(junk));
    kira_bbox_profile_t prof;
    CHECK(kira_bbox_audit_elf64_align(junk, sizeof(junk), KIRA_BBOX_PAGE_16K, &prof) == KIRA_BBOX_ERR_BAD_ELF,
          "reject non-ELF input");

    printf("test_binderbox: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
