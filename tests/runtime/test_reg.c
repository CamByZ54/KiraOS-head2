#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "kira_reg.h"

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
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void test_parse_wine_proton_reg(void) {
    const char *sample =
        "WINE REGISTRY Version 2\r\n"
        ";; All keys relative to \\\\User\\\\S-1-5-21-0-0-0-1000\r\n"
        "\r\n"
        "#arch=win64\r\n"
        "\r\n"
        "[Control Panel\\\\Desktop] 1733500000\r\n"
        "#time=1db482a10000000\r\n"
        "\"LogPixels\"=dword:00000060\r\n"
        "\"Wallpaper\"=\"C:\\\\Windows\\\\Web\\\\Wallpaper\\\\kira.bmp\"\r\n"
        "@=\"DefaultDesktop\"\r\n"
        "\r\n"
        "[Software\\\\Wine\\\\Direct3D]\r\n"
        "\"Renderer\"=\"vulkan\"\r\n"
        "\"VideoMemorySize\"=\"8192\"\r\n"
        "\"csmt\"=dword:00000001\r\n"
        "\"StrictDrawOrdering\"=\"disabled\"\r\n"
        "\"ShaderModel\"=dword:00000005\r\n"
        "\"BinaryBlob\"=hex:01,02,03,\\\r\n"
        "  04,05,06\r\n"
        "\"EnvPath\"=str(2):\"%SystemRoot%\\\\system32\"\r\n";

    kira_reg_t reg;
    kira_reg_init(&reg);
    kira_reg_error_t err;

    int rc = kira_reg_parse(&reg, sample, strlen(sample), &err);
    CHECK(rc == KIRA_REG_OK, "parse valid Wine/Proton .reg");
    CHECK(reg.arch && strcmp(reg.arch, "win64") == 0, "parsed #arch=win64");
    CHECK(kira_reg_section_count(&reg) == 2, "2 sections parsed");
    CHECK(kira_reg_has_section(&reg, "Control Panel\\Desktop"), "has Control Panel\\Desktop");
    CHECK(kira_reg_has_section(&reg, "software\\wine\\direct3d"), "case-insensitive section lookup");

    uint32_t dpi = 0;
    rc = kira_reg_get_dword(&reg, "Control Panel\\Desktop", "LogPixels", &dpi);
    CHECK(rc == KIRA_REG_OK && dpi == 0x60u, "LogPixels dword == 0x60 (96 DPI)");

    const char *wp = NULL;
    rc = kira_reg_get_str(&reg, "Control Panel\\Desktop", "Wallpaper", &wp);
    CHECK(rc == KIRA_REG_OK && strcmp(wp, "C:\\Windows\\Web\\Wallpaper\\kira.bmp") == 0,
          "Wallpaper unescaped path matches");

    const char *def_val = NULL;
    rc = kira_reg_get_str(&reg, "Control Panel\\Desktop", "@", &def_val);
    CHECK(rc == KIRA_REG_OK && strcmp(def_val, "DefaultDesktop") == 0, "default '@' value lookup");
    rc = kira_reg_get_str(&reg, "Control Panel\\Desktop", "", &def_val);
    CHECK(rc == KIRA_REG_OK && strcmp(def_val, "DefaultDesktop") == 0, "default '' value lookup");

    const char *renderer = NULL;
    rc = kira_reg_get_str(&reg, "Software\\Wine\\Direct3D", "renderer", &renderer);
    CHECK(rc == KIRA_REG_OK && strcmp(renderer, "vulkan") == 0, "case-insensitive value lookup");

    uint32_t csmt = 0;
    rc = kira_reg_get_dword(&reg, "Software\\Wine\\Direct3D", "csmt", &csmt);
    CHECK(rc == KIRA_REG_OK && csmt == 1u, "csmt dword == 1");

    /* Type mismatch checks */
    rc = kira_reg_get_str(&reg, "Control Panel\\Desktop", "LogPixels", &wp);
    CHECK(rc == KIRA_REG_ERR_TYPE, "get_str on DWORD returns KIRA_REG_ERR_TYPE");
    rc = kira_reg_get_dword(&reg, "Software\\Wine\\Direct3D", "Renderer", &csmt);
    CHECK(rc == KIRA_REG_ERR_TYPE, "get_dword on SZ returns KIRA_REG_ERR_TYPE");

    kira_reg_type_t blob_type = KIRA_REG_SZ;
    rc = kira_reg_get_type(&reg, "Software\\Wine\\Direct3D", "BinaryBlob", &blob_type);
    CHECK(rc == KIRA_REG_OK && blob_type == KIRA_REG_RAW, "multi-line hex preserved as RAW");

    kira_reg_free(&reg);
}

static void test_edit_and_roundtrip(void) {
    kira_reg_t reg;
    kira_reg_init(&reg);

    /* Build from scratch using set_str / set_dword */
    CHECK(kira_reg_set_str(&reg, "Software\\Wine\\Direct3D", "Renderer", "vulkan") == KIRA_REG_OK,
          "set_str creates new section and value");
    CHECK(kira_reg_set_dword(&reg, "Control Panel\\Desktop", "Dpi", 0x00000060u) == KIRA_REG_OK,
          "set_dword creates new section and value");
    CHECK(kira_reg_set_str(&reg, "Software\\KiraOS\\Proton", "Escaped",
                           "Line1\nLine2\t\"Quoted\"\\Path") == KIRA_REG_OK,
          "set_str with special escapes");
    CHECK(kira_reg_set_str(&reg, "Software\\KiraOS\\Proton", "@", "ProtonExperimental") == KIRA_REG_OK,
          "set_str default '@' value");

    /* Overwrite existing value & change type */
    CHECK(kira_reg_set_dword(&reg, "Control Panel\\Desktop", "Dpi", 0x00000090u) == KIRA_REG_OK,
          "update existing dword");
    CHECK(kira_reg_set_str(&reg, "Software\\Wine\\Direct3D", "Renderer", "gl") == KIRA_REG_OK,
          "update existing string");
    CHECK(kira_reg_set_dword(&reg, "Software\\Wine\\Direct3D", "Renderer", 0xdeadbeefu) == KIRA_REG_OK,
          "change value type SZ -> DWORD");

    uint32_t v_dw = 0;
    CHECK(kira_reg_get_dword(&reg, "Software\\Wine\\Direct3D", "Renderer", &v_dw) == KIRA_REG_OK &&
              v_dw == 0xdeadbeefu,
          "verify changed value type DWORD");
    CHECK(kira_reg_set_str(&reg, "Software\\Wine\\Direct3D", "Renderer", "vulkan") == KIRA_REG_OK,
          "change value type DWORD -> SZ");

    /* Serialize to .reg text */
    char *serialized = NULL;
    size_t ser_len = 0;
    int rc = kira_reg_serialize(&reg, &serialized, &ser_len);
    CHECK(rc == KIRA_REG_OK && serialized != NULL && ser_len > 0, "serialize succeeds");
    CHECK(strstr(serialized, "WINE REGISTRY Version 2\n") != NULL, "contains Wine header");
    CHECK(strstr(serialized, "[Control Panel\\\\Desktop]\n") != NULL, "escapes backslashes in section");
    CHECK(strstr(serialized, "\"Dpi\"=dword:00000090\n") != NULL, "formats 8-digit lowercase hex dword");
    CHECK(strstr(serialized, "\"Renderer\"=\"vulkan\"\n") != NULL, "formats string value");
    CHECK(strstr(serialized, "@=\"ProtonExperimental\"\n") != NULL, "formats default '@' value");

    /* Re-parse serialized output and verify exact round-trip */
    kira_reg_t reg2;
    kira_reg_init(&reg2);
    kira_reg_error_t err;
    rc = kira_reg_parse(&reg2, serialized, ser_len, &err);
    CHECK(rc == KIRA_REG_OK, "re-parse serialized .reg succeeds");

    const char *s = NULL;
    CHECK(kira_reg_get_str(&reg2, "Software\\Wine\\Direct3D", "Renderer", &s) == KIRA_REG_OK &&
              strcmp(s, "vulkan") == 0,
          "round-trip Renderer");
    CHECK(kira_reg_get_dword(&reg2, "Control Panel\\Desktop", "Dpi", &v_dw) == KIRA_REG_OK &&
              v_dw == 0x90u,
          "round-trip Dpi");
    CHECK(kira_reg_get_str(&reg2, "Software\\KiraOS\\Proton", "Escaped", &s) == KIRA_REG_OK &&
              strcmp(s, "Line1\nLine2\t\"Quoted\"\\Path") == 0,
          "round-trip escaped string");
    CHECK(kira_reg_get_str(&reg2, "Software\\KiraOS\\Proton", "@", &s) == KIRA_REG_OK &&
              strcmp(s, "ProtonExperimental") == 0,
          "round-trip default value");

    free(serialized);
    kira_reg_free(&reg);
    kira_reg_free(&reg2);
}

static void test_deletions_and_patch_markers(void) {
    const char *patch =
        "WINE REGISTRY Version 2\n"
        "\n"
        "[Software\\\\Wine\\\\DllOverrides]\n"
        "\"d3d11\"=\"native,builtin\"\n"
        "\"dxgi\"=\"native\"\n"
        "\"dxgi\"=-\n"
        "\n"
        "[Software\\\\Obsolete]\n"
        "\"Old\"=\"1\"\n"
        "\n"
        "[-Software\\\\Obsolete]\n";

    kira_reg_t reg;
    kira_reg_init(&reg);
    kira_reg_error_t err;

    CHECK(kira_reg_parse(&reg, patch, strlen(patch), &err) == KIRA_REG_OK,
          "parse patch with deletion markers");
    CHECK(!kira_reg_has_section(&reg, "Software\\Obsolete"), "[-Section] deletes section");

    const char *s = NULL;
    CHECK(kira_reg_get_str(&reg, "Software\\Wine\\DllOverrides", "d3d11", &s) == KIRA_REG_OK &&
              strcmp(s, "native,builtin") == 0,
          "d3d11 override present");
    CHECK(kira_reg_get_str(&reg, "Software\\Wine\\DllOverrides", "dxgi", &s) == KIRA_REG_ERR_NOT_FOUND,
          "\"dxgi\"=- deleted value");

    /* API delete_value & delete_section */
    CHECK(kira_reg_delete_value(&reg, "Software\\Wine\\DllOverrides", "d3d11") == KIRA_REG_OK,
          "delete_value succeeds");
    CHECK(kira_reg_value_count(&reg, "Software\\Wine\\DllOverrides") == 0,
          "value count is 0 after delete");
    CHECK(kira_reg_delete_section(&reg, "Software\\Wine\\DllOverrides") == KIRA_REG_OK,
          "delete_section succeeds");
    CHECK(kira_reg_section_count(&reg) == 0, "section count is 0 after delete");
    CHECK(kira_reg_delete_section(&reg, "Software\\Wine\\DllOverrides") == KIRA_REG_ERR_NOT_FOUND,
          "double delete_section returns NOT_FOUND");

    kira_reg_free(&reg);
}

static void test_file_io_and_errors(void) {
    const char *tmp_path = "build/test_reg_tmp.reg";
    kira_reg_t reg;
    kira_reg_init(&reg);

    CHECK(kira_reg_set_str(&reg, "Software\\Valve\\Steam", "ProtonVersion", "9.0") == KIRA_REG_OK,
          "set ProtonVersion");
    CHECK(kira_reg_set_dword(&reg, "Software\\Valve\\Steam", "AppId", 1245620u) == KIRA_REG_OK,
          "set AppId");
    CHECK(kira_reg_write_file(&reg, tmp_path) == KIRA_REG_OK, "write_file succeeds");

    kira_reg_t loaded;
    kira_reg_init(&loaded);
    kira_reg_error_t err;
    CHECK(kira_reg_parse_file(&loaded, tmp_path, &err) == KIRA_REG_OK, "parse_file succeeds");

    const char *ver = NULL;
    uint32_t appid = 0;
    CHECK(kira_reg_get_str(&loaded, "Software\\Valve\\Steam", "ProtonVersion", &ver) == KIRA_REG_OK &&
              strcmp(ver, "9.0") == 0,
          "file round-trip ProtonVersion");
    CHECK(kira_reg_get_dword(&loaded, "Software\\Valve\\Steam", "AppId", &appid) == KIRA_REG_OK &&
              appid == 1245620u,
          "file round-trip AppId");

    remove(tmp_path);
    kira_reg_free(&reg);
    kira_reg_free(&loaded);

    /* Malformed inputs */
    kira_reg_t bad;
    kira_reg_init(&bad);

    const char *bad1 = "WINE REGISTRY Version 2\n[Unclosed\\Section\n";
    CHECK(kira_reg_parse(&bad, bad1, strlen(bad1), &err) == KIRA_REG_ERR_SYNTAX && err.line == 2,
          "reject unclosed section header");

    const char *bad2 = "WINE REGISTRY Version 2\n[Sec]\n\"Dpi\"=dword:123456789\n";
    CHECK(kira_reg_parse(&bad, bad2, strlen(bad2), &err) == KIRA_REG_ERR_OVERFLOW && err.line == 3,
          "reject >8 hex digit dword overflow");

    const char *bad3 = "WINE REGISTRY Version 2\n[Sec]\n\"Name\"=\"unterminated\n";
    CHECK(kira_reg_parse(&bad, bad3, strlen(bad3), &err) == KIRA_REG_ERR_SYNTAX && err.line == 3,
          "reject unterminated string value");

    const char *bad4 = "WINE REGISTRY Version 2\n\"Orphan\"=\"Value\"\n";
    CHECK(kira_reg_parse(&bad, bad4, strlen(bad4), &err) == KIRA_REG_ERR_SYNTAX && err.line == 2,
          "reject value outside section");

    CHECK(kira_reg_strerror(KIRA_REG_OK) != NULL, "strerror non-NULL");
    kira_reg_free(&bad);
}

static void test_atomic_write_and_security(void) {
    const char *target_path = "build/test_reg_atomic.reg";
    const char *link_path = "build/test_reg_symlink.reg";
    const char *dangling_link = "build/test_reg_dangling.reg";
    const char *nonexistent_target = "build/test_reg_nonexistent_target.reg";

    /* Clean any leftover test artifacts */
    unlink(link_path);
    unlink(dangling_link);
    unlink(target_path);
    unlink(nonexistent_target);

    /* 1. Atomic write, 0600 permissions, and overwrite round-trip */
    kira_reg_t reg;
    kira_reg_init(&reg);
    CHECK(kira_reg_set_str(&reg, "Software\\KiraOS\\Atomic", "State", "v1") == KIRA_REG_OK,
          "set initial State=v1");
    CHECK(kira_reg_set_dword(&reg, "Software\\KiraOS\\Atomic", "Revision", 1u) == KIRA_REG_OK,
          "set initial Revision=1");
    CHECK(kira_reg_write_file(&reg, target_path) == KIRA_REG_OK,
          "atomic write_file initial succeeds");

    struct stat st;
    CHECK(lstat(target_path, &st) == 0 && S_ISREG(st.st_mode),
          "written file is a regular file");
    CHECK((st.st_mode & 0777) == 0600,
          "written .reg file has 0600 permissions");

    /* Atomic overwrite with updated values */
    CHECK(kira_reg_set_str(&reg, "Software\\KiraOS\\Atomic", "State", "v2") == KIRA_REG_OK,
          "update State=v2");
    CHECK(kira_reg_set_dword(&reg, "Software\\KiraOS\\Atomic", "Revision", 2u) == KIRA_REG_OK,
          "update Revision=2");
    CHECK(kira_reg_write_file(&reg, target_path) == KIRA_REG_OK,
          "atomic write_file overwrite succeeds");

    CHECK(lstat(target_path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600,
          "overwritten .reg file preserves 0600 permissions");

    kira_reg_t loaded;
    kira_reg_init(&loaded);
    kira_reg_error_t err;
    CHECK(kira_reg_parse_file(&loaded, target_path, &err) == KIRA_REG_OK,
          "atomic round-trip parse_file succeeds");

    const char *state = NULL;
    uint32_t rev = 0;
    CHECK(kira_reg_get_str(&loaded, "Software\\KiraOS\\Atomic", "State", &state) == KIRA_REG_OK &&
              strcmp(state, "v2") == 0,
          "atomic round-trip State == v2");
    CHECK(kira_reg_get_dword(&loaded, "Software\\KiraOS\\Atomic", "Revision", &rev) == KIRA_REG_OK &&
              rev == 2u,
          "atomic round-trip Revision == 2");
    kira_reg_free(&loaded);

    /* 2. Symlink rejection on read (O_NOFOLLOW) */
    CHECK(symlink("test_reg_atomic.reg", link_path) == 0,
          "create symlink to valid .reg");
    kira_reg_t sym_read;
    kira_reg_init(&sym_read);
    CHECK(kira_reg_parse_file(&sym_read, link_path, &err) == KIRA_REG_ERR_IO,
          "parse_file rejects symlink with KIRA_REG_ERR_IO");
    kira_reg_free(&sym_read);

    /* 3. Symlink rejection on write (existing target & dangling symlink) */
    CHECK(kira_reg_set_str(&reg, "Software\\KiraOS\\Atomic", "State", "tampered") == KIRA_REG_OK,
          "prepare tampered state");
    CHECK(kira_reg_write_file(&reg, link_path) == KIRA_REG_ERR_IO,
          "write_file rejects pre-existing symlink");
    CHECK(lstat(link_path, &st) == 0 && S_ISLNK(st.st_mode),
          "symlink itself remains untouched after rejected write");

    /* Confirm target file was not tampered */
    kira_reg_init(&loaded);
    CHECK(kira_reg_parse_file(&loaded, target_path, &err) == KIRA_REG_OK,
          "re-read target after rejected symlink write");
    state = NULL;
    CHECK(kira_reg_get_str(&loaded, "Software\\KiraOS\\Atomic", "State", &state) == KIRA_REG_OK &&
              strcmp(state, "v2") == 0,
          "target file content unchanged after rejected symlink write");
    kira_reg_free(&loaded);

    CHECK(symlink("test_reg_nonexistent_target.reg", dangling_link) == 0,
          "create dangling symlink");
    CHECK(kira_reg_write_file(&reg, dangling_link) == KIRA_REG_ERR_IO,
          "write_file rejects dangling symlink");
    CHECK(lstat(nonexistent_target, &st) != 0,
          "dangling symlink target was not created");

    /* 4. Non-regular file (directory) rejection on read and write */
    kira_reg_t dir_read;
    kira_reg_init(&dir_read);
    CHECK(kira_reg_parse_file(&dir_read, "build", &err) == KIRA_REG_ERR_IO,
          "parse_file rejects directory (non-regular file)");
    CHECK(kira_reg_write_file(&reg, "build") == KIRA_REG_ERR_IO,
          "write_file rejects directory (non-regular file)");
    kira_reg_free(&dir_read);

    /* Cleanup */
    unlink(dangling_link);
    unlink(link_path);
    unlink(target_path);
    kira_reg_free(&reg);
}

int main(void) {
    test_parse_wine_proton_reg();
    test_edit_and_roundtrip();
    test_deletions_and_patch_markers();
    test_file_io_and_errors();
    test_atomic_write_and_security();

    printf("kira_reg tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
