/*
 * KiraOS v2.2.0 - Unit & Integration Tests for kira_vk
 */

#define _POSIX_C_SOURCE 200809L

#include "kira_vk.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void write_file_str(const char *dir, const char *name, const char *content) {
    char path[KIRA_VK_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    assert(n > 0 && (size_t)n < sizeof(path));

    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    size_t len = strlen(content);
    assert(fwrite(content, 1, len, fp) == len);
    assert(fclose(fp) == 0);
}

static void unlink_in_dir(const char *dir, const char *name) {
    char path[KIRA_VK_PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    assert(n > 0 && (size_t)n < sizeof(path));
    (void)unlink(path);
}

/* ---------- Test 1: Version parsing, packing, and comparison ---------- */

static void test_versions(void) {
    kira_vk_version_t v11, v13, v14;

    assert(kira_vk_parse_version("1.1.230", &v11) == KIRA_VK_OK);
    assert(v11.major == 1 && v11.minor == 1 && v11.patch == 230);
    assert(v11.packed == kira_vk_version_pack(1, 1, 230));

    assert(kira_vk_parse_version("1.3.230", &v13) == KIRA_VK_OK);
    assert(v13.major == 1 && v13.minor == 3 && v13.patch == 230);
    assert(v13.packed == ((1u << 22) | (3u << 12) | 230u));

    assert(kira_vk_parse_version("1.4.303", &v14) == KIRA_VK_OK);
    assert(v14.major == 1 && v14.minor == 4 && v14.patch == 303);

    assert(kira_vk_version_compare(v11, v13) < 0);
    assert(kira_vk_version_compare(v13, v14) < 0);
    assert(kira_vk_version_compare(v14, v14) == 0);
    assert(kira_vk_version_compare(v14, v11) > 0);

    /* Invalid version strings */
    kira_vk_version_t bad;
    assert(kira_vk_parse_version("", &bad) == KIRA_VK_ERR_INVALID_ARG);
    assert(kira_vk_parse_version(NULL, &bad) == KIRA_VK_ERR_INVALID_ARG);
    assert(kira_vk_parse_version("1.3", &bad) == KIRA_VK_ERR_VERSION);
    assert(kira_vk_parse_version("1.3.230.1", &bad) == KIRA_VK_ERR_VERSION);
    assert(kira_vk_parse_version("1.3.abc", &bad) == KIRA_VK_ERR_VERSION);
    assert(kira_vk_parse_version("999.0.0", &bad) == KIRA_VK_ERR_VERSION);
    assert(kira_vk_parse_version("1.3.-1", &bad) == KIRA_VK_ERR_VERSION);
}

/* ---------- Test 2: Malformed JSON & schema rejection ---------- */

static void test_malformed_json(void) {
    kira_vk_icd_t icd;
    const char *bad_cases[] = {
        "",
        "   ",
        "[]",
        "{",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.3.0\",}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.3.0\"}} trailing",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a\\q.so\", \"api_version\": \"1.3.0\"}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"\", \"api_version\": \"1.3.0\"}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"api_version\": \"1.3.0\"}}",
        "{\"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.3.0\"}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": 130}}",
        "{\"file_format_version\": \"bad\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.3.0\"}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.x.0\"}}",
        "{\"file_format_version\": \"1.0.0\", \"ICD\": {\"library_path\": \"/a.so\", \"api_version\": \"1.3.0\", \"is_portability_driver\": \"yes\"}}"
    };

    size_t n = sizeof(bad_cases) / sizeof(bad_cases[0]);
    for (size_t i = 0; i < n; i++) {
        kira_vk_status_t st = kira_vk_parse_manifest(
            bad_cases[i], strlen(bad_cases[i]), "bad.json", &icd);
        assert(st != KIRA_VK_OK);
    }

    /* Valid JSON with escaped slash and unicode escape */
    const char *escaped_ok =
        "{\n"
        "  \"file_format_version\": \"1.0.1\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"\\/usr\\/lib\\/libvulkan_\\u0072adeon.so\",\n"
        "    \"api_version\": \"1.3.290\",\n"
        "    \"library_arch\": \"64\",\n"
        "    \"extra_meta\": [1, true, null, {\"nested\": -3.14e+2}]\n"
        "  }\n"
        "}\n";
    assert(kira_vk_parse_manifest(escaped_ok, strlen(escaped_ok),
                                  "radeon.json", &icd) == KIRA_VK_OK);
    assert(strcmp(icd.library_path, "/usr/lib/libvulkan_radeon.so") == 0);
    assert(strcmp(icd.library_arch, "64") == 0);
    assert(icd.vendor == KIRA_VK_VENDOR_AMD_RADV);
    assert(icd.api_version.major == 1 && icd.api_version.minor == 3 &&
           icd.api_version.patch == 290);
}

/* ---------- Test 3: Synthetic directory scan, ranking & cleanup ---------- */

static void test_synthetic_directory(void) {
    char tmpl[] = "/tmp/kira_vk_test_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    const char *files[] = {
        "nvidia_icd.json",
        "radeon_icd.x86_64.json",
        "intel_icd.x86_64.json",
        "lvp_icd.x86_64.json",
        "custom_icd.json",
        "corrupt_syntax.json",
        "missing_fields.json",
        "README.txt"
    };

    write_file_str(tmpdir, "nvidia_icd.json",
        "{\n"
        "  \"file_format_version\": \"1.0.1\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"libGLX_nvidia.so.0\",\n"
        "    \"api_version\": \"1.4.303\"\n"
        "  }\n"
        "}\n");

    write_file_str(tmpdir, "radeon_icd.x86_64.json",
        "{\n"
        "  \"file_format_version\": \"1.0.0\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"/usr/lib/x86_64-linux-gnu/libvulkan_radeon.so\",\n"
        "    \"api_version\": \"1.3.296\"\n"
        "  }\n"
        "}\n");

    write_file_str(tmpdir, "intel_icd.x86_64.json",
        "{\n"
        "  \"file_format_version\": \"1.0.0\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"/usr/lib/x86_64-linux-gnu/libvulkan_intel.so\",\n"
        "    \"api_version\": \"1.3.289\"\n"
        "  }\n"
        "}\n");

    write_file_str(tmpdir, "lvp_icd.x86_64.json",
        "{\n"
        "  \"file_format_version\": \"1.0.0\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"/usr/lib/x86_64-linux-gnu/libvulkan_lvp.so\",\n"
        "    \"api_version\": \"1.4.310\"\n"
        "  }\n"
        "}\n");

    write_file_str(tmpdir, "custom_icd.json",
        "{\n"
        "  \"file_format_version\": \"1.0.0\",\n"
        "  \"ICD\": {\n"
        "    \"library_path\": \"/opt/acme/libvulkan_acme.so\",\n"
        "    \"api_version\": \"1.2.198\",\n"
        "    \"is_portability_driver\": true\n"
        "  }\n"
        "}\n");

    write_file_str(tmpdir, "corrupt_syntax.json", "{ \"ICD\": [ broken");
    write_file_str(tmpdir, "missing_fields.json",
        "{ \"file_format_version\": \"1.0.0\", \"ICD\": { \"api_version\": \"1.3.0\" } }");
    write_file_str(tmpdir, "README.txt", "Not a JSON manifest");

    kira_vk_icd_list_t list;
    kira_vk_list_init(&list);
    assert(kira_vk_scan_dir(tmpdir, &list) == KIRA_VK_OK);

    assert(list.count == 5);
    assert(list.rejected_count == 2);

    /* Verify strict ranking order: NVIDIA > AMD_RADV > INTEL_ANV > UNKNOWN > MESA_LVPIPE */
    assert(list.items[0].vendor == KIRA_VK_VENDOR_NVIDIA);
    assert(list.items[1].vendor == KIRA_VK_VENDOR_AMD_RADV);
    assert(list.items[2].vendor == KIRA_VK_VENDOR_INTEL_ANV);
    assert(list.items[3].vendor == KIRA_VK_VENDOR_UNKNOWN);
    assert(list.items[4].vendor == KIRA_VK_VENDOR_MESA_LVPIPE);

    /* Discrete hardware GPUs strictly beat lavapipe even when lavapipe has newer API version */
    assert(list.items[0].score > list.items[1].score);
    assert(list.items[1].score > list.items[2].score);
    assert(list.items[2].score > list.items[3].score);
    assert(list.items[3].score > list.items[4].score);

    const kira_vk_icd_t *best = kira_vk_select_best(&list, false);
    assert(best != NULL);
    assert(best->vendor == KIRA_VK_VENDOR_NVIDIA);
    assert(best->gpu_class == KIRA_VK_GPU_CLASS_DISCRETE);
    assert(!kira_vk_is_software_driver(best->vendor));

    /* Verify software-only fallback behavior */
    kira_vk_icd_list_t sw_only;
    kira_vk_list_init(&sw_only);
    sw_only.items = (kira_vk_icd_t *)malloc(sizeof(kira_vk_icd_t));
    assert(sw_only.items != NULL);
    sw_only.items[0] = list.items[4];
    sw_only.count = 1;
    sw_only.capacity = 1;

    assert(kira_vk_select_best(&sw_only, false) == NULL);
    const kira_vk_icd_t *sw_best = kira_vk_select_best(&sw_only, true);
    assert(sw_best != NULL && sw_best->vendor == KIRA_VK_VENDOR_MESA_LVPIPE);

    kira_vk_list_free(&sw_only);
    kira_vk_list_free(&list);

    /* Cleanup synthetic temporary directory */
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        unlink_in_dir(tmpdir, files[i]);
    }
    assert(rmdir(tmpdir) == 0);
}

/* ---------- Test 4: Live read-only scan of /usr/share/vulkan/icd.d ---------- */

static size_t test_live_system_scan(void) {
    struct stat st_buf;
    if (stat(KIRA_VK_DEFAULT_ICD_DIR, &st_buf) != 0 || !S_ISDIR(st_buf.st_mode)) {
        return 0;
    }

    kira_vk_icd_list_t live;
    kira_vk_list_init(&live);
    assert(kira_vk_scan_dir(NULL, &live) == KIRA_VK_OK);

    bool saw_hw = false;
    bool saw_sw = false;
    int32_t max_sw_score = -1;
    int32_t min_hw_score = 0;

    for (size_t i = 0; i < live.count; i++) {
        const kira_vk_icd_t *e = &live.items[i];
        assert(e->library_path[0] != '\0');
        assert(e->api_version.packed > 0);
        assert(e->file_format_version.packed > 0);
        if (i > 0) {
            assert(live.items[i - 1].score >= e->score);
        }
        if (kira_vk_is_software_driver(e->vendor)) {
            saw_sw = true;
            if (e->score > max_sw_score) {
                max_sw_score = e->score;
            }
        } else {
            if (!saw_hw || e->score < min_hw_score) {
                min_hw_score = e->score;
            }
            saw_hw = true;
        }
    }

    if (saw_hw) {
        const kira_vk_icd_t *best = kira_vk_select_best(&live, false);
        assert(best != NULL);
        assert(!kira_vk_is_software_driver(best->vendor));
        if (saw_sw) {
            assert(min_hw_score > max_sw_score);
        }
    }

    size_t count = live.count;
    kira_vk_list_free(&live);
    return count;
}

/* ---------- Test 5: Adversarial hardening (control chars, symlinks, FIFOs) ---------- */

static void test_adversarial_hardening(void) {
    kira_vk_icd_t icd;

    /* Reject control characters in JSON library_path, library_arch, and embedded NUL */
    const char *ctrl_cases[] = {
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/lib\\nvk.so\",\"api_version\":\"1.3.0\"}}",
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/lib\\tvk.so\",\"api_version\":\"1.3.0\"}}",
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/lib\\u0000vk.so\",\"api_version\":\"1.3.0\"}}",
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/lib\\u001bvk.so\",\"api_version\":\"1.3.0\"}}",
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/lib\\u007fvk.so\",\"api_version\":\"1.3.0\"}}",
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/libvk.so\",\"api_version\":\"1.3.0\",\"library_arch\":\"64\\n\"}}"
    };
    for (size_t i = 0; i < sizeof(ctrl_cases) / sizeof(ctrl_cases[0]); i++) {
        assert(kira_vk_parse_manifest(ctrl_cases[i], strlen(ctrl_cases[i]),
                                      "ctrl.json", &icd) != KIRA_VK_OK);
    }

    /* Reject control chars in manifest_path, file_path, and dir_path */
    const char *good_json =
        "{\"file_format_version\":\"1.0.0\",\"ICD\":{\"library_path\":\"/usr/lib/libvk.so\",\"api_version\":\"1.3.0\"}}";
    assert(kira_vk_parse_manifest(good_json, strlen(good_json),
                                  "bad\npath.json", &icd) == KIRA_VK_ERR_INVALID_ARG);
    assert(kira_vk_parse_file("/tmp/bad\rpath.json", &icd) == KIRA_VK_ERR_INVALID_ARG);

    kira_vk_icd_list_t list;
    kira_vk_list_init(&list);
    assert(kira_vk_scan_dir("/tmp/bad\tdir", &list) == KIRA_VK_ERR_INVALID_ARG);

    /* Symlink and FIFO rejection via O_NOFOLLOW + fstat(S_ISREG) */
    char tmpl[] = "/tmp/kira_vk_adv_XXXXXX";
    char *tmpdir = mkdtemp(tmpl);
    assert(tmpdir != NULL);

    write_file_str(tmpdir, "real_icd.json", good_json);

    char real_path[KIRA_VK_PATH_MAX];
    char link_path[KIRA_VK_PATH_MAX];
    char fifo_path[KIRA_VK_PATH_MAX];
    assert(snprintf(real_path, sizeof(real_path), "%s/real_icd.json", tmpdir) > 0);
    assert(snprintf(link_path, sizeof(link_path), "%s/symlink_icd.json", tmpdir) > 0);
    assert(snprintf(fifo_path, sizeof(fifo_path), "%s/fifo_icd.json", tmpdir) > 0);

    assert(symlink(real_path, link_path) == 0);
    assert(mkfifo(fifo_path, 0600) == 0);

    assert(kira_vk_parse_file(real_path, &icd) == KIRA_VK_OK);
    assert(kira_vk_parse_file(link_path, &icd) == KIRA_VK_ERR_IO);
    assert(kira_vk_parse_file(fifo_path, &icd) == KIRA_VK_ERR_IO);

    assert(kira_vk_scan_dir(tmpdir, &list) == KIRA_VK_OK);
    assert(list.count == 1);
    assert(list.rejected_count == 2); /* symlink + FIFO rejected without blocking */
    kira_vk_list_free(&list);

    assert(unlink(link_path) == 0);
    assert(unlink(fifo_path) == 0);
    assert(unlink(real_path) == 0);
    assert(rmdir(tmpdir) == 0);
}

int main(void) {
    test_versions();
    test_malformed_json();
    test_synthetic_directory();
    size_t live_count = test_live_system_scan();
    test_adversarial_hardening();

    printf("PASS: test_vk (versions, malformed_json, synthetic_rank, adversarial, live_icd=%zu)\n",
           live_count);
    return 0;
}
