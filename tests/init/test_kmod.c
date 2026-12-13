#include "kira_kmod.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

#define ASSERT_EQ_U64(a, b) do { \
    unsigned long long _va = (unsigned long long)(a); \
    unsigned long long _vb = (unsigned long long)(b); \
    if (_va != _vb) { \
        fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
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

static const char *const k_sample_proc_modules =
    "nvidia 56623104 42 nvidia_modeset,nvidia_uvm, Live 0xffffffffc0200000 (POE)\n"
    "amdgpu 11845632 12 - Live 0x0000000000000000\n"
    "i915 3428352 4 - Live 0xffffffffc0a10000\n"
    "virtio_gpu 98304 1 - Live 0xffffffffc0b20000\n"
    "nvme 57344 3 - Live 0xffffffffc0c30000\n"
    "ahci 49152 0 - Loading 0xffffffffc0d40000\n"
    "iwlwifi 495616 1 iwlmvm, Live 0xffffffffc0e50000\n"
    "ath11k 548864 1 ath11k_pci, Unloading 0xffffffffc0f60000 (O)\n"
    "ext4 995328 2 - Live 0xffffffffc1070000\n"
    "virtio_balloon 24576 - - [permanent] Live 0x0000000000000000\n";

static void test_classify_drivers(void) {
    /* Required GPU drivers */
    ASSERT_EQ_INT(kira_kmod_classify("nvidia"), KIRA_KMOD_CLASS_GPU);
    ASSERT_EQ_INT(kira_kmod_classify("amdgpu"), KIRA_KMOD_CLASS_GPU);
    ASSERT_EQ_INT(kira_kmod_classify("i915"), KIRA_KMOD_CLASS_GPU);
    ASSERT_EQ_INT(kira_kmod_classify("virtio_gpu"), KIRA_KMOD_CLASS_GPU);
    ASSERT_EQ_INT(kira_kmod_classify("virtio-gpu"), KIRA_KMOD_CLASS_GPU);

    /* Required Storage drivers */
    ASSERT_EQ_INT(kira_kmod_classify("nvme"), KIRA_KMOD_CLASS_STORAGE);
    ASSERT_EQ_INT(kira_kmod_classify("ahci"), KIRA_KMOD_CLASS_STORAGE);

    /* Required Wi-Fi drivers */
    ASSERT_EQ_INT(kira_kmod_classify("iwlwifi"), KIRA_KMOD_CLASS_WIFI);
    ASSERT_EQ_INT(kira_kmod_classify("ath11k"), KIRA_KMOD_CLASS_WIFI);

    /* Other / edge cases */
    ASSERT_EQ_INT(kira_kmod_classify("ext4"), KIRA_KMOD_CLASS_OTHER);
    ASSERT_EQ_INT(kira_kmod_classify("loop"), KIRA_KMOD_CLASS_OTHER);
    ASSERT_EQ_INT(kira_kmod_classify(""), KIRA_KMOD_CLASS_OTHER);
    ASSERT_EQ_INT(kira_kmod_classify(NULL), KIRA_KMOD_CLASS_OTHER);

    /* String helpers */
    ASSERT_STR_EQ(kira_kmod_class_str(KIRA_KMOD_CLASS_GPU), "gpu");
    ASSERT_STR_EQ(kira_kmod_class_str(KIRA_KMOD_CLASS_STORAGE), "storage");
    ASSERT_STR_EQ(kira_kmod_class_str(KIRA_KMOD_CLASS_WIFI), "wifi");
    ASSERT_STR_EQ(kira_kmod_class_str(KIRA_KMOD_CLASS_OTHER), "other");
    ASSERT_STR_EQ(kira_kmod_state_str(KIRA_KMOD_STATE_LIVE), "Live");
    ASSERT_STR_EQ(kira_kmod_state_str(KIRA_KMOD_STATE_LOADING), "Loading");
    ASSERT_STR_EQ(kira_kmod_state_str(KIRA_KMOD_STATE_UNLOADING), "Unloading");
    ASSERT_STR_EQ(kira_kmod_state_str(KIRA_KMOD_STATE_UNKNOWN), "Unknown");
}

static void test_parse_single_lines(void) {
    kira_kmod_entry_t e;

    /* Live tainted GPU module with multiple holders */
    ASSERT_EQ_INT(kira_kmod_parse_line(
        "nvidia 56623104 42 nvidia_modeset,nvidia_uvm, Live 0xffffffffc0200000 (POE)",
        1, &e), KIRA_KMOD_OK);
    ASSERT_STR_EQ(e.name, "nvidia");
    ASSERT_EQ_U64(e.size_bytes, 56623104ULL);
    ASSERT_EQ_INT(e.refcount, 42);
    ASSERT_EQ_INT(e.holder_count, 2);
    ASSERT_STR_EQ(e.holders, "nvidia_modeset,nvidia_uvm");
    ASSERT_EQ_INT(e.state, KIRA_KMOD_STATE_LIVE);
    ASSERT_EQ_U64(e.load_addr, 0xffffffffc0200000ULL);
    ASSERT_STR_EQ(e.taint, "POE");
    ASSERT_EQ_INT(e.taint_flags,
                  KIRA_KMOD_TAINT_PROPRIETARY |
                  KIRA_KMOD_TAINT_OUT_OF_TREE |
                  KIRA_KMOD_TAINT_UNSIGNED);
    ASSERT_EQ_INT(e.driver_class, KIRA_KMOD_CLASS_GPU);
    ASSERT_EQ_INT(e.line_number, 1);

    /* Loading state */
    ASSERT_EQ_INT(kira_kmod_parse_line(
        "ahci 49152 0 - Loading 0x0000000000000000", 2, &e), KIRA_KMOD_OK);
    ASSERT_STR_EQ(e.name, "ahci");
    ASSERT_EQ_U64(e.size_bytes, 49152ULL);
    ASSERT_EQ_INT(e.refcount, 0);
    ASSERT_EQ_INT(e.holder_count, 0);
    ASSERT_STR_EQ(e.holders, "");
    ASSERT_EQ_INT(e.state, KIRA_KMOD_STATE_LOADING);
    ASSERT_EQ_INT(e.driver_class, KIRA_KMOD_CLASS_STORAGE);

    /* Unloading state with taint */
    ASSERT_EQ_INT(kira_kmod_parse_line(
        "ath11k 548864 1 ath11k_pci, Unloading 0xffffffffc0f60000 (O)", 3, &e),
        KIRA_KMOD_OK);
    ASSERT_EQ_INT(e.state, KIRA_KMOD_STATE_UNLOADING);
    ASSERT_EQ_INT(e.driver_class, KIRA_KMOD_CLASS_WIFI);
    ASSERT_EQ_INT(e.taint_flags, KIRA_KMOD_TAINT_OUT_OF_TREE);

    /* Permanent module with '-' refcount */
    ASSERT_EQ_INT(kira_kmod_parse_line(
        "virtio_balloon 24576 - - [permanent] Live 0x0000000000000000", 4, &e),
        KIRA_KMOD_OK);
    ASSERT_EQ_INT(e.refcount, -1);
    ASSERT_EQ_INT(e.state, KIRA_KMOD_STATE_LIVE);
}

static void test_parse_malformed_lines(void) {
    kira_kmod_entry_t e;

    ASSERT_EQ_INT(kira_kmod_parse_line(NULL, 1, &e), KIRA_KMOD_ERR_INVALID);
    ASSERT_EQ_INT(kira_kmod_parse_line("nvidia 1 0 - Live 0x0", 1, NULL),
                  KIRA_KMOD_ERR_INVALID);
    ASSERT_EQ_INT(kira_kmod_parse_line("too_few 1234", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_kmod_parse_line("bad_size -10 0 - Live 0x0", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_kmod_parse_line("bad_ref 1024 abc - Live 0x0", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_kmod_parse_line("bad_state 1024 0 - Crashed 0x0", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_kmod_parse_line("bad_addr 1024 0 - Live nothex", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
    ASSERT_EQ_INT(kira_kmod_parse_line("bad/name 1024 0 - Live 0x0", 1, &e),
                  KIRA_KMOD_ERR_SYNTAX);
}

static void test_parse_buffer_and_stats(void) {
    kira_kmod_inventory_t inv;
    ASSERT_EQ_INT(kira_kmod_parse_buffer(k_sample_proc_modules,
                                         strlen(k_sample_proc_modules), &inv),
                  KIRA_KMOD_OK);

    ASSERT_EQ_INT(inv.count, 10);
    ASSERT_EQ_INT(inv.skipped_malformed, 0);
    ASSERT_TRUE(!inv.truncated);

    ASSERT_EQ_INT(inv.stats.total_modules, 10);
    ASSERT_EQ_INT(inv.stats.live_count, 8);
    ASSERT_EQ_INT(inv.stats.loading_count, 1);
    ASSERT_EQ_INT(inv.stats.unloading_count, 1);
    ASSERT_EQ_INT(inv.stats.gpu_count, 4);
    ASSERT_EQ_INT(inv.stats.storage_count, 2);
    ASSERT_EQ_INT(inv.stats.wifi_count, 2);
    ASSERT_EQ_INT(inv.stats.other_count, 2);
    ASSERT_EQ_INT(inv.stats.tainted_count, 2);

    uint64_t expected_gpu = 56623104ULL + 11845632ULL + 3428352ULL + 98304ULL;
    uint64_t expected_storage = 57344ULL + 49152ULL;
    uint64_t expected_wifi = 495616ULL + 548864ULL;
    uint64_t expected_total = expected_gpu + expected_storage + expected_wifi +
                              995328ULL + 24576ULL;
    ASSERT_EQ_U64(inv.stats.gpu_memory_bytes, expected_gpu);
    ASSERT_EQ_U64(inv.stats.storage_memory_bytes, expected_storage);
    ASSERT_EQ_U64(inv.stats.wifi_memory_bytes, expected_wifi);
    ASSERT_EQ_U64(inv.stats.total_memory_bytes, expected_total);

    /* Lookup with dash/underscore equivalence */
    const kira_kmod_entry_t *vg = kira_kmod_find(&inv, "virtio-gpu");
    ASSERT_TRUE(vg != NULL);
    ASSERT_STR_EQ(vg->name, "virtio_gpu");
    ASSERT_EQ_INT(vg->driver_class, KIRA_KMOD_CLASS_GPU);
    ASSERT_TRUE(kira_kmod_find(&inv, "nonexistent_mod") == NULL);

    /* Filter by class */
    const kira_kmod_entry_t *gpu_list[8];
    size_t n_gpu = kira_kmod_filter_by_class(&inv, KIRA_KMOD_CLASS_GPU,
                                             gpu_list, 8);
    ASSERT_EQ_INT(n_gpu, 4);
    ASSERT_STR_EQ(gpu_list[0]->name, "nvidia");
    ASSERT_STR_EQ(gpu_list[1]->name, "amdgpu");
    ASSERT_STR_EQ(gpu_list[2]->name, "i915");
    ASSERT_STR_EQ(gpu_list[3]->name, "virtio_gpu");

    /* Filter by state */
    const kira_kmod_entry_t *unloading[4];
    size_t n_unloading = kira_kmod_filter_by_state(
        &inv, KIRA_KMOD_STATE_UNLOADING, unloading, 4);
    ASSERT_EQ_INT(n_unloading, 1);
    ASSERT_STR_EQ(unloading[0]->name, "ath11k");

    /* Sort by memory descending */
    ASSERT_EQ_INT(kira_kmod_sort_by_memory_desc(&inv), KIRA_KMOD_OK);
    ASSERT_STR_EQ(inv.entries[0].name, "nvidia");
    ASSERT_STR_EQ(inv.entries[1].name, "amdgpu");
    ASSERT_STR_EQ(inv.entries[2].name, "i915");
    ASSERT_STR_EQ(inv.entries[inv.count - 1].name, "virtio_balloon");

    /* Summary formatting */
    char summary[256];
    int slen = kira_kmod_format_summary(&inv, summary, sizeof(summary));
    ASSERT_TRUE(slen > 0);
    ASSERT_TRUE(strstr(summary, "modules=10") != NULL);
    ASSERT_TRUE(strstr(summary, "gpu=4") != NULL);
    ASSERT_TRUE(strstr(summary, "storage=2") != NULL);
    ASSERT_TRUE(strstr(summary, "wifi=2") != NULL);
}

static void test_configurable_file_path_and_skips(void) {
    const char *tmp_path = "/tmp/kira_test_proc_modules.txt";
    FILE *fp = fopen(tmp_path, "w");
    ASSERT_TRUE(fp != NULL);
    fprintf(fp, "\n%s\nmalformed_garbage_line\n", k_sample_proc_modules);
    fclose(fp);

    kira_kmod_inventory_t inv;
    ASSERT_EQ_INT(kira_kmod_load_file(tmp_path, &inv), KIRA_KMOD_OK);
    ASSERT_EQ_INT(inv.count, 10);
    ASSERT_EQ_INT(inv.skipped_malformed, 1);

    remove(tmp_path);

    /* Non-existent file returns IO error */
    ASSERT_EQ_INT(kira_kmod_load_file("/tmp/kira_kmod_does_not_exist_12345", &inv),
                  KIRA_KMOD_ERR_IO);
}

static void test_live_proc_modules(void) {
    kira_kmod_inventory_t inv;
    int rc = kira_kmod_load_file(NULL, &inv);
    if (rc == KIRA_KMOD_ERR_IO) {
        /* Some minimal containers do not expose /proc/modules */
        printf("  (note: /proc/modules unavailable in environment, skipping live check)\n");
        return;
    }
    ASSERT_EQ_INT(rc, KIRA_KMOD_OK);
    ASSERT_EQ_INT(inv.skipped_malformed, 0);
    ASSERT_EQ_INT(inv.count, inv.stats.total_modules);
    for (size_t i = 0; i < inv.count; i++) {
        ASSERT_TRUE(inv.entries[i].name[0] != '\0');
        ASSERT_TRUE(inv.entries[i].state != KIRA_KMOD_STATE_UNKNOWN);
    }
    char summary[256];
    ASSERT_TRUE(kira_kmod_format_summary(&inv, summary, sizeof(summary)) > 0);
    printf("  [live /proc/modules] %s\n", summary);
}

int main(void) {
    RUN_TEST(test_classify_drivers);
    RUN_TEST(test_parse_single_lines);
    RUN_TEST(test_parse_malformed_lines);
    RUN_TEST(test_parse_buffer_and_stats);
    RUN_TEST(test_configurable_file_path_and_skips);
    RUN_TEST(test_live_proc_modules);

    printf("\nkira_kmod tests: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
