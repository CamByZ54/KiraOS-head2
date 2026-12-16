#include "kira_dyld_cache.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL: %s\n", (msg)); g_fail++; } \
} while (0)

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFu));
    wr32(p + 4u, (uint32_t)(v >> 32));
}

int main(void) {
    CHECK(kira_dyld_cache_selftest() == 0, "built-in dyld_cache selftest");
    CHECK(strcmp(kira_dyld_arch_name(KIRA_DYLD_ARCH_ARM64E), "arm64e") == 0, "arch name arm64e");
    CHECK(strcmp(kira_dyld_arch_name(KIRA_DYLD_ARCH_X86_64H), "x86_64h") == 0, "arch name x86_64h");

    /* Overlapping mapping rejection + W^X detection */
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "dyld_v1  x86_64", 15u);
    wr32(buf + 16u, 64u);
    wr32(buf + 20u, 2u);
    wr32(buf + 24u, 128u);
    wr32(buf + 28u, 0u);
    wr64(buf + 32u, 0x7FFF00000000ULL);

    /* Mapping 0 */
    wr64(buf + 64u + 0u, 0x7FFF00000000ULL);
    wr64(buf + 64u + 8u, 0x20000ULL);
    wr32(buf + 64u + 28u, 7u); /* RWX */
    /* Mapping 1 overlapping Mapping 0 */
    wr64(buf + 96u + 0u, 0x7FFF00010000ULL);
    wr64(buf + 96u + 8u, 0x20000ULL);
    wr32(buf + 96u + 28u, 5u);

    kira_dyld_header_t hdr;
    kira_dyld_mapping_t maps[4];
    CHECK(kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 4u) == KIRA_DYLD_ERR_OVERLAP,
          "reject overlapping mappings");

    /* Fix overlap and verify W^X flag is detected */
    wr64(buf + 96u + 0u, 0x7FFF00040000ULL);
    CHECK(kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 4u) == KIRA_DYLD_OK,
          "accept non-overlapping x86_64 cache");
    CHECK(hdr.has_wx_violation == true, "detect RWX mapping violation");

    /* Truncated buffer fails closed */
    CHECK(kira_dyld_parse_header(buf, 32u, &hdr, maps, 4u) == KIRA_DYLD_ERR_TRUNCATED,
          "reject truncated dyld buffer");

    /* mappingCount integer overflow fails closed */
    wr32(buf + 20u, 0xFFFFFFFFu);
    CHECK(kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 4u) != KIRA_DYLD_OK,
          "reject mappingCount overflow");

    /* Restore valid mappings, then test overlapping images table */
    wr32(buf + 20u, 2u);
    wr32(buf + 24u, 96u); /* overlaps mapping 1 [96, 128) */
    wr32(buf + 28u, 1u);
    CHECK(kira_dyld_parse_header(buf, sizeof(buf), &hdr, maps, 4u) == KIRA_DYLD_ERR_OVERLAP,
          "reject images table overlapping mappings");

    /* Subcache suffix & path traversal rejection */
    CHECK(kira_dyld_validate_subcache_suffix("../evil", 8u) == KIRA_DYLD_ERR_SUFFIX,
          "reject '../evil' subcache suffix");
    CHECK(kira_dyld_validate_subcache_suffix("01", 3u) == KIRA_DYLD_ERR_SUFFIX,
          "reject subcache suffix without leading dot");
    CHECK(kira_dyld_validate_subcache_suffix("./01", 5u) == KIRA_DYLD_ERR_SUFFIX,
          "reject subcache suffix with slash");
    CHECK(kira_dyld_validate_subcache_suffix(".01", 4u) == KIRA_DYLD_OK,
          "accept valid '.01' subcache suffix");
    CHECK(kira_dyld_validate_subcache_suffix("..01", 5u) == KIRA_DYLD_ERR_SUFFIX,
          "reject '..01' subcache suffix");
    CHECK(kira_dyld_validate_subcache_suffix(".01\\evil", 9u) == KIRA_DYLD_ERR_SUFFIX,
          "reject backslash in subcache suffix");
    CHECK(kira_dyld_validate_subcache_suffix("", 1u) == KIRA_DYLD_ERR_SUFFIX,
          "reject empty subcache suffix");

    printf("test_dyld_cache: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
