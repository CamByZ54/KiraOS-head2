#include "kira_darwin_abi.h"
#include "kira_metal_vk.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4U, (uint32_t)(v >> 32));
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void test_darwin_abi_positive(void) {
    int32_t linux_nr = -1;
    uint16_t flags = 0U;
    volatile uint8_t selector = 0U;
    kira_sud_region_t sud;
    uint8_t rpath_buf[40];
    kira_darwin_rpath_info_t rinfo;
    uint8_t fix_cmd[16];
    uint8_t fix_img[128];
    kira_darwin_fixups_info_t finfo;

    CHECK(kira_darwin_abi_selftest() == 0, "darwin_abi: selftest passes");
    CHECK(kira_darwin_syscall_lut_count() == 36U, "darwin_abi: LUT has exactly 36 entries");

    /* Verify every LUT entry round-trips via lookup */
    bool all_ok = true;
    for (size_t i = 0U; i < kira_darwin_syscall_lut_count(); i++) {
        const kira_darwin_syscall_map_t *e = kira_darwin_syscall_lut_at(i);
        const kira_darwin_syscall_map_t *found = (e != NULL) ? kira_darwin_syscall_lookup(e->darwin_nr) : NULL;
        if (e == NULL || found != e || e->name == NULL || e->arg_count > 6U) {
            all_ok = false;
            break;
        }
    }
    CHECK(all_ok, "darwin_abi: all 36 LUT entries round-trip and have valid metadata");
    CHECK(kira_darwin_syscall_lut_at(36U) == NULL, "darwin_abi: LUT index 36 returns NULL");

    /* Spot-check key BSD + Mach translations (both class-qualified and raw BSD) */
    CHECK(kira_darwin_syscall_translate(3U, &linux_nr, &flags) == 0 && linux_nr == 0,
          "darwin_abi: raw BSD read(3) -> Linux 0");
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 4U, &linux_nr, &flags) == 0 && linux_nr == 1,
          "darwin_abi: BSD write(4) -> Linux 1");
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 197U, &linux_nr, &flags) == 0 &&
          linux_nr == 9 && (flags & KIRA_DARWIN_SC_FLAGS_SHIM) != 0U,
          "darwin_abi: BSD mmap(197) -> Linux 9 with FLAGS_SHIM");
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 363U, &linux_nr, &flags) == 0 &&
          linux_nr == 232 && (flags & KIRA_DARWIN_SC_EMULATED) != 0U,
          "darwin_abi: BSD kevent(363) -> Linux 232 (epoll_wait) EMULATED");
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_BSD | 202U, &linux_nr, &flags) == 0 &&
          linux_nr == 156 && (flags & KIRA_DARWIN_SC_EMULATED) != 0U,
          "darwin_abi: BSD sysctl(202) -> Linux 156 EMULATED");
    CHECK(kira_darwin_syscall_translate(KIRA_DARWIN_CLASS_MACH | 27U, &linux_nr, &flags) == 0 &&
          linux_nr == 186 && (flags & KIRA_DARWIN_SC_MACH) != 0U,
          "darwin_abi: Mach mach_thread_self(27) -> Linux 186 (gettid)");

    /* SUD region lifecycle */
    CHECK(kira_sud_region_init(&sud, (uintptr_t)0x7F000000U, 0x4000U, &selector) == 0,
          "darwin_abi: SUD init valid");
    CHECK(kira_sud_region_validate(&sud) == 0, "darwin_abi: SUD validate valid");
    CHECK(!kira_sud_should_trap(&sud, (uintptr_t)0x400000U),
          "darwin_abi: SUD ALLOW does not trap external RIP");
    CHECK(kira_sud_set_selector(&sud, KIRA_SUD_FILTER_BLOCK) == 0, "darwin_abi: SUD set BLOCK");
    CHECK(!kira_sud_should_trap(&sud, (uintptr_t)0x7F000000U),
          "darwin_abi: SUD BLOCK skips exclusion start");
    CHECK(!kira_sud_should_trap(&sud, (uintptr_t)0x7F003FFFU),
          "darwin_abi: SUD BLOCK skips exclusion end-1");
    CHECK(kira_sud_should_trap(&sud, (uintptr_t)0x7F004000U),
          "darwin_abi: SUD BLOCK traps exact exclusion end");
    CHECK(kira_sud_should_trap(&sud, (uintptr_t)0x400000U),
          "darwin_abi: SUD BLOCK traps guest Mach-O RIP");

    /* Valid LC_RPATH (absolute & @executable_path) */
    memset(rpath_buf, 0, sizeof(rpath_buf));
    wr32(rpath_buf + 0U, KIRA_DARWIN_LC_RPATH);
    wr32(rpath_buf + 4U, 40U);
    wr32(rpath_buf + 8U, 12U);
    memcpy(rpath_buf + 12U, "@executable_path/Frameworks", 28U);
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == 0 &&
          rinfo.is_relative_token && strcmp(rinfo.path, "@executable_path/Frameworks") == 0,
          "darwin_abi: valid LC_RPATH @executable_path/Frameworks");

    /* Valid LC_DYLD_CHAINED_FIXUPS */
    memset(fix_cmd, 0, sizeof(fix_cmd));
    memset(fix_img, 0, sizeof(fix_img));
    wr32(fix_cmd + 0U, KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS);
    wr32(fix_cmd + 4U, 16U);
    wr32(fix_cmd + 8U, 32U);
    wr32(fix_cmd + 12U, 80U);
    wr32(fix_img + 32U + 0U, 0U);   /* version */
    wr32(fix_img + 32U + 4U, 28U);  /* starts_offset */
    wr32(fix_img + 32U + 8U, 48U);  /* imports_offset */
    wr32(fix_img + 32U + 12U, 72U); /* symbols_offset */
    wr32(fix_img + 32U + 16U, 3U);  /* imports_count */
    wr32(fix_img + 32U + 20U, 2U);  /* imports_format = 2 (8B each -> 24B) */
    wr32(fix_img + 32U + 24U, 0U);  /* symbols_format */
    wr32(fix_img + 32U + 28U, 4U);  /* seg_count = 4 (4 + 16 = 20B) */
    CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd),
                                              fix_img, sizeof(fix_img), &finfo) == 0 &&
          finfo.imports_count == 3U && finfo.seg_count == 4U,
          "darwin_abi: valid LC_DYLD_CHAINED_FIXUPS parsed");
}

static void test_darwin_abi_adversarial(void) {
    int32_t linux_nr = -1;
    volatile uint8_t selector = 0U;
    kira_sud_region_t sud;
    uint8_t rpath_buf[64];
    kira_darwin_rpath_info_t rinfo;
    uint8_t fix_cmd[16];
    uint8_t fix_img[96];
    kira_darwin_fixups_info_t finfo;

    /* Out-of-range syscall numbers */
    CHECK(kira_darwin_syscall_lookup(0U) == NULL, "adv: syscall 0 rejected");
    CHECK(kira_darwin_syscall_lookup(0xFFFFFFFFU) == NULL, "adv: syscall 0xFFFFFFFF rejected");
    CHECK(kira_darwin_syscall_lookup(0x200FFFFFU) == NULL, "adv: syscall 0x200FFFFF rejected");
    CHECK(kira_darwin_syscall_lookup(0x1000FFFFU) == NULL, "adv: Mach trap 0x1000FFFF rejected");
    CHECK(kira_darwin_syscall_lookup(0x99000003U) == NULL, "adv: invalid class 0x99 rejected");
    CHECK(kira_darwin_syscall_translate(9999U, &linux_nr, NULL) == KIRA_DARWIN_ERR_UNKNOWN_SYSCALL,
          "adv: unknown syscall 9999 returns ERR_UNKNOWN_SYSCALL");
    CHECK(kira_darwin_syscall_translate(3U, NULL, NULL) == KIRA_DARWIN_ERR_ARGS,
          "adv: NULL out_linux_nr rejected");

    /* SUD integer overflow & invalid states */
    CHECK(kira_sud_region_init(&sud, UINTPTR_MAX - 16U, 64U, &selector) == KIRA_DARWIN_ERR_OVERFLOW,
          "adv: SUD exclusion wraparound rejected");
    CHECK(kira_sud_region_init(&sud, 0U, 4096U, &selector) == KIRA_DARWIN_ERR_INVALID_SUD,
          "adv: SUD NULL excl_start rejected");
    CHECK(kira_sud_region_init(&sud, 0x1000U, 4096U, NULL) == KIRA_DARWIN_ERR_INVALID_SUD,
          "adv: SUD NULL selector rejected");
    CHECK(kira_sud_region_init(&sud, 0x1000U, 4096U, &selector) == 0, "adv: SUD re-init ok");
    CHECK(kira_sud_set_selector(&sud, 99U) == KIRA_DARWIN_ERR_INVALID_SUD,
          "adv: SUD invalid filter state 99 rejected");

    /* Bad LC_RPATH vectors */
    memset(rpath_buf, 0, sizeof(rpath_buf));
    wr32(rpath_buf + 0U, KIRA_DARWIN_LC_RPATH);
    wr32(rpath_buf + 4U, 8U); /* too small */
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BOUNDS,
          "adv: LC_RPATH cmdsize < 12 rejected");

    wr32(rpath_buf + 4U, 21U); /* unaligned */
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BOUNDS,
          "adv: LC_RPATH unaligned cmdsize rejected");

    wr32(rpath_buf + 4U, 32U);
    wr32(rpath_buf + 8U, 32U); /* path_offset == cmdsize */
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BAD_RPATH,
          "adv: LC_RPATH path_offset >= cmdsize rejected");

    memset(rpath_buf + 12U, 'A', 20U); /* no NUL terminator */
    wr32(rpath_buf + 8U, 12U);
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BAD_RPATH,
          "adv: LC_RPATH unterminated string rejected");

    memset(rpath_buf + 12U, 0, 20U);
    memcpy(rpath_buf + 12U, "/usr/../../etc", 15U); /* path traversal */
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BAD_RPATH,
          "adv: LC_RPATH '..' traversal rejected");

    memset(rpath_buf + 12U, 0, 20U);
    memcpy(rpath_buf + 12U, "relative/bad", 13U); /* neither '/' nor '@...' */
    CHECK(kira_darwin_validate_lc_rpath(rpath_buf, sizeof(rpath_buf), &rinfo) == KIRA_DARWIN_ERR_BAD_RPATH,
          "adv: LC_RPATH bare relative path rejected");

    /* Bad LC_DYLD_CHAINED_FIXUPS: integer overflow offsets & import table overflow */
    memset(fix_cmd, 0, sizeof(fix_cmd));
    memset(fix_img, 0, sizeof(fix_img));
    wr32(fix_cmd + 0U, KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS);
    wr32(fix_cmd + 4U, 16U);
    wr32(fix_cmd + 8U, 0xFFFFFFF0U);
    wr32(fix_cmd + 12U, 64U);
    CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd),
                                              fix_img, sizeof(fix_img), &finfo) == KIRA_DARWIN_ERR_OVERFLOW,
          "adv: LC_DYLD_CHAINED_FIXUPS dataoff+datasize overflow rejected");

    wr32(fix_cmd + 8U, 0U);
    wr32(fix_cmd + 12U, 64U);
    wr32(fix_img + 0U, 0U);
    wr32(fix_img + 4U, 28U);
    wr32(fix_img + 8U, 40U);
    wr32(fix_img + 12U, 48U);
    wr32(fix_img + 16U, 0x40000000U); /* huge imports_count overflow */
    wr32(fix_img + 20U, 3U);          /* 16B each */
    wr32(fix_img + 24U, 0U);
    CHECK(kira_darwin_validate_chained_fixups(fix_cmd, sizeof(fix_cmd),
                                              fix_img, sizeof(fix_img), &finfo) == KIRA_DARWIN_ERR_OVERFLOW,
          "adv: LC_DYLD_CHAINED_FIXUPS imports_count*entry_size overflow rejected");
}

static size_t build_valid_mtlb(uint8_t *buf, size_t cap) {
    size_t p;
    if (cap < 256U) {
        return 0U;
    }
    memset(buf, 0, 256U);
    wr32(buf + 0x00U, KIRA_METAL_MTLB_MAGIC);
    wr16(buf + 0x04U, 3U);
    wr16(buf + 0x06U, 0U);
    buf[0x0AU] = 0x81U; /* macOS */
    buf[0x0BU] = 14U;
    wr64(buf + 0x10U, 240U); /* file_size */
    wr64(buf + 0x18U, 88U);  /* fn_list_offset */
    wr64(buf + 0x20U, 104U); /* fn_list_size */
    wr64(buf + 0x48U, 192U); /* bitcode_offset */
    wr64(buf + 0x50U, 48U);  /* bitcode_size */

    p = 88U;
    wr32(buf + p, 2U); p += 4U; /* 2 functions */

    /* Record 0: vertex shader with HASH + MDSZ + OFFT */
    size_t r0 = p;
    p += 4U;
    wr32(buf + p, 0x454D414EU); p += 4U; wr16(buf + p, 9U); p += 2U; memcpy(buf + p, "vertMain", 9U); p += 9U;
    wr32(buf + p, 0x45505954U); p += 4U; wr16(buf + p, 1U); p += 2U; buf[p++] = (uint8_t)KIRA_METAL_FN_VERTEX;
    wr32(buf + p, 0x5A53444DU); p += 4U; wr16(buf + p, 8U); p += 2U; wr64(buf + p, 16U); p += 8U;
    wr32(buf + p, 0x54444E45U); p += 4U;
    wr32(buf + r0, (uint32_t)(p - r0));

    /* Record 1: compute kernel */
    size_t r1 = p;
    p += 4U;
    wr32(buf + p, 0x454D414EU); p += 4U; wr16(buf + p, 9U); p += 2U; memcpy(buf + p, "compMain", 9U); p += 9U;
    wr32(buf + p, 0x45505954U); p += 4U; wr16(buf + p, 1U); p += 2U; buf[p++] = (uint8_t)KIRA_METAL_FN_KERNEL;
    wr32(buf + p, 0x5A53444DU); p += 4U; wr16(buf + p, 8U); p += 2U; wr64(buf + p, 24U); p += 8U;
    wr32(buf + p, 0x54444E45U); p += 4U;
    wr32(buf + r1, (uint32_t)(p - r1));

    return 240U;
}

static void test_metal_vk_positive(void) {
    uint8_t mtlb[256] = {0};
    kira_metal_mtlb_t lib;
    kira_metal_binding_t in_b[5];
    kira_metal_vk_layout_t layout;
    kira_metal_vk_barrier_t bar;
    kira_metal_vk_cache_key_t k1, k2, k_sw;

    CHECK(kira_metal_vk_selftest() == 0, "metal_vk: selftest passes");

    size_t len = build_valid_mtlb(mtlb, sizeof(mtlb));
    CHECK(kira_metal_mtlb_parse(mtlb, len, &lib) == 0 && lib.fn_count == 2U,
          "metal_vk: MTLB 2-function demux passes");
    CHECK(strcmp(lib.functions[0].name, "vertMain") == 0 &&
          lib.functions[0].type == KIRA_METAL_FN_VERTEX,
          "metal_vk: MTLB fn[0] vertMain vertex");
    CHECK(strcmp(lib.functions[1].name, "compMain") == 0 &&
          lib.functions[1].type == KIRA_METAL_FN_KERNEL,
          "metal_vk: MTLB fn[1] compMain kernel");

    /* AIR-to-SPIR-V Sets 0, 1, 2, 3 */
    in_b[0] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 0U, KIRA_SHADER_STAGE_VERTEX, 1U, false };
    in_b[1] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 3U, KIRA_SHADER_STAGE_COMPUTE, 1U, true };
    in_b[2] = (kira_metal_binding_t){ KIRA_METAL_RES_TEXTURE, 5U, KIRA_SHADER_STAGE_FRAGMENT, 4U, false };
    in_b[3] = (kira_metal_binding_t){ KIRA_METAL_RES_SAMPLER, 2U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    in_b[4] = (kira_metal_binding_t){ KIRA_METAL_RES_ARG_BUFFER, 1U, KIRA_SHADER_STAGE_FRAGMENT, 1U, true };
    CHECK(kira_metal_vk_map_descriptors(in_b, 5U, &layout) == 0 &&
          layout.api == KIRA_SHADER_API_METAL_VK &&
          layout.set_counts[0] == 2U && layout.set_counts[1] == 1U &&
          layout.set_counts[2] == 1U && layout.set_counts[3] == 1U,
          "metal_vk: AIR-to-SPIR-V maps Sets 0/1/2/3 accurately");
    CHECK(layout.bindings[0].vk_desc_type == KIRA_METAL_VK_DESC_UNIFORM_BUFFER &&
          layout.bindings[1].vk_desc_type == KIRA_METAL_VK_DESC_STORAGE_BUFFER &&
          layout.bindings[2].vk_desc_type == KIRA_METAL_VK_DESC_SAMPLED_IMAGE &&
          layout.bindings[3].vk_desc_type == KIRA_METAL_VK_DESC_SAMPLER,
          "metal_vk: descriptor types match read-only vs read-write");

    /* Vulkan sync2 barrier translation */
    CHECK(kira_metal_vk_translate_barrier(KIRA_METAL_STAGE_BLIT, KIRA_METAL_ACCESS_TRANSFER_WR,
                                          KIRA_METAL_STAGE_VERTEX | KIRA_METAL_STAGE_COMPUTE,
                                          KIRA_METAL_ACCESS_READ, &bar) == 0 &&
          bar.src_stage_mask == KIRA_VK_STAGE2_COPY &&
          bar.src_access_mask == KIRA_VK_ACCESS2_TRANSFER_WRITE &&
          bar.dst_stage_mask == (KIRA_VK_STAGE2_VERTEX_SHADER | KIRA_VK_STAGE2_COMPUTE_SHADER) &&
          bar.dst_access_mask == KIRA_VK_ACCESS2_SHADER_READ,
          "metal_vk: sync2 blit->vertex+compute barrier matches");

    /* Deterministic L1/L2 cache key + llvmpipe fallback */
    CHECK(kira_metal_vk_derive_cache_key(&lib.functions[0], &layout, 0x8086U, 100U, "Intel ANV", &k1) == 0 &&
          kira_metal_vk_derive_cache_key(&lib.functions[0], &layout, 0x8086U, 100U, "Intel ANV", &k2) == 0 &&
          k1.l1_fnv1a == k2.l1_fnv1a &&
          memcmp(k1.l2_digest, k2.l2_digest, sizeof(k1.l2_digest)) == 0 &&
          !k1.llvmpipe_gl_fallback,
          "metal_vk: L1/L2 cache keys deterministic on hardware GPU");
    CHECK(kira_metal_vk_derive_cache_key(&lib.functions[0], &layout, 0x1002U, 100U, "Mesa llvmpipe", &k_sw) == 0 &&
          k_sw.llvmpipe_gl_fallback &&
          kira_metal_vk_is_software_renderer(KIRA_GPU_VENDOR_LLVMPIPE, NULL),
          "metal_vk: llvmpipe automatically sets OpenGL fallback flag");
}

static void test_metal_vk_adversarial(void) {
    uint8_t mtlb[256] = {0};
    kira_metal_mtlb_t lib;
    kira_metal_binding_t bad_b[2];
    kira_metal_vk_layout_t layout;
    kira_metal_vk_barrier_t bar;

    /* Truncated MTLB */
    CHECK(kira_metal_mtlb_parse(mtlb, 0U, &lib) == KIRA_METAL_ERR_TRUNCATED, "adv: 0B MTLB rejected");
    CHECK(kira_metal_mtlb_parse(mtlb, 4U, &lib) == KIRA_METAL_ERR_TRUNCATED, "adv: 4B MTLB rejected");
    CHECK(kira_metal_mtlb_parse(mtlb, 87U, &lib) == KIRA_METAL_ERR_TRUNCATED, "adv: 87B MTLB rejected");

    /* Bad magic */
    build_valid_mtlb(mtlb, sizeof(mtlb));
    mtlb[0] = 'X';
    CHECK(kira_metal_mtlb_parse(mtlb, 240U, &lib) == KIRA_METAL_ERR_MAGIC, "adv: bad MTLB magic rejected");

    /* Integer overflow in fn_list_offset + fn_list_size */
    build_valid_mtlb(mtlb, sizeof(mtlb));
    wr64(mtlb + 0x18U, UINT64_MAX - 16ULL);
    wr64(mtlb + 0x20U, 64ULL);
    CHECK(kira_metal_mtlb_parse(mtlb, 240U, &lib) == KIRA_METAL_ERR_OVERFLOW,
          "adv: MTLB fn_list offset+size overflow rejected");

    /* Integer overflow in bitcode_offset + bitcode_size */
    build_valid_mtlb(mtlb, sizeof(mtlb));
    wr64(mtlb + 0x48U, UINT64_MAX - 8ULL);
    wr64(mtlb + 0x50U, 32ULL);
    CHECK(kira_metal_mtlb_parse(mtlb, 240U, &lib) == KIRA_METAL_ERR_OVERFLOW,
          "adv: MTLB bitcode offset+size overflow rejected");

    /* Excessive fn_count */
    build_valid_mtlb(mtlb, sizeof(mtlb));
    wr32(mtlb + 88U, 0xFFFFFFFFU);
    CHECK(kira_metal_mtlb_parse(mtlb, 240U, &lib) == KIRA_METAL_ERR_TOO_MANY,
          "adv: MTLB fn_count=0xFFFFFFFF rejected");

    /* Bad descriptor bindings & duplicate collision */
    bad_b[0] = (kira_metal_binding_t){ KIRA_METAL_RES_BUFFER, 31U, KIRA_SHADER_STAGE_VERTEX, 1U, false };
    CHECK(kira_metal_vk_map_descriptors(bad_b, 1U, &layout) == KIRA_METAL_ERR_BAD_BINDING,
          "adv: buffer index 31 (out of range) rejected");

    bad_b[0] = (kira_metal_binding_t){ KIRA_METAL_RES_SAMPLER, 2U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    bad_b[1] = (kira_metal_binding_t){ KIRA_METAL_RES_SAMPLER, 2U, KIRA_SHADER_STAGE_FRAGMENT, 1U, false };
    CHECK(kira_metal_vk_map_descriptors(bad_b, 2U, &layout) == KIRA_METAL_ERR_DUP_BINDING,
          "adv: duplicate (set, binding) rejected");

    /* Invalid barrier bits */
    CHECK(kira_metal_vk_translate_barrier(0U, KIRA_METAL_ACCESS_READ,
                                          KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_WRITE,
                                          &bar) == KIRA_METAL_ERR_BAD_BARRIER,
          "adv: zero src stage barrier rejected");
    CHECK(kira_metal_vk_translate_barrier(0x8000U, KIRA_METAL_ACCESS_READ,
                                          KIRA_METAL_STAGE_COMPUTE, KIRA_METAL_ACCESS_WRITE,
                                          &bar) == KIRA_METAL_ERR_BAD_BARRIER,
          "adv: unknown stage bit barrier rejected");
}

static void test_deterministic_fuzz_loop(void) {
    uint64_t rng = 0xD3ADBEEF1337C0DEULL;
    uint8_t fuzz_buf[256];
    uint8_t cmd_buf[16];
    kira_darwin_rpath_info_t rinfo;
    kira_darwin_fixups_info_t finfo;
    kira_metal_mtlb_t lib;

    for (unsigned iter = 0U; iter < 1024U; iter++) {
        size_t len = (size_t)(xorshift64(&rng) % sizeof(fuzz_buf));
        for (size_t i = 0U; i < len; i++) {
            fuzz_buf[i] = (uint8_t)(xorshift64(&rng) & 0xFFU);
        }
        /* Occasionally stamp valid magics to exercise deeper parser branches */
        if ((iter & 3U) == 0U && len >= 4U) {
            wr32(fuzz_buf, KIRA_METAL_MTLB_MAGIC);
        } else if ((iter & 3U) == 1U && len >= 4U) {
            wr32(fuzz_buf, KIRA_DARWIN_LC_RPATH);
        }
        (void)kira_darwin_validate_lc_rpath(fuzz_buf, len, &rinfo);
        for (size_t i = 0U; i < sizeof(cmd_buf); i++) {
            cmd_buf[i] = (uint8_t)(xorshift64(&rng) & 0xFFU);
        }
        if ((iter & 3U) == 2U) {
            wr32(cmd_buf, KIRA_DARWIN_LC_DYLD_CHAINED_FIXUPS);
            wr32(cmd_buf + 4U, 16U);
        }
        (void)kira_darwin_validate_chained_fixups(cmd_buf, sizeof(cmd_buf), fuzz_buf, len, &finfo);
        (void)kira_metal_mtlb_parse(fuzz_buf, len, &lib);
    }
    CHECK(true, "fuzz: 1024 deterministic mutated vectors survived across all parsers");
}

static void test_metal_hardening_adversarial(void) {
    /* 1. Metal4 cache path traversal & control character rejection */
    uint32_t dummy_spv[5] = { KIRA_METAL4_SPIRV_MAGIC, 0x00010500U, 0U, 4U, 0U };
    uint32_t out_spv[8];
    size_t out_words = 0U;
    CHECK(kira_metal4_cache_store("/tmp/../etc", 1ULL, dummy_spv, 5U) != KIRA_METAL_OK,
          "adv: metal4 cache store rejects '..' path traversal");
    CHECK(kira_metal4_cache_load("/tmp/\x01" "bad", 1ULL, out_spv, 8U, &out_words) != KIRA_METAL_OK,
          "adv: metal4 cache load rejects control chars in cache_dir");

    /* 2. SPIR-V wc=0 rejection and report zeroing */
    uint32_t bad_spv[6] = { KIRA_METAL4_SPIRV_MAGIC, 0x00010500U, 0U, 10U, 0U, 0U };
    kira_metal_ir_validation_report_t ir_rep;
    memset(&ir_rep, 0x55, sizeof(ir_rep));
    CHECK(kira_metal_ir_validate_air_and_spirv(NULL, 0U, bad_spv, 6U, NULL, &ir_rep) == KIRA_METAL_ERR_BAD_IR &&
          !ir_rep.spirv_header_valid && !ir_rep.descriptors_valid && ir_rep.id_bound == 0U,
          "adv: SPIR-V wc=0 fails and zeroes *out_report");

    /* 3. MSL out-of-range binding & embedded NUL rejection + report zeroing */
    const char msl_bad_buf[] = "kernel void k(device int *p [[buffer(99)]]) {}";
    kira_metal_msl_report_t msl_rep;
    memset(&msl_rep, 0x55, sizeof(msl_rep));
    CHECK(kira_metal_msl_validate_and_score(msl_bad_buf, sizeof(msl_bad_buf) - 1U, &msl_rep) == KIRA_METAL_ERR_BAD_BINDING &&
          !msl_rep.valid && !msl_rep.has_kernel_entry && msl_rep.alu_cost_score == 0U,
          "adv: MSL [[buffer(99)]] fails and zeroes *out_report");

    const char msl_nul[24] = "kernel void\0k() {}";
    CHECK(kira_metal_msl_validate_and_score(msl_nul, 18U, &msl_rep) == KIRA_METAL_ERR_BAD_IR,
          "adv: MSL embedded NUL rejected");

    /* 4. Encoder end NULL checks */
    CHECK(kira_metal_render_encoder_end(NULL) == KIRA_METAL_ERR_ARGS &&
          kira_metal_compute_encoder_end(NULL) == KIRA_METAL_ERR_ARGS,
          "adv: render/compute encoder_end(NULL) return ERR_ARGS");
}

int main(void) {
    test_darwin_abi_positive();
    test_darwin_abi_adversarial();
    test_metal_vk_positive();
    test_metal_vk_adversarial();
    test_metal_hardening_adversarial();
    test_deterministic_fuzz_loop();

    printf("\n=== Wave 33 Team 3B Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
