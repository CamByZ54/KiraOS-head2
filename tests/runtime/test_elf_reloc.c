#include "kira_elf_reloc.h"

#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Little-endian readers for test verification */
static uint32_t rd32_le(const uint8_t *p) {
    return ((uint32_t)p[0])       |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t rd64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       |
           ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

typedef struct {
    uint64_t syms[16];
    size_t   count;
    size_t   calls;
} mock_symtab_t;

static int mock_resolve(uint32_t sym_idx, uint64_t *out_addr, void *user) {
    mock_symtab_t *tab = (mock_symtab_t *)user;
    if (tab == NULL || out_addr == NULL || sym_idx >= tab->count) {
        return -1;
    }
    tab->calls++;
    *out_addr = tab->syms[sym_idx];
    return 0;
}

static void test_all_reloc_types(void) {
    uint8_t image[256];
    memset(image, 0xCC, sizeof(image));

    const uint64_t base = 0x0000555500000000ULL;

    mock_symtab_t tab;
    memset(&tab, 0, sizeof(tab));
    tab.count = 8;
    tab.syms[0] = 0u;
    tab.syms[1] = 0x00007FFF12345000ULL;     /* 64-bit external symbol */
    tab.syms[2] = base + 0x0000000000001050ULL; /* PC32 forward target */
    tab.syms[3] = base + 0x0000000000000008ULL; /* PC32 backward target */
    tab.syms[4] = 0x00007FFFABCD0123ULL;     /* GLOB_DAT target */
    tab.syms[5] = 0x00007FFFDEDE5678ULL;     /* JUMP_SLOT target */
    tab.syms[6] = 0x00000000F0000000ULL;     /* R_X86_64_32 unsigned target */
    tab.syms[7] = 0x0000000010000000ULL;     /* R_X86_64_32S signed target */

    kira_reloc_rela_t relas[] = {
        /* 0: NONE - must be a no-op */
        { 0x00u, kira_reloc_make_info(999u, KIRA_RELOC_X86_64_NONE), 12345 },
        /* 1: R_X86_64_64: S + A */
        { 0x10u, kira_reloc_make_info(1u, KIRA_RELOC_X86_64_64), -0x100 },
        /* 2: R_X86_64_PC32 forward: (base + 0x1050) + (-4) - (base + 0x20) = 0x102C */
        { 0x20u, kira_reloc_make_info(2u, KIRA_RELOC_X86_64_PC32), -4 },
        /* 3: R_X86_64_PC32 backward: (base + 0x08) + (-4) - (base + 0x28) = -0x24 */
        { 0x28u, kira_reloc_make_info(3u, KIRA_RELOC_X86_64_PC32), -4 },
        /* 4: R_X86_64_GLOB_DAT: S (ignores addend) */
        { 0x30u, kira_reloc_make_info(4u, KIRA_RELOC_X86_64_GLOB_DAT), 0x999 },
        /* 5: R_X86_64_JUMP_SLOT: S (ignores addend) */
        { 0x38u, kira_reloc_make_info(5u, KIRA_RELOC_X86_64_JUMP_SLOT), -0x55 },
        /* 6: R_X86_64_RELATIVE: B + A */
        { 0x40u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0x4200 },
        /* 7: R_X86_64_32: S + A = 0xF0000000 + 0x0FFFFFFF = 0xFFFFFFFF */
        { 0x50u, kira_reloc_make_info(6u, KIRA_RELOC_X86_64_32), 0x0FFFFFFF },
        /* 8: R_X86_64_32S positive: 0x10000000 + 0x00000042 = 0x10000042 */
        { 0x54u, kira_reloc_make_info(7u, KIRA_RELOC_X86_64_32S), 0x42 },
        /* 9: R_X86_64_32S negative: 0x10000000 + (-0x20000000) = -0x10000000 */
        { 0x58u, kira_reloc_make_info(7u, KIRA_RELOC_X86_64_32S), -0x20000000 }
    };

    /* Dry-run validation first: must not touch image */
    kira_reloc_stats_t val_stats;
    int rc = kira_reloc_validate_table(sizeof(image), base, relas,
                                       sizeof(relas) / sizeof(relas[0]),
                                       mock_resolve, &tab, &val_stats);
    assert(rc == KIRA_RELOC_OK);
    assert(val_stats.total_entries == 10u);
    assert(val_stats.applied_count == 9u);
    assert(val_stats.none_count == 1u);
    for (size_t i = 0; i < sizeof(image); ++i) {
        assert(image[i] == 0xCCu);
    }

    /* Apply table */
    kira_reloc_stats_t stats;
    rc = kira_reloc_apply_table(image, sizeof(image), base, relas,
                                sizeof(relas) / sizeof(relas[0]),
                                mock_resolve, &tab, &stats);
    assert(rc == KIRA_RELOC_OK);
    assert(stats.total_entries == 10u);
    assert(stats.applied_count == 9u);
    assert(stats.none_count == 1u);
    assert(stats.error_code == KIRA_RELOC_OK);

    /* Verify outputs */
    assert(image[0] == 0xCCu);
    assert(rd64_le(image + 0x10u) == 0x00007FFF12344F00ULL);
    assert((int32_t)rd32_le(image + 0x20u) == 0x102C);
    assert((int32_t)rd32_le(image + 0x28u) == -0x24);
    assert(rd64_le(image + 0x30u) == 0x00007FFFABCD0123ULL);
    assert(rd64_le(image + 0x38u) == 0x00007FFFDEDE5678ULL);
    assert(rd64_le(image + 0x40u) == base + 0x4200ULL);
    assert(rd32_le(image + 0x50u) == 0xFFFFFFFFu);
    assert((int32_t)rd32_le(image + 0x54u) == 0x10000042);
    assert((int32_t)rd32_le(image + 0x58u) == -0x10000000);
}

static void test_overflow_detection(void) {
    uint8_t image[64];
    memset(image, 0, sizeof(image));
    const uint64_t base = 0x0000000100000000ULL;

    mock_symtab_t tab;
    memset(&tab, 0, sizeof(tab));
    tab.count = 6;
    /* PC32 exact boundaries at r_offset=0 (P = 0x100000000):
     *   max valid S = P + 0x7FFFFFFF = 0x17FFFFFFF
     *   min valid S = P - 0x80000000 = 0x080000000 */
    tab.syms[0] = base + 0x7FFFFFFFULL;      /* exact INT32_MAX */
    tab.syms[1] = base + 0x80000000ULL;      /* INT32_MAX + 1 -> overflow */
    tab.syms[2] = base - 0x80000000ULL;      /* exact INT32_MIN */
    tab.syms[3] = base - 0x80000001ULL;      /* INT32_MIN - 1 -> overflow */
    tab.syms[4] = 0x0000000100000000ULL;     /* > UINT32_MAX */
    tab.syms[5] = 0xFFFFFFFFFFFFFFFFULL;     /* wraps 64-bit when +1 */

    /* PC32 exact max & min succeed */
    kira_reloc_rela_t ok_max = { 0u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_PC32), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &ok_max, mock_resolve, &tab) == KIRA_RELOC_OK);
    assert((int32_t)rd32_le(image) == INT32_MAX);

    kira_reloc_rela_t ok_min = { 4u, kira_reloc_make_info(2u, KIRA_RELOC_X86_64_PC32), 4 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &ok_min, mock_resolve, &tab) == KIRA_RELOC_OK);
    assert((int32_t)rd32_le(image + 4u) == INT32_MIN);

    /* PC32 positive & negative overflow fail without mutating image */
    memset(image + 8u, 0xAA, 8u);
    kira_reloc_rela_t ov_pos = { 8u, kira_reloc_make_info(1u, KIRA_RELOC_X86_64_PC32), 8 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &ov_pos, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);
    assert(image[8] == 0xAAu);

    kira_reloc_rela_t ov_neg = { 8u, kira_reloc_make_info(3u, KIRA_RELOC_X86_64_PC32), 8 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &ov_neg, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);
    assert(image[8] == 0xAAu);

    /* 64-bit wraparound trap: S=UINT64_MAX, A=+1, P=0 => true value is 2^64 (must overflow, not 0!) */
    kira_reloc_rela_t wrap_pc32 = { 0u, kira_reloc_make_info(5u, KIRA_RELOC_X86_64_PC32), 1 };
    assert(kira_reloc_apply_one(image, sizeof(image), 0u, &wrap_pc32, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);

    /* R_X86_64_32 overflow: 0x100000000 and negative result */
    kira_reloc_rela_t u32_hi = { 16u, kira_reloc_make_info(4u, KIRA_RELOC_X86_64_32), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &u32_hi, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);

    kira_reloc_rela_t u32_neg = { 16u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_32), -0x7FFFFFFFFFFFFFFFLL };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &u32_neg, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);

    /* R_X86_64_32S overflow: 0x80000000 (positive out of int32) and -0x80000001 */
    tab.syms[0] = 0x80000000ULL;
    kira_reloc_rela_t s32_hi = { 20u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_32S), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &s32_hi, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);

    tab.syms[0] = 0u;
    kira_reloc_rela_t s32_lo = { 20u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_32S), -0x80000001LL };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &s32_lo, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);

    /* R_X86_64_32S exact INT32_MIN succeeds */
    kira_reloc_rela_t s32_min = { 20u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_32S), -0x80000000LL };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &s32_min, mock_resolve, &tab) == KIRA_RELOC_OK);
    assert((int32_t)rd32_le(image + 20u) == INT32_MIN);
}

static void test_bounds_and_errors(void) {
    uint8_t image[32];
    memset(image, 0x55, sizeof(image));
    const uint64_t base = 0x400000ULL;

    mock_symtab_t tab;
    memset(&tab, 0, sizeof(tab));
    tab.count = 1;
    tab.syms[0] = 0x401000ULL;

    /* 8-byte write at offset 25 in 32-byte image -> 25+8=33 > 32 -> BOUNDS */
    kira_reloc_rela_t oob8 = { 25u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0x10 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &oob8, NULL, NULL) == KIRA_RELOC_ERR_BOUNDS);

    /* 4-byte write at offset 29 in 32-byte image -> 29+4=33 > 32 -> BOUNDS */
    kira_reloc_rela_t oob4 = { 29u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_PC32), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &oob4, mock_resolve, &tab) == KIRA_RELOC_ERR_BOUNDS);

    /* r_offset near UINT64_MAX (wraparound attack) -> BOUNDS */
    kira_reloc_rela_t oob_wrap = { UINT64_MAX - 2u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &oob_wrap, NULL, NULL) == KIRA_RELOC_ERR_BOUNDS);

    /* Exact end-of-buffer writes succeed (offset 24 for 8B, offset 28 for 4B) */
    kira_reloc_rela_t ok_end8 = { 24u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0x1234 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &ok_end8, NULL, NULL) == KIRA_RELOC_OK);
    assert(rd64_le(image + 24u) == base + 0x1234ULL);

    /* Missing resolver for symbol-dependent relocation */
    kira_reloc_rela_t need_sym = { 0u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_64), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &need_sym, NULL, NULL) == KIRA_RELOC_ERR_NO_RESOLVER);

    /* Unresolved symbol index */
    kira_reloc_rela_t bad_sym = { 0u, kira_reloc_make_info(99u, KIRA_RELOC_X86_64_64), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &bad_sym, mock_resolve, &tab) == KIRA_RELOC_ERR_SYM_RESOLVE);

    /* Unsupported relocation type */
    kira_reloc_rela_t bad_type = { 0u, kira_reloc_make_info(0u, 37u), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), base, &bad_type, mock_resolve, &tab) == KIRA_RELOC_ERR_UNSUPPORTED);
}

static void test_raw_table_codec(void) {
    uint8_t image[64];
    memset(image, 0, sizeof(image));
    const uint64_t base = 0x100000ULL;

    mock_symtab_t tab;
    memset(&tab, 0, sizeof(tab));
    tab.count = 2;
    tab.syms[0] = 0u;
    tab.syms[1] = 0x200000ULL;

    kira_reloc_rela_t src[2] = {
        { 0x00u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0x888 },
        { 0x08u, kira_reloc_make_info(1u, KIRA_RELOC_X86_64_JUMP_SLOT), 0 }
    };

    uint8_t raw[2 * KIRA_RELOC_ENTRY_SIZE];
    assert(kira_reloc_encode_entry(&src[0], raw, KIRA_RELOC_ENTRY_SIZE) == KIRA_RELOC_OK);
    assert(kira_reloc_encode_entry(&src[1], raw + KIRA_RELOC_ENTRY_SIZE, KIRA_RELOC_ENTRY_SIZE) == KIRA_RELOC_OK);

    /* Misaligned raw table size rejected */
    assert(kira_reloc_apply_raw_table(image, sizeof(image), base, raw, sizeof(raw) - 1u,
                                      mock_resolve, &tab, NULL) == KIRA_RELOC_ERR_ALIGN);

    kira_reloc_stats_t st;
    assert(kira_reloc_apply_raw_table(image, sizeof(image), base, raw, sizeof(raw),
                                      mock_resolve, &tab, &st) == KIRA_RELOC_OK);
    assert(st.applied_count == 2u);
    assert(rd64_le(image + 0x00u) == base + 0x888ULL);
    assert(rd64_le(image + 0x08u) == 0x200000ULL);

    /* Diagnostics sanity */
    assert(strcmp(kira_reloc_type_name(KIRA_RELOC_X86_64_PC32), "R_X86_64_PC32") == 0);
    assert(strcmp(kira_reloc_strerror(KIRA_RELOC_OK), "ok") == 0);
}

static void test_adversarial_hardening(void) {
    uint8_t image[32];
    memset(image, 0x77, sizeof(image));

    mock_symtab_t tab;
    memset(&tab, 0, sizeof(tab));
    tab.count = 2;
    tab.syms[0] = UINT64_MAX;
    tab.syms[1] = 0x10ULL;

    /* R_X86_64_64 64-bit wraparound & underflow rejected without mutating image */
    kira_reloc_rela_t r64_ovf = { 0u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_64), 1 };
    assert(kira_reloc_apply_one(image, sizeof(image), 0x400000ULL, &r64_ovf, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);
    assert(image[0] == 0x77u);

    kira_reloc_rela_t r64_udf = { 0u, kira_reloc_make_info(1u, KIRA_RELOC_X86_64_64), -0x20 };
    assert(kira_reloc_apply_one(image, sizeof(image), 0x400000ULL, &r64_udf, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);
    assert(image[0] == 0x77u);

    /* R_X86_64_RELATIVE 64-bit wraparound & underflow rejected */
    kira_reloc_rela_t rel_ovf = { 0u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), 0x200 };
    assert(kira_reloc_apply_one(image, sizeof(image), UINT64_MAX - 0xFFULL, &rel_ovf, NULL, NULL) == KIRA_RELOC_ERR_OVERFLOW);

    kira_reloc_rela_t rel_udf = { 0u, kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE), -0x200 };
    assert(kira_reloc_apply_one(image, sizeof(image), 0x100ULL, &rel_udf, NULL, NULL) == KIRA_RELOC_ERR_OVERFLOW);

    /* Target virtual address [base_addr + r_offset, +width) wraparound rejected */
    kira_reloc_rela_t va_wrap = { 0u, kira_reloc_make_info(1u, KIRA_RELOC_X86_64_GLOB_DAT), 0 };
    assert(kira_reloc_apply_one(image, sizeof(image), UINT64_MAX - 4ULL, &va_wrap, mock_resolve, &tab) == KIRA_RELOC_ERR_OVERFLOW);
    assert(image[0] == 0x77u);

    /* Early-error stats initialization */
    kira_reloc_stats_t st;
    memset(&st, 0xFF, sizeof(st));
    assert(kira_reloc_apply_table(NULL, sizeof(image), 0x400000ULL, &r64_ovf, 1u, mock_resolve, &tab, &st) == KIRA_RELOC_ERR_ARGS);
    assert(st.error_code == KIRA_RELOC_ERR_ARGS && st.applied_count == 0u);

    memset(&st, 0xFF, sizeof(st));
    assert(kira_reloc_apply_raw_table(image, sizeof(image), 0x400000ULL, image, 7u, NULL, NULL, &st) == KIRA_RELOC_ERR_ALIGN);
    assert(st.error_code == KIRA_RELOC_ERR_ALIGN && st.applied_count == 0u);
}

int main(void) {
    test_all_reloc_types();
    test_overflow_detection();
    test_bounds_and_errors();
    test_raw_table_codec();
    test_adversarial_hardening();

    printf("PASS: test_elf_reloc (8 x86_64 RELA types, overflow/bounds/codec/hardening verified)\n");
    return 0;
}
