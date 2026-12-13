#include "kira_elf_unwind.h"

#ifndef KIRA_QA_EXTERNAL_LINK
#include "../../src/init/kira_elf_unwind.c"
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        g_tests_run += 1;                                                     \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
            g_tests_failed += 1;                                              \
        }                                                                     \
    } while (0)

static kira_frame_rule_t make_rule(uint64_t pc_start, uint64_t pc_end,
                                   int32_t cfa_offset, int32_t ra_offset,
                                   uint16_t abi, uint16_t flags,
                                   uint32_t reg_mask)
{
    kira_frame_rule_t r;
    r.pc_start = pc_start;
    r.pc_end = pc_end;
    r.cfa_offset = cfa_offset;
    r.ra_offset = ra_offset;
    r.abi = abi;
    r.flags = flags;
    r.reg_mask = reg_mask;
    return r;
}

static void test_multi_abi_rules_and_sorted_lookup(void)
{
    kira_unwind_registry_t reg;
    CHECK(kira_unwind_reg_init(&reg) == KIRA_UNWIND_OK, "init succeeds");
    CHECK(reg.count == 0U && !reg.sealed, "initial state empty and unsealed");

    /* Insert Win64, Darwin, Signal, and SysV rules out of order */
    kira_frame_rule_t r_darwin = make_rule(
        0x300000ULL, 0x301000ULL, 48, -8,
        (uint16_t)KIRA_ABI_DARWIN,
        KIRA_FRAME_FLAG_EXECUTABLE | KIRA_FRAME_FLAG_FRAME_PTR,
        0x0000F040U);
    kira_frame_rule_t r_sysv = make_rule(
        0x100000ULL, 0x102000ULL, 16, -8,
        (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE,
        0x00000048U);
    kira_frame_rule_t r_signal = make_rule(
        0x400000ULL, 0x400200ULL, 128, -16,
        (uint16_t)KIRA_ABI_SIGNAL,
        KIRA_FRAME_FLAG_EXECUTABLE | KIRA_FRAME_FLAG_SIGNAL_FRAME,
        0x0001FFFFU);
    kira_frame_rule_t r_win64 = make_rule(
        0x200000ULL, 0x200800ULL, 64, -8,
        (uint16_t)KIRA_ABI_WIN64,
        KIRA_FRAME_FLAG_EXECUTABLE,
        0x0000F0C8U);
    /* Adjacent interval immediately after Win64 [0x200800, 0x201000) */
    kira_frame_rule_t r_win64_adj = make_rule(
        0x200800ULL, 0x201000ULL, 32, -8,
        (uint16_t)KIRA_ABI_WIN64,
        KIRA_FRAME_FLAG_EXECUTABLE | KIRA_FRAME_FLAG_LEAF,
        0x00000000U);

    CHECK(kira_unwind_reg_add(&reg, &r_darwin) == KIRA_UNWIND_OK, "add darwin");
    CHECK(kira_unwind_reg_add(&reg, &r_sysv) == KIRA_UNWIND_OK, "add sysv");
    CHECK(kira_unwind_reg_add(&reg, &r_signal) == KIRA_UNWIND_OK, "add signal");
    CHECK(kira_unwind_reg_add(&reg, &r_win64) == KIRA_UNWIND_OK, "add win64");
    CHECK(kira_unwind_reg_add(&reg, &r_win64_adj) == KIRA_UNWIND_OK,
          "add adjacent win64 interval");
    CHECK(reg.count == 5U, "five rules inserted");

    /* Lookup must fail before seal */
    CHECK(kira_unwind_reg_lookup(&reg, 0x100000ULL) == NULL,
          "lookup returns NULL while unsealed");

    /* Verify strict sorted order */
    for (size_t i = 1U; i < reg.count; ++i) {
        CHECK(reg.rules[i - 1U].pc_end <= reg.rules[i].pc_start,
              "rules strictly sorted and non-overlapping");
    }

    CHECK(kira_unwind_reg_seal(&reg) == KIRA_UNWIND_OK, "seal succeeds");
    CHECK(kira_unwind_reg_seal(&reg) == KIRA_UNWIND_OK, "seal is idempotent");

    const kira_frame_rule_t *hit = NULL;

    hit = kira_unwind_reg_lookup(&reg, 0x100000ULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_SYSV &&
          hit->cfa_offset == 16 && hit->ra_offset == -8,
          "sysv start boundary lookup");

    hit = kira_unwind_reg_lookup(&reg, 0x101FFFULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_SYSV,
          "sysv end-1 boundary lookup");

    CHECK(kira_unwind_reg_lookup(&reg, 0x102000ULL) == NULL,
          "sysv exclusive pc_end returns NULL");

    hit = kira_unwind_reg_lookup(&reg, 0x2007FFULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_WIN64 &&
          hit->cfa_offset == 64,
          "win64 first adjacent interval lookup");

    hit = kira_unwind_reg_lookup(&reg, 0x200800ULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_WIN64 &&
          hit->cfa_offset == 32 &&
          (hit->flags & KIRA_FRAME_FLAG_LEAF) != 0U,
          "win64 second adjacent interval lookup");

    hit = kira_unwind_reg_lookup(&reg, 0x300555ULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_DARWIN &&
          hit->reg_mask == 0x0000F040U,
          "darwin interior lookup");

    hit = kira_unwind_reg_lookup(&reg, 0x400100ULL);
    CHECK(hit != NULL && hit->abi == (uint16_t)KIRA_ABI_SIGNAL &&
          (hit->flags & KIRA_FRAME_FLAG_SIGNAL_FRAME) != 0U,
          "signal trampoline lookup");

    CHECK(kira_unwind_reg_lookup(&reg, 0x0FFFFFULL) == NULL,
          "below lowest interval returns NULL");
    CHECK(kira_unwind_reg_lookup(&reg, 0x250000ULL) == NULL,
          "gap between intervals returns NULL");
    CHECK(kira_unwind_reg_lookup(&reg, 0x400200ULL) == NULL,
          "at highest pc_end returns NULL");
}

static void test_overlap_invalid_and_post_seal_rejection(void)
{
    kira_unwind_registry_t reg;
    CHECK(kira_unwind_reg_init(NULL) == KIRA_UNWIND_ERR_ARGS, "init NULL rejected");
    CHECK(kira_unwind_reg_seal(NULL) == KIRA_UNWIND_ERR_ARGS, "seal NULL rejected");
    CHECK(kira_unwind_reg_lookup(NULL, 0x1000ULL) == NULL, "lookup NULL returns NULL");

    CHECK(kira_unwind_reg_init(&reg) == KIRA_UNWIND_OK, "init ok");
    CHECK(kira_unwind_reg_add(NULL, NULL) == KIRA_UNWIND_ERR_ARGS, "add NULL reg rejected");

    kira_frame_rule_t bad_empty = make_rule(
        0x1000ULL, 0x1000ULL, 16, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    kira_frame_rule_t bad_inverted = make_rule(
        0x2000ULL, 0x1000ULL, 16, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    kira_frame_rule_t bad_abi = make_rule(
        0x1000ULL, 0x2000ULL, 16, -8, 99U,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);

    CHECK(kira_unwind_reg_add(&reg, &bad_empty) == KIRA_UNWIND_ERR_ARGS,
          "pc_end == pc_start rejected");
    CHECK(kira_unwind_reg_add(&reg, &bad_inverted) == KIRA_UNWIND_ERR_ARGS,
          "pc_end < pc_start rejected");
    CHECK(kira_unwind_reg_add(&reg, &bad_abi) == KIRA_UNWIND_ERR_ARGS,
          "unknown ABI rejected");
    CHECK(kira_unwind_reg_add(&reg, NULL) == KIRA_UNWIND_ERR_ARGS,
          "NULL rule rejected");

    kira_frame_rule_t base = make_rule(
        0x5000ULL, 0x6000ULL, 32, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &base) == KIRA_UNWIND_OK, "base interval added");

    /* Exact duplicate */
    CHECK(kira_unwind_reg_add(&reg, &base) == KIRA_UNWIND_ERR_OVERLAP,
          "exact duplicate rejected");

    /* Left partial overlap [0x4800, 0x5001) */
    kira_frame_rule_t left_ov = make_rule(
        0x4800ULL, 0x5001ULL, 16, -8, (uint16_t)KIRA_ABI_WIN64,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &left_ov) == KIRA_UNWIND_ERR_OVERLAP,
          "left overlap rejected");

    /* Right partial overlap [0x5FFF, 0x7000) */
    kira_frame_rule_t right_ov = make_rule(
        0x5FFFULL, 0x7000ULL, 16, -8, (uint16_t)KIRA_ABI_DARWIN,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &right_ov) == KIRA_UNWIND_ERR_OVERLAP,
          "right overlap rejected");

    /* Subset overlap [0x5200, 0x5800) */
    kira_frame_rule_t sub_ov = make_rule(
        0x5200ULL, 0x5800ULL, 16, -8, (uint16_t)KIRA_ABI_SIGNAL,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &sub_ov) == KIRA_UNWIND_ERR_OVERLAP,
          "subset overlap rejected");

    /* Superset overlap [0x4000, 0x7000) */
    kira_frame_rule_t sup_ov = make_rule(
        0x4000ULL, 0x7000ULL, 16, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &sup_ov) == KIRA_UNWIND_ERR_OVERLAP,
          "superset overlap rejected");

    CHECK(reg.count == 1U, "rejected overlaps did not mutate count");

    /* Seal and verify post-seal immutability */
    CHECK(kira_unwind_reg_seal(&reg) == KIRA_UNWIND_OK, "seal ok");
    kira_frame_rule_t after_seal = make_rule(
        0x8000ULL, 0x9000ULL, 16, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &after_seal) == KIRA_UNWIND_ERR_SEALED,
          "post-seal add rejected");
    CHECK(reg.count == 1U, "post-seal count unchanged");
}

static void test_full_capacity_and_binary_search(void)
{
    kira_unwind_registry_t reg;
    CHECK(kira_unwind_reg_init(&reg) == KIRA_UNWIND_OK, "init full-capacity reg");

    /* Insert all 64 rules in scrambled stride order (coprime to 64: step 19) */
    for (size_t k = 0U; k < KIRA_UNWIND_REG_CAPACITY; ++k) {
        size_t idx = (k * 19U) % KIRA_UNWIND_REG_CAPACITY;
        uint64_t start = 0x1000000ULL + (uint64_t)idx * 0x1000ULL;
        uint64_t end = start + 0x800ULL;
        uint16_t abi = (uint16_t)(idx % 4U);
        kira_frame_rule_t r = make_rule(
            start, end, (int32_t)(16U + idx * 8U), -8, abi,
            KIRA_FRAME_FLAG_EXECUTABLE, (uint32_t)idx);
        CHECK(kira_unwind_reg_add(&reg, &r) == KIRA_UNWIND_OK,
              "insert scrambled rule within capacity");
    }

    CHECK(reg.count == KIRA_UNWIND_REG_CAPACITY, "registry at full capacity");

    /* 65th rule must fail with KIRA_UNWIND_ERR_CAPACITY */
    kira_frame_rule_t extra = make_rule(
        0x9000000ULL, 0x9001000ULL, 16, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE, 0U);
    CHECK(kira_unwind_reg_add(&reg, &extra) == KIRA_UNWIND_ERR_CAPACITY,
          "capacity overflow rejected");

    CHECK(kira_unwind_reg_seal(&reg) == KIRA_UNWIND_OK, "seal full registry");

    /* Verify O(log N) lookup across all 64 intervals and gaps */
    for (size_t idx = 0U; idx < KIRA_UNWIND_REG_CAPACITY; ++idx) {
        uint64_t start = 0x1000000ULL + (uint64_t)idx * 0x1000ULL;
        uint64_t mid = start + 0x400ULL;
        uint64_t last = start + 0x7FFULL;
        uint64_t gap = start + 0x800ULL;

        const kira_frame_rule_t *r0 = kira_unwind_reg_lookup(&reg, start);
        const kira_frame_rule_t *r1 = kira_unwind_reg_lookup(&reg, mid);
        const kira_frame_rule_t *r2 = kira_unwind_reg_lookup(&reg, last);
        const kira_frame_rule_t *rg = kira_unwind_reg_lookup(&reg, gap);

        CHECK(r0 != NULL && r0->reg_mask == (uint32_t)idx, "lookup start hit");
        CHECK(r1 == r0 && r2 == r0, "lookup mid and end-1 hit same rule");
        CHECK(rg == NULL, "lookup gap miss");
    }
}

static void test_adversarial_step_validation(void)
{
    const uint64_t stack_low  = 0x7FFF00000000ULL;
    const uint64_t stack_high = 0x7FFF00100000ULL;

    kira_unwind_registry_t reg;
    CHECK(kira_unwind_reg_init(&reg) == KIRA_UNWIND_OK, "init validator reg");

    kira_frame_rule_t exec_win64 = make_rule(
        0x401000ULL, 0x402000ULL, 48, -8, (uint16_t)KIRA_ABI_WIN64,
        KIRA_FRAME_FLAG_EXECUTABLE, 0xF0U);
    kira_frame_rule_t exec_sig = make_rule(
        0x403000ULL, 0x403100ULL, 128, -8, (uint16_t)KIRA_ABI_SIGNAL,
        KIRA_FRAME_FLAG_EXECUTABLE | KIRA_FRAME_FLAG_SIGNAL_FRAME, 0xFFFFU);
    /* Non-executable / SEH data descriptor lacking KIRA_FRAME_FLAG_EXECUTABLE */
    kira_frame_rule_t seh_data = make_rule(
        0x500000ULL, 0x501000ULL, 32, -8, (uint16_t)KIRA_ABI_WIN64,
        KIRA_FRAME_FLAG_NONE, 0U);
    /* Explicitly marked NO_EXEC even if EXECUTABLE bit is forged */
    kira_frame_rule_t guard_noexec = make_rule(
        0x502000ULL, 0x503000ULL, 32, -8, (uint16_t)KIRA_ABI_SYSV,
        KIRA_FRAME_FLAG_EXECUTABLE | KIRA_FRAME_FLAG_NO_EXEC, 0U);

    CHECK(kira_unwind_reg_add(&reg, &exec_win64) == KIRA_UNWIND_OK, "add exec_win64");
    CHECK(kira_unwind_reg_add(&reg, &exec_sig) == KIRA_UNWIND_OK, "add exec_sig");
    CHECK(kira_unwind_reg_add(&reg, &seh_data) == KIRA_UNWIND_OK, "add seh_data");
    CHECK(kira_unwind_reg_add(&reg, &guard_noexec) == KIRA_UNWIND_OK, "add guard_noexec");

    /* Unsealed registry must be rejected before trusting any return target */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_UNSEALED,
          "unsealed registry rejected");

    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x401200ULL, NULL) == KIRA_UNWIND_ERR_ARGS,
          "NULL registry rejected");

    CHECK(kira_unwind_reg_seal(&reg) == KIRA_UNWIND_OK, "seal validator reg");

    /* Legitimate monotonic unwind steps */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1030ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_OK,
          "valid win64 step accepted");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1030ULL, stack_high,
              stack_low, stack_high, 0x403050ULL, &reg) == KIRA_UNWIND_OK,
          "valid signal frame step to exact stack_high accepted");

    /* Stack-pivot attacks: backwards SP and zero-progress cycle */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x2000ULL, stack_low + 0x1F80ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_PIVOT,
          "backwards SP pivot rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x2000ULL, stack_low + 0x2000ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_PIVOT,
          "zero-progress SP loop rejected");

    /* Heap/mmap stack-pivot outside [stack_low, stack_high] */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x2000ULL, 0x0000555500001000ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_BOUNDS,
          "heap pivot below stack_low rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x2000ULL, stack_high + 0x10ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_BOUNDS,
          "pivot above stack_high rejected");
    CHECK(kira_unwind_validate_step(
              stack_low - 0x10ULL, stack_low + 0x20ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_BOUNDS,
          "cur_sp below stack_low rejected");
    CHECK(kira_unwind_validate_step(
              stack_low, stack_low + 0x20ULL,
              stack_high, stack_low, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_STACK_BOUNDS,
          "inverted stack bounds rejected");

    /* 8-byte alignment enforcement */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1004ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_ALIGNMENT,
          "misaligned cur_sp rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1042ULL,
              stack_low, stack_high, 0x401200ULL, &reg) == KIRA_UNWIND_ERR_ALIGNMENT,
          "misaligned next_sp rejected");

    /* SEH / JIT-table hijack target rejection */
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x600000ULL, &reg) == KIRA_UNWIND_ERR_PC_INVALID,
          "unregistered JIT/shellcode PC rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x402000ULL, &reg) == KIRA_UNWIND_ERR_PC_INVALID,
          "pc_end boundary PC rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x500100ULL, &reg) == KIRA_UNWIND_ERR_PC_INVALID,
          "non-executable SEH/data descriptor PC rejected");
    CHECK(kira_unwind_validate_step(
              stack_low + 0x1000ULL, stack_low + 0x1040ULL,
              stack_low, stack_high, 0x502100ULL, &reg) == KIRA_UNWIND_ERR_PC_INVALID,
          "NO_EXEC guard region PC rejected");
}

static void test_existing_eh_frame_api_preserved(void)
{
    const uint8_t uleb_sample[2] = { 0x80U, 0x01U };
    size_t off = 0U;
    uint64_t uval = 0U;
    CHECK(kira_unwind_uleb128(uleb_sample, sizeof(uleb_sample), &off, &uval) == KIRA_UNWIND_OK &&
          uval == 128ULL && off == 2U,
          "existing uleb128 decoder intact");

    const uint8_t sleb_sample[1] = { 0x78U }; /* -8 */
    off = 0U;
    int64_t sval = 0;
    CHECK(kira_unwind_sleb128(sleb_sample, sizeof(sleb_sample), &off, &sval) == KIRA_UNWIND_OK &&
          sval == -8 && off == 1U,
          "existing sleb128 decoder intact");

    CHECK(kira_unwind_reg_name(KIRA_UNWIND_REG_RIP)[0] == 'r',
          "existing reg_name intact");
}

int main(void)
{
    test_multi_abi_rules_and_sorted_lookup();
    test_overlap_invalid_and_post_seal_rejection();
    test_full_capacity_and_binary_search();
    test_adversarial_step_validation();
    test_existing_eh_frame_api_preserved();

    printf("test_unwind_bridge: %d/%d assertions passed\n",
           g_tests_run - g_tests_failed, g_tests_run);
    return (g_tests_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
