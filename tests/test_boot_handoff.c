#include "kira_boot_handoff.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (cond) {                                                            \
            ++g_passed;                                                        \
        } else {                                                               \
            ++g_failed;                                                        \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
        }                                                                      \
    } while (0)

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_le64(uint8_t *p, uint64_t v) {
    write_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    write_le32(p + 4, (uint32_t)(v >> 32));
}

static uint8_t sum_bytes(const uint8_t *buf, size_t len) {
    uint32_t sum = 0u;
    for (size_t i = 0u; i < len; ++i) {
        sum += buf[i];
    }
    return (uint8_t)(sum & 0xFFu);
}

static void build_valid_rsdp_v1(uint8_t out[20], uint32_t rsdt_phys) {
    memset(out, 0, 20u);
    memcpy(out, "RSD PTR ", 8u);
    memcpy(out + 9, "KIRA01", 6u);
    out[15] = 0u;
    write_le32(out + 16, rsdt_phys);
    out[8] = (uint8_t)(0u - sum_bytes(out, 20u));
}

static void build_valid_rsdp_v2(uint8_t out[36], uint32_t rsdt_phys, uint64_t xsdt_phys) {
    memset(out, 0, 36u);
    memcpy(out, "RSD PTR ", 8u);
    memcpy(out + 9, "KIRA02", 6u);
    out[15] = 2u;
    write_le32(out + 16, rsdt_phys);
    write_le32(out + 20, 36u);
    write_le64(out + 24, xsdt_phys);
    out[8]  = (uint8_t)(0u - sum_bytes(out, 20u));
    out[32] = (uint8_t)(0u - sum_bytes(out, 36u));
}

static void test_init_and_uefi_mapping(void) {
    kira_boot_handoff_t h;
    CHECK(kira_boot_handoff_init(NULL, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) ==
              KIRA_BOOT_ERR_INVAL,
          "init rejects NULL");
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 3u, KIRA_BOOT_SLOT_A) ==
              KIRA_BOOT_ERR_INVAL,
          "init rejects paging_levels=3");
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 6u, KIRA_BOOT_SLOT_A) ==
              KIRA_BOOT_ERR_INVAL,
          "init rejects paging_levels=6");
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, 2u) == KIRA_BOOT_ERR_INVAL,
          "init rejects invalid boot_slot");

    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 5u, KIRA_BOOT_SLOT_B) == KIRA_BOOT_OK,
          "init accepts paging_levels=5 and slot B");
    CHECK(h.magic == KIRA_BOOT_HANDOFF_MAGIC, "magic set to KIRABOOT");
    CHECK(h.abi_version == KIRA_BOOT_ABI_VERSION, "abi_version set");
    CHECK(h.struct_size == sizeof(kira_boot_handoff_t), "struct_size set");

    CHECK(kira_boot_map_uefi_mem_type(7u) == KIRA_MEM_USABLE, "UEFI conventional -> USABLE");
    CHECK(kira_boot_map_uefi_mem_type(3u) == KIRA_MEM_BOOTLOADER_RECLAIM,
          "UEFI boot services code -> BOOTLOADER_RECLAIM");
    CHECK(kira_boot_map_uefi_mem_type(9u) == KIRA_MEM_ACPI_RECLAIM,
          "UEFI ACPI reclaim -> ACPI_RECLAIM");
    CHECK(kira_boot_map_uefi_mem_type(10u) == KIRA_MEM_ACPI_NVS, "UEFI ACPI NVS -> ACPI_NVS");
    CHECK(kira_boot_map_uefi_mem_type(8u) == KIRA_MEM_BAD, "UEFI unusable -> BAD");
    CHECK(kira_boot_map_uefi_mem_type(99u) == KIRA_MEM_RESERVED, "Unknown UEFI type -> RESERVED");
}

static void test_mem_coalescing_and_alignment(void) {
    kira_boot_handoff_t h;
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) == KIRA_BOOT_OK,
          "init ok for coalescing test");

    /* Alignment & zero-length checks */
    CHECK(kira_boot_add_mem_region(&h, 0x1001ULL, 0x1000ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_ERR_INVAL,
          "reject unaligned phys_base");
    CHECK(kira_boot_add_mem_region(&h, 0x1000ULL, 0x1001ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_ERR_INVAL,
          "reject unaligned byte_length");
    CHECK(kira_boot_add_mem_region(&h, 0x1000ULL, 0ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_ERR_INVAL,
          "reject zero byte_length");
    CHECK(kira_boot_add_mem_region(&h, 0x1000ULL, 0x1000ULL, KIRA_MEM_KIND_MAX, 0u) ==
              KIRA_BOOT_ERR_INVAL,
          "reject invalid kind");

    /* Out-of-order insertion + gap-bridging coalescing */
    CHECK(kira_boot_add_mem_region(&h, 0x300000ULL, 0x100000ULL, KIRA_MEM_USABLE, 1u) ==
              KIRA_BOOT_OK,
          "insert high usable region");
    CHECK(kira_boot_add_mem_region(&h, 0x100000ULL, 0x100000ULL, KIRA_MEM_USABLE, 1u) ==
              KIRA_BOOT_OK,
          "insert low usable region");
    CHECK(h.mem_region_count == 2u, "two non-adjacent regions remain separate");
    CHECK(h.mem_regions[0].phys_base == 0x100000ULL && h.mem_regions[1].phys_base == 0x300000ULL,
          "regions sorted ascending");

    /* Bridge gap [0x200000, 0x300000) -> collapses 2 regions into 1 */
    CHECK(kira_boot_add_mem_region(&h, 0x200000ULL, 0x100000ULL, KIRA_MEM_USABLE, 1u) ==
              KIRA_BOOT_OK,
          "insert bridging usable region");
    CHECK(h.mem_region_count == 1u, "bridging coalesces into single region");
    CHECK(h.mem_regions[0].phys_base == 0x100000ULL &&
              h.mem_regions[0].byte_length == 0x300000ULL,
          "coalesced bounds exact");

    /* Adjacent region with different kind must NOT coalesce */
    CHECK(kira_boot_add_mem_region(&h, 0x400000ULL, 0x10000ULL, KIRA_MEM_ACPI_RECLAIM, 1u) ==
              KIRA_BOOT_OK,
          "insert adjacent different-kind region");
    CHECK(h.mem_region_count == 2u, "different-kind adjacent region stays distinct");

    /* Adjacent region with same kind but different flags must NOT coalesce */
    CHECK(kira_boot_add_mem_region(&h, 0x410000ULL, 0x10000ULL, KIRA_MEM_ACPI_RECLAIM, 2u) ==
              KIRA_BOOT_OK,
          "insert adjacent different-flags region");
    CHECK(h.mem_region_count == 3u, "different-flags adjacent region stays distinct");
}

static void test_mem_overlap_and_overflow(void) {
    kira_boot_handoff_t h;
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) == KIRA_BOOT_OK,
          "init ok for overlap/overflow test");

    CHECK(kira_boot_add_mem_region(&h, 0x100000ULL, 0x100000ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_OK,
          "insert base region");

    /* Conflicting overlaps */
    CHECK(kira_boot_add_mem_region(&h, 0x180000ULL, 0x100000ULL, KIRA_MEM_RESERVED, 0u) ==
              KIRA_BOOT_ERR_OVERLAP,
          "reject partial overlap with conflicting kind");
    CHECK(kira_boot_add_mem_region(&h, 0x120000ULL, 0x10000ULL, KIRA_MEM_USABLE, 7u) ==
              KIRA_BOOT_ERR_OVERLAP,
          "reject contained overlap with conflicting flags");
    CHECK(kira_boot_add_mem_region(&h, 0x080000ULL, 0x200000ULL, KIRA_MEM_BAD, 0u) ==
              KIRA_BOOT_ERR_OVERLAP,
          "reject superset overlap with conflicting kind");
    CHECK(h.mem_region_count == 1u, "rejected overlaps leave memmap untouched");

    /* uint64 address overflow */
    CHECK(kira_boot_add_mem_region(&h, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL, KIRA_MEM_RESERVED, 0u) ==
              KIRA_BOOT_ERR_OVERFLOW,
          "reject phys_base + byte_length uint64 wraparound");

    /* Capacity overflow (>256 distinct regions) */
    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) == KIRA_BOOT_OK,
          "re-init for capacity test");
    for (uint32_t i = 0u; i < KIRA_BOOT_MAX_MEM_REGIONS; ++i) {
        uint64_t base = (uint64_t)(i + 1u) * 0x10000ULL;
        int rc = kira_boot_add_mem_region(&h, base, 0x1000ULL, KIRA_MEM_USABLE, 0u);
        if (rc != KIRA_BOOT_OK) {
            CHECK(0, "unexpected failure filling 256 distinct regions");
            break;
        }
    }
    CHECK(h.mem_region_count == KIRA_BOOT_MAX_MEM_REGIONS, "filled exactly 256 distinct regions");

    /* 257th disjoint region must fail closed */
    CHECK(kira_boot_add_mem_region(&h, 0x20000000ULL, 0x1000ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_ERR_MEMMAP_OVERFLOW,
          "reject 257th non-coalescing region with MEMMAP_OVERFLOW");

    /* Adjacent region that coalesces with slot 0 succeeds even at 256 entries */
    CHECK(kira_boot_add_mem_region(&h, 0x11000ULL, 0x1000ULL, KIRA_MEM_USABLE, 0u) == KIRA_BOOT_OK,
          "coalescing region succeeds at 256-entry capacity");
    CHECK(h.mem_region_count == KIRA_BOOT_MAX_MEM_REGIONS, "count remains 256 after coalesce");
    CHECK(h.mem_regions[0].byte_length == 0x2000ULL, "slot 0 expanded to 8 KiB");
}

static void test_acpi_rsdp_v1_and_v2(void) {
    kira_boot_handoff_t h;
    uint8_t v1[20];
    uint8_t v2[36];

    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) == KIRA_BOOT_OK,
          "init ok for ACPI test");

    /* Valid ACPI v1 */
    build_valid_rsdp_v1(v1, 0x000F0000u);
    CHECK(kira_boot_set_acpi_rsdp(&h, 0x000E0000ULL, v1, sizeof(v1)) == KIRA_BOOT_OK,
          "accept valid ACPI v1 RSDP");
    CHECK(h.acpi.verified == 1u && h.acpi.revision == 0u && h.acpi.rsdt_phys == 0x000F0000ULL &&
              strcmp(h.acpi.oem_id, "KIRA01") == 0,
          "ACPI v1 metadata populated accurately");

    /* Corrupted ACPI v1 checksum */
    v1[10] ^= 0x01u;
    CHECK(kira_boot_set_acpi_rsdp(&h, 0x000E0000ULL, v1, sizeof(v1)) ==
              KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject corrupted ACPI v1 checksum");

    /* Bad signature */
    build_valid_rsdp_v1(v1, 0x000F0000u);
    v1[0] = 'X';
    v1[8] = (uint8_t)(0u - sum_bytes(v1, 20u) + v1[8]);
    CHECK(kira_boot_verify_rsdp(v1, sizeof(v1), NULL) == KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject invalid RSDP signature");

    /* Valid ACPI v2 */
    build_valid_rsdp_v2(v2, 0x000F0000u, 0x00000001000F1000ULL);
    CHECK(kira_boot_set_acpi_rsdp(&h, 0x000E1000ULL, v2, sizeof(v2)) == KIRA_BOOT_OK,
          "accept valid ACPI v2 RSDP");
    CHECK(h.acpi.revision == 2u && h.acpi.length == 36u &&
              h.acpi.xsdt_phys == 0x00000001000F1000ULL && strcmp(h.acpi.oem_id, "KIRA02") == 0,
          "ACPI v2 metadata populated accurately");

    /* Valid v1 checksum but corrupted v2 extended checksum */
    uint8_t bad_v2_ext[36];
    memcpy(bad_v2_ext, v2, sizeof(v2));
    bad_v2_ext[24] ^= 0x04u;
    CHECK(kira_boot_verify_rsdp(bad_v2_ext, sizeof(bad_v2_ext), NULL) ==
              KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject ACPI v2 with corrupted extended checksum");

    /* Corrupted v1 checksum even if extended checksum is patched to 0 */
    uint8_t bad_v2_v1[36];
    memcpy(bad_v2_v1, v2, sizeof(v2));
    bad_v2_v1[9] ^= 0x01u;
    bad_v2_v1[32] = (uint8_t)(bad_v2_v1[32] - sum_bytes(bad_v2_v1, 36u));
    CHECK(kira_boot_verify_rsdp(bad_v2_v1, sizeof(bad_v2_v1), NULL) ==
              KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject ACPI v2 with bad v1 20-byte checksum");

    /* Truncated v2 buffer */
    CHECK(kira_boot_verify_rsdp(v2, 20u, NULL) == KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject truncated ACPI v2 buffer");

    /* Invalid revision 1 */
    uint8_t bad_rev[36];
    memcpy(bad_rev, v2, sizeof(v2));
    bad_rev[15] = 1u;
    bad_rev[8]  = (uint8_t)(bad_rev[8] - sum_bytes(bad_rev, 20u));
    CHECK(kira_boot_verify_rsdp(bad_rev, sizeof(bad_rev), NULL) == KIRA_BOOT_ERR_ACPI_BAD_RSDP,
          "reject invalid ACPI revision 1");
}

static void test_rollback_cmdline_and_crc64(void) {
    kira_boot_handoff_t h;
    uint8_t v2[36];
    build_valid_rsdp_v2(v2, 0x000F0000u, 0x00000000BF000000ULL);

    CHECK(kira_boot_handoff_init(&h, 0xFFFF800000000000ULL, 4u, KIRA_BOOT_SLOT_A) == KIRA_BOOT_OK,
          "init ok for rollback/crc test");
    CHECK(kira_boot_add_mem_region(&h, 0x100000ULL, 0x400000ULL, KIRA_MEM_USABLE, 0u) ==
              KIRA_BOOT_OK,
          "add usable region");
    CHECK(kira_boot_set_acpi_rsdp(&h, 0x000E2000ULL, v2, sizeof(v2)) == KIRA_BOOT_OK,
          "set valid v2 RSDP");

    /* TPM2 anti-rollback enforcement */
    kira_verified_boot_state_t vb;
    memset(&vb, 0, sizeof(vb));
    vb.rollback_index       = 9u;
    vb.tpm_nv_floor         = 10u;
    vb.pcr_mask             = 0x00000890u; /* PCR 4, 7, 11 */
    vb.secure_boot_enabled  = 1u;
    vb.measured_boot_active = 1u;
    memset(vb.kernel_digest, 0xA5, sizeof(vb.kernel_digest));
    memset(vb.initramfs_digest, 0x5A, sizeof(vb.initramfs_digest));

    CHECK(kira_boot_set_verified_state(&h, &vb) == KIRA_BOOT_ERR_ROLLBACK_BLOCKED,
          "block rollback_index < tpm_nv_floor");

    vb.rollback_index = 10u;
    CHECK(kira_boot_set_verified_state(&h, &vb) == KIRA_BOOT_OK,
          "allow rollback_index == tpm_nv_floor");

    vb.rollback_index = 12u;
    CHECK(kira_boot_set_verified_state(&h, &vb) == KIRA_BOOT_OK,
          "allow rollback_index > tpm_nv_floor");

    /* Bounded cmdline copy */
    char max_cmd[KIRA_BOOT_CMDLINE_MAX];
    memset(max_cmd, 'a', KIRA_BOOT_CMDLINE_MAX - 1u);
    max_cmd[KIRA_BOOT_CMDLINE_MAX - 1u] = '\0';
    CHECK(kira_boot_set_cmdline(&h, max_cmd) == KIRA_BOOT_OK,
          "accept 511-byte cmdline");
    CHECK(h.cmdline_len == KIRA_BOOT_CMDLINE_MAX - 1u, "cmdline_len == 511");

    char too_long[KIRA_BOOT_CMDLINE_MAX + 1u];
    memset(too_long, 'b', KIRA_BOOT_CMDLINE_MAX);
    too_long[KIRA_BOOT_CMDLINE_MAX] = '\0';
    CHECK(kira_boot_set_cmdline(&h, too_long) == KIRA_BOOT_ERR_INVAL,
          "reject 512-byte cmdline without silent truncation");

    CHECK(kira_boot_set_cmdline(&h, "console=ttyS0 root=LABEL=KIRA_A") == KIRA_BOOT_OK,
          "set normal cmdline");

    /* Finalize & validate */
    CHECK(kira_boot_handoff_finalize(&h) == KIRA_BOOT_OK, "finalize succeeds");
    CHECK(h.handoff_crc64 != 0ULL, "handoff_crc64 non-zero");
    CHECK(kira_boot_handoff_validate(&h) == KIRA_BOOT_OK, "validate succeeds on sealed handoff");

    /* CRC64 tamper detection across multiple fields */
    kira_boot_handoff_t tampered = h;
    tampered.hhdm_offset ^= 0x1000ULL;
    CHECK(kira_boot_handoff_validate(&tampered) == KIRA_BOOT_ERR_CRC_MISMATCH,
          "detect tamper in hhdm_offset");

    tampered = h;
    tampered.mem_regions[0].kind = KIRA_MEM_RESERVED;
    CHECK(kira_boot_handoff_validate(&tampered) == KIRA_BOOT_ERR_CRC_MISMATCH,
          "detect tamper in mem_regions");

    tampered = h;
    tampered.verified_boot.rollback_index = 999u;
    CHECK(kira_boot_handoff_validate(&tampered) == KIRA_BOOT_ERR_CRC_MISMATCH,
          "detect tamper in verified_boot");

    tampered = h;
    tampered.cmdline[5] = 'X';
    CHECK(kira_boot_handoff_validate(&tampered) == KIRA_BOOT_ERR_CRC_MISMATCH,
          "detect tamper in cmdline");

    tampered = h;
    tampered.handoff_crc64 ^= 1ULL;
    CHECK(kira_boot_handoff_validate(&tampered) == KIRA_BOOT_ERR_CRC_MISMATCH,
          "detect tamper in handoff_crc64 itself");

    /* Direct rollback bypass attempt before finalize */
    tampered = h;
    tampered.verified_boot.rollback_index = 2u;
    CHECK(kira_boot_handoff_finalize(&tampered) == KIRA_BOOT_ERR_ROLLBACK_BLOCKED,
          "finalize blocks direct rollback downgrade");
}

int main(void) {
    test_init_and_uefi_mapping();
    test_mem_coalescing_and_alignment();
    test_mem_overlap_and_overflow();
    test_acpi_rsdp_v1_and_v2();
    test_rollback_cmdline_and_crc64();
    CHECK(kira_boot_handoff_selftest() == KIRA_BOOT_OK, "kira_boot_handoff_selftest passes");

    printf("test_boot_handoff: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
