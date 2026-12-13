#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include "kira_elf.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do {                                      \
    if (cond) {                                                    \
        g_pass++;                                                  \
    } else {                                                       \
        g_fail++;                                                  \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    }                                                              \
} while (0)

static void write_u16(uint8_t *p, uint16_t v, bool be) {
    if (be) {
        p[0] = (uint8_t)((v >> 8) & 0xFFU);
        p[1] = (uint8_t)(v & 0xFFU);
    } else {
        p[0] = (uint8_t)(v & 0xFFU);
        p[1] = (uint8_t)((v >> 8) & 0xFFU);
    }
}

static void write_u32(uint8_t *p, uint32_t v, bool be) {
    if (be) {
        p[0] = (uint8_t)((v >> 24) & 0xFFU);
        p[1] = (uint8_t)((v >> 16) & 0xFFU);
        p[2] = (uint8_t)((v >> 8) & 0xFFU);
        p[3] = (uint8_t)(v & 0xFFU);
    } else {
        p[0] = (uint8_t)(v & 0xFFU);
        p[1] = (uint8_t)((v >> 8) & 0xFFU);
        p[2] = (uint8_t)((v >> 16) & 0xFFU);
        p[3] = (uint8_t)((v >> 24) & 0xFFU);
    }
}

static void write_u64(uint8_t *p, uint64_t v, bool be) {
    if (be) {
        write_u32(p, (uint32_t)(v >> 32), true);
        write_u32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL), true);
    } else {
        write_u32(p, (uint32_t)(v & 0xFFFFFFFFULL), false);
        write_u32(p + 4, (uint32_t)(v >> 32), false);
    }
}

static void write_phdr(uint8_t *p,
                       uint32_t type,
                       uint32_t flags,
                       uint64_t offset,
                       uint64_t vaddr,
                       uint64_t filesz,
                       uint64_t memsz,
                       uint64_t align,
                       bool be) {
    write_u32(p + 0,  type, be);
    write_u32(p + 4,  flags, be);
    write_u64(p + 8,  offset, be);
    write_u64(p + 16, vaddr, be);
    write_u64(p + 24, vaddr, be);
    write_u64(p + 32, filesz, be);
    write_u64(p + 40, memsz, be);
    write_u64(p + 48, align, be);
}

/*
 * Build a synthetic ELF64 binary with 5 program headers:
 *   PT_LOAD (R-X), PT_INTERP, PT_DYNAMIC (with DT_NEEDED, DT_FLAGS_1),
 *   PT_GNU_STACK, PT_GNU_RELRO
 */
static size_t build_synthetic_elf(uint8_t *buf,
                                  size_t cap,
                                  bool be,
                                  uint16_t e_type,
                                  uint16_t e_machine,
                                  uint64_t e_entry,
                                  uint32_t stack_flags,
                                  uint64_t dt_flags_1) {
    const size_t ph_off     = KIRA_ELF_EHDR_SIZE;
    const uint16_t ph_num   = 5U;
    const size_t interp_off = ph_off + (size_t)ph_num * KIRA_ELF_PHDR_SIZE;
    const char *interp_str  = "/lib64/ld-linux-x86-64.so.2";
    const size_t interp_len = strlen(interp_str) + 1U;
    const size_t dyn_off    = (interp_off + interp_len + 15U) & ~((size_t)15U);
    const size_t dyn_len    = 4U * KIRA_ELF_DYN_SIZE;
    const size_t total_len  = dyn_off + dyn_len;

    if (total_len > cap) {
        return 0U;
    }
    memset(buf, 0, total_len);

    /* e_ident */
    buf[0] = 0x7FU;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[KIRA_ELF_EI_CLASS]   = KIRA_ELF_CLASS64;
    buf[KIRA_ELF_EI_DATA]    = be ? KIRA_ELF_DATA2MSB : KIRA_ELF_DATA2LSB;
    buf[KIRA_ELF_EI_VERSION] = KIRA_ELF_EV_CURRENT;
    buf[KIRA_ELF_EI_OSABI]   = 0U;

    /* ELF64 header */
    write_u16(buf + 16, e_type, be);
    write_u16(buf + 18, e_machine, be);
    write_u32(buf + 20, KIRA_ELF_EV_CURRENT, be);
    write_u64(buf + 24, e_entry, be);
    write_u64(buf + 32, (uint64_t)ph_off, be);
    write_u64(buf + 40, 0ULL, be);
    write_u32(buf + 48, 0U, be);
    write_u16(buf + 52, KIRA_ELF_EHDR_SIZE, be);
    write_u16(buf + 54, KIRA_ELF_PHDR_SIZE, be);
    write_u16(buf + 56, ph_num, be);
    write_u16(buf + 58, 0U, be);
    write_u16(buf + 60, 0U, be);
    write_u16(buf + 62, 0U, be);

    /* Program headers */
    uint8_t *ph = buf + ph_off;
    write_phdr(ph + 0 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_LOAD,
               KIRA_ELF_PF_R | KIRA_ELF_PF_X, 0ULL, 0x400000ULL,
               (uint64_t)total_len, (uint64_t)total_len + 0x100ULL, 0x1000ULL, be);
    write_phdr(ph + 1 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_INTERP,
               KIRA_ELF_PF_R, (uint64_t)interp_off, 0x400000ULL + interp_off,
               (uint64_t)interp_len, (uint64_t)interp_len, 1ULL, be);
    write_phdr(ph + 2 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_DYNAMIC,
               KIRA_ELF_PF_R | KIRA_ELF_PF_W, (uint64_t)dyn_off, 0x400000ULL + dyn_off,
               (uint64_t)dyn_len, (uint64_t)dyn_len, 8ULL, be);
    write_phdr(ph + 3 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_GNU_STACK,
               stack_flags, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL, be);
    write_phdr(ph + 4 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_GNU_RELRO,
               KIRA_ELF_PF_R, (uint64_t)dyn_off, 0x400000ULL + dyn_off,
               (uint64_t)dyn_len, (uint64_t)dyn_len, 1ULL, be);

    /* PT_INTERP payload */
    memcpy(buf + interp_off, interp_str, interp_len);

    /* PT_DYNAMIC entries */
    uint8_t *dyn = buf + dyn_off;
    write_u64(dyn + 0,  KIRA_ELF_DT_NEEDED, be);
    write_u64(dyn + 8,  1ULL, be);
    write_u64(dyn + 16, KIRA_ELF_DT_NEEDED, be);
    write_u64(dyn + 24, 12ULL, be);
    write_u64(dyn + 32, KIRA_ELF_DT_FLAGS_1, be);
    write_u64(dyn + 40, dt_flags_1, be);
    write_u64(dyn + 48, KIRA_ELF_DT_NULL, be);
    write_u64(dyn + 56, 0ULL, be);

    return total_len;
}

static void test_real_binary(const char *path, const char *label) {
    kira_elf_info_t info;
    int rc = kira_elf_parse_file(path, &info);
    CHECK(rc == KIRA_ELF_OK, "real binary parses cleanly");
    if (rc != KIRA_ELF_OK) {
        fprintf(stderr, "  (%s parse error: %s)\n", label, kira_elf_strerror(rc));
        return;
    }

    CHECK(info.ei_class == KIRA_ELF_CLASS64, "real binary is ELF64");
    CHECK(info.ei_data == KIRA_ELF_DATA2LSB || info.ei_data == KIRA_ELF_DATA2MSB,
          "real binary has valid endianness");
    CHECK(info.e_type == KIRA_ELF_ET_EXEC || info.e_type == KIRA_ELF_ET_DYN,
          "real binary is ET_EXEC or ET_DYN");
    CHECK(info.e_machine != KIRA_ELF_EM_NONE, "real binary has valid e_machine");
    CHECK(info.e_entry != 0ULL, "real binary has non-zero entry point");
    CHECK(info.e_phnum > 0U && info.stored_phdr_count > 0U, "real binary has program headers");
    CHECK(info.load_count >= 1U, "real binary has at least one PT_LOAD segment");
    CHECK(info.total_load_memsz >= info.total_load_filesz && info.total_load_filesz > 0ULL,
          "real binary PT_LOAD sizes are consistent");
    CHECK(info.has_interp, "real dynamically-linked binary has PT_INTERP");
    CHECK(info.interp[0] == '/', "real binary PT_INTERP starts with '/'");
    CHECK(info.has_dynamic, "real binary has PT_DYNAMIC");
    CHECK(info.has_gnu_stack, "real binary has PT_GNU_STACK");
    CHECK(info.nx_stack, "real binary has NX stack enabled");
    CHECK(!info.has_wx_segment, "real binary has no W+X PT_LOAD segment");

    if (info.e_type == KIRA_ELF_ET_DYN) {
        CHECK(info.is_pie, "ET_DYN executable is detected as PIE");
        CHECK(!info.is_shared_lib, "PIE executable is not misclassified as shared lib");
    }

    size_t idx = 0U;
    const kira_elf_phdr_t *load0 = kira_elf_find_phdr(&info, KIRA_ELF_PT_LOAD, 0U, &idx);
    CHECK(load0 != NULL && load0->p_type == KIRA_ELF_PT_LOAD,
          "kira_elf_find_phdr locates PT_LOAD");

    char fl[4];
    kira_elf_format_flags(load0->p_flags, fl);
    CHECK(fl[0] == 'R' && fl[3] == '\0', "format_flags produces readable R--/RWX string");

    printf("[INFO] %s: type=%s machine=%s entry=0x%llx phdrs=%u loads=%zu interp=%s pie=%d nx=%d relro=%s\n",
           label,
           kira_elf_type_name(info.e_type),
           kira_elf_machine_name(info.e_machine),
           (unsigned long long)info.e_entry,
           (unsigned)info.e_phnum,
           info.load_count,
           info.has_interp ? info.interp : "(none)",
           info.is_pie ? 1 : 0,
           info.nx_stack ? 1 : 0,
           info.full_relro ? "full" : (info.has_gnu_relro ? "partial" : "none"));
}

static void test_synthetic_variants(void) {
    uint8_t buf[1024];
    kira_elf_info_t info;

    /* 1. Little-endian ET_EXEC with executable stack (NX disabled) */
    size_t len = build_synthetic_elf(buf, sizeof(buf), false,
                                     KIRA_ELF_ET_EXEC, KIRA_ELF_EM_X86_64,
                                     0x401000ULL,
                                     KIRA_ELF_PF_R | KIRA_ELF_PF_W | KIRA_ELF_PF_X,
                                     0ULL);
    CHECK(len > 0U, "synthetic LE ET_EXEC constructed");
    CHECK(kira_elf_parse(buf, len, &info) == KIRA_ELF_OK, "LE ET_EXEC parses cleanly");
    CHECK(!info.is_big_endian, "LE endianness detected");
    CHECK(info.e_type == KIRA_ELF_ET_EXEC, "ET_EXEC type parsed");
    CHECK(info.e_machine == KIRA_ELF_EM_X86_64, "EM_X86_64 parsed");
    CHECK(info.e_entry == 0x401000ULL, "entry point parsed");
    CHECK(!info.is_pie && !info.is_shared_lib, "ET_EXEC is not PIE or shared lib");
    CHECK(info.has_gnu_stack && !info.nx_stack, "PF_X on PT_GNU_STACK => nx_stack=false");
    CHECK(info.has_interp && strcmp(info.interp, "/lib64/ld-linux-x86-64.so.2") == 0,
          "PT_INTERP string matches");
    CHECK(info.has_dynamic && info.needed_count == 2U, "DT_NEEDED count parsed");
    CHECK(info.has_gnu_relro && !info.full_relro, "partial RELRO detected");

    /* 2. Big-endian AArch64 PIE with NX stack + Full RELRO */
    len = build_synthetic_elf(buf, sizeof(buf), true,
                              KIRA_ELF_ET_DYN, KIRA_ELF_EM_AARCH64,
                              0x1050ULL,
                              KIRA_ELF_PF_R | KIRA_ELF_PF_W,
                              KIRA_ELF_DF_1_PIE | KIRA_ELF_DF_1_NOW);
    CHECK(len > 0U, "synthetic BE PIE constructed");
    CHECK(kira_elf_parse(buf, len, &info) == KIRA_ELF_OK, "BE PIE parses cleanly");
    CHECK(info.is_big_endian, "BE endianness detected");
    CHECK(info.e_machine == KIRA_ELF_EM_AARCH64, "EM_AARCH64 parsed");
    CHECK(info.is_pie && !info.is_shared_lib, "BE ET_DYN PIE detected");
    CHECK(info.has_gnu_stack && info.nx_stack, "NX stack detected on BE binary");
    CHECK(info.full_relro, "Full RELRO (PT_GNU_RELRO + DF_1_NOW) detected");

    /* 3. Pure shared library (ET_DYN, no PT_INTERP, no DF_1_PIE, e_entry == 0) */
    len = build_synthetic_elf(buf, sizeof(buf), false,
                              KIRA_ELF_ET_DYN, KIRA_ELF_EM_RISCV,
                              0ULL,
                              KIRA_ELF_PF_R | KIRA_ELF_PF_W,
                              0ULL);
    /* Turn PT_INTERP (phdr index 1) into PT_NULL */
    write_u32(buf + KIRA_ELF_EHDR_SIZE + 1 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_NULL, false);
    CHECK(kira_elf_parse(buf, len, &info) == KIRA_ELF_OK, "shared lib parses cleanly");
    CHECK(!info.is_pie && info.is_shared_lib, "ET_DYN without interp/entry/DF_1_PIE => shared lib");
}

static void test_malformed_and_truncated(void) {
    uint8_t base[1024];
    uint8_t mut[1024];
    kira_elf_info_t info;

    size_t len = build_synthetic_elf(base, sizeof(base), false,
                                     KIRA_ELF_ET_DYN, KIRA_ELF_EM_X86_64,
                                     0x1000ULL, KIRA_ELF_PF_R | KIRA_ELF_PF_W,
                                     KIRA_ELF_DF_1_PIE);
    CHECK(len > KIRA_ELF_EHDR_SIZE, "baseline synthetic ELF built for fuzzing");

    /* Null arguments */
    CHECK(kira_elf_parse(NULL, len, &info) == KIRA_ELF_ERR_ARGS, "NULL buffer rejected");
    CHECK(kira_elf_parse(base, len, NULL) == KIRA_ELF_ERR_ARGS, "NULL output rejected");
    CHECK(kira_elf_parse_file(NULL, &info) == KIRA_ELF_ERR_ARGS, "NULL path rejected");
    CHECK(kira_elf_parse_file("/nonexistent/kira_elf_missing", &info) == KIRA_ELF_ERR_IO,
          "nonexistent file returns IO error");
    CHECK(kira_elf_parse_file("/", &info) == KIRA_ELF_ERR_IO,
          "directory rejected by S_ISREG check");

    /* Truncated buffers (0, 1, 16, 63 bytes) */
    CHECK(kira_elf_parse(base, 0U, &info) == KIRA_ELF_ERR_TRUNCATED, "0-byte buffer rejected");
    CHECK(kira_elf_parse(base, 4U, &info) == KIRA_ELF_ERR_TRUNCATED, "4-byte buffer rejected");
    CHECK(kira_elf_parse(base, 63U, &info) == KIRA_ELF_ERR_TRUNCATED, "63-byte buffer rejected");

    /* Bad magic */
    memcpy(mut, base, len);
    mut[0] = 0x00U;
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_MAGIC, "bad magic rejected");

    /* ELF32 class */
    memcpy(mut, base, len);
    mut[KIRA_ELF_EI_CLASS] = KIRA_ELF_CLASS32;
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_CLASS, "ELF32 class rejected");

    /* Invalid endianness */
    memcpy(mut, base, len);
    mut[KIRA_ELF_EI_DATA] = 3U;
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_DATA, "invalid EI_DATA rejected");

    /* Invalid ident version */
    memcpy(mut, base, len);
    mut[KIRA_ELF_EI_VERSION] = 2U;
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_VERSION, "invalid EI_VERSION rejected");

    /* Invalid e_ehsize */
    memcpy(mut, base, len);
    write_u16(mut + 52, 32U, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_HEADER, "small e_ehsize rejected");

    /* Invalid e_phentsize */
    memcpy(mut, base, len);
    write_u16(mut + 54, 40U, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_PHDR_TABLE, "small e_phentsize rejected");

    /* Program header table truncated mid-table */
    CHECK(kira_elf_parse(base, KIRA_ELF_EHDR_SIZE + 2 * KIRA_ELF_PHDR_SIZE, &info)
          == KIRA_ELF_ERR_PHDR_BOUNDS, "truncated phdr table rejected");

    /* Program header table offset integer overflow */
    memcpy(mut, base, len);
    write_u64(mut + 32, UINT64_MAX - 16ULL, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_PHDR_BOUNDS,
          "overflowing e_phoff rejected");

    /* Segment file range out of bounds (PT_LOAD p_filesz > file_size) */
    memcpy(mut, base, len);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 32, (uint64_t)len + 1ULL, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SEG_BOUNDS,
          "out-of-bounds PT_LOAD p_filesz rejected");

    /* Segment p_offset + p_filesz overflow */
    memcpy(mut, base, len);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 8, UINT64_MAX - 8ULL, false);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 32, 32ULL, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SEG_BOUNDS,
          "overflowing segment range rejected");

    /* PT_DYNAMIC p_offset + p_filesz overflow */
    memcpy(mut, base, len);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 2 * KIRA_ELF_PHDR_SIZE + 8, UINT64_MAX - 8ULL, false);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 2 * KIRA_ELF_PHDR_SIZE + 32, 32ULL, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SEG_BOUNDS,
          "overflowing PT_DYNAMIC range rejected");

    /* PT_LOAD p_filesz > p_memsz */
    memcpy(mut, base, len);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 40, 16ULL, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SEG_INVALID,
          "PT_LOAD p_filesz > p_memsz rejected");

    /* Unterminated PT_INTERP string */
    memcpy(mut, base, len);
    uint64_t interp_off = (uint64_t)(KIRA_ELF_EHDR_SIZE + 5U * KIRA_ELF_PHDR_SIZE);
    /* Overwrite NUL terminator at end of "/lib64/ld-linux-x86-64.so.2\0" */
    mut[interp_off + strlen("/lib64/ld-linux-x86-64.so.2")] = 'X';
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_INTERP,
          "unterminated PT_INTERP rejected");

    /* Out-of-bounds and overflowing section header table */
    memcpy(mut, base, len);
    write_u64(mut + 40, (uint64_t)len, false);
    write_u16(mut + 58, KIRA_ELF_SHDR_SIZE, false);
    write_u16(mut + 60, 2U, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SHDR_BOUNDS,
          "out-of-bounds section header table rejected");

    memcpy(mut, base, len);
    write_u64(mut + 40, UINT64_MAX - 16ULL, false);
    write_u16(mut + 58, KIRA_ELF_SHDR_SIZE, false);
    write_u16(mut + 60, 2U, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SHDR_BOUNDS,
          "overflowing e_shoff rejected");

    memcpy(mut, base, len);
    write_u64(mut + 40, 0ULL, false);
    write_u16(mut + 58, KIRA_ELF_SHDR_SIZE, false);
    write_u16(mut + 60, 1U, false);
    CHECK(kira_elf_parse(mut, len, &info) == KIRA_ELF_ERR_SHDR_BOUNDS,
          "zero e_shoff with e_shnum > 0 rejected");
}


static size_t build_16k_test_elf(uint8_t *buf,
                                 size_t cap,
                                 bool be,
                                 uint64_t load0_align,
                                 uint64_t load1_vaddr,
                                 uint64_t load1_memsz,
                                 uint64_t load1_align,
                                 bool include_relro,
                                 uint64_t relro_vaddr,
                                 uint64_t relro_memsz) {
    const uint16_t ph_num = include_relro ? 3U : 2U;
    const size_t ph_off   = KIRA_ELF_EHDR_SIZE;
    const size_t total    = ph_off + (size_t)ph_num * KIRA_ELF_PHDR_SIZE;
    if (total > cap) {
        return 0U;
    }
    memset(buf, 0, total);

    buf[0] = 0x7FU;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[KIRA_ELF_EI_CLASS]   = KIRA_ELF_CLASS64;
    buf[KIRA_ELF_EI_DATA]    = be ? KIRA_ELF_DATA2MSB : KIRA_ELF_DATA2LSB;
    buf[KIRA_ELF_EI_VERSION] = KIRA_ELF_EV_CURRENT;

    write_u16(buf + 16, KIRA_ELF_ET_DYN, be);
    write_u16(buf + 18, KIRA_ELF_EM_AARCH64, be);
    write_u32(buf + 20, KIRA_ELF_EV_CURRENT, be);
    write_u64(buf + 24, 0x400000ULL, be);
    write_u64(buf + 32, (uint64_t)ph_off, be);
    write_u16(buf + 52, KIRA_ELF_EHDR_SIZE, be);
    write_u16(buf + 54, KIRA_ELF_PHDR_SIZE, be);
    write_u16(buf + 56, ph_num, be);

    uint8_t *ph = buf + ph_off;
    /* PT_LOAD #0: R-X text segment */
    write_phdr(ph + 0 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_LOAD,
               KIRA_ELF_PF_R | KIRA_ELF_PF_X, 0ULL, 0x400000ULL,
               (uint64_t)total, 0x4000ULL, load0_align, be);
    /* PT_LOAD #1: RW- data segment */
    write_phdr(ph + 1 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_LOAD,
               KIRA_ELF_PF_R | KIRA_ELF_PF_W, 0ULL, load1_vaddr,
               0ULL, load1_memsz, load1_align, be);
    if (include_relro) {
        write_phdr(ph + 2 * KIRA_ELF_PHDR_SIZE, KIRA_ELF_PT_GNU_RELRO,
                   KIRA_ELF_PF_R, 0ULL, relro_vaddr,
                   0ULL, relro_memsz, 1ULL, be);
    }
    return total;
}

static void test_16k_compat_gate(void) {
    uint8_t buf[512];
    uint8_t mut[512];
    kira_elf_16k_report_t rep;

    /* 1. Valid 16 KiB aligned ELF64 with 16 KiB aligned PT_GNU_RELRO passes */
    size_t len = build_16k_test_elf(buf, sizeof(buf), false,
                                    16384ULL,
                                    0x404000ULL, 0x8000ULL, 65536ULL,
                                    true, 0x404000ULL, 0x4000ULL);
    CHECK(len > 0U, "16k valid ELF64 built");
    int rc = kira_elf_check_16k_compat_buf(buf, len, &rep);
    CHECK(rc == 0, "valid 16 KiB aligned ELF64 passes");
    CHECK(rep.is_elf64, "16k valid report marks is_elf64=true");
    CHECK(rep.load_16k_aligned, "16k valid report marks load_16k_aligned=true");
    CHECK(rep.relro_16k_safe, "16k valid report marks relro_16k_safe=true");
    CHECK(rep.pt_load_count == 2U, "16k valid report counts 2 PT_LOAD segments");
    CHECK(rep.min_load_align == 16384U, "16k valid report records min_load_align=16384");
    CHECK(rep.err_code == 0, "16k valid report err_code == 0");

    /* 1b. Same valid ELF64 via fd API (stored inside ./build, never /tmp) */
    const char *tmp_path = "./build/t_elf_16k_fixture.bin";
    int fd = open(tmp_path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(fd >= 0, "fixture file created in ./build");
    if (fd >= 0) {
        ssize_t w = write(fd, buf, len);
        CHECK(w == (ssize_t)len, "fixture file written completely");
        rc = kira_elf_check_16k_compat_fd(fd, &rep);
        CHECK(rc == 0, "kira_elf_check_16k_compat_fd passes on valid 16k ELF64");
        CHECK(rep.is_elf64 && rep.load_16k_aligned && rep.relro_16k_safe,
              "fd report fields match valid 16k ELF64");
        CHECK(rep.pt_load_count == 2U && rep.min_load_align == 16384U,
              "fd report records pt_load_count=2 and min_load_align=16384");
        close(fd);
        unlink(tmp_path);
    }

    /* 1c. Big-endian 16 KiB aligned ELF64 passes */
    len = build_16k_test_elf(buf, sizeof(buf), true,
                             16384ULL,
                             0x404000ULL, 0x8000ULL, 16384ULL,
                             true, 0x404000ULL, 0x4000ULL);
    CHECK(kira_elf_check_16k_compat_buf(buf, len, &rep) == 0,
          "big-endian valid 16 KiB aligned ELF64 passes");

    /* 1d. Unaligned RELRO end that does NOT share a 16 KiB page with writable non-RELRO PT_LOAD */
    len = build_16k_test_elf(buf, sizeof(buf), false,
                             16384ULL,
                             0x404000ULL, 0x1000ULL, 16384ULL,
                             true, 0x404000ULL, 0x1000ULL);
    rc = kira_elf_check_16k_compat_buf(buf, len, &rep);
    CHECK(rc == 0 && rep.relro_16k_safe,
          "RELRO ending at end of writable PT_LOAD without sharing 16k page passes");

    /* 2. 4 KiB PT_LOAD fails with -ENOEXEC */
    len = build_16k_test_elf(buf, sizeof(buf), false,
                             4096ULL,
                             0x404000ULL, 0x8000ULL, 16384ULL,
                             true, 0x404000ULL, 0x4000ULL);
    rc = kira_elf_check_16k_compat_buf(buf, len, &rep);
    CHECK(rc == -ENOEXEC, "4 KiB PT_LOAD fails with -ENOEXEC");
    CHECK(rep.is_elf64, "4 KiB PT_LOAD still detected as ELF64");
    CHECK(!rep.load_16k_aligned, "4 KiB PT_LOAD marks load_16k_aligned=false");
    CHECK(rep.relro_16k_safe, "4 KiB PT_LOAD with aligned RELRO keeps relro_16k_safe=true");
    CHECK(rep.min_load_align == 4096U, "4 KiB PT_LOAD reports min_load_align=4096");
    CHECK(rep.err_code == -ENOEXEC, "4 KiB PT_LOAD report err_code == -ENOEXEC");

    /* 3. Misaligned PT_GNU_RELRO sharing 16 KiB page with writable non-RELRO PT_LOAD fails */
    len = build_16k_test_elf(buf, sizeof(buf), false,
                             16384ULL,
                             0x404000ULL, 0x8000ULL, 16384ULL,
                             true, 0x404000ULL, 0x1000ULL);
    rc = kira_elf_check_16k_compat_buf(buf, len, &rep);
    CHECK(rc == -ENOEXEC, "misaligned PT_GNU_RELRO fails with -ENOEXEC");
    CHECK(rep.is_elf64, "misaligned RELRO detected as ELF64");
    CHECK(rep.load_16k_aligned, "misaligned RELRO keeps load_16k_aligned=true");
    CHECK(!rep.relro_16k_safe, "misaligned RELRO marks relro_16k_safe=false");
    CHECK(rep.err_code == -ENOEXEC, "misaligned RELRO report err_code == -ENOEXEC");

    /* 4. Hostile e_phoff integer overflow fails with -EBADMSG */
    len = build_16k_test_elf(buf, sizeof(buf), false,
                             16384ULL,
                             0x404000ULL, 0x8000ULL, 16384ULL,
                             true, 0x404000ULL, 0x4000ULL);
    memcpy(mut, buf, len);
    write_u64(mut + 32, UINT64_MAX - 16ULL, false);
    rc = kira_elf_check_16k_compat_buf(mut, len, &rep);
    CHECK(rc == -EBADMSG, "hostile e_phoff integer overflow fails with -EBADMSG");
    CHECK(rep.err_code == -EBADMSG, "hostile e_phoff report err_code == -EBADMSG");

    /* 5. Additional malformed / boundary checks */
    /* e_phnum > 256 */
    memcpy(mut, buf, len);
    write_u16(mut + 56, 257U, false);
    CHECK(kira_elf_check_16k_compat_buf(mut, len, &rep) == -EBADMSG,
          "e_phnum > 256 fails with -EBADMSG");

    /* e_phentsize < 56 */
    memcpy(mut, buf, len);
    write_u16(mut + 54, 48U, false);
    CHECK(kira_elf_check_16k_compat_buf(mut, len, &rep) == -EBADMSG,
          "e_phentsize < 56 fails with -EBADMSG");

    /* Truncated program header table */
    CHECK(kira_elf_check_16k_compat_buf(buf, KIRA_ELF_EHDR_SIZE + KIRA_ELF_PHDR_SIZE, &rep)
          == -EBADMSG, "truncated phdr table fails with -EBADMSG");

    /* ELF32 class */
    memcpy(mut, buf, len);
    mut[KIRA_ELF_EI_CLASS] = KIRA_ELF_CLASS32;
    rc = kira_elf_check_16k_compat_buf(mut, len, &rep);
    CHECK(rc == -EBADMSG && !rep.is_elf64, "ELF32 fails with -EBADMSG and is_elf64=false");

    /* Hostile RELRO vaddr + memsz overflow */
    memcpy(mut, buf, len);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 2 * KIRA_ELF_PHDR_SIZE + 16, UINT64_MAX - 16ULL, false);
    write_u64(mut + KIRA_ELF_EHDR_SIZE + 2 * KIRA_ELF_PHDR_SIZE + 40, 64ULL, false);
    CHECK(kira_elf_check_16k_compat_buf(mut, len, &rep) == -EBADMSG,
          "overflowing PT_GNU_RELRO vaddr+memsz fails with -EBADMSG");

    /* Invalid arguments */
    CHECK(kira_elf_check_16k_compat_buf(NULL, len, &rep) == -EINVAL, "NULL buf returns -EINVAL");
    CHECK(kira_elf_check_16k_compat_buf(buf, len, NULL) == -EINVAL, "NULL out returns -EINVAL");
    CHECK(kira_elf_check_16k_compat_fd(-1, &rep) == -EBADF, "negative fd returns -EBADF");
    CHECK(kira_elf_check_16k_compat_fd(0, NULL) == -EINVAL, "NULL out for fd returns -EINVAL");
}

int main(int argc, char **argv) {
    const char *self_path = (argc > 0 && argv != NULL && argv[0] != NULL)
                                ? argv[0]
                                : "./build/test_elf";

    test_real_binary(self_path, "self (test_elf)");

    char resolved_sh[PATH_MAX];
    if (realpath("/bin/sh", resolved_sh) != NULL) {
        test_real_binary(resolved_sh, resolved_sh);
        if (strcmp(resolved_sh, "/bin/sh") != 0) {
            kira_elf_info_t sym_info;
            CHECK(kira_elf_parse_file("/bin/sh", &sym_info) == KIRA_ELF_ERR_IO,
                  "symlink /bin/sh rejected by O_NOFOLLOW");
        }
    }

    test_synthetic_variants();
    test_malformed_and_truncated();
    test_16k_compat_gate();

    printf("\n=== KiraOS ELF64 Inspector Tests: %d passed, %d failed ===\n",
           g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
