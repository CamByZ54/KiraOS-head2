#include "kira_elf_dyn.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (i * 8)) & 0xffu);
    }
}

static void write_phdr(uint8_t *p,
                       uint32_t p_type,
                       uint32_t p_flags,
                       uint64_t p_offset,
                       uint64_t p_vaddr,
                       uint64_t p_filesz,
                       uint64_t p_memsz) {
    put_u32_le(p + 0, p_type);
    put_u32_le(p + 4, p_flags);
    put_u64_le(p + 8, p_offset);
    put_u64_le(p + 16, p_vaddr);
    put_u64_le(p + 24, p_vaddr); /* p_paddr */
    put_u64_le(p + 32, p_filesz);
    put_u64_le(p + 40, p_memsz);
    put_u64_le(p + 48, 0x1000u); /* p_align */
}

static void write_dyn(uint8_t *p, int64_t d_tag, uint64_t d_val) {
    put_u64_le(p + 0, (uint64_t)d_tag);
    put_u64_le(p + 8, d_val);
}

static void test_live_self_exe(void) {
    kira_elfdyn_info_t info;
    int rc = kira_elfdyn_parse_file("/proc/self/exe", &info);
    assert(rc == KIRA_ELFDYN_OK);

    /* A dynamically linked Linux binary must have PT_INTERP and PT_DYNAMIC */
    assert(info.has_interp);
    assert(info.interp[0] == '/');
    assert(strstr(info.interp, "ld-linux") != NULL || strstr(info.interp, "ld-musl") != NULL);

    assert(info.has_dynamic);
    assert(info.has_strtab);
    assert(info.needed_count >= 1);

    /* Verify libc is resolved via DT_STRTAB -> PT_LOAD translation */
    bool found_libc = false;
    for (size_t i = 0; i < info.needed_count; i++) {
        if (strstr(info.needed[i], "libc.so") != NULL) {
            found_libc = true;
            break;
        }
    }
    assert(found_libc);

    /* Standard Linux GCC binary has non-executable stack */
    assert(info.has_gnu_stack);
    assert(info.security.has_nx_stack);

    /* At least one PT_LOAD segment recorded */
    assert(info.load_seg_count >= 1);

    /* Non-regular file (directory) must be rejected */
    assert(kira_elfdyn_parse_file("/", &info) == KIRA_ELFDYN_ERR_IO);
}

static void test_synthetic_elf64(void) {
    /*
     * Build a minimal valid ELF64 PIE binary in memory with non-zero vaddr base
     * (0x400000) to thoroughly test PT_LOAD vaddr -> file-offset translation:
     *   0x000..0x03F : ELF64 header (64 bytes)
     *   0x040..0x157 : 5 program headers (5 * 56 = 280 bytes)
     *   0x180..0x19F : PT_INTERP string ("/lib/kira-ld.so.2\0")
     *   0x200..0x2FF : PT_DYNAMIC table (10 entries * 16 = 160 bytes)
     *   0x300..0x3FF : DT_STRTAB string table (mapped at vaddr 0x400300)
     */
    uint8_t img[1024];
    memset(img, 0, sizeof(img));

    const uint64_t base_vaddr = 0x400000u;
    const uint64_t phoff = 0x40u;
    const uint16_t phnum = 5u;
    const uint64_t interp_off = 0x180u;
    const uint64_t dyn_off = 0x200u;
    const uint64_t strtab_off = 0x300u;

    /* ELF64 Header */
    img[0] = 0x7fu;
    img[1] = 'E';
    img[2] = 'L';
    img[3] = 'F';
    img[4] = KIRA_ELFDYN_ELFCLASS64;
    img[5] = KIRA_ELFDYN_ELFDATA2LSB;
    img[6] = KIRA_ELFDYN_EV_CURRENT;
    put_u16_le(img + 16, KIRA_ELFDYN_ET_DYN);
    put_u16_le(img + 18, 62u); /* EM_X86_64 */
    put_u32_le(img + 20, KIRA_ELFDYN_EV_CURRENT);
    put_u64_le(img + 24, base_vaddr + 0x100u); /* e_entry */
    put_u64_le(img + 32, phoff);               /* e_phoff */
    put_u16_le(img + 52, 64u);                 /* e_ehsize */
    put_u16_le(img + 54, 56u);                 /* e_phentsize */
    put_u16_le(img + 56, phnum);               /* e_phnum */

    /* Interpreter string */
    const char *interp_str = "/lib/kira-ld.so.2";
    size_t interp_len = strlen(interp_str) + 1u;
    memcpy(img + interp_off, interp_str, interp_len);

    /* String table contents */
    uint8_t *st = img + strtab_off;
    size_t pos = 0;
    st[pos++] = '\0'; /* index 0: empty string */

    size_t off_libc = pos;
    memcpy(st + pos, "libc.so.6", 10u);
    pos += 10u;

    size_t off_libkira = pos;
    memcpy(st + pos, "libkira_rt.so.2", 16u);
    pos += 16u;

    size_t off_soname = pos;
    memcpy(st + pos, "kira_test_bin.so", 17u);
    pos += 17u;

    size_t off_rpath = pos;
    memcpy(st + pos, "/opt/kira/legacy", 17u);
    pos += 17u;

    size_t off_runpath = pos;
    memcpy(st + pos, "$ORIGIN/../lib:/usr/lib/kira", 29u);
    pos += 29u;

    /* Dynamic entries */
    uint8_t *dyn = img + dyn_off;
    size_t d = 0;
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_NEEDED, off_libc);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_NEEDED, off_libkira);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_SONAME, off_soname);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_RPATH, off_rpath);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_RUNPATH, off_runpath);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_STRTAB, base_vaddr + strtab_off);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_STRSZ, pos);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_FLAGS, KIRA_ELFDYN_DF_BIND_NOW);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_FLAGS_1,
              KIRA_ELFDYN_DF_1_NOW | KIRA_ELFDYN_DF_1_PIE);
    write_dyn(dyn + (d++) * 16u, KIRA_ELFDYN_DT_NULL, 0);
    uint64_t dyn_size = d * 16u;

    /* Program headers */
    uint8_t *ph = img + phoff;
    write_phdr(ph + 0 * 56u, KIRA_ELFDYN_PT_LOAD,
               KIRA_ELFDYN_PF_R | KIRA_ELFDYN_PF_X,
               0u, base_vaddr, sizeof(img), sizeof(img));
    write_phdr(ph + 1 * 56u, KIRA_ELFDYN_PT_INTERP,
               KIRA_ELFDYN_PF_R,
               interp_off, base_vaddr + interp_off, interp_len, interp_len);
    write_phdr(ph + 2 * 56u, KIRA_ELFDYN_PT_DYNAMIC,
               KIRA_ELFDYN_PF_R | KIRA_ELFDYN_PF_W,
               dyn_off, base_vaddr + dyn_off, dyn_size, dyn_size);
    write_phdr(ph + 3 * 56u, KIRA_ELFDYN_PT_GNU_RELRO,
               KIRA_ELFDYN_PF_R,
               dyn_off, base_vaddr + dyn_off, dyn_size, 0x1000u);
    write_phdr(ph + 4 * 56u, KIRA_ELFDYN_PT_GNU_STACK,
               KIRA_ELFDYN_PF_R | KIRA_ELFDYN_PF_W, /* no PF_X -> NX stack */
               0u, 0u, 0u, 0u);

    kira_elfdyn_info_t info;
    int rc = kira_elfdyn_parse_buf(img, sizeof(img), &info);
    assert(rc == KIRA_ELFDYN_OK);

    assert(info.e_type == KIRA_ELFDYN_ET_DYN);
    assert(strcmp(kira_elfdyn_etype_name(info.e_type), "ET_DYN") == 0);
    assert(strcmp(kira_elfdyn_machine_name(info.e_machine), "EM_X86_64") == 0);

    assert(info.has_interp);
    assert(strcmp(info.interp, "/lib/kira-ld.so.2") == 0);

    assert(info.has_dynamic);
    assert(info.has_strtab);
    assert(info.strtab_offset == strtab_off);
    assert(info.strtab_size == pos);

    assert(info.needed_count == 2u);
    assert(info.needed_total == 2u);
    assert(kira_elfdyn_has_needed(&info, "libc.so.6"));
    assert(kira_elfdyn_has_needed(&info, "libkira_rt.so.2"));
    assert(!kira_elfdyn_has_needed(&info, "libmissing.so"));

    assert(info.has_soname && strcmp(info.soname, "kira_test_bin.so") == 0);
    assert(info.has_rpath && strcmp(info.rpath, "/opt/kira/legacy") == 0);
    assert(info.has_runpath && strcmp(info.runpath, "$ORIGIN/../lib:/usr/lib/kira") == 0);

    /* Security hardening assertions */
    assert(info.security.is_pie);
    assert(info.security.has_relro);
    assert(info.security.has_bind_now);
    assert(info.security.has_nx_stack);
    assert(kira_elfdyn_relro_level(&info) == KIRA_ELFDYN_RELRO_FULL);

    /* Test truncated buffer rejection at multiple boundaries */
    kira_elfdyn_info_t bad;
    assert(kira_elfdyn_parse_buf(img, 16u, &bad) == KIRA_ELFDYN_ERR_TRUNCATED);
    assert(kira_elfdyn_parse_buf(img, 63u, &bad) == KIRA_ELFDYN_ERR_TRUNCATED);
    /* Truncated inside program header table */
    assert(kira_elfdyn_parse_buf(img, 128u, &bad) == KIRA_ELFDYN_ERR_PHDR_BOUNDS);
    /* Truncated inside PT_LOAD segment */
    assert(kira_elfdyn_parse_buf(img, 512u, &bad) == KIRA_ELFDYN_ERR_SEG_BOUNDS);
    /* Invalid args */
    assert(kira_elfdyn_parse_buf(NULL, 64u, &bad) == KIRA_ELFDYN_ERR_ARGS);

    /* Regression: overflowing e_phoff */
    uint8_t mut[1024];
    memcpy(mut, img, sizeof(img));
    put_u64_le(mut + 32, UINT64_MAX - 16u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_PHDR_BOUNDS);

    /* Regression: overflowing PT_LOAD p_offset + p_filesz */
    memcpy(mut, img, sizeof(img));
    put_u64_le(mut + phoff + 8, UINT64_MAX - 8u);
    put_u64_le(mut + phoff + 32, 32u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_SEG_BOUNDS);

    /* Regression: overflowing PT_LOAD p_vaddr + p_filesz */
    memcpy(mut, img, sizeof(img));
    put_u64_le(mut + phoff + 16, UINT64_MAX - 8u);
    put_u64_le(mut + phoff + 32, 32u);
    put_u64_le(mut + phoff + 40, 32u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_SEG_BOUNDS);

    /* Regression: PT_LOAD p_filesz > p_memsz */
    memcpy(mut, img, sizeof(img));
    put_u64_le(mut + phoff + 40, 16u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_SEG_BOUNDS);

    /* Regression: overflowing PT_DYNAMIC p_offset + p_filesz */
    memcpy(mut, img, sizeof(img));
    put_u64_le(mut + phoff + 2 * 56u + 8, UINT64_MAX - 8u);
    put_u64_le(mut + phoff + 2 * 56u + 32, 32u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_DYN_BOUNDS);

    /* Regression: unterminated string within DT_STRSZ (must not read past strtab_size) */
    memcpy(mut, img, sizeof(img));
    memset(mut + strtab_off, 'A', pos);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_STRTAB);

    /* Regression: DT_NEEDED offset out of bounds of DT_STRSZ */
    memcpy(mut, img, sizeof(img));
    write_dyn(mut + dyn_off, KIRA_ELFDYN_DT_NEEDED, pos + 10u);
    assert(kira_elfdyn_parse_buf(mut, sizeof(mut), &bad) == KIRA_ELFDYN_ERR_STRTAB);

    /* Bad magic */
    img[0] = 0x00u;
    assert(kira_elfdyn_parse_buf(img, sizeof(img), &bad) == KIRA_ELFDYN_ERR_MAGIC);
}

static uint64_t xorshift64_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void test_adversarial_replay(void) {
    uint8_t base[1024];
    memset(base, 0, sizeof(base));
    base[0] = 0x7fu; base[1] = 'E'; base[2] = 'L'; base[3] = 'F';
    base[4] = 2u; base[5] = 1u; base[6] = 1u;
    put_u16_le(base + 16, KIRA_ELFDYN_ET_DYN);
    put_u16_le(base + 18, 62u);
    put_u32_le(base + 20, 1u);
    put_u64_le(base + 32, 64u);
    put_u16_le(base + 52, 64u);
    put_u16_le(base + 54, 56u);
    put_u16_le(base + 56, 2u);

    /* PT_LOAD + PT_DYNAMIC */
    put_u32_le(base + 64, KIRA_ELFDYN_PT_LOAD);
    put_u32_le(base + 64 + 4, KIRA_ELFDYN_PF_R);
    put_u64_le(base + 64 + 32, 1024u);
    put_u64_le(base + 64 + 40, 1024u);

    put_u32_le(base + 120, KIRA_ELFDYN_PT_DYNAMIC);
    put_u64_le(base + 120 + 8, 256u);
    put_u64_le(base + 120 + 32, 64u);

    write_dyn(base + 256, KIRA_ELFDYN_DT_STRTAB, 512u);
    write_dyn(base + 272, KIRA_ELFDYN_DT_STRSZ, 64u);
    write_dyn(base + 288, KIRA_ELFDYN_DT_NEEDED, 1u);
    memcpy(base + 512, "\0libc.so.6\0", 11u);

    uint64_t rng = 0xD15EA5E123456789ULL;
    uint8_t mut[1024];
    kira_elfdyn_info_t out;
    for (int i = 0; i < 256; i++) {
        memcpy(mut, base, sizeof(mut));
        size_t flips = 1u + (size_t)(xorshift64_next(&rng) % 8u);
        for (size_t f = 0; f < flips; f++) {
            size_t idx = (size_t)(xorshift64_next(&rng) % sizeof(mut));
            mut[idx] ^= (uint8_t)(xorshift64_next(&rng) & 0xFFu);
        }
        size_t trunc_len = (size_t)(xorshift64_next(&rng) % (sizeof(mut) + 1u));
        int rc = kira_elfdyn_parse_buf(mut, trunc_len, &out);
        assert(rc == KIRA_ELFDYN_OK || rc < 0);
        if (rc == KIRA_ELFDYN_OK) {
            assert(out.needed_count <= KIRA_ELFDYN_MAX_NEEDED);
            assert(out.load_seg_count <= KIRA_ELFDYN_MAX_LOAD_SEGS);
        }
    }
}

int main(void) {
    test_live_self_exe();
    test_synthetic_elf64();
    test_adversarial_replay();

    printf("PASS: test_elf_dyn (live /proc/self/exe, synthetic ELF64 PT_DYNAMIC/DT_NEEDED/DT_RUNPATH/RELRO/PIE/NX, overflow & unterminated strtab rejection, 256 replayable fuzz cases)\n");
    return 0;
}
