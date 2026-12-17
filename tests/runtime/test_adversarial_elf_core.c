#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "kira_elf_dyn.h"
#include "kira_elf_sym.h"
#include "kira_elf_reloc.h"
#include "kira_elf_ldso.h"
#include "kira_ebpf_elf.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Deterministic replayable PRNG (xorshift64) */
static uint64_t g_seed_state = 0x9E3779B97F4A7C15ULL;

static uint64_t next_u64(void) {
    uint64_t x = g_seed_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_seed_state = x;
    return x;
}

static void wr16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64_le(uint8_t *p, uint64_t v) {
    wr32_le(p + 0, (uint32_t)(v & 0xFFFFFFFFu));
    wr32_le(p + 4, (uint32_t)(v >> 32));
}

/* Build a minimal valid ELF64 image with 1 PT_LOAD, 1 PT_INTERP, 1 PT_DYNAMIC */
static size_t build_minimal_elf64(uint8_t *buf, size_t cap) {
    const size_t total = 512u;
    assert(cap >= total);
    memset(buf, 0, total);

    /* Elf64_Ehdr at 0..63 */
    buf[0] = 0x7Fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = KIRA_ELFDYN_ELFCLASS64;
    buf[5] = KIRA_ELFDYN_ELFDATA2LSB;
    buf[6] = KIRA_ELFDYN_EV_CURRENT;
    wr16_le(buf + 16, KIRA_ELFDYN_ET_DYN);
    wr16_le(buf + 18, 62u); /* EM_X86_64 */
    wr32_le(buf + 20, KIRA_ELFDYN_EV_CURRENT);
    wr64_le(buf + 24, 0x1000u); /* e_entry */
    wr64_le(buf + 32, 64u);     /* e_phoff */
    wr16_le(buf + 52, 64u);     /* e_ehsize */
    wr16_le(buf + 54, 56u);     /* e_phentsize */
    wr16_le(buf + 56, 3u);      /* e_phnum */

    /* Phdr[0]: PT_LOAD covering [0..512) at vaddr 0 */
    uint8_t *ph0 = buf + 64u;
    wr32_le(ph0 + 0,  KIRA_ELFDYN_PT_LOAD);
    wr32_le(ph0 + 4,  KIRA_ELFDYN_PF_R | KIRA_ELFDYN_PF_X);
    wr64_le(ph0 + 8,  0u);
    wr64_le(ph0 + 16, 0u);
    wr64_le(ph0 + 32, total);
    wr64_le(ph0 + 40, total);

    /* Phdr[1]: PT_INTERP at offset 256, size 28 */
    uint8_t *ph1 = buf + 64u + 56u;
    wr32_le(ph1 + 0,  KIRA_ELFDYN_PT_INTERP);
    wr32_le(ph1 + 4,  KIRA_ELFDYN_PF_R);
    wr64_le(ph1 + 8,  256u);
    wr64_le(ph1 + 16, 256u);
    wr64_le(ph1 + 32, 28u);
    wr64_le(ph1 + 40, 28u);
    memcpy(buf + 256u, "/lib64/ld-linux-x86-64.so.2", 28u);

    /* Phdr[2]: PT_DYNAMIC at offset 320, size 64 (4 entries) */
    uint8_t *ph2 = buf + 64u + 112u;
    wr32_le(ph2 + 0,  KIRA_ELFDYN_PT_DYNAMIC);
    wr32_le(ph2 + 4,  KIRA_ELFDYN_PF_R | KIRA_ELFDYN_PF_W);
    wr64_le(ph2 + 8,  320u);
    wr64_le(ph2 + 16, 320u);
    wr64_le(ph2 + 32, 64u);
    wr64_le(ph2 + 40, 64u);

    /* Dynstr at offset 400, size 32 */
    memcpy(buf + 400u, "\0libc.so.6\0", 11u);

    /* Dynamic entries at 320 */
    uint8_t *dyn = buf + 320u;
    wr64_le(dyn + 0,  KIRA_ELFDYN_DT_STRTAB); wr64_le(dyn + 8,  400u);
    wr64_le(dyn + 16, KIRA_ELFDYN_DT_STRSZ);  wr64_le(dyn + 24, 32u);
    wr64_le(dyn + 32, KIRA_ELFDYN_DT_NEEDED); wr64_le(dyn + 40, 1u);
    wr64_le(dyn + 48, KIRA_ELFDYN_DT_NULL);   wr64_le(dyn + 56, 0u);

    return total;
}

static void test_adversarial_elf_dyn(void) {
    kira_elfdyn_info_t *info = (kira_elfdyn_info_t *)calloc(1u, sizeof(*info));
    assert(info != NULL);

    uint8_t base[512];
    size_t len = build_minimal_elf64(base, sizeof(base));
    assert(kira_elfdyn_parse_buf(base, len, info) == KIRA_ELFDYN_OK);
    assert(info->has_interp);
    assert(kira_elfdyn_has_needed(info, "libc.so.6"));

    /* Truncated buffers */
    for (size_t t = 0; t < 64u; t += 7u) {
        assert(kira_elfdyn_parse_buf(base, t, info) == KIRA_ELFDYN_ERR_TRUNCATED);
    }

    /* Header corruption */
    uint8_t tmp[512];
    memcpy(tmp, base, len);
    tmp[0] = 0x00u;
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_MAGIC);

    memcpy(tmp, base, len);
    tmp[4] = 1u; /* ELFCLASS32 */
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_CLASS);

    memcpy(tmp, base, len);
    tmp[5] = 2u; /* ELFDATA2MSB */
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_DATA);

    memcpy(tmp, base, len);
    wr16_le(tmp + 54, 16u); /* e_phentsize < 56 */
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_HEADER);

    memcpy(tmp, base, len);
    wr64_le(tmp + 32, UINT64_MAX - 10u); /* e_phoff overflow */
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_PHDR_BOUNDS);

    /* PT_LOAD p_vaddr + p_memsz wraparound */
    memcpy(tmp, base, len);
    wr64_le(tmp + 64u + 16u, UINT64_MAX - 100u); /* p_vaddr */
    wr64_le(tmp + 64u + 40u, 200u);             /* p_memsz */
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_SEG_BOUNDS);

    /* Unterminated PT_INTERP */
    memcpy(tmp, base, len);
    memset(tmp + 256u, 'A', 28u);
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_SEG_BOUNDS);

    /* DT_STRSZ overflow */
    memcpy(tmp, base, len);
    wr64_le(tmp + 320u + 24u, UINT64_MAX);
    assert(kira_elfdyn_parse_buf(tmp, len, info) == KIRA_ELFDYN_ERR_STRTAB);

    /* Deterministic PRNG mutation fuzzing (500 iterations) */
    g_seed_state = 0x1122334455667788ULL;
    for (int i = 0; i < 500; i++) {
        memcpy(tmp, base, len);
        uint32_t muts = (uint32_t)(next_u64() % 6u) + 1u;
        for (uint32_t m = 0; m < muts; m++) {
            size_t idx = (size_t)(next_u64() % len);
            tmp[idx] = (uint8_t)(next_u64() & 0xFFu);
        }
        size_t fuzzed_len = (i % 5 == 0) ? (size_t)(next_u64() % len) : len;
        (void)kira_elfdyn_parse_buf(tmp, fuzzed_len, info);
    }

    free(info);
}

static void test_adversarial_elf_sym(void) {
    uint8_t small[8] = {0};
    kira_elfsym_sym_t sym;
    kira_elfsym_gnu_header_t gh;
    kira_elfsym_sysv_header_t sh;

    assert(kira_elfsym_decode_sym(small, 8u, &sym) == KIRA_ELFSYM_ERR_BOUNDS);
    assert(kira_elfsym_encode_sym(&sym, small, 8u) == KIRA_ELFSYM_ERR_BOUNDS);
    assert(kira_elfsym_parse_gnu_header(small, 8u, &gh) == KIRA_ELFSYM_ERR_BOUNDS);
    assert(kira_elfsym_parse_sysv_header(small, 4u, &sh) == KIRA_ELFSYM_ERR_BOUNDS);

    /* Overflowing bloom_size / nbuckets */
    uint8_t gh_buf[64];
    memset(gh_buf, 0, sizeof(gh_buf));
    wr32_le(gh_buf + 0, 1u);
    wr32_le(gh_buf + 4, 1u);
    wr32_le(gh_buf + 8, UINT32_MAX); /* bloom_size * 8 overflows or exceeds len */
    wr32_le(gh_buf + 12, 6u);

    uint8_t dynsym[48];
    memset(dynsym, 0, sizeof(dynsym));
    uint8_t dynstr[16] = "\0foo\0";

    kira_elfsym_view_t view = {
        .dynsym = dynsym, .dynsym_len = sizeof(dynsym),
        .dynstr = dynstr, .dynstr_len = sizeof(dynstr),
        .gnu_hash = gh_buf, .gnu_hash_len = sizeof(gh_buf),
        .sysv_hash = NULL, .sysv_hash_len = 0u
    };
    int rc = kira_elfsym_lookup(&view, "foo", NULL, NULL, NULL);
    assert(rc == KIRA_ELFSYM_ERR_BOUNDS || rc == KIRA_ELFSYM_ERR_OVERFLOW);

    /* Truncated gnu_hash dispatched via kira_elfsym_lookup */
    view.gnu_hash_len = 4u;
    assert(kira_elfsym_lookup(&view, "foo", NULL, NULL, NULL) == KIRA_ELFSYM_ERR_BOUNDS);

    /* Cyclic SysV DT_HASH chain must terminate with ERR_CORRUPT */
    uint8_t sysv_buf[32];
    memset(sysv_buf, 0, sizeof(sysv_buf));
    wr32_le(sysv_buf + 0, 1u); /* nbucket = 1 */
    wr32_le(sysv_buf + 4, 2u); /* nchain = 2 */
    wr32_le(sysv_buf + 8, 1u); /* bucket[0] = 1 */
    wr32_le(sysv_buf + 12, 0u);
    wr32_le(sysv_buf + 16, 1u); /* chain[1] = 1 (self-loop!) */

    view.gnu_hash = NULL;
    view.gnu_hash_len = 0u;
    view.sysv_hash = sysv_buf;
    view.sysv_hash_len = sizeof(sysv_buf);
    assert(kira_elfsym_lookup(&view, "foo", NULL, NULL, NULL) == KIRA_ELFSYM_ERR_CORRUPT);

    /* Deterministic PRNG fuzzing of GNU & SysV views (300 iterations) */
    g_seed_state = 0xCAFEBABE12345678ULL;
    uint8_t f_gnu[64];
    uint8_t f_sysv[64];
    uint8_t f_str[32];
    for (int i = 0; i < 300; i++) {
        for (size_t j = 0; j < sizeof(f_gnu); j++) f_gnu[j] = (uint8_t)next_u64();
        for (size_t j = 0; j < sizeof(f_sysv); j++) f_sysv[j] = (uint8_t)next_u64();
        for (size_t j = 0; j < sizeof(f_str); j++) f_str[j] = (uint8_t)next_u64();
        view.dynstr = f_str;
        view.dynstr_len = sizeof(f_str);
        view.gnu_hash = f_gnu;
        view.gnu_hash_len = (size_t)(next_u64() % sizeof(f_gnu));
        view.sysv_hash = NULL;
        view.sysv_hash_len = 0u;
        (void)kira_elfsym_lookup_gnu(&view, "target_sym", NULL, NULL, NULL);

        view.gnu_hash = NULL;
        view.sysv_hash = f_sysv;
        view.sysv_hash_len = (size_t)(next_u64() % sizeof(f_sysv));
        (void)kira_elfsym_lookup_sysv(&view, "target_sym", NULL, NULL, NULL);
    }
}

static int fail_sym_resolver(uint32_t sym_idx, uint64_t *out_addr, void *user) {
    (void)sym_idx;
    (void)out_addr;
    (void)user;
    return -1;
}

static int fixed_sym_resolver(uint32_t sym_idx, uint64_t *out_addr, void *user) {
    (void)sym_idx;
    *out_addr = *(const uint64_t *)user;
    return 0;
}

static void test_adversarial_elf_reloc(void) {
    uint8_t raw[24] = {0};
    kira_reloc_rela_t rela;
    assert(kira_reloc_decode_entry(raw, 23u, &rela) == KIRA_RELOC_ERR_TRUNCATED);
    assert(kira_reloc_encode_entry(&rela, raw, 12u) == KIRA_RELOC_ERR_TRUNCATED);

    uint8_t image[64];
    memset(image, 0, sizeof(image));
    assert(kira_reloc_apply_raw_table(image, sizeof(image), 0x1000u, raw, 25u,
                                      fail_sym_resolver, NULL, NULL) == KIRA_RELOC_ERR_ALIGN);

    /* Offset out of bounds */
    rela.r_offset = 60u;
    rela.r_info = kira_reloc_make_info(0u, KIRA_RELOC_X86_64_RELATIVE);
    rela.r_addend = 0;
    assert(kira_reloc_apply_one(image, sizeof(image), 0x1000u, &rela, NULL, NULL) == KIRA_RELOC_ERR_BOUNDS);

    /* Base + r_offset wraparound */
    rela.r_offset = 0u;
    assert(kira_reloc_apply_one(image, sizeof(image), UINT64_MAX - 2u, &rela, NULL, NULL) == KIRA_RELOC_ERR_OVERFLOW);

    /* 64-bit unsigned overflow on R_X86_64_64 */
    uint64_t sym_val = UINT64_MAX - 4u;
    rela.r_info = kira_reloc_make_info(1u, KIRA_RELOC_X86_64_64);
    rela.r_addend = 10;
    assert(kira_reloc_apply_one(image, sizeof(image), 0x1000u, &rela,
                                fixed_sym_resolver, &sym_val) == KIRA_RELOC_ERR_OVERFLOW);

    /* 32-bit signed overflow on R_X86_64_32S */
    sym_val = 0x80000000ULL;
    rela.r_info = kira_reloc_make_info(1u, KIRA_RELOC_X86_64_32S);
    rela.r_addend = 0;
    assert(kira_reloc_apply_one(image, sizeof(image), 0x1000u, &rela,
                                fixed_sym_resolver, &sym_val) == KIRA_RELOC_ERR_OVERFLOW);

    /* Deterministic PRNG fuzzing of raw 24-byte RELA entries (500 iterations) */
    g_seed_state = 0xDEADBEEFCAFE0001ULL;
    sym_val = 0x400000ULL;
    for (int i = 0; i < 500; i++) {
        for (size_t j = 0; j < sizeof(raw); j++) raw[j] = (uint8_t)next_u64();
        (void)kira_reloc_apply_raw_table(image, sizeof(image), 0x400000ULL,
                                         raw, sizeof(raw),
                                         fixed_sym_resolver, &sym_val, NULL);
    }
}

static bool always_true_probe(const char *path, void *ctx) {
    (void)path;
    (void)ctx;
    return true;
}

static void test_adversarial_elf_ldso(void) {
    kira_ldso_path_result_t res;

    /* Direct path traversal rejection */
    assert(kira_ldso_resolve_soname("..", NULL, NULL, "/opt/bin", false,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);
    assert(kira_ldso_resolve_soname(".", NULL, NULL, "/opt/bin", false,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);
    assert(kira_ldso_resolve_soname("../libevil.so", NULL, NULL, "/opt/bin", false,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);
    assert(kira_ldso_resolve_soname("/opt/app/../../etc/evil.so", NULL, NULL, "/opt/bin", false,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);

    /* Post-$ORIGIN expansion traversal rejection */
    assert(kira_ldso_resolve_soname("$ORIGIN/libfoo.so", NULL, NULL, "/opt/../etc", false,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);

    /* AT_SECURE must fail closed on $ORIGIN when origin_dir is relative */
    assert(kira_ldso_resolve_soname("$ORIGIN/libfoo.so", NULL, NULL, "rel/bin", true,
                                    always_true_probe, NULL, &res) == KIRA_LDSO_ERR_ARGS);

    /* Corrupted graph->dso_count > KIRA_LDSO_MAX_DSOS must be safely rejected */
    kira_ldso_graph_t *g = (kira_ldso_graph_t *)calloc(1u, sizeof(*g));
    assert(g != NULL);
    kira_ldso_graph_init(g);
    g->dso_count = KIRA_LDSO_MAX_DSOS + 5u;
    assert(kira_ldso_graph_find_dso(g, "libc.so.6") == -1);
    assert(!kira_ldso_graph_detect_cycle(g, NULL, 0u, NULL));

    int order[KIRA_LDSO_MAX_DSOS];
    size_t count = 0u;
    assert(kira_ldso_graph_compute_bfs_order(g, order, KIRA_LDSO_MAX_DSOS, &count) == KIRA_LDSO_ERR_ARGS);
    assert(kira_ldso_graph_compute_init_order(g, order, KIRA_LDSO_MAX_DSOS, &count) == KIRA_LDSO_ERR_ARGS);

    free(g);
}

static void test_adversarial_ebpf_elf(void) {
    kira_ebpf_verify_info_t vinfo;
    uint64_t ret = 0u;

    /* Empty & oversized programs */
    kira_ebpf_insn_t dummy = KIRA_EBPF_EXIT_INSN();
    assert(kira_ebpf_verify(&dummy, 0u, &vinfo) == KIRA_EBPF_ERR_PROG_LENGTH);
    assert(kira_ebpf_verify(&dummy, KIRA_EBPF_MAX_INSNS + 1u, &vinfo) == KIRA_EBPF_ERR_PROG_LENGTH);

    /* Backward jump & jump OOB */
    kira_ebpf_insn_t bad_jmp[2] = {
        KIRA_EBPF_JMP_A(-1),
        KIRA_EBPF_EXIT_INSN()
    };
    assert(kira_ebpf_verify(bad_jmp, 2u, &vinfo) == KIRA_EBPF_ERR_BACKWARD_JUMP);

    bad_jmp[0] = KIRA_EBPF_JMP_A(5);
    assert(kira_ebpf_verify(bad_jmp, 2u, &vinfo) == KIRA_EBPF_ERR_JUMP_OOB);

    /* Write to read-only R10 */
    kira_ebpf_insn_t ro_fp[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_MOV, KIRA_EBPF_REG_10, 42),
        KIRA_EBPF_EXIT_INSN()
    };
    assert(kira_ebpf_verify(ro_fp, 2u, &vinfo) == KIRA_EBPF_ERR_RO_FRAME_PTR);

    /* Divide by zero & invalid shift */
    kira_ebpf_insn_t div0[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_DIV, KIRA_EBPF_REG_0, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    assert(kira_ebpf_verify(div0, 2u, &vinfo) == KIRA_EBPF_ERR_DIV_BY_ZERO);

    kira_ebpf_insn_t sh_oob[2] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_LSH, KIRA_EBPF_REG_0, 64),
        KIRA_EBPF_EXIT_INSN()
    };
    assert(kira_ebpf_verify(sh_oob, 2u, &vinfo) == KIRA_EBPF_ERR_INVALID_SHIFT);

    /* Context pointer offset overflow in interpreter */
    uint8_t ctx[16] = {0};
    kira_ebpf_insn_t ctx_ovf[3] = {
        KIRA_EBPF_ALU64_IMM(KIRA_EBPF_ADD, KIRA_EBPF_REG_1, INT32_MAX),
        KIRA_EBPF_LDX_MEM(KIRA_EBPF_W, KIRA_EBPF_REG_0, KIRA_EBPF_REG_1, 0),
        KIRA_EBPF_EXIT_INSN()
    };
    assert(kira_ebpf_exec(ctx_ovf, 3u, ctx, sizeof(ctx), &ret, NULL) == KIRA_EBPF_ERR_OOB_MEM);

    /* Deterministic PRNG fuzzing of eBPF instruction streams (500 iterations) */
    g_seed_state = 0xFEEDFACE0000BEEFULL;
    kira_ebpf_insn_t prog[16];
    for (int i = 0; i < 500; i++) {
        size_t n = (size_t)(next_u64() % 15u) + 1u;
        for (size_t k = 0; k < n; k++) {
            uint64_t r = next_u64();
            memcpy(&prog[k], &r, sizeof(prog[k]));
        }
        (void)kira_ebpf_verify(prog, n, &vinfo);
        (void)kira_ebpf_exec(prog, n, ctx, sizeof(ctx), &ret, NULL);
    }
}

static void test_adversarial_elf_dyn_path_security(void) {
    kira_elfdyn_info_t info;

    /* Reject '..' path traversal segments */
    assert(kira_elfdyn_parse_file("..", &info) == KIRA_ELFDYN_ERR_ARGS);
    assert(kira_elfdyn_parse_file("../proc/self/exe", &info) == KIRA_ELFDYN_ERR_ARGS);
    assert(kira_elfdyn_parse_file("/tmp/../proc/self/exe", &info) == KIRA_ELFDYN_ERR_ARGS);
    assert(kira_elfdyn_parse_file("/tmp/foo/..", &info) == KIRA_ELFDYN_ERR_ARGS);

    /* Reject non-/proc/self/exe symlinks via O_NOFOLLOW */
    char link_path[128];
    snprintf(link_path, sizeof(link_path), "/tmp/kira_test_elfdyn_sym_%ld", (long)getpid());
    (void)unlink(link_path);
    if (symlink("/proc/self/exe", link_path) == 0) {
        assert(kira_elfdyn_parse_file(link_path, &info) == KIRA_ELFDYN_ERR_IO);
        (void)unlink(link_path);
    }
}

int main(void) {
    test_adversarial_elf_dyn();
    test_adversarial_elf_dyn_path_security();
    test_adversarial_elf_sym();
    test_adversarial_elf_reloc();
    test_adversarial_elf_ldso();
    test_adversarial_ebpf_elf();

    printf("PASS: test_adversarial_elf_core (all 5 ELF/eBPF core modules, deterministic fuzz + adversarial bounds/overflow/traversal checks)\n");
    return 0;
}
