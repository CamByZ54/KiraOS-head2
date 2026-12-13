#define _GNU_SOURCE
#include "kira_rescue16k.h"

#include <assert.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static void test_init_and_slot_normalization(void) {
    kira_rescue_state_t st;

    kira_rescue16k_init(&st, 'A');
    assert(st.active_slot == 'A');
    assert(!st.mlocked);
    assert(!st.tpm_present);
    assert(!st.pcr11_extended);
    assert(st.flip_count == 0U);
    assert(st.rejected_keys == 0U);

    kira_rescue16k_init(&st, 'b');
    assert(st.active_slot == 'B');

    kira_rescue16k_init(&st, 'B');
    assert(st.active_slot == 'B');

    /* Invalid slot defaults safely to 'A' */
    kira_rescue16k_init(&st, 'Z');
    assert(st.active_slot == 'A');

    /* NULL safety */
    kira_rescue16k_init(NULL, 'A');
}

static void test_lock_memory_container_safe(void) {
    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'A');

    /* Must not fail on EPERM/ENOMEM in unprivileged containers */
    assert(kira_rescue16k_lock_memory(&st) == 0);
    assert(kira_rescue16k_lock_memory(NULL) == -EINVAL);
}

static void test_cap_pcr11_missing_tpm(void) {
    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'A');

    int rc = kira_rescue16k_cap_pcr11(&st, "/tmp/kira_nonexistent_tpmrm0_test");
    assert(rc == 0);
    assert(!st.tpm_present);
    assert(!st.pcr11_extended);

    assert(kira_rescue16k_cap_pcr11(NULL, "/dev/tpmrm0") == -EINVAL);
}

static void run_mock_tpm_case(uint32_t tpm_rc_be, int expect_rc, bool expect_extended) {
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    assert(master >= 0);
    assert(grantpt(master) == 0);
    assert(unlockpt(master) == 0);

    const char *slave_path = ptsname(master);
    assert(slave_path != NULL);

    /* Configure raw mode on slave and hold open so master never sees spurious EIO hangup */
    int slave_cfg = open(slave_path, O_RDWR | O_NOCTTY);
    assert(slave_cfg >= 0);
    struct termios tio;
    assert(tcgetattr(slave_cfg, &tio) == 0);
    cfmakeraw(&tio);
    assert(tcsetattr(slave_cfg, TCSANOW, &tio) == 0);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(slave_cfg);
        uint8_t req[65];
        size_t got = 0;
        while (got < sizeof(req)) {
            ssize_t n = read(master, req + got, sizeof(req) - got);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                _exit(2);
            }
            got += (size_t)n;
        }

        /* Verify TPM2_PCR_Extend header + PCR-11 + SHA-256 */
        if (req[0] != 0x80 || req[1] != 0x02) _exit(3);
        if (req[6] != 0x00 || req[7] != 0x00 || req[8] != 0x01 || req[9] != 0x82) _exit(4);
        if (req[10] != 0x00 || req[11] != 0x00 || req[12] != 0x00 || req[13] != 0x0B) _exit(5);
        if (req[31] != 0x00 || req[32] != 0x0B) _exit(6);

        uint8_t resp[10] = {
            0x80, 0x02,
            0x00, 0x00, 0x00, 0x0A,
            (uint8_t)(tpm_rc_be >> 24),
            (uint8_t)((tpm_rc_be >> 16) & 0xFFU),
            (uint8_t)((tpm_rc_be >> 8) & 0xFFU),
            (uint8_t)(tpm_rc_be & 0xFFU)
        };
        if (write(master, resp, sizeof(resp)) != (ssize_t)sizeof(resp)) _exit(7);
        close(master);
        _exit(0);
    }

    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'A');
    int rc = kira_rescue16k_cap_pcr11(&st, slave_path);

    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    close(slave_cfg);
    close(master);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(rc == expect_rc);
    assert(st.tpm_present);
    assert(st.pcr11_extended == expect_extended);
}

static void test_cap_pcr11_mock_tpm_success_and_error(void) {
    run_mock_tpm_case(0x00000000U, 0, true);
    run_mock_tpm_case(0x00000101U, -EIO, false);
}

static void test_dispatch_key_strict_surface(void) {
    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'A');

    /* Valid keys in dry_run mode (never invokes reboot(2)) */
    assert(kira_rescue16k_dispatch_key(&st, 'F', true) == KIRA_RESCUE_KEY_FLIP_AB);
    assert(st.active_slot == 'B');
    assert(st.flip_count == 1U);

    assert(kira_rescue16k_dispatch_key(&st, 'f', true) == KIRA_RESCUE_KEY_FLIP_AB);
    assert(st.active_slot == 'A');
    assert(st.flip_count == 2U);

    assert(kira_rescue16k_dispatch_key(&st, 'R', true) == KIRA_RESCUE_KEY_REBOOT);
    assert(kira_rescue16k_dispatch_key(&st, 'r', true) == KIRA_RESCUE_KEY_REBOOT);
    assert(kira_rescue16k_dispatch_key(&st, 'P', true) == KIRA_RESCUE_KEY_POWEROFF);
    assert(kira_rescue16k_dispatch_key(&st, 'p', true) == KIRA_RESCUE_KEY_POWEROFF);
    assert(st.rejected_keys == 0U);

    /* Reject every non-F/R/P key (zero REPL/shell escape) */
    uint32_t expected_rejected = 0;
    for (int ch = -1; ch <= 255; ch++) {
        if (ch == 'F' || ch == 'f' || ch == 'R' || ch == 'r' || ch == 'P' || ch == 'p') {
            continue;
        }
        assert(kira_rescue16k_dispatch_key(&st, ch, true) == KIRA_RESCUE_KEY_NONE);
        expected_rejected++;
    }
    assert(st.rejected_keys == expected_rejected);
    assert(st.active_slot == 'A');
    assert(st.flip_count == 2U);

    assert(kira_rescue16k_dispatch_key(NULL, 'F', true) == KIRA_RESCUE_KEY_NONE);
}

static void test_format_status_json(void) {
    kira_rescue_state_t st;
    kira_rescue16k_init(&st, 'B');
    st.mlocked = true;
    st.tpm_present = true;
    st.pcr11_extended = true;
    st.flip_count = 3U;
    st.rejected_keys = 7U;

    char buf[256];
    int n = kira_rescue16k_format_status_json(&st, buf, sizeof(buf));
    assert(n > 0);
    assert((size_t)n == strlen(buf));
    assert(strstr(buf, "\"mlocked\":true") != NULL);
    assert(strstr(buf, "\"tpm_present\":true") != NULL);
    assert(strstr(buf, "\"pcr11_extended\":true") != NULL);
    assert(strstr(buf, "\"active_slot\":\"B\"") != NULL);
    assert(strstr(buf, "\"flip_count\":3") != NULL);
    assert(strstr(buf, "\"rejected_keys\":7") != NULL);
    assert(strstr(buf, "\"max_code_bytes\":16384") != NULL);

    /* Buffer too small */
    char tiny[16];
    assert(kira_rescue16k_format_status_json(&st, tiny, sizeof(tiny)) == -ENOSPC);
    assert(kira_rescue16k_format_status_json(NULL, buf, sizeof(buf)) == -EINVAL);
    assert(kira_rescue16k_format_status_json(&st, NULL, sizeof(buf)) == -EINVAL);
    assert(kira_rescue16k_format_status_json(&st, buf, 0U) == -EINVAL);
}

static void test_section_isolation_under_16k(void) {
    FILE *fp = fopen("/proc/self/exe", "rb");
    assert(fp != NULL);

    Elf64_Ehdr ehdr;
    assert(fread(&ehdr, sizeof(ehdr), 1, fp) == 1);
    assert(memcmp(ehdr.e_ident, ELFMAG, SELFMAG) == 0);
    assert(ehdr.e_ident[EI_CLASS] == ELFCLASS64);
    assert(ehdr.e_shnum > 0);
    assert(ehdr.e_shstrndx < ehdr.e_shnum);

    Elf64_Shdr *shdrs = calloc(ehdr.e_shnum, sizeof(Elf64_Shdr));
    assert(shdrs != NULL);
    assert(fseek(fp, (long)ehdr.e_shoff, SEEK_SET) == 0);
    assert(fread(shdrs, sizeof(Elf64_Shdr), ehdr.e_shnum, fp) == ehdr.e_shnum);

    Elf64_Shdr strtab_hdr = shdrs[ehdr.e_shstrndx];
    assert(strtab_hdr.sh_size > 0);
    char *shstrtab = malloc(strtab_hdr.sh_size);
    assert(shstrtab != NULL);
    assert(fseek(fp, (long)strtab_hdr.sh_offset, SEEK_SET) == 0);
    assert(fread(shstrtab, 1, strtab_hdr.sh_size, fp) == strtab_hdr.sh_size);

    bool found = false;
    size_t section_size = 0;
    uint64_t section_flags = 0;
    for (uint16_t i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_name < strtab_hdr.sh_size) {
            const char *name = &shstrtab[shdrs[i].sh_name];
            if (strcmp(name, ".kira_rescue") == 0) {
                found = true;
                section_size = (size_t)shdrs[i].sh_size;
                section_flags = (uint64_t)shdrs[i].sh_flags;
                break;
            }
        }
    }

    free(shstrtab);
    free(shdrs);
    fclose(fp);

    assert(found);
    assert((section_flags & (SHF_ALLOC | SHF_EXECINSTR)) == (SHF_ALLOC | SHF_EXECINSTR));
    assert(section_size > 0U);
    assert(section_size < KIRA_RESCUE_MAX_CODE_BYTES);
}

int main(void) {
    test_init_and_slot_normalization();
    test_lock_memory_container_safe();
    test_cap_pcr11_missing_tpm();
    test_cap_pcr11_mock_tpm_success_and_error();
    test_dispatch_key_strict_surface();
    test_format_status_json();
    test_section_isolation_under_16k();
    assert(kira_rescue16k_selftest() == 0);

    printf("test_rescue16k: ALL PASSED\n");
    return 0;
}
