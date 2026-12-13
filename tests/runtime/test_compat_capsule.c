#define _GNU_SOURCE

#include "kira_compat_capsule.h"
#include "kira_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_tests_run++;                                                         \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            g_tests_failed++;                                                  \
        }                                                                      \
    } while (0)

static void make_signed_capsule(kira_compat_capsule_t *cap,
                                uint8_t pubkey_out[32])
{
    uint8_t seed[32];
    for (size_t i = 0U; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0xA5U + (uint8_t)(i * 11U));
    }
    kira_ed25519_derive_public(seed, pubkey_out);

    memset(cap, 0, sizeof(*cap));
    snprintf(cap->app_id, sizeof(cap->app_id), "org.kiraos.win32.sample");
    cap->version = 1U;
    cap->rule_count = 3U;

    cap->rules[0].kind = (uint32_t)KIRA_COMPAT_ERRNO_STUB;
    cap->rules[0].err_code = -ENOSYS;
    snprintf(cap->rules[0].key, sizeof(cap->rules[0].key), "fanotify_init");
    snprintf(cap->rules[0].value, sizeof(cap->rules[0].value), "deny_stub");

    cap->rules[1].kind = (uint32_t)KIRA_COMPAT_ENV_LOCK;
    cap->rules[1].err_code = 0;
    snprintf(cap->rules[1].key, sizeof(cap->rules[1].key), "VK_ICD_FILENAMES");
    snprintf(cap->rules[1].value, sizeof(cap->rules[1].value),
             "/usr/share/vulkan/icd.d/kira.json");

    cap->rules[2].kind = (uint32_t)KIRA_COMPAT_ADDFD_RO;
    cap->rules[2].err_code = 0;
    snprintf(cap->rules[2].key, sizeof(cap->rules[2].key), "stat");
    snprintf(cap->rules[2].value, sizeof(cap->rules[2].value), "/proc/self");

    uint8_t transcript[KIRA_COMPAT_TRANSCRIPT_MAX];
    size_t tlen = kira_compat_build_transcript(cap, transcript,
                                               sizeof(transcript));
    CHECK(tlen > KIRA_COMPAT_DOMAIN_SEP_LEN,
          "transcript builds with non-empty payload");

    kira_ed25519_sign(seed, pubkey_out, transcript, tlen, cap->sig);
    kira_ed25519_memzero(seed, sizeof(seed));
}

static void test_transcript_and_verify(void)
{
    kira_compat_capsule_t cap;
    uint8_t pubkey[32];
    make_signed_capsule(&cap, pubkey);

    /* Domain separator and size-query checks. */
    size_t req = kira_compat_build_transcript(&cap, NULL, 0U);
    CHECK(req > KIRA_COMPAT_DOMAIN_SEP_LEN, "size query returns required size");

    uint8_t buf[KIRA_COMPAT_TRANSCRIPT_MAX];
    size_t written = kira_compat_build_transcript(&cap, buf, sizeof(buf));
    CHECK(written == req, "written transcript matches queried size");
    CHECK(memcmp(buf, "KIRA-COMPAT-CAPSULE-V1\0", 23U) == 0,
          "transcript starts with exact domain separator including NUL");
    CHECK(kira_compat_build_transcript(&cap, buf, req - 1U) == 0U,
          "undersized output buffer rejected");
    CHECK(kira_compat_build_transcript(NULL, buf, sizeof(buf)) == 0U,
          "NULL capsule rejected by build_transcript");

    /* Valid capsule verifies cleanly. */
    CHECK(kira_compat_verify_capsule(&cap, pubkey) == 0,
          "valid Ed25519 signed capsule verifies");

    /* Tampering with any signed field must fail with -EBADMSG. */
    kira_compat_capsule_t mod = cap;
    mod.rules[0].err_code = -EACCES;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered rule err_code rejected");

    mod = cap;
    mod.rules[1].value[0] = 'X';
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered rule value rejected");

    mod = cap;
    mod.rules[2].kind = (uint32_t)KIRA_COMPAT_ENV_LOCK;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered rule kind rejected");

    mod = cap;
    mod.app_id[0] = 'Z';
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered app_id rejected");

    mod = cap;
    mod.version = 2U;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered version rejected");

    mod = cap;
    mod.sig[63] ^= 0x01U;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EBADMSG,
          "tampered signature rejected");

    uint8_t wrong_pk[32];
    memcpy(wrong_pk, pubkey, sizeof(wrong_pk));
    wrong_pk[0] ^= 0xFFU;
    CHECK(kira_compat_verify_capsule(&cap, wrong_pk) == -EBADMSG,
          "wrong public key rejected");

    uint8_t zero_pk[32];
    memset(zero_pk, 0, sizeof(zero_pk));
    CHECK(kira_compat_verify_capsule(&cap, zero_pk) == -EBADMSG,
          "all-zero public key rejected");

    /* Structural / bounds errors must fail with -EINVAL. */
    CHECK(kira_compat_verify_capsule(NULL, pubkey) == -EINVAL,
          "NULL cap returns -EINVAL");
    CHECK(kira_compat_verify_capsule(&cap, NULL) == -EINVAL,
          "NULL pubkey returns -EINVAL");

    mod = cap;
    mod.rule_count = 17U;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "rule_count > 16 returns -EINVAL");

    mod = cap;
    mod.version = 0U;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "version == 0 returns -EINVAL");

    mod = cap;
    mod.app_id[0] = '\0';
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "empty app_id returns -EINVAL");

    mod = cap;
    memset(mod.app_id, 'A', sizeof(mod.app_id));
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "unterminated app_id returns -EINVAL");

    mod = cap;
    mod.rules[0].kind = 99U;
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "unknown rule kind returns -EINVAL");

    mod = cap;
    mod.rules[0].key[0] = '\0';
    CHECK(kira_compat_verify_capsule(&mod, pubkey) == -EINVAL,
          "empty rule key returns -EINVAL");
}

static int g_valid_calls = 0;

static int mock_valid_always(int notif_fd, uint64_t notif_id)
{
    (void)notif_fd;
    (void)notif_id;
    g_valid_calls++;
    return 0;
}

static int mock_invalid_pre(int notif_fd, uint64_t notif_id)
{
    (void)notif_fd;
    (void)notif_id;
    g_valid_calls++;
    return -ENOENT;
}

static int mock_toctou_post(int notif_fd, uint64_t notif_id)
{
    (void)notif_fd;
    (void)notif_id;
    g_valid_calls++;
    return (g_valid_calls == 1) ? 0 : -ENOENT;
}

static void test_handle_addfd(void)
{
    int root_dirfd = open("/proc/self", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    CHECK(root_dirfd >= 0, "opened /proc/self as root_dirfd");
    if (root_dirfd < 0) {
        return;
    }

    int fd = -1;

    /* Valid relative path with always-valid notification predicate. */
    g_valid_calls = 0;
    int rc = kira_compat_handle_addfd(42, 0xCAFEULL, root_dirfd, "stat",
                                      mock_valid_always, &fd);
    CHECK(rc == 0 && fd >= 0 && g_valid_calls == 2,
          "valid handle_addfd checks pre+post and returns open fd");
    if (fd >= 0) {
        char sample[16];
        ssize_t n = read(fd, sample, sizeof(sample));
        CHECK(n > 0, "returned fd is readable");
        close(fd);
    }

    /* Path safety rejections -> -EACCES. */
    fd = 123;
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, NULL,
                                   mock_valid_always, &fd) == -EACCES &&
              fd == -1,
          "NULL rel_path rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "",
                                   mock_valid_always, &fd) == -EACCES,
          "empty rel_path rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "/etc/passwd",
                                   mock_valid_always, &fd) == -EACCES,
          "absolute path rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "..",
                                   mock_valid_always, &fd) == -EACCES,
          "'..' rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "../stat",
                                   mock_valid_always, &fd) == -EACCES,
          "'../stat' rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "sub/../stat",
                                   mock_valid_always, &fd) == -EACCES,
          "'sub/../stat' rejected with -EACCES");
    CHECK(kira_compat_handle_addfd(42, 1ULL, root_dirfd, "sub/..",
                                   mock_valid_always, &fd) == -EACCES,
          "'sub/..' rejected with -EACCES");

    /* Pre-open invalidation -> -ENOENT, only 1 check called. */
    g_valid_calls = 0;
    fd = -1;
    rc = kira_compat_handle_addfd(42, 2ULL, root_dirfd, "stat",
                                  mock_invalid_pre, &fd);
    CHECK(rc == -ENOENT && fd == -1 && g_valid_calls == 1,
          "pre-open invalidation fails fast with -ENOENT");

    /* Post-open TOCTOU invalidation -> -ENOENT, fd closed, 2 checks called. */
    g_valid_calls = 0;
    fd = -1;
    rc = kira_compat_handle_addfd(42, 3ULL, root_dirfd, "stat",
                                  mock_toctou_post, &fd);
    CHECK(rc == -ENOENT && fd == -1 && g_valid_calls == 2,
          "post-open TOCTOU invalidation closes fd and returns -ENOENT");

    /* Symlink beneath root_dirfd (/proc/self/exe) rejected with -ELOOP. */
    fd = -1;
    rc = kira_compat_handle_addfd(42, 4ULL, root_dirfd, "exe",
                                  mock_valid_always, &fd);
    CHECK(rc == -ELOOP && fd == -1,
          "symlink rejected with -ELOOP (RESOLVE_NO_SYMLINKS / O_NOFOLLOW)");

    /* Default ioctl validator with invalid notif_fd returns -EBADF. */
    fd = -1;
    rc = kira_compat_handle_addfd(-1, 5ULL, root_dirfd, "stat", NULL, &fd);
    CHECK(rc == -EBADF && fd == -1,
          "default SECCOMP_IOCTL_NOTIF_ID_VALID rejects bad notif_fd");

    close(root_dirfd);
}

/* ---- RFC-W27-T3 (N46): Kira-ActMap Zero-XML Sealed memfd tests ---- */

static void sign_actmap(kira_actmap_t *map, const uint8_t seed[32],
                        const uint8_t pubkey[32])
{
    uint8_t transcript[KIRA_ACTMAP_TRANSCRIPT_MAX];
    size_t tlen = kira_actmap_build_transcript(map, transcript,
                                               sizeof(transcript));
    CHECK(tlen > KIRA_ACTMAP_DOMAIN_SEP_LEN,
          "actmap transcript builds with non-empty payload");
    kira_ed25519_sign(seed, pubkey, transcript, tlen, map->sig);
    kira_ed25519_memzero(transcript, sizeof(transcript));
}

static void make_signed_actmap(kira_actmap_t *map, uint8_t seed_out[32],
                               uint8_t pubkey_out[32])
{
    for (size_t i = 0U; i < 32U; i++) {
        seed_out[i] = (uint8_t)(0x73U ^ (uint8_t)(i * 9U + 5U));
    }
    kira_ed25519_derive_public(seed_out, pubkey_out);

    memset(map, 0, sizeof(*map));
    snprintf(map->magic, sizeof(map->magic), "%s", KIRA_ACTMAP_MAGIC);
    map->version = 1U;
    map->target_kind = (uint32_t)KIRA_ACTMAP_PROTON_PE;
    map->epoch = 100ULL;
    map->entry_count = 2U;

    snprintf(map->entries[0].soname, sizeof(map->entries[0].soname),
             "d3d12.dll");
    snprintf(map->entries[0].resolved_path,
             sizeof(map->entries[0].resolved_path),
             "/usr/lib/kira/proton/vkd3d/d3d12.dll");
    for (size_t i = 0U; i < KIRA_ACTMAP_SHA256_SIZE; i++) {
        map->entries[0].sha256[i] = (uint8_t)(0x20U + i);
    }
    map->entries[0].flags = 0x01U;

    snprintf(map->entries[1].soname, sizeof(map->entries[1].soname),
             "dxgi.dll");
    snprintf(map->entries[1].resolved_path,
             sizeof(map->entries[1].resolved_path),
             "/usr/lib/kira/proton/dxvk/dxgi.dll");
    for (size_t i = 0U; i < KIRA_ACTMAP_SHA256_SIZE; i++) {
        map->entries[1].sha256[i] = (uint8_t)(0xA0U + i);
    }
    map->entries[1].flags = 0x03U;

    sign_actmap(map, seed_out, pubkey_out);
}

static void test_actmap_verify_and_seal(void)
{
    kira_actmap_t map;
    uint8_t seed[32];
    uint8_t pubkey[32];
    make_signed_actmap(&map, seed, pubkey);

    /* Transcript size query & buffer checks. */
    size_t req = kira_actmap_build_transcript(&map, NULL, 0U);
    CHECK(req > KIRA_ACTMAP_DOMAIN_SEP_LEN,
          "actmap size query returns required length");

    uint8_t buf[KIRA_ACTMAP_TRANSCRIPT_MAX];
    size_t written = kira_actmap_build_transcript(&map, buf, sizeof(buf));
    CHECK(written == req, "actmap written transcript matches queried size");
    CHECK(memcmp(buf, "KIRA-ACTMAP-V1\0", 15U) == 0,
          "actmap transcript starts with exact domain separator");
    CHECK(kira_actmap_build_transcript(&map, buf, req - 1U) == 0U,
          "actmap undersized transcript buffer rejected");
    CHECK(kira_actmap_build_transcript(NULL, buf, sizeof(buf)) == 0U,
          "actmap NULL map rejected by build_transcript");

    /* Happy path: verify, seal memfd, read back exact bytes, confirm EPERM on write. */
    int memfd = -1;
    int rc = kira_actmap_verify_and_seal_memfd(&map, pubkey, 100ULL, &memfd);
    CHECK(rc == 0 && memfd >= 0,
          "valid signed actmap verifies and produces sealed memfd");
    if (memfd >= 0) {
        kira_actmap_t readback;
        memset(&readback, 0, sizeof(readback));
        ssize_t n = read(memfd, &readback, sizeof(readback));
        CHECK(n == (ssize_t)sizeof(readback) &&
                  memcmp(&readback, &map, sizeof(map)) == 0,
              "sealed memfd is rewound to 0 and contains exact kira_actmap_t");

        int seals = fcntl(memfd, F_GET_SEALS);
        int expected_seals = F_SEAL_WRITE | F_SEAL_SHRINK |
                             F_SEAL_GROW | F_SEAL_SEAL;
        CHECK(seals >= 0 && (seals & expected_seals) == expected_seals,
              "sealed memfd carries WRITE|SHRINK|GROW|SEAL flags");

        uint8_t byte = 0x55U;
        errno = 0;
        ssize_t w = write(memfd, &byte, 1U);
        CHECK(w == -1 && errno == EPERM,
              "writing to sealed actmap memfd fails with EPERM");

        errno = 0;
        CHECK(ftruncate(memfd, 0) == -1 && errno == EPERM,
              "truncating sealed actmap memfd fails with EPERM");
        close(memfd);
    }

    /* Android PWA target kind also succeeds. */
    kira_actmap_t pwa = map;
    pwa.target_kind = (uint32_t)KIRA_ACTMAP_ANDROID_PWA;
    sign_actmap(&pwa, seed, pubkey);
    memfd = -1;
    rc = kira_actmap_verify_and_seal_memfd(&pwa, pubkey, 0ULL, &memfd);
    CHECK(rc == 0 && memfd >= 0, "KIRA_ACTMAP_ANDROID_PWA verifies and seals");
    if (memfd >= 0) {
        close(memfd);
    }

    /* NULL argument rejections -> -EINVAL. */
    memfd = 99;
    CHECK(kira_actmap_verify_and_seal_memfd(NULL, pubkey, 0ULL, &memfd) ==
                  -EINVAL &&
              memfd == -1,
          "NULL map returns -EINVAL and resets out_memfd");
    CHECK(kira_actmap_verify_and_seal_memfd(&map, NULL, 0ULL, &memfd) ==
              -EINVAL,
          "NULL pubkey returns -EINVAL");
    CHECK(kira_actmap_verify_and_seal_memfd(&map, pubkey, 0ULL, NULL) ==
              -EINVAL,
          "NULL out_memfd returns -EINVAL");

    /* Bad magic -> -EINVAL. */
    kira_actmap_t mod = map;
    snprintf(mod.magic, sizeof(mod.magic), "WRONG-MAGIC");
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "bad magic returns -EINVAL");

    mod = map;
    memset(mod.magic, 'K', sizeof(mod.magic));
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "unterminated magic returns -EINVAL");

    /* Invalid target_kind -> -EINVAL. */
    mod = map;
    mod.target_kind = 0U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "target_kind == 0 returns -EINVAL");

    mod = map;
    mod.target_kind = 99U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "unknown target_kind returns -EINVAL");

    /* Epoch rollback -> -EACCES. */
    CHECK(kira_actmap_verify_and_seal_memfd(&map, pubkey, 101ULL, &memfd) ==
              -EACCES,
          "epoch < min_epoch returns -EACCES");

    /* entry_count bounds (0 or > 16) -> -EINVAL. */
    mod = map;
    mod.entry_count = 0U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "entry_count == 0 returns -EINVAL");

    mod = map;
    mod.entry_count = 17U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EINVAL,
          "entry_count > 16 returns -EINVAL");

    /* Path traversal '..' and control chars -> -EACCES. */
    mod = map;
    snprintf(mod.entries[0].resolved_path, sizeof(mod.entries[0].resolved_path),
             "/usr/lib/../etc/passwd");
    sign_actmap(&mod, seed, pubkey);
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EACCES,
          "resolved_path containing '..' returns -EACCES");

    mod = map;
    snprintf(mod.entries[1].resolved_path, sizeof(mod.entries[1].resolved_path),
             "/usr/lib/kira/bad\npath.so");
    sign_actmap(&mod, seed, pubkey);
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EACCES,
          "resolved_path containing newline control char returns -EACCES");

    mod = map;
    snprintf(mod.entries[1].resolved_path, sizeof(mod.entries[1].resolved_path),
             "/usr/lib/kira/bad\x7f" "path.so");
    sign_actmap(&mod, seed, pubkey);
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EACCES,
          "resolved_path containing DEL (0x7F) returns -EACCES");

    /* Tampered fields / bad signature -> -EBADMSG. */
    mod = map;
    mod.entries[0].sha256[0] ^= 0x01U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EBADMSG,
          "tampered entry sha256 returns -EBADMSG");

    mod = map;
    mod.epoch = 101ULL;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EBADMSG,
          "tampered epoch returns -EBADMSG");

    mod = map;
    mod.sig[0] ^= 0x80U;
    CHECK(kira_actmap_verify_and_seal_memfd(&mod, pubkey, 0ULL, &memfd) ==
              -EBADMSG,
          "tampered signature returns -EBADMSG");

    uint8_t wrong_pk[32];
    memcpy(wrong_pk, pubkey, sizeof(wrong_pk));
    wrong_pk[31] ^= 0x01U;
    CHECK(kira_actmap_verify_and_seal_memfd(&map, wrong_pk, 0ULL, &memfd) ==
              -EBADMSG,
          "wrong pubkey returns -EBADMSG");

    kira_ed25519_memzero(seed, sizeof(seed));
}

int main(void)
{
    test_transcript_and_verify();
    test_handle_addfd();
    CHECK(kira_compat_selftest() == 0, "kira_compat_selftest passes");

    test_actmap_verify_and_seal();
    CHECK(kira_actmap_selftest() == 0, "kira_actmap_selftest passes");

    if (g_tests_failed == 0) {
        printf("PASS: test_compat_capsule (%d/%d assertions passed)\n",
               g_tests_run, g_tests_run);
        return 0;
    }

    fprintf(stderr, "FAIL: test_compat_capsule (%d/%d assertions failed)\n",
            g_tests_failed, g_tests_run);
    return 1;
}
