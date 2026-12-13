#define _POSIX_C_SOURCE 200809L

#include "kira_dlc.h"
#include "kira_crypto.h"
#include "kira_ed25519.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static void put_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void write_file_exact(const char *path, const uint8_t *data, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    assert(fd >= 0);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        assert(n > 0);
        off += (size_t)n;
    }
    assert(close(fd) == 0);
}

static void make_signed_desc(kira_dlc_desc_t *desc,
                             const char *id,
                             uint32_t version,
                             const uint8_t *img,
                             size_t img_len,
                             const uint8_t seed[32],
                             const uint8_t pubkey[32]) {
    memset(desc, 0, sizeof(*desc));
    size_t id_len = strlen(id);
    assert(id_len < sizeof(desc->id));
    memcpy(desc->id, id, id_len + 1u);
    desc->version = version;
    desc->image_size = (uint64_t)img_len;
    kira_sha256(img, img_len, desc->sha256);

    uint8_t transcript[KIRA_DLC_TRANSCRIPT_MAX];
    size_t tlen = kira_dlc_build_transcript(desc, transcript, sizeof(transcript));
    assert(tlen > 0);
    kira_ed25519_sign(seed, pubkey, transcript, tlen, desc->sig);
}

static void make_signed_v2_desc(kira_dlc_v2_desc_t *desc,
                                const char *dlc_id,
                                uint64_t data_blocks,
                                uint64_t hash_offset,
                                uint32_t corruption_mode,
                                const uint8_t seed[32],
                                const uint8_t pubkey[32]) {
    memset(desc, 0, sizeof(*desc));
    desc->magic = KIRA_DLC_V2_MAGIC;
    desc->version = KIRA_DLC_V2_VERSION;
    size_t id_len = strlen(dlc_id);
    assert(id_len < sizeof(desc->dlc_id));
    memcpy(desc->dlc_id, dlc_id, id_len + 1u);
    desc->data_blocks = data_blocks;
    desc->hash_offset = hash_offset;
    desc->block_size = KIRA_DLC_V2_BLOCK_SIZE;
    desc->corruption_mode = corruption_mode;
    for (size_t i = 0; i < sizeof(desc->verity_root_hash); i++) {
        desc->verity_root_hash[i] = (uint8_t)(0xD0u + i);
    }

    uint8_t transcript[KIRA_DLC_V2_TRANSCRIPT_MAX];
    size_t tlen = kira_dlc_v2_build_transcript(desc, transcript, sizeof(transcript));
    assert(tlen > 0u);
    kira_ed25519_sign(seed, pubkey, transcript, tlen, desc->sig);
}

static void test_constants_and_mount_flags(void) {
    assert(KIRA_EROFS_MAGIC == 0xE0F5E1E2u);
    assert(KIRA_EROFS_SUPER_OFFSET == 1024u);

    kira_dlc_desc_t d;
    assert(sizeof(d.id) == 64u);
    assert(sizeof(d.version) == 4u);
    assert(sizeof(d.image_size) == 8u);
    assert(sizeof(d.sha256) == 32u);
    assert(sizeof(d.sig) == 64u);

    unsigned long flags = kira_dlc_mount_ro_flags();
    unsigned long expected = (unsigned long)(MS_RDONLY | MS_NOSUID | MS_NODEV);
    assert(flags == expected);
    assert((flags & MS_RDONLY) != 0u);
    assert((flags & MS_NOSUID) != 0u);
    assert((flags & MS_NODEV) != 0u);
}

static void test_transcript_validation(void) {
    kira_dlc_desc_t d1, d2;
    uint8_t b1[KIRA_DLC_TRANSCRIPT_MAX];
    uint8_t b2[KIRA_DLC_TRANSCRIPT_MAX];

    memset(&d1, 0x00, sizeof(d1));
    memset(&d2, 0xCC, sizeof(d2)); /* dirty trailing bytes after NUL in id */
    memcpy(d1.id, "dlc.voice.en", sizeof("dlc.voice.en"));
    memcpy(d2.id, "dlc.voice.en", sizeof("dlc.voice.en"));
    d1.version = d2.version = 7u;
    d1.image_size = d2.image_size = 4096u;
    memset(d1.sha256, 0x42, sizeof(d1.sha256));
    memset(d2.sha256, 0x42, sizeof(d2.sha256));

    size_t n1 = kira_dlc_build_transcript(&d1, b1, sizeof(b1));
    size_t n2 = kira_dlc_build_transcript(&d2, b2, sizeof(b2));
    assert(n1 > 0 && n1 == n2);
    assert(memcmp(b1, b2, n1) == 0);

    /* NULL / small buffer / empty id / unterminated id */
    assert(kira_dlc_build_transcript(NULL, b1, sizeof(b1)) == 0);
    assert(kira_dlc_build_transcript(&d1, NULL, sizeof(b1)) == 0);
    assert(kira_dlc_build_transcript(&d1, b1, n1 - 1u) == 0);

    d1.id[0] = '\0';
    assert(kira_dlc_build_transcript(&d1, b1, sizeof(b1)) == 0);

    memset(d1.id, 'A', sizeof(d1.id)); /* no NUL terminator */
    assert(kira_dlc_build_transcript(&d1, b1, sizeof(b1)) == 0);
}

static void test_valid_small_and_multichunk_images(void) {
    uint8_t seed[32];
    uint8_t pubkey[32];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x10u + i);
    }
    kira_ed25519_derive_public(seed, pubkey);

    /* 4096-byte image */
    uint8_t img4k[4096];
    memset(img4k, 0, sizeof(img4k));
    put_le32(img4k + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC);
    for (size_t i = 1028; i < sizeof(img4k); i++) {
        img4k[i] = (uint8_t)(i & 0xFFu);
    }

    const char *p4k = "./build/.test_dlc_4k.erofs";
    write_file_exact(p4k, img4k, sizeof(img4k));

    kira_dlc_desc_t desc;
    make_signed_desc(&desc, "dlc.core.4k", 1u, img4k, sizeof(img4k), seed, pubkey);
    assert(kira_dlc_verify_erofs(p4k, &desc, pubkey) == 0);
    assert(unlink(p4k) == 0);

    /* 20480-byte multi-chunk image (> 8192-byte read buffer) */
    size_t big_len = 20480u;
    uint8_t *img20k = (uint8_t *)calloc(1u, big_len);
    assert(img20k != NULL);
    put_le32(img20k + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC);
    for (size_t i = 2048; i < big_len; i++) {
        img20k[i] = (uint8_t)((i * 73u + 5u) & 0xFFu);
    }

    const char *p20k = "./build/.test_dlc_20k.erofs";
    write_file_exact(p20k, img20k, big_len);
    make_signed_desc(&desc, "dlc.models.20k", 42u, img20k, big_len, seed, pubkey);
    assert(kira_dlc_verify_erofs(p20k, &desc, pubkey) == 0);
    assert(unlink(p20k) == 0);
    free(img20k);
    kira_ed25519_memzero(seed, sizeof(seed));
}

static void test_security_and_failure_cases(void) {
    uint8_t seed[32], seed2[32];
    uint8_t pubkey[32], pubkey2[32], zero_pk[32];
    for (size_t i = 0; i < 32u; i++) {
        seed[i] = (uint8_t)(0x55u ^ (uint8_t)i);
        seed2[i] = (uint8_t)(0x99u ^ (uint8_t)i);
    }
    memset(zero_pk, 0, sizeof(zero_pk));
    kira_ed25519_derive_public(seed, pubkey);
    kira_ed25519_derive_public(seed2, pubkey2);

    uint8_t img[4096];
    memset(img, 0, sizeof(img));
    put_le32(img + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC);
    for (size_t i = 2048; i < sizeof(img); i++) {
        img[i] = (uint8_t)(i ^ 0xA5u);
    }

    const char *p = "./build/.test_dlc_sec.erofs";
    const char *psym = "./build/.test_dlc_sec_link.erofs";
    unlink(psym);
    write_file_exact(p, img, sizeof(img));

    kira_dlc_desc_t desc;
    make_signed_desc(&desc, "dlc.sec.test", 3u, img, sizeof(img), seed, pubkey);
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == 0);

    /* 1. Argument validation & missing file */
    assert(kira_dlc_verify_erofs(NULL, &desc, pubkey) == -EINVAL);
    assert(kira_dlc_verify_erofs("", &desc, pubkey) == -EINVAL);
    assert(kira_dlc_verify_erofs(p, NULL, pubkey) == -EINVAL);
    assert(kira_dlc_verify_erofs(p, &desc, NULL) == -EINVAL);
    assert(kira_dlc_verify_erofs("./build/.does_not_exist_dlc.erofs", &desc, pubkey) == -ENOENT);

    /* 2. Directory (non-regular file) rejected */
    assert(kira_dlc_verify_erofs("./build", &desc, pubkey) == -EINVAL);

    /* 3. Symlink rejected via O_NOFOLLOW */
    assert(symlink(".test_dlc_sec.erofs", psym) == 0);
    assert(kira_dlc_verify_erofs(psym, &desc, pubkey) == -ELOOP);
    assert(unlink(psym) == 0);

    /* 4. Wrong public key & all-zero public key rejected */
    assert(kira_dlc_verify_erofs(p, &desc, pubkey2) == -EBADMSG);
    assert(kira_dlc_verify_erofs(p, &desc, zero_pk) == -EBADMSG);

    /* 5. Flipped signature bit rejected */
    desc.sig[63] ^= 0x80u;
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EBADMSG);
    desc.sig[63] ^= 0x80u;

    /* 6. Tampered metadata (version / id) rejected */
    desc.version += 1u;
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EBADMSG);
    desc.version -= 1u;

    desc.id[0] = 'X';
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EBADMSG);
    desc.id[0] = 'd';

    /* 7. Image size mismatch rejected */
    desc.image_size = 4095u;
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EINVAL);
    desc.image_size = sizeof(img);

    /* 8. Image payload 1-bit tamper rejected (SHA-256 mismatch) */
    img[3000] ^= 0x01u;
    write_file_exact(p, img, sizeof(img));
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EBADMSG);
    img[3000] ^= 0x01u;

    /* 9. Big-endian / wrong EROFS magic rejected even when re-signed */
    img[KIRA_EROFS_SUPER_OFFSET + 0] = 0xE0u;
    img[KIRA_EROFS_SUPER_OFFSET + 1] = 0xF5u;
    img[KIRA_EROFS_SUPER_OFFSET + 2] = 0xE1u;
    img[KIRA_EROFS_SUPER_OFFSET + 3] = 0xE2u;
    write_file_exact(p, img, sizeof(img));
    make_signed_desc(&desc, "dlc.sec.be", 3u, img, sizeof(img), seed, pubkey);
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EBADMSG);

    /* 10. Undersized image (< 2048 bytes) rejected even with valid magic + sig */
    uint8_t tiny[1028];
    memset(tiny, 0, sizeof(tiny));
    put_le32(tiny + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC);
    write_file_exact(p, tiny, sizeof(tiny));
    make_signed_desc(&desc, "dlc.sec.tiny", 1u, tiny, sizeof(tiny), seed, pubkey);
    assert(kira_dlc_verify_erofs(p, &desc, pubkey) == -EINVAL);

    assert(unlink(p) == 0);
    kira_ed25519_memzero(seed, sizeof(seed));
    kira_ed25519_memzero(seed2, sizeof(seed2));
}

static void test_selftest(void) {
    assert(kira_dlc_selftest() == 0);
}

/* =========================================================================
 * K6a .kdlc v2 unit tests (RFC-W27-T1)
 * ========================================================================= */

static void test_v2_descriptor_validation_and_corrupt_eio(void) {
    assert(KIRA_DLC_V2_MAGIC == 0x4B444C32U);
    assert(KIRA_DLC_CORRUPT_EIO == 0U);

    uint8_t seed[32], seed2[32];
    uint8_t pubkey[32], pubkey2[32];
    for (size_t i = 0; i < 32u; i++) {
        seed[i] = (uint8_t)(0x31u + i);
        seed2[i] = (uint8_t)(0x77u ^ (uint8_t)i);
    }
    kira_ed25519_derive_public(seed, pubkey);
    kira_ed25519_derive_public(seed2, pubkey2);

    /* 1. Valid signed .kdlc v2 descriptor with KIRA_DLC_CORRUPT_EIO passes */
    kira_dlc_v2_desc_t desc;
    make_signed_v2_desc(&desc, "mesa-vulkan_24.2", 64u, 64u * 4096u,
                        KIRA_DLC_CORRUPT_EIO, seed, pubkey);
    assert(kira_dlc_v2_validate_desc(&desc, pubkey) == 0);

    /* 2. NULL arguments rejected */
    assert(kira_dlc_v2_validate_desc(NULL, pubkey) == -EINVAL);
    assert(kira_dlc_v2_validate_desc(&desc, NULL) == -EINVAL);

    /* 3. Wrong pubkey and flipped signature bit rejected */
    assert(kira_dlc_v2_validate_desc(&desc, pubkey2) == -EBADMSG);
    desc.sig[0] ^= 0x01u;
    assert(kira_dlc_v2_validate_desc(&desc, pubkey) == -EBADMSG);
    desc.sig[0] ^= 0x01u;

    /* 4. Tampered verity_root_hash rejected */
    desc.verity_root_hash[15] ^= 0x40u;
    assert(kira_dlc_v2_validate_desc(&desc, pubkey) == -EBADMSG);
    desc.verity_root_hash[15] ^= 0x40u;
    assert(kira_dlc_v2_validate_desc(&desc, pubkey) == 0);

    /* 5. MANDATORY: restart_on_corruption (corruption_mode != 0) rejected with -EPERM
     *    even when validly signed! */
    kira_dlc_v2_desc_t panic_desc;
    make_signed_v2_desc(&panic_desc, "mesa-vulkan_24.2", 64u, 64u * 4096u,
                        1U /* restart_on_corruption */, seed, pubkey);
    assert(kira_dlc_v2_validate_desc(&panic_desc, pubkey) == -EPERM);

    make_signed_v2_desc(&panic_desc, "mesa-vulkan_24.2", 64u, 64u * 4096u,
                        0xFFFFFFFFU, seed, pubkey);
    assert(kira_dlc_v2_validate_desc(&panic_desc, pubkey) == -EPERM);

    /* 6. Bad magic, bad version, bad block_size rejected */
    kira_dlc_v2_desc_t bad = desc;
    bad.magic = 0x4B444C31U;
    assert(kira_dlc_v2_validate_desc(&bad, pubkey) == -EINVAL);

    bad = desc;
    bad.version = 1U;
    assert(kira_dlc_v2_validate_desc(&bad, pubkey) == -EINVAL);

    bad = desc;
    bad.block_size = 512U;
    assert(kira_dlc_v2_validate_desc(&bad, pubkey) == -EINVAL);

    bad = desc;
    bad.hash_offset = 4096U; /* overlaps 64 data blocks */
    assert(kira_dlc_v2_validate_desc(&bad, pubkey) == -EINVAL);

    /* 7. Empty and unsafe dlc_id rejected (uppercase, slash, traversal, space) */
    const char *bad_ids[] = {
        "",
        "UpperCase",
        "bad/slash",
        "../escape",
        ".hidden",
        "a..b",
        "has space",
        "semi;colon"
    };
    for (size_t i = 0; i < sizeof(bad_ids) / sizeof(bad_ids[0]); i++) {
        bad = desc;
        memset(bad.dlc_id, 0, sizeof(bad.dlc_id));
        memcpy(bad.dlc_id, bad_ids[i], strlen(bad_ids[i]) + 1u);
        assert(kira_dlc_v2_validate_desc(&bad, pubkey) == -EINVAL);
    }

    kira_ed25519_memzero(seed, sizeof(seed));
    kira_ed25519_memzero(seed2, sizeof(seed2));
}

static void test_v2_policy_allowlist(void) {
    const char *policy =
        "# KiraOS DLC policy\n"
        "allow_other = [\"not.allowed\"]\n"
        "allow = [\"dlc.voice.en\", \"mesa-vulkan_24.2\"] # inline comment\n"
        "allow_id = ai_runtime.v2\n"
        "allow_id = \"codec.av1-hw\" # quoted line entry\n"
        "allow = [\n"
        "    \"steam.proton-9\",\n"
        "    # commented out: \"blocked.dlc\",\n"
        "    \"waydroid.img-14\"\n"
        "]\n";

    /* Explicitly allowlisted entries pass */
    assert(kira_dlc_policy_check(policy, "dlc.voice.en") == 0);
    assert(kira_dlc_policy_check(policy, "mesa-vulkan_24.2") == 0);
    assert(kira_dlc_policy_check(policy, "ai_runtime.v2") == 0);
    assert(kira_dlc_policy_check(policy, "codec.av1-hw") == 0);
    assert(kira_dlc_policy_check(policy, "steam.proton-9") == 0);
    assert(kira_dlc_policy_check(policy, "waydroid.img-14") == 0);

    /* Unlisted, commented, prefix-only, wrong-key, and invalid inputs fail with -EACCES */
    assert(kira_dlc_policy_check(policy, "not.allowed") == -EACCES);
    assert(kira_dlc_policy_check(policy, "blocked.dlc") == -EACCES);
    assert(kira_dlc_policy_check(policy, "dlc.voice") == -EACCES);
    assert(kira_dlc_policy_check(policy, "dlc.voice.en.extra") == -EACCES);
    assert(kira_dlc_policy_check(policy, "unknown.dlc") == -EACCES);
    assert(kira_dlc_policy_check(policy, "") == -EACCES);
    assert(kira_dlc_policy_check(policy, NULL) == -EACCES);
    assert(kira_dlc_policy_check(NULL, "dlc.voice.en") == -EACCES);
    assert(kira_dlc_policy_check("", "dlc.voice.en") == -EACCES);
}

static void test_v2_file_perms_truncation_guard(void) {
    /* Valid: root-owned, read-only, >= 4096 bytes */
    assert(kira_dlc_check_file_perms(0444U, 0U, 4096U) == 0);
    assert(kira_dlc_check_file_perms((uint32_t)(S_IFREG | 0400U), 0U, 65536U) == 0);

    /* Writable by owner, group, or other -> rejected to block truncation DoS */
    assert(kira_dlc_check_file_perms(0644U, 0U, 4096U) == -EACCES);
    assert(kira_dlc_check_file_perms(0464U, 0U, 4096U) == -EACCES);
    assert(kira_dlc_check_file_perms(0442U, 0U, 4096U) == -EACCES);
    assert(kira_dlc_check_file_perms((uint32_t)(S_IFREG | 0600U), 0U, 8192U) == -EACCES);

    /* Non-root owner -> rejected */
    assert(kira_dlc_check_file_perms(0444U, 1000U, 4096U) == -EACCES);

    /* Undersized (< 4096 bytes) -> rejected */
    assert(kira_dlc_check_file_perms(0444U, 0U, 4095U) == -EINVAL);
    assert(kira_dlc_check_file_perms(0444U, 0U, 0U) == -EINVAL);

    /* Non-regular file type when S_IFMT bits are present -> rejected */
    assert(kira_dlc_check_file_perms((uint32_t)(S_IFDIR | 0444U), 0U, 4096U) == -EINVAL);
}

static void test_v2_mount_slot_refcount_and_psi_unmount(void) {
    kira_dlc_mount_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    memcpy(slot.dlc_id, "mesa-vulkan_24.2", sizeof("mesa-vulkan_24.2"));
    slot.mounted = false;

    const uint64_t ttl_ns = 30ULL * 1000ULL * 1000ULL * 1000ULL; /* 30s */

    /* Unmounted slot cannot be acquired and should not unmount */
    assert(kira_dlc_ref_acquire(&slot) == -EINVAL);
    assert(kira_dlc_should_unmount(&slot, 100ULL, ttl_ns, true) == false);
    assert(kira_dlc_should_unmount(NULL, 100ULL, ttl_ns, true) == false);

    /* Mount and acquire two references */
    slot.mounted = true;
    assert(kira_dlc_ref_acquire(&slot) == 0);
    assert(kira_dlc_ref_acquire(&slot) == 0);
    assert(slot.refcount == 2U);

    /* Active refs block unmount even under PSI pressure or long elapsed time */
    assert(kira_dlc_should_unmount(&slot, ttl_ns * 10ULL, ttl_ns, true) == false);
    assert(kira_dlc_should_unmount(&slot, ttl_ns * 10ULL, ttl_ns, false) == false);

    /* Release first ref -> still 1 active ref, last_release_ns unchanged */
    assert(kira_dlc_ref_release(&slot, 1000ULL) == 0);
    assert(slot.refcount == 1U);
    assert(slot.last_release_ns == 0ULL);
    assert(kira_dlc_should_unmount(&slot, ttl_ns * 10ULL, ttl_ns, true) == false);

    /* Release second ref -> refcount 0, last_release_ns recorded */
    assert(kira_dlc_ref_release(&slot, 5000ULL) == 0);
    assert(slot.refcount == 0U);
    assert(slot.last_release_ns == 5000ULL);

    /* Extra release underflow guard */
    assert(kira_dlc_ref_release(&slot, 6000ULL) == -EINVAL);

    /* Before idle TTL without PSI pressure -> keep mounted */
    assert(kira_dlc_should_unmount(&slot, 5000ULL + ttl_ns - 1ULL, ttl_ns, false) == false);

    /* Clock skew (now_ns < last_release_ns) without PSI -> safe false */
    assert(kira_dlc_should_unmount(&slot, 4000ULL, ttl_ns, false) == false);

    /* Under PSI pressure with refcount == 0 -> immediate unmount */
    assert(kira_dlc_should_unmount(&slot, 5000ULL, ttl_ns, true) == true);

    /* At/after idle TTL without PSI pressure -> unmount */
    assert(kira_dlc_should_unmount(&slot, 5000ULL + ttl_ns, ttl_ns, false) == true);
    assert(kira_dlc_should_unmount(&slot, 5000ULL + ttl_ns + 100ULL, ttl_ns, false) == true);

    /* Refcount overflow guard */
    slot.refcount = UINT32_MAX;
    assert(kira_dlc_ref_acquire(&slot) == -EOVERFLOW);
}

int main(void) {
    test_constants_and_mount_flags();
    test_transcript_validation();
    test_valid_small_and_multichunk_images();
    test_security_and_failure_cases();
    test_selftest();
    test_v2_descriptor_validation_and_corrupt_eio();
    test_v2_policy_allowlist();
    test_v2_file_perms_truncation_guard();
    test_v2_mount_slot_refcount_and_psi_unmount();
    printf("PASS: test_dlc (all Z5 + K6a .kdlc v2 dm-verity DLC tests passed)\n");
    return 0;
}
