#define _POSIX_C_SOURCE 200809L

#include "kira_dlc.h"
#include "kira_crypto.h"
#include "kira_ed25519.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

static const char KIRA_DLC_DOMAIN[] = "KIRA-DLC-EROFS-V1";
static const char KIRA_DLC_V2_DOMAIN[] = "KIRA-DLC-V2";

static void put_le32(uint8_t out[4], uint32_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_le64(uint8_t out[8], uint64_t v) {
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
    out[2] = (uint8_t)((v >> 16) & 0xFFu);
    out[3] = (uint8_t)((v >> 24) & 0xFFu);
    out[4] = (uint8_t)((v >> 32) & 0xFFu);
    out[5] = (uint8_t)((v >> 40) & 0xFFu);
    out[6] = (uint8_t)((v >> 48) & 0xFFu);
    out[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static uint32_t get_le32(const uint8_t in[4]) {
    return ((uint32_t)in[0]) |
           ((uint32_t)in[1] << 8) |
           ((uint32_t)in[2] << 16) |
           ((uint32_t)in[3] << 24);
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        off += (size_t)n;
    }
    return 0;
}

size_t kira_dlc_build_transcript(const kira_dlc_desc_t *desc,
                                 uint8_t *out_buf, size_t out_cap) {
    if (desc == NULL || out_buf == NULL) {
        return 0;
    }

    size_t id_len = strnlen(desc->id, sizeof(desc->id));
    if (id_len == 0 || id_len >= sizeof(desc->id)) {
        return 0;
    }

    const size_t domain_len = sizeof(KIRA_DLC_DOMAIN); /* includes NUL (18 bytes) */
    const size_t total_len = domain_len + 4u + id_len + 4u + 8u + KIRA_SHA256_DIGEST_SIZE;
    if (out_cap < total_len) {
        return 0;
    }

    size_t pos = 0;
    memcpy(out_buf + pos, KIRA_DLC_DOMAIN, domain_len);
    pos += domain_len;

    put_le32(out_buf + pos, (uint32_t)id_len);
    pos += 4u;

    memcpy(out_buf + pos, desc->id, id_len);
    pos += id_len;

    put_le32(out_buf + pos, desc->version);
    pos += 4u;

    put_le64(out_buf + pos, desc->image_size);
    pos += 8u;

    memcpy(out_buf + pos, desc->sha256, KIRA_SHA256_DIGEST_SIZE);
    pos += KIRA_SHA256_DIGEST_SIZE;

    return pos;
}

int kira_dlc_verify_erofs(const char *img_path,
                          const kira_dlc_desc_t *desc,
                          const uint8_t pubkey[32]) {
    if (img_path == NULL || img_path[0] == '\0' || desc == NULL || pubkey == NULL) {
        return -EINVAL;
    }
    if (desc->image_size < KIRA_DLC_MIN_IMAGE_SIZE) {
        return -EINVAL;
    }

    uint8_t transcript[KIRA_DLC_TRANSCRIPT_MAX];
    size_t transcript_len = kira_dlc_build_transcript(desc, transcript, sizeof(transcript));
    if (transcript_len == 0) {
        return -EINVAL;
    }

    int fd = open(img_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        return err > 0 ? -err : -EIO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return err > 0 ? -err : -EIO;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (st.st_size < (off_t)KIRA_DLC_MIN_IMAGE_SIZE) {
        close(fd);
        return -EINVAL;
    }
    if ((uint64_t)st.st_size != desc->image_size) {
        close(fd);
        return -EINVAL;
    }

    kira_sha256_ctx_t sha_ctx;
    kira_sha256_init(&sha_ctx);

    uint8_t buf[8192];
    uint8_t magic_bytes[4] = {0, 0, 0, 0};
    unsigned int magic_mask = 0u;
    uint64_t total_read = 0u;

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return err > 0 ? -err : -EIO;
        }
        if (n == 0) {
            break;
        }

        uint64_t chunk_start = total_read;
        uint64_t chunk_len = (uint64_t)n;
        if (chunk_len > desc->image_size - total_read) {
            close(fd);
            return -EIO;
        }

        /* Capture the 4-byte EROFS magic from the exact hashed byte stream (TOCTOU-safe). */
        uint64_t magic_start = (uint64_t)KIRA_EROFS_SUPER_OFFSET;
        uint64_t magic_end = magic_start + 4u;
        uint64_t chunk_end = chunk_start + chunk_len;
        if (chunk_end > magic_start && chunk_start < magic_end) {
            uint64_t ov_start = chunk_start > magic_start ? chunk_start : magic_start;
            uint64_t ov_end = chunk_end < magic_end ? chunk_end : magic_end;
            for (uint64_t pos = ov_start; pos < ov_end; pos++) {
                uint64_t m_idx = pos - magic_start;
                magic_bytes[m_idx] = buf[pos - chunk_start];
                magic_mask |= (1u << m_idx);
            }
        }

        kira_sha256_update(&sha_ctx, buf, (size_t)n);
        total_read += chunk_len;
    }

    close(fd);

    if (total_read != desc->image_size || magic_mask != 0x0Fu) {
        return -EIO;
    }

    if (get_le32(magic_bytes) != KIRA_EROFS_MAGIC) {
        return -EBADMSG;
    }

    uint8_t computed_sha[KIRA_SHA256_DIGEST_SIZE];
    kira_sha256_final(&sha_ctx, computed_sha);

    if (kira_ct_memcmp(computed_sha, desc->sha256, KIRA_SHA256_DIGEST_SIZE) != 0) {
        return -EBADMSG;
    }

    if (kira_ed25519_verify(pubkey, transcript, transcript_len, desc->sig) != 1) {
        return -EBADMSG;
    }

    return 0;
}

unsigned long kira_dlc_mount_ro_flags(void) {
    return (unsigned long)(MS_RDONLY | MS_NOSUID | MS_NODEV);
}

int kira_dlc_selftest(void) {
    uint8_t img[4096];
    memset(img, 0, sizeof(img));
    put_le32(img + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC);
    for (size_t i = 2048; i < sizeof(img); i++) {
        img[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }

    char path[128];
    int fd = -1;
    memcpy(path, "./build/.kira_dlc_selftest_XXXXXX", sizeof("./build/.kira_dlc_selftest_XXXXXX"));
    fd = mkstemp(path);
    if (fd < 0) {
        memcpy(path, "/tmp/kira_dlc_selftest_XXXXXX", sizeof("/tmp/kira_dlc_selftest_XXXXXX"));
        fd = mkstemp(path);
        if (fd < 0) {
            return -errno;
        }
    }

    int rc = write_all_fd(fd, img, sizeof(img));
    close(fd);
    if (rc != 0) {
        unlink(path);
        return rc;
    }

    uint8_t seed[KIRA_ED25519_SEED_SIZE];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 11u + 3u));
    }
    uint8_t pubkey[KIRA_ED25519_PUBLIC_KEY_SIZE];
    kira_ed25519_derive_public(seed, pubkey);

    kira_dlc_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    memcpy(desc.id, "kira.dlc.selftest", sizeof("kira.dlc.selftest"));
    desc.version = 1u;
    desc.image_size = (uint64_t)sizeof(img);
    kira_sha256(img, sizeof(img), desc.sha256);

    uint8_t transcript[KIRA_DLC_TRANSCRIPT_MAX];
    size_t tlen = kira_dlc_build_transcript(&desc, transcript, sizeof(transcript));
    if (tlen == 0) {
        kira_ed25519_memzero(seed, sizeof(seed));
        unlink(path);
        return -EINVAL;
    }
    kira_ed25519_sign(seed, pubkey, transcript, tlen, desc.sig);

    /* 1. Valid signed EROFS image must pass */
    rc = kira_dlc_verify_erofs(path, &desc, pubkey);
    if (rc != 0) {
        kira_ed25519_memzero(seed, sizeof(seed));
        unlink(path);
        return rc;
    }

    /* 2. Flipped signature bit must fail */
    desc.sig[0] ^= 0x01u;
    int bad_sig_rc = kira_dlc_verify_erofs(path, &desc, pubkey);
    desc.sig[0] ^= 0x01u;
    if (bad_sig_rc == 0) {
        kira_ed25519_memzero(seed, sizeof(seed));
        unlink(path);
        return -EFAULT;
    }

    /* 3. Bad EROFS magic (even with re-hashed & re-signed descriptor) must fail */
    put_le32(img + KIRA_EROFS_SUPER_OFFSET, KIRA_EROFS_MAGIC ^ 0xFFFFFFFFu);
    fd = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        int err = errno;
        kira_ed25519_memzero(seed, sizeof(seed));
        unlink(path);
        return err > 0 ? -err : -EIO;
    }
    rc = write_all_fd(fd, img, sizeof(img));
    close(fd);
    if (rc != 0) {
        kira_ed25519_memzero(seed, sizeof(seed));
        unlink(path);
        return rc;
    }

    kira_sha256(img, sizeof(img), desc.sha256);
    tlen = kira_dlc_build_transcript(&desc, transcript, sizeof(transcript));
    kira_ed25519_sign(seed, pubkey, transcript, tlen, desc.sig);

    int bad_magic_rc = kira_dlc_verify_erofs(path, &desc, pubkey);
    kira_ed25519_memzero(seed, sizeof(seed));
    unlink(path);

    if (bad_magic_rc == 0) {
        return -EFAULT;
    }

    return 0;
}

/* =========================================================================
 * K6a .kdlc v2 dm-verity EROFS, Policy Allowlist & -EIO Fail-Safe (RFC-W27-T1)
 * ========================================================================= */

static bool dlc_id_is_valid(const char *id, size_t max_buf_len, size_t *out_len) {
    if (id == NULL || max_buf_len == 0u) {
        return false;
    }
    size_t len = strnlen(id, max_buf_len);
    if (len == 0u || len >= max_buf_len) {
        return false;
    }
    if (id[0] == '.') {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) {
            return false;
        }
        if (c == '.' && i > 0u && id[i - 1u] == '.') {
            return false;
        }
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return true;
}

size_t kira_dlc_v2_build_transcript(const kira_dlc_v2_desc_t *desc,
                                    uint8_t *out_buf, size_t out_cap) {
    if (desc == NULL || out_buf == NULL) {
        return 0u;
    }

    size_t id_len = 0u;
    if (!dlc_id_is_valid(desc->dlc_id, sizeof(desc->dlc_id), &id_len)) {
        return 0u;
    }

    const size_t domain_len = sizeof(KIRA_DLC_V2_DOMAIN); /* "KIRA-DLC-V2\0" (12 bytes) */
    const size_t total_len = domain_len + 4u + 4u + 4u + id_len + 8u + 8u + 4u + 4u + 32u;
    if (out_cap < total_len) {
        return 0u;
    }

    size_t pos = 0u;
    memcpy(out_buf + pos, KIRA_DLC_V2_DOMAIN, domain_len);
    pos += domain_len;

    put_le32(out_buf + pos, desc->magic);
    pos += 4u;

    put_le32(out_buf + pos, desc->version);
    pos += 4u;

    put_le32(out_buf + pos, (uint32_t)id_len);
    pos += 4u;

    memcpy(out_buf + pos, desc->dlc_id, id_len);
    pos += id_len;

    put_le64(out_buf + pos, desc->data_blocks);
    pos += 8u;

    put_le64(out_buf + pos, desc->hash_offset);
    pos += 8u;

    put_le32(out_buf + pos, desc->block_size);
    pos += 4u;

    put_le32(out_buf + pos, desc->corruption_mode);
    pos += 4u;

    memcpy(out_buf + pos, desc->verity_root_hash, sizeof(desc->verity_root_hash));
    pos += sizeof(desc->verity_root_hash);

    return pos;
}

int kira_dlc_v2_validate_desc(const kira_dlc_v2_desc_t *desc,
                              const uint8_t pubkey[32]) {
    if (desc == NULL || pubkey == NULL) {
        return -EINVAL;
    }
    if (desc->magic != KIRA_DLC_V2_MAGIC || desc->version != KIRA_DLC_V2_VERSION) {
        return -EINVAL;
    }
    /* Fail-closed: NEVER allow restart_on_corruption on optional DLC bit-flips. */
    if (desc->corruption_mode != KIRA_DLC_CORRUPT_EIO) {
        return -EPERM;
    }
    if (desc->block_size != KIRA_DLC_V2_BLOCK_SIZE) {
        return -EINVAL;
    }
    if (desc->data_blocks == 0u || desc->data_blocks > (UINT64_MAX / KIRA_DLC_V2_BLOCK_SIZE)) {
        return -EINVAL;
    }
    uint64_t data_bytes = desc->data_blocks * (uint64_t)KIRA_DLC_V2_BLOCK_SIZE;
    if (desc->hash_offset < data_bytes || (desc->hash_offset % KIRA_DLC_V2_BLOCK_SIZE) != 0u) {
        return -EINVAL;
    }

    size_t id_len = 0u;
    if (!dlc_id_is_valid(desc->dlc_id, sizeof(desc->dlc_id), &id_len)) {
        return -EINVAL;
    }

    uint8_t transcript[KIRA_DLC_V2_TRANSCRIPT_MAX];
    size_t tlen = kira_dlc_v2_build_transcript(desc, transcript, sizeof(transcript));
    if (tlen == 0u) {
        return -EINVAL;
    }

    if (kira_ed25519_verify(pubkey, transcript, tlen, desc->sig) != 1) {
        return -EBADMSG;
    }

    return 0;
}

static bool is_hspace(char c) {
    return c == ' ' || c == '\t';
}

static const char *skip_hspace(const char *p) {
    while (*p != '\0' && is_hspace(*p)) {
        p++;
    }
    return p;
}

static const char *skip_ws_and_comments(const char *p) {
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        if (*p == '#') {
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            continue;
        }
        break;
    }
    return p;
}

int kira_dlc_policy_check(const char *policy_toml, const char *dlc_id) {
    if (policy_toml == NULL || dlc_id == NULL) {
        return -EACCES;
    }
    size_t target_len = 0u;
    if (!dlc_id_is_valid(dlc_id, 48u, &target_len)) {
        return -EACCES;
    }

    const char *p = policy_toml;
    while (*p != '\0') {
        p = skip_hspace(p);
        if (*p == '\0') {
            break;
        }
        if (*p == '\n' || *p == '\r') {
            p++;
            continue;
        }
        if (*p == '#') {
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            continue;
        }

        /* Case 1: line-based `allow_id = id` (optionally quoted) */
        if (strncmp(p, "allow_id", 8u) == 0 && (is_hspace(p[8]) || p[8] == '=')) {
            p = skip_hspace(p + 8u);
            if (*p == '=') {
                p = skip_hspace(p + 1u);
                const char *val_start = p;
                size_t val_len = 0u;

                if (*p == '"' || *p == '\'') {
                    char quote = *p++;
                    val_start = p;
                    while (*p != '\0' && *p != quote && *p != '\n' && *p != '\r') {
                        p++;
                    }
                    if (*p == quote) {
                        val_len = (size_t)(p - val_start);
                        if (val_len == target_len && memcmp(val_start, dlc_id, target_len) == 0) {
                            return 0;
                        }
                        p++;
                    }
                } else {
                    while (*p != '\0' && *p != '\n' && *p != '\r' && *p != '#') {
                        p++;
                    }
                    const char *val_end = p;
                    while (val_end > val_start && is_hspace(val_end[-1])) {
                        val_end--;
                    }
                    val_len = (size_t)(val_end - val_start);
                    if (val_len == target_len && memcmp(val_start, dlc_id, target_len) == 0) {
                        return 0;
                    }
                }
            }
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            continue;
        }

        /* Case 2: array `allow = ["id1", "id2"]` (single- or multi-line) */
        if (strncmp(p, "allow", 5u) == 0 && (is_hspace(p[5]) || p[5] == '=')) {
            p = skip_hspace(p + 5u);
            if (*p == '=') {
                p = skip_hspace(p + 1u);
                if (*p == '[') {
                    p++;
                    for (;;) {
                        p = skip_ws_and_comments(p);
                        if (*p == '\0' || *p == ']') {
                            if (*p == ']') {
                                p++;
                            }
                            break;
                        }
                        if (*p == ',') {
                            p++;
                            continue;
                        }
                        if (*p == '"' || *p == '\'') {
                            char quote = *p++;
                            const char *val_start = p;
                            while (*p != '\0' && *p != quote && *p != '\n' && *p != '\r') {
                                p++;
                            }
                            if (*p != quote) {
                                break;
                            }
                            size_t val_len = (size_t)(p - val_start);
                            if (val_len == target_len && memcmp(val_start, dlc_id, target_len) == 0) {
                                return 0;
                            }
                            p++;
                        } else {
                            /* Unquoted token inside brackets: advance past token */
                            while (*p != '\0' && *p != ',' && *p != ']' &&
                                   *p != '\n' && *p != '\r' && *p != '#') {
                                p++;
                            }
                        }
                    }
                }
            }
            while (*p != '\0' && *p != '\n') {
                p++;
            }
            continue;
        }

        /* Unrelated line: advance to next line */
        while (*p != '\0' && *p != '\n') {
            p++;
        }
    }

    return -EACCES;
}

int kira_dlc_check_file_perms(uint32_t st_mode, uint32_t st_uid, uint64_t st_size) {
    if ((st_mode & (uint32_t)S_IFMT) != 0u && !S_ISREG(st_mode)) {
        return -EINVAL;
    }
    if (st_uid != 0u) {
        return -EACCES;
    }
    if ((st_mode & 0222u) != 0u) {
        return -EACCES;
    }
    if (st_size < (uint64_t)KIRA_DLC_V2_BLOCK_SIZE) {
        return -EINVAL;
    }
    return 0;
}

int kira_dlc_ref_acquire(kira_dlc_mount_slot_t *s) {
    if (s == NULL || !s->mounted) {
        return -EINVAL;
    }
    if (s->refcount == UINT32_MAX) {
        return -EOVERFLOW;
    }
    s->refcount++;
    return 0;
}

int kira_dlc_ref_release(kira_dlc_mount_slot_t *s, uint64_t now_ns) {
    if (s == NULL || s->refcount == 0u) {
        return -EINVAL;
    }
    s->refcount--;
    if (s->refcount == 0u) {
        s->last_release_ns = now_ns;
    }
    return 0;
}

bool kira_dlc_should_unmount(const kira_dlc_mount_slot_t *s,
                             uint64_t now_ns,
                             uint64_t idle_ttl_ns,
                             bool psi_pressure) {
    if (s == NULL || !s->mounted) {
        return false;
    }
    if (s->refcount > 0u) {
        return false;
    }
    if (psi_pressure) {
        return true;
    }
    if (now_ns < s->last_release_ns) {
        return false;
    }
    return (now_ns - s->last_release_ns) >= idle_ttl_ns;
}

/* N221 DLC Anti-Rollback, A/B Slot Staging & Pre-Flip Hash Gate (RFC-W48-T1) */
static int w48_open_regular_nofollow(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    if (S_ISLNK(st.st_mode)) return -ELOOP;
    if (!S_ISREG(st.st_mode)) return -EINVAL;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -errno;
    if (fstat(fd, &st) != 0) { int e = -errno; close(fd); return e; }
    if (!S_ISREG(st.st_mode)) { close(fd); return -EINVAL; }
    return fd;
}

int kira_dlc_w48_verify_manifest(const kira_dlc_w48_manifest_t *manifest, uint64_t min_epoch,
                                 const uint8_t expected_table_sha256[32],
                                 const uint8_t expected_root_hash[32], const char *img_path) {
    if (!manifest || !expected_table_sha256 || !expected_root_hash || !img_path || !img_path[0])
        return -EINVAL;
    if (manifest->manifest_epoch < min_epoch) return -EPERM;
    if (kira_ct_memcmp(manifest->table_sha256, expected_table_sha256, 32u) != 0 ||
        kira_ct_memcmp(manifest->root_hash, expected_root_hash, 32u) != 0) return -EBADMSG;
    int fd = w48_open_regular_nofollow(img_path);
    if (fd < 0) return fd;
    close(fd); return 0;
}

int kira_dlc_w48_parse_inactive_slot(const char *cmdline, char *out_slot) {
    if (!cmdline || !out_slot) return -EINVAL;
    char active = '\0';
    for (const char *p = cmdline; *p != '\0'; ) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == '\0') break;
        const char *tok = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
        size_t len = (size_t)(p - tok);
        if (len >= 10u && memcmp(tok, "kira.slot=", 10u) == 0) {
            if (len != 11u || (tok[10] != 'a' && tok[10] != 'b')) return -EINVAL;
            if (active != '\0' && active != tok[10]) return -EINVAL;
            active = tok[10];
        }
    }
    if (active == '\0') return -EINVAL;
    *out_slot = (active == 'a') ? 'b' : 'a';
    return 0;
}

int kira_dlc_w48_postinstall_gate(const char *staged_img_path, const uint8_t expected_sha256[32]) {
    if (!staged_img_path || !staged_img_path[0] || !expected_sha256) return -EINVAL;
    int fd = w48_open_regular_nofollow(staged_img_path);
    if (fd < 0) return fd;
    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    uint8_t buf[4096], digest[KIRA_SHA256_DIGEST_SIZE];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) { if (errno == EINTR) continue; int e = -errno; close(fd); return e; }
        if (n == 0) break;
        kira_sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
    kira_sha256_final(&ctx, digest);
    return (kira_ct_memcmp(digest, expected_sha256, sizeof(digest)) == 0) ? 0 : -EBADMSG;
}

int kira_dlc_w48_lru_select(const kira_dlc_w48_cache_entry_t *entries,
                            size_t count, size_t *out_victim_idx) {
    if (!entries || count == 0u || !out_victim_idx) return -EINVAL;
    bool found = false;
    size_t best = 0u;
    for (size_t i = 0; i < count; i++) {
        if (entries[i].refcount > 0u || entries[i].pinned) continue;
        if (!found || entries[i].last_access_ns < entries[best].last_access_ns) { best = i; found = true; }
    }
    if (!found) return -EBUSY;
    *out_victim_idx = best; return 0;
}

int kira_dlc_w48_selftest(void) {
    char path[64] = "/tmp/kira_dlc_w48_XXXXXX", link_path[72], slot = '\0';
    int fd = mkstemp(path);
    if (fd < 0) return -errno;
    uint8_t payload[64], img_sha[32], table_sha[32];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i * 13u + 7u);
    int rc = write_all_fd(fd, payload, sizeof(payload));
    close(fd);
    if (rc != 0) { unlink(path); return rc; }
    size_t plen = strlen(path);
    memcpy(link_path, path, plen); memcpy(link_path + plen, ".lnk", 5u);
    if (symlink(path, link_path) != 0) { int e = -errno; unlink(path); return e; }
    kira_sha256(payload, sizeof(payload), img_sha);
    kira_sha256(img_sha, sizeof(img_sha), table_sha);
    kira_dlc_w48_manifest_t m = { .manifest_epoch = 5u };
    memcpy(m.table_sha256, table_sha, 32u); memcpy(m.root_hash, img_sha, 32u);
    int ok = (kira_dlc_w48_verify_manifest(&m, 5u, table_sha, img_sha, path) == 0);
    m.manifest_epoch = 4u;
    ok = ok && (kira_dlc_w48_verify_manifest(&m, 5u, table_sha, img_sha, path) == -EPERM);
    m.manifest_epoch = 5u; m.root_hash[0] ^= 0xFFu;
    ok = ok && (kira_dlc_w48_verify_manifest(&m, 5u, table_sha, img_sha, path) == -EBADMSG);
    m.root_hash[0] ^= 0xFFu;
    ok = ok && (kira_dlc_w48_verify_manifest(&m, 5u, table_sha, img_sha, link_path) == -ELOOP);
    ok = ok && (kira_dlc_w48_postinstall_gate(path, img_sha) == 0);
    img_sha[31] ^= 0x01u;
    ok = ok && (kira_dlc_w48_postinstall_gate(path, img_sha) == -EBADMSG);
    ok = ok && (kira_dlc_w48_postinstall_gate(link_path, img_sha) == -ELOOP);
    unlink(link_path); unlink(path);
    ok = ok && (kira_dlc_w48_parse_inactive_slot("root=/dev/vda kira.slot=a quiet", &slot) == 0 && slot == 'b');
    ok = ok && (kira_dlc_w48_parse_inactive_slot("kira.slot=b", &slot) == 0 && slot == 'a');
    ok = ok && (kira_dlc_w48_parse_inactive_slot("kira.slot=c", &slot) == -EINVAL);
    ok = ok && (kira_dlc_w48_parse_inactive_slot("root=/dev/vda quiet", &slot) == -EINVAL);
    const kira_dlc_w48_cache_entry_t lru[4] = {
        { "pinned", 10u, 0u, true }, { "inuse", 20u, 1u, false },
        { "oldest", 30u, 0u, false }, { "tie_old", 30u, 0u, false }
    };
    size_t victim = 99u;
    ok = ok && (kira_dlc_w48_lru_select(lru, 4u, &victim) == 0 && victim == 2u);
    ok = ok && (kira_dlc_w48_lru_select(lru, 2u, &victim) == -EBUSY);
    return ok ? 0 : -EFAULT;
}
