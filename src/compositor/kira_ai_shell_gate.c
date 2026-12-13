#define _GNU_SOURCE
#include "kira_ai_shell_gate.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

static _Alignas(4096) char g_aishell_scratch[KIRA_CMIME_MAX_PAYLOAD_SIZE];

static bool is_tok(unsigned char c) { return c > 0x20U && c < 0x7FU; }

static bool has_pfx(const char *s, size_t rem, const char *pfx) {
    size_t n = strlen(pfx);
    return rem >= n && memcmp(s, pfx, n) == 0;
}

static double shannon_entropy(const uint8_t *buf, size_t len) {
    uint32_t freq[256] = {0};
    for (size_t i = 0U; i < len; ++i) freq[buf[i]]++;
    double h = 0.0, dlen = (double)len;
    for (size_t i = 0U; i < 256U; ++i) {
        if (freq[i] != 0U) { double p = (double)freq[i] / dlen; h -= p * log2(p); }
    }
    return h;
}

static size_t match_luhn_pan(const char *s, size_t rem) {
    uint8_t d[20];
    size_t dc = 0U, i = 0U;
    if (rem < 13U || !isdigit((unsigned char)s[0])) return 0U;
    while (i < rem && dc <= 19U) {
        unsigned char c = (unsigned char)s[i];
        if (isdigit(c)) {
            if (dc == 19U) return 0U;
            d[dc++] = (uint8_t)(c - '0');
            i++;
        } else if ((c == '-' || c == ' ') && i + 1U < rem && isdigit((unsigned char)s[i + 1U])) {
            i++;
        } else break;
    }
    if (dc < 13U || dc > 19U || (i < rem && isalnum((unsigned char)s[i]))) return 0U;
    uint32_t sum = 0U;
    for (size_t k = 0U; k < dc; ++k) {
        uint32_t v = d[dc - 1U - k];
        if ((k & 1U) != 0U) { v *= 2U; if (v > 9U) v -= 9U; }
        sum += v;
    }
    return (sum % 10U == 0U) ? i : 0U;
}

static void append_out(kira_clipboard_chips_t *out, const char *src, size_t n) {
    size_t cap = KIRA_CMIME_MAX_PAYLOAD_SIZE - 1U;
    if (out->sanitized_len >= cap) return;
    size_t avail = cap - out->sanitized_len, copy = (n < avail) ? n : avail;
    memcpy(out->sanitized + out->sanitized_len, src, copy);
    out->sanitized_len += copy;
}

static void add_chip(kira_clipboard_chips_t *out, kira_action_chip_kind_t chip) {
    if (out->chip_count >= KIRA_AISHELL_MAX_CHIPS) return;
    for (uint32_t i = 0U; i < out->chip_count; ++i)
        if (out->chips[i] == chip) return;
    out->chips[out->chip_count++] = chip;
}

int kira_aishell_redact_and_classify(const kira_cmime_offer_t *offer, bool secure_input,
                                     kira_clipboard_chips_t *out) {
    if (!offer || !out) return -EINVAL;
    memset(out, 0, sizeof(*out));
    if (secure_input || offer->sensitive != 0U || kira_cmime_offer_is_sensitive(offer) != 0) {
        out->blocked_password_hint = true;
        return 0;
    }
    static const char *const k_prefs[] = {
        "text/plain;charset=utf-8", "text/plain", "text/markdown"
    };
    const kira_cmime_rep_t *rep = kira_cmime_negotiate(offer, k_prefs, 3U);
    if (!rep || rep->data_len == 0U) return 0;

    int locked = (mlock(g_aishell_scratch, sizeof(g_aishell_scratch)) == 0);
    (void)madvise(g_aishell_scratch, sizeof(g_aishell_scratch), MADV_DONTDUMP);

    size_t in_len = rep->data_len;
    if (in_len >= sizeof(g_aishell_scratch)) in_len = sizeof(g_aishell_scratch) - 1U;
    memcpy(g_aishell_scratch, rep->data, in_len);
    g_aishell_scratch[in_len] = '\0';

    for (size_t i = 0U; i < in_len; ) {
        size_t rem = in_len - i;
        const char *p = g_aishell_scratch + i;
        if (has_pfx(p, rem, "-----BEGIN")) {
            const char *end = strstr(p, "-----END");
            const char *nl = end ? strchr(end, '\n') : NULL;
            size_t skip = (end && nl) ? (size_t)((nl - p) + 1) : rem;
            append_out(out, "[REDACTED]", 10U);
            out->redacted_count++;
            i += skip;
            continue;
        }
        if (has_pfx(p, rem, "Bearer ")) {
            size_t j = 7U;
            while (j < rem && is_tok((unsigned char)p[j])) j++;
            if (j > 7U) { append_out(out, "[REDACTED]", 10U); out->redacted_count++; i += j; continue; }
        }
        if ((i == 0U || !isalnum((unsigned char)g_aishell_scratch[i - 1U])) &&
            isdigit((unsigned char)p[0])) {
            size_t pan = match_luhn_pan(p, rem);
            if (pan > 0U) { append_out(out, "[REDACTED]", 10U); out->redacted_count++; i += pan; continue; }
        }
        if (is_tok((unsigned char)p[0])) {
            size_t j = 0U;
            while (j < rem && is_tok((unsigned char)p[j])) j++;
            bool secret = has_pfx(p, j, "AKIA") || has_pfx(p, j, "ghp_") ||
                          has_pfx(p, j, "sk-") || has_pfx(p, j, "eyJ") ||
                          (j >= 20U && shannon_entropy((const uint8_t *)p, j) >= 4.2);
            if (secret) { append_out(out, "[REDACTED]", 10U); out->redacted_count++; }
            else append_out(out, p, j);
            i += j;
            continue;
        }
        append_out(out, p, 1U);
        i++;
    }
    out->sanitized[out->sanitized_len] = '\0';
    explicit_bzero(g_aishell_scratch, sizeof(g_aishell_scratch));
    if (locked) (void)munlock(g_aishell_scratch, sizeof(g_aishell_scratch));

    const char *s = out->sanitized;
    if (out->sanitized_len > 0U) {
        if (strstr(s, "error:") || strstr(s, "sudo ") || strstr(s, "command not found") ||
            strstr(s, "$ ") || strstr(s, "Permission denied")) add_chip(out, KIRA_CHIP_FIX_CMD);
        if (strstr(s, "#include") || strstr(s, "int ") || strstr(s, "static ") ||
            strstr(s, "function ") || strstr(s, "def ") || strstr(s, "};")) add_chip(out, KIRA_CHIP_EXPLAIN_CODE);
        if (strstr(s, "Hi ") || strstr(s, "Hello") || strstr(s, "Dear ") ||
            strstr(s, "Subject:") || strstr(s, "Regards") || strchr(s, '?')) add_chip(out, KIRA_CHIP_DRAFT_REPLY);
        if (out->sanitized_len >= 80U || strchr(s, '\n') || out->chip_count == 0U)
            add_chip(out, KIRA_CHIP_SUMMARIZE);
    }
    return 0;
}

static int validate_rel_name(const char *rel_name) {
    if (!rel_name || rel_name[0] == '\0' || strlen(rel_name) >= 128U) return -EINVAL;
    if (strcmp(rel_name, ".") == 0 || strcmp(rel_name, "..") == 0 ||
        strchr(rel_name, '/') || strchr(rel_name, '\\') || strstr(rel_name, "..")) return -EINVAL;
    static const char *const k_deny[] = {
        ".ssh", "authorized_keys", "id_rsa", "id_ed25519", "shadow", "passwd", ".env"
    };
    for (size_t i = 0U; i < sizeof(k_deny) / sizeof(k_deny[0]); ++i)
        if (strcasestr(rel_name, k_deny[i]) != NULL) return -EACCES;
    return 0;
}

static int hash_dirfd_file(int dirfd, const char *rel_name, uint8_t out_hash[32]) {
    int fd = openat(dirfd, rel_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) { kira_sha256((const uint8_t *)"", 0U, out_hash); return 0; }
        return (errno == ELOOP) ? -EACCES : -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -EACCES; }
    kira_sha256_ctx_t ctx;
    kira_sha256_init(&ctx);
    uint8_t buf[512];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) { if (errno == EINTR) continue; int err = -errno; close(fd); return err; }
        if (n == 0) break;
        kira_sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
    kira_sha256_final(&ctx, out_hash);
    return 0;
}

int kira_aishell_prepare_diff(int parent_dirfd, const char *rel_name,
                              const char *raw_diff, kira_diff_preview_t *out) {
    if (parent_dirfd < 0 || !rel_name || !raw_diff || !out) return -EINVAL;
    int rc = validate_rel_name(rel_name);
    if (rc < 0) return rc;
    memset(out, 0, sizeof(*out));
    out->parent_dirfd = parent_dirfd;
    (void)snprintf(out->rel_name, sizeof(out->rel_name), "%s", rel_name);
    if ((rc = hash_dirfd_file(parent_dirfd, rel_name, out->base_sha256)) < 0) return rc;

    size_t i = 0U, len = strlen(raw_diff), olen = 0U;
    const size_t cap = KIRA_AISHELL_DIFF_CAP_BYTES - 1U;
    while (i < len && olen < cap) {
        unsigned char c = (unsigned char)raw_diff[i];
        if (c == 0x1BU && i + 1U < len) {
            unsigned char nx = (unsigned char)raw_diff[i + 1U];
            if (nx == '[') {
                i += 2U;
                while (i < len && ((unsigned char)raw_diff[i] < 0x40U ||
                                   (unsigned char)raw_diff[i] > 0x7EU)) i++;
                if (i < len) i++;
                continue;
            }
            if (nx == ']') {
                i += 2U;
                while (i < len) {
                    if (raw_diff[i] == '\x07') { i++; break; }
                    if (raw_diff[i] == 0x1B && i + 1U < len && raw_diff[i + 1U] == '\\') { i += 2U; break; }
                    i++;
                }
                continue;
            }
        }
        if (c == 0xE2U && i + 2U < len) {
            unsigned char b1 = (unsigned char)raw_diff[i + 1U], b2 = (unsigned char)raw_diff[i + 2U];
            if ((b1 == 0x80U && b2 >= 0xAAU && b2 <= 0xAEU) ||
                (b1 == 0x81U && b2 >= 0xA6U && b2 <= 0xA9U)) { i += 3U; continue; }
        }
        out->unified_diff[olen++] = raw_diff[i++];
    }
    out->unified_diff[olen] = '\0';
    out->diff_len = olen;
    memcpy(out->approval.capsule_sha256, out->base_sha256, 32U);
    kira_sha256((const uint8_t *)out->unified_diff, out->diff_len, out->approval.args_sha256);
    return 0;
}

static int write_all_fsync(int dirfd, const char *name, const char *data, size_t len) {
    int fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return (errno == ELOOP) ? -EACCES : -errno;
    for (size_t off = 0U; off < len; ) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) { if (errno == EINTR) continue; int err = -errno; close(fd); return err; }
        off += (size_t)n;
    }
    if (fsync(fd) != 0) { int err = -errno; close(fd); return err; }
    close(fd);
    return 0;
}

int kira_aishell_apply_diff_with_wal(const uint8_t k_comp_ai[32], const kira_diff_preview_t *prev,
                                     uint64_t expected_epoch, uint64_t now_ns) {
    if (!k_comp_ai || !prev || prev->parent_dirfd < 0 ||
        prev->diff_len >= KIRA_AISHELL_DIFF_CAP_BYTES) return -EINVAL;
    int rc = validate_rel_name(prev->rel_name);
    if (rc < 0) return rc;
    if ((rc = kira_intent_gate_verify(k_comp_ai, &prev->approval, expected_epoch, now_ns)) != 0)
        return rc;
    uint8_t cur_sha[32];
    if ((rc = hash_dirfd_file(prev->parent_dirfd, prev->rel_name, cur_sha)) < 0) return rc;
    if (kira_ct_memcmp(cur_sha, prev->base_sha256, 32U) != 0) return -ESTALE;

    char wal[144], tmp[144];
    (void)snprintf(wal, sizeof(wal), ".kira_wal.%s", prev->rel_name);
    (void)snprintf(tmp, sizeof(tmp), ".kira_tmp.%s", prev->rel_name);
    if ((rc = write_all_fsync(prev->parent_dirfd, wal, prev->unified_diff, prev->diff_len)) < 0)
        return rc;
    if ((rc = write_all_fsync(prev->parent_dirfd, tmp, prev->unified_diff, prev->diff_len)) < 0) {
        (void)unlinkat(prev->parent_dirfd, wal, 0);
        return rc;
    }
    if (renameat(prev->parent_dirfd, tmp, prev->parent_dirfd, prev->rel_name) != 0) {
        int err = -errno;
        (void)unlinkat(prev->parent_dirfd, tmp, 0);
        (void)unlinkat(prev->parent_dirfd, wal, 0);
        return err;
    }
    (void)fsync(prev->parent_dirfd);
    (void)unlinkat(prev->parent_dirfd, wal, 0);
    return 0;
}

int kira_aishell_selftest(void) {
    kira_cmime_offer_t offer;
    kira_clipboard_chips_t chips;
    kira_cmime_offer_init(&offer, 100U, KIRA_CMIME_SEL_CLIPBOARD);
    const char *msg = "Hi error: AKIA1234567890ABCDEF ghp_abc123 sk-test999 "
                      "eyJhbGciOiJIUzI1NiJ9 Bearer tok123 4532015112830366 "
                      "aZ9#kL2$mN5%pQ8^rS1&tU4* -----BEGIN KEY-----\nxxx\n-----END KEY-----\n";
    (void)kira_cmime_offer_add_mime(&offer, "text/plain", msg, strlen(msg));
    if (kira_aishell_redact_and_classify(&offer, true, &chips) != 0 ||
        !chips.blocked_password_hint || chips.sanitized_len != 0U || chips.chip_count != 0U) return -1;
    if (kira_aishell_redact_and_classify(&offer, false, &chips) != 0 ||
        chips.blocked_password_hint || chips.redacted_count < 8U ||
        strstr(chips.sanitized, "AKIA") || strstr(chips.sanitized, "4532015112830366") ||
        chips.chip_count == 0U || chips.chip_count > KIRA_AISHELL_MAX_CHIPS) return -2;

    char dirpath[] = "/tmp/kira_aishell_st_XXXXXX";
    if (!mkdtemp(dirpath)) return -3;
    int dirfd = open(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) { (void)rmdir(dirpath); return -4; }
    kira_diff_preview_t prev;
    if (kira_aishell_prepare_diff(dirfd, ".env", "x", &prev) != -EACCES ||
        kira_aishell_prepare_diff(dirfd, "../a", "x", &prev) != -EINVAL) {
        close(dirfd); (void)rmdir(dirpath); return -5;
    }
    const char *dirty = "\x1b[31m+hello\x1b[0m\x1b]0;title\x07\xE2\x80\xAE\xE2\x81\xA6world\n";
    if (kira_aishell_prepare_diff(dirfd, "note.txt", dirty, &prev) != 0 ||
        strcmp(prev.unified_diff, "+helloworld\n") != 0) {
        close(dirfd); (void)rmdir(dirpath); return -6;
    }
    uint8_t key[32];
    memset(key, 0x5A, sizeof(key));
    prev.approval.session_epoch = 7ULL;
    prev.approval.shown_mono_ns = 1000000000ULL;
    prev.approval.approve_mono_ns = 1200000000ULL;
    prev.approval.exp_mono_ns = 5000000000ULL;
    if (kira_aishell_apply_diff_with_wal(key, &prev, 7ULL, 1500000000ULL) != -EAGAIN) {
        close(dirfd); (void)rmdir(dirpath); return -7;
    }
    prev.approval.approve_mono_ns = 1350000000ULL;
    int rc = kira_intent_gate_sign(key, &prev.approval);
    if (rc == 0) rc = kira_aishell_apply_diff_with_wal(key, &prev, 7ULL, 1500000000ULL);
    (void)unlinkat(dirfd, "note.txt", 0);
    close(dirfd);
    (void)rmdir(dirpath);
    return (rc == 0) ? 0 : -8;
}
