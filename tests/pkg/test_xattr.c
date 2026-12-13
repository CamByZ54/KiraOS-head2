#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_xattr.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/xattr.h>
#include <unistd.h>

static int g_checks = 0;

#define CHECK(cond, msg) do {                                                \
    g_checks++;                                                              \
    if (!(cond)) {                                                           \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
        return 1;                                                            \
    }                                                                        \
} while (0)

static int test_namespace_classifier_and_policy(void) {
    /* 1. Valid Linux namespaces */
    CHECK(kira_xattr_classify_ns("user.kira.tags") == KIRA_XATTR_NS_USER, "classify user.");
    CHECK(kira_xattr_classify_ns("security.kira.sig") == KIRA_XATTR_NS_SECURITY, "classify security.");
    CHECK(kira_xattr_classify_ns("security.kira.sandbox") == KIRA_XATTR_NS_SECURITY, "classify security.sandbox");
    CHECK(kira_xattr_classify_ns("trusted.overlay.opaque") == KIRA_XATTR_NS_TRUSTED, "classify trusted.");
    CHECK(kira_xattr_classify_ns("system.posix_acl_access") == KIRA_XATTR_NS_SYSTEM, "classify system.");

    CHECK(strcmp(kira_xattr_ns_name(KIRA_XATTR_NS_USER), "user") == 0, "ns name user");
    CHECK(strcmp(kira_xattr_ns_name(KIRA_XATTR_NS_SECURITY), "security") == 0, "ns name security");
    CHECK(strcmp(kira_xattr_ns_name(KIRA_XATTR_NS_TRUSTED), "trusted") == 0, "ns name trusted");
    CHECK(strcmp(kira_xattr_ns_name(KIRA_XATTR_NS_SYSTEM), "system") == 0, "ns name system");
    CHECK(strcmp(kira_xattr_ns_name(KIRA_XATTR_NS_INVALID), "invalid") == 0, "ns name invalid");

    /* 2. Reject invalid / empty / malformed names */
    CHECK(kira_xattr_classify_ns(NULL) == KIRA_XATTR_NS_INVALID, "reject NULL name");
    CHECK(kira_xattr_classify_ns("") == KIRA_XATTR_NS_INVALID, "reject empty name");
    CHECK(kira_xattr_classify_ns("user.") == KIRA_XATTR_NS_INVALID, "reject empty user suffix");
    CHECK(kira_xattr_classify_ns("security.") == KIRA_XATTR_NS_INVALID, "reject empty security suffix");
    CHECK(kira_xattr_classify_ns("custom.foo") == KIRA_XATTR_NS_INVALID, "reject unknown namespace");
    CHECK(kira_xattr_classify_ns("user.bad space") == KIRA_XATTR_NS_INVALID, "reject whitespace in name");
    CHECK(kira_xattr_classify_ns("user.bad/slash") == KIRA_XATTR_NS_INVALID, "reject slash in name");
    CHECK(kira_xattr_classify_ns("user..double") == KIRA_XATTR_NS_INVALID, "reject double dot");
    CHECK(kira_xattr_classify_ns("user.trailing.") == KIRA_XATTR_NS_INVALID, "reject trailing dot");

    /* Overlong name (> 255 bytes) */
    char long_name[KIRA_XATTR_NAME_MAX + 8U];
    memcpy(long_name, "user.", 5U);
    memset(long_name + 5U, 'a', KIRA_XATTR_NAME_MAX - 4U);
    long_name[KIRA_XATTR_NAME_MAX + 1U] = '\0';
    CHECK(kira_xattr_classify_ns(long_name) == KIRA_XATTR_NS_INVALID, "reject > 255 byte name");

    /* Boundary 255-byte name */
    long_name[KIRA_XATTR_NAME_MAX] = '\0';
    CHECK(kira_xattr_classify_ns(long_name) == KIRA_XATTR_NS_USER, "accept exact 255 byte name");

    /* 3. Value length bounds (<= 65536 allowed, > 65536 rejected) */
    uint8_t *exact_max = (uint8_t *)calloc(1U, KIRA_XATTR_VALUE_MAX);
    CHECK(exact_max != NULL, "alloc 65536 buffer");
    CHECK(kira_xattr_validate_entry("user.kira.tags", exact_max, KIRA_XATTR_VALUE_MAX, NULL) == KIRA_XATTR_OK,
          "accept 65536 byte value");
    CHECK(kira_xattr_validate_entry("user.kira.tags", exact_max, KIRA_XATTR_VALUE_MAX + 1U, NULL) == KIRA_XATTR_ERR_TOO_LARGE,
          "reject 65537 byte value");
    CHECK(kira_xattr_validate_entry("user.kira.tags", NULL, 16U, NULL) == KIRA_XATTR_ERR_INVALID,
          "reject NULL value with nonzero len");
    CHECK(kira_xattr_validate_entry("user.kira.tags", NULL, 0U, NULL) == KIRA_XATTR_OK,
          "accept empty 0-byte value");
    free(exact_max);

    /* 4. Default KiraOS v2.3.0 package policy */
    kira_xattr_policy_t pol;
    kira_xattr_default_policy(&pol);
    const uint8_t sample[] = "ed25519:deadbeef";
    CHECK(kira_xattr_validate_entry(KIRA_XATTR_KEY_SIG, sample, sizeof(sample) - 1U, &pol) == KIRA_XATTR_OK,
          "policy allows security.kira.sig");
    CHECK(kira_xattr_validate_entry("security.selinux", sample, sizeof(sample) - 1U, &pol) == KIRA_XATTR_ERR_POLICY,
          "policy blocks non-kira security.* key");
    CHECK(kira_xattr_validate_entry("trusted.evil", sample, sizeof(sample) - 1U, &pol) == KIRA_XATTR_ERR_POLICY,
          "policy blocks trusted.* namespace");
    CHECK(kira_xattr_validate_entry("system.posix_acl_access", sample, sizeof(sample) - 1U, &pol) == KIRA_XATTR_ERR_POLICY,
          "policy blocks system.* namespace");

    return 0;
}

static int test_kxat_pack_unpack_and_crc32(void) {
    /* Verify IEEE 802.3 CRC-32 standard check vector ("123456789" -> 0xCBF43926) */
    const uint8_t vec[] = "123456789";
    CHECK(kira_xattr_crc32(vec, 9U) == 0xCBF43926U, "CRC32 standard check vector");

    kira_xattr_manifest_t m;
    kira_xattr_manifest_init(&m);
    m.flags = KIRA_XATTR_FLAG_IMMUTABLE;

    const uint8_t sig_bytes[16] = {
        0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67,
        0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98
    };
    CHECK(kira_xattr_manifest_set(&m, KIRA_XATTR_KEY_SIG, sig_bytes, sizeof(sig_bytes)) == KIRA_XATTR_OK,
          "set security.kira.sig");
    CHECK(kira_xattr_manifest_set_str(&m, KIRA_XATTR_KEY_SANDBOX, "seccomp=strict;net=none;fs=ro") == KIRA_XATTR_OK,
          "set security.kira.sandbox");
    CHECK(kira_xattr_manifest_set_str(&m, KIRA_XATTR_KEY_TAGS, "system,verified,v2.3.0") == KIRA_XATTR_OK,
          "set user.kira.tags");

    /* Validate against strict KiraOS default policy */
    kira_xattr_policy_t pol;
    kira_xattr_default_policy(&pol);
    CHECK(kira_xattr_validate_manifest(&m, &pol) == KIRA_XATTR_OK, "strict package policy passes");

    /* Query required size */
    size_t wire_len = 0U;
    CHECK(kira_xattr_pack(&m, NULL, 0U, &wire_len) == KIRA_XATTR_OK, "pack size query");
    CHECK(wire_len > KIRA_XATTR_HEADER_SIZE, "wire_len > header");

    /* Reject undersized buffer */
    uint8_t small[16];
    size_t dummy_len = 0U;
    CHECK(kira_xattr_pack(&m, small, sizeof(small), &dummy_len) == KIRA_XATTR_ERR_NOBUF,
          "pack rejects undersized buffer");

    /* Pack into wire buffer */
    uint8_t *wire = (uint8_t *)malloc(wire_len);
    CHECK(wire != NULL, "alloc wire buffer");
    size_t written = 0U;
    CHECK(kira_xattr_pack(&m, wire, wire_len, &written) == KIRA_XATTR_OK, "pack KXAT manifest");
    CHECK(written == wire_len, "written == wire_len");
    CHECK(memcmp(wire, "KXAT", 4U) == 0, "KXAT magic header");

    /* Unpack and verify round-trip equality */
    kira_xattr_manifest_t dec;
    CHECK(kira_xattr_unpack(wire, written, &dec) == KIRA_XATTR_OK, "unpack KXAT manifest");
    CHECK(dec.flags == KIRA_XATTR_FLAG_IMMUTABLE, "flags preserved");
    CHECK(dec.count == 3U, "3 entries decoded");

    const kira_xattr_entry_t *e_sig = kira_xattr_manifest_get(&dec, KIRA_XATTR_KEY_SIG);
    CHECK(e_sig != NULL && e_sig->ns == KIRA_XATTR_NS_SECURITY && e_sig->value_len == sizeof(sig_bytes),
          "sig entry metadata");
    CHECK(memcmp(e_sig->value, sig_bytes, sizeof(sig_bytes)) == 0, "sig binary payload matches");

    const kira_xattr_entry_t *e_sb = kira_xattr_manifest_get(&dec, KIRA_XATTR_KEY_SANDBOX);
    CHECK(e_sb != NULL && e_sb->value_len == strlen("seccomp=strict;net=none;fs=ro") &&
          memcmp(e_sb->value, "seccomp=strict;net=none;fs=ro", e_sb->value_len) == 0,
          "sandbox entry matches");

    const kira_xattr_entry_t *e_tags = kira_xattr_manifest_get(&dec, KIRA_XATTR_KEY_TAGS);
    CHECK(e_tags != NULL && e_tags->ns == KIRA_XATTR_NS_USER &&
          e_tags->value_len == strlen("system,verified,v2.3.0") &&
          memcmp(e_tags->value, "system,verified,v2.3.0", e_tags->value_len) == 0,
          "tags entry matches");

    /* Tamper test 1: flip a payload bit -> CRC32 mismatch */
    wire[written - 1U] ^= 0x01U;
    kira_xattr_manifest_t bad;
    CHECK(kira_xattr_unpack(wire, written, &bad) == KIRA_XATTR_ERR_CRC, "payload tamper detected via CRC32");
    CHECK(bad.count == 0U && bad.entries == NULL, "failed unpack leaves manifest empty");
    wire[written - 1U] ^= 0x01U;

    /* Tamper test 2: flip a header flag bit -> CRC32 mismatch */
    wire[6] ^= 0x01U;
    CHECK(kira_xattr_unpack(wire, written, &bad) == KIRA_XATTR_ERR_CRC, "header tamper detected via CRC32");
    wire[6] ^= 0x01U;

    /* Tamper test 3: bad magic -> format error */
    wire[0] = 'X';
    CHECK(kira_xattr_unpack(wire, written, &bad) == KIRA_XATTR_ERR_FORMAT, "bad magic rejected");
    wire[0] = 'K';

    /* Tamper test 4: truncated buffer -> format error */
    CHECK(kira_xattr_unpack(wire, written - 2U, &bad) == KIRA_XATTR_ERR_FORMAT, "truncated buffer rejected");

    /* Remove required key and confirm default policy rejects */
    CHECK(kira_xattr_manifest_remove(&dec, KIRA_XATTR_KEY_SIG) == KIRA_XATTR_OK, "remove sig key");
    CHECK(kira_xattr_validate_manifest(&dec, &pol) == KIRA_XATTR_ERR_POLICY,
          "policy rejects manifest missing security.kira.sig");

    free(wire);
    kira_xattr_manifest_free(&dec);
    kira_xattr_manifest_free(&m);
    return 0;
}

static int test_probe_live_file(void) {
    /* 1. Probe nonexistent file returns -ENOENT */
    kira_xattr_manifest_t m;
    int rc = kira_xattr_probe_file("/tmp/kira_xattr_definitely_missing_file_98765", &m, true);
    CHECK(rc == -ENOENT, "missing file returns -ENOENT");

    /* 2. Create a temporary file and probe it; attempt setxattr if FS supports user.* xattrs */
    char tmpl[] = "/tmp/kira_xattr_probe_XXXXXX";
    int fd = mkstemp(tmpl);
    CHECK(fd >= 0, "mkstemp temp file");
    close(fd);

    const char *tag_val = "kiraos,v2.3.0,probe";
    int set_rc = setxattr(tmpl, KIRA_XATTR_KEY_TAGS, tag_val, strlen(tag_val), 0);
    int set_err = (set_rc < 0) ? errno : 0;

    rc = kira_xattr_probe_file(tmpl, &m, true);
    if (set_rc == 0) {
        CHECK(rc == KIRA_XATTR_OK, "probe_file succeeds when setxattr succeeded");
        const kira_xattr_entry_t *e = kira_xattr_manifest_get(&m, KIRA_XATTR_KEY_TAGS);
        CHECK(e != NULL && e->ns == KIRA_XATTR_NS_USER &&
              e->value_len == strlen(tag_val) &&
              memcmp(e->value, tag_val, e->value_len) == 0,
              "probed user.kira.tags matches set value");
    } else if (set_err == ENOTSUP || set_err == EOPNOTSUPP || set_err == ENOSYS) {
        CHECK(rc == KIRA_XATTR_OK || rc == -ENOTSUP,
              "probe_file gracefully returns 0 or -ENOTSUP on unsupported FS");
    } else {
        /* Even if setxattr was denied by container policy, probe_file must still succeed or return -ENOTSUP */
        CHECK(rc == KIRA_XATTR_OK || rc == -ENOTSUP,
              "probe_file gracefully handles restricted FS");
    }

    kira_xattr_manifest_free(&m);
    unlink(tmpl);
    return 0;
}

int main(void) {
    if (test_namespace_classifier_and_policy() != 0) {
        return 1;
    }
    if (test_kxat_pack_unpack_and_crc32() != 0) {
        return 1;
    }
    if (test_probe_live_file() != 0) {
        return 1;
    }

    printf("PASS: test_xattr (%d checks passed)\n", g_checks);
    return 0;
}
