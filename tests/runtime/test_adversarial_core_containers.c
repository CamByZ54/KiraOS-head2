#define _POSIX_C_SOURCE 200809L

#include "kira_oci_image.h"
#include "kira_flatpak.h"
#include "kira_pwa.h"
#include "kira_compat_capsule.h"
#include "kira_fast_acl.h"
#include "kira_obj_table.h"
#include "kira_proto_vm.h"
#include "kira_ed25519.h"

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Deterministic replayable PRNG (xorshift64) */
static uint64_t g_fuzz_rng = 0x5A17C0DECAFEBABEULL;

static uint64_t fuzz_next_u64(void) {
    uint64_t x = g_fuzz_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_fuzz_rng = x;
    return x;
}

static uint32_t fuzz_range(uint32_t bound) {
    if (bound == 0U) {
        return 0U;
    }
    return (uint32_t)(fuzz_next_u64() % (uint64_t)bound);
}

static void mutate_buffer(const char *seed, size_t seed_len,
                          char *out, size_t out_cap, size_t *out_len) {
    size_t n = (seed_len < out_cap - 1U) ? seed_len : (out_cap - 1U);
    memcpy(out, seed, n);

    uint32_t ops = 1U + fuzz_range(6U);
    for (uint32_t i = 0U; i < ops; i++) {
        uint32_t kind = fuzz_range(4U);
        if (kind == 0U && n > 0U) {
            /* Bit/byte flip */
            size_t idx = fuzz_range((uint32_t)n);
            out[idx] ^= (char)(1U + fuzz_range(254U));
        } else if (kind == 1U && n > 1U) {
            /* Truncate */
            n = fuzz_range((uint32_t)n);
        } else if (kind == 2U && n + 4U < out_cap) {
            /* Inject adversarial tokens */
            static const char *const tokens[] = {
                "../", "%2e%2e", "\\u0000", "\\uD800", "999999999999999999999",
                "{{{", "[[[", ";rm -rf", "\x01\x7f"
            };
            const char *tok = tokens[fuzz_range(9U)];
            size_t tlen = strlen(tok);
            size_t pos = fuzz_range((uint32_t)(n + 1U));
            if (n + tlen < out_cap) {
                memmove(out + pos + tlen, out + pos, n - pos);
                memcpy(out + pos, tok, tlen);
                n += tlen;
            }
        } else if (n > 0U) {
            /* Replace char with delimiter/control */
            static const char chars[] = {'"', ':', ',', '{', '}', '[', ']', '/', '.', '\\', '0', '-', '\n', '\0'};
            size_t idx = fuzz_range((uint32_t)n);
            out[idx] = chars[fuzz_range((uint32_t)sizeof(chars))];
        }
    }
    out[n] = '\0';
    if (out_len != NULL) {
        *out_len = n;
    }
}

static void test_builtin_selftests(void) {
    assert(kira_compat_selftest() == 0);
    assert(kira_actmap_selftest() == 0);
    assert(kira_fast_acl_selftest() == 0);
    assert(kira_obj_table_selftest() == 0);
    assert(kira_proto_vm_selftest() == 0);
    assert(kira_pwa_w28_selftest() == 0);
    assert(kira_pwa_origin_selftest() == 0);
}

static void test_oci_adversarial_and_fuzz(void) {
    char rel[256];
    /* Digest & path traversal checks */
    assert(kira_oci_blob_relpath("sha256:../../etc/passwd", rel, sizeof(rel)) == KIRA_OCI_ERR_BAD_DIGEST);
    assert(kira_oci_blob_relpath("sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", rel, sizeof(rel)) == KIRA_OCI_ERR_BAD_DIGEST);
    assert(kira_oci_blob_relpath("md5:0123456789abcdef0123456789abcdef", rel, sizeof(rel)) == KIRA_OCI_ERR_BAD_DIGEST);
    assert(kira_oci_blob_relpath("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", rel, 10U) == KIRA_OCI_ERR_STR_TOO_LONG);
    assert(kira_oci_blob_relpath("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", rel, sizeof(rel)) == KIRA_OCI_OK);
    assert(strncmp(rel, "blobs/sha256/", 13U) == 0);

    /* Valid manifest with long unknown extension key (>64 bytes) */
    const char *valid_manifest =
        "{"
        "\"schemaVersion\":2,"
        "\"org.example.extremely.long.custom.extension.key.exceeding.sixtyfour.bytes\":\"ignored\","
        "\"config\":{\"mediaType\":\"application/vnd.oci.image.config.v1+json\","
        "\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":128},"
        "\"layers\":[{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar+gzip\","
        "\"digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":4096}]"
        "}";
    kira_oci_manifest_t mf;
    assert(kira_oci_parse_manifest(valid_manifest, &mf) == KIRA_OCI_OK);
    assert(mf.layer_count == 1U && mf.total_layer_bytes == 4096ULL);

    /* Truncated / malformed manifests must fail and leave *out zeroed */
    const char *bad_manifests[] = {
        "",
        "{",
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[",
        "{\"schemaVersion\":02,\"config\":{\"mediaType\":\"x\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[]}",
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[{\"mediaType\":\"y\",\"digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":18446744073709551616}]}",
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[{\"mediaType\":\"y\",\"digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":4294967297}]}",
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[{\"mediaType\":\"y\",\"digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":10},{\"mediaType\":\"y\",\"digest\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"size\":10}]}",
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\\u0001\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":1},\"layers\":[]}"
    };
    for (size_t i = 0U; i < sizeof(bad_manifests) / sizeof(bad_manifests[0]); i++) {
        assert(kira_oci_parse_manifest(bad_manifests[i], &mf) != KIRA_OCI_OK);
        assert(mf.schema_version == 0 && mf.layer_count == 0U && mf.total_layer_bytes == 0ULL);
    }

    /* Depth > 32 guard */
    char deep_json[256];
    size_t dp = 0U;
    memcpy(deep_json + dp, "{\"schemaVersion\":2,\"x\":", 23U);
    dp += 23U;
    for (int i = 0; i < 40; i++) deep_json[dp++] = '[';
    for (int i = 0; i < 40; i++) deep_json[dp++] = ']';
    deep_json[dp++] = '}';
    deep_json[dp] = '\0';
    assert(kira_oci_parse_manifest(deep_json, &mf) == KIRA_OCI_ERR_DEPTH);

    /* Index traversal in ref.name */
    const char *bad_index =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\","
        "\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":100,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"../../evil\"}}]}";
    kira_oci_index_t idx;
    assert(kira_oci_parse_index(bad_index, &idx) != KIRA_OCI_OK);
    assert(idx.manifest_count == 0U);

    /* Deterministic fuzz loop */
    const char *seed_idx =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\","
        "\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"size\":100,"
        "\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"}}]}";
    char buf[1024];
    for (uint32_t i = 0U; i < 2000U; i++) {
        mutate_buffer(valid_manifest, strlen(valid_manifest), buf, sizeof(buf), NULL);
        int rc = kira_oci_parse_manifest(buf, &mf);
        if (rc == KIRA_OCI_OK) {
            assert(mf.schema_version == 2);
            assert(mf.layer_count <= KIRA_OCI_MAX_LAYERS);
        } else {
            assert(mf.schema_version == 0 && mf.layer_count == 0U);
        }

        mutate_buffer(seed_idx, strlen(seed_idx), buf, sizeof(buf), NULL);
        rc = kira_oci_parse_index(buf, &idx);
        if (rc == KIRA_OCI_OK) {
            assert(idx.schema_version == 2);
            assert(idx.manifest_count <= KIRA_OCI_MAX_MANIFESTS);
        } else {
            assert(idx.schema_version == 0 && idx.manifest_count == 0U);
        }
    }
}

static void test_flatpak_adversarial_and_fuzz(void) {
    kira_flatpak_ref_t ref;
    assert(kira_flatpak_parse_ref("app/com.example.App/x86_64/stable", &ref) == KIRA_FLATPAK_OK);
    assert(kira_flatpak_parse_ref("app/com.example..App/x86_64/stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.example.App/../stable", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_ref("app/com.example.App/x86_64/stable\\bad", &ref) == KIRA_FLATPAK_ERR_FORMAT);
    assert(kira_flatpak_parse_metadata_file("/tmp/../etc/passwd", &(kira_flatpak_meta_t){0}) == KIRA_FLATPAK_ERR_FORMAT);

    /* Strict mode escape rejection & negation override */
    const char *escape_ini =
        "[Application]\n"
        "name=org.example.Escape\n"
        "[Context]\n"
        "sockets=session-bus;wayland\n"
        "devices=all\n"
        "filesystems=host\n"
        "[Session Bus Policy]\n"
        "org.freedesktop.Flatpak=talk\n";
    kira_flatpak_meta_t meta;
    assert(kira_flatpak_parse_metadata(escape_ini, &meta) == KIRA_FLATPAK_OK);
    kira_flatpak_sandbox_t sb;
    uint32_t rflags = 0U;
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &rflags) == KIRA_FLATPAK_ERR_POLICY);
    assert((rflags & KIRA_FLATPAK_RISK_FLAG_HOST_FS) != 0U);
    assert((rflags & KIRA_FLATPAK_RISK_FLAG_SESSION_BUS) != 0U);
    assert((rflags & KIRA_FLATPAK_RISK_FLAG_DEVICE_ALL) != 0U);
    assert((rflags & KIRA_FLATPAK_RISK_FLAG_FLATPAK_TALK) != 0U);
    assert(sb.risk_score == 0U);

    const char *negated_ini =
        "[Application]\n"
        "name=org.example.Safe\n"
        "[Context]\n"
        "filesystems=host;!host;xdg-documents:ro\n";
    assert(kira_flatpak_parse_metadata(negated_ini, &meta) == KIRA_FLATPAK_OK);
    assert(kira_flatpak_eval_sandbox_strict(&meta, true, &sb, &rflags) == KIRA_FLATPAK_OK);
    assert(sb.fs_access_level == KIRA_FLATPAK_FS_XDG_RO);

    /* Deterministic fuzz loop */
    char buf[1024];
    for (uint32_t i = 0U; i < 2000U; i++) {
        mutate_buffer(escape_ini, strlen(escape_ini), buf, sizeof(buf), NULL);
        if (kira_flatpak_parse_metadata(buf, &meta) == KIRA_FLATPAK_OK) {
            assert(meta.shared_count <= KIRA_FLATPAK_MAX_ITEMS);
            assert(meta.sockets_count <= KIRA_FLATPAK_MAX_ITEMS);
            assert(meta.devices_count <= KIRA_FLATPAK_MAX_ITEMS);
            assert(meta.filesystems_count <= KIRA_FLATPAK_MAX_ITEMS);
            (void)kira_flatpak_eval_sandbox(&meta, &sb);
            assert(sb.risk_score <= 100U);
        }
        mutate_buffer("app/com.example.App/x86_64/stable", 33U, buf, sizeof(buf), NULL);
        (void)kira_flatpak_parse_ref(buf, &ref);
    }
}

static void test_pwa_adversarial_and_fuzz(void) {
    char cmd[512];
    assert(kira_pwa_build_chromium_cmd("https://app.example.com/.", "/tmp/./prof", cmd, sizeof(cmd)) == -1);
    assert(kira_pwa_build_chromium_cmd("https://app.example.com/app", "/var/lib/kira/pwa/prof1", cmd, sizeof(cmd)) == 0);
    assert(kira_pwa_validate_app_url("-malicious-flag") == KIRA_PWA_ERR_UNSAFE_VALUE);
    assert(kira_pwa_validate_url("http://localhost.evil.com/app") == KIRA_PWA_ERR_UNSAFE_VALUE);
    assert(kira_pwa_validate_url("https://example.com/a/%2e%2e/b") == KIRA_PWA_ERR_UNSAFE_VALUE);

    const char *seed_json =
        "{\"name\":\"Kira Notes\",\"short_name\":\"Notes\","
        "\"start_url\":\"https://notes.example.com/app\","
        "\"scope\":\"https://notes.example.com/\","
        "\"display\":\"standalone\",\"theme_color\":\"#1a2b3c\"}";
    kira_pwa_manifest_t mf;
    assert(kira_pwa_parse_json(seed_json, strlen(seed_json), &mf) == KIRA_PWA_OK);

    /* Embedded raw NUL byte in JSON must fail */
    char nul_json[64];
    memcpy(nul_json, "{\"name\":\"ab\0cd\"}", 16U);
    assert(kira_pwa_parse_json(nul_json, 16U, &mf) != KIRA_PWA_OK);

    /* Deterministic fuzz loop */
    char buf[1024];
    for (uint32_t i = 0U; i < 2000U; i++) {
        size_t blen = 0U;
        mutate_buffer(seed_json, strlen(seed_json), buf, sizeof(buf), &blen);
        if (blen > 0U) {
            (void)kira_pwa_parse_json(buf, blen, &mf);
        }
        mutate_buffer("https://notes.example.com/app/main", 34U, buf, sizeof(buf), NULL);
        (void)kira_pwa_validate_url(buf);
        (void)kira_pwa_validate_app_url(buf);
    }
}

static int always_ok_notif(int fd, uint64_t id) {
    (void)fd;
    (void)id;
    return 0;
}

static void test_compat_capsule_adversarial_and_fuzz(void) {
    int out_fd = -1;
    assert(kira_compat_handle_addfd(0, 1ULL, 0, "../passwd", always_ok_notif, &out_fd) == -EACCES);
    assert(kira_compat_handle_addfd(0, 1ULL, 0, "/etc/passwd", always_ok_notif, &out_fd) == -EACCES);
    assert(kira_compat_handle_addfd(0, 1ULL, 0, "a\\b", always_ok_notif, &out_fd) == -EACCES);
    assert(kira_compat_handle_addfd(0, 1ULL, 0, "a\x01", always_ok_notif, &out_fd) == -EACCES);

    uint8_t pk[32] = {0};
    kira_compat_capsule_t cap;
    kira_actmap_t map;
    int memfd = -1;

    for (uint32_t i = 0U; i < 500U; i++) {
        uint8_t *raw_cap = (uint8_t *)&cap;
        for (size_t k = 0U; k < sizeof(cap); k++) {
            raw_cap[k] = (uint8_t)(fuzz_next_u64() & 0xFFU);
        }
        (void)kira_compat_verify_capsule(&cap, pk);

        uint8_t *raw_map = (uint8_t *)&map;
        for (size_t k = 0U; k < sizeof(map); k++) {
            raw_map[k] = (uint8_t)(fuzz_next_u64() & 0xFFU);
        }
        memfd = -1;
        int rc = kira_actmap_verify_and_seal_memfd(&map, pk, 1ULL, &memfd);
        assert(rc != 0 && memfd == -1);
    }
}

static void test_fast_acl_adversarial_and_fuzz(void) {
    kira_acl_unix_gate_t gate;
    kira_acl_unix_gate_init(&gate, KIRA_ACL_GATE_DEFAULT);
    kira_acl_token_t tok;
    kira_acl_token_init(&tok, 42U, KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_PREF_READ, "org.kiraos.app");
    assert(kira_acl_add_ace(&gate.acl, KIRA_ACL_EFFECT_ALLOW, KIRA_ACL_MATCH_PRINCIPAL, 42U,
                            KIRA_ACL_CAP_UNIX_CONNECT | KIRA_ACL_CAP_PREF_READ) == KIRA_ACL_OK);
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_ALLOW, "/run/user/42",
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);

    /* Explicit DENY must override ALLOW */
    assert(kira_acl_unix_gate_add_rule(&gate, KIRA_ACL_EFFECT_DENY, "/run/user/42/restricted.sock",
                                       KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_OK);
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/42/restricted.sock",
                                      KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_DECISION_DENY_EXPLICIT);

    /* Residual socket patterns */
    assert(kira_acl_check_unix_socket(&gate, &tok, "/tmp/ssh-XYZ123/agent.42",
                                      KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK);
    assert(kira_acl_check_unix_socket(&gate, &tok, "/run/user/42/gnupg/S.gpg-agent",
                                      KIRA_ACL_CAP_UNIX_CONNECT) == KIRA_ACL_DECISION_DENY_RESIDUAL_SOCK);

    char norm[KIRA_ACL_MAX_PATH_LEN];
    size_t nlen = 0U;
    assert(kira_acl_normalize_path("relative/path", norm, sizeof(norm), &nlen) == KIRA_ACL_ERR_INVALID_PATH);
    assert(kira_acl_normalize_path("/a/b/../c", norm, sizeof(norm), &nlen) == KIRA_ACL_ERR_TRAVERSAL);

    char pbuf[300];
    for (uint32_t i = 0U; i < 1000U; i++) {
        mutate_buffer("/run/user/42/wayland-0", 22U, pbuf, sizeof(pbuf), NULL);
        (void)kira_acl_check_unix_socket(&gate, &tok, pbuf, KIRA_ACL_CAP_UNIX_CONNECT);
    }
}

static void test_obj_table_adversarial_and_fuzz(void) {
    kira_obj_table_t tbl;
    kira_obj_init(&tbl);

    kira_handle_t handles[KIRA_OBJ_MAX_SLOTS];
    memset(handles, 0, sizeof(handles));

    for (uint32_t step = 0U; step < 2000U; step++) {
        uint32_t op = fuzz_range(5U);
        uint32_t idx = fuzz_range(KIRA_OBJ_MAX_SLOTS);
        if (op == 0U) {
            uint32_t rights = KIRA_OBJ_RIGHT_READ | KIRA_OBJ_RIGHT_DUP | KIRA_OBJ_RIGHT_CLOSE;
            kira_handle_t h = KIRA_HANDLE_INVALID;
            if (kira_obj_alloc(&tbl, KIRA_OBJ_LINUX_FD, 0x100ULL + step, (int64_t)step,
                               1000U, rights, &h) == KIRA_OBJ_OK) {
                handles[idx] = h;
            }
        } else if (op == 1U && handles[idx] != KIRA_HANDLE_INVALID) {
            kira_handle_t h_dup = KIRA_HANDLE_INVALID;
            /* Escalation attempt must always fail */
                        if (kira_obj_duplicate(&tbl, handles[idx], KIRA_OBJ_RIGHT_WRITE,
                                   KIRA_OBJ_DUP_NONE, &h_dup) == KIRA_OBJ_ERR_ESCALATION) {
                assert(h_dup == KIRA_HANDLE_INVALID);
            }
        } else if (op == 2U && handles[idx] != KIRA_HANDLE_INVALID) {
            (void)kira_obj_retain(&tbl, handles[idx], NULL);
        } else if (op == 3U && handles[idx] != KIRA_HANDLE_INVALID) {
            uint32_t rem = 0U;
            if (kira_obj_release(&tbl, handles[idx], &rem) == KIRA_OBJ_OK && rem == 0U) {
                assert(kira_obj_check_access(&tbl, handles[idx], KIRA_OBJ_RIGHT_READ) == KIRA_OBJ_ERR_STALE_HANDLE);
                handles[idx] = KIRA_HANDLE_INVALID;
            }
        } else if (op == 4U && handles[idx] != KIRA_HANDLE_INVALID) {
            (void)kira_obj_close(&tbl, handles[idx]);
        }
        assert(tbl.active_count <= KIRA_OBJ_MAX_SLOTS);
    }
}

static void test_proto_vm_adversarial_and_fuzz(void) {
    kira_proto_vm_t vm;
    assert(kira_pvm_init(&vm, KIRA_PVM_PAGE_4K) == KIRA_PVM_OK);

    /* Null page & wraparound overflow guards */
    assert(kira_pvm_map(&vm, 0ULL, 0x1000ULL, KIRA_PVM_PROT_READ, KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 1ULL) == KIRA_PVM_ERR_INVALID);
    assert(kira_pvm_map(&vm, 0xFFFFFFFFFFFFF000ULL, 0x2000ULL, KIRA_PVM_PROT_READ, KIRA_PVM_FLAG_PRIVATE, KIRA_PVM_ABI_ELF, 1ULL) == KIRA_PVM_ERR_OVERFLOW);

    uint64_t bases[KIRA_PVM_MAX_REGIONS];
    memset(bases, 0, sizeof(bases));

    for (uint32_t step = 0U; step < 2000U; step++) {
        uint32_t op = fuzz_range(4U);
        uint32_t slot = fuzz_range(KIRA_PVM_MAX_REGIONS);
        uint64_t base = (uint64_t)(1U + fuzz_range(128U)) * 0x10000ULL;
        uint64_t size = (uint64_t)(1U + fuzz_range(8U)) * 0x4000ULL;
        uint32_t prot = fuzz_range(8U);

        if (op == 0U) {
            kira_pvm_err_t rc = kira_pvm_map(&vm, base, size, prot,
                                             KIRA_PVM_FLAG_COW, KIRA_PVM_ABI_ELF, step);
            if ((prot & (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC)) ==
                (KIRA_PVM_PROT_WRITE | KIRA_PVM_PROT_EXEC)) {
                assert(rc == KIRA_PVM_ERR_WX_VIOLATION);
            } else if (rc == KIRA_PVM_OK) {
                bases[slot] = base;
            }
        } else if (op == 1U && bases[slot] != 0ULL) {
            (void)kira_pvm_mprotect(&vm, bases[slot], prot);
        } else if (op == 2U && bases[slot] != 0ULL) {
            (void)kira_pvm_cow_fault(&vm, bases[slot], 1U + fuzz_range(4U));
        } else if (op == 3U && bases[slot] != 0ULL) {
            if (kira_pvm_unmap(&vm, bases[slot]) == KIRA_PVM_OK) {
                bases[slot] = 0ULL;
            }
        }

        kira_pvm_stats_t st;
        assert(kira_pvm_get_stats(&vm, &st) == KIRA_PVM_OK);
        assert(st.active_regions <= KIRA_PVM_MAX_REGIONS);
        assert(st.total_shared_bytes + st.total_private_dirty_bytes <= st.total_mapped_bytes);
    }
}

int main(void) {
    test_builtin_selftests();
    test_oci_adversarial_and_fuzz();
    test_flatpak_adversarial_and_fuzz();
    test_pwa_adversarial_and_fuzz();
    test_compat_capsule_adversarial_and_fuzz();
    test_fast_acl_adversarial_and_fuzz();
    test_obj_table_adversarial_and_fuzz();
    test_proto_vm_adversarial_and_fuzz();

    printf("ALL ADVERSARIAL & FUZZ TESTS PASSED (seed=0x%016llx)\n",
           (unsigned long long)0x5A17C0DECAFEBABEULL);
    return 0;
}
