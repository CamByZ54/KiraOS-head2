/*
 * KiraOS Team 4 — Pure ISO C11 Adversarial Release QA Suite
 *
 * Exercises adversarial security, parsing, cryptographic, and boundary
 * invariants across core AI and credential broker modules:
 *   - Credential broker & keyseal HMAC-SHA256 assertion verification
 *   - Post-JSON sink-typed argument sanitizer & SSRF/taint enforcement
 *   - Output guard pagination, JSON depth scanning, and ANSI/BiDi stripping
 *   - GGUF header bounds, overflow-safe tensor sizing, MXFP4 & span validation
 *   - JSON-RPC 2.0 / KiraMCP v2 strict envelope, tool-name, and wire framing
 *
 * Guarantees: pure ISO C11, zero VLAs, zero static mutable .bss, < 0.5 s runtime.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kira_arg_sanitize.h"
#include "kira_gguf.h"
#include "kira_jsonrpc.h"
#include "kira_keyseal.h"
#include "kira_output_guard.h"

static void qa_check(int cond, const char *label, int *pass, int *fail) {
    if (cond) {
        (*pass)++;
        printf("[PASS] %s\n", label);
    } else {
        (*fail)++;
        printf("[FAIL] %s\n", label);
    }
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)((v >> 32) & 0xFFFFFFFFULL));
}

static void test_credbroker_adversarial(int *pass, int *fail) {
    kira_credbroker_t broker;
    kira_cred_caller_t owner = { 1000U, 4242U, "org.kiraos.agent" };
    kira_cred_caller_t wrong_uid = { 1001U, 4242U, "org.kiraos.agent" };
    kira_cred_caller_t wrong_app = { 1000U, 4242U, "org.evil.impostor" };
    kira_cred_handle_t handle;
    kira_cred_assertion_t assertion;
    kira_cred_assertion_t replayed;
    kira_cred_assertion_t tampered;
    uint8_t master_key[32];
    uint8_t salt[KIRA_KEYSEAL_SALT_LEN];
    uint8_t nonce1[KIRA_CREDBROKER_NONCE_LEN];
    uint8_t nonce2[KIRA_CREDBROKER_NONCE_LEN];
    uint8_t nonce3[KIRA_CREDBROKER_NONCE_LEN];
    const uint8_t secret[] = "kira-release-qa-ephemeral-signing-key-32b";
    const uint8_t payload[] = "{\"action\":\"deploy\",\"target\":\"staging\"}";
    uint8_t altered_payload[sizeof(payload)];
    int repeat_ok = 1;
    size_t i;

    /* 1. Built-in selftests and idempotency */
    qa_check(kira_keyseal_selftest() == 0,
             "keyseal built-in selftest passes", pass, fail);
    qa_check(kira_credbroker_selftest() == 0,
             "credbroker built-in HMAC-SHA256 selftest passes", pass, fail);

    for (i = 0U; i < 8U; ++i) {
        if (kira_credbroker_selftest() != 0) {
            repeat_ok = 0;
            break;
        }
    }
    qa_check(repeat_ok,
             "credbroker selftest is idempotent across 8 consecutive runs",
             pass, fail);

    /* 2. Direct HMAC-SHA256 assertion verification, tamper, replay & scope checks */
    for (i = 0U; i < sizeof(master_key); ++i) {
        master_key[i] = (uint8_t)(0x5AU ^ (uint8_t)(i * 13U + 7U));
    }
    for (i = 0U; i < sizeof(salt); ++i) {
        salt[i] = (uint8_t)(0xA1U + (uint8_t)i);
        nonce1[i] = (uint8_t)(0x10U + (uint8_t)i);
        nonce2[i] = (uint8_t)(0x20U + (uint8_t)i);
        nonce3[i] = (uint8_t)(0x30U + (uint8_t)i);
    }

    qa_check(kira_credbroker_init(&broker, master_key,
                                  KIRA_KEK_TIER_FIDO2_HMAC, 10000ULL) == KIRA_CREDBROKER_OK,
             "credbroker_init succeeds with FIDO2 HMAC KEK tier", pass, fail);

    qa_check(kira_credbroker_issue(&broker, &owner, "mcp.signer",
                                   KIRA_CRED_SCOPE_SIGN | KIRA_CRED_SCOPE_VERIFY,
                                   KIRA_CRED_FLAG_REQUIRE_PRESENCE,
                                   KIRA_KEK_TIER_FIDO2_HMAC,
                                   10000ULL, 60000ULL,
                                   salt, secret, sizeof(secret) - 1U,
                                   &handle) == KIRA_CREDBROKER_OK,
             "credbroker_issue mints scoped handle with presence requirement",
             pass, fail);

    /* Presence required must fail closed when user_present is false */
    qa_check(kira_credbroker_sign_assertion(&broker, &owner, "mcp.signer", &handle,
                                            KIRA_CRED_SCOPE_SIGN, false, 10100ULL,
                                            nonce1, payload, sizeof(payload) - 1U,
                                            &assertion) == KIRA_CREDBROKER_ERR_CONSENT_REQUIRED,
             "credbroker_sign_assertion enforces user presence consent", pass, fail);

    /* Valid sign & verify */
    qa_check(kira_credbroker_sign_assertion(&broker, &owner, "mcp.signer", &handle,
                                            KIRA_CRED_SCOPE_SIGN, true, 10100ULL,
                                            nonce1, payload, sizeof(payload) - 1U,
                                            &assertion) == KIRA_CREDBROKER_OK,
             "credbroker_sign_assertion produces valid HMAC-SHA256 assertion",
             pass, fail);

    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.signer", &handle,
                                              10150ULL, payload, sizeof(payload) - 1U,
                                              &assertion) == KIRA_CREDBROKER_OK,
             "credbroker_verify_assertion accepts authentic HMAC-SHA256 assertion",
             pass, fail);

    /* Reusing the same challenge nonce must be rejected as replay */
    qa_check(kira_credbroker_sign_assertion(&broker, &owner, "mcp.signer", &handle,
                                            KIRA_CRED_SCOPE_SIGN, true, 10160ULL,
                                            nonce1, payload, sizeof(payload) - 1U,
                                            &replayed) == KIRA_CREDBROKER_ERR_REPLAY,
             "credbroker_sign_assertion rejects replayed challenge nonce", pass, fail);

    /* Fresh assertion: verify 1-bit tag tamper, payload tamper, and caller/domain mismatch */
    qa_check(kira_credbroker_sign_assertion(&broker, &owner, "mcp.signer", &handle,
                                            KIRA_CRED_SCOPE_SIGN, true, 10200ULL,
                                            nonce2, payload, sizeof(payload) - 1U,
                                            &assertion) == KIRA_CREDBROKER_OK,
             "credbroker_sign_assertion succeeds for second nonce", pass, fail);

    tampered = assertion;
    tampered.tag[0] ^= 0x01U;
    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.signer", &handle,
                                              10210ULL, payload, sizeof(payload) - 1U,
                                              &tampered) == KIRA_CREDBROKER_ERR_AUTH_FAIL,
             "credbroker_verify_assertion rejects 1-bit tampered tag (byte 0)",
             pass, fail);

    tampered = assertion;
    tampered.tag[KIRA_CREDBROKER_ASSERTION_LEN - 1U] ^= 0x80U;
    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.signer", &handle,
                                              10210ULL, payload, sizeof(payload) - 1U,
                                              &tampered) == KIRA_CREDBROKER_ERR_AUTH_FAIL,
             "credbroker_verify_assertion rejects 1-bit tampered tag (byte 31)",
             pass, fail);

    memcpy(altered_payload, payload, sizeof(payload));
    altered_payload[2] ^= 0x01U;
    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.signer", &handle,
                                              10210ULL, altered_payload,
                                              sizeof(payload) - 1U,
                                              &assertion) == KIRA_CREDBROKER_ERR_AUTH_FAIL,
             "credbroker_verify_assertion rejects tampered payload", pass, fail);

    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.other", &handle,
                                              10210ULL, payload, sizeof(payload) - 1U,
                                              &assertion) != KIRA_CREDBROKER_OK &&
             kira_credbroker_verify_assertion(&broker, &wrong_uid, "mcp.signer", &handle,
                                              10210ULL, payload, sizeof(payload) - 1U,
                                              &assertion) != KIRA_CREDBROKER_OK &&
             kira_credbroker_verify_assertion(&broker, &wrong_app, "mcp.signer", &handle,
                                              10210ULL, payload, sizeof(payload) - 1U,
                                              &assertion) != KIRA_CREDBROKER_OK,
             "credbroker_verify_assertion rejects cross-domain, cross-UID, and cross-app reuse",
             pass, fail);

    /* Authentic second assertion still verifies after failed tamper probes */
    qa_check(kira_credbroker_verify_assertion(&broker, &owner, "mcp.signer", &handle,
                                              10220ULL, payload, sizeof(payload) - 1U,
                                              &assertion) == KIRA_CREDBROKER_OK,
             "failed tamper probes do not poison authentic assertion verification",
             pass, fail);

    /* Revocation and lock enforcement */
    qa_check(kira_credbroker_revoke(&broker, &owner, &handle) == KIRA_CREDBROKER_OK &&
             kira_credbroker_sign_assertion(&broker, &owner, "mcp.signer", &handle,
                                            KIRA_CRED_SCOPE_SIGN, true, 10300ULL,
                                            nonce3, payload, sizeof(payload) - 1U,
                                            &assertion) == KIRA_CREDBROKER_ERR_REVOKED,
             "revoked handle cannot sign new assertions", pass, fail);

    kira_credbroker_lock(&broker);
    qa_check(kira_credbroker_issue(&broker, &owner, "mcp.signer",
                                   KIRA_CRED_SCOPE_SIGN, KIRA_CRED_FLAG_NONE,
                                   KIRA_KEK_TIER_PASSPHRASE, 10400ULL, 10000ULL,
                                   salt, secret, sizeof(secret) - 1U,
                                   &handle) == KIRA_CREDBROKER_ERR_LOCKED,
             "locked broker refuses new credential issuance", pass, fail);

    kira_credbroker_destroy(&broker);
}

static void test_arg_sanitize_adversarial(int *pass, int *fail) {
    char out[128];

    /* 1. SSRF IPv4, IPv6, and IPv4-mapped IPv6 blocking */
    qa_check(kira_arg_is_blocked_ip_str("127.0.0.1") == 1 &&
             kira_arg_is_blocked_ip_str("10.0.0.1") == 1 &&
             kira_arg_is_blocked_ip_str("172.16.0.1") == 1 &&
             kira_arg_is_blocked_ip_str("192.168.1.1") == 1 &&
             kira_arg_is_blocked_ip_str("169.254.169.254") == 1 &&
             kira_arg_is_blocked_ip_str("100.64.0.1") == 1 &&
             kira_arg_is_blocked_ip_str("0.0.0.0") == 1 &&
             kira_arg_is_blocked_ip_str("224.0.0.1") == 1,
             "arg_sanitize blocks private, loopback, metadata, CGNAT, and multicast IPv4",
             pass, fail);

    qa_check(kira_arg_is_blocked_ip_str("::1") == 1 &&
             kira_arg_is_blocked_ip_str("::") == 1 &&
             kira_arg_is_blocked_ip_str("fe80::1") == 1 &&
             kira_arg_is_blocked_ip_str("fc00::1") == 1 &&
             kira_arg_is_blocked_ip_str("::ffff:127.0.0.1") == 1 &&
             kira_arg_is_blocked_ip_str("::ffff:169.254.169.254") == 1 &&
             kira_arg_is_blocked_ip_str("64:ff9b::10.0.0.1") == 1,
             "arg_sanitize blocks loopback, link-local, ULA, IPv4-mapped, and NAT64 IPv6",
             pass, fail);

    qa_check(kira_arg_is_blocked_ip_str("8.8.8.8") == 0 &&
             kira_arg_is_blocked_ip_str("1.1.1.1") == 0 &&
             kira_arg_is_blocked_ip_str("2606:4700:4700::1111") == 0 &&
             kira_arg_is_blocked_ip_str(NULL) == 1 &&
             kira_arg_is_blocked_ip_str("") == 1 &&
             kira_arg_is_blocked_ip_str("not-an-ip") == 1,
             "arg_sanitize allows public IPs and fails closed on NULL/invalid literals",
             pass, fail);

    /* 2. Per-sink validation (EXEC, PATH, SQL, URL) */
    qa_check(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "status-check", out, sizeof(out)) == 0 &&
             strcmp(out, "status-check") == 0 &&
             kira_arg_sanitize_sink(KIRA_SINK_EXEC, "/bin/sh", out, sizeof(out)) == -1 &&
             out[0] == '\0' &&
             kira_arg_sanitize_sink(KIRA_SINK_EXEC, "foo;id", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_EXEC, "foo$(whoami)", out, sizeof(out)) == -1,
             "arg_sanitize EXEC sink accepts safe tokens and rejects absolute/shell-injected input",
             pass, fail);

    qa_check(kira_arg_sanitize_sink(KIRA_SINK_PATH, "../../etc/passwd", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_PATH, "/etc/shadow", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_PATH, "~/private/key", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_PATH, "dir\\evil", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_PATH, "models/llama-q4.gguf", out, sizeof(out)) == 0,
             "arg_sanitize PATH sink rejects traversal, absolute, tilde, and backslash paths",
             pass, fail);

    qa_check(kira_arg_sanitize_sink(KIRA_SINK_SQL, "alice_42", out, sizeof(out)) == 0 &&
             kira_arg_sanitize_sink(KIRA_SINK_SQL, "1; DROP TABLE users", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_SQL, "admin'--", out, sizeof(out)) == -1,
             "arg_sanitize SQL sink rejects stacked queries and SQL comment injection",
             pass, fail);

    qa_check(kira_arg_sanitize_sink(KIRA_SINK_URL, "https://example.com/api/v1", out, sizeof(out)) == 0 &&
             kira_arg_sanitize_sink(KIRA_SINK_URL, "http://169.254.169.254/latest/meta-data", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_URL, "http://[::ffff:127.0.0.1]/admin", out, sizeof(out)) == -1 &&
             kira_arg_sanitize_sink(KIRA_SINK_URL, "file:///etc/passwd", out, sizeof(out)) == -1,
             "arg_sanitize URL sink rejects metadata/loopback SSRF and file:// scheme",
             pass, fail);

    qa_check(kira_arg_sanitize_sink(KIRA_SINK_EXEC, "too-long-token", out, 5U) == -1 &&
             out[0] == '\0' &&
             kira_arg_sanitize_sink(KIRA_SINK_EXEC, "ok", out, 0U) == -1,
             "arg_sanitize rejects insufficient output capacity and clears destination",
             pass, fail);

    /* 3. Privileged sink-taint policy */
    qa_check(kira_arg_sanitize_is_privileged_tool("exec") == 1 &&
             kira_arg_sanitize_is_privileged_tool("write_file") == 1 &&
             kira_arg_sanitize_is_privileged_tool("ota_apply") == 1 &&
             kira_arg_sanitize_is_privileged_tool("firewall_rule") == 1 &&
             kira_arg_sanitize_is_privileged_tool("list_files") == 0 &&
             kira_arg_sanitize_is_privileged_tool(NULL) == 0,
             "arg_sanitize classifies privileged vs read-only tools accurately",
             pass, fail);

    qa_check(kira_arg_sanitize_sink_tainted(1ULL << 2, 2U, "exec") == -1 &&
             kira_arg_sanitize_sink_tainted(1ULL << 2, 1U, "exec") == 0 &&
             kira_arg_sanitize_sink_tainted(0ULL, 64U, "exec") == -1 &&
             kira_arg_sanitize_sink_tainted(1ULL << 2, 2U, "list_files") == 0,
             "arg_sanitize blocks tainted or out-of-range args on privileged tools only",
             pass, fail);

    /* 4. Control character, traversal, and shell metacharacter guard */
    qa_check(kira_arg_reject_control_and_traversal("model-q4_k.gguf", 64U) == 0 &&
             kira_arg_reject_control_and_traversal(NULL, 64U) == -1 &&
             kira_arg_reject_control_and_traversal("overlong-argument", 8U) == -1 &&
             kira_arg_reject_control_and_traversal("bad\x1b[31mseq", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("line1\r\nline2", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("../secret", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("a;b", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("a|b", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("$(id)", 64U) == -1 &&
             kira_arg_reject_control_and_traversal("`id`", 64U) == -1,
             "arg_reject_control_and_traversal blocks control bytes, traversal, and shell metachars",
             pass, fail);
}

static void test_output_guard_adversarial(int *pass, int *fail) {
    const char depth8[] = "[[[[[[[[]]]]]]]]";
    const char depth9[] = "[[[[[[[[[]]]]]]]]]";
    const char quoted_deep[] = "{\"k\":\"[[[[[[[[[[\\\"{\\\"]]]]]]]]]]\"}";
    char big_src[5000];
    char page_buf[KIRA_OUTGUARD_MAX_BYTES + 1U];
    kira_og_result_t res;
    char clean_out[128];
    char small_out[8];
    uint32_t stripped = 0U;

    /* 1. Iterative JSON depth validation */
    qa_check(kira_outguard_check_json_depth(NULL, 1U, KIRA_OUTGUARD_MAX_DEPTH) == -1 &&
             kira_outguard_check_json_depth(depth8, sizeof(depth8) - 1U, KIRA_OUTGUARD_MAX_DEPTH) == 0 &&
             kira_outguard_check_json_depth(depth9, sizeof(depth9) - 1U, KIRA_OUTGUARD_MAX_DEPTH) == -1 &&
             kira_outguard_check_json_depth(quoted_deep, sizeof(quoted_deep) - 1U, KIRA_OUTGUARD_MAX_DEPTH) == 0,
             "output_guard enforces depth<=8 while ignoring escaped brackets inside JSON strings",
             pass, fail);

    /* 2. 4 KiB pagination cap & mandatory external taint tagging */
    memset(big_src, 'A', sizeof(big_src));
    qa_check(kira_outguard_cap(big_src, sizeof(big_src), 0U, NULL, sizeof(page_buf), &res) == KIRA_OG_ERR_INVAL &&
             res.taint_ext == 1U &&
             kira_outguard_cap(big_src, sizeof(big_src), sizeof(big_src) + 1U,
                               page_buf, sizeof(page_buf), &res) == KIRA_OG_ERR_INVAL &&
             res.taint_ext == 1U,
             "output_guard_cap fails closed on invalid dst or out-of-range cursor with taint_ext=1",
             pass, fail);

    qa_check(kira_outguard_cap(big_src, sizeof(big_src), 0U,
                               page_buf, sizeof(page_buf), &res) == KIRA_OG_TRUNCATED &&
             res.written == KIRA_OUTGUARD_MAX_BYTES &&
             res.truncated == 1U &&
             res.next_cursor == KIRA_OUTGUARD_MAX_BYTES &&
             res.taint_ext == 1U &&
             page_buf[KIRA_OUTGUARD_MAX_BYTES] == '\0',
             "output_guard_cap truncates 5000B payload at 4096B with cursor pagination",
             pass, fail);

    qa_check(kira_outguard_cap(big_src, sizeof(big_src), res.next_cursor,
                               page_buf, sizeof(page_buf), &res) == KIRA_OG_OK &&
             res.written == (sizeof(big_src) - KIRA_OUTGUARD_MAX_BYTES) &&
             res.truncated == 0U &&
             res.next_cursor == 0U &&
             res.taint_ext == 1U,
             "output_guard_cap delivers final page cleanly and clears next_cursor",
             pass, fail);

    /* 3. Redacted status strings */
    qa_check(strcmp(kira_outguard_redact_err(KIRA_OG_OK), "OK") == 0 &&
             strcmp(kira_outguard_redact_err(KIRA_OG_TRUNCATED), "TRUNCATED") == 0 &&
             strcmp(kira_outguard_redact_err(KIRA_OG_ERR_DEPTH), "ERR_DEPTH_EXCEEDED") == 0 &&
             strcmp(kira_outguard_redact_err(KIRA_OG_ERR_INVAL), "ERR_INVALID") == 0,
             "output_guard_redact_err returns static non-leaking status strings",
             pass, fail);

    /* 4. ANSI CSI/OSC and UTF-8 BiDi Trojan Source stripping */
    {
        const char adversarial[] =
            "\x1b[31;1mAlert\x1b[0m \x1b]0;Spoof\x07"
            "\xE2\x80\xAE" "safe" "\xE2\x81\xA6" "ok" "\xE2\x81\xA9"
            " \x1b]8;;https://evil.invalid\x1b\\link\x1b]8;;\x1b\\";
        qa_check(kira_output_guard_sanitize_bidi_and_ansi(
                     adversarial, sizeof(adversarial) - 1U,
                     clean_out, sizeof(clean_out), &stripped) == 0 &&
                 stripped == 8U &&
                 strcmp(clean_out, "Alert safeok link") == 0,
                 "output_guard strips ANSI CSI, OSC (BEL/ST), and UTF-8 BiDi overrides",
                 pass, fail);
    }

    {
        /* UTF-8 Devanagari passthrough & truncation signaling */
        const char utf8_msg[] = "\xE0\xA4\xA8\xE0\xA4\xAE\xE0\xA4\xB8\xE0\xA5\x8D\xE0\xA4\xA4\xE0\xA5\x87 Kira";
        qa_check(kira_output_guard_sanitize_bidi_and_ansi(
                     utf8_msg, sizeof(utf8_msg) - 1U,
                     clean_out, sizeof(clean_out), &stripped) == 0 &&
                 stripped == 0U &&
                 strcmp(clean_out, utf8_msg) == 0 &&
                 kira_output_guard_sanitize_bidi_and_ansi(
                     "0123456789", 10U, small_out, sizeof(small_out), &stripped) == 1 &&
                 strcmp(small_out, "0123456") == 0 &&
                 kira_output_guard_sanitize_bidi_and_ansi(
                     "x", 1U, NULL, 8U, &stripped) == -1,
                 "output_guard preserves valid UTF-8, reports truncation, and rejects NULL out",
                 pass, fail);
    }
}

static void test_gguf_adversarial(int *pass, int *fail) {
    /* 1. Strict header & bounds validation */
    qa_check(kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, KIRA_GGUF_VERSION_V3,
                                              128ULL, 64ULL, 1048576ULL) == 0 &&
             kira_gguf_validate_header_strict(0xDEADBEEFU, KIRA_GGUF_VERSION_V3,
                                              1ULL, 1ULL, 4096ULL) != 0 &&
             kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, 4U,
                                              1ULL, 1ULL, 4096ULL) != 0 &&
             kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, KIRA_GGUF_VERSION_V3,
                                              KIRA_GGUF_MAX_TENSORS_STRICT + 1ULL,
                                              1ULL, 1048576ULL) != 0 &&
             kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, KIRA_GGUF_VERSION_V3,
                                              1ULL, KIRA_GGUF_MAX_KV_STRICT + 1ULL,
                                              1048576ULL) != 0 &&
             kira_gguf_validate_header_strict(KIRA_GGUF_MAGIC, KIRA_GGUF_VERSION_V3,
                                              1ULL, 1ULL, 16ULL) != 0,
             "gguf_validate_header_strict rejects bad magic, version, count DoS, and tiny file",
             pass, fail);

    /* 2. Overflow-safe tensor byte sizing */
    {
        const uint64_t ok_dims[2] = { 1024ULL, 512ULL };
        const uint64_t ovf_dims[2] = { (1ULL << 33), (1ULL << 33) };
        uint64_t bytes = 0ULL;

        qa_check(kira_gguf_checked_tensor_bytes(ok_dims, 2U, 4U, &bytes) == 0 &&
                 bytes == (1024ULL * 512ULL * 4ULL) &&
                 kira_gguf_checked_tensor_bytes(ovf_dims, 2U, 4U, &bytes) != 0 &&
                 kira_gguf_checked_tensor_bytes(ok_dims, 0U, 4U, &bytes) != 0 &&
                 kira_gguf_checked_tensor_bytes(ok_dims, KIRA_GGUF_MAX_DIMS + 1U, 4U, &bytes) != 0 &&
                 kira_gguf_checked_tensor_bytes(ok_dims, 2U, 0U, &bytes) != 0,
                 "gguf_checked_tensor_bytes computes valid sizes and catches 64-bit overflow/bad dims",
                 pass, fail);
    }

    /* 3. OCP MXFP4 E8M0 NaN scale rejection & tensor bounds */
    qa_check(!kira_gguf_mxfp4_block_valid(KIRA_GGUF_MXFP4_E8M0_NAN) &&
             kira_gguf_mxfp4_block_valid(0x7FU) &&
             kira_gguf_validate_mxfp4_tensor(64ULL, 4ULL, 128ULL, 1024ULL) == 0 &&
             kira_gguf_validate_mxfp4_tensor(31ULL, 4ULL, 128ULL, 1024ULL) != 0 &&
             kira_gguf_validate_mxfp4_tensor(64ULL, 4ULL, 960ULL, 1024ULL) != 0 &&
             kira_gguf_validate_mxfp4_tensor(64ULL, 4ULL, UINT64_MAX - 16ULL, UINT64_MAX) != 0,
             "gguf MXFP4 rejects E8M0 NaN scales, unaligned ne0, and out-of-bounds offsets",
             pass, fail);

    /* 4. Zero-copy monotonic span validator */
    {
        const uint64_t ok_off[3] = { 0ULL, 64ULL, 192ULL };
        const uint64_t ok_sz[3]  = { 64ULL, 128ULL, 64ULL };
        const uint64_t overlap_off[2] = { 0ULL, 32ULL };
        const uint64_t overlap_sz[2]  = { 64ULL, 64ULL };
        const uint64_t ovf_off[1] = { UINT64_MAX - 8ULL };
        const uint64_t ovf_sz[1]  = { 32ULL };

        qa_check(kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 3U, 256ULL) == 0 &&
                 kira_gguf_zc_validate_spans_monotonic(overlap_off, overlap_sz, 2U, 256ULL) != 0 &&
                 kira_gguf_zc_validate_spans_monotonic(ok_off, ok_sz, 3U, 200ULL) != 0 &&
                 kira_gguf_zc_validate_spans_monotonic(ovf_off, ovf_sz, 1U, UINT64_MAX) != 0,
                 "gguf monotonic span validator rejects overlap, truncation, and uint64 overflow",
                 pass, fail);
    }

    /* 5. Malformed binary header parse fails closed */
    {
        uint8_t bad_buf[24];
        kira_gguf_file_t parsed;

        memset(&parsed, 0, sizeof(parsed));
        bad_buf[0] = (uint8_t)'B';
        bad_buf[1] = (uint8_t)'A';
        bad_buf[2] = (uint8_t)'D';
        bad_buf[3] = (uint8_t)'!';
        wr_le32(bad_buf + 4, KIRA_GGUF_VERSION_V3);
        wr_le64(bad_buf + 8, 0ULL);
        wr_le64(bad_buf + 16, 0ULL);

        qa_check(kira_gguf_parse(NULL, sizeof(bad_buf), &parsed) == KIRA_GGUF_ERR_ARGS &&
                 kira_gguf_parse(bad_buf, 3U, &parsed) == KIRA_GGUF_ERR_TRUNCATED &&
                 kira_gguf_parse(bad_buf, sizeof(bad_buf), &parsed) == KIRA_GGUF_ERR_MAGIC,
                 "gguf_parse rejects NULL, truncated buffer, and invalid magic cleanly",
                 pass, fail);

        bad_buf[0] = (uint8_t)'G';
        bad_buf[1] = (uint8_t)'G';
        bad_buf[2] = (uint8_t)'U';
        bad_buf[3] = (uint8_t)'F';
        wr_le32(bad_buf + 4, KIRA_GGUF_VERSION_V3);
        qa_check(kira_gguf_parse(bad_buf, 12U, &parsed) == KIRA_GGUF_ERR_TRUNCATED,
                 "gguf_parse rejects valid-magic truncated header cleanly", pass, fail);

        wr_le32(bad_buf + 4, 99U);
        qa_check(kira_gguf_parse(bad_buf, sizeof(bad_buf), &parsed) == KIRA_GGUF_ERR_VERSION,
                 "gguf_parse rejects unsupported GGUF version 99", pass, fail);

        wr_le32(bad_buf + 4, KIRA_GGUF_VERSION_V3);
        wr_le64(bad_buf + 8, 0ULL);
        wr_le64(bad_buf + 16, KIRA_GGUF_MAX_KV + 5ULL);
        qa_check(kira_gguf_parse(bad_buf, sizeof(bad_buf), &parsed) == KIRA_GGUF_ERR_LIMIT,
                 "gguf_parse rejects adversarial kv_count above safety limit",
                 pass, fail);
    }
}

static void test_jsonrpc_adversarial(int *pass, int *fail) {
    /* 1. Strict JSON-RPC 2.0 request envelope validator */
    {
        const char valid_req[] =
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"ping\"}}";
        const char missing_method[] = "{\"jsonrpc\":\"2.0\",\"id\":7}";
        const char unclosed_str[]   = "{\"jsonrpc\":\"2.0\",\"method\":\"ping}";
        const char bad_nest[]       =
            "{\"jsonrpc\":\"2.0\",\"method\":\"x\",\"params\":"
            "[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]}";
        const char embedded_nul[]   = "{\"jsonrpc\":\"2.0\",\"method\":\"a\0b\"}";

        qa_check(kira_jsonrpc_validate_request_strict(valid_req, sizeof(valid_req) - 1U) == 0 &&
                 kira_jsonrpc_validate_request_strict(NULL, 10U) == -EINVAL &&
                 kira_jsonrpc_validate_request_strict("", 0U) == -EINVAL &&
                 kira_jsonrpc_validate_request_strict(valid_req, KIRA_JSONRPC_MAX_BYTES_STRICT + 1U) == -EMSGSIZE &&
                 kira_jsonrpc_validate_request_strict(embedded_nul, sizeof(embedded_nul) - 1U) == -EINVAL &&
                 kira_jsonrpc_validate_request_strict(bad_nest, sizeof(bad_nest) - 1U) == -E2BIG &&
                 kira_jsonrpc_validate_request_strict(missing_method, sizeof(missing_method) - 1U) == -EINVAL &&
                 kira_jsonrpc_validate_request_strict(unclosed_str, sizeof(unclosed_str) - 1U) == -EINVAL,
                 "jsonrpc_validate_request_strict enforces size, NUL, depth, syntax, and required keys",
                 pass, fail);
    }

    /* 2. Tool-name validation */
    {
        char overlong[66];
        memset(overlong, 'a', 65U);
        overlong[65] = '\0';

        qa_check(kira_jsonrpc_validate_tool_name("kira.fs_read-1") == 0 &&
                 kira_jsonrpc_validate_tool_name(NULL) == -1 &&
                 kira_jsonrpc_validate_tool_name("") == -1 &&
                 kira_jsonrpc_validate_tool_name("../escape") == -1 &&
                 kira_jsonrpc_validate_tool_name("UpperTool") == -1 &&
                 kira_jsonrpc_validate_tool_name("tool;id") == -1 &&
                 kira_jsonrpc_validate_tool_name("tool name") == -1 &&
                 kira_jsonrpc_validate_tool_name(overlong) == -1,
                 "jsonrpc_validate_tool_name rejects traversal, uppercase, metachars, spaces, and >64B",
                 pass, fail);
    }

    /* 3. String-aware nesting depth checker */
    {
        const char quoted_braces[] = "{\"s\":\"{{{{{{{{{{\\\"}\\\"}}}}}}}}}}\"}";
        const char deep_braces[]   = "{{{{{{{{{}}}}}}}}}";

        qa_check(kira_jsonrpc_check_depth(quoted_braces, sizeof(quoted_braces) - 1U, 4U) == 0 &&
                 kira_jsonrpc_check_depth(deep_braces, sizeof(deep_braces) - 1U, 4U) == -1,
                 "jsonrpc_check_depth ignores quoted braces and blocks real over-nesting",
                 pass, fail);
    }

    /* 4. Wire framing encode/decode & malformed header rejection */
    {
        const char payload[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"kira/ping\"}";
        char wire[256];
        size_t wire_len = 0U;
        const char *dec_payload = NULL;
        size_t dec_len = 0U;
        size_t consumed = 0U;
        const char bad_hdr[] = "Content-Length: -5\r\n\r\n{}";
        const char huge_hdr[] = "Content-Length: 999999999\r\n\r\n{}";

        qa_check(kira_mcp_frame_encode(payload, sizeof(payload) - 1U,
                                       wire, sizeof(wire), &wire_len) == KIRA_RPC_OK &&
                 kira_mcp_frame_decode(wire, wire_len, &dec_payload, &dec_len, &consumed) == KIRA_RPC_OK &&
                 dec_len == (sizeof(payload) - 1U) &&
                 consumed == wire_len &&
                 memcmp(dec_payload, payload, dec_len) == 0,
                 "mcp_frame_encode/decode round-trips framed JSON-RPC message",
                 pass, fail);

        qa_check(kira_mcp_frame_decode(wire, wire_len - 3U, &dec_payload, &dec_len, &consumed) == KIRA_RPC_STATUS_INCOMPLETE &&
                 kira_mcp_frame_decode(bad_hdr, sizeof(bad_hdr) - 1U, &dec_payload, &dec_len, &consumed) < 0 &&
                 kira_mcp_frame_decode(huge_hdr, sizeof(huge_hdr) - 1U, &dec_payload, &dec_len, &consumed) < 0,
                 "mcp_frame_decode detects truncated frames and rejects negative/oversized Content-Length",
                 pass, fail);
    }

    /* 5. JSON-RPC 2.0 parser error classification */
    {
        kira_rpc_msg_t msg;
        int32_t rpc_err = 0;
        const char bad_json[] = "{not-json";
        const char bad_ver[]  = "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"kira/ping\"}";
        const char empty_obj[] = "{}";

        qa_check(kira_rpc_parse(bad_json, sizeof(bad_json) - 1U, &msg, &rpc_err) != KIRA_RPC_OK &&
                 rpc_err == KIRA_RPC_ERR_PARSE,
                 "rpc_parse classifies malformed JSON as KIRA_RPC_ERR_PARSE",
                 pass, fail);

        rpc_err = 0;
        qa_check(kira_rpc_parse(bad_ver, sizeof(bad_ver) - 1U, &msg, &rpc_err) != KIRA_RPC_OK &&
                 rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
                 "rpc_parse rejects jsonrpc version 1.0 as KIRA_RPC_ERR_INVALID_REQUEST",
                 pass, fail);

        rpc_err = 0;
        qa_check(kira_rpc_parse(empty_obj, sizeof(empty_obj) - 1U, &msg, &rpc_err) != KIRA_RPC_OK &&
                 rpc_err == KIRA_RPC_ERR_INVALID_REQUEST,
                 "rpc_parse rejects empty object envelope as KIRA_RPC_ERR_INVALID_REQUEST",
                 pass, fail);
    }
}

int main(void) {
    int pass = 0;
    int fail = 0;

    test_credbroker_adversarial(&pass, &fail);
    test_arg_sanitize_adversarial(&pass, &fail);
    test_output_guard_adversarial(&pass, &fail);
    test_gguf_adversarial(&pass, &fail);
    test_jsonrpc_adversarial(&pass, &fail);

    printf("Team 4 Adversarial QA Summary: PASS=%d FAIL=%d\n", pass, fail);
    return (fail == 0) ? 0 : 1;
}
