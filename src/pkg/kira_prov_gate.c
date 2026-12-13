#define _GNU_SOURCE

#include "kira_prov_gate.h"

#include <string.h>

#if defined(__linux__)
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#endif

/*
 * N145 Kira-ProvGate — Clean-room ISO C11 implementation.
 * Zero static .bss globals, zero heap allocations, constant-time hash checks,
 * explicit bounds checks on every buffer read/write.
 */

static const uint8_t K_PROV_RECORD_DOM[10] = {
    'K', 'i', 'r', 'a', 'P', 'r', 'o', 'v', 'V', '1'
};

static const uint8_t K_PROV_PROFILE_DOM[10] = {
    'K', 'i', 'r', 'a', 'P', 'r', 'o', 'f', 'V', '1'
};

/* ---- Little-endian byte codec helpers (zero strict-aliasing casts) ---- */

static void put_u16_le(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void put_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
    p[4] = (uint8_t)((v >> 32) & 0xFFu);
    p[5] = (uint8_t)((v >> 40) & 0xFFu);
    p[6] = (uint8_t)((v >> 48) & 0xFFu);
    p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static uint16_t get_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t get_u64_le(const uint8_t *p) {
    return (uint64_t)p[0] |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

static kira_prov_verdict_t make_verdict(int32_t err_code) {
    kira_prov_verdict_t v;
    memset(&v, 0, sizeof(v));
    v.err_code = err_code;
    return v;
}

static bool is_zero_pk(const uint8_t pk[KIRA_PROV_PK_LEN]) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < KIRA_PROV_PK_LEN; i++) {
        acc |= pk[i];
    }
    return acc == 0u;
}

static const uint8_t *select_root_pk(uint8_t state, const kira_prov_policy_t *pol) {
    if (pol == NULL) {
        return NULL;
    }
    switch (state) {
        case KIRA_PROV_SEALED_SYS:   return pol->sys_root_pk;
        case KIRA_PROV_PKG_VERIFIED: return pol->pkg_root_pk;
        case KIRA_PROV_DEV_LOCAL:    return pol->dev_local_pk;
        default:                     return NULL;
    }
}

static bool is_ascii_alnum(unsigned char c) {
    return (c >= (unsigned char)'A' && c <= (unsigned char)'Z') ||
           (c >= (unsigned char)'a' && c <= (unsigned char)'z') ||
           (c >= (unsigned char)'0' && c <= (unsigned char)'9');
}

static bool validate_canonical_id(const char *buf, size_t cap, bool allow_dots) {
    size_t nul_pos = cap;
    for (size_t i = 0u; i < cap; i++) {
        if (buf[i] == '\0') {
            nul_pos = i;
            break;
        }
    }
    if (nul_pos == 0u || nul_pos == cap) {
        return false;
    }
    /* Require all padding bytes after NUL to be zero (canonical wire form). */
    for (size_t i = nul_pos + 1u; i < cap; i++) {
        if (buf[i] != '\0') {
            return false;
        }
    }
    if (allow_dots && (buf[0] == '.' || buf[nul_pos - 1u] == '.')) {
        return false;
    }
    for (size_t i = 0u; i < nul_pos; i++) {
        unsigned char c = (unsigned char)buf[i];
        bool ok = is_ascii_alnum(c) || c == (unsigned char)'-' || c == (unsigned char)'_';
        if (allow_dots && c == (unsigned char)'.') {
            if (i + 1u < nul_pos && buf[i + 1u] == '.') {
                return false;
            }
            ok = true;
        }
        if (!ok) {
            return false;
        }
    }
    return true;
}

/* ---- Policy & SIP Entitlements ---- */

void kira_prov_policy_init_strict(kira_prov_policy_t *pol) {
    if (pol == NULL) {
        return;
    }
    memset(pol, 0, sizeof(*pol));
    pol->min_policy_epoch = 1u;
    pol->allow_dev_local = 0u;
    pol->require_sandbox_for_dev = 1u;
    pol->allow_unknown_entitlements = 0u;
    pol->forbidden_entitlement_mask = KIRA_ENT_SIP_FORBIDDEN_MASK;
    pol->dev_allowed_entitlement_mask = 0ULL;
    pol->verify_ed25519 = kira_ed25519_verify;
}

int kira_prov_entitlement_from_key(const char *key, uint64_t *out_bit) {
    if (key == NULL || out_bit == NULL || key[0] == '\0') {
        return KIRA_PROV_ERR_INVALID_ARG;
    }

    uint64_t bit = 0ULL;

    if (strcmp(key, "com.apple.security.app-sandbox") == 0 ||
        strcmp(key, "app-sandbox") == 0) {
        bit = KIRA_ENT_APP_SANDBOX;
    } else if (strcmp(key, "com.apple.security.network.client") == 0 ||
               strcmp(key, "network.client") == 0) {
        bit = KIRA_ENT_NETWORK_CLIENT;
    } else if (strcmp(key, "com.apple.security.network.server") == 0 ||
               strcmp(key, "network.server") == 0) {
        bit = KIRA_ENT_NETWORK_SERVER;
    } else if (strcmp(key, "com.apple.security.files.user-selected.read-write") == 0) {
        bit = KIRA_ENT_FILES_USER_SELECTED;
    } else if (strcmp(key, "com.apple.security.device.audio-input") == 0) {
        bit = KIRA_ENT_DEVICE_AUDIO_INPUT;
    } else if (strcmp(key, "com.apple.security.device.camera") == 0) {
        bit = KIRA_ENT_DEVICE_CAMERA;
    } else if (strcmp(key, "com.apple.security.hardened-runtime") == 0) {
        bit = KIRA_ENT_HARDENED_RUNTIME;
    } else if (strcmp(key, "keychain-access-groups") == 0) {
        bit = KIRA_ENT_KEYCHAIN_ACCESS;
    } else if (strcmp(key, "com.apple.security.get-task-allow") == 0 ||
               strcmp(key, "get-task-allow") == 0) {
        bit = KIRA_ENT_GET_TASK_ALLOW;
    } else if (strcmp(key, "com.apple.security.cs.allow-unsigned-executable-memory") == 0 ||
               strcmp(key, "cs.allow-unsigned-executable-memory") == 0) {
        bit = KIRA_ENT_CS_ALLOW_UNSIGNED_EXEC_MEM;
    } else if (strcmp(key, "com.apple.security.cs.allow-jit") == 0 ||
               strcmp(key, "cs.allow-jit") == 0) {
        bit = KIRA_ENT_CS_ALLOW_JIT;
    } else if (strcmp(key, "com.apple.security.cs.disable-library-validation") == 0 ||
               strcmp(key, "cs.disable-library-validation") == 0) {
        bit = KIRA_ENT_CS_DISABLE_LIB_VALIDATION;
    } else if (strcmp(key, "com.apple.security.cs.allow-dyld-environment-variables") == 0 ||
               strcmp(key, "cs.allow-dyld-environment-variables") == 0) {
        bit = KIRA_ENT_CS_ALLOW_DYLD_ENV_VARS;
    } else if (strcmp(key, "com.apple.private.security.no-sandbox") == 0 ||
               strcmp(key, "private.security.no-sandbox") == 0) {
        bit = KIRA_ENT_PRIVATE_NO_SANDBOX;
    } else if (strcmp(key, "com.apple.private.security.container-required") == 0 ||
               strcmp(key, "private.security.container-required") == 0) {
        bit = KIRA_ENT_PRIVATE_CONTAINER_BYPASS;
    } else if (strcmp(key, "com.apple.rootless.install") == 0 ||
               strcmp(key, "rootless.install") == 0) {
        bit = KIRA_ENT_SIP_ROOTLESS_BYPASS;
    } else if (strcmp(key, "task_for_pid-allow") == 0) {
        bit = KIRA_ENT_TASK_FOR_PID;
    } else {
        *out_bit = 0ULL;
        return KIRA_PROV_ERR_MALFORMED;
    }

    *out_bit = bit;
    return KIRA_PROV_OK;
}

kira_prov_err_t kira_prov_check_entitlements(uint64_t entitlement_mask,
                                             kira_prov_state_t state,
                                             const kira_prov_policy_t *pol,
                                             uint64_t *out_denied_mask) {
    if (pol == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }

    uint64_t forbidden = pol->forbidden_entitlement_mask;
    if (state == KIRA_PROV_DEV_LOCAL && pol->allow_dev_local != 0u) {
        /* Never permit SIP rootless bypass or no-sandbox even in DEV_LOCAL. */
        uint64_t dev_exempt = pol->dev_allowed_entitlement_mask &
                              ~(KIRA_ENT_PRIVATE_NO_SANDBOX |
                                KIRA_ENT_SIP_ROOTLESS_BYPASS |
                                KIRA_ENT_TASK_FOR_PID);
        forbidden &= ~dev_exempt;
    }

    uint64_t denied = entitlement_mask & forbidden;
    if (pol->allow_unknown_entitlements == 0u) {
        denied |= (entitlement_mask & ~KIRA_ENT_KNOWN_MASK);
    }

    if (out_denied_mask != NULL) {
        *out_denied_mask = denied;
    }

    return (denied == 0ULL) ? KIRA_PROV_OK : KIRA_PROV_ERR_SIP_ENTITLEMENT;
}

/* ---- CDHash SHA-256 Computation & Constant-Time Comparison ---- */

int kira_prov_compute_cdhash(const uint8_t *code_dir,
                             size_t code_dir_len,
                             uint8_t out_cdhash[KIRA_PROV_SHA256_LEN]) {
    if (out_cdhash == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    if (code_dir == NULL && code_dir_len > 0u) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    kira_sha256(code_dir, code_dir_len, out_cdhash);
    return KIRA_PROV_OK;
}

int kira_prov_cdhash_equal(const uint8_t expected[KIRA_PROV_SHA256_LEN],
                           const uint8_t measured[KIRA_PROV_SHA256_LEN]) {
    if (expected == NULL || measured == NULL) {
        return 0;
    }
    return (kira_ct_memcmp(expected, measured, KIRA_PROV_SHA256_LEN) == 0) ? 1 : 0;
}

/* ---- Provisioning Profile Transcript, Codec & Verification Gate ---- */

int kira_prov_profile_build_transcript(const kira_prov_profile_t *prof,
                                       uint8_t out_msg[KIRA_PROV_PROFILE_TRANSCRIPT_LEN]) {
    if (prof == NULL || out_msg == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }

    memcpy(out_msg, K_PROV_PROFILE_DOM, sizeof(K_PROV_PROFILE_DOM));
    out_msg[10] = prof->version;
    out_msg[11] = prof->trust_state;
    put_u16_le(out_msg + 12, prof->flags);
    put_u32_le(out_msg + 14, prof->policy_epoch);
    put_u32_le(out_msg + 18, prof->origin_id);
    put_u64_le(out_msg + 22, prof->not_before_unix);
    put_u64_le(out_msg + 30, prof->expires_unix);
    put_u64_le(out_msg + 38, prof->entitlement_mask);
    memcpy(out_msg + 46, prof->team_id, KIRA_PROV_TEAM_ID_MAX);
    memcpy(out_msg + 62, prof->bundle_id, KIRA_PROV_BUNDLE_ID_MAX);
    memcpy(out_msg + 126, prof->cdhash_sha256, KIRA_PROV_SHA256_LEN);
    return KIRA_PROV_OK;
}

int kira_prov_profile_encode(const kira_prov_profile_t *prof,
                             uint8_t out_raw[KIRA_PROV_PROFILE_WIRE_SIZE]) {
    if (prof == NULL || out_raw == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }

    put_u32_le(out_raw + 0, prof->magic);
    out_raw[4] = prof->version;
    out_raw[5] = prof->trust_state;
    put_u16_le(out_raw + 6, prof->flags);
    put_u32_le(out_raw + 8, prof->policy_epoch);
    put_u32_le(out_raw + 12, prof->origin_id);
    put_u64_le(out_raw + 16, prof->not_before_unix);
    put_u64_le(out_raw + 24, prof->expires_unix);
    put_u64_le(out_raw + 32, prof->entitlement_mask);
    memcpy(out_raw + 40, prof->team_id, KIRA_PROV_TEAM_ID_MAX);
    memcpy(out_raw + 56, prof->bundle_id, KIRA_PROV_BUNDLE_ID_MAX);
    memcpy(out_raw + 120, prof->cdhash_sha256, KIRA_PROV_SHA256_LEN);
    memcpy(out_raw + 152, prof->ed25519_sig, KIRA_PROV_SIG_LEN);
    return KIRA_PROV_OK;
}

kira_prov_err_t kira_prov_profile_parse(const uint8_t *raw,
                                        size_t raw_len,
                                        kira_prov_profile_t *out_prof) {
    if (raw == NULL || out_prof == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    if (raw_len < KIRA_PROV_PROFILE_WIRE_SIZE) {
        return KIRA_PROV_ERR_TRUNCATED;
    }
    if (raw_len > KIRA_PROV_PROFILE_WIRE_SIZE) {
        return KIRA_PROV_ERR_MALFORMED;
    }

    kira_prov_profile_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    tmp.magic = get_u32_le(raw + 0);
    if (tmp.magic != KIRA_PROV_PROFILE_MAGIC) {
        return KIRA_PROV_ERR_BAD_MAGIC;
    }

    tmp.version = raw[4];
    if (tmp.version != KIRA_PROV_GATE_VERSION) {
        return KIRA_PROV_ERR_BAD_VERSION;
    }

    tmp.trust_state = raw[5];
    if (tmp.trust_state > (uint8_t)KIRA_PROV_SEALED_SYS) {
        return KIRA_PROV_ERR_MALFORMED;
    }

    tmp.flags            = get_u16_le(raw + 6);
    tmp.policy_epoch     = get_u32_le(raw + 8);
    tmp.origin_id        = get_u32_le(raw + 12);
    tmp.not_before_unix  = get_u64_le(raw + 16);
    tmp.expires_unix     = get_u64_le(raw + 24);
    tmp.entitlement_mask = get_u64_le(raw + 32);

    if (tmp.not_before_unix == 0ULL || tmp.expires_unix <= tmp.not_before_unix) {
        return KIRA_PROV_ERR_MALFORMED;
    }

    memcpy(tmp.team_id, raw + 40, KIRA_PROV_TEAM_ID_MAX);
    memcpy(tmp.bundle_id, raw + 56, KIRA_PROV_BUNDLE_ID_MAX);
    if (!validate_canonical_id(tmp.team_id, KIRA_PROV_TEAM_ID_MAX, false) ||
        !validate_canonical_id(tmp.bundle_id, KIRA_PROV_BUNDLE_ID_MAX, true)) {
        return KIRA_PROV_ERR_MALFORMED;
    }

    memcpy(tmp.cdhash_sha256, raw + 120, KIRA_PROV_SHA256_LEN);
    memcpy(tmp.ed25519_sig, raw + 152, KIRA_PROV_SIG_LEN);

    *out_prof = tmp;
    return KIRA_PROV_OK;
}

kira_prov_verdict_t kira_prov_gate_verify_profile(const uint8_t *raw,
                                                  size_t raw_len,
                                                  const uint8_t measured_cdhash[KIRA_PROV_SHA256_LEN],
                                                  uint64_t now_unix,
                                                  const kira_prov_policy_t *pol) {
    if (raw == NULL || measured_cdhash == NULL || pol == NULL) {
        return make_verdict(KIRA_PROV_ERR_INVALID_ARG);
    }

    kira_prov_profile_t prof;
    kira_prov_err_t perr = kira_prov_profile_parse(raw, raw_len, &prof);
    if (perr != KIRA_PROV_OK) {
        return make_verdict((int32_t)perr);
    }

    kira_prov_verdict_t verdict = make_verdict(KIRA_PROV_ERR_SIG_INVALID);
    verdict.origin_id = prof.origin_id;
    verdict.flags     = prof.flags;
    verdict.state     = prof.trust_state;

    if (prof.trust_state == (uint8_t)KIRA_PROV_REVOKED) {
        verdict.err_code = KIRA_PROV_ERR_REVOKED;
        return verdict;
    }
    if (prof.trust_state == (uint8_t)KIRA_PROV_QUARANTINED) {
        verdict.err_code = KIRA_PROV_ERR_QUARANTINED;
        return verdict;
    }
    if (prof.trust_state == (uint8_t)KIRA_PROV_DEV_LOCAL && pol->allow_dev_local == 0u) {
        verdict.err_code = KIRA_PROV_ERR_DEV_DISALLOWED;
        return verdict;
    }
    if (prof.policy_epoch < pol->min_policy_epoch) {
        verdict.err_code = KIRA_PROV_ERR_EPOCH_ROLLBACK;
        return verdict;
    }
    if (now_unix < prof.not_before_unix) {
        verdict.err_code = KIRA_PROV_ERR_NOT_YET_VALID;
        return verdict;
    }
    if (now_unix >= prof.expires_unix) {
        verdict.err_code = KIRA_PROV_ERR_EXPIRED;
        return verdict;
    }

    uint64_t denied_ent = 0ULL;
    kira_prov_err_t eerr = kira_prov_check_entitlements(prof.entitlement_mask,
                                                        (kira_prov_state_t)prof.trust_state,
                                                        pol,
                                                        &denied_ent);
    if (eerr != KIRA_PROV_OK) {
        verdict.denied_entitlements = denied_ent;
        verdict.err_code = (int32_t)eerr;
        return verdict;
    }

    if (!kira_prov_cdhash_equal(prof.cdhash_sha256, measured_cdhash)) {
        verdict.err_code = KIRA_PROV_ERR_CDHASH_MISMATCH;
        return verdict;
    }

    const uint8_t *root_pk = select_root_pk(prof.trust_state, pol);
    if (root_pk == NULL || is_zero_pk(root_pk)) {
        verdict.err_code = KIRA_PROV_ERR_SIG_INVALID;
        return verdict;
    }

    uint8_t transcript[KIRA_PROV_PROFILE_TRANSCRIPT_LEN];
    if (kira_prov_profile_build_transcript(&prof, transcript) != KIRA_PROV_OK) {
        verdict.err_code = KIRA_PROV_ERR_MALFORMED;
        return verdict;
    }

    kira_prov_verify_fn verify_fn = (pol->verify_ed25519 != NULL)
                                    ? pol->verify_ed25519
                                    : kira_ed25519_verify;
    if (verify_fn(root_pk, transcript, sizeof(transcript), prof.ed25519_sig) != 1) {
        verdict.err_code = KIRA_PROV_ERR_SIG_INVALID;
        return verdict;
    }

    if (prof.trust_state == (uint8_t)KIRA_PROV_DEV_LOCAL && pol->require_sandbox_for_dev != 0u) {
        verdict.flags = (uint16_t)(verdict.flags | (uint16_t)KIRA_PROV_FLAG_SANDBOX_REQ);
    }
    verdict.err_code = KIRA_PROV_OK;
    return verdict;
}

/* ---- RFC N145 112-Byte security.kira.prov Xattr Record & fs-verity Gate ---- */

int kira_prov_record_encode(const kira_prov_record_t *rec,
                            uint8_t out_raw[KIRA_PROV_RECORD_SIZE]) {
    if (rec == NULL || out_raw == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    put_u32_le(out_raw + 0, rec->magic);
    out_raw[4] = rec->version;
    out_raw[5] = rec->state;
    put_u16_le(out_raw + 6, rec->flags);
    put_u32_le(out_raw + 8, rec->policy_epoch);
    put_u32_le(out_raw + 12, rec->origin_id);
    memcpy(out_raw + 16, rec->fsverity_sha256, KIRA_PROV_SHA256_LEN);
    memcpy(out_raw + 48, rec->ed25519_sig, KIRA_PROV_SIG_LEN);
    return KIRA_PROV_OK;
}

int kira_prov_record_build_transcript(const kira_prov_record_t *rec,
                                      const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                      uint8_t out_msg[KIRA_PROV_TRANSCRIPT_LEN]) {
    if (rec == NULL || measured_sha256 == NULL || out_msg == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    memcpy(out_msg, K_PROV_RECORD_DOM, sizeof(K_PROV_RECORD_DOM));
    out_msg[10] = rec->version;
    out_msg[11] = rec->state;
    put_u16_le(out_msg + 12, rec->flags);
    put_u32_le(out_msg + 14, rec->policy_epoch);
    put_u32_le(out_msg + 18, rec->origin_id);
    memcpy(out_msg + 22, measured_sha256, KIRA_PROV_SHA256_LEN);
    return KIRA_PROV_OK;
}

kira_prov_verdict_t kira_prov_gate_eval_record(const uint8_t *raw,
                                               size_t raw_len,
                                               const uint8_t measured_sha256[KIRA_PROV_SHA256_LEN],
                                               const kira_prov_policy_t *pol) {
    if (raw == NULL || measured_sha256 == NULL || pol == NULL) {
        return make_verdict(KIRA_PROV_ERR_INVALID_ARG);
    }
    if (raw_len < KIRA_PROV_RECORD_SIZE) {
        return make_verdict(KIRA_PROV_ERR_TRUNCATED);
    }
    if (raw_len > KIRA_PROV_RECORD_SIZE) {
        return make_verdict(KIRA_PROV_ERR_MALFORMED);
    }

    kira_prov_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic        = get_u32_le(raw + 0);
    rec.version      = raw[4];
    rec.state        = raw[5];
    rec.flags        = get_u16_le(raw + 6);
    rec.policy_epoch = get_u32_le(raw + 8);
    rec.origin_id    = get_u32_le(raw + 12);
    memcpy(rec.fsverity_sha256, raw + 16, KIRA_PROV_SHA256_LEN);
    memcpy(rec.ed25519_sig, raw + 48, KIRA_PROV_SIG_LEN);

    if (rec.magic != KIRA_PROV_MAGIC) {
        return make_verdict(KIRA_PROV_ERR_BAD_MAGIC);
    }
    if (rec.version != KIRA_PROV_GATE_VERSION) {
        return make_verdict(KIRA_PROV_ERR_BAD_VERSION);
    }
    if (rec.state > (uint8_t)KIRA_PROV_SEALED_SYS) {
        return make_verdict(KIRA_PROV_ERR_MALFORMED);
    }

    kira_prov_verdict_t verdict = make_verdict(KIRA_PROV_ERR_SIG_INVALID);
    verdict.origin_id = rec.origin_id;
    verdict.flags     = rec.flags;
    verdict.state     = rec.state;

    if (rec.state == (uint8_t)KIRA_PROV_REVOKED) {
        verdict.err_code = KIRA_PROV_ERR_REVOKED;
        return verdict;
    }
    if (rec.state == (uint8_t)KIRA_PROV_QUARANTINED) {
        verdict.err_code = KIRA_PROV_ERR_QUARANTINED;
        return verdict;
    }
    if (rec.state == (uint8_t)KIRA_PROV_DEV_LOCAL && pol->allow_dev_local == 0u) {
        verdict.err_code = KIRA_PROV_ERR_DEV_DISALLOWED;
        return verdict;
    }
    if (rec.policy_epoch < pol->min_policy_epoch) {
        verdict.err_code = KIRA_PROV_ERR_EPOCH_ROLLBACK;
        return verdict;
    }
    if (!kira_prov_cdhash_equal(rec.fsverity_sha256, measured_sha256)) {
        verdict.err_code = KIRA_PROV_ERR_CDHASH_MISMATCH;
        return verdict;
    }

    const uint8_t *root_pk = select_root_pk(rec.state, pol);
    if (root_pk == NULL || is_zero_pk(root_pk)) {
        verdict.err_code = KIRA_PROV_ERR_SIG_INVALID;
        return verdict;
    }

    uint8_t transcript[KIRA_PROV_TRANSCRIPT_LEN];
    if (kira_prov_record_build_transcript(&rec, measured_sha256, transcript) != KIRA_PROV_OK) {
        verdict.err_code = KIRA_PROV_ERR_MALFORMED;
        return verdict;
    }

    kira_prov_verify_fn verify_fn = (pol->verify_ed25519 != NULL)
                                    ? pol->verify_ed25519
                                    : kira_ed25519_verify;
    if (verify_fn(root_pk, transcript, sizeof(transcript), rec.ed25519_sig) != 1) {
        verdict.err_code = KIRA_PROV_ERR_SIG_INVALID;
        return verdict;
    }

    if (rec.state == (uint8_t)KIRA_PROV_DEV_LOCAL && pol->require_sandbox_for_dev != 0u) {
        verdict.flags = (uint16_t)(verdict.flags | (uint16_t)KIRA_PROV_FLAG_SANDBOX_REQ);
    }
    verdict.err_code = KIRA_PROV_OK;
    return verdict;
}

#if defined(__linux__)
typedef struct {
    uint16_t digest_algorithm;
    uint16_t digest_size;
} kira_fsverity_hdr_t;

_Static_assert(sizeof(kira_fsverity_hdr_t) == 4u,
               "kira_fsverity_hdr_t must match struct fsverity_digest header size");

typedef struct {
    uint16_t digest_algorithm;
    uint16_t digest_size;
    uint8_t  digest[KIRA_PROV_SHA256_LEN];
} kira_fsverity_digest_buf_t;

#define KIRA_FS_VERITY_HASH_ALG_SHA256 1u
#define KIRA_FS_IOC_MEASURE_VERITY     _IOWR('f', 134, kira_fsverity_hdr_t)
#endif

kira_prov_verdict_t kira_prov_gate_check_fd(int fd, const kira_prov_policy_t *pol) {
    if (fd < 0 || pol == NULL) {
        return make_verdict(KIRA_PROV_ERR_INVALID_ARG);
    }
#if defined(__linux__)
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        return make_verdict(KIRA_PROV_ERR_FSVERITY_FAIL);
    }

    kira_fsverity_digest_buf_t vbuf;
    memset(&vbuf, 0, sizeof(vbuf));
    vbuf.digest_size = (uint16_t)KIRA_PROV_SHA256_LEN;
    if (ioctl(fd, (unsigned long)KIRA_FS_IOC_MEASURE_VERITY, &vbuf) < 0) {
        return make_verdict(KIRA_PROV_ERR_FSVERITY_FAIL);
    }
    if (vbuf.digest_algorithm != KIRA_FS_VERITY_HASH_ALG_SHA256 ||
        vbuf.digest_size != (uint16_t)KIRA_PROV_SHA256_LEN) {
        return make_verdict(KIRA_PROV_ERR_FSVERITY_FAIL);
    }

    uint8_t raw[KIRA_PROV_RECORD_SIZE];
    ssize_t n = fgetxattr(fd, KIRA_PROV_XATTR_NAME, raw, sizeof(raw));
    if (n < 0 || (size_t)n != KIRA_PROV_RECORD_SIZE) {
        return make_verdict(KIRA_PROV_ERR_TRUNCATED);
    }
    return kira_prov_gate_eval_record(raw, (size_t)n, vbuf.digest, pol);
#else
    return make_verdict(KIRA_PROV_ERR_FSVERITY_FAIL);
#endif
}

/* ---- Deterministic In-Memory Self-Test ---- */

int kira_prov_gate_selftest(void) {
    uint8_t seed[KIRA_ED25519_SEED_SIZE];
    uint8_t pk[KIRA_PROV_PK_LEN];
    for (size_t i = 0u; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 13u));
    }
    kira_ed25519_derive_public(seed, pk);

    kira_prov_policy_t pol;
    kira_prov_policy_init_strict(&pol);
    pol.min_policy_epoch = 3u;
    memcpy(pol.pkg_root_pk, pk, KIRA_PROV_PK_LEN);

    static const uint8_t k_code_dir[16] = {
        'K', 'I', 'R', 'A', '-', 'C', 'D', '-', 'S', 'E', 'L', 'F', 'T', 'E', 'S', 'T'
    };
    uint8_t cdhash[KIRA_PROV_SHA256_LEN];
    if (kira_prov_compute_cdhash(k_code_dir, sizeof(k_code_dir), cdhash) != KIRA_PROV_OK) {
        kira_secure_zero(seed, sizeof(seed));
        return -1;
    }

    kira_prov_profile_t prof;
    memset(&prof, 0, sizeof(prof));
    prof.magic            = KIRA_PROV_PROFILE_MAGIC;
    prof.version          = KIRA_PROV_GATE_VERSION;
    prof.trust_state      = (uint8_t)KIRA_PROV_PKG_VERIFIED;
    prof.flags            = (uint16_t)(KIRA_PROV_FLAG_HARDENED_RUNTIME |
                                       KIRA_PROV_FLAG_LIBRARY_VALIDATION);
    prof.policy_epoch     = 4u;
    prof.origin_id        = 42u;
    prof.not_before_unix  = 1700000000ULL;
    prof.expires_unix     = 1900000000ULL;
    prof.entitlement_mask = KIRA_ENT_APP_SANDBOX | KIRA_ENT_NETWORK_CLIENT;
    memcpy(prof.team_id, "KIRA998877", 10u);
    memcpy(prof.bundle_id, "org.kiraos.selftest", 19u);
    memcpy(prof.cdhash_sha256, cdhash, KIRA_PROV_SHA256_LEN);

    uint8_t prof_msg[KIRA_PROV_PROFILE_TRANSCRIPT_LEN];
    uint8_t prof_raw[KIRA_PROV_PROFILE_WIRE_SIZE];
    if (kira_prov_profile_build_transcript(&prof, prof_msg) != KIRA_PROV_OK) {
        kira_secure_zero(seed, sizeof(seed));
        return -2;
    }
    kira_ed25519_sign(seed, pk, prof_msg, sizeof(prof_msg), prof.ed25519_sig);
    if (kira_prov_profile_encode(&prof, prof_raw) != KIRA_PROV_OK) {
        kira_secure_zero(seed, sizeof(seed));
        return -3;
    }

    /* 1. Valid profile acceptance */
    kira_prov_verdict_t v = kira_prov_gate_verify_profile(prof_raw, sizeof(prof_raw),
                                                          cdhash, 1800000000ULL, &pol);
    if (v.err_code != KIRA_PROV_OK || v.origin_id != 42u ||
        v.state != (uint8_t)KIRA_PROV_PKG_VERIFIED) {
        kira_secure_zero(seed, sizeof(seed));
        return -4;
    }

    /* 2. Expired profile rejection */
    v = kira_prov_gate_verify_profile(prof_raw, sizeof(prof_raw),
                                      cdhash, 1900000000ULL, &pol);
    if (v.err_code != KIRA_PROV_ERR_EXPIRED) {
        kira_secure_zero(seed, sizeof(seed));
        return -5;
    }

    /* 3. Tampered CDHash rejection */
    uint8_t bad_cdhash[KIRA_PROV_SHA256_LEN];
    memcpy(bad_cdhash, cdhash, sizeof(bad_cdhash));
    bad_cdhash[0] ^= 0x01u;
    v = kira_prov_gate_verify_profile(prof_raw, sizeof(prof_raw),
                                      bad_cdhash, 1800000000ULL, &pol);
    if (v.err_code != KIRA_PROV_ERR_CDHASH_MISMATCH) {
        kira_secure_zero(seed, sizeof(seed));
        return -6;
    }

    /* 4. Forbidden SIP entitlement denial */
    prof.entitlement_mask |= KIRA_ENT_GET_TASK_ALLOW;
    (void)kira_prov_profile_build_transcript(&prof, prof_msg);
    kira_ed25519_sign(seed, pk, prof_msg, sizeof(prof_msg), prof.ed25519_sig);
    (void)kira_prov_profile_encode(&prof, prof_raw);
    v = kira_prov_gate_verify_profile(prof_raw, sizeof(prof_raw),
                                      cdhash, 1800000000ULL, &pol);
    if (v.err_code != KIRA_PROV_ERR_SIP_ENTITLEMENT ||
        v.denied_entitlements != KIRA_ENT_GET_TASK_ALLOW) {
        kira_secure_zero(seed, sizeof(seed));
        return -7;
    }

    /* 5. Truncated input safety */
    v = kira_prov_gate_verify_profile(prof_raw, sizeof(prof_raw) - 1u,
                                      cdhash, 1800000000ULL, &pol);
    if (v.err_code != KIRA_PROV_ERR_TRUNCATED) {
        kira_secure_zero(seed, sizeof(seed));
        return -8;
    }

    /* 6. RFC N145 112-byte xattr record valid + tamper check */
    kira_prov_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic        = KIRA_PROV_MAGIC;
    rec.version      = KIRA_PROV_GATE_VERSION;
    rec.state        = (uint8_t)KIRA_PROV_PKG_VERIFIED;
    rec.flags        = (uint16_t)KIRA_PROV_FLAG_SANDBOX_REQ;
    rec.policy_epoch = 4u;
    rec.origin_id    = 7u;
    memcpy(rec.fsverity_sha256, cdhash, KIRA_PROV_SHA256_LEN);

    uint8_t rec_msg[KIRA_PROV_TRANSCRIPT_LEN];
    uint8_t rec_raw[KIRA_PROV_RECORD_SIZE];
    if (kira_prov_record_build_transcript(&rec, cdhash, rec_msg) != KIRA_PROV_OK) {
        kira_secure_zero(seed, sizeof(seed));
        return -9;
    }
    kira_ed25519_sign(seed, pk, rec_msg, sizeof(rec_msg), rec.ed25519_sig);
    if (kira_prov_record_encode(&rec, rec_raw) != KIRA_PROV_OK) {
        kira_secure_zero(seed, sizeof(seed));
        return -10;
    }

    v = kira_prov_gate_eval_record(rec_raw, sizeof(rec_raw), cdhash, &pol);
    if (v.err_code != KIRA_PROV_OK || v.origin_id != 7u) {
        kira_secure_zero(seed, sizeof(seed));
        return -11;
    }

    rec_raw[5] = (uint8_t)KIRA_PROV_SEALED_SYS;
    v = kira_prov_gate_eval_record(rec_raw, sizeof(rec_raw), cdhash, &pol);
    if (v.err_code != KIRA_PROV_ERR_SIG_INVALID) {
        kira_secure_zero(seed, sizeof(seed));
        return -12;
    }

    kira_secure_zero(seed, sizeof(seed));
    return 0;
}

/* ---- N200 Kira-AppCertSign: Multi-OS Binary Format & Cert Policy Gate ---- */

kira_w47_bin_fmt_t kira_w47_detect_bin_fmt(const uint8_t *hdr, size_t len) {
    if (hdr == NULL || len < 2u) {
        return KIRA_FMT_UNKNOWN;
    }

    /* PE/COFF: DOS MZ stub ("MZ") or raw PE signature ("PE\0\0"). */
    if (hdr[0] == (uint8_t)'M' && hdr[1] == (uint8_t)'Z') {
        return KIRA_FMT_PE;
    }
    if (len < 4u) {
        return KIRA_FMT_UNKNOWN;
    }
    if (hdr[0] == (uint8_t)'P' && hdr[1] == (uint8_t)'E' &&
        hdr[2] == 0x00u && hdr[3] == 0x00u) {
        return KIRA_FMT_PE;
    }

    /* ELF: 0x7F 'E' 'L' 'F' */
    if (hdr[0] == 0x7Fu && hdr[1] == (uint8_t)'E' &&
        hdr[2] == (uint8_t)'L' && hdr[3] == (uint8_t)'F') {
        return KIRA_FMT_ELF;
    }

    /* APK (ZIP local file header): 'P' 'K' 0x03 0x04 */
    if (hdr[0] == (uint8_t)'P' && hdr[1] == (uint8_t)'K' &&
        hdr[2] == 0x03u && hdr[3] == 0x04u) {
        return KIRA_FMT_APK;
    }

    /* Mach-O: 32-bit, 64-bit, or Universal/Fat (big-endian or little-endian). */
    uint32_t m_le = get_u32_le(hdr);
    if (m_le == 0xFEEDFACEu || m_le == 0xCEFAEDFEu ||
        m_le == 0xFEEDFACFu || m_le == 0xCFFAEDFEu ||
        m_le == 0xCAFEBABEu || m_le == 0xBEBAFECAu ||
        m_le == 0xCAFEBABFu || m_le == 0xBFBAFECAu) {
        return KIRA_FMT_MACHO;
    }

    return KIRA_FMT_UNKNOWN;
}

int kira_w47_verify_appcert(const kira_w47_cert_policy_t *pol,
                            const uint8_t presented_fp[32],
                            uint32_t presented_epoch,
                            uint64_t now_s) {
    if (pol == NULL || presented_fp == NULL) {
        return KIRA_PROV_ERR_INVALID_ARG;
    }
    if (pol->not_before_s > pol->not_after_s) {
        return KIRA_PROV_ERR_MALFORMED;
    }
    if (is_zero_pk(pol->pinned_fp)) {
        return KIRA_PROV_ERR_SIG_INVALID;
    }
    if (presented_epoch < pol->min_revocation_epoch) {
        return KIRA_PROV_ERR_EPOCH_ROLLBACK;
    }
    if (now_s < pol->not_before_s) {
        return KIRA_PROV_ERR_NOT_YET_VALID;
    }
    if (now_s > pol->not_after_s) {
        return KIRA_PROV_ERR_EXPIRED;
    }
    if (kira_ct_memcmp(pol->pinned_fp, presented_fp, KIRA_PROV_SHA256_LEN) != 0) {
        return KIRA_PROV_ERR_SIG_INVALID;
    }
    return KIRA_PROV_OK;
}

int kira_w47_appcert_selftest(void) {
    static const uint8_t k_elf_hdr[4]      = { 0x7Fu, 'E', 'L', 'F' };
    static const uint8_t k_pe_hdr[4]       = { 'M', 'Z', 0x90u, 0x00u };
    static const uint8_t k_macho64_hdr[4]  = { 0xCFu, 0xFAu, 0xEDu, 0xFEu };
    static const uint8_t k_macho32_hdr[4]  = { 0xFEu, 0xEDu, 0xFAu, 0xCEu };
    static const uint8_t k_machofat_hdr[4] = { 0xCAu, 0xFEu, 0xBAu, 0xBEu };
    static const uint8_t k_apk_hdr[4]      = { 'P', 'K', 0x03u, 0x04u };
    static const uint8_t k_bad_hdr[4]      = { 0x00u, 0x11u, 0x22u, 0x33u };

    /* 1. Multi-OS magic-byte detection */
    if (kira_w47_detect_bin_fmt(k_elf_hdr, sizeof(k_elf_hdr)) != KIRA_FMT_ELF) {
        return -1;
    }
    if (kira_w47_detect_bin_fmt(k_pe_hdr, sizeof(k_pe_hdr)) != KIRA_FMT_PE) {
        return -2;
    }
    if (kira_w47_detect_bin_fmt(k_macho64_hdr, sizeof(k_macho64_hdr)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(k_macho32_hdr, sizeof(k_macho32_hdr)) != KIRA_FMT_MACHO ||
        kira_w47_detect_bin_fmt(k_machofat_hdr, sizeof(k_machofat_hdr)) != KIRA_FMT_MACHO) {
        return -3;
    }
    if (kira_w47_detect_bin_fmt(k_apk_hdr, sizeof(k_apk_hdr)) != KIRA_FMT_APK) {
        return -4;
    }
    if (kira_w47_detect_bin_fmt(k_bad_hdr, sizeof(k_bad_hdr)) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(k_elf_hdr, 3u) != KIRA_FMT_UNKNOWN ||
        kira_w47_detect_bin_fmt(NULL, 4u) != KIRA_FMT_UNKNOWN) {
        return -5;
    }

    /* 2. Pinned certificate policy setup */
    kira_w47_cert_policy_t pol;
    memset(&pol, 0, sizeof(pol));
    uint8_t fp_good[KIRA_PROV_SHA256_LEN];
    uint8_t fp_bad[KIRA_PROV_SHA256_LEN];
    for (size_t i = 0u; i < KIRA_PROV_SHA256_LEN; i++) {
        fp_good[i] = (uint8_t)(0x3Cu ^ (uint8_t)(i * 7u + 1u));
        fp_bad[i]  = fp_good[i];
    }
    fp_bad[31] ^= 0x01u;

    memcpy(pol.pinned_fp, fp_good, KIRA_PROV_SHA256_LEN);
    pol.min_revocation_epoch = 10u;
    pol.not_before_s         = 1700000000ULL;
    pol.not_after_s          = 1900000000ULL;

    /* 3. Pinned cert pass */
    if (kira_w47_verify_appcert(&pol, fp_good, 10u, 1800000000ULL) != KIRA_PROV_OK ||
        kira_w47_verify_appcert(&pol, fp_good, 12u, 1700000000ULL) != KIRA_PROV_OK ||
        kira_w47_verify_appcert(&pol, fp_good, 12u, 1900000000ULL) != KIRA_PROV_OK) {
        return -6;
    }

    /* 4. Pinned cert mismatch fail */
    if (kira_w47_verify_appcert(&pol, fp_bad, 10u, 1800000000ULL) != KIRA_PROV_ERR_SIG_INVALID) {
        return -7;
    }

    /* 5. Revoked epoch rejection */
    if (kira_w47_verify_appcert(&pol, fp_good, 9u, 1800000000ULL) != KIRA_PROV_ERR_EPOCH_ROLLBACK) {
        return -8;
    }

    /* 6. Expired cert rejection */
    if (kira_w47_verify_appcert(&pol, fp_good, 10u, 1900000001ULL) != KIRA_PROV_ERR_EXPIRED) {
        return -9;
    }

    /* 7. Future (not-yet-valid) cert rejection */
    if (kira_w47_verify_appcert(&pol, fp_good, 10u, 1699999999ULL) != KIRA_PROV_ERR_NOT_YET_VALID) {
        return -10;
    }

    /* 8. Invalid window (not_before_s > not_after_s) rejection */
    kira_w47_cert_policy_t bad_win = pol;
    bad_win.not_before_s = 1900000001ULL;
    bad_win.not_after_s  = 1900000000ULL;
    if (kira_w47_verify_appcert(&bad_win, fp_good, 10u, 1900000000ULL) != KIRA_PROV_ERR_MALFORMED) {
        return -11;
    }

    /* 9. All-zero pinned fingerprint fail-closed rejection */
    kira_w47_cert_policy_t zero_pol = pol;
    uint8_t zero_fp[KIRA_PROV_SHA256_LEN];
    memset(zero_fp, 0, sizeof(zero_fp));
    memset(zero_pol.pinned_fp, 0, sizeof(zero_pol.pinned_fp));
    if (kira_w47_verify_appcert(&zero_pol, zero_fp, 10u, 1800000000ULL) != KIRA_PROV_ERR_SIG_INVALID) {
        return -12;
    }

    /* 10. NULL safety */
    if (kira_w47_verify_appcert(NULL, fp_good, 10u, 1800000000ULL) != KIRA_PROV_ERR_INVALID_ARG ||
        kira_w47_verify_appcert(&pol, NULL, 10u, 1800000000ULL) != KIRA_PROV_ERR_INVALID_ARG ||
        kira_w47_verify_appcert(NULL, NULL, 10u, 1800000000ULL) != KIRA_PROV_ERR_INVALID_ARG) {
        return -13;
    }

    return 0;
}
