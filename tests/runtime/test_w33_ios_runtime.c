#include "kira_ipa.h"
#include "kira_ios_sandbox.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (cond) {                                                   \
            g_pass++;                                                 \
        } else {                                                      \
            g_fail++;                                                 \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, \
                    (msg));                                           \
        }                                                             \
    } while (0)

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

typedef struct {
    const uint8_t *name;
    size_t         name_len;
    const uint8_t *data;
    size_t         data_len;
} zip_spec_t;

/* Builds a minimal stored (method 0) ZIP archive in memory */
static size_t build_test_zip(uint8_t *buf, size_t cap,
                             const zip_spec_t *specs, size_t count) {
    uint32_t lfh_offs[8];
    size_t pos = 0;
    size_t cd_start;
    size_t i;

    if (count > 8U) {
        return 0;
    }

    for (i = 0; i < count; i++) {
        size_t need = 30U + specs[i].name_len + specs[i].data_len;
        if (pos + need > cap) {
            return 0;
        }
        lfh_offs[i] = (uint32_t)pos;
        memset(buf + pos, 0, 30U);
        put_le32(buf + pos + 0,  KIRA_IPA_ZIP_SIG_LFH);
        put_le16(buf + pos + 4,  20U);
        put_le16(buf + pos + 8,  0U); /* stored */
        put_le32(buf + pos + 18, (uint32_t)specs[i].data_len);
        put_le32(buf + pos + 22, (uint32_t)specs[i].data_len);
        put_le16(buf + pos + 26, (uint16_t)specs[i].name_len);
        memcpy(buf + pos + 30U, specs[i].name, specs[i].name_len);
        if (specs[i].data && specs[i].data_len > 0U) {
            memcpy(buf + pos + 30U + specs[i].name_len, specs[i].data, specs[i].data_len);
        }
        pos += need;
    }

    cd_start = pos;
    for (i = 0; i < count; i++) {
        size_t need = 46U + specs[i].name_len;
        if (pos + need > cap) {
            return 0;
        }
        memset(buf + pos, 0, 46U);
        put_le32(buf + pos + 0,  KIRA_IPA_ZIP_SIG_CDFH);
        put_le16(buf + pos + 4,  20U);
        put_le16(buf + pos + 6,  20U);
        put_le16(buf + pos + 10, 0U); /* stored */
        put_le32(buf + pos + 20, (uint32_t)specs[i].data_len);
        put_le32(buf + pos + 24, (uint32_t)specs[i].data_len);
        put_le16(buf + pos + 28, (uint16_t)specs[i].name_len);
        put_le32(buf + pos + 42, lfh_offs[i]);
        memcpy(buf + pos + 46U, specs[i].name, specs[i].name_len);
        pos += need;
    }

    if (pos + 22U > cap) {
        return 0;
    }
    memset(buf + pos, 0, 22U);
    put_le32(buf + pos + 0,  KIRA_IPA_ZIP_SIG_EOCD);
    put_le16(buf + pos + 8,  (uint16_t)count);
    put_le16(buf + pos + 10, (uint16_t)count);
    put_le32(buf + pos + 12, (uint32_t)(pos - cd_start));
    put_le32(buf + pos + 16, (uint32_t)cd_start);
    pos += 22U;
    return pos;
}

static size_t build_macho64(uint8_t *buf, uint32_t cputype,
                            bool with_enc, uint32_t cryptid) {
    memset(buf, 0, 56U);
    put_le32(buf + 0,  KIRA_IPA_MACHO_MAGIC_64);
    put_le32(buf + 4,  cputype);
    put_le32(buf + 12, 2U); /* MH_EXECUTE */
    if (with_enc) {
        put_le32(buf + 16, 1U);
        put_le32(buf + 20, 24U);
        put_le32(buf + 32, KIRA_IPA_LC_ENCRYPTION_INFO_64);
        put_le32(buf + 36, 24U);
        put_le32(buf + 40, 0x4000U);
        put_le32(buf + 44, 0x10000U);
        put_le32(buf + 48, cryptid);
        return 56U;
    }
    return 32U;
}

static void test_positive_ipa_and_translation(void) {
    uint8_t macho_arm64[56];
    uint8_t ipa_buf[1024];
    const char *plist = "<plist><dict><key>CFBundleExecutable</key><string>KiraDemo</string></dict></plist>";
    const char *n_plist = "Payload/KiraDemo.app/Info.plist";
    const char *n_exec  = "Payload/KiraDemo.app/KiraDemo";
    zip_spec_t specs[2];
    size_t macho_len;
    size_t ipa_len;
    kira_ipa_info_t info;
    const uint8_t *exec_data = NULL;
    size_t exec_len = 0;
    kira_ipa_macho_info_t mi;
    kira_ipa_translation_plan_t plan;

    macho_len = build_macho64(macho_arm64, KIRA_IPA_CPU_TYPE_ARM64, true, 0U);
    specs[0].name = (const uint8_t *)n_plist;
    specs[0].name_len = strlen(n_plist);
    specs[0].data = (const uint8_t *)plist;
    specs[0].data_len = strlen(plist);

    specs[1].name = (const uint8_t *)n_exec;
    specs[1].name_len = strlen(n_exec);
    specs[1].data = macho_arm64;
    specs[1].data_len = macho_len;

    ipa_len = build_test_zip(ipa_buf, sizeof(ipa_buf), specs, 2U);
    CHECK(ipa_len > 0U, "build positive .ipa buffer");

    CHECK(kira_ipa_scan_buffer(ipa_buf, ipa_len, &info) == KIRA_IPA_OK,
          "scan positive .ipa EOCD/CDFH");
    CHECK(info.valid_zip && info.has_info_plist && info.has_executable,
          "located Info.plist and executable");
    CHECK(strcmp(info.app_name, "KiraDemo") == 0, "extracted app_name == KiraDemo");
    CHECK(strcmp(info.info_plist_path, n_plist) == 0, "exact Info.plist path");
    CHECK(strcmp(info.exec_path, n_exec) == 0, "exact executable path");

    CHECK(kira_ipa_get_stored_payload(ipa_buf, ipa_len, info.exec_lfh_offset,
                                      info.exec_uncomp_size, &exec_data, &exec_len) == KIRA_IPA_OK,
          "extract stored Mach-O payload");
    CHECK(exec_len == macho_len, "extracted Mach-O length matches");

    CHECK(kira_ipa_inspect_macho(exec_data, exec_len, &mi) == KIRA_IPA_OK,
          "inspect decrypted ARM64 Mach-O");
    CHECK((mi.arch_flags & KIRA_IPA_ARCH_ARM64) != 0U && !mi.fairplay_encrypted,
          "detected ARM64 and cryptid == 0");

    /* ARM64 guest on x86_64 host -> QEMU user-mode */
    CHECK(kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_X86_64, true, &plan) == KIRA_IPA_OK,
          "translation plan ARM64 on x86_64");
    CHECK(plan.translator == KIRA_IPA_TRANS_QEMU_USER && plan.needs_translation &&
          strcmp(plan.interpreter, "qemu-aarch64-static") == 0,
          "selected qemu-aarch64-static");

    /* ARM64 guest on ARM64 host -> Native */
    CHECK(kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_ARM64, true, &plan) == KIRA_IPA_OK,
          "translation plan ARM64 on ARM64");
    CHECK(plan.translator == KIRA_IPA_TRANS_NATIVE && !plan.needs_translation,
          "selected native ARM64 execution");

    /* x86_64 guest on ARM64 host -> FEX when preferred, QEMU otherwise */
    {
        uint8_t macho_x64[56];
        size_t x64_len = build_macho64(macho_x64, KIRA_IPA_CPU_TYPE_X86_64, false, 0U);
        CHECK(kira_ipa_inspect_macho(macho_x64, x64_len, &mi) == KIRA_IPA_OK,
              "inspect x86_64 Mach-O");
        CHECK(kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_ARM64, true, &plan) == KIRA_IPA_OK &&
              plan.translator == KIRA_IPA_TRANS_FEX &&
              strcmp(plan.interpreter, "FEXInterpreter") == 0,
              "x86_64 on ARM64 selects FEXInterpreter");
        CHECK(kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_ARM64, false, &plan) == KIRA_IPA_OK &&
              plan.translator == KIRA_IPA_TRANS_QEMU_USER &&
              strcmp(plan.interpreter, "qemu-x86_64-static") == 0,
              "x86_64 on ARM64 fallback selects qemu-x86_64-static");
    }
}

static void test_fairplay_fail_closed(void) {
    uint8_t macho64[56];
    uint8_t macho32[48];
    uint8_t fat_buf[256];
    kira_ipa_macho_info_t mi;
    kira_ipa_translation_plan_t plan;

    /* 64-bit LC_ENCRYPTION_INFO_64 (0x2C) with cryptid = 1 */
    build_macho64(macho64, KIRA_IPA_CPU_TYPE_ARM64, true, 1U);
    CHECK(kira_ipa_inspect_macho(macho64, sizeof(macho64), &mi) == KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED,
          "LC_ENCRYPTION_INFO_64 cryptid=1 fails closed");
    CHECK(mi.has_encryption_info && mi.fairplay_encrypted && mi.cryptid == 1U,
          "recorded FairPlay metadata for 64-bit");
    CHECK(kira_ipa_build_translation_plan(&mi, KIRA_IPA_HOST_ARM64, true, &plan) == KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED &&
          plan.fail_closed && plan.translator == KIRA_IPA_TRANS_UNSUPPORTED,
          "translation plan fails closed on FairPlay");

    /* 32-bit LC_ENCRYPTION_INFO (0x21) with cryptid = 1 */
    memset(macho32, 0, sizeof(macho32));
    put_le32(macho32 + 0,  KIRA_IPA_MACHO_MAGIC_32);
    put_le32(macho32 + 4,  KIRA_IPA_CPU_TYPE_ARM);
    put_le32(macho32 + 16, 1U);
    put_le32(macho32 + 20, 20U);
    put_le32(macho32 + 28, KIRA_IPA_LC_ENCRYPTION_INFO);
    put_le32(macho32 + 32, 20U);
    put_le32(macho32 + 36, 0x1000U);
    put_le32(macho32 + 40, 0x2000U);
    put_le32(macho32 + 44, 1U);
    CHECK(kira_ipa_inspect_macho(macho32, sizeof(macho32), &mi) == KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED,
          "LC_ENCRYPTION_INFO (0x21) cryptid=1 fails closed");

    /* Universal Fat binary with 1 clean x86_64 slice + 1 FairPlay ARM64 slice */
    memset(fat_buf, 0, sizeof(fat_buf));
    put_be32(fat_buf + 0, KIRA_IPA_FAT_MAGIC_32);
    put_be32(fat_buf + 4, 2U);
    /* arch 0: x86_64 at offset 64, size 32 */
    put_be32(fat_buf + 8,  KIRA_IPA_CPU_TYPE_X86_64);
    put_be32(fat_buf + 16, 64U);
    put_be32(fat_buf + 20, 32U);
    /* arch 1: arm64 at offset 128, size 56 */
    put_be32(fat_buf + 28, KIRA_IPA_CPU_TYPE_ARM64);
    put_be32(fat_buf + 36, 128U);
    put_be32(fat_buf + 40, 56U);
    build_macho64(fat_buf + 64, KIRA_IPA_CPU_TYPE_X86_64, false, 0U);
    build_macho64(fat_buf + 128, KIRA_IPA_CPU_TYPE_ARM64, true, 1U);
    CHECK(kira_ipa_inspect_macho(fat_buf, 200U, &mi) == KIRA_IPA_ERR_FAIRPLAY_ENCRYPTED,
          "Fat binary with any FairPlay slice fails closed");
}

static void test_zip_slip_rejection(void) {
    uint8_t ipa_buf[512];
    kira_ipa_info_t info;
    const uint8_t nul_entry[16] = {'P','a','y','l','o','a','d','/','a','\0','b','.','p','l','i','s'};
    const char *bad_paths[3] = {
        "Payload/App.app/../../etc/passwd",
        "/etc/shadow",
        "Payload\\App.app\\Info.plist"
    };
    size_t i;

    for (i = 0; i < 3U; i++) {
        zip_spec_t spec;
        size_t zlen;
        spec.name = (const uint8_t *)bad_paths[i];
        spec.name_len = strlen(bad_paths[i]);
        spec.data = (const uint8_t *)"x";
        spec.data_len = 1U;
        zlen = build_test_zip(ipa_buf, sizeof(ipa_buf), &spec, 1U);
        CHECK(zlen > 0U, "built malicious Zip-Slip archive");
        CHECK(kira_ipa_scan_buffer(ipa_buf, zlen, &info) == KIRA_IPA_ERR_ZIP_SLIP,
              "Zip-Slip archive rejected with KIRA_IPA_ERR_ZIP_SLIP");
    }

    {
        zip_spec_t spec;
        size_t zlen;
        spec.name = nul_entry;
        spec.name_len = sizeof(nul_entry);
        spec.data = (const uint8_t *)"x";
        spec.data_len = 1U;
        zlen = build_test_zip(ipa_buf, sizeof(ipa_buf), &spec, 1U);
        CHECK(kira_ipa_scan_buffer(ipa_buf, zlen, &info) == KIRA_IPA_ERR_ZIP_SLIP,
              "embedded NUL byte entry rejected with KIRA_IPA_ERR_ZIP_SLIP");
    }
}

static void test_sandbox_deny_dominant(void) {
    kira_ios_sandbox_policy_t p_app;
    kira_ios_sandbox_policy_t p_enterprise;
    kira_ios_sandbox_policy_t p_eff_ab;
    kira_ios_sandbox_policy_t p_eff_ba;
    const kira_ios_entitlement_kv_t app_ents[] = {
        {"com.apple.security.app-sandbox", true},
        {"com.apple.security.network.client", true},
        {"com.apple.security.network.server", true},
        {"com.apple.security.device.camera", true},
        {"com.apple.security.device.microphone", true},
        {"com.apple.security.files.user-selected.read-only", true},
        {"keychain-access-groups", true}
    };
    const kira_ios_entitlement_kv_t ent_ents[] = {
        {"com.apple.security.app-sandbox", true},
        {"com.apple.security.network.client", true},
        {"com.apple.security.network.server", false},
        {"com.apple.security.device.camera", false},
        {"com.apple.security.files.user-selected.read-only", true},
        {"keychain-access-groups", true}
    };

    CHECK(kira_ios_sandbox_init_default(&p_app) == KIRA_IOS_SB_OK, "init p_app");
    CHECK(kira_ios_sandbox_init_default(&p_enterprise) == KIRA_IOS_SB_OK, "init p_enterprise");
    CHECK(kira_ios_sandbox_apply_entitlements(&p_app, app_ents, 7U) == KIRA_IOS_SB_OK,
          "apply all 7 iOS entitlements to p_app");
    CHECK(kira_ios_sandbox_apply_entitlements(&p_enterprise, ent_ents, 6U) == KIRA_IOS_SB_OK,
          "apply enterprise restriction profile");

    /* Verify all 7 mapped on p_app */
    CHECK((p_app.landlock_net_allow & (KIRA_IOS_LL_NET_CONNECT_TCP | KIRA_IOS_LL_NET_BIND_TCP)) ==
          (KIRA_IOS_LL_NET_CONNECT_TCP | KIRA_IOS_LL_NET_BIND_TCP),
          "p_app maps network client + server to Landlock-V6 net rights");
    CHECK((p_app.portal_cap_allow & (KIRA_IOS_PORTAL_CAMERA_FD | KIRA_IOS_PORTAL_MIC_FD |
                                     KIRA_IOS_PORTAL_FILES_RO_FD | KIRA_IOS_PORTAL_KEYCHAIN_FD)) ==
          (KIRA_IOS_PORTAL_CAMERA_FD | KIRA_IOS_PORTAL_MIC_FD |
           KIRA_IOS_PORTAL_FILES_RO_FD | KIRA_IOS_PORTAL_KEYCHAIN_FD),
          "p_app maps device/file/keychain to KiraPortalFD caps");

    /* Intersect in both orders to verify commutativity + deny dominance */
    CHECK(kira_ios_sandbox_intersect(&p_app, &p_enterprise, &p_eff_ab) == KIRA_IOS_SB_OK,
          "intersect(app, enterprise)");
    CHECK(kira_ios_sandbox_intersect(&p_enterprise, &p_app, &p_eff_ba) == KIRA_IOS_SB_OK,
          "intersect(enterprise, app)");
    CHECK(memcmp(&p_eff_ab, &p_eff_ba, sizeof(p_eff_ab)) == 0,
          "intersection is commutative");

    /* Allowed in both */
    CHECK((p_eff_ab.landlock_net_allow & KIRA_IOS_LL_NET_CONNECT_TCP) != 0ULL,
          "network.client preserved");
    CHECK((p_eff_ab.portal_cap_allow & KIRA_IOS_PORTAL_FILES_RO_FD) != 0U,
          "files.user-selected.read-only preserved");
    CHECK((p_eff_ab.portal_cap_allow & KIRA_IOS_PORTAL_KEYCHAIN_FD) != 0U &&
          p_eff_ab.keychain_group_count == 1U,
          "keychain-access-groups preserved");

    /* Explicitly denied by enterprise -> must be stripped & deny bit preserved */
    CHECK((p_eff_ab.landlock_net_allow & KIRA_IOS_LL_NET_BIND_TCP) == 0ULL &&
          (p_eff_ab.landlock_net_deny & KIRA_IOS_LL_NET_BIND_TCP) != 0ULL,
          "network.server deny dominates");
    CHECK((p_eff_ab.portal_cap_allow & KIRA_IOS_PORTAL_CAMERA_FD) == 0U &&
          (p_eff_ab.portal_cap_deny & KIRA_IOS_PORTAL_CAMERA_FD) != 0U,
          "device.camera deny dominates");

    /* Implicitly omitted by enterprise (microphone) -> must be stripped */
    CHECK((p_eff_ab.portal_cap_allow & KIRA_IOS_PORTAL_MIC_FD) == 0U,
          "device.microphone implicit deny dominates");

    /* Landlock-V6 IPC scope and UserNS isolation preserved */
    CHECK(p_eff_ab.landlock_abi_version == KIRA_IOS_LANDLOCK_ABI_V6 &&
          p_eff_ab.sandbox_enforced &&
          (p_eff_ab.landlock_ipc_scope & (KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL)) ==
          (KIRA_IOS_LL_SCOPE_ABSTRACT_UNIX | KIRA_IOS_LL_SCOPE_SIGNAL) &&
          (p_eff_ab.userns_isolation & KIRA_IOS_USERNS_BASE_ISOLATION) == KIRA_IOS_USERNS_BASE_ISOLATION,
          "Landlock-V6 IPC scope and UserNS base isolation enforced");

    /* Full network deny forces USERNS_UNSHARE_NET */
    {
        kira_ios_sandbox_policy_t no_net;
        kira_ios_sandbox_policy_t eff_no_net;
        CHECK(kira_ios_sandbox_init_default(&no_net) == KIRA_IOS_SB_OK, "init no_net");
        CHECK(kira_ios_sandbox_apply_entitlement(&no_net, "com.apple.security.network.client", false) == KIRA_IOS_SB_OK,
              "deny network.client");
        CHECK(kira_ios_sandbox_intersect(&p_eff_ab, &no_net, &eff_no_net) == KIRA_IOS_SB_OK,
              "intersect with no_net");
        CHECK(eff_no_net.landlock_net_allow == 0ULL &&
              (eff_no_net.userns_isolation & KIRA_IOS_USERNS_UNSHARE_NET) != 0U,
              "network deny enforces USERNS_UNSHARE_NET");
    }
}

int main(void) {
    test_positive_ipa_and_translation();
    test_fairplay_fail_closed();
    test_zip_slip_rejection();
    test_sandbox_deny_dominant();

    CHECK(kira_ipa_selftest() == 0, "kira_ipa_selftest() == 0");
    CHECK(kira_ios_sandbox_selftest() == 0, "kira_ios_sandbox_selftest() == 0");

    printf("test_w33_ios_runtime: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
