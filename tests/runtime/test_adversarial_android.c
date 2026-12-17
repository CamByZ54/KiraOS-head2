/*
 * KiraOS Android Runtime Adversarial & Deterministic Mutational Fuzz Harness
 *
 * Exercises all 16 Android runtime modules:
 *   - kira_apk.c                (ZIP/APK + APK Signing Block v2/v3)
 *   - kira_apk_manifest.c       (Binary AXML AndroidManifest.xml)
 *   - kira_dex.c                (DEX header, Adler-32, sections, ULEB128)
 *   - kira_android_aab.c        (AAB split selection, path traversal, size overflow)
 *   - kira_android_art.c        (VDEX, OAT, .dm profile ZIP-bomb & traversal)
 *   - kira_adb.c                (ADB framing, stream decoder, shell metachars)
 *   - kira_android_binder_rpc.c (Android intent: URI parser & NUL smuggling)
 *   - kira_android_zygote.c     (Zygote spawn args, UID isolation, cap drop)
 *   - kira_binder.c             (Binder parcel string16/bytes & txn framing)
 *   - kira_waydroid_art.c       (binderfs traversal, ELF64 16 KiB pre-dex2oat)
 *   - kira_gpu_ioctl.c          (_IOC bitfields, pointer wrap, allowlist)
 *   - kira_android_keystore.c   (KeyMint store, MAC/tamper, UID/namespace isolation)
 *   - kira_android_selinux.c    (SELinux MLS/ctx, TE neverallow, permissive fail-closed)
 *   - kira_art16_gate.c         (16 KiB ELF64/APK/VDEX/ODEX gate, zip-slip)
 *   - kira_binderbox.c          (BinderBox SG/parcel bounds, capability handles)
 *   - kira_waydroid.c           (Waydroid INI config, package/APK path, binderfs name)
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "kira_adb.h"
#include "kira_android_aab.h"
#include "kira_android_art.h"
#include "kira_android_binder_rpc.h"
#include "kira_android_keystore.h"
#include "kira_android_selinux.h"
#include "kira_android_zygote.h"
#include "kira_apk.h"
#include "kira_apk_manifest.h"
#include "kira_art16_gate.h"
#include "kira_binder.h"
#include "kira_binderbox.h"
#include "kira_dex.h"
#include "kira_gpu_ioctl.h"
#include "kira_waydroid.h"
#include "kira_waydroid_art.h"

#define FUZZ_ITERS_PER_PARSER 400U
#define FUZZ_MAX_BUF_LEN      1024U

static uint64_t g_rng_state = 0x517CC1B727220A95ULL;
static uint64_t g_checks = 0U;
static uint64_t g_fuzz_runs = 0U;

static uint64_t rng_next(void) {
    uint64_t x = g_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound) {
    if (bound == 0U) {
        return 0U;
    }
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static void wr_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void wr_le64(uint8_t *p, uint64_t v) {
    wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_le32(p + 4, (uint32_t)(v >> 32));
}

#define CHECK(cond)                                                            \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);  \
            abort();                                                           \
        }                                                                      \
    } while (0)

static void mutate_buf(uint8_t *buf, size_t len) {
    if (len == 0U) {
        return;
    }
    uint32_t ops = 1U + rng_u32(6U);
    for (uint32_t i = 0U; i < ops; ++i) {
        size_t idx = (size_t)rng_u32((uint32_t)len);
        uint32_t kind = rng_u32(4U);
        if (kind == 0U) {
            buf[idx] ^= (uint8_t)(1U << rng_u32(8U));
        } else if (kind == 1U) {
            buf[idx] = (uint8_t)rng_u32(256U);
        } else if (kind == 2U && idx + 4U <= len) {
            static const uint32_t interesting32[] = {
                0U, 1U, 0x7FFFFFFFU, 0x80000000U, 0xFFFFFFF0U, 0xFFFFFFFFU
            };
            wr_le32(buf + idx, interesting32[rng_u32(6U)]);
        } else {
            buf[idx] = 0xFFU;
        }
    }
}

/* -------------------------------------------------------------------------- */
/* 1. APK & Signing Block Adversarial Tests                                   */
/* -------------------------------------------------------------------------- */
static void test_apk_adversarial(void) {
    /* Path traversal & unsafe ZIP entry names */
    CHECK(kira_apk_is_safe_zip_entry(NULL) == 0);
    CHECK(kira_apk_is_safe_zip_entry("") == 0);
    CHECK(kira_apk_is_safe_zip_entry("../classes.dex") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib/../../evil.so") == 0);
    CHECK(kira_apk_is_safe_zip_entry("/etc/passwd") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib\\arm64-v8a\\a.so") == 0);
    CHECK(kira_apk_is_safe_zip_entry("C:evil.so") == 0);
    CHECK(kira_apk_is_safe_zip_entry("./AndroidManifest.xml") == 0);
    CHECK(kira_apk_is_safe_zip_entry("res//raw/a.bin") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib/arm64-v8a/libfoo.so") == 1);

    /* CLI option / dotdot / control-char injection in install cmd */
    char cmd[256];
    CHECK(kira_waydroid_install_cmd("-evil.apk", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
    CHECK(kira_waydroid_install_cmd("../evil.apk", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
    CHECK(kira_waydroid_install_cmd("dir/../evil.apk", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);
    CHECK(kira_waydroid_install_cmd("app\n.apk", cmd, sizeof(cmd)) == KIRA_APK_ERR_ARGS);

    /* Control chars in kira_apk_inspect path */
    kira_apk_info_t info;
    CHECK(kira_apk_inspect("bad\npath.apk", &info) == KIRA_APK_ERR_ARGS);

    /* Truncated & integer-overflowing APK Signing Block */
    uint8_t img[162];
    memset(img, 0, sizeof(img));
    wr_le32(img + 0, 0x04034b50U);  /* LFH */
    wr_le32(img + 30, 56U);          /* blk_sz top */
    wr_le32(img + 38, 8U);           /* pair 1 len */
    wr_le32(img + 46, 0x7109871aU);  /* v2 */
    wr_le32(img + 54, 8U);           /* pair 2 len */
    wr_le32(img + 62, 0xf05368c0U);  /* v3 */
    wr_le32(img + 70, 56U);          /* blk_sz bottom */
    memcpy(img + 78, "APK Sig Block 42", 16U);
    wr_le32(img + 94, 0x02014b50U);  /* CDFH */
    wr_le32(img + 140, 0x06054b50U); /* EOCD */
    wr_le32(img + 152, 46U);         /* cd_size */
    wr_le32(img + 156, 94U);         /* cd_off */

    uint32_t sig_flags = 0U;
    CHECK(kira_apk_verify_signing_block(img, sizeof(img), &sig_flags) == KIRA_APK_OK);
    CHECK(sig_flags == (KIRA_APK_SIG_V2 | KIRA_APK_SIG_V3));

    /* Truncation at every byte below full length */
    for (size_t t = 0U; t < sizeof(img); ++t) {
        CHECK(kira_apk_verify_signing_block(img, t, &sig_flags) != KIRA_APK_OK);
    }

    /* Integer overflow in blk_sz and pair len */
    uint8_t bad[162];
    memcpy(bad, img, sizeof(img));
    wr_le64(bad + 70, UINT64_MAX - 7ULL);
    CHECK(kira_apk_verify_signing_block(bad, sizeof(bad), &sig_flags) == KIRA_APK_ERR_FORMAT);

    memcpy(bad, img, sizeof(img));
    wr_le64(bad + 38, UINT64_MAX - 4ULL);
    CHECK(kira_apk_verify_signing_block(bad, sizeof(bad), &sig_flags) == KIRA_APK_ERR_FORMAT);

    CHECK(kira_apk_verify_selftest() == KIRA_APK_OK);
}

/* -------------------------------------------------------------------------- */
/* 2. AXML Manifest Adversarial Tests                                         */
/* -------------------------------------------------------------------------- */
static void test_manifest_adversarial(void) {
    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.package_name, sizeof(spec.package_name), "org.kiraos.test");
    spec.version_code = 42;
    spec.has_version_code = true;
    snprintf(spec.version_name, sizeof(spec.version_name), "1.0.42");
    spec.min_sdk_version = 26;
    spec.has_min_sdk = true;
    spec.target_sdk_version = 35;
    spec.has_target_sdk = true;
    spec.has_uses_sdk = true;
    snprintf(spec.permissions[0], KIRA_AXML_PERM_MAX, "android.permission.INTERNET");
    spec.permission_count = 1U;

    uint8_t *axml = (uint8_t *)malloc(4096U);
    CHECK(axml != NULL);
    size_t axml_len = 0U;
    CHECK(kira_axml_build_synthetic(&spec, true, axml, 4096U, &axml_len) == KIRA_AXML_OK);

    kira_axml_manifest_t parsed;
    CHECK(kira_axml_parse_manifest(axml, axml_len, &parsed) == KIRA_AXML_OK);
    CHECK(strcmp(parsed.package_name, "org.kiraos.test") == 0);

    /* Truncate at every prefix length */
    for (size_t t = 0U; t < axml_len; ++t) {
        CHECK(kira_axml_parse_manifest(axml, t, &parsed) != KIRA_AXML_OK);
    }

    /* Craft START_ELEMENT with attr_start = 0 (< KIRA_AXML_ATTR_EXT_SIZE) */
    uint8_t bad_elem[128];
    memset(bad_elem, 0, sizeof(bad_elem));
    /* Root RES_XML_TYPE */
    wr_le16(bad_elem + 0, KIRA_AXML_RES_XML_TYPE);
    wr_le16(bad_elem + 2, 8U);
    wr_le32(bad_elem + 4, 8U + 28U + 40U);
    /* Minimal UTF-8 StringPool with 0 strings */
    wr_le16(bad_elem + 8, KIRA_AXML_RES_STRING_POOL_TYPE);
    wr_le16(bad_elem + 10, 28U);
    wr_le32(bad_elem + 12, 28U);
    /* START_ELEMENT with attr_start = 0, attr_size = 20, attr_count = 1 */
    size_t se = 36U;
    wr_le16(bad_elem + se + 0, KIRA_AXML_RES_XML_START_ELEMENT_TYPE);
    wr_le16(bad_elem + se + 2, 16U);
    wr_le32(bad_elem + se + 4, 40U);
    wr_le16(bad_elem + se + 16 + 8, 0U);  /* attr_start = 0 (invalid overlap!) */
    wr_le16(bad_elem + se + 16 + 10, 20U);
    wr_le16(bad_elem + se + 16 + 12, 1U);
    CHECK(kira_axml_parse_manifest(bad_elem, 8U + 28U + 40U, &parsed) == KIRA_AXML_ERR_FORMAT);

    free(axml);
}

/* -------------------------------------------------------------------------- */
/* 3. DEX Adversarial Tests                                                   */
/* -------------------------------------------------------------------------- */
static void build_min_dex(uint8_t buf[KIRA_DEX_HEADER_SIZE]) {
    memset(buf, 0, KIRA_DEX_HEADER_SIZE);
    memcpy(buf, "dex\n039\0", 8U);
    wr_le32(buf + 32U, KIRA_DEX_HEADER_SIZE);
    wr_le32(buf + 36U, KIRA_DEX_HEADER_SIZE);
    wr_le32(buf + 40U, KIRA_DEX_ENDIAN_CONSTANT);
    uint32_t csum = kira_dex_adler32(buf + KIRA_DEX_CHECKSUM_START,
                                     KIRA_DEX_HEADER_SIZE - KIRA_DEX_CHECKSUM_START);
    wr_le32(buf + 8U, csum);
}

static void test_dex_adversarial(void) {
    uint8_t dex[KIRA_DEX_HEADER_SIZE];
    build_min_dex(dex);
    kira_dex_info_t info;
    CHECK(kira_dex_parse(dex, sizeof(dex), &info) == KIRA_DEX_OK);

    /* Truncated headers */
    for (size_t t = 0U; t < KIRA_DEX_HEADER_SIZE; ++t) {
        CHECK(kira_dex_parse(dex, t, &info) == KIRA_DEX_ERR_TRUNCATED);
    }

    /* Section table count * elem_size integer overflow */
    uint8_t bad[KIRA_DEX_HEADER_SIZE];
    memcpy(bad, dex, sizeof(dex));
    wr_le32(bad + 88U, UINT32_MAX); /* method_ids_size */
    wr_le32(bad + 92U, KIRA_DEX_HEADER_SIZE);
    wr_le32(bad + 8U, kira_dex_adler32(bad + 12U, sizeof(bad) - 12U));
    CHECK(kira_dex_parse(bad, sizeof(bad), &info) == KIRA_DEX_ERR_SECTION_BOUNDS);

    /* ULEB128 >5 bytes / 32-bit overflow */
    uint8_t uleb_ovf[6] = {0xFFU, 0xFFU, 0xFFU, 0xFFU, 0x1FU, 0x00U};
    uint32_t uval = 0U;
    size_t ucons = 0U;
    CHECK(kira_dex_decode_uleb128(uleb_ovf, sizeof(uleb_ovf), 0U, &uval, &ucons) == KIRA_DEX_ERR_ULEB128);
    uint8_t uleb_trunc[2] = {0x80U, 0x80U};
    CHECK(kira_dex_decode_uleb128(uleb_trunc, sizeof(uleb_trunc), 0U, &uval, &ucons) == KIRA_DEX_ERR_TRUNCATED);

    /* Path control char rejection */
    CHECK(kira_dex_parse_file("/tmp/bad\n.dex", &info) == KIRA_DEX_ERR_ARGS);
}

/* -------------------------------------------------------------------------- */
/* 4. AAB Split Selector Adversarial Tests                                    */
/* -------------------------------------------------------------------------- */
static void test_aab_adversarial(void) {
    CHECK(!kira_aab_path_is_safe("../base.apk"));
    CHECK(!kira_aab_path_is_safe("splits/../base.apk"));
    CHECK(!kira_aab_path_is_safe("-rf.apk"));
    CHECK(!kira_aab_path_is_safe("base.apk;id"));
    CHECK(!kira_aab_path_is_safe("base.apk|cat"));
    CHECK(!kira_aab_path_is_safe("base$(id).apk"));

    kira_aab_split_t sp;
    CHECK(kira_aab_parse_split_filename("../evil.apk", &sp) == KIRA_AAB_ERR_UNSAFE_INPUT);

    /* Total byte size uint64 overflow */
    kira_aab_device_t dev;
    CHECK(kira_aab_device_init(&dev, 480U, 35U) == KIRA_AAB_OK);
    CHECK(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_ARM64_V8A, false) == KIRA_AAB_OK);

    kira_aab_catalog_t *cat = (kira_aab_catalog_t *)calloc(1U, sizeof(*cat));
    kira_aab_selection_t *sel = (kira_aab_selection_t *)calloc(1U, sizeof(*sel));
    CHECK(cat != NULL && sel != NULL);

    CHECK(kira_aab_catalog_init(cat, "org.kiraos.app", 1U, 24U, 35U) == KIRA_AAB_OK);
    CHECK(kira_aab_catalog_add_filename(cat, "base.apk", UINT64_MAX - 10ULL) == KIRA_AAB_OK);
    CHECK(kira_aab_catalog_add_filename(cat, "split_config.arm64_v8a.apk", 100ULL) == KIRA_AAB_OK);
    CHECK(kira_aab_select_splits(&dev, cat, sel) == KIRA_AAB_ERR_CAPACITY);

    free(cat);
    free(sel);
}

/* -------------------------------------------------------------------------- */
/* 5. ART (VDEX / OAT / .dm) Adversarial Tests                                */
/* -------------------------------------------------------------------------- */
static void test_art_adversarial(void) {
    kira_art_vdex_header_t vdex;
    uint8_t vbuf[32];
    memset(vbuf, 0, sizeof(vbuf));
    memcpy(vbuf, "vdex027\0", 8U);
    wr_le32(vbuf + 8U, 1U);
    wr_le32(vbuf + 12U, KIRA_ART_VDEX_SECTION_CHECKSUM);
    wr_le32(vbuf + 16U, 24U);
    wr_le32(vbuf + 20U, 8U);
    CHECK(kira_art_vdex_parse(vbuf, sizeof(vbuf), &vdex) == KIRA_ART_OK);
    for (size_t t = 0U; t < KIRA_ART_VDEX_HEADER_SIZE; ++t) {
        CHECK(kira_art_vdex_parse(vbuf, t, &vdex) == KIRA_ART_ERR_TRUNCATED);
    }
    wr_le32(vbuf + 20U, UINT32_MAX); /* section size overflow */
    CHECK(kira_art_vdex_parse(vbuf, sizeof(vbuf), &vdex) == KIRA_ART_ERR_OUT_OF_BOUNDS);

    /* OAT truncated & OOB kv size */
    kira_art_oat_header_t oat;
    uint8_t obuf[64];
    memset(obuf, 0, sizeof(obuf));
    memcpy(obuf, "oat\n238\0", 8U);
    CHECK(kira_art_oat_parse(obuf, sizeof(obuf), &oat) == KIRA_ART_OK);
    wr_le32(obuf + 60U, UINT32_MAX);
    CHECK(kira_art_oat_parse(obuf, sizeof(obuf), &oat) == KIRA_ART_ERR_TRUNCATED);

    /* .dm profile path traversal & drive prefix */
    uint8_t dm[128];
    memset(dm, 0, sizeof(dm));
    wr_le32(dm + 0, 0x04034b50U);
    wr_le32(dm + 18, 4U);
    wr_le32(dm + 22, 4U);
    wr_le16(dm + 26, 10U);
    memcpy(dm + 30, "C:evil.txt", 10U);
    kira_art_dm_verdict_t dmv;
    CHECK(kira_art_validate_dm_profile(dm, 30U + 10U + 4U, &dmv) == -EPERM);
    CHECK(dmv.rejected_path_traversal);

    memcpy(dm + 30, "./evil.txt", 10U);
    CHECK(kira_art_validate_dm_profile(dm, 30U + 10U + 4U, &dmv) == -EPERM);
    CHECK(dmv.rejected_path_traversal);

    /* Control char in kira_art_parse_file */
    kira_art_file_info_t finfo;
    CHECK(kira_art_parse_file("/tmp/bad\x01.oat", &finfo) == KIRA_ART_ERR_ARGS);
    CHECK(kira_art_w28_selftest() == 0);
}

/* -------------------------------------------------------------------------- */
/* 6. ADB, Binder, Binder RPC, Zygote, WaydroidART, GPU IOCTL Adversarial     */
/* -------------------------------------------------------------------------- */
static void test_ipc_and_guard_adversarial(void) {
    /* ADB: truncated, bad magic, overflow length, shell metachar */
    uint8_t adb_buf[64];
    size_t adb_written = 0U;
    CHECK(kira_adb_build_open(1U, "shell:id", adb_buf, sizeof(adb_buf), &adb_written) == KIRA_ADB_OK);
    kira_adb_message_t amsg;
    size_t acons = 0U;
    CHECK(kira_adb_decode_frame(adb_buf, adb_written, 0U, &amsg, &acons) == KIRA_ADB_OK);
    for (size_t t = 0U; t < KIRA_ADB_HEADER_SIZE; ++t) {
        CHECK(kira_adb_decode_frame(adb_buf, t, 0U, &amsg, &acons) == KIRA_ADB_ERR_INCOMPLETE);
    }
    wr_le32(adb_buf + 12U, UINT32_MAX);
    CHECK(kira_adb_decode_frame(adb_buf, adb_written, 0U, &amsg, &acons) == KIRA_ADB_ERR_PAYLOAD_TOO_LARGE);
    CHECK(kira_adb_build_open(1U, "shell:id;rm -rf /", adb_buf, sizeof(adb_buf), &adb_written) == KIRA_ADB_ERR_ARGS);

    /* Binder: truncated txn, misaligned data_size, string16 embedded NUL smuggling */
    kira_binder_txn_t btxn;
    uint8_t bframe[64];
    memset(bframe, 0, sizeof(bframe));
    wr_le32(bframe + 0U, KIRA_BINDER_TXN_MAGIC);
    wr_le32(bframe + 24U, 3U); /* misaligned */
    CHECK(kira_binder_txn_decode(bframe, sizeof(bframe), &btxn) == KIRA_BINDER_ERR_MALFORMED);
    wr_le32(bframe + 24U, UINT32_MAX);
    CHECK(kira_binder_txn_decode(bframe, sizeof(bframe), &btxn) == KIRA_BINDER_ERR_MALFORMED);

    uint8_t s16_bad[16];
    wr_le32(s16_bad, 2U);      /* 2 UTF-16 units */
    wr_le16(s16_bad + 4, 'a');
    wr_le16(s16_bad + 6, 0U);  /* embedded NUL! */
    wr_le16(s16_bad + 8, 0U);  /* trailing NUL */
    kira_binder_parcel_t ro;
    kira_binder_parcel_init_ro(&ro, s16_bad, sizeof(s16_bad));
    char s16_out[16];
    CHECK(kira_binder_parcel_read_string16(&ro, s16_out, sizeof(s16_out), NULL) == KIRA_BINDER_ERR_MALFORMED);

    /* Binder RPC: NUL smuggling & missing end */
    kira_intent_t intent;
    CHECK(kira_intent_parse_uri("intent://host/a%00b#Intent;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    CHECK(kira_intent_parse_uri("intent://host:99999/#Intent;end", &intent) == KIRA_INTENT_ERR_SYNTAX);
    CHECK(kira_intent_parse_uri("intent://host/#Intent;action=VIEW", &intent) == KIRA_INTENT_ERR_SYNTAX);

    /* Zygote: dotdot in --app-data-dir, NUL smuggling, capability drop */
    kira_zygote_spawn_req_t zreq;
    const char z_dotdot[] = "--setuid=10001\n--setgid=10001\n--nice-name=app\n--app-data-dir=/data/../root\n";
    CHECK(kira_zygote_parse_spawn_args(z_dotdot, sizeof(z_dotdot) - 1U, &zreq) == KIRA_ZYGOTE_ERR_SYNTAX);
    const char z_nul[] = "--setuid=10001\0--setgid=10001";
    CHECK(kira_zygote_parse_spawn_args(z_nul, sizeof(z_nul) - 1U, &zreq) == KIRA_ZYGOTE_ERR_SYNTAX);

    const char z_priv[] = "--setuid=10001\n--setgid=10001\n--nice-name=app\n--capabilities=0xffffffffffffffff,0xffffffffffffffff\n";
    CHECK(kira_zygote_parse_spawn_args(z_priv, sizeof(z_priv) - 1U, &zreq) == KIRA_ZYGOTE_OK);
    kira_zygote_sandbox_plan_t zplan;
    CHECK(kira_zygote_plan_sandbox(&zreq, &zplan) == KIRA_ZYGOTE_OK);
    CHECK(kira_zygote_plan_verify_unprivileged(&zplan));

    /* WaydroidART */
    CHECK(kira_wart_selftest() == 0);

    /* GPU IOCTL: pointer wraparound & malformed _IOC */
    CHECK(kira_gpu_ioctl_selftest() == 0);
    kira_gpu_filter_t gf;
    CHECK(kira_gpu_filter_init(&gf, NULL) == KIRA_GPU_ALLOW);
    uint32_t ver_cmd = KIRA_IOC_ENCODE(KIRA_IOC_RW, KIRA_GPU_IOC_TYPE_DRM, 0x00U, 64U);
    CHECK(kira_gpu_ioctl_check(&gf, ver_cmd, 0x00007FFFFFFFFFF0ULL) == KIRA_GPU_DENY_BAD_POINTER);
}

/* -------------------------------------------------------------------------- */
/* 7. Deterministic Mutational Fuzzing                                        */
/* -------------------------------------------------------------------------- */
static void run_mutational_fuzz(void) {
    uint8_t seed_dex[KIRA_DEX_HEADER_SIZE];
    build_min_dex(seed_dex);

    uint8_t seed_apk[162];
    memset(seed_apk, 0, sizeof(seed_apk));
    wr_le32(seed_apk + 0, 0x04034b50U);
    wr_le32(seed_apk + 30, 56U);
    wr_le32(seed_apk + 38, 8U);
    wr_le32(seed_apk + 46, 0x7109871aU);
    wr_le32(seed_apk + 54, 8U);
    wr_le32(seed_apk + 62, 0xf05368c0U);
    wr_le32(seed_apk + 70, 56U);
    memcpy(seed_apk + 78, "APK Sig Block 42", 16U);
    wr_le32(seed_apk + 94, 0x02014b50U);
    wr_le32(seed_apk + 140, 0x06054b50U);
    wr_le32(seed_apk + 152, 46U);
    wr_le32(seed_apk + 156, 94U);

    kira_axml_manifest_t spec;
    memset(&spec, 0, sizeof(spec));
    snprintf(spec.package_name, sizeof(spec.package_name), "org.kiraos.fuzz");
    uint8_t seed_axml[1024];
    size_t seed_axml_len = 0U;
    CHECK(kira_axml_build_synthetic(&spec, true, seed_axml, sizeof(seed_axml), &seed_axml_len) == KIRA_AXML_OK);

    kira_dex_info_t *dex_out = (kira_dex_info_t *)malloc(sizeof(*dex_out));
    kira_axml_manifest_t *axml_out = (kira_axml_manifest_t *)malloc(sizeof(*axml_out));
    kira_art_vdex_header_t *vdex_out = (kira_art_vdex_header_t *)malloc(sizeof(*vdex_out));
    kira_art_oat_header_t *oat_out = (kira_art_oat_header_t *)malloc(sizeof(*oat_out));
    kira_art_dm_verdict_t *dm_out = (kira_art_dm_verdict_t *)malloc(sizeof(*dm_out));
    kira_binder_txn_t *btxn_out = (kira_binder_txn_t *)malloc(sizeof(*btxn_out));
    kira_adb_message_t *adb_out = (kira_adb_message_t *)malloc(sizeof(*adb_out));
    kira_zygote_spawn_req_t *zyg_out = (kira_zygote_spawn_req_t *)malloc(sizeof(*zyg_out));
    kira_wart_elf16k_report_t *elf_out = (kira_wart_elf16k_report_t *)malloc(sizeof(*elf_out));
    CHECK(dex_out && axml_out && vdex_out && oat_out && dm_out &&
          btxn_out && adb_out && zyg_out && elf_out);

    for (uint32_t iter = 0U; iter < FUZZ_ITERS_PER_PARSER; ++iter) {
        size_t flen = (size_t)(rng_u32(FUZZ_MAX_BUF_LEN) + 1U);
        uint8_t *buf = (uint8_t *)malloc(flen);
        CHECK(buf != NULL);

        /* 1. APK Signing Block fuzz */
        if (rng_u32(2U) == 0U && flen >= sizeof(seed_apk)) {
            memcpy(buf, seed_apk, sizeof(seed_apk));
            memset(buf + sizeof(seed_apk), 0, flen - sizeof(seed_apk));
        } else {
            for (size_t i = 0U; i < flen; ++i) buf[i] = (uint8_t)rng_u32(256U);
        }
        mutate_buf(buf, flen);
        uint32_t sig_flags = 0U;
        (void)kira_apk_verify_signing_block(buf, flen, &sig_flags);
        g_fuzz_runs++;

        /* 2. AXML Manifest fuzz */
        if (rng_u32(2U) == 0U && flen >= seed_axml_len) {
            memcpy(buf, seed_axml, seed_axml_len);
            memset(buf + seed_axml_len, 0, flen - seed_axml_len);
        } else {
            for (size_t i = 0U; i < flen; ++i) buf[i] = (uint8_t)rng_u32(256U);
        }
        mutate_buf(buf, flen);
        (void)kira_axml_parse_manifest(buf, flen, axml_out);
        g_fuzz_runs++;

        /* 3. DEX fuzz */
        if (rng_u32(2U) == 0U && flen >= sizeof(seed_dex)) {
            memcpy(buf, seed_dex, sizeof(seed_dex));
            memset(buf + sizeof(seed_dex), 0, flen - sizeof(seed_dex));
        } else {
            for (size_t i = 0U; i < flen; ++i) buf[i] = (uint8_t)rng_u32(256U);
        }
        mutate_buf(buf, flen);
        (void)kira_dex_parse(buf, flen, dex_out);
        (void)kira_dex_parse_header_only(buf, flen, dex_out);
        g_fuzz_runs++;

        /* 4. ART VDEX / OAT / .dm fuzz */
        mutate_buf(buf, flen);
        (void)kira_art_vdex_parse(buf, flen, vdex_out);
        (void)kira_art_oat_parse(buf, flen, oat_out);
        (void)kira_art_validate_dm_profile(buf, flen, dm_out);
        g_fuzz_runs++;

        /* 5. Binder, ADB, Zygote, ELF16K, ART16, SELinux, Waydroid fuzz */
        (void)kira_binder_txn_decode(buf, flen, btxn_out);
        size_t consumed = 0U;
        (void)kira_adb_decode_frame(buf, flen, 0U, adb_out, &consumed);
        (void)kira_zygote_parse_spawn_args((const char *)buf, flen, zyg_out);
        (void)kira_wart_audit_elf16k(NULL, buf, flen, elf_out);
        (void)kira_art16_verify_elf64_strict(buf, flen, NULL);
        (void)kira_art16_verify_apk(buf, flen, NULL);
        (void)kira_art16_verify_vdex_header(buf, flen, NULL);
        (void)kira_art16_verify_odex_header(buf, flen, NULL);
        if (flen > 0U) {
            buf[flen - 1U] = 0U;
            kira_selinux_ctx_t sctx;
            (void)kira_selinux_parse_ctx((const char *)buf, &sctx);
        }
        g_fuzz_runs++;

        free(buf);
    }

    free(dex_out);
    free(axml_out);
    free(vdex_out);
    free(oat_out);
    free(dm_out);
    free(btxn_out);
    free(adb_out);
    free(zyg_out);
    free(elf_out);
}

static size_t build_lfh_entry(uint8_t *dst,
                              size_t cap,
                              uint16_t flags,
                              uint16_t method,
                              uint32_t comp_len,
                              uint32_t uncomp_len,
                              const char *name,
                              size_t payload_len) {
    size_t nlen = strlen(name);
    size_t need = 30U + nlen + payload_len;
    if (need > cap) {
        return 0U;
    }
    memset(dst, 0, need);
    dst[0] = 0x50U;
    dst[1] = 0x4BU;
    dst[2] = 0x03U;
    dst[3] = 0x04U;
    dst[6] = (uint8_t)(flags & 0xFFU);
    dst[7] = (uint8_t)(flags >> 8U);
    dst[8] = (uint8_t)(method & 0xFFU);
    dst[9] = (uint8_t)(method >> 8U);
    dst[18] = (uint8_t)(comp_len & 0xFFU);
    dst[19] = (uint8_t)((comp_len >> 8U) & 0xFFU);
    dst[20] = (uint8_t)((comp_len >> 16U) & 0xFFU);
    dst[21] = (uint8_t)((comp_len >> 24U) & 0xFFU);
    dst[22] = (uint8_t)(uncomp_len & 0xFFU);
    dst[23] = (uint8_t)((uncomp_len >> 8U) & 0xFFU);
    dst[24] = (uint8_t)((uncomp_len >> 16U) & 0xFFU);
    dst[25] = (uint8_t)((uncomp_len >> 24U) & 0xFFU);
    dst[26] = (uint8_t)(nlen & 0xFFU);
    dst[27] = (uint8_t)(nlen >> 8U);
    memcpy(dst + 30U, name, nlen);
    return need;
}

static void test_hardened_edge_cases(void) {
    /* 1. AAB: unterminated filename in catalog_add_split, select_splits, and format_waydroid_install_cmd */
    kira_aab_catalog_t *cat = (kira_aab_catalog_t *)calloc(1U, sizeof(*cat));
    kira_aab_selection_t *sel = (kira_aab_selection_t *)calloc(1U, sizeof(*sel));
    kira_aab_device_t dev;
    CHECK(cat != NULL && sel != NULL);
    CHECK(kira_aab_catalog_init(cat, "org.kiraos.test", 1U, 28U, 35U) == KIRA_AAB_OK);
    CHECK(kira_aab_device_init(&dev, 480U, 35U) == KIRA_AAB_OK);
    CHECK(kira_aab_device_add_abi(&dev, KIRA_AAB_ABI_ARM64_V8A, false) == KIRA_AAB_OK);

    kira_aab_split_t bad_split;
    memset(&bad_split, 'A', sizeof(bad_split));
    bad_split.kind = KIRA_AAB_SPLIT_BASE;
    bad_split.size_bytes = 1024U;
    CHECK(kira_aab_catalog_add_split(cat, &bad_split) == KIRA_AAB_ERR_UNSAFE_INPUT);

    /* Bypass add_split directly to verify select_splits & format_waydroid_install_cmd re-check */
    cat->split_count = 1U;
    cat->splits[0] = bad_split;
    CHECK(kira_aab_select_splits(&dev, cat, sel) == KIRA_AAB_ERR_UNSAFE_INPUT);

    sel->count = 1U;
    sel->splits[0] = bad_split;
    char cmd_buf[256];
    CHECK(kira_aab_format_waydroid_install_cmd(sel, "/tmp/apks", cmd_buf, sizeof(cmd_buf)) ==
          KIRA_AAB_ERR_UNSAFE_INPUT);
    free(cat);
    free(sel);

    /* 2. ART .dm profile: reject streaming flag (0x0008), ZIP64 sentinel, and '//' */
    uint8_t dm_buf[256];
    kira_art_dm_verdict_t dm_v;
    size_t dlen = build_lfh_entry(dm_buf, sizeof(dm_buf), 0x0008U, 0U, 4U, 4U, "primary.prof", 4U);
    CHECK(dlen > 0U);
    CHECK(kira_art_validate_dm_profile(dm_buf, dlen, &dm_v) != KIRA_ART_OK && !dm_v.valid);

    dlen = build_lfh_entry(dm_buf, sizeof(dm_buf), 0x0000U, 0U, 0xFFFFFFFFU, 4U, "primary.prof", 4U);
    CHECK(dlen > 0U);
    CHECK(kira_art_validate_dm_profile(dm_buf, dlen, &dm_v) != KIRA_ART_OK && !dm_v.valid);

    dlen = build_lfh_entry(dm_buf, sizeof(dm_buf), 0x0000U, 0U, 4U, 4U, "assets//primary.prof", 4U);
    CHECK(dlen > 0U);
    CHECK(kira_art_validate_dm_profile(dm_buf, dlen, &dm_v) != KIRA_ART_OK &&
          dm_v.rejected_path_traversal);

    /* 3. Zygote: unterminated fixed-size strings in kira_zygote_spawn_req_t */
    kira_zygote_spawn_req_t zreq;
    kira_zygote_sandbox_plan_t zplan;
    memset(&zreq, 0, sizeof(zreq));
    zreq.has_uid = true;
    zreq.has_gid = true;
    zreq.uid = 10001U;
    zreq.gid = 10001U;
    memset(zreq.nice_name, 'x', sizeof(zreq.nice_name));
    CHECK(kira_zygote_plan_sandbox(&zreq, &zplan) == KIRA_ZYGOTE_ERR_INVAL);

    memset(zreq.nice_name, 0, sizeof(zreq.nice_name));
    snprintf(zreq.nice_name, sizeof(zreq.nice_name), "org.kiraos.app");
    memset(zreq.app_data_dir, '/', sizeof(zreq.app_data_dir));
    CHECK(kira_zygote_plan_sandbox(&zreq, &zplan) == KIRA_ZYGOTE_ERR_INVAL);

    /* 4. ART16 Gate: Windows drive prefix, '//', and '.' segments in APK entries */
    uint8_t apk_buf[256];
    size_t alen = build_lfh_entry(apk_buf, sizeof(apk_buf), 0U, 0U, 4U, 4U, "C:lib/arm64-v8a/libx.so", 4U);
    CHECK(alen > 0U);
    CHECK(kira_art16_verify_apk(apk_buf, alen, NULL) == KIRA_ART16_ERR_ZIP_OFFSET);

    alen = build_lfh_entry(apk_buf, sizeof(apk_buf), 0U, 0U, 4U, 4U, "lib//arm64-v8a/libx.so", 4U);
    CHECK(alen > 0U);
    CHECK(kira_art16_verify_apk(apk_buf, alen, NULL) == KIRA_ART16_ERR_ZIP_OFFSET);

    alen = build_lfh_entry(apk_buf, sizeof(apk_buf), 0U, 0U, 4U, 4U, "lib/./arm64-v8a/libx.so", 4U);
    CHECK(alen > 0U);
    CHECK(kira_art16_verify_apk(apk_buf, alen, NULL) == KIRA_ART16_ERR_ZIP_OFFSET);
}

static void test_additional_modules_adversarial(void) {
    /* 1. Keystore: deterministic init, tamper detection, UID isolation */
    kira_aks_store_t *store = (kira_aks_store_t *)calloc(1U, sizeof(*store));
    CHECK(store != NULL);
    uint8_t seed[KIRA_AKS_DIGEST_LEN];
    memset(seed, 0x42, sizeof(seed));
    CHECK(kira_aks_store_init_with_seed(store, seed) == KIRA_AKS_OK);

    kira_aks_auth_attrs_t attrs;
    memset(&attrs, 0, sizeof(attrs));
    attrs.purpose_mask = KIRA_AKS_PURPOSE_SIGN;
    attrs.algorithm = KIRA_AKS_ALG_EC;
    attrs.key_size_bits = 256U;
    attrs.auth_required = false;
    kira_aks_key_entry_t entry;
    CHECK(kira_aks_register_key(store, 10001U, "test_key", &attrs, 100U, &entry) == KIRA_AKS_OK);

    kira_aks_decision_t dec;
    /* Cross-UID access must be denied */
    CHECK(kira_aks_authorize_op(store, 10002U, "test_key", KIRA_AKS_PURPOSE_SIGN, 101U, 100U, &dec) !=
              KIRA_AKS_OK ||
          !dec.allowed);
    /* Tampering key_blob_digest must fail closed */
    store->keys[0].key_blob_digest[0] ^= 0xFFU;
    CHECK(kira_aks_get_key(store, 10001U, "test_key", &entry) != KIRA_AKS_OK);
    kira_aks_store_destroy(store);
    free(store);

    /* 2. SELinux: malformed MLS/ctx, neverallow & permissive fail-closed */
    kira_selinux_ctx_t sctx;
    CHECK(kira_selinux_parse_ctx("bad_ctx_without_colons", &sctx) != 0);
    CHECK(kira_selinux_parse_ctx("u:r:untrusted_app:s0:c9999", &sctx) != 0);

    kira_selinux_te_arena_t te;
    CHECK(kira_selinux_te_arena_init(&te, 16U) == 0);
    CHECK(kira_selinux_te_arena_add_rule(&te, KIRA_SELINUX_TE_ALLOW,
                                         "untrusted_app", "kernel", "system", 1U) == 0);
    CHECK(kira_selinux_te_arena_add_rule(&te, KIRA_SELINUX_TE_NEVERALLOW,
                                         "untrusted_app", "kernel", "system", 1U) == 0);
    CHECK(kira_selinux_te_arena_add_permissive(&te, "untrusted_app") == 0);
    kira_selinux_ctx_t subj, obj;
    CHECK(kira_selinux_parse_ctx("u:r:untrusted_app:s0", &subj) == 0);
    CHECK(kira_selinux_parse_ctx("u:object_r:kernel:s0", &obj) == 0);
    kira_selinux_te_decision_t te_dec;
    CHECK(kira_selinux_te_enforce(&te, &subj, &obj, "system", 1U, true, &te_dec) != 0 &&
          !te_dec.allowed);
    kira_selinux_te_arena_destroy(&te);

    /* 3. ART16 Gate: truncated ELF64, unaligned offset, corrupt VDEX/ODEX */
    uint8_t tiny_elf[32] = { 0x7FU, 'E', 'L', 'F', 2U, 1U, 1U };
    CHECK(kira_art16_verify_elf64_strict(tiny_elf, sizeof(tiny_elf), NULL) != KIRA_ART16_OK);
    CHECK(kira_art16_verify_apk_so_offset(16384U, 8U, KIRA_ART16_PAGE_SIZE) == KIRA_ART16_ERR_ZIP_OFFSET);
    CHECK(kira_art16_verify_apk_so_offset(4096U, 0U, KIRA_ART16_PAGE_SIZE) == KIRA_ART16_ERR_ZIP_OFFSET);
    CHECK(kira_art16_verify_vdex_header(tiny_elf, 8U, NULL) == KIRA_ART16_ERR_VDEX_CORRUPT);
    CHECK(kira_art16_verify_odex_header(tiny_elf, 8U, NULL) == KIRA_ART16_ERR_ODEX_CORRUPT);

    /* 4. BinderBox: SG overflow, parcel TX alignment, capability UID/revoke check */
    kira_bbox_sg_tx_t sg;
    memset(&sg, 0, sizeof(sg));
    sg.arena_bytes = KIRA_BBOX_MAX_PARCEL_BYTES + 1U;
    CHECK(kira_bbox_validate_sg_tx(&sg, NULL) == KIRA_BBOX_ERR_PARCEL_LIMIT);

    kira_bbox_cap_table_t cap_tbl;
    kira_bbox_cap_table_init(&cap_tbl);
    uint64_t cap_id = 0U;
    CHECK(kira_bbox_cap_grant(&cap_tbl, 7U, 10001U, 10U, KIRA_BBOX_CAP_CALL, &cap_id) == KIRA_BBOX_OK);
    CHECK(kira_bbox_cap_verify(&cap_tbl, cap_id, 10002U, 10U, KIRA_BBOX_CAP_CALL, NULL) != KIRA_BBOX_OK);
    CHECK(kira_bbox_cap_verify(&cap_tbl, cap_id, 10001U, 10U, KIRA_BBOX_CAP_ADMIN, NULL) != KIRA_BBOX_OK);

    /* 5. Waydroid: invalid package/APK path, bad binderfs name, malformed INI */
    CHECK(!kira_waydroid_valid_pkg_name("com.evil;rm -rf /"));
    CHECK(!kira_waydroid_valid_apk_path("/tmp/../evil.apk"));
    CHECK(!kira_waydroid_valid_apk_path("-dash.apk"));
    CHECK(kira_wd_validate_binder_name("-bad") != 0);
    CHECK(kira_wd_validate_binder_name("bad/name") != 0);

    kira_waydroid_cfg_t *wcfg = (kira_waydroid_cfg_t *)calloc(1U, sizeof(*wcfg));
    CHECK(wcfg != NULL);
    kira_waydroid_cfg_init(wcfg);
    CHECK(kira_waydroid_cfg_validate(wcfg) != KIRA_WAYDROID_OK);
    free(wcfg);
}

static void test_contract_and_symlink_hardening(void) {
    /* 1. O_NOFOLLOW symlink rejection across file-opening parsers */
    const char *tgt = "/tmp/kira_adv_symlink_target.bin";
    const char *lnk = "/tmp/kira_adv_symlink_link.bin";
    unlink(lnk);
    unlink(tgt);
    FILE *fp = fopen(tgt, "wb");
    if (fp != NULL) {
        static const uint8_t pad[128] = {0};
        fwrite(pad, 1U, sizeof(pad), fp);
        fclose(fp);
        if (symlink(tgt, lnk) == 0) {
            kira_apk_info_t apk_info;
            kira_dex_info_t dex_info;
            kira_art_file_info_t art_info;
            CHECK(kira_apk_inspect(lnk, &apk_info) == KIRA_APK_ERR_IO);
            CHECK(kira_dex_parse_file(lnk, &dex_info) == KIRA_DEX_ERR_IO);
            CHECK(kira_art_parse_file(lnk, &art_info) == KIRA_ART_ERR_IO);
            unlink(lnk);
        }
        unlink(tgt);
    }

    /* 2. APK Zip-Slip vectors: drive letters, double slashes, dot segments, backslashes */
    CHECK(kira_apk_is_safe_zip_entry("C:classes.dex") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib//arm64-v8a/liba.so") == 0);
    CHECK(kira_apk_is_safe_zip_entry("./AndroidManifest.xml") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib\\x86_64\\liba.so") == 0);
    CHECK(kira_apk_is_safe_zip_entry("lib/arm64-v8a/libapp.so") == 1);

    /* 3. DEX 5-byte ULEB128 32-bit overflow & truncation */
    const uint8_t uleb_ovf[5] = { 0x80U, 0x80U, 0x80U, 0x80U, 0x10U };
    uint32_t uval = 0U;
    size_t ucons = 0U;
    CHECK(kira_dex_decode_uleb128(uleb_ovf, sizeof(uleb_ovf), 0U, &uval, &ucons) == KIRA_DEX_ERR_ULEB128);
    const uint8_t uleb_trunc[2] = { 0x80U, 0x80U };
    CHECK(kira_dex_decode_uleb128(uleb_trunc, sizeof(uleb_trunc), 0U, &uval, &ucons) == KIRA_DEX_ERR_TRUNCATED);

    /* 4. ART .dm drive-letter traversal & zero-compressed ZIP-bomb */
    uint8_t dm_bad[64];
    memset(dm_bad, 0, sizeof(dm_bad));
    dm_bad[0] = 0x50U; dm_bad[1] = 0x4BU; dm_bad[2] = 0x03U; dm_bad[3] = 0x04U;
    dm_bad[18] = 4U; dm_bad[22] = 4U; /* comp=4, uncomp=4 */
    dm_bad[26] = 14U; /* name_len=14: "C:primary.prof" */
    memcpy(dm_bad + 30U, "C:primary.prof", 14U);
    kira_art_dm_verdict_t dm_v;
    CHECK(kira_art_validate_dm_profile(dm_bad, 48U, &dm_v) == -EPERM && dm_v.rejected_path_traversal);

    dm_bad[18] = 0U; dm_bad[22] = 16U; /* comp=0, uncomp=16 */
    dm_bad[26] = 12U;
    memcpy(dm_bad + 30U, "primary.prof", 12U);
    CHECK(kira_art_validate_dm_profile(dm_bad, 42U, &dm_v) == -EFBIG && dm_v.rejected_zip_bomb);

    /* 5. AAB split filename traversal & drive-letter vectors */
    kira_aab_split_t aab_split;
    CHECK(kira_aab_parse_split_filename("C:base.apk", &aab_split) == KIRA_AAB_ERR_UNSAFE_INPUT);
    CHECK(kira_aab_parse_split_filename("dir//base.apk", &aab_split) == KIRA_AAB_ERR_UNSAFE_INPUT);
    CHECK(kira_aab_parse_split_filename("./base.apk", &aab_split) == KIRA_AAB_ERR_UNSAFE_INPUT);
}

int main(void) {
    test_apk_adversarial();
    test_manifest_adversarial();
    test_dex_adversarial();
    test_aab_adversarial();
    test_art_adversarial();
    test_ipc_and_guard_adversarial();
    test_hardened_edge_cases();
    test_additional_modules_adversarial();
    test_contract_and_symlink_hardening();
    run_mutational_fuzz();

    printf("PASS: test_adversarial_android (checks=%" PRIu64 ", fuzz_runs=%" PRIu64 ")\n",
           g_checks, g_fuzz_runs);
    return 0;
}
