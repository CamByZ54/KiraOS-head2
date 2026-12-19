#include "kira_oci_image.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks_passed = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                              \
        }                                                                         \
        g_checks_passed++;                                                        \
    } while (0)

#define SHA256_A "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define SHA256_B "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define SHA256_C "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define SHA256_D "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define SHA512_A "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" \
                 "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

static void test_digest_validation(void) {
    const char *hex = NULL;

    /* Valid sha256 and sha512 */
    CHECK(kira_oci_validate_digest(SHA256_A) == 1);
    CHECK(kira_oci_validate_digest(SHA512_A) == 1);
    CHECK(kira_oci_digest_algorithm(SHA256_A, &hex) == KIRA_OCI_ALG_SHA256);
    CHECK(hex != NULL && strlen(hex) == 64U);
    CHECK(kira_oci_digest_algorithm(SHA512_A, &hex) == KIRA_OCI_ALG_SHA512);
    CHECK(hex != NULL && strlen(hex) == 128U);

    /* Reject NULL, empty, wrong algorithms */
    CHECK(kira_oci_validate_digest(NULL) == 0);
    CHECK(kira_oci_validate_digest("") == 0);
    CHECK(kira_oci_validate_digest("md5:0123456789abcdef0123456789abcdef") == 0);
    CHECK(kira_oci_validate_digest("sha1:0123456789abcdef0123456789abcdef01234567") == 0);
    CHECK(kira_oci_validate_digest("sha384:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);
    CHECK(kira_oci_validate_digest("SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);

    /* Reject uppercase hex in sha256 and sha512 */
    CHECK(kira_oci_validate_digest("sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef") == 0);
    CHECK(kira_oci_validate_digest("sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF") == 0);

    /* Reject wrong lengths (63, 65, 127, 129) */
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde") == 0);
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0") == 0);
    CHECK(kira_oci_validate_digest("sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                   "fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321") == 0);
    CHECK(kira_oci_validate_digest("sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                                   "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210a") == 0);

    /* Reject non-hex chars and whitespace */
    CHECK(kira_oci_validate_digest("sha256:g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);
    CHECK(kira_oci_validate_digest(" sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ") == 0);
    CHECK(kira_oci_digest_algorithm("invalid", &hex) == KIRA_OCI_ALG_UNKNOWN);
    CHECK(hex == NULL);
}

static void test_parse_manifest_valid(void) {
    const char *manifest_json =
        "{\n"
        "  \"schemaVersion\": 2,\n"
        "  \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "  \"artifactType\": \"application/vnd.kiraos.container.v1\",\n"
        "  \"config\": {\n"
        "    \"mediaType\": \"application/vnd.oci.image.config.v1+json\",\n"
        "    \"digest\": \"" SHA256_A "\",\n"
        "    \"size\": 7023\n"
        "  },\n"
        "  \"layers\": [\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.layer.v1.tar+zstd\",\n"
        "      \"digest\": \"" SHA256_B "\",\n"
        "      \"size\": 32654000\n"
        "    },\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.layer.v1.tar+gzip\",\n"
        "      \"digest\": \"" SHA512_A "\",\n"
        "      \"size\": 16724112\n"
        "    },\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.layer.v1.tar\",\n"
        "      \"digest\": \"" SHA256_C "\",\n"
        "      \"size\": 73109,\n"
        "      \"annotations\": {\"org.opencontainers.image.title\": \"rootfs-delta.tar\"}\n"
        "    }\n"
        "  ],\n"
        "  \"annotations\": {\n"
        "    \"org.opencontainers.image.version\": \"2.5.0\",\n"
        "    \"org.opencontainers.image.vendor\": \"KiraOS\"\n"
        "  }\n"
        "}\n";

    kira_oci_manifest_t m;
    CHECK(kira_oci_parse_manifest(manifest_json, &m) == KIRA_OCI_OK);
    CHECK(m.schema_version == 2);
    CHECK(strcmp(m.media_type, KIRA_OCI_MT_MANIFEST_V1) == 0);
    CHECK(strcmp(m.artifact_type, "application/vnd.kiraos.container.v1") == 0);

    CHECK(strcmp(m.config.media_type, KIRA_OCI_MT_CONFIG_V1) == 0);
    CHECK(strcmp(m.config.digest, SHA256_A) == 0);
    CHECK(m.config.size == 7023ULL);

    CHECK(m.layer_count == 3U);
    CHECK(strcmp(m.layers[0].media_type, KIRA_OCI_MT_LAYER_TAR_ZSTD) == 0);
    CHECK(strcmp(m.layers[0].digest, SHA256_B) == 0);
    CHECK(m.layers[0].size == 32654000ULL);

    CHECK(strcmp(m.layers[1].media_type, KIRA_OCI_MT_LAYER_TAR_GZIP) == 0);
    CHECK(strcmp(m.layers[1].digest, SHA512_A) == 0);
    CHECK(m.layers[1].size == 16724112ULL);

    CHECK(strcmp(m.layers[2].media_type, KIRA_OCI_MT_LAYER_TAR) == 0);
    CHECK(strcmp(m.layers[2].digest, SHA256_C) == 0);
    CHECK(m.layers[2].size == 73109ULL);

    CHECK(m.total_layer_bytes == (32654000ULL + 16724112ULL + 73109ULL));
}

static void test_parse_manifest_32_layers_and_limit(void) {
    char buf[16384];
    size_t pos = 0U;

    /* Build a valid manifest with exactly 32 layers */
    pos += (size_t)snprintf(
        buf + pos, sizeof(buf) - pos,
        "{\"schemaVersion\":2,\"mediaType\":\"%s\","
        "\"config\":{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":512},\"layers\":[",
        KIRA_OCI_MT_MANIFEST_V1, KIRA_OCI_MT_CONFIG_V1, SHA256_A);

    uint64_t expected_total = 0ULL;
    for (size_t i = 0U; i < KIRA_OCI_MAX_LAYERS; i++) {
        char layer_digest[80];
        uint64_t sz = (uint64_t)(i + 1U) * 4096ULL;
        snprintf(layer_digest, sizeof(layer_digest), "sha256:%064zx", i + 1U);
        expected_total += sz;
        pos += (size_t)snprintf(
            buf + pos, sizeof(buf) - pos,
            "%s{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":%llu}",
            (i > 0U ? "," : ""), KIRA_OCI_MT_LAYER_TAR_ZSTD, layer_digest,
            (unsigned long long)sz);
    }
    pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "]}");

    kira_oci_manifest_t m;
    CHECK(kira_oci_parse_manifest(buf, &m) == KIRA_OCI_OK);
    CHECK(m.layer_count == KIRA_OCI_MAX_LAYERS);
    CHECK(m.total_layer_bytes == expected_total);

    /* Build a manifest with 33 layers -> must fail with KIRA_OCI_ERR_TOO_MANY */
    pos = 0U;
    pos += (size_t)snprintf(
        buf + pos, sizeof(buf) - pos,
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":1},\"layers\":[",
        KIRA_OCI_MT_CONFIG_V1, SHA256_A);
    for (size_t i = 0U; i < KIRA_OCI_MAX_LAYERS + 1U; i++) {
        char layer_digest[80];
        snprintf(layer_digest, sizeof(layer_digest), "sha256:%064zx", i + 100U);
        pos += (size_t)snprintf(
            buf + pos, sizeof(buf) - pos,
            "%s{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":10}",
            (i > 0U ? "," : ""), KIRA_OCI_MT_LAYER_TAR, layer_digest);
    }
    snprintf(buf + pos, sizeof(buf) - pos, "]}");

    CHECK(kira_oci_parse_manifest(buf, &m) == KIRA_OCI_ERR_TOO_MANY);
}

static void test_parse_index_and_platform_selection(void) {
    const char *index_json =
        "{\n"
        "  \"schemaVersion\": 2,\n"
        "  \"mediaType\": \"application/vnd.oci.image.index.v1+json\",\n"
        "  \"manifests\": [\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "      \"size\": 7143,\n"
        "      \"digest\": \"" SHA256_A "\",\n"
        "      \"platform\": {\n"
        "        \"architecture\": \"amd64\",\n"
        "        \"os\": \"linux\"\n"
        "      },\n"
        "      \"annotations\": {\n"
        "        \"org.opencontainers.image.ref.name\": \"v2.5.0-amd64\"\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "      \"size\": 7682,\n"
        "      \"digest\": \"" SHA256_B "\",\n"
        "      \"platform\": {\n"
        "        \"architecture\": \"arm64\",\n"
        "        \"os\": \"linux\",\n"
        "        \"variant\": \"v8\"\n"
        "      },\n"
        "      \"annotations\": {\n"
        "        \"org.opencontainers.image.ref.name\": \"v2.5.0-arm64\"\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "      \"size\": 6500,\n"
        "      \"digest\": \"" SHA256_D "\",\n"
        "      \"platform\": {\n"
        "        \"architecture\": \"arm\",\n"
        "        \"os\": \"linux\",\n"
        "        \"variant\": \"v7\"\n"
        "      }\n"
        "    },\n"
        "    {\n"
        "      \"mediaType\": \"application/vnd.oci.image.manifest.v1+json\",\n"
        "      \"size\": 1024,\n"
        "      \"digest\": \"" SHA512_A "\"\n"
        "    }\n"
        "  ],\n"
        "  \"annotations\": {\n"
        "    \"com.kiraos.release\": \"2.5.0\"\n"
        "  }\n"
        "}\n";

    kira_oci_index_t idx;
    CHECK(kira_oci_parse_index(index_json, &idx) == KIRA_OCI_OK);
    CHECK(idx.schema_version == 2);
    CHECK(strcmp(idx.media_type, KIRA_OCI_MT_INDEX_V1) == 0);
    CHECK(idx.manifest_count == 4U);
    CHECK(idx.manifests[3].has_platform == 0U);

    /* Select linux/amd64 */
    const kira_oci_descriptor_t *amd64 = kira_oci_select_platform(&idx, "linux", "amd64");
    CHECK(amd64 != NULL);
    CHECK(strcmp(amd64->digest, SHA256_A) == 0);
    CHECK(amd64->size == 7143ULL);
    CHECK(strcmp(amd64->ref_name, "v2.5.0-amd64") == 0);

    /* Select linux/arm64 */
    const kira_oci_descriptor_t *arm64 = kira_oci_select_platform(&idx, "linux", "arm64");
    CHECK(arm64 != NULL);
    CHECK(strcmp(arm64->digest, SHA256_B) == 0);
    CHECK(arm64->size == 7682ULL);
    CHECK(strcmp(arm64->platform.variant, "v8") == 0);
    CHECK(strcmp(arm64->ref_name, "v2.5.0-arm64") == 0);

    /* Variant-aware selection */
    const kira_oci_descriptor_t *armv7 = kira_oci_select_platform_variant(&idx, "linux", "arm", "v7");
    CHECK(armv7 != NULL);
    CHECK(strcmp(armv7->digest, SHA256_D) == 0);
    CHECK(kira_oci_select_platform_variant(&idx, "linux", "arm", "v6") == NULL);

    /* Non-existent platform & bad args */
    CHECK(kira_oci_select_platform(&idx, "linux", "riscv64") == NULL);
    CHECK(kira_oci_select_platform(&idx, "windows", "amd64") == NULL);
    CHECK(kira_oci_select_platform(NULL, "linux", "amd64") == NULL);
    CHECK(kira_oci_select_platform(&idx, NULL, "amd64") == NULL);
    CHECK(kira_oci_select_platform(&idx, "linux", "") == NULL);
}

static void test_error_cases(void) {
    kira_oci_manifest_t m;
    kira_oci_index_t idx;

    /* NULL arguments */
    CHECK(kira_oci_parse_manifest(NULL, &m) == KIRA_OCI_ERR_ARGS);
    CHECK(kira_oci_parse_manifest("{}", NULL) == KIRA_OCI_ERR_ARGS);
    CHECK(kira_oci_parse_index(NULL, &idx) == KIRA_OCI_ERR_ARGS);
    CHECK(kira_oci_parse_index("{}", NULL) == KIRA_OCI_ERR_ARGS);

    /* Wrong schemaVersion */
    const char *bad_schema =
        "{\"schemaVersion\":1,\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(bad_schema, &m) == KIRA_OCI_ERR_SCHEMA);

    /* Bad digest inside layer */
    const char *bad_digest =
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":[{\"mediaType\":\"y\",\"digest\":\"sha256:NOTHEX\",\"size\":10}]}";
    CHECK(kira_oci_parse_manifest(bad_digest, &m) == KIRA_OCI_ERR_BAD_DIGEST);

    /* Negative layer size */
    const char *neg_size =
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":[{\"mediaType\":\"y\",\"digest\":\"" SHA256_B "\",\"size\":-5}]}";
    CHECK(kira_oci_parse_manifest(neg_size, &m) == KIRA_OCI_ERR_BAD_SIZE);

    /* Layer total byte overflow */
    const char *overflow_layers =
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":["
        "{\"mediaType\":\"y\",\"digest\":\"" SHA256_B "\",\"size\":18446744073709551615},"
        "{\"mediaType\":\"y\",\"digest\":\"" SHA256_C "\",\"size\":1}"
        "]}";
    CHECK(kira_oci_parse_manifest(overflow_layers, &m) == KIRA_OCI_ERR_OVERFLOW);

    /* Missing required fields */
    CHECK(kira_oci_parse_manifest("{\"schemaVersion\":2}", &m) == KIRA_OCI_ERR_MISSING_FIELD);
    CHECK(kira_oci_parse_index("{\"schemaVersion\":2}", &idx) == KIRA_OCI_ERR_MISSING_FIELD);

    /* Trailing garbage after valid JSON */
    const char *trailing =
        "{\"schemaVersion\":2,\"manifests\":[]} trailing";
    CHECK(kira_oci_parse_index(trailing, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Truncated JSON */
    CHECK(kira_oci_parse_index("{\"schemaVersion\":2,\"manifests\":[", &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Error strings non-empty */
    CHECK(strlen(kira_oci_strerror(KIRA_OCI_OK)) > 0U);
    CHECK(strlen(kira_oci_strerror(KIRA_OCI_ERR_BAD_DIGEST)) > 0U);
    CHECK(strlen(kira_oci_strerror(-999)) > 0U);
}

static void test_duplicate_keys_and_surrogates(void) {
    kira_oci_manifest_t m;
    kira_oci_index_t idx;

    /* Duplicate "digest" in descriptor (layer & config) */
    const char *dup_layer_digest =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":[{\"mediaType\":\"y\",\"digest\":\"" SHA256_B "\",\"digest\":\"" SHA256_C "\",\"size\":10}]}";
    CHECK(kira_oci_parse_manifest(dup_layer_digest, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_config_digest =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"digest\":\"" SHA256_B "\",\"size\":1},"
        "\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_config_digest, &m) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "size" and "mediaType" in descriptor */
    const char *dup_desc_size =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,\"size\":2},"
        "\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_desc_size, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_desc_mt =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"mediaType\":\"y\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_desc_mt, &m) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "schemaVersion", "mediaType", "config", "layers" in manifest */
    const char *dup_manifest_schema =
        "{\"schemaVersion\":2,\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_manifest_schema, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_manifest_mt =
        "{\"schemaVersion\":2,\"mediaType\":\"a\",\"mediaType\":\"b\","
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_manifest_mt, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_manifest_config =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_B "\",\"size\":1},"
        "\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_manifest_config, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_manifest_layers =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},"
        "\"layers\":[],\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_manifest_layers, &m) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "schemaVersion", "mediaType", "manifests" in index */
    const char *dup_index_schema =
        "{\"schemaVersion\":2,\"schemaVersion\":2,\"manifests\":[]}";
    CHECK(kira_oci_parse_index(dup_index_schema, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_index_mt =
        "{\"schemaVersion\":2,\"mediaType\":\"a\",\"mediaType\":\"b\",\"manifests\":[]}";
    CHECK(kira_oci_parse_index(dup_index_mt, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_index_manifests =
        "{\"schemaVersion\":2,\"manifests\":[],\"manifests\":[]}";
    CHECK(kira_oci_parse_index(dup_index_manifests, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "artifactType" in manifest and index */
    const char *dup_manifest_artifact =
        "{\"schemaVersion\":2,\"artifactType\":\"a\",\"artifactType\":\"b\","
        "\"config\":{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1},\"layers\":[]}";
    CHECK(kira_oci_parse_manifest(dup_manifest_artifact, &m) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_index_artifact =
        "{\"schemaVersion\":2,\"artifactType\":\"a\",\"artifactType\":\"b\",\"manifests\":[]}";
    CHECK(kira_oci_parse_index(dup_index_artifact, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "platform" and "annotations" in descriptor */
    const char *dup_desc_platform =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,"
        "\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\"},"
        "\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\"}}]}";
    CHECK(kira_oci_parse_index(dup_desc_platform, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_desc_annotations =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"v1\"},"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"v2\"}}]}";
    CHECK(kira_oci_parse_index(dup_desc_annotations, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "os.version" and "variant" in platform object */
    const char *dup_plat_osver =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,"
        "\"platform\":{\"os\":\"linux\",\"architecture\":\"amd64\",\"os.version\":\"1\",\"os.version\":\"2\"}}]}";
    CHECK(kira_oci_parse_index(dup_plat_osver, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *dup_plat_variant =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,"
        "\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\",\"variant\":\"v8\",\"variant\":\"v9\"}}]}";
    CHECK(kira_oci_parse_index(dup_plat_variant, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Duplicate "org.opencontainers.image.ref.name" in annotations */
    const char *dup_annot_ref =
        "{\"schemaVersion\":2,\"manifests\":[{\"mediaType\":\"x\",\"digest\":\"" SHA256_A "\",\"size\":1,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"v1\",\"org.opencontainers.image.ref.name\":\"v2\"}}]}";
    CHECK(kira_oci_parse_index(dup_annot_ref, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Lone UTF-16 surrogates must be rejected in json_parse_string() */
    const char *lone_high_surrogate =
        "{\"schemaVersion\":2,\"mediaType\":\"bad\\uD800mt\",\"manifests\":[]}";
    CHECK(kira_oci_parse_index(lone_high_surrogate, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *unpaired_high_surrogate =
        "{\"schemaVersion\":2,\"mediaType\":\"bad\\uD800\\u0041\",\"manifests\":[]}";
    CHECK(kira_oci_parse_index(unpaired_high_surrogate, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *lone_low_surrogate =
        "{\"schemaVersion\":2,\"mediaType\":\"bad\\uDC00mt\",\"manifests\":[]}";
    CHECK(kira_oci_parse_index(lone_low_surrogate, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *lone_low_surrogate_end =
        "{\"schemaVersion\":2,\"annotations\":{\"k\":\"\\uDFFF\"},\"manifests\":[]}";
    CHECK(kira_oci_parse_index(lone_low_surrogate_end, &idx) == KIRA_OCI_ERR_SYNTAX);

    /* Valid surrogate pair (U+1F680) must be accepted */
    const char *valid_surrogate_pair =
        "{\"schemaVersion\":2,\"annotations\":{\"emoji\":\"\\uD83D\\uDE80\"},\"manifests\":[]}";
    CHECK(kira_oci_parse_index(valid_surrogate_pair, &idx) == KIRA_OCI_OK);
}

static void test_annotations_hardening(void) {
    kira_oci_index_t idx;

    /* Long unknown annotation key (> 128 bytes) must be skipped cleanly */
    char long_key[256];
    memset(long_key, 'k', sizeof(long_key) - 1U);
    long_key[sizeof(long_key) - 1U] = '\0';

    char json_buf[2048];
    snprintf(json_buf, sizeof(json_buf),
             "{\"schemaVersion\":2,\"manifests\":[{"
             "\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":128,"
             "\"annotations\":{"
             "\"com.example.%s\":\"ignored-long-key-value\","
             "\"org.opencontainers.image.ref.name\":\"v0.1.0-alpha\""
             "}}]}",
             KIRA_OCI_MT_MANIFEST_V1, SHA256_A, long_key);

    CHECK(kira_oci_parse_index(json_buf, &idx) == KIRA_OCI_OK);
    CHECK(idx.manifest_count == 1U);
    CHECK(strcmp(idx.manifests[0].ref_name, "v0.1.0-alpha") == 0);

    /* Reject traversal (".."), leading "/", and control chars in ref.name */
    const char *ref_dotdot =
        "{\"schemaVersion\":2,\"manifests\":[{"
        "\"mediaType\":\"" KIRA_OCI_MT_MANIFEST_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":10,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"../escape\"}}]}";
    CHECK(kira_oci_parse_index(ref_dotdot, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *ref_mid_dotdot =
        "{\"schemaVersion\":2,\"manifests\":[{"
        "\"mediaType\":\"" KIRA_OCI_MT_MANIFEST_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":10,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"foo/../bar\"}}]}";
    CHECK(kira_oci_parse_index(ref_mid_dotdot, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *ref_leading_slash =
        "{\"schemaVersion\":2,\"manifests\":[{"
        "\"mediaType\":\"" KIRA_OCI_MT_MANIFEST_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":10,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"/etc/passwd\"}}]}";
    CHECK(kira_oci_parse_index(ref_leading_slash, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *ref_ctrl_nl =
        "{\"schemaVersion\":2,\"manifests\":[{"
        "\"mediaType\":\"" KIRA_OCI_MT_MANIFEST_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":10,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"tag\\nname\"}}]}";
    CHECK(kira_oci_parse_index(ref_ctrl_nl, &idx) == KIRA_OCI_ERR_SYNTAX);

    const char *ref_ctrl_del =
        "{\"schemaVersion\":2,\"manifests\":[{"
        "\"mediaType\":\"" KIRA_OCI_MT_MANIFEST_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":10,"
        "\"annotations\":{\"org.opencontainers.image.ref.name\":\"tag\\u007fname\"}}]}";
    CHECK(kira_oci_parse_index(ref_ctrl_del, &idx) == KIRA_OCI_ERR_SYNTAX);
}

static void test_blob_relpath(void) {
    char out[256];

    /* Valid sha256 digest */
    CHECK(kira_oci_blob_relpath(SHA256_A, out, sizeof(out)) == KIRA_OCI_OK);
    CHECK(strcmp(out, "blobs/sha256/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") == 0);

    /* Exact buffer boundary for sha256 (78 bytes incl. NUL) */
    char exact256[78];
    CHECK(kira_oci_blob_relpath(SHA256_A, exact256, sizeof(exact256)) == KIRA_OCI_OK);
    CHECK(strlen(exact256) == 77U);
    CHECK(kira_oci_blob_relpath(SHA256_A, exact256, 77U) == KIRA_OCI_ERR_STR_TOO_LONG);
    CHECK(exact256[0] == '\0');

    /* Valid sha512 digest */
    CHECK(kira_oci_blob_relpath(SHA512_A, out, sizeof(out)) == KIRA_OCI_OK);
    CHECK(strcmp(out,
                 "blobs/sha512/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                 "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210") == 0);

    /* Exact buffer boundary for sha512 (142 bytes incl. NUL) */
    char exact512[142];
    CHECK(kira_oci_blob_relpath(SHA512_A, exact512, sizeof(exact512)) == KIRA_OCI_OK);
    CHECK(strlen(exact512) == 141U);
    CHECK(kira_oci_blob_relpath(SHA512_A, exact512, 141U) == KIRA_OCI_ERR_STR_TOO_LONG);
    CHECK(exact512[0] == '\0');

    /* Invalid arguments */
    CHECK(kira_oci_blob_relpath(NULL, out, sizeof(out)) == KIRA_OCI_ERR_ARGS);
    CHECK(kira_oci_blob_relpath(SHA256_A, NULL, sizeof(out)) == KIRA_OCI_ERR_ARGS);
    CHECK(kira_oci_blob_relpath(SHA256_A, out, 0U) == KIRA_OCI_ERR_ARGS);

    /* Invalid / traversal digests */
    CHECK(kira_oci_blob_relpath("", out, sizeof(out)) == KIRA_OCI_ERR_BAD_DIGEST);
    CHECK(out[0] == '\0');
    CHECK(kira_oci_blob_relpath("../etc/passwd", out, sizeof(out)) == KIRA_OCI_ERR_BAD_DIGEST);
    CHECK(kira_oci_blob_relpath("sha256:../0123456789abcdef0123456789abcdef0123456789abcdef0123456789abc",
                                out, sizeof(out)) == KIRA_OCI_ERR_BAD_DIGEST);
    CHECK(kira_oci_blob_relpath("sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef",
                                out, sizeof(out)) == KIRA_OCI_ERR_BAD_DIGEST);
    CHECK(kira_oci_blob_relpath("md5:0123456789abcdef0123456789abcdef", out, sizeof(out)) == KIRA_OCI_ERR_BAD_DIGEST);
}

static void test_digest_and_layer_overflow_hardening(void) {
    kira_oci_manifest_t m;

    /* Additional strict sha256 digest format boundary checks */
    CHECK(kira_oci_validate_digest("sha256:") == 0);
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde/") == 0);
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde:") == 0);
    CHECK(kira_oci_validate_digest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n") == 0);
    CHECK(kira_oci_validate_digest("sha256:0000000000000000000000000000000000000000000000000000000000000000") == 1);
    CHECK(kira_oci_validate_digest("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") == 1);

    /* Reject adjacent duplicate layer digests */
    const char *dup_adj =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_GZIP "\",\"digest\":\"" SHA256_B "\",\"size\":1024},"
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_GZIP "\",\"digest\":\"" SHA256_B "\",\"size\":2048}"
        "]}";
    CHECK(kira_oci_parse_manifest(dup_adj, &m) == KIRA_OCI_ERR_DUP_LAYER);
    CHECK(m.layer_count == 0U);
    CHECK(m.total_layer_bytes == 0ULL);

    /* Reject non-adjacent duplicate layer digests (index 0 and index 2) */
    const char *dup_non_adj =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_GZIP "\",\"digest\":\"" SHA256_B "\",\"size\":1024},"
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_GZIP "\",\"digest\":\"" SHA256_C "\",\"size\":2048},"
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_GZIP "\",\"digest\":\"" SHA256_B "\",\"size\":4096}"
        "]}";
    CHECK(kira_oci_parse_manifest(dup_non_adj, &m) == KIRA_OCI_ERR_DUP_LAYER);
    CHECK(m.layer_count == 0U);

    /* Reject duplicate sha512 layer digests */
    const char *dup_sha512 =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_ZSTD "\",\"digest\":\"" SHA512_A "\",\"size\":512},"
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_ZSTD "\",\"digest\":\"" SHA512_A "\",\"size\":512}"
        "]}";
    CHECK(kira_oci_parse_manifest(dup_sha512, &m) == KIRA_OCI_ERR_DUP_LAYER);
    CHECK(strlen(kira_oci_strerror(KIRA_OCI_ERR_DUP_LAYER)) > 0U);

    /* Exact 4 GiB (4294967296 bytes) single layer must be accepted */
    const char *exact_4gib =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_ZSTD "\",\"digest\":\"" SHA256_B "\",\"size\":4294967296}"
        "]}";
    CHECK(kira_oci_parse_manifest(exact_4gib, &m) == KIRA_OCI_OK);
    CHECK(m.layer_count == 1U);
    CHECK(m.layers[0].size == KIRA_OCI_MAX_LAYER_BYTES);
    CHECK(m.total_layer_bytes == 4294967296ULL);

    /* Single layer > 4 GiB (4294967297 bytes) must be rejected with KIRA_OCI_ERR_OVERFLOW */
    const char *over_4gib =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_ZSTD "\",\"digest\":\"" SHA256_B "\",\"size\":4294967297}"
        "]}";
    CHECK(kira_oci_parse_manifest(over_4gib, &m) == KIRA_OCI_ERR_OVERFLOW);
    CHECK(m.layer_count == 0U);
    CHECK(m.total_layer_bytes == 0ULL);

    /* Layer size exceeding UINT64_MAX (18446744073709551616) must be rejected */
    const char *u64_overflow =
        "{\"schemaVersion\":2,"
        "\"config\":{\"mediaType\":\"" KIRA_OCI_MT_CONFIG_V1 "\",\"digest\":\"" SHA256_A "\",\"size\":128},"
        "\"layers\":["
        "{\"mediaType\":\"" KIRA_OCI_MT_LAYER_TAR_ZSTD "\",\"digest\":\"" SHA256_B "\",\"size\":18446744073709551616}"
        "]}";
    CHECK(kira_oci_parse_manifest(u64_overflow, &m) == KIRA_OCI_ERR_OVERFLOW);

    /* 32 distinct layers of exact 4 GiB each (128 GiB total) must succeed cleanly */
    char buf[16384];
    size_t pos = (size_t)snprintf(
        buf, sizeof(buf),
        "{\"schemaVersion\":2,\"config\":{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":64},\"layers\":[",
        KIRA_OCI_MT_CONFIG_V1, SHA256_A);
    for (size_t i = 0U; i < KIRA_OCI_MAX_LAYERS; i++) {
        char layer_digest[80];
        snprintf(layer_digest, sizeof(layer_digest), "sha256:%064zx", i + 1000U);
        pos += (size_t)snprintf(
            buf + pos, sizeof(buf) - pos,
            "%s{\"mediaType\":\"%s\",\"digest\":\"%s\",\"size\":4294967296}",
            (i > 0U ? "," : ""), KIRA_OCI_MT_LAYER_TAR_ZSTD, layer_digest);
    }
    snprintf(buf + pos, sizeof(buf) - pos, "]}");
    CHECK(kira_oci_parse_manifest(buf, &m) == KIRA_OCI_OK);
    CHECK(m.layer_count == KIRA_OCI_MAX_LAYERS);
    CHECK(m.total_layer_bytes == (uint64_t)KIRA_OCI_MAX_LAYERS * KIRA_OCI_MAX_LAYER_BYTES);
}

int main(void) {
    test_digest_validation();
    test_parse_manifest_valid();
    test_parse_manifest_32_layers_and_limit();
    test_parse_index_and_platform_selection();
    test_error_cases();
    test_duplicate_keys_and_surrogates();
    test_annotations_hardening();
    test_blob_relpath();
    test_digest_and_layer_overflow_hardening();

    printf("PASS: test_oci_image (%d checks, OCI v1.1 manifest/index/platform/digest/hardening OK)\n",
           g_checks_passed);
    return 0;
}
