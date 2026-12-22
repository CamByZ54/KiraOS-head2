#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "kira_android_art.h"
#include "kira_hugepage.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/*
 * Contract: kira_android_art_module
 *   requires:   non-NULL VDEX/OAT/DM buffer or path and valid output struct.
 *   ensures:    validates headers, section bounds, Adler-32, and ZIP-bomb/traversal limits.
 *   terminates: bounded by section/KV counts and buffer length.
 *   effects:    writes parsed ART/DM header or verdict struct only.
 */

/* Little-endian helpers (strict aliasing & alignment safe) */
static uint32_t kira_art_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void kira_art_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static bool kira_art_is_ascii_digit(uint8_t c) {
    return c >= '0' && c <= '9';
}

/* Validate 4-byte ART version field: 3 ASCII digits followed by NUL ('\0') */
static bool kira_art_parse_version4(const uint8_t raw[4], char out_str[5], uint32_t *out_num) {
    if (!kira_art_is_ascii_digit(raw[0]) ||
        !kira_art_is_ascii_digit(raw[1]) ||
        !kira_art_is_ascii_digit(raw[2]) ||
        raw[3] != '\0') {
        return false;
    }
    out_str[0] = (char)raw[0];
    out_str[1] = (char)raw[1];
    out_str[2] = (char)raw[2];
    out_str[3] = '\0';
    out_str[4] = '\0';
    *out_num = (uint32_t)(raw[0] - '0') * 100U +
               (uint32_t)(raw[1] - '0') * 10U +
               (uint32_t)(raw[2] - '0');
    return true;
}

static bool kira_art_valid_version_input(const char *ver, uint8_t out_raw[4]) {
    if (ver == NULL) {
        return false;
    }
    size_t n = strlen(ver);
    if (n != 3U) {
        return false;
    }
    if (!kira_art_is_ascii_digit((uint8_t)ver[0]) ||
        !kira_art_is_ascii_digit((uint8_t)ver[1]) ||
        !kira_art_is_ascii_digit((uint8_t)ver[2])) {
        return false;
    }
    out_raw[0] = (uint8_t)ver[0];
    out_raw[1] = (uint8_t)ver[1];
    out_raw[2] = (uint8_t)ver[2];
    out_raw[3] = '\0';
    return true;
}

static bool kira_art_is_valid_isa(uint32_t raw) {
    return raw <= (uint32_t)KIRA_ART_ISA_RISCV64;
}

static size_t kira_art_align4(size_t n) {
    return (n + 3U) & ~(size_t)3U;
}

static bool kira_art_oat_offset_valid(uint32_t offset,
                                      size_t header_total_size,
                                      size_t buf_len,
                                      uint32_t min_floor) {
    if (offset == 0U) {
        return true;
    }
    if (offset == UINT32_MAX) {
        return false;
    }
    if ((size_t)offset < header_total_size) {
        return false;
    }
    if (min_floor != 0U && offset < min_floor) {
        return false;
    }
    if (buf_len > header_total_size && (size_t)offset > buf_len) {
        return false;
    }
    return true;
}

/* --- VDEX Implementation --- */

/*
 * Contract: kira_art_vdex_parse
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    validates VDEX magic, 3-digit version, section bounds, and non-overlap.
 *   terminates: bounded by KIRA_ART_VDEX_MAX_SECTIONS (16).
 *   effects:    writes *out (zeroed on error).
 */
int kira_art_vdex_parse(const uint8_t *buf, size_t len, kira_art_vdex_header_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_ART_VDEX_HEADER_SIZE) {
        return KIRA_ART_ERR_TRUNCATED;
    }

    if (buf[0] != 'v' || buf[1] != 'd' || buf[2] != 'e' || buf[3] != 'x') {
        return KIRA_ART_ERR_BAD_MAGIC;
    }
    memcpy(out->magic, buf, 4U);
    out->magic[4] = '\0';

    if (!kira_art_parse_version4(buf + 4U, out->verifier_version, &out->verifier_version_num)) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_BAD_VERSION;
    }

    uint32_t num_sections = kira_art_read_le32(buf + 8U);
    if (num_sections > KIRA_ART_VDEX_MAX_SECTIONS) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_CAPACITY;
    }

    size_t dir_bytes = (size_t)num_sections * KIRA_ART_VDEX_SECTION_SIZE;
    if (dir_bytes > len - KIRA_ART_VDEX_HEADER_SIZE) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_TRUNCATED;
    }

    size_t dir_end = KIRA_ART_VDEX_HEADER_SIZE + dir_bytes;
    for (uint32_t i = 0; i < num_sections; ++i) {
        const uint8_t *entry = buf + KIRA_ART_VDEX_HEADER_SIZE + ((size_t)i * KIRA_ART_VDEX_SECTION_SIZE);
        uint32_t kind   = kira_art_read_le32(entry);
        uint32_t offset = kira_art_read_le32(entry + 4U);
        uint32_t size   = kira_art_read_le32(entry + 8U);

        if (size > 0U) {
            if ((size_t)offset < dir_end || (size_t)offset > len) {
                memset(out, 0, sizeof(*out));
                return KIRA_ART_ERR_OUT_OF_BOUNDS;
            }
            if ((size_t)size > len - (size_t)offset) {
                memset(out, 0, sizeof(*out));
                return KIRA_ART_ERR_OUT_OF_BOUNDS;
            }
        } else if (offset != 0U && (size_t)offset > len) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_OUT_OF_BOUNDS;
        }

        /* Reject duplicate section kinds and overlapping non-empty byte ranges */
        for (uint32_t j = 0; j < i; ++j) {
            if (out->sections[j].section_kind == kind) {
                memset(out, 0, sizeof(*out));
                return KIRA_ART_ERR_OVERLAP;
            }
            if (size > 0U && out->sections[j].size > 0U) {
                size_t a_start = (size_t)out->sections[j].offset;
                size_t a_end   = a_start + (size_t)out->sections[j].size;
                size_t b_start = (size_t)offset;
                size_t b_end   = b_start + (size_t)size;
                if (a_start < b_end && b_start < a_end) {
                    memset(out, 0, sizeof(*out));
                    return KIRA_ART_ERR_OVERLAP;
                }
            }
        }

        out->sections[i].section_kind = kind;
        out->sections[i].offset       = offset;
        out->sections[i].size         = size;
    }

    out->number_of_sections = num_sections;
    out->total_size         = len;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_vdex_build
 *   requires:   verifier_version != NULL, out_buf != NULL, out_len != NULL;
 *               section_count <= KIRA_ART_VDEX_MAX_SECTIONS.
 *   ensures:    encodes valid 4-byte-aligned VDEX binary with unique section kinds.
 *   terminates: bounded by section_count <= KIRA_ART_VDEX_MAX_SECTIONS (16).
 *   effects:    writes *out_len and out_buf[0..*out_len-1].
 */
int kira_art_vdex_build(const char                          *verifier_version,
                        const kira_art_vdex_section_input_t *sections,
                        size_t                               section_count,
                        uint8_t                             *out_buf,
                        size_t                               out_cap,
                        size_t                              *out_len) {
    if (verifier_version == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (section_count > 0U && sections == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (section_count > KIRA_ART_VDEX_MAX_SECTIONS) {
        return KIRA_ART_ERR_CAPACITY;
    }

    uint8_t ver_raw[4];
    if (!kira_art_valid_version_input(verifier_version, ver_raw)) {
        return KIRA_ART_ERR_BAD_VERSION;
    }

    size_t cursor = KIRA_ART_VDEX_HEADER_SIZE + (section_count * KIRA_ART_VDEX_SECTION_SIZE);
    uint32_t offsets[KIRA_ART_VDEX_MAX_SECTIONS];
    memset(offsets, 0, sizeof(offsets));

    for (size_t i = 0; i < section_count; ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (sections[j].section_kind == sections[i].section_kind) {
                return KIRA_ART_ERR_OVERLAP;
            }
        }
        if (sections[i].size > 0U) {
            if (sections[i].data == NULL) {
                return KIRA_ART_ERR_ARGS;
            }
            cursor = kira_art_align4(cursor);
            if (cursor > UINT32_MAX || (size_t)sections[i].size > (size_t)UINT32_MAX - cursor) {
                return KIRA_ART_ERR_OUT_OF_BOUNDS;
            }
            offsets[i] = (uint32_t)cursor;
            cursor += (size_t)sections[i].size;
        } else {
            offsets[i] = 0U;
        }
    }

    if (cursor > out_cap) {
        return KIRA_ART_ERR_BUF_TOO_SMALL;
    }

    memset(out_buf, 0, cursor);
    out_buf[0] = 'v';
    out_buf[1] = 'd';
    out_buf[2] = 'e';
    out_buf[3] = 'x';
    memcpy(out_buf + 4U, ver_raw, 4U);
    kira_art_write_le32(out_buf + 8U, (uint32_t)section_count);

    for (size_t i = 0; i < section_count; ++i) {
        uint8_t *entry = out_buf + KIRA_ART_VDEX_HEADER_SIZE + (i * KIRA_ART_VDEX_SECTION_SIZE);
        kira_art_write_le32(entry, sections[i].section_kind);
        kira_art_write_le32(entry + 4U, offsets[i]);
        kira_art_write_le32(entry + 8U, sections[i].size);

        if (sections[i].size > 0U) {
            memcpy(out_buf + offsets[i], sections[i].data, sections[i].size);
        }
    }

    *out_len = cursor;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_vdex_find_section
 *   requires:   none (returns NULL if hdr == NULL or section_kind absent).
 *   ensures:    returns pointer to matching section descriptor in hdr->sections.
 *   terminates: bounded by KIRA_ART_VDEX_MAX_SECTIONS (16).
 *   effects:    none (pure).
 */
const kira_art_vdex_section_t *kira_art_vdex_find_section(
    const kira_art_vdex_header_t *hdr,
    uint32_t                      section_kind) {
    if (hdr == NULL) {
        return NULL;
    }
    for (uint32_t i = 0; i < hdr->number_of_sections && i < KIRA_ART_VDEX_MAX_SECTIONS; ++i) {
        if (hdr->sections[i].section_kind == section_kind) {
            return &hdr->sections[i];
        }
    }
    return NULL;
}

/*
 * Contract: kira_art_vdex_read_checksums
 *   requires:   buf != NULL, hdr != NULL, out_checksums != NULL, out_count != NULL.
 *   ensures:    extracts 4-byte aligned DEX Adler-32 checksums within len and max_checksums.
 *   terminates: bounded by min(sec->size / 4, max_checksums).
 *   effects:    writes *out_count and out_checksums[0..*out_count-1].
 */
int kira_art_vdex_read_checksums(const uint8_t                *buf,
                                 size_t                        len,
                                 const kira_art_vdex_header_t *hdr,
                                 uint32_t                     *out_checksums,
                                 size_t                        max_checksums,
                                 size_t                       *out_count) {
    if (buf == NULL || hdr == NULL || out_checksums == NULL || out_count == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    *out_count = 0U;

    const kira_art_vdex_section_t *sec =
        kira_art_vdex_find_section(hdr, (uint32_t)KIRA_ART_VDEX_SECTION_CHECKSUM);
    if (sec == NULL || sec->size == 0U) {
        return KIRA_ART_OK;
    }
    if ((sec->size % 4U) != 0U) {
        return KIRA_ART_ERR_OUT_OF_BOUNDS;
    }
    if ((size_t)sec->offset > len || (size_t)sec->size > len - (size_t)sec->offset) {
        return KIRA_ART_ERR_OUT_OF_BOUNDS;
    }

    size_t count = (size_t)(sec->size / 4U);
    if (count > max_checksums) {
        return KIRA_ART_ERR_CAPACITY;
    }

    const uint8_t *p = buf + sec->offset;
    for (size_t i = 0; i < count; ++i) {
        out_checksums[i] = kira_art_read_le32(p + (i * 4U));
    }
    *out_count = count;
    return KIRA_ART_OK;
}

/* --- OAT Implementation --- */

static void kira_art_adler32_update(const uint8_t *data, size_t len, uint32_t *pa, uint32_t *pb) {
    const uint32_t mod_adler = 65521U;
    const size_t   nmax      = 5552U;
    uint32_t a = *pa;
    uint32_t b = *pb;
    size_t   pos = 0U;

    while (pos < len) {
        size_t chunk = len - pos;
        if (chunk > nmax) {
            chunk = nmax;
        }
        for (size_t i = 0U; i < chunk; ++i) {
            a += data[pos + i];
            b += a;
        }
        a %= mod_adler;
        b %= mod_adler;
        pos += chunk;
    }
    *pa = a;
    *pb = b;
}

/*
 * Contract: kira_art_oat_adler32
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns standard Adler-32 checksum over data[0..len-1], or 1 if NULL.
 *   terminates: O(len).
 *   effects:    none (pure).
 */
uint32_t kira_art_oat_adler32(const uint8_t *data, size_t len) {
    uint32_t a = 1U;
    uint32_t b = 0U;

    if (data == NULL) {
        return 1U;
    }
    kira_art_adler32_update(data, len, &a, &b);
    return (b << 16) | a;
}

/* Compute Adler-32 over an OAT header+KV buffer with the oat_checksum field (bytes 8..11) zeroed */
static uint32_t kira_art_oat_header_checksum(const uint8_t *buf, size_t total_header_len) {
    const uint32_t mod_adler = 65521U;
    uint32_t a = 1U;
    uint32_t b = 0U;

    if (total_header_len <= 8U) {
        kira_art_adler32_update(buf, total_header_len, &a, &b);
        return (b << 16) | a;
    }

    kira_art_adler32_update(buf, 8U, &a, &b);

    size_t zero_end = (total_header_len < 12U) ? total_header_len : 12U;
    size_t zero_cnt = zero_end - 8U;
    b = (b + (uint32_t)zero_cnt * a) % mod_adler;

    if (total_header_len > 12U) {
        kira_art_adler32_update(buf + 12U, total_header_len - 12U, &a, &b);
    }
    return (b << 16) | a;
}

/*
 * Contract: kira_art_oat_parse
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    validates OAT magic, version, ISA, trampoline offsets, and NUL-terminated KV store.
 *   terminates: bounded by key_value_store_size and KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    writes *out (zeroed on error).
 */
int kira_art_oat_parse(const uint8_t *buf, size_t len, kira_art_oat_header_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    memset(out, 0, sizeof(*out));

    if (len < KIRA_ART_OAT_HEADER_SIZE) {
        return KIRA_ART_ERR_TRUNCATED;
    }

    if (buf[0] != 'o' || buf[1] != 'a' || buf[2] != 't' || buf[3] != '\n') {
        return KIRA_ART_ERR_BAD_MAGIC;
    }
    memcpy(out->magic, buf, 4U);
    out->magic[4] = '\0';

    if (!kira_art_parse_version4(buf + 4U, out->version, &out->version_num)) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_BAD_VERSION;
    }

    out->oat_checksum = kira_art_read_le32(buf + 8U);

    uint32_t isa_raw = kira_art_read_le32(buf + 12U);
    if (!kira_art_is_valid_isa(isa_raw)) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_BAD_ISA;
    }
    out->instruction_set = (kira_art_isa_t)isa_raw;

    out->instruction_set_features_bitmap             = kira_art_read_le32(buf + 16U);
    out->dex_file_count                              = kira_art_read_le32(buf + 20U);
    out->oat_dex_files_offset                        = kira_art_read_le32(buf + 24U);
    out->executable_offset                           = kira_art_read_le32(buf + 28U);
    out->jni_dlsym_lookup_trampoline_offset          = kira_art_read_le32(buf + 32U);
    out->jni_dlsym_lookup_critical_trampoline_offset = kira_art_read_le32(buf + 36U);
    out->quick_generic_jni_trampoline_offset         = kira_art_read_le32(buf + 40U);
    out->quick_imt_conflict_trampoline_offset        = kira_art_read_le32(buf + 44U);
    out->quick_resolution_trampoline_offset          = kira_art_read_le32(buf + 48U);
    out->quick_to_interpreter_bridge_offset          = kira_art_read_le32(buf + 52U);
    out->nterp_trampoline_offset                     = kira_art_read_le32(buf + 56U);
    out->key_value_store_size                        = kira_art_read_le32(buf + 60U);

    if ((size_t)out->key_value_store_size > len - KIRA_ART_OAT_HEADER_SIZE) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_TRUNCATED;
    }

    size_t header_total = KIRA_ART_OAT_HEADER_SIZE + (size_t)out->key_value_store_size;

    /* Validate OAT section and trampoline offsets against header and buffer bounds */
    if (!kira_art_oat_offset_valid(out->oat_dex_files_offset, header_total, len, 0U) ||
        !kira_art_oat_offset_valid(out->executable_offset, header_total, len, 0U)) {
        memset(out, 0, sizeof(*out));
        return KIRA_ART_ERR_OUT_OF_BOUNDS;
    }

    const uint32_t trampolines[7] = {
        out->jni_dlsym_lookup_trampoline_offset,
        out->jni_dlsym_lookup_critical_trampoline_offset,
        out->quick_generic_jni_trampoline_offset,
        out->quick_imt_conflict_trampoline_offset,
        out->quick_resolution_trampoline_offset,
        out->quick_to_interpreter_bridge_offset,
        out->nterp_trampoline_offset
    };
    for (size_t i = 0; i < 7U; ++i) {
        if (!kira_art_oat_offset_valid(trampolines[i], header_total, len, out->executable_offset)) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_OUT_OF_BOUNDS;
        }
    }

    const uint8_t *kv     = buf + KIRA_ART_OAT_HEADER_SIZE;
    size_t         kv_len = (size_t)out->key_value_store_size;
    size_t         pos    = 0U;
    size_t         count  = 0U;

    while (pos < kv_len) {
        /* Find NUL terminator for key */
        const uint8_t *key_nul = (const uint8_t *)memchr(kv + pos, '\0', kv_len - pos);
        if (key_nul == NULL) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_BAD_KV;
        }
        size_t key_len = (size_t)(key_nul - (kv + pos));
        if (key_len == 0U || key_len >= KIRA_ART_OAT_KV_KEY_MAX) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_BAD_KV;
        }

        size_t val_start = pos + key_len + 1U;
        if (val_start >= kv_len) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_BAD_KV;
        }

        /* Find NUL terminator for value */
        const uint8_t *val_nul = (const uint8_t *)memchr(kv + val_start, '\0', kv_len - val_start);
        if (val_nul == NULL) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_BAD_KV;
        }
        size_t val_len = (size_t)(val_nul - (kv + val_start));
        if (val_len >= KIRA_ART_OAT_KV_VAL_MAX) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_BAD_KV;
        }

        if (count >= KIRA_ART_OAT_MAX_KV_PAIRS) {
            memset(out, 0, sizeof(*out));
            return KIRA_ART_ERR_CAPACITY;
        }

        memcpy(out->kv_pairs[count].key, kv + pos, key_len);
        out->kv_pairs[count].key[key_len] = '\0';
        memcpy(out->kv_pairs[count].value, kv + val_start, val_len);
        out->kv_pairs[count].value[val_len] = '\0';
        ++count;

        pos = val_start + val_len + 1U;
    }

    out->kv_count                       = count;
    out->header_total_size              = header_total;
    out->executable_offset_16k_aligned  = ((out->executable_offset % KIRA_ART_OAT_EXEC_ALIGN) == 0U);
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_oat_verify_16k_exec
 *   requires:   hdr != NULL.
 *   ensures:    returns KIRA_ART_OK iff hdr->executable_offset is 16 KiB aligned.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
int kira_art_oat_verify_16k_exec(const kira_art_oat_header_t *hdr) {
    if (hdr == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if ((hdr->executable_offset % KIRA_ART_OAT_EXEC_ALIGN) != 0U) {
        return KIRA_ART_ERR_BAD_ALIGN;
    }
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_oat_parse_16k
 *   requires:   buf != NULL, out != NULL.
 *   ensures:    parses OAT header via kira_art_oat_parse and enforces 16 KiB exec alignment.
 *   terminates: bounded by key_value_store_size and KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    writes *out (zeroed on error).
 */
int kira_art_oat_parse_16k(const uint8_t *buf, size_t len, kira_art_oat_header_t *out) {
    int rc = kira_art_oat_parse(buf, len, out);
    if (rc != KIRA_ART_OK) {
        return rc;
    }
    return kira_art_oat_verify_16k_exec(out);
}

/*
 * Contract: kira_art_oat_build
 *   requires:   spec != NULL, out_buf != NULL, out_len != NULL;
 *               spec->kv_count <= KIRA_ART_OAT_MAX_KV_PAIRS.
 *   ensures:    encodes valid OAT header + KV store with optional Adler-32 checksum.
 *   terminates: bounded by spec->kv_count <= KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    writes *out_len and out_buf[0..*out_len-1].
 */
int kira_art_oat_build(const kira_art_oat_build_spec_t *spec,
                       uint8_t                         *out_buf,
                       size_t                           out_cap,
                       size_t                          *out_len) {
    if (spec == NULL || out_buf == NULL || out_len == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (spec->kv_count > 0U && spec->kv_pairs == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (spec->kv_count > KIRA_ART_OAT_MAX_KV_PAIRS) {
        return KIRA_ART_ERR_CAPACITY;
    }
    if (!kira_art_is_valid_isa((uint32_t)spec->instruction_set)) {
        return KIRA_ART_ERR_BAD_ISA;
    }

    uint8_t ver_raw[4];
    if (!kira_art_valid_version_input(spec->version, ver_raw)) {
        return KIRA_ART_ERR_BAD_VERSION;
    }

    size_t kv_bytes = 0U;
    for (size_t i = 0; i < spec->kv_count; ++i) {
        if (spec->kv_pairs[i].key == NULL || spec->kv_pairs[i].value == NULL) {
            return KIRA_ART_ERR_BAD_KV;
        }
        size_t klen = strlen(spec->kv_pairs[i].key);
        size_t vlen = strlen(spec->kv_pairs[i].value);
        if (klen == 0U || klen >= KIRA_ART_OAT_KV_KEY_MAX || vlen >= KIRA_ART_OAT_KV_VAL_MAX) {
            return KIRA_ART_ERR_BAD_KV;
        }
        if (klen > UINT32_MAX - 2U || vlen > UINT32_MAX - 2U - klen ||
            kv_bytes > (size_t)UINT32_MAX - (klen + 1U + vlen + 1U)) {
            return KIRA_ART_ERR_OUT_OF_BOUNDS;
        }
        kv_bytes += klen + 1U + vlen + 1U;
    }

    if (kv_bytes > UINT32_MAX) {
        return KIRA_ART_ERR_OUT_OF_BOUNDS;
    }

    size_t total = KIRA_ART_OAT_HEADER_SIZE + kv_bytes;
    if (total > out_cap) {
        return KIRA_ART_ERR_BUF_TOO_SMALL;
    }

    memset(out_buf, 0, total);
    out_buf[0] = 'o';
    out_buf[1] = 'a';
    out_buf[2] = 't';
    out_buf[3] = '\n';
    memcpy(out_buf + 4U, ver_raw, 4U);

    /* Checksum placeholder at offset 8 */
    kira_art_write_le32(out_buf + 8U, spec->compute_adler32 ? 0U : spec->custom_checksum);
    kira_art_write_le32(out_buf + 12U, (uint32_t)spec->instruction_set);
    kira_art_write_le32(out_buf + 16U, spec->instruction_set_features_bitmap);
    kira_art_write_le32(out_buf + 20U, spec->dex_file_count);
    kira_art_write_le32(out_buf + 24U, spec->oat_dex_files_offset);
    kira_art_write_le32(out_buf + 28U, spec->executable_offset);
    kira_art_write_le32(out_buf + 32U, spec->jni_dlsym_lookup_trampoline_offset);
    kira_art_write_le32(out_buf + 36U, spec->jni_dlsym_lookup_critical_trampoline_offset);
    kira_art_write_le32(out_buf + 40U, spec->quick_generic_jni_trampoline_offset);
    kira_art_write_le32(out_buf + 44U, spec->quick_imt_conflict_trampoline_offset);
    kira_art_write_le32(out_buf + 48U, spec->quick_resolution_trampoline_offset);
    kira_art_write_le32(out_buf + 52U, spec->quick_to_interpreter_bridge_offset);
    kira_art_write_le32(out_buf + 56U, spec->nterp_trampoline_offset);
    kira_art_write_le32(out_buf + 60U, (uint32_t)kv_bytes);

    size_t pos = KIRA_ART_OAT_HEADER_SIZE;
    for (size_t i = 0; i < spec->kv_count; ++i) {
        size_t klen = strlen(spec->kv_pairs[i].key);
        size_t vlen = strlen(spec->kv_pairs[i].value);
        memcpy(out_buf + pos, spec->kv_pairs[i].key, klen + 1U);
        pos += klen + 1U;
        memcpy(out_buf + pos, spec->kv_pairs[i].value, vlen + 1U);
        pos += vlen + 1U;
    }

    if (spec->compute_adler32) {
        uint32_t csum = kira_art_oat_header_checksum(out_buf, total);
        kira_art_write_le32(out_buf + 8U, csum);
    }

    *out_len = total;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_oat_get_kv
 *   requires:   none (returns NULL if hdr == NULL, key == NULL, or key absent).
 *   ensures:    returns NUL-terminated value string for key in hdr->kv_pairs.
 *   terminates: bounded by KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    none (pure).
 */
const char *kira_art_oat_get_kv(const kira_art_oat_header_t *hdr, const char *key) {
    if (hdr == NULL || key == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < hdr->kv_count && i < KIRA_ART_OAT_MAX_KV_PAIRS; ++i) {
        if (strcmp(hdr->kv_pairs[i].key, key) == 0) {
            return hdr->kv_pairs[i].value;
        }
    }
    return NULL;
}

/*
 * Contract: kira_art_oat_verify_checksum
 *   requires:   buf != NULL, len >= KIRA_ART_OAT_HEADER_SIZE.
 *   ensures:    returns true iff OAT header+KV Adler-32 matches stored oat_checksum.
 *   terminates: bounded by kv_size <= len - KIRA_ART_OAT_HEADER_SIZE.
 *   effects:    none (pure).
 */
bool kira_art_oat_verify_checksum(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < KIRA_ART_OAT_HEADER_SIZE) {
        return false;
    }
    if (buf[0] != 'o' || buf[1] != 'a' || buf[2] != 't' || buf[3] != '\n') {
        return false;
    }
    uint32_t kv_size = kira_art_read_le32(buf + 60U);
    if ((size_t)kv_size > len - KIRA_ART_OAT_HEADER_SIZE) {
        return false;
    }
    uint32_t stored   = kira_art_read_le32(buf + 8U);
    uint32_t computed = kira_art_oat_header_checksum(buf, KIRA_ART_OAT_HEADER_SIZE + (size_t)kv_size);
    return stored == computed;
}

/* --- Safe On-Disk File Inspection --- */

/*
 * Contract: kira_art_parse_file
 *   requires:   non-NULL, non-empty path without control chars; out != NULL.
 *   ensures:    opens regular file (O_NOFOLLOW) up to KIRA_ART_MAX_FILE_INSPECT_BYTES (64 MiB),
 *               uses MADV_HUGEPAGE for >= 2 MiB mappings, and parses VDEX/OAT header.
 *   terminates: bounded by KIRA_ART_MAX_FILE_INSPECT_BYTES.
 *   effects:    reads/maps file and writes *out.
 */
int kira_art_parse_file(const char *path, kira_art_file_info_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    const char *seg = path;
    for (const char *p = path; ; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c == '\0' || c == '/') {
            if ((size_t)(p - seg) == 2U && seg[0] == '.' && seg[1] == '.') {
                return KIRA_ART_ERR_ARGS;
            }
            if (c == '\0') {
                break;
            }
            seg = p + 1;
            continue;
        }
        if (c < 0x20U || c == 0x7FU) {
            return KIRA_ART_ERR_ARGS;
        }
    }
    memset(out, 0, sizeof(*out));

    int fd;
    do {
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return KIRA_ART_ERR_IO;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(fd);
        return KIRA_ART_ERR_IO;
    }

    if ((uint64_t)st.st_size < 4U) {
        (void)close(fd);
        return KIRA_ART_ERR_TRUNCATED;
    }
    if ((uint64_t)st.st_size > KIRA_ART_MAX_FILE_INSPECT_BYTES) {
        (void)close(fd);
        return KIRA_ART_ERR_CAPACITY;
    }

    size_t file_len = (size_t)st.st_size;
    void *mapped = mmap(NULL, file_len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapped != MAP_FAILED) {
        (void)close(fd);
        if (file_len >= KIRA_HUGEPAGE_SIZE) {
            (void)kira_huge_advise_region(mapped, file_len);
        }
        const uint8_t *buf = (const uint8_t *)mapped;
        int rc = KIRA_ART_ERR_BAD_MAGIC;
        if (memcmp(buf, "vdex", 4U) == 0) {
            rc = kira_art_vdex_parse(buf, file_len, &out->vdex);
            if (rc == KIRA_ART_OK) {
                out->format    = KIRA_ART_FORMAT_VDEX;
                out->file_size = file_len;
            }
        } else if (memcmp(buf, "oat\n", 4U) == 0) {
            rc = kira_art_oat_parse(buf, file_len, &out->oat);
            if (rc == KIRA_ART_OK) {
                out->format             = KIRA_ART_FORMAT_OAT;
                out->file_size          = file_len;
                out->oat_checksum_valid = kira_art_oat_verify_checksum(buf, file_len);
            }
        }
        (void)munmap(mapped, file_len);
        return rc;
    }

    size_t read_cap = file_len + 1U;
    kira_huge_buf_t huge_buf;
    memset(&huge_buf, 0, sizeof(huge_buf));
    if (!kira_huge_alloc(read_cap, false, &huge_buf) || huge_buf.ptr == NULL) {
        kira_huge_free(&huge_buf);
        (void)close(fd);
        return KIRA_ART_ERR_IO;
    }
    uint8_t *buf = (uint8_t *)huge_buf.ptr;

    size_t total = 0U;
    while (total < read_cap) {
        ssize_t n = read(fd, buf + total, read_cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            kira_huge_free(&huge_buf);
            (void)close(fd);
            return KIRA_ART_ERR_IO;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    (void)close(fd);

    if (total > KIRA_ART_MAX_FILE_INSPECT_BYTES) {
        kira_huge_free(&huge_buf);
        return KIRA_ART_ERR_CAPACITY;
    }
    if (total < 4U) {
        kira_huge_free(&huge_buf);
        return KIRA_ART_ERR_TRUNCATED;
    }

    int rc = KIRA_ART_ERR_BAD_MAGIC;
    if (memcmp(buf, "vdex", 4U) == 0) {
        rc = kira_art_vdex_parse(buf, total, &out->vdex);
        if (rc == KIRA_ART_OK) {
            out->format    = KIRA_ART_FORMAT_VDEX;
            out->file_size = total;
        }
    } else if (memcmp(buf, "oat\n", 4U) == 0) {
        rc = kira_art_oat_parse(buf, total, &out->oat);
        if (rc == KIRA_ART_OK) {
            out->format             = KIRA_ART_FORMAT_OAT;
            out->file_size          = total;
            out->oat_checksum_valid = kira_art_oat_verify_checksum(buf, total);
        }
    }

    kira_huge_free(&huge_buf);
    return rc;
}

/* --- Verification Metadata & Utility Implementation --- */

/*
 * Contract: kira_art_parse_compiler_filter
 *   requires:   none (returns KIRA_ART_FILTER_UNKNOWN if filter_str == NULL or unrecognized).
 *   ensures:    maps ART compiler-filter string to kira_art_compiler_filter_t enum.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
kira_art_compiler_filter_t kira_art_parse_compiler_filter(const char *filter_str) {
    if (filter_str == NULL) {
        return KIRA_ART_FILTER_UNKNOWN;
    }
    if (strcmp(filter_str, "assume-verified") == 0) {
        return KIRA_ART_FILTER_ASSUME_VERIFIED;
    }
    if (strcmp(filter_str, "extract") == 0) {
        return KIRA_ART_FILTER_EXTRACT;
    }
    if (strcmp(filter_str, "verify") == 0) {
        return KIRA_ART_FILTER_VERIFY;
    }
    if (strcmp(filter_str, "quicken") == 0) {
        return KIRA_ART_FILTER_QUICKEN;
    }
    if (strcmp(filter_str, "space-profile") == 0) {
        return KIRA_ART_FILTER_SPACE_PROFILE;
    }
    if (strcmp(filter_str, "space") == 0) {
        return KIRA_ART_FILTER_SPACE;
    }
    if (strcmp(filter_str, "speed-profile") == 0) {
        return KIRA_ART_FILTER_SPEED_PROFILE;
    }
    if (strcmp(filter_str, "speed") == 0) {
        return KIRA_ART_FILTER_SPEED;
    }
    if (strcmp(filter_str, "everything-profile") == 0) {
        return KIRA_ART_FILTER_EVERYTHING_PROFILE;
    }
    if (strcmp(filter_str, "everything") == 0) {
        return KIRA_ART_FILTER_EVERYTHING;
    }
    return KIRA_ART_FILTER_UNKNOWN;
}

/*
 * Contract: kira_art_filter_has_aot_code
 *   requires:   none.
 *   ensures:    returns true iff filter produces AOT native code.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
bool kira_art_filter_has_aot_code(kira_art_compiler_filter_t filter) {
    switch (filter) {
        case KIRA_ART_FILTER_SPACE_PROFILE:
        case KIRA_ART_FILTER_SPACE:
        case KIRA_ART_FILTER_SPEED_PROFILE:
        case KIRA_ART_FILTER_SPEED:
        case KIRA_ART_FILTER_EVERYTHING_PROFILE:
        case KIRA_ART_FILTER_EVERYTHING:
            return true;
        default:
            return false;
    }
}

/*
 * Contract: kira_art_oat_is_pic
 *   requires:   none (returns false if hdr == NULL).
 *   ensures:    returns true iff OAT KV store contains pic=true.
 *   terminates: bounded by KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    none (pure).
 */
bool kira_art_oat_is_pic(const kira_art_oat_header_t *hdr) {
    const char *v = kira_art_oat_get_kv(hdr, "pic");
    return v != NULL && strcmp(v, "true") == 0;
}

/*
 * Contract: kira_art_oat_is_debuggable
 *   requires:   none (returns false if hdr == NULL).
 *   ensures:    returns true iff OAT KV store contains debuggable=true.
 *   terminates: bounded by KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    none (pure).
 */
bool kira_art_oat_is_debuggable(const kira_art_oat_header_t *hdr) {
    const char *v = kira_art_oat_get_kv(hdr, "debuggable");
    return v != NULL && strcmp(v, "true") == 0;
}

/*
 * Contract: kira_art_isa_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated ISA name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_art_isa_name(kira_art_isa_t isa) {
    switch (isa) {
        case KIRA_ART_ISA_NONE:    return "none";
        case KIRA_ART_ISA_ARM:     return "arm";
        case KIRA_ART_ISA_ARM64:   return "arm64";
        case KIRA_ART_ISA_THUMB2:  return "thumb2";
        case KIRA_ART_ISA_X86:     return "x86";
        case KIRA_ART_ISA_X86_64:  return "x86_64";
        case KIRA_ART_ISA_RISCV64: return "riscv64";
        default:                   return "unknown";
    }
}

/*
 * Contract: kira_art_vdex_section_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated VDEX section name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_art_vdex_section_name(uint32_t section_kind) {
    switch (section_kind) {
        case KIRA_ART_VDEX_SECTION_CHECKSUM:          return "checksum";
        case KIRA_ART_VDEX_SECTION_DEX_FILE:          return "dex_file";
        case KIRA_ART_VDEX_SECTION_VERIFIER_DEPS:     return "verifier_deps";
        case KIRA_ART_VDEX_SECTION_TYPE_LOOKUP_TABLE: return "type_lookup_table";
        default:                                      return "unknown";
    }
}

/*
 * Contract: kira_art_compiler_filter_name
 *   requires:   none.
 *   ensures:    returns static NUL-terminated compiler-filter name string.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_art_compiler_filter_name(kira_art_compiler_filter_t filter) {
    switch (filter) {
        case KIRA_ART_FILTER_ASSUME_VERIFIED:    return "assume-verified";
        case KIRA_ART_FILTER_EXTRACT:            return "extract";
        case KIRA_ART_FILTER_VERIFY:             return "verify";
        case KIRA_ART_FILTER_QUICKEN:            return "quicken";
        case KIRA_ART_FILTER_SPACE_PROFILE:      return "space-profile";
        case KIRA_ART_FILTER_SPACE:              return "space";
        case KIRA_ART_FILTER_SPEED_PROFILE:      return "speed-profile";
        case KIRA_ART_FILTER_SPEED:              return "speed";
        case KIRA_ART_FILTER_EVERYTHING_PROFILE: return "everything-profile";
        case KIRA_ART_FILTER_EVERYTHING:         return "everything";
        default:                                 return "unknown";
    }
}

/*
 * Contract: kira_art_strerror
 *   requires:   none.
 *   ensures:    returns static NUL-terminated diagnostic string for any err code.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
const char *kira_art_strerror(int err) {
    switch (err) {
        case KIRA_ART_OK:                return "ok";
        case KIRA_ART_ERR_ARGS:          return "invalid arguments";
        case KIRA_ART_ERR_TRUNCATED:     return "truncated binary buffer";
        case KIRA_ART_ERR_BAD_MAGIC:     return "invalid magic bytes";
        case KIRA_ART_ERR_BAD_VERSION:   return "invalid version string";
        case KIRA_ART_ERR_BAD_ISA:       return "invalid instruction set";
        case KIRA_ART_ERR_OUT_OF_BOUNDS: return "section or field out of bounds";
        case KIRA_ART_ERR_CAPACITY:      return "capacity limit exceeded";
        case KIRA_ART_ERR_BAD_KV:        return "malformed key-value store";
        case KIRA_ART_ERR_BUF_TOO_SMALL: return "output buffer too small";
        case KIRA_ART_ERR_BAD_CHECKSUM:  return "checksum mismatch";
        case KIRA_ART_ERR_OVERLAP:       return "overlapping or duplicate section";
        case KIRA_ART_ERR_IO:            return "file I/O or unsafe path error";
        case KIRA_ART_ERR_BAD_ALIGN:     return "executable_offset not 16 KiB aligned";
        default:                         return "unknown error";
    }
}

/* --- ART .dm Baseline Profile ZIP-Bomb-Guarded Validator --- */

static uint16_t kira_art_read_le16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0]) | ((uint16_t)p[1] << 8));
}

static void kira_art_write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

/*
 * Contract: kira_art_validate_dm_profile
 *   requires:   zip_buf != NULL, out != NULL, zip_len >= 30.
 *   ensures:    validates ZIP local headers against path traversal and 32x / 16 MiB ZIP-bomb limits.
 *   terminates: bounded by zip_len (strictly advancing pos >= 30 per iteration).
 *   effects:    writes *out.
 */
int kira_art_validate_dm_profile(const uint8_t *zip_buf,
                                 size_t         zip_len,
                                 kira_art_dm_verdict_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (zip_buf == NULL || out == NULL || zip_len < 30U) {
        return -EINVAL;
    }

    size_t pos = 0U;
    while (pos < zip_len) {
        if (zip_len - pos < 4U) {
            return -EINVAL;
        }
        uint32_t sig = kira_art_read_le32(zip_buf + pos);
        if (sig == 0x02014b50U || sig == 0x06054b50U) {
            /* Central Directory or EOCD header: stop cleanly */
            break;
        }
        if (sig != 0x04034b50U) {
            return -EINVAL;
        }
        if (zip_len - pos < 30U) {
            return -EINVAL;
        }

        uint16_t flags      = kira_art_read_le16(zip_buf + pos + 6U);
        uint32_t comp_len   = kira_art_read_le32(zip_buf + pos + 18U);
        uint32_t uncomp_len = kira_art_read_le32(zip_buf + pos + 22U);
        uint16_t name_len   = kira_art_read_le16(zip_buf + pos + 26U);
        uint16_t extra_len  = kira_art_read_le16(zip_buf + pos + 28U);

        if ((flags & 0x0008U) != 0U ||
            comp_len == 0xFFFFFFFFU ||
            uncomp_len == 0xFFFFFFFFU) {
            return -EINVAL;
        }

        size_t rem = zip_len - pos - 30U;
        if ((size_t)name_len > rem) {
            return -EINVAL;
        }

        const uint8_t *name = zip_buf + pos + 30U;

        /* Path traversal check: empty name, leading '/', NUL, '\\', control chars, '//', '.', or '..' */
        if (name_len == 0U) {
            return -EINVAL;
        }
        if (name[0] == '/') {
            out->rejected_path_traversal = true;
            return -EPERM;
        }
        if (name_len >= 2U &&
            (((name[0] >= (uint8_t)'A' && name[0] <= (uint8_t)'Z') ||
              (name[0] >= (uint8_t)'a' && name[0] <= (uint8_t)'z')) &&
             name[1] == (uint8_t)':')) {
            out->rejected_path_traversal = true;
            return -EPERM;
        }
        for (size_t i = 0U; i < (size_t)name_len; ++i) {
            uint8_t c = name[i];
            if (c == 0U || c == (uint8_t)'\\' || c < 0x20U || c == 0x7FU) {
                out->rejected_path_traversal = true;
                return -EPERM;
            }
            if (c == (uint8_t)'/' && i + 1U < (size_t)name_len &&
                name[i + 1U] == (uint8_t)'/') {
                out->rejected_path_traversal = true;
                return -EPERM;
            }
            if (c == (uint8_t)'.') {
                if (i + 1U < (size_t)name_len && name[i + 1U] == (uint8_t)'.') {
                    out->rejected_path_traversal = true;
                    return -EPERM;
                }
                bool seg_start = (i == 0U || name[i - 1U] == (uint8_t)'/');
                bool seg_end = (i + 1U == (size_t)name_len || name[i + 1U] == (uint8_t)'/');
                if (seg_start && seg_end) {
                    out->rejected_path_traversal = true;
                    return -EPERM;
                }
            }
        }

        /* ZIP-bomb check: per-entry size, cumulative size, and compression ratio */
        if (uncomp_len > KIRA_ART_DM_MAX_UNCOMP_BYTES ||
            (uint64_t)uncomp_len > (uint64_t)KIRA_ART_DM_MAX_UNCOMP_BYTES - out->total_uncomp_bytes ||
            (comp_len == 0U && uncomp_len > 0U) ||
            (comp_len > 0U && (uint64_t)uncomp_len > (uint64_t)comp_len * (uint64_t)KIRA_ART_DM_MAX_RATIO)) {
            out->rejected_zip_bomb = true;
            return -EFBIG;
        }

        /* Overflow-checked advance: 30 + name_len + extra_len + comp_len */
        rem -= (size_t)name_len;
        if ((size_t)extra_len > rem) {
            return -EINVAL;
        }
        rem -= (size_t)extra_len;
        if ((size_t)comp_len > rem) {
            return -EINVAL;
        }

        if (name_len == 12U && memcmp(name, "primary.prof", 12U) == 0) {
            out->has_primary_prof = true;
        } else if (name_len == 12U && memcmp(name, "primary.vdex", 12U) == 0) {
            out->has_primary_vdex = true;
        }

        if (out->entry_count == UINT32_MAX) {
            out->rejected_zip_bomb = true;
            return -EFBIG;
        }
        out->entry_count++;
        out->total_uncomp_bytes += (uint64_t)uncomp_len;

        pos += 30U + (size_t)name_len + (size_t)extra_len + (size_t)comp_len;
    }

    out->valid = (out->entry_count > 0U &&
                  (out->has_primary_prof || out->has_primary_vdex));
    return out->valid ? 0 : -ENOENT;
}

static size_t kira_art_dm_build_entry(uint8_t    *dst,
                                      size_t      cap,
                                      const char *name,
                                      uint32_t    comp_len,
                                      uint32_t    uncomp_len,
                                      bool        append_cd_sig) {
    size_t name_len = strlen(name);
    size_t cd_len   = append_cd_sig ? 4U : 0U;
    if (name_len > UINT16_MAX) {
        return 0U;
    }
    size_t fixed_len = 30U + name_len + cd_len;
    if (fixed_len > cap || (size_t)comp_len > cap - fixed_len) {
        return 0U;
    }

    memset(dst, 0, 30U + name_len + (size_t)comp_len + cd_len);
    kira_art_write_le32(dst + 0U,  0x04034b50U);
    kira_art_write_le16(dst + 4U,  20U);
    kira_art_write_le32(dst + 18U, comp_len);
    kira_art_write_le32(dst + 22U, uncomp_len);
    kira_art_write_le16(dst + 26U, (uint16_t)name_len);
    kira_art_write_le16(dst + 28U, 0U);
    memcpy(dst + 30U, name, name_len);

    size_t end = 30U + name_len + (size_t)comp_len;
    if (append_cd_sig) {
        kira_art_write_le32(dst + end, 0x02014b50U);
        end += 4U;
    }
    return end;
}

/*
 * Contract: kira_art_w28_selftest
 *   requires:   none.
 *   ensures:    verifies .dm profile traversal/ZIP-bomb guards and layer3 invariants.
 *   terminates: O(1).
 *   effects:    allocates/frees temporary 2 MiB hugepage test buffer.
 */
int kira_art_w28_selftest(void) {
    uint8_t buf[256];
    kira_art_dm_verdict_t v;

    /* 1. Valid primary.prof */
    size_t n = kira_art_dm_build_entry(buf, sizeof(buf), "primary.prof", 16U, 64U, true);
    if (n == 0U) {
        return -1;
    }
    int rc = kira_art_validate_dm_profile(buf, n, &v);
    if (rc != 0 || !v.valid || !v.has_primary_prof || v.has_primary_vdex ||
        v.rejected_zip_bomb || v.rejected_path_traversal ||
        v.entry_count != 1U || v.total_uncomp_bytes != 64U) {
        return -2;
    }

    /* 2. Path traversal ../evil.prof rejected */
    n = kira_art_dm_build_entry(buf, sizeof(buf), "../evil.prof", 8U, 16U, true);
    if (n == 0U) {
        return -3;
    }
    rc = kira_art_validate_dm_profile(buf, n, &v);
    if (rc != -EPERM || !v.rejected_path_traversal || v.valid) {
        return -4;
    }

    /* 3. 100x ZIP-bomb rejected */
    n = kira_art_dm_build_entry(buf, sizeof(buf), "primary.prof", 16U, 1600U, true);
    if (n == 0U) {
        return -5;
    }
    rc = kira_art_validate_dm_profile(buf, n, &v);
    if (rc != -EFBIG || !v.rejected_zip_bomb || v.valid) {
        return -6;
    }

    if (kira_art_layer3_selftest() != 0) {
        return -7;
    }

    return 0;
}

/*
 * Contract: kira_art_layer3_selftest
 *   requires:   none.
 *   ensures:    verifies >4 MiB inspect cap, 2 MiB hugepage alloc, and 16 KiB OAT exec alignment.
 *   terminates: O(1).
 *   effects:    allocates/frees temporary 2 MiB hugepage test buffer.
 */
int kira_art_layer3_selftest(void) {
    /* 1. Verify lifted file inspect cap (> 1 MiB, > 4 MiB) and 2 MiB HugePage allocation */
    if (KIRA_ART_MAX_FILE_INSPECT_BYTES <= (size_t)4U * 1024U * 1024U) {
        return -1;
    }
    kira_huge_buf_t hbuf;
    if (!kira_huge_alloc(KIRA_HUGEPAGE_SIZE, true, &hbuf) ||
        hbuf.ptr == NULL || hbuf.mapped_len < KIRA_HUGEPAGE_SIZE) {
        kira_huge_free(&hbuf);
        return -2;
    }
    kira_huge_free(&hbuf);

    /* 2. Enforce OAT executable_offset % 16384 == 0 */
    uint8_t oat_buf[256];
    size_t oat_len = 0U;
    const kira_art_oat_kv_input_t kv = {"compiler-filter", "speed"};
    kira_art_oat_build_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.version = "238";
    spec.instruction_set = KIRA_ART_ISA_ARM64;
    spec.dex_file_count = 1U;
    spec.executable_offset = 0x1000U; /* 4 KiB misaligned */
    spec.kv_pairs = &kv;
    spec.kv_count = 1U;
    spec.compute_adler32 = true;
    if (kira_art_oat_build(&spec, oat_buf, sizeof(oat_buf), &oat_len) != KIRA_ART_OK) {
        return -3;
    }

    kira_art_oat_header_t hdr;
    if (kira_art_oat_parse_16k(oat_buf, oat_len, &hdr) != KIRA_ART_ERR_BAD_ALIGN ||
        hdr.executable_offset_16k_aligned) {
        return -4;
    }

    spec.executable_offset = 0x4000U; /* 16 KiB aligned */
    if (kira_art_oat_build(&spec, oat_buf, sizeof(oat_buf), &oat_len) != KIRA_ART_OK) {
        return -5;
    }
    if (kira_art_oat_parse_16k(oat_buf, oat_len, &hdr) != KIRA_ART_OK ||
        !hdr.executable_offset_16k_aligned ||
        kira_art_oat_verify_16k_exec(&hdr) != KIRA_ART_OK) {
        return -6;
    }

    return 0;
}
