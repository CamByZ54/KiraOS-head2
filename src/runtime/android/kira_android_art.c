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

/*
 * Contract: kira_art_read_le32
 *   requires:   p points to >= 4 readable bytes.
 *   ensures:    returns 32-bit little-endian value decoded from p[0..3].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static uint32_t kira_art_read_le32(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: kira_art_write_le32
 *   requires:   p points to >= 4 writable bytes.
 *   ensures:    encodes v as 4 little-endian bytes into p[0..3].
 *   terminates: O(1).
 *   effects:    writes p[0..3].
 */
static void kira_art_write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

/*
 * Contract: kira_art_is_ascii_digit
 *   requires:   none.
 *   ensures:    returns true iff c is in ['0', '9'].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_art_is_ascii_digit(uint8_t c) {
    return c >= '0' && c <= '9';
}

/*
 * Contract: kira_art_parse_version4
 *   requires:   raw != NULL (4 bytes), out_str != NULL (5 bytes), out_num != NULL.
 *   ensures:    validates 3 ASCII digits followed by NUL and outputs string + integer value.
 *   terminates: O(1).
 *   effects:    writes out_str[0..4] and *out_num on success.
 */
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

/*
 * Contract: kira_art_valid_version_input
 *   requires:   out_raw != NULL (4 bytes).
 *   ensures:    returns true and populates out_raw iff ver is a 3-digit NUL-terminated ASCII string.
 *   terminates: O(min(strlen(ver), 4)).
 *   effects:    writes out_raw[0..3] on success.
 */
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

/*
 * Contract: kira_art_is_valid_isa
 *   requires:   none.
 *   ensures:    returns true iff raw is within [0, KIRA_ART_ISA_RISCV64].
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static bool kira_art_is_valid_isa(uint32_t raw) {
    return raw <= (uint32_t)KIRA_ART_ISA_RISCV64;
}

/*
 * Contract: kira_art_align4
 *   requires:   n <= SIZE_MAX - 3.
 *   ensures:    returns n rounded up to the next 4-byte boundary.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static size_t kira_art_align4(size_t n) {
    return (n + 3U) & ~(size_t)3U;
}

/*
 * Contract: kira_art_oat_offset_valid
 *   requires:   none.
 *   ensures:    returns true iff offset is 0 or lies in [max(header_total_size, min_floor), buf_len]
 *               without matching the UINT32_MAX sentinel.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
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
        if (c < 0x20U || c == 0x7FU || c == '\\') {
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

static int kira_art_hex_val(uint8_t c) {
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') return (int)(c - (uint8_t)'0');
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') return (int)(c - (uint8_t)'a' + 10);
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') return (int)(c - (uint8_t)'A' + 10);
    return -1;
}

/* Reject percent-encoded NUL (%00), dot (%2e), slash (%2f), and backslash (%5c). */
static bool kira_art_has_encoded_traversal(const uint8_t *name, size_t len) {
    for (size_t i = 0U; i + 2U < len; ++i) {
        if (name[i] == (uint8_t)'%') {
            int hi = kira_art_hex_val(name[i + 1U]);
            int lo = kira_art_hex_val(name[i + 2U]);
            if (hi >= 0 && lo >= 0) {
                unsigned int byte = (unsigned int)((hi << 4) | lo);
                if (byte == 0x00U || byte == 0x2EU || byte == 0x2FU || byte == 0x5CU) {
                    return true;
                }
            }
        }
    }
    return false;
}

/*
 * Contract: kira_art_validate_dm_profile
 *   requires:   zip_buf != NULL, out != NULL, zip_len >= 30.
 *   ensures:    validates ZIP local headers against path traversal (including encoded
 *               %00/%2e/%2f/%5c) and 32x / 16 MiB ZIP-bomb limits.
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

        /* Path traversal check: empty name, leading '/', drive prefix, encoded traversal, NUL, '\\', control chars, '//', '.', or '..' */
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
        if (kira_art_has_encoded_traversal(name, (size_t)name_len)) {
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

/* --- 2 MiB HugePage 16 KiB-Strided ART Staging Arena, INT8 Guard & Audit Log --- */

#define KIRA_ART_STRIDE_BYTES     ((size_t)KIRA_ART_OAT_EXEC_ALIGN)
#define KIRA_ART_CAP_READ         (1U << 0)
#define KIRA_ART_CAP_STAGE        (1U << 1)
#define KIRA_ART_CAP_EXECUTE      (1U << 2)
#define KIRA_ART_CAP_ALL_MASK     0x07U
#define KIRA_ART_AUDIT_LOG_CAP      32U
#define KIRA_ART_AUDIT_MAGIC        0x4B545252U
#define KIRA_ART_AUDIT_SUBSYS_ID    4U
#define KIRA_ART_AUDIT_GENESIS_DIGEST 0x9E3779B97F4A7C15ULL
#define KIRA_ART_AUDIT_OP_ADMIT     0xA010U
#define KIRA_ART_ADMIT_FAIL_CLOSED  ((int8_t)127)

typedef struct {
    uint64_t rss_used_bytes;
    uint64_t rss_budget_bytes;
    int32_t  thermal_mc;
    int32_t  thermal_cutoff_mc;
    uint32_t flags;
    uint32_t reserved;
} kira_art_alloc_guard_t;

typedef struct {
    uint64_t sid_hash;
    uint64_t gen_epoch;
    uint32_t granted_mask;
    uint32_t reserved;
} kira_art_handle_gate_t;

typedef struct {
    uint64_t sid_hash;
    uint64_t gen_epoch;
    uint32_t granted_mask;
    uint8_t  active;
    uint8_t  sealed;
    uint8_t  pad[2];
} kira_art_stride_slot_t;

typedef struct {
    kira_huge_buf_t         buf;
    kira_art_stride_slot_t *slots;
    size_t                  arena_bytes;
    uint32_t                slot_count;
    uint32_t                active_count;
    uint64_t                next_epoch;
} kira_art_stride_arena_t;

typedef struct {
    uint32_t align_faults;
    uint32_t checksum_faults;
    uint32_t traversal_faults;
    uint32_t zip_bomb_faults;
    uint32_t cap_faults;
} kira_art_guard_telemetry_t;

typedef struct {
    int8_t   features[5];
    int32_t  raw_logit;
    uint8_t  risk_score;
    uint8_t  is_anomalous;
    uint16_t reserved;
    uint32_t threat_flags;
} kira_art_guard_score_t;

typedef struct {
    uint32_t magic;
    uint16_t version;
    uint16_t subsystem_id;
    uint32_t op_code;
    uint32_t status_code;
    uint64_t seq;
    uint64_t subject_hash;
    uint64_t prev_chain;
    uint64_t chain_digest;
    uint32_t crc32c;
    uint32_t flags;
    uint64_t reserved;
} kira_art_audit_record_t;

typedef struct {
    uint32_t                count;
    uint32_t                head;
    uint64_t                next_seq;
    uint64_t                last_digest;
    kira_art_audit_record_t records[KIRA_ART_AUDIT_LOG_CAP];
} kira_art_audit_log_t;

_Static_assert(sizeof(kira_art_stride_slot_t) == 24U,
               "kira_art_stride_slot_t must remain 24 B");
_Static_assert(sizeof(kira_art_stride_arena_t) < 128U,
               "kira_art_stride_arena_t must remain < 128 B on stack");
_Static_assert(sizeof(kira_art_audit_record_t) == 64U,
               "kira_art_audit_record_t must be 64 B");
_Static_assert(sizeof(kira_art_alloc_guard_t) <= 32U,
               "kira_art_alloc_guard_t must remain <= 32 B");
_Static_assert(sizeof(kira_art_audit_log_t) < 4096U,
               "kira_art_audit_log_t must stay < 4 KiB on stack");

/*
 * Contract: kira_art_crc32c
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns standard Castagnoli CRC32C over data[0..len-1], or 0 when data == NULL.
 *   terminates: O(len).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static uint32_t kira_art_crc32c(const void *data, size_t len) {
    if (data == NULL && len > 0U) {
        return 0U;
    }
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint32_t)p[i];
        for (uint32_t b = 0U; b < 8U; ++b) {
            crc = (crc & 1U) ? ((crc >> 1U) ^ 0x82F63B78U) : (crc >> 1U);
        }
    }
    return ~crc;
}

/*
 * Contract: kira_art_sid_hash64
 *   requires:   none (tag may be NULL).
 *   ensures:    returns non-zero deterministic 64-bit FNV-1a hash binding uid, lsm_sid, and tag.
 *   terminates: O(min(strlen(tag), 128)) when tag != NULL, else O(1).
 *   effects:    none (pure, 0 float, 0 B .bss).
 */
static uint64_t kira_art_sid_hash64(uint32_t uid, uint32_t lsm_sid, const char *tag) {
    uint64_t h = 1469598103934665603ULL;
    const uint64_t prime = 1099511628211ULL;
    uint64_t pair = ((uint64_t)uid << 32) | (uint64_t)lsm_sid;
    for (size_t i = 0U; i < sizeof(pair); ++i) {
        h ^= (pair >> (i * 8U)) & 0xFFULL;
        h *= prime;
    }
    if (tag != NULL) {
        for (size_t i = 0U; i < 128U && tag[i] != '\0'; ++i) {
            h ^= (uint64_t)(unsigned char)tag[i];
            h *= prime;
        }
    }
    return (h == 0ULL) ? 1ULL : h;
}

/*
 * Contract: kira_art_stride_arena_free
 *   requires:   arena == NULL or valid/zeroed kira_art_stride_arena_t.
 *   ensures:    releases HugePage buffer and slot metadata array, then zeros *arena.
 *   terminates: O(1).
 *   effects:    frees memory owned by *arena and zeros *arena.
 */
static void kira_art_stride_arena_free(kira_art_stride_arena_t *arena) {
    if (arena == NULL) {
        return;
    }
    kira_huge_free(&arena->buf);
    free(arena->slots);
    memset(arena, 0, sizeof(*arena));
}

/*
 * Contract: kira_art_stride_arena_alloc
 *   requires:   out != NULL, 0 < min_bytes <= KIRA_ART_MAX_FILE_INSPECT_BYTES.
 *   ensures:    rounds arena_bytes up to a multiple of KIRA_HUGEPAGE_SIZE (2 MiB),
 *               allocates a 2 MiB-aligned HugePage backing buffer with MADV_HUGEPAGE
 *               advisory, and allocates 16 KiB-strided slot metadata.
 *   terminates: O(slot_count).
 *   effects:    allocates caller-owned HugePage buffer and slot array into *out.
 */
static int kira_art_stride_arena_alloc(size_t min_bytes, kira_art_stride_arena_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (out == NULL || min_bytes == 0U) {
        return KIRA_ART_ERR_ARGS;
    }
    size_t aligned = kira_huge_align_up(min_bytes, KIRA_HUGEPAGE_SIZE);
    if (aligned == 0U || aligned > KIRA_ART_MAX_FILE_INSPECT_BYTES) {
        return KIRA_ART_ERR_CAPACITY;
    }
    size_t slots_sz = aligned / KIRA_ART_STRIDE_BYTES;
    if (slots_sz == 0U || slots_sz > (size_t)UINT32_MAX) {
        return KIRA_ART_ERR_CAPACITY;
    }
    if (!kira_huge_alloc_tier(aligned, KIRA_HUGE_TIER_2M, true, &out->buf) ||
        !kira_huge_truss_buf_valid(&out->buf, aligned) ||
        !kira_huge_truss_is_aligned(out->buf.ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_art_stride_arena_free(out);
        return KIRA_ART_ERR_IO;
    }
    /* kira_huge_alloc_tier already applies MADV_HUGEPAGE for >= 2 MiB mappings;
     * avoid duplicate madvise and synchronous MADV_COLLAPSE latency spikes. */
    kira_art_stride_slot_t *slots =
        (kira_art_stride_slot_t *)calloc(slots_sz, sizeof(*slots));
    if (slots == NULL) {
        kira_art_stride_arena_free(out);
        return KIRA_ART_ERR_IO;
    }
    out->slots = slots;
    out->arena_bytes = aligned;
    out->slot_count = (uint32_t)slots_sz;
    out->active_count = 0U;
    out->next_epoch = 1ULL;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_stride_slot_grant
 *   requires:   arena != NULL, sid_hash != 0, valid granted_mask, out_slot != NULL, out_gate != NULL.
 *   ensures:    allocates an inactive 16 KiB-strided slot bound to (sid_hash, granted_mask,
 *               gen_epoch) with strictly monotonic non-wrapping 64-bit gen_epoch.
 *   terminates: O(arena->slot_count).
 *   effects:    mutates slot metadata in *arena and writes *out_slot and *out_gate.
 */
static int kira_art_stride_slot_grant(kira_art_stride_arena_t *arena,
                                      uint64_t sid_hash,
                                      uint32_t granted_mask,
                                      uint32_t *out_slot,
                                      kira_art_handle_gate_t *out_gate) {
    if (out_slot != NULL) {
        *out_slot = 0U;
    }
    if (out_gate != NULL) {
        memset(out_gate, 0, sizeof(*out_gate));
    }
    if (arena == NULL || arena->slots == NULL || arena->buf.ptr == NULL ||
        out_slot == NULL || out_gate == NULL || sid_hash == 0ULL ||
        granted_mask == 0U || (granted_mask & ~KIRA_ART_CAP_ALL_MASK) != 0U) {
        return KIRA_ART_ERR_ARGS;
    }
    if (arena->active_count >= arena->slot_count) {
        return KIRA_ART_ERR_CAPACITY;
    }
    for (uint32_t i = 0U; i < arena->slot_count; ++i) {
        kira_art_stride_slot_t *s = &arena->slots[i];
        if (s->active == 0U) {
            uint64_t epoch = (arena->next_epoch == 0ULL) ? 1ULL : arena->next_epoch;
            if (s->gen_epoch >= epoch) {
                if (s->gen_epoch == UINT64_MAX) {
                    return KIRA_ART_ERR_CAPACITY;
                }
                epoch = s->gen_epoch + 1ULL;
            }
            if (epoch == UINT64_MAX) {
                return KIRA_ART_ERR_CAPACITY;
            }
            arena->next_epoch = epoch + 1ULL;
            s->sid_hash = sid_hash;
            s->gen_epoch = epoch;
            s->granted_mask = granted_mask;
            s->active = 1U;
            s->sealed = 0U;
            arena->active_count++;

            *out_slot = i;
            out_gate->sid_hash = sid_hash;
            out_gate->gen_epoch = epoch;
            out_gate->granted_mask = granted_mask;
            out_gate->reserved = 0U;
            return KIRA_ART_OK;
        }
    }
    return KIRA_ART_ERR_CAPACITY;
}

/*
 * Contract: kira_art_stride_slot_verify
 *   requires:   arena != NULL, gate != NULL, valid required_mask.
 *   ensures:    returns KIRA_ART_OK iff slot_idx is active and matches (sid_hash, gen_epoch)
 *               with all required_mask bits present in granted_mask.
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int kira_art_stride_slot_verify(const kira_art_stride_arena_t *arena,
                                       uint32_t slot_idx,
                                       const kira_art_handle_gate_t *gate,
                                       uint32_t required_mask) {
    if (arena == NULL || arena->slots == NULL || arena->buf.ptr == NULL ||
        gate == NULL || slot_idx >= arena->slot_count ||
        required_mask == 0U || (required_mask & ~KIRA_ART_CAP_ALL_MASK) != 0U) {
        return KIRA_ART_ERR_ARGS;
    }
    const kira_art_stride_slot_t *s = &arena->slots[slot_idx];
    if (s->active == 0U || gate->gen_epoch == 0ULL || s->gen_epoch != gate->gen_epoch) {
        return KIRA_ART_ERR_IO;
    }
    if (s->sid_hash != gate->sid_hash) {
        return KIRA_ART_ERR_IO;
    }
    if ((s->granted_mask & required_mask) != required_mask ||
        (gate->granted_mask & required_mask) != required_mask) {
        return KIRA_ART_ERR_IO;
    }
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_stride_slot_stage_oat
 *   requires:   arena != NULL, gate != NULL, oat_buf != NULL, out_hdr != NULL.
 *   ensures:    verifies (sid_hash, KIRA_ART_CAP_STAGE, gen_epoch), checks oat_len <= 16 KiB,
 *               parses and enforces 16 KiB OAT exec alignment via kira_art_oat_parse_16k,
 *               copies payload into the 16 KiB-strided slot, and marks slot sealed.
 *   terminates: bounded by oat_len and KIRA_ART_OAT_MAX_KV_PAIRS.
 *   effects:    writes slot payload, sets sealed = 1, and writes *out_hdr.
 */
static int kira_art_stride_slot_stage_oat(kira_art_stride_arena_t *arena,
                                          uint32_t slot_idx,
                                          const kira_art_handle_gate_t *gate,
                                          const uint8_t *oat_buf,
                                          size_t oat_len,
                                          kira_art_oat_header_t *out_hdr) {
    if (out_hdr != NULL) {
        memset(out_hdr, 0, sizeof(*out_hdr));
    }
    int rc = kira_art_stride_slot_verify(arena, slot_idx, gate, KIRA_ART_CAP_STAGE);
    if (rc != KIRA_ART_OK) {
        return rc;
    }
    if (oat_buf == NULL || out_hdr == NULL || oat_len == 0U) {
        return KIRA_ART_ERR_ARGS;
    }
    if (arena->slots[slot_idx].sealed != 0U) {
        return KIRA_ART_ERR_IO;
    }
    if (oat_len > KIRA_ART_STRIDE_BYTES) {
        return KIRA_ART_ERR_CAPACITY;
    }
    rc = kira_art_oat_parse_16k(oat_buf, oat_len, out_hdr);
    if (rc != KIRA_ART_OK) {
        return rc;
    }
    size_t base_off = (size_t)slot_idx * KIRA_ART_STRIDE_BYTES;
    memcpy((uint8_t *)arena->buf.ptr + base_off, oat_buf, oat_len);
    arena->slots[slot_idx].sealed = 1U;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_stride_slot_revoke
 *   requires:   arena != NULL, gate != NULL.
 *   ensures:    verifies (sid_hash, KIRA_ART_CAP_STAGE, gen_epoch), zeroes the 16 KiB
 *               backing stride, clears metadata, and monotonically increments gen_epoch.
 *   terminates: O(KIRA_ART_STRIDE_BYTES).
 *   effects:    zeroes 16 KiB slot payload and mutates slot metadata.
 */
static int kira_art_stride_slot_revoke(kira_art_stride_arena_t *arena,
                                       uint32_t slot_idx,
                                       const kira_art_handle_gate_t *gate) {
    int rc = kira_art_stride_slot_verify(arena, slot_idx, gate, KIRA_ART_CAP_STAGE);
    if (rc != KIRA_ART_OK) {
        return rc;
    }
    size_t base_off = (size_t)slot_idx * KIRA_ART_STRIDE_BYTES;
    memset((uint8_t *)arena->buf.ptr + base_off, 0, KIRA_ART_STRIDE_BYTES);
    kira_art_stride_slot_t *s = &arena->slots[slot_idx];
    s->sid_hash = 0ULL;
    s->granted_mask = 0U;
    s->active = 0U;
    s->sealed = 0U;
    if (s->gen_epoch < UINT64_MAX) {
        s->gen_epoch++;
    }
    if (arena->active_count > 0U) {
        arena->active_count--;
    }
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_clamp_i8
 *   requires:   none.
 *   ensures:    returns value clamped to [0, 127] as int8_t (0-float).
 *   terminates: O(1).
 *   effects:    none (pure).
 */
static int8_t kira_art_clamp_i8(uint32_t value) {
    return (value > 127U) ? (int8_t)127 : (int8_t)value;
}

/*
 * Contract: kira_art_lsm_guard_score_i8
 *   requires:   tel != NULL, out != NULL.
 *   ensures:    evaluates ART alignment, checksum, traversal, zip-bomb, and capability
 *               faults via pure integer INT8 linear model; sets is_anomalous on any fault.
 *   terminates: O(1).
 *   effects:    writes *out only (0 float, 0 B .bss).
 */
static int kira_art_lsm_guard_score_i8(const kira_art_guard_telemetry_t *tel,
                                       kira_art_guard_score_t *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (tel == NULL || out == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    static const int8_t k_w[5] = { 3, 2, 5, 4, 4 };
    static const int32_t k_bias = -32;

    out->features[0] = kira_art_clamp_i8((tel->align_faults > 2U) ? 127U : tel->align_faults * 48U);
    out->features[1] = kira_art_clamp_i8((tel->checksum_faults > 3U) ? 127U : tel->checksum_faults * 32U);
    out->features[2] = kira_art_clamp_i8((tel->traversal_faults > 1U) ? 127U : tel->traversal_faults * 80U);
    out->features[3] = kira_art_clamp_i8((tel->zip_bomb_faults > 1U) ? 127U : tel->zip_bomb_faults * 80U);
    out->features[4] = kira_art_clamp_i8((tel->cap_faults > 2U) ? 127U : tel->cap_faults * 64U);

    int32_t dot = 0;
    for (size_t i = 0U; i < 5U; ++i) {
        dot += (int32_t)out->features[i] * (int32_t)k_w[i];
    }
    out->raw_logit = dot + k_bias;
    int32_t scaled = (dot * 100) / 320;
    if (scaled < 0) {
        scaled = 0;
    } else if (scaled > 100) {
        scaled = 100;
    }
    out->risk_score = (uint8_t)scaled;

    uint32_t flags = 0U;
    if (tel->align_faults > 0U) { flags |= (1U << 0); }
    if (tel->checksum_faults > 0U) { flags |= (1U << 1); }
    if (tel->traversal_faults > 0U) { flags |= (1U << 2); }
    if (tel->zip_bomb_faults > 0U) { flags |= (1U << 3); }
    if (tel->cap_faults > 0U) { flags |= (1U << 4); }
    out->threat_flags = flags;
    out->is_anomalous = (flags != 0U || out->risk_score >= 50U) ? 1U : 0U;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_audit_log_init
 *   requires:   log == NULL or valid writable pointer.
 *   ensures:    zeros *log and seeds initial chain digest.
 *   terminates: O(1).
 *   effects:    zeros *log.
 */
static void kira_art_audit_log_init(kira_art_audit_log_t *log) {
    if (log == NULL) {
        return;
    }
    memset(log, 0, sizeof(*log));
    log->last_digest = KIRA_ART_AUDIT_GENESIS_DIGEST;
}

/*
 * Contract: kira_art_audit_log_append
 *   requires:   log != NULL.
 *   ensures:    appends a 64-byte CRC32C/FNV-1a hash-chained ART audit record.
 *   terminates: O(1).
 *   effects:    mutates *log only.
 */
static int kira_art_audit_log_append(kira_art_audit_log_t *log,
                                     uint32_t op_code,
                                     uint32_t status_code,
                                     uint64_t subject_hash,
                                     uint32_t flags) {
    if (log == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (log->head >= KIRA_ART_AUDIT_LOG_CAP || log->count > KIRA_ART_AUDIT_LOG_CAP) {
        return KIRA_ART_ERR_CAPACITY;
    }
    kira_art_audit_record_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.magic = KIRA_ART_AUDIT_MAGIC;
    rec.version = 1U;
    rec.subsystem_id = KIRA_ART_AUDIT_SUBSYS_ID;
    rec.op_code = op_code;
    rec.status_code = status_code;
    rec.seq = log->next_seq;
    rec.subject_hash = subject_hash;
    rec.prev_chain = log->last_digest;
    rec.chain_digest = (rec.prev_chain * 1099511628211ULL) ^
                       rec.subject_hash ^
                       ((uint64_t)rec.op_code << 16U) ^
                       (uint64_t)rec.status_code ^
                       rec.seq;
    rec.flags = flags;
    rec.crc32c = kira_art_crc32c(&rec, 48U);

    log->records[log->head] = rec;
    log->head = (log->head + 1U) % KIRA_ART_AUDIT_LOG_CAP;
    if (log->count < KIRA_ART_AUDIT_LOG_CAP) {
        log->count++;
    }
    log->next_seq++;
    log->last_digest = rec.chain_digest;
    return KIRA_ART_OK;
}

/*
 * Contract: kira_art_audit_log_replay_verify
 *   requires:   log != NULL.
 *   ensures:    validates empty-log invariants (head == 0, next_seq == 0, last_digest == genesis),
 *               ring consistency (count <= next_seq, head == next_seq % CAP), and replays all
 *               retained ART audit records verifying magic, version, subsystem_id, CRC32C,
 *               genesis prev_chain linkage at seq 0, strict monotonic seq continuity,
 *               prev_chain linkage, FNV-1a chain_digest, and trailing last_digest equality.
 *   terminates: O(min(log->count, KIRA_ART_AUDIT_LOG_CAP)).
 *   effects:    none (pure).
 */
static int kira_art_audit_log_replay_verify(const kira_art_audit_log_t *log) {
    if (log == NULL) {
        return KIRA_ART_ERR_ARGS;
    }
    if (log->head >= KIRA_ART_AUDIT_LOG_CAP || log->count > KIRA_ART_AUDIT_LOG_CAP) {
        return KIRA_ART_ERR_CAPACITY;
    }
    if (log->count == 0U) {
        if (log->head != 0U || log->next_seq != 0ULL ||
            log->last_digest != KIRA_ART_AUDIT_GENESIS_DIGEST) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        return KIRA_ART_OK;
    }
    if ((uint64_t)log->count > log->next_seq) {
        return KIRA_ART_ERR_BAD_CHECKSUM;
    }
    if (log->head != (uint32_t)(log->next_seq % (uint64_t)KIRA_ART_AUDIT_LOG_CAP)) {
        return KIRA_ART_ERR_BAD_CHECKSUM;
    }
    uint32_t start = (log->head + KIRA_ART_AUDIT_LOG_CAP - log->count) % KIRA_ART_AUDIT_LOG_CAP;
    uint64_t expected_prev = KIRA_ART_AUDIT_GENESIS_DIGEST;
    uint64_t expected_seq = log->next_seq - (uint64_t)log->count;
    for (uint32_t i = 0U; i < log->count; ++i) {
        uint32_t idx = (start + i) % KIRA_ART_AUDIT_LOG_CAP;
        const kira_art_audit_record_t *rec = &log->records[idx];
        if (rec->magic != KIRA_ART_AUDIT_MAGIC ||
            rec->version != 1U ||
            rec->subsystem_id != KIRA_ART_AUDIT_SUBSYS_ID) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        if (kira_art_crc32c(rec, 48U) != rec->crc32c) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        if (rec->seq != expected_seq) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        if ((i > 0U || expected_seq == 0ULL) && rec->prev_chain != expected_prev) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        uint64_t recomputed = (rec->prev_chain * 1099511628211ULL) ^
                              rec->subject_hash ^
                              ((uint64_t)rec->op_code << 16U) ^
                              (uint64_t)rec->status_code ^
                              rec->seq;
        if (recomputed != rec->chain_digest) {
            return KIRA_ART_ERR_BAD_CHECKSUM;
        }
        expected_prev = rec->chain_digest;
        expected_seq++;
    }
    return (expected_prev == log->last_digest && expected_seq == log->next_seq)
               ? KIRA_ART_OK
               : KIRA_ART_ERR_BAD_CHECKSUM;
}

/*
 * Contract: kira_art_huge_admit_i8
 *   requires:   guard != NULL (NULL fails closed); audit == NULL or valid writable pointer.
 *   ensures:    gates HugePage staging against RSS budget (no 4 MiB cap) and thermal cutoff
 *               using pure integer math (0 float); returns admission pressure score in [0..126]
 *               on allow or 127 (KIRA_ART_ADMIT_FAIL_CLOSED) on deny/invalid args/audit error.
 *               When audit != NULL, appends a KIRA_ART_AUDIT_OP_ADMIT record for both allow and deny.
 *   terminates: O(1).
 *   effects:    may append one record to *audit when audit != NULL (0 float, 0 B .bss).
 */
static int8_t kira_art_huge_admit_i8(const kira_art_alloc_guard_t *guard,
                                     size_t req_bytes,
                                     kira_art_audit_log_t *audit,
                                     uint64_t subject_hash) {
    if (guard == NULL || req_bytes == 0U || guard->rss_budget_bytes == 0ULL) {
        if (audit != NULL) {
            (void)kira_art_audit_log_append(audit, KIRA_ART_AUDIT_OP_ADMIT,
                                            (uint32_t)KIRA_ART_ERR_ARGS,
                                            subject_hash,
                                            (uint32_t)KIRA_ART_ADMIT_FAIL_CLOSED);
        }
        return KIRA_ART_ADMIT_FAIL_CLOSED;
    }
    if (guard->thermal_cutoff_mc > 0 && guard->thermal_mc >= guard->thermal_cutoff_mc) {
        if (audit != NULL) {
            (void)kira_art_audit_log_append(audit, KIRA_ART_AUDIT_OP_ADMIT,
                                            (uint32_t)KIRA_ART_ERR_CAPACITY,
                                            subject_hash,
                                            (uint32_t)KIRA_ART_ADMIT_FAIL_CLOSED);
        }
        return KIRA_ART_ADMIT_FAIL_CLOSED;
    }
    if ((uint64_t)req_bytes > guard->rss_budget_bytes ||
        guard->rss_used_bytes > guard->rss_budget_bytes - (uint64_t)req_bytes) {
        if (audit != NULL) {
            (void)kira_art_audit_log_append(audit, KIRA_ART_AUDIT_OP_ADMIT,
                                            (uint32_t)KIRA_ART_ERR_CAPACITY,
                                            subject_hash,
                                            (uint32_t)KIRA_ART_ADMIT_FAIL_CLOSED);
        }
        return KIRA_ART_ADMIT_FAIL_CLOSED;
    }

    uint64_t projected = guard->rss_used_bytes + (uint64_t)req_bytes;
    uint64_t div = guard->rss_budget_bytes / 100ULL;
    uint64_t util = (div > 0ULL) ? (projected / div) : 100ULL;
    if (util > 100ULL) {
        util = 100ULL;
    }
    uint32_t therm_pen = 0U;
    if (guard->thermal_cutoff_mc > 0 && guard->thermal_mc > 0) {
        uint64_t t_num = (uint64_t)(uint32_t)guard->thermal_mc * 26ULL;
        therm_pen = (uint32_t)(t_num / (uint64_t)(uint32_t)guard->thermal_cutoff_mc);
        if (therm_pen > 26U) {
            therm_pen = 26U;
        }
    }
    uint32_t score = (uint32_t)util + therm_pen;
    if (score > 126U) {
        score = 126U;
    }
    if (audit != NULL) {
        if (kira_art_audit_log_append(audit, KIRA_ART_AUDIT_OP_ADMIT,
                                      (uint32_t)KIRA_ART_OK,
                                      subject_hash, score) != KIRA_ART_OK) {
            return KIRA_ART_ADMIT_FAIL_CLOSED;
        }
    }
    return (int8_t)score;
}

/*
 * Contract: kira_art_layer3_selftest
 *   requires:   none.
 *   ensures:    verifies >4 MiB inspect cap, 2 MiB & 6 MiB 16 KiB-strided gated arenas,
 *               16 KiB OAT exec alignment, 0-float INT8 guard, genesis/wraparound replayable
 *               audit log, and 0-float INT8 HugePage admission guard.
 *   terminates: O(1).
 *   effects:    allocates/frees temporary HugePage test buffers.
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

    /* 3. 6 MiB HugePage 16 KiB-strided staging arena gated by (sid_hash, granted_mask, gen_epoch) */
    kira_art_stride_arena_t sarena;
    size_t arena_6m = (size_t)6U * 1024U * 1024U;
    if (kira_art_stride_arena_alloc(arena_6m, &sarena) != KIRA_ART_OK ||
        sarena.arena_bytes != arena_6m ||
        sarena.slot_count != (uint32_t)(arena_6m / KIRA_ART_STRIDE_BYTES) ||
        !kira_huge_truss_is_aligned(sarena.buf.ptr, KIRA_HUGEPAGE_SIZE)) {
        kira_art_stride_arena_free(&sarena);
        return -7;
    }

    uint64_t sid_a = kira_art_sid_hash64(10042U, 7U, "art.oat.stage");
    uint64_t sid_b = kira_art_sid_hash64(10099U, 9U, "art.oat.stage");
    uint32_t slot = 0U;
    kira_art_handle_gate_t gate;
    if (kira_art_stride_slot_grant(&sarena, sid_a,
                                   KIRA_ART_CAP_READ | KIRA_ART_CAP_STAGE,
                                   &slot, &gate) != KIRA_ART_OK) {
        kira_art_stride_arena_free(&sarena);
        return -8;
    }

    kira_art_handle_gate_t bad_gate = gate;
    bad_gate.sid_hash = sid_b;
    if (kira_art_stride_slot_verify(&sarena, slot, &bad_gate, KIRA_ART_CAP_STAGE) == KIRA_ART_OK ||
        kira_art_stride_slot_verify(&sarena, slot, &gate, KIRA_ART_CAP_EXECUTE) == KIRA_ART_OK) {
        kira_art_stride_arena_free(&sarena);
        return -9;
    }

    if (kira_art_stride_slot_stage_oat(&sarena, slot, &gate, oat_buf, oat_len, &hdr) != KIRA_ART_OK ||
        !hdr.executable_offset_16k_aligned ||
        kira_art_stride_slot_stage_oat(&sarena, slot, &gate, oat_buf, oat_len, &hdr) == KIRA_ART_OK) {
        kira_art_stride_arena_free(&sarena);
        return -10;
    }

    uint64_t old_epoch = gate.gen_epoch;
    if (kira_art_stride_slot_revoke(&sarena, slot, &gate) != KIRA_ART_OK ||
        kira_art_stride_slot_verify(&sarena, slot, &gate, KIRA_ART_CAP_STAGE) == KIRA_ART_OK) {
        kira_art_stride_arena_free(&sarena);
        return -11;
    }

    uint32_t slot2 = 0U;
    kira_art_handle_gate_t gate2;
    if (kira_art_stride_slot_grant(&sarena, sid_a, KIRA_ART_CAP_STAGE, &slot2, &gate2) != KIRA_ART_OK ||
        gate2.gen_epoch <= old_epoch) {
        kira_art_stride_arena_free(&sarena);
        return -12;
    }
    kira_art_stride_arena_free(&sarena);

    /* 4. 0-float INT8 ART LSM guard */
    kira_art_guard_telemetry_t gtel;
    kira_art_guard_score_t gscore;
    memset(&gtel, 0, sizeof(gtel));
    if (kira_art_lsm_guard_score_i8(&gtel, &gscore) != KIRA_ART_OK || gscore.is_anomalous != 0U) {
        return -13;
    }
    gtel.align_faults = 1U;
    gtel.cap_faults = 1U;
    if (kira_art_lsm_guard_score_i8(&gtel, &gscore) != KIRA_ART_OK ||
        gscore.is_anomalous == 0U || gscore.risk_score == 0U) {
        return -14;
    }

    /* 5. Replayable CRC32C/FNV-1a audit log, empty-log invariants & genesis/seq tamper checks */
    kira_art_audit_log_t audit;
    kira_art_audit_log_init(&audit);
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_OK) {
        return -15;
    }
    audit.last_digest ^= 0x1ULL;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -16;
    }
    kira_art_audit_log_init(&audit);
    audit.head = 1U;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -17;
    }
    kira_art_audit_log_init(&audit);
    audit.next_seq = 1ULL;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -18;
    }

    kira_art_audit_log_init(&audit);
    if (kira_art_audit_log_append(&audit, 0xA001U, KIRA_ART_OK, sid_a, 0x1U) != KIRA_ART_OK ||
        kira_art_audit_log_append(&audit, 0xA002U, gscore.threat_flags, sid_b, 0x2U) != KIRA_ART_OK ||
        kira_art_audit_log_replay_verify(&audit) != KIRA_ART_OK) {
        return -19;
    }
    audit.records[0].subject_hash ^= 0x1ULL;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -20;
    }
    /* Restore and forge genesis prev_chain with valid CRC32C + chain_digest */
    kira_art_audit_log_init(&audit);
    (void)kira_art_audit_log_append(&audit, 0xA001U, KIRA_ART_OK, sid_a, 0x1U);
    audit.records[0].prev_chain = 0ULL;
    audit.records[0].chain_digest = (audit.records[0].prev_chain * 1099511628211ULL) ^
                                    audit.records[0].subject_hash ^
                                    ((uint64_t)audit.records[0].op_code << 16U) ^
                                    (uint64_t)audit.records[0].status_code ^
                                    audit.records[0].seq;
    audit.records[0].crc32c = kira_art_crc32c(&audit.records[0], 48U);
    audit.last_digest = audit.records[0].chain_digest;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -21;
    }
    /* Trailing last_digest mismatch and seq continuity tamper */
    kira_art_audit_log_init(&audit);
    (void)kira_art_audit_log_append(&audit, 0xA001U, KIRA_ART_OK, sid_a, 0x1U);
    audit.last_digest ^= 0xFFULL;
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_ERR_BAD_CHECKSUM) {
        return -22;
    }
    /* Ring-buffer wraparound replay verification */
    kira_art_audit_log_init(&audit);
    for (uint32_t i = 0U; i < KIRA_ART_AUDIT_LOG_CAP + 4U; ++i) {
        if (kira_art_audit_log_append(&audit, 0xA003U, i, sid_a ^ (uint64_t)i, i) != KIRA_ART_OK) {
            return -23;
        }
    }
    if (kira_art_audit_log_replay_verify(&audit) != KIRA_ART_OK) {
        return -24;
    }

    /* 6. 0-float INT8 HugePage admission guard (allow [0..126], fail-closed 127) */
    kira_art_audit_log_init(&audit);
    kira_art_alloc_guard_t agu;
    memset(&agu, 0, sizeof(agu));
    agu.rss_used_bytes = (uint64_t)2U * 1024U * 1024U;
    agu.rss_budget_bytes = (uint64_t)16U * 1024U * 1024U;
    agu.thermal_mc = 42000;
    agu.thermal_cutoff_mc = 85000;
    int8_t s_ok = kira_art_huge_admit_i8(&agu, (size_t)6U * 1024U * 1024U, &audit, sid_a);
    if (s_ok < 0 || s_ok >= KIRA_ART_ADMIT_FAIL_CLOSED) {
        return -25;
    }
    if (kira_art_huge_admit_i8(&agu, (size_t)20U * 1024U * 1024U, &audit, sid_a) != KIRA_ART_ADMIT_FAIL_CLOSED) {
        return -26;
    }
    agu.thermal_mc = 90000;
    if (kira_art_huge_admit_i8(&agu, (size_t)2U * 1024U * 1024U, &audit, sid_b) != KIRA_ART_ADMIT_FAIL_CLOSED) {
        return -27;
    }
    if (kira_art_huge_admit_i8(NULL, (size_t)2U * 1024U * 1024U, &audit, sid_b) != KIRA_ART_ADMIT_FAIL_CLOSED ||
        kira_art_huge_admit_i8(&agu, 0U, &audit, sid_b) != KIRA_ART_ADMIT_FAIL_CLOSED) {
        return -28;
    }
    if (audit.count != 5U || kira_art_audit_log_replay_verify(&audit) != KIRA_ART_OK) {
        return -29;
    }

    return 0;
}
