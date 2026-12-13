#include "kira_squash.h"

#include <stdio.h>
#include <string.h>

/* Little-endian serialization/deserialization helpers */
static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)p[0]
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static void write_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_le64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
    p[4] = (uint8_t)((v >> 32) & 0xFFU);
    p[5] = (uint8_t)((v >> 40) & 0xFFU);
    p[6] = (uint8_t)((v >> 48) & 0xFFU);
    p[7] = (uint8_t)((v >> 56) & 0xFFU);
}

static bool is_power_of_two_u32(uint32_t v) {
    return (v != 0U) && ((v & (v - 1U)) == 0U);
}

static bool is_valid_required_table(uint64_t offset, uint64_t bytes_used) {
    return (offset >= (uint64_t)KIRA_SQUASH_SUPERBLOCK_SIZE) && (offset < bytes_used);
}

static bool is_valid_optional_table(uint64_t offset, uint64_t bytes_used) {
    if (offset == KIRA_SQUASH_TABLE_NONE) {
        return true;
    }
    return is_valid_required_table(offset, bytes_used);
}

bool kira_squash_is_valid_comp(uint16_t comp_id) {
    return (comp_id >= (uint16_t)KIRA_SQUASH_COMP_GZIP) &&
           (comp_id <= (uint16_t)KIRA_SQUASH_COMP_ZSTD);
}

const char *kira_squash_comp_name(uint16_t comp_id) {
    switch (comp_id) {
        case KIRA_SQUASH_COMP_GZIP: return "gzip";
        case KIRA_SQUASH_COMP_LZMA: return "lzma";
        case KIRA_SQUASH_COMP_LZO:  return "lzo";
        case KIRA_SQUASH_COMP_XZ:   return "xz";
        case KIRA_SQUASH_COMP_LZ4:  return "lz4";
        case KIRA_SQUASH_COMP_ZSTD: return "zstd";
        default:                    return "unknown";
    }
}

const char *kira_squash_strerror(int err) {
    switch (err) {
        case KIRA_SQUASH_OK:               return "ok";
        case KIRA_SQUASH_ERR_ARGS:         return "invalid arguments";
        case KIRA_SQUASH_ERR_TRUNCATED:    return "truncated superblock or image";
        case KIRA_SQUASH_ERR_MAGIC:        return "invalid SquashFS magic";
        case KIRA_SQUASH_ERR_VERSION:      return "unsupported SquashFS version (expected 4.0)";
        case KIRA_SQUASH_ERR_COMPRESSION:  return "unsupported compression algorithm";
        case KIRA_SQUASH_ERR_BLOCK_SIZE:   return "invalid block_size or block_log mismatch";
        case KIRA_SQUASH_ERR_INODES:       return "invalid inode count";
        case KIRA_SQUASH_ERR_BYTES_USED:   return "invalid bytes_used size";
        case KIRA_SQUASH_ERR_TABLE_OFFSET: return "invalid metadata table offset";
        case KIRA_SQUASH_ERR_FLAGS:        return "invalid or inconsistent superblock flags";
        case KIRA_SQUASH_ERR_IO:           return "file I/O error";
        case KIRA_SQUASH_ERR_BUF_SMALL:    return "output buffer too small";
        default:                           return "unknown error";
    }
}

int kira_squash_parse(const uint8_t *buf, size_t len, kira_squash_sb_t *out) {
    if (buf == NULL || out == NULL) {
        return KIRA_SQUASH_ERR_ARGS;
    }
    if (len < KIRA_SQUASH_SUPERBLOCK_SIZE) {
        return KIRA_SQUASH_ERR_TRUNCATED;
    }

    out->s_magic               = read_le32(buf + 0);
    out->inodes                = read_le32(buf + 4);
    out->mkfs_time             = read_le32(buf + 8);
    out->block_size            = read_le32(buf + 12);
    out->fragments             = read_le32(buf + 16);
    out->compression           = read_le16(buf + 20);
    out->block_log             = read_le16(buf + 22);
    out->flags                 = read_le16(buf + 24);
    out->no_ids                = read_le16(buf + 26);
    out->s_major               = read_le16(buf + 28);
    out->s_minor               = read_le16(buf + 30);
    out->root_inode            = read_le64(buf + 32);
    out->bytes_used            = read_le64(buf + 40);
    out->id_table_start        = read_le64(buf + 48);
    out->xattr_id_table_start  = read_le64(buf + 56);
    out->inode_table_start     = read_le64(buf + 64);
    out->directory_table_start = read_le64(buf + 72);
    out->fragment_table_start  = read_le64(buf + 80);
    out->lookup_table_start    = read_le64(buf + 88);

    return KIRA_SQUASH_OK;
}

int kira_squash_validate(const kira_squash_sb_t *sb) {
    if (sb == NULL) {
        return KIRA_SQUASH_ERR_ARGS;
    }

    /* 1. Magic must be 0x73717368 ("hsqs") */
    if (sb->s_magic != KIRA_SQUASH_MAGIC) {
        return KIRA_SQUASH_ERR_MAGIC;
    }

    /* 2. Version must be 4.0 */
    if (sb->s_major != KIRA_SQUASH_MAJOR || sb->s_minor != KIRA_SQUASH_MINOR) {
        return KIRA_SQUASH_ERR_VERSION;
    }

    /* 3. Compression ID must be GZIP..ZSTD */
    if (!kira_squash_is_valid_comp(sb->compression)) {
        return KIRA_SQUASH_ERR_COMPRESSION;
    }

    /* 4. Block size must be power of two in [4 KiB, 1 MiB] matching 1 << block_log */
    if (sb->block_log < KIRA_SQUASH_BLOCK_LOG_MIN ||
        sb->block_log > KIRA_SQUASH_BLOCK_LOG_MAX) {
        return KIRA_SQUASH_ERR_BLOCK_SIZE;
    }
    if (!is_power_of_two_u32(sb->block_size) ||
        sb->block_size != (1U << sb->block_log)) {
        return KIRA_SQUASH_ERR_BLOCK_SIZE;
    }

    /* 5. At least one inode (root) must exist */
    if (sb->inodes == 0U) {
        return KIRA_SQUASH_ERR_INODES;
    }

    /* 6. bytes_used must be at least the 96-byte superblock */
    if (sb->bytes_used < (uint64_t)KIRA_SQUASH_SUPERBLOCK_SIZE) {
        return KIRA_SQUASH_ERR_BYTES_USED;
    }

    /* 7. Validate superblock flags and flag/field consistency */
    if ((sb->flags & (uint16_t)(~KIRA_SQUASH_FLAG_KNOWN_MASK)) != 0U) {
        return KIRA_SQUASH_ERR_FLAGS;
    }
    if ((sb->flags & KIRA_SQUASH_FLAG_NO_FRAGMENTS) != 0U) {
        if ((sb->flags & KIRA_SQUASH_FLAG_ALWAYS_FRAGMENTS) != 0U ||
            sb->fragments != 0U ||
            sb->fragment_table_start != KIRA_SQUASH_TABLE_NONE) {
            return KIRA_SQUASH_ERR_FLAGS;
        }
    }
    if ((sb->flags & KIRA_SQUASH_FLAG_NO_XATTRS) != 0U &&
        sb->xattr_id_table_start != KIRA_SQUASH_TABLE_NONE) {
        return KIRA_SQUASH_ERR_FLAGS;
    }
    if ((sb->flags & KIRA_SQUASH_FLAG_EXPORTABLE) != 0U &&
        sb->lookup_table_start == KIRA_SQUASH_TABLE_NONE) {
        return KIRA_SQUASH_ERR_FLAGS;
    }

    /* 8. Validate table offsets against [96, bytes_used) */
    if (!is_valid_required_table(sb->inode_table_start, sb->bytes_used) ||
        !is_valid_required_table(sb->directory_table_start, sb->bytes_used)) {
        return KIRA_SQUASH_ERR_TABLE_OFFSET;
    }
    if (sb->directory_table_start < sb->inode_table_start) {
        return KIRA_SQUASH_ERR_TABLE_OFFSET;
    }

    if (sb->no_ids > 0U) {
        if (!is_valid_required_table(sb->id_table_start, sb->bytes_used)) {
            return KIRA_SQUASH_ERR_TABLE_OFFSET;
        }
    } else {
        if (!is_valid_optional_table(sb->id_table_start, sb->bytes_used)) {
            return KIRA_SQUASH_ERR_TABLE_OFFSET;
        }
    }

    if (sb->fragments > 0U) {
        if (!is_valid_required_table(sb->fragment_table_start, sb->bytes_used)) {
            return KIRA_SQUASH_ERR_TABLE_OFFSET;
        }
    } else {
        if (!is_valid_optional_table(sb->fragment_table_start, sb->bytes_used)) {
            return KIRA_SQUASH_ERR_TABLE_OFFSET;
        }
    }

    if (!is_valid_optional_table(sb->xattr_id_table_start, sb->bytes_used) ||
        !is_valid_optional_table(sb->lookup_table_start, sb->bytes_used)) {
        return KIRA_SQUASH_ERR_TABLE_OFFSET;
    }

    return KIRA_SQUASH_OK;
}

int kira_squash_verify_header(const uint8_t *buf, size_t len, kira_squash_sb_t *out) {
    kira_squash_sb_t parsed;
    int rc = kira_squash_parse(buf, len, &parsed);
    if (rc != KIRA_SQUASH_OK) {
        return rc;
    }
    if (out != NULL) {
        *out = parsed;
    }
    return kira_squash_validate(&parsed);
}

int kira_squash_verify_image(const uint8_t *buf, size_t image_len, kira_squash_sb_t *out) {
    kira_squash_sb_t parsed;
    int rc = kira_squash_verify_header(buf, image_len, &parsed);
    if (out != NULL && image_len >= KIRA_SQUASH_SUPERBLOCK_SIZE && buf != NULL) {
        *out = parsed;
    }
    if (rc != KIRA_SQUASH_OK) {
        return rc;
    }
    if ((uint64_t)image_len < parsed.bytes_used) {
        return KIRA_SQUASH_ERR_TRUNCATED;
    }
    return KIRA_SQUASH_OK;
}

int kira_squash_verify_file(const char *path, kira_squash_sb_t *out) {
    if (path == NULL || path[0] == '\0') {
        return KIRA_SQUASH_ERR_ARGS;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_SQUASH_ERR_IO;
    }

    uint8_t raw[KIRA_SQUASH_SUPERBLOCK_SIZE];
    size_t nread = fread(raw, 1U, sizeof(raw), fp);
    if (nread < sizeof(raw)) {
        int had_err = ferror(fp);
        fclose(fp);
        return had_err ? KIRA_SQUASH_ERR_IO : KIRA_SQUASH_ERR_TRUNCATED;
    }

    if (fseek(fp, 0L, SEEK_END) != 0) {
        fclose(fp);
        return KIRA_SQUASH_ERR_IO;
    }
    long file_size = ftell(fp);
    fclose(fp);

    if (file_size < 0L) {
        return KIRA_SQUASH_ERR_IO;
    }

    kira_squash_sb_t parsed;
    int rc = kira_squash_verify_header(raw, sizeof(raw), &parsed);
    if (out != NULL) {
        *out = parsed;
    }
    if (rc != KIRA_SQUASH_OK) {
        return rc;
    }

    if ((uint64_t)file_size < parsed.bytes_used) {
        return KIRA_SQUASH_ERR_TRUNCATED;
    }

    return KIRA_SQUASH_OK;
}

int kira_squash_sb_init_default(kira_squash_sb_t *sb) {
    if (sb == NULL) {
        return KIRA_SQUASH_ERR_ARGS;
    }

    memset(sb, 0, sizeof(*sb));
    sb->s_magic               = KIRA_SQUASH_MAGIC;
    sb->inodes                = 64U;
    sb->mkfs_time             = 1796550000U; /* 2026-12-06 */
    sb->block_size            = 131072U;     /* 128 KiB */
    sb->fragments             = 0U;
    sb->compression           = (uint16_t)KIRA_SQUASH_COMP_ZSTD;
    sb->block_log             = 17U;
    sb->flags                 = (uint16_t)(KIRA_SQUASH_FLAG_DUPLICATES |
                                           KIRA_SQUASH_FLAG_NO_FRAGMENTS |
                                           KIRA_SQUASH_FLAG_NO_XATTRS);
    sb->no_ids                = 2U;
    sb->s_major               = KIRA_SQUASH_MAJOR;
    sb->s_minor               = KIRA_SQUASH_MINOR;
    sb->root_inode            = 0x0000000000000100ULL;
    sb->bytes_used            = 4096ULL;
    sb->inode_table_start     = 1024ULL;
    sb->directory_table_start = 2048ULL;
    sb->fragment_table_start  = KIRA_SQUASH_TABLE_NONE;
    sb->lookup_table_start    = KIRA_SQUASH_TABLE_NONE;
    sb->id_table_start        = 3072ULL;
    sb->xattr_id_table_start  = KIRA_SQUASH_TABLE_NONE;

    return KIRA_SQUASH_OK;
}

int kira_squash_build_superblock(const kira_squash_sb_t *sb,
                                 uint8_t out[KIRA_SQUASH_SUPERBLOCK_SIZE]) {
    if (sb == NULL || out == NULL) {
        return KIRA_SQUASH_ERR_ARGS;
    }

    write_le32(out + 0,  sb->s_magic);
    write_le32(out + 4,  sb->inodes);
    write_le32(out + 8,  sb->mkfs_time);
    write_le32(out + 12, sb->block_size);
    write_le32(out + 16, sb->fragments);
    write_le16(out + 20, sb->compression);
    write_le16(out + 22, sb->block_log);
    write_le16(out + 24, sb->flags);
    write_le16(out + 26, sb->no_ids);
    write_le16(out + 28, sb->s_major);
    write_le16(out + 30, sb->s_minor);
    write_le64(out + 32, sb->root_inode);
    write_le64(out + 40, sb->bytes_used);
    write_le64(out + 48, sb->id_table_start);
    write_le64(out + 56, sb->xattr_id_table_start);
    write_le64(out + 64, sb->inode_table_start);
    write_le64(out + 72, sb->directory_table_start);
    write_le64(out + 80, sb->fragment_table_start);
    write_le64(out + 88, sb->lookup_table_start);

    return KIRA_SQUASH_OK;
}

int kira_squash_format_summary(const kira_squash_sb_t *sb, char *buf, size_t buf_size) {
    if (sb == NULL || buf == NULL || buf_size == 0U) {
        return KIRA_SQUASH_ERR_ARGS;
    }

    int written = snprintf(
        buf,
        buf_size,
        "SquashFS %u.%u comp=%s block=%u(2^%u) inodes=%u bytes=%llu flags=0x%04x",
        (unsigned)sb->s_major,
        (unsigned)sb->s_minor,
        kira_squash_comp_name(sb->compression),
        (unsigned)sb->block_size,
        (unsigned)sb->block_log,
        (unsigned)sb->inodes,
        (unsigned long long)sb->bytes_used,
        (unsigned)sb->flags);

    if (written < 0 || (size_t)written >= buf_size) {
        return KIRA_SQUASH_ERR_BUF_SMALL;
    }
    return KIRA_SQUASH_OK;
}
