#include "kira_mime.h"

#include <stdio.h>
#include <string.h>

/* -------------------------------------------------------------------------
 * Internal little-endian readers
 * ------------------------------------------------------------------------- */
static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/* -------------------------------------------------------------------------
 * Metadata table
 * ------------------------------------------------------------------------- */
typedef struct mime_meta {
    kira_mime_category_t category;
    const char          *mime;
    const char          *extension;
    const char          *description;
    bool                 is_text;
} mime_meta_t;

static const mime_meta_t k_mime_table[KIRA_MIME_TYPE_COUNT] = {
    [KIRA_MIME_BINARY] = {
        KIRA_MIME_CAT_BINARY,
        "application/octet-stream",
        "bin",
        "Generic Binary Data",
        false
    },
    [KIRA_MIME_ELF64] = {
        KIRA_MIME_CAT_EXECUTABLE,
        "application/x-elf",
        "elf",
        "ELF64 Executable/Shared Object",
        false
    },
    [KIRA_MIME_ELF32] = {
        KIRA_MIME_CAT_EXECUTABLE,
        "application/x-elf",
        "elf",
        "ELF32 Executable/Shared Object",
        false
    },
    [KIRA_MIME_PE] = {
        KIRA_MIME_CAT_EXECUTABLE,
        "application/vnd.microsoft.portable-executable",
        "exe",
        "Windows Portable Executable (PE)",
        false
    },
    [KIRA_MIME_PNG] = {
        KIRA_MIME_CAT_IMAGE,
        "image/png",
        "png",
        "PNG Image",
        false
    },
    [KIRA_MIME_JPEG] = {
        KIRA_MIME_CAT_IMAGE,
        "image/jpeg",
        "jpg",
        "JPEG Image",
        false
    },
    [KIRA_MIME_PDF] = {
        KIRA_MIME_CAT_DOCUMENT,
        "application/pdf",
        "pdf",
        "PDF Document",
        false
    },
    [KIRA_MIME_ZIP] = {
        KIRA_MIME_CAT_ARCHIVE,
        "application/zip",
        "zip",
        "ZIP Archive",
        false
    },
    [KIRA_MIME_APK] = {
        KIRA_MIME_CAT_PACKAGE,
        "application/vnd.android.package-archive",
        "apk",
        "Android Package (APK)",
        false
    },
    [KIRA_MIME_GGUF] = {
        KIRA_MIME_CAT_AI_MODEL,
        "application/x-gguf",
        "gguf",
        "GGUF AI Model Weights",
        false
    },
    [KIRA_MIME_SQUASHFS] = {
        KIRA_MIME_CAT_FILESYSTEM,
        "application/vnd.squashfs",
        "sqfs",
        "SquashFS Filesystem Image",
        false
    },
    [KIRA_MIME_WAV] = {
        KIRA_MIME_CAT_AUDIO,
        "audio/wav",
        "wav",
        "RIFF WAVE Audio",
        false
    },
    [KIRA_MIME_TAR] = {
        KIRA_MIME_CAT_ARCHIVE,
        "application/x-tar",
        "tar",
        "POSIX USTAR TAR Archive",
        false
    },
    [KIRA_MIME_TEXT_UTF8] = {
        KIRA_MIME_CAT_TEXT,
        "text/plain; charset=utf-8",
        "txt",
        "Plain UTF-8 Text",
        true
    }
};

static void fill_result(kira_mime_result_t *out,
                        kira_mime_type_t type,
                        uint8_t confidence,
                        uint32_t matched_offset,
                        bool has_bom) {
    const mime_meta_t *m = &k_mime_table[type];
    out->type           = type;
    out->category       = m->category;
    out->mime           = m->mime;
    out->extension      = m->extension;
    out->description    = m->description;
    out->confidence     = confidence;
    out->matched_offset = matched_offset;
    out->is_text        = m->is_text;
    out->has_utf8_bom   = has_bom;
}

/* -------------------------------------------------------------------------
 * Strict RFC 3629 UTF-8 Plain Text Validator
 * ------------------------------------------------------------------------- */
static bool is_allowed_ascii_control(uint8_t b) {
    return (b == '\t' || b == '\n' || b == '\r');
}

bool kira_mime_is_valid_utf8(const uint8_t *data, size_t len, bool *has_bom) {
    if (has_bom != NULL) {
        *has_bom = false;
    }
    if (data == NULL || len == 0) {
        return false;
    }

    size_t i = 0;
    if (len >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) {
        if (has_bom != NULL) {
            *has_bom = true;
        }
        i = 3;
    }

    while (i < len) {
        uint8_t b0 = data[i];

        if (b0 < 0x80) {
            if (b0 < 0x20 && !is_allowed_ascii_control(b0)) {
                return false;
            }
            if (b0 == 0x7F) {
                return false;
            }
            i += 1;
            continue;
        }

        if (b0 >= 0xC2 && b0 <= 0xDF) {
            /* 2-byte sequence: U+0080..U+07FF */
            if (i + 1 >= len) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            if ((b1 & 0xC0) != 0x80) {
                return false;
            }
            i += 2;
            continue;
        }

        if (b0 >= 0xE0 && b0 <= 0xEF) {
            /* 3-byte sequence: U+0800..U+FFFF (excluding surrogates) */
            if (i + 2 >= len) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) {
                return false;
            }
            if (b0 == 0xE0 && b1 < 0xA0) {
                return false; /* overlong */
            }
            if (b0 == 0xED && b1 >= 0xA0) {
                return false; /* UTF-16 surrogate U+D800..U+DFFF */
            }
            i += 3;
            continue;
        }

        if (b0 >= 0xF0 && b0 <= 0xF4) {
            /* 4-byte sequence: U+10000..U+10FFFF */
            if (i + 3 >= len) {
                return false;
            }
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            uint8_t b3 = data[i + 3];
            if ((b1 & 0xC0) != 0x80 ||
                (b2 & 0xC0) != 0x80 ||
                (b3 & 0xC0) != 0x80) {
                return false;
            }
            if (b0 == 0xF0 && b1 < 0x90) {
                return false; /* overlong */
            }
            if (b0 == 0xF4 && b1 > 0x8F) {
                return false; /* > U+10FFFF */
            }
            i += 4;
            continue;
        }

        /* Invalid lead byte (0x80..0xC1, 0xF5..0xFF) */
        return false;
    }

    return true;
}

/* -------------------------------------------------------------------------
 * ZIP vs APK local file header inspection
 * ------------------------------------------------------------------------- */
static bool is_apk_entry_name(const uint8_t *name, size_t name_len) {
    if (name_len == 19 && memcmp(name, "AndroidManifest.xml", 19) == 0) {
        return true;
    }
    if (name_len == 11 && memcmp(name, "classes.dex", 11) == 0) {
        return true;
    }
    if (name_len == 14 && memcmp(name, "resources.arsc", 14) == 0) {
        return true;
    }
    return false;
}

static bool zip_buffer_looks_like_apk(const uint8_t *data, size_t len) {
    /*
     * Walk ZIP local file headers (PK\x03\x04) within the provided buffer
     * to check if any entry is an Android APK signature file.
     * Local file header layout:
     *   0..3   : signature (50 4B 03 04)
     *   18..21 : compressed size (uint32 LE)
     *   26..27 : filename length (uint16 LE)
     *   28..29 : extra field length (uint16 LE)
     *   30..   : filename, then extra field, then compressed payload
     */
    size_t offset = 0;
    unsigned int entries_checked = 0;

    while (offset + 30 <= len && entries_checked < 32) {
        if (data[offset] != 'P' || data[offset + 1] != 'K' ||
            data[offset + 2] != 0x03 || data[offset + 3] != 0x04) {
            break;
        }

        uint32_t comp_size = read_u32_le(data + offset + 18);
        uint16_t name_len  = read_u16_le(data + offset + 26);
        uint16_t extra_len = read_u16_le(data + offset + 28);

        if (offset + 30 + (size_t)name_len > len) {
            break;
        }

        if (is_apk_entry_name(data + offset + 30, name_len)) {
            return true;
        }

        /* Advance to next local file header if it fits in the buffer */
        size_t step = 30U + (size_t)name_len + (size_t)extra_len;
        if (comp_size > len || step > len - offset || comp_size > len - offset - step) {
            break;
        }
        offset += step + (size_t)comp_size;
        entries_checked++;
    }

    return false;
}

/* -------------------------------------------------------------------------
 * Primary Magic-Byte Sniffer
 * ------------------------------------------------------------------------- */
int kira_mime_sniff(const uint8_t *data, size_t len, kira_mime_result_t *out) {
    if (out == NULL || (data == NULL && len > 0)) {
        return KIRA_MIME_ERR_ARGS;
    }

    if (len == 0) {
        fill_result(out, KIRA_MIME_BINARY, 0, 0, false);
        return KIRA_MIME_OK;
    }

    /* 1. ELF64 / ELF32: \x7fELF */
    if (len >= 4 &&
        data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        if (len >= 5 && data[4] == 1) {
            fill_result(out, KIRA_MIME_ELF32, 100, 0, false);
        } else {
            /* EI_CLASS == 2 (ELF64) or 4-byte ELF magic prefix */
            uint8_t conf = (len >= 5 && data[4] == 2) ? 100 : 85;
            fill_result(out, KIRA_MIME_ELF64, conf, 0, false);
        }
        return KIRA_MIME_OK;
    }

    /* 2. PNG: \x89PNG\r\n\x1a\n */
    if (len >= 8 &&
        data[0] == 0x89 && data[1] == 'P' && data[2] == 'N' && data[3] == 'G' &&
        data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A && data[7] == 0x0A) {
        fill_result(out, KIRA_MIME_PNG, 100, 0, false);
        return KIRA_MIME_OK;
    }

    /* 3. JPEG: FF D8 FF */
    if (len >= 3 &&
        data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
        fill_result(out, KIRA_MIME_JPEG, 100, 0, false);
        return KIRA_MIME_OK;
    }

    /* 4. PDF: %PDF- */
    if (len >= 5 && memcmp(data, "%PDF-", 5) == 0) {
        fill_result(out, KIRA_MIME_PDF, 100, 0, false);
        return KIRA_MIME_OK;
    }

    /* 5. ZIP / APK: PK\x03\x04 (local file header), PK\x05\x06 (empty), PK\x07\x08 (spanned) */
    if (len >= 4 && data[0] == 'P' && data[1] == 'K' &&
        ((data[2] == 0x03 && data[3] == 0x04) ||
         (data[2] == 0x05 && data[3] == 0x06) ||
         (data[2] == 0x07 && data[3] == 0x08))) {
        if (data[2] == 0x03 && data[3] == 0x04 && zip_buffer_looks_like_apk(data, len)) {
            fill_result(out, KIRA_MIME_APK, 100, 0, false);
        } else {
            fill_result(out, KIRA_MIME_ZIP, 100, 0, false);
        }
        return KIRA_MIME_OK;
    }

    /* 6. WAV: RIFF....WAVE */
    if (len >= 12 &&
        memcmp(data, "RIFF", 4) == 0 &&
        memcmp(data + 8, "WAVE", 4) == 0) {
        fill_result(out, KIRA_MIME_WAV, 100, 0, false);
        return KIRA_MIME_OK;
    }

    /* 7. GGUF: "GGUF" (avoid false-positives on plain UTF-8 prose starting with "GGUF") */
    if (len >= 4 && memcmp(data, "GGUF", 4) == 0) {
        bool confirmed = false;
        uint8_t conf = 85;
        if (len == 4) {
            confirmed = true;
        } else if (len >= 8) {
            uint32_t ver = read_u32_le(data + 4);
            if (ver >= 1 && ver <= 16) {
                confirmed = true;
                conf = 100;
            } else if (!kira_mime_is_valid_utf8(data, len, NULL)) {
                confirmed = true;
                conf = 90;
            }
        } else if (!kira_mime_is_valid_utf8(data, len, NULL)) {
            confirmed = true;
            conf = 90;
        }

        if (confirmed) {
            fill_result(out, KIRA_MIME_GGUF, conf, 0, false);
            return KIRA_MIME_OK;
        }
    }

    /* 8. SquashFS: "hsqs" (LE) or "sqsh" (BE) */
    if (len >= 4 &&
        (memcmp(data, "hsqs", 4) == 0 || memcmp(data, "sqsh", 4) == 0)) {
        bool confirmed = (len == 4) || !kira_mime_is_valid_utf8(data, len, NULL);
        if (confirmed) {
            uint8_t conf = (len >= 96) ? 100 : 90;
            fill_result(out, KIRA_MIME_SQUASHFS, conf, 0, false);
            return KIRA_MIME_OK;
        }
    }

    /* 9. Windows PE: "MZ" (confirm via PE\0\0 at e_lfanew when available, avoid text false-positives) */
    if (len >= 2 && data[0] == 'M' && data[1] == 'Z') {
        bool pe_sig_verified = false;
        if (len >= 64) {
            uint32_t e_lfanew = read_u32_le(data + 0x3C);
            if (e_lfanew <= len && len - e_lfanew >= 4 &&
                memcmp(data + e_lfanew, "PE\0\0", 4) == 0) {
                pe_sig_verified = true;
            }
        }

        if (pe_sig_verified) {
            fill_result(out, KIRA_MIME_PE, 100, 0, false);
            return KIRA_MIME_OK;
        }

        if (len == 2 || !kira_mime_is_valid_utf8(data, len, NULL)) {
            fill_result(out, KIRA_MIME_PE, 85, 0, false);
            return KIRA_MIME_OK;
        }
    }

    /* 10. POSIX / GNU USTAR TAR: "ustar\0" or "ustar " at offset 257 */
    if (len >= 263 && memcmp(data + 257, "ustar", 5) == 0 &&
        (data[262] == '\0' || data[262] == ' ')) {
        fill_result(out, KIRA_MIME_TAR, 100, 257, false);
        return KIRA_MIME_OK;
    }

    /* 11. Plain UTF-8 Text vs Generic Binary */
    bool has_bom = false;
    if (kira_mime_is_valid_utf8(data, len, &has_bom)) {
        fill_result(out, KIRA_MIME_TEXT_UTF8, 95, 0, has_bom);
        return KIRA_MIME_OK;
    }

    fill_result(out, KIRA_MIME_BINARY, 100, 0, false);
    return KIRA_MIME_OK;
}

/* -------------------------------------------------------------------------
 * File-based convenience wrapper
 * ------------------------------------------------------------------------- */
int kira_mime_sniff_file(const char *path, kira_mime_result_t *out) {
    if (path == NULL || path[0] == '\0' || out == NULL) {
        return KIRA_MIME_ERR_ARGS;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return KIRA_MIME_ERR_IO;
    }

    uint8_t buf[KIRA_MIME_SNIFF_READ_MAX];
    size_t nread = fread(buf, 1, sizeof(buf), fp);
    int f_err = ferror(fp);
    fclose(fp);

    if (f_err != 0) {
        return KIRA_MIME_ERR_IO;
    }

    return kira_mime_sniff(buf, nread, out);
}

/* -------------------------------------------------------------------------
 * String helpers
 * ------------------------------------------------------------------------- */
const char *kira_mime_type_name(kira_mime_type_t type) {
    switch (type) {
        case KIRA_MIME_BINARY:    return "BINARY";
        case KIRA_MIME_ELF64:     return "ELF64";
        case KIRA_MIME_ELF32:     return "ELF32";
        case KIRA_MIME_PE:        return "PE";
        case KIRA_MIME_PNG:       return "PNG";
        case KIRA_MIME_JPEG:      return "JPEG";
        case KIRA_MIME_PDF:       return "PDF";
        case KIRA_MIME_ZIP:       return "ZIP";
        case KIRA_MIME_APK:       return "APK";
        case KIRA_MIME_GGUF:      return "GGUF";
        case KIRA_MIME_SQUASHFS:  return "SQUASHFS";
        case KIRA_MIME_WAV:       return "WAV";
        case KIRA_MIME_TAR:       return "TAR";
        case KIRA_MIME_TEXT_UTF8: return "TEXT_UTF8";
        default:                  return "UNKNOWN";
    }
}

const char *kira_mime_category_name(kira_mime_category_t category) {
    switch (category) {
        case KIRA_MIME_CAT_EXECUTABLE: return "executable";
        case KIRA_MIME_CAT_IMAGE:      return "image";
        case KIRA_MIME_CAT_DOCUMENT:   return "document";
        case KIRA_MIME_CAT_ARCHIVE:    return "archive";
        case KIRA_MIME_CAT_PACKAGE:    return "package";
        case KIRA_MIME_CAT_AI_MODEL:   return "ai_model";
        case KIRA_MIME_CAT_FILESYSTEM: return "filesystem";
        case KIRA_MIME_CAT_AUDIO:      return "audio";
        case KIRA_MIME_CAT_TEXT:       return "text";
        case KIRA_MIME_CAT_BINARY:     return "binary";
        default:                       return "unknown";
    }
}

const char *kira_mime_default_string(kira_mime_type_t type) {
    if ((unsigned int)type < (unsigned int)KIRA_MIME_TYPE_COUNT) {
        return k_mime_table[type].mime;
    }
    return "application/octet-stream";
}
