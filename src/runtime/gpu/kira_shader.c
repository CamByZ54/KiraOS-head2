#define _POSIX_C_SOURCE 200809L

#include "kira_shader.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define KIRA_BUCKET_EMPTY     (-1)
#define KIRA_BUCKET_TOMBSTONE (-2)

#define KIRA_INDEX_HEADER_SIZE 64u
#define KIRA_INDEX_RECORD_SIZE 384u

struct kira_shader_node {
    kira_shader_entry_t entry;
    int32_t             prev;
    int32_t             next;
    int32_t             free_next;
    bool                in_use;
};

/* ---------- Pure C11 string, validation & little-endian helpers ---------- */

static bool is_valid_shader_api(kira_shader_api_t api);

/*
 * Contract: bounded_strlen
 *   requires:   none (returns 0 if s == NULL).
 *   ensures:    returns min(strlen(s), max_len) without reading past max_len.
 *   terminates: always, in O(max_len) steps.
 *   effects:    none (pure).
 */
static size_t bounded_strlen(const char *s, size_t max_len) {
    size_t n = 0u;
    if (!s) {
        return 0u;
    }
    while (n < max_len && s[n] != '\0') {
        ++n;
    }
    return n;
}

/* Reject "..", leading '-', and ASCII control chars in driver_tag cache keys.
 * Empty string "" is permitted (normalized default when driver_tag is NULL). */
/*
 * Contract: is_safe_driver_tag
 *   requires:   none.
 *   ensures:    returns true iff tag is NULL, empty, or NUL-terminated within
 *               KIRA_SHADER_TAG_MAX without leading '-', '..', or control chars.
 *   terminates: always, in O(KIRA_SHADER_TAG_MAX) steps.
 *   effects:    none (pure).
 */
static bool is_safe_driver_tag(const char *tag) {
    if (!tag) {
        return true;
    }
    size_t n = bounded_strlen(tag, KIRA_SHADER_TAG_MAX);
    if (n >= KIRA_SHADER_TAG_MAX) {
        return false;
    }
    if (n == 0u) {
        return true;
    }
    if (tag[0] == '-') {
        return false;
    }
    for (size_t i = 0u; i < n; ++i) {
        unsigned char c = (unsigned char)tag[i];
        if (c < 0x20u || c == 0x7fu) {
            return false;
        }
        if (c == '.' && (i + 1u) < n && tag[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: is_safe_cache_path
 *   requires:   none.
 *   ensures:    returns true iff path is non-NULL, non-empty, does not start with '-',
 *               and contains no ".." traversal segment or ASCII control characters.
 *   terminates: always, in O(strlen(path)) steps.
 *   effects:    none (pure).
 */
static bool is_safe_cache_path(const char *path) {
    if (!path || path[0] == '\0' || path[0] == '-') {
        return false;
    }
    for (size_t i = 0u; path[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7fu) {
            return false;
        }
        if (c == '.' && path[i + 1u] == '.') {
            return false;
        }
    }
    return true;
}

/*
 * Contract: write_all_fd
 *   requires:   fd >= 0; buf != NULL when len > 0.
 *   ensures:    writes exactly len bytes to fd (retrying EINTR) or returns -1 on error.
 *   terminates: always, bounded by I/O completion or error.
 *   effects:    writes to file descriptor fd.
 */
static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/*
 * Contract: read_exact_fd
 *   requires:   fd >= 0; buf != NULL when len > 0.
 *   ensures:    reads exactly len bytes from fd (retrying EINTR) or returns -1 on EOF/error.
 *   terminates: always, bounded by I/O completion or EOF/error.
 *   effects:    reads from file descriptor fd and writes buf[0..len-1].
 */
static int read_exact_fd(int fd, uint8_t *buf, size_t len) {
    size_t off = 0u;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/*
 * Contract: put_u32_le
 *   requires:   p != NULL with at least 4 writable bytes.
 *   ensures:    encodes v as 4 little-endian bytes at p[0..3].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..3].
 */
static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/*
 * Contract: put_u64_le
 *   requires:   p != NULL with at least 8 writable bytes.
 *   ensures:    encodes v as 8 little-endian bytes at p[0..7].
 *   terminates: always (constant-time).
 *   effects:    writes p[0..7].
 */
static void put_u64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
    p[4] = (uint8_t)((v >> 32) & 0xffu);
    p[5] = (uint8_t)((v >> 40) & 0xffu);
    p[6] = (uint8_t)((v >> 48) & 0xffu);
    p[7] = (uint8_t)((v >> 56) & 0xffu);
}

/*
 * Contract: get_u32_le
 *   requires:   p != NULL with at least 4 readable bytes.
 *   ensures:    decodes 4 little-endian bytes at p[0..3] to uint32_t.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint32_t get_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0]) |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

/*
 * Contract: get_u64_le
 *   requires:   p != NULL with at least 8 readable bytes.
 *   ensures:    decodes 8 little-endian bytes at p[0..7] to uint64_t.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint64_t get_u64_le(const uint8_t *p) {
    return ((uint64_t)p[0]) |
           ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) |
           ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) |
           ((uint64_t)p[7] << 56);
}

/* ---------- Hashing & CRC32 ---------- */

/*
 * Contract: kira_shader_hash_fnv1a64
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns 64-bit FNV-1a hash (14695981039346656037ULL offset basis on NULL data).
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint64_t kira_shader_hash_fnv1a64(const void *data, size_t len) {
    const uint8_t *bytes = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    if (!bytes) {
        return h;
    }
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/*
 * Contract: kira_shader_crc32
 *   requires:   data != NULL when len > 0.
 *   ensures:    returns IEEE 802.3 CRC32 checksum (0 on NULL data).
 *   terminates: always, in O(len) steps.
 *   effects:    none (pure).
 */
uint32_t kira_shader_crc32(const void *data, size_t len) {
    static const uint32_t crc32_tbl[256] = {
        0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
        0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
        0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
        0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
        0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
        0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
        0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
        0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
        0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
        0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
        0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
        0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
        0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
        0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
        0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
        0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
        0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
        0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
        0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
        0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
        0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
        0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
        0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
        0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
        0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
        0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
        0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
        0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
        0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
        0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
        0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
        0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
    };
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t crc = 0xffffffffu;
    if (!bytes) {
        return 0u;
    }
    for (size_t i = 0; i < len; ++i) {
        crc = (crc >> 8) ^ crc32_tbl[(crc ^ (uint32_t)bytes[i]) & 0xffu];
    }
    return ~crc;
}

/* ---------- Key utilities ---------- */

/*
 * Contract: kira_shader_make_key
 *   requires:   out != NULL.
 *   ensures:    zero-initializes *out and copies bounded NUL-terminated driver_tag.
 *   terminates: always, in O(KIRA_SHADER_TAG_MAX) steps.
 *   effects:    writes *out only.
 */
void kira_shader_make_key(kira_shader_key_t *out,
                          uint64_t pipeline_hash,
                          uint32_t vendor_id,
                          uint32_t driver_version,
                          const char *driver_tag) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->pipeline_hash = pipeline_hash;
    out->vendor_id = vendor_id;
    out->driver_version = driver_version;
    if (driver_tag) {
        size_t n = bounded_strlen(driver_tag, KIRA_SHADER_TAG_MAX - 1u);
        memcpy(out->driver_tag, driver_tag, n);
        out->driver_tag[n] = '\0';
    }
}

/*
 * Contract: kira_shader_api_str
 *   requires:   none.
 *   ensures:    returns static NUL-terminated API string or "Unknown".
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
const char *kira_shader_api_str(kira_shader_api_t api) {
    switch (api) {
        case KIRA_SHADER_API_VULKAN:      return "Vulkan";
        case KIRA_SHADER_API_DXVK_D3D9:   return "DXVK-D3D9";
        case KIRA_SHADER_API_DXVK_D3D11:  return "DXVK-D3D11";
        case KIRA_SHADER_API_VKD3D_D3D12: return "VKD3D-D3D12";
        case KIRA_SHADER_API_ANDROID_VK:  return "Android-Vulkan";
        case KIRA_SHADER_API_METAL_VK:    return "Metal-Vulkan";
        case KIRA_SHADER_API_ZINK_GL:     return "Zink-GL";
        default:                          return "Unknown";
    }
}

/*
 * Contract: hash_key
 *   requires:   key != NULL.
 *   ensures:    computes 64-bit FNV-1a mix over pipeline_hash, vendor, driver_version, and tag.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint64_t hash_key(const kira_shader_key_t *key) {
    uint64_t h = key->pipeline_hash;
    h ^= ((uint64_t)key->vendor_id << 32) | (uint64_t)key->driver_version;
    h *= 1099511628211ULL;
    size_t tag_len = bounded_strlen(key->driver_tag, KIRA_SHADER_TAG_MAX);
    for (size_t i = 0; i < tag_len; ++i) {
        h ^= (uint64_t)(uint8_t)key->driver_tag[i];
        h *= 1099511628211ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

/*
 * Contract: keys_equal
 *   requires:   a != NULL && b != NULL.
 *   ensures:    returns true iff all composite key fields match identically.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static bool keys_equal(const kira_shader_key_t *a, const kira_shader_key_t *b) {
    if (a->pipeline_hash != b->pipeline_hash ||
        a->vendor_id != b->vendor_id ||
        a->driver_version != b->driver_version) {
        return false;
    }
    return strncmp(a->driver_tag, b->driver_tag, KIRA_SHADER_TAG_MAX) == 0;
}

/*
 * Contract: next_pow2
 *   requires:   none.
 *   ensures:    returns smallest power of two >= max(v, 16), saturating safely.
 *   terminates: always (bounded by bit width of size_t).
 *   effects:    none (pure).
 */
static size_t next_pow2(size_t v) {
    size_t p = 16u;
    while (p < v && p <= (SIZE_MAX >> 1)) {
        p <<= 1;
    }
    return p;
}

/* ---------- Intrusive LRU list operations ---------- */

/*
 * Contract: lru_unlink
 *   requires:   cache != NULL && 0 <= idx < (int32_t)cache->capacity.
 *   ensures:    unlinks node idx from doubly-linked LRU list.
 *   terminates: always (constant-time).
 *   effects:    mutates LRU pointers in cache and cache->nodes.
 */
static void lru_unlink(kira_shader_cache_t *cache, int32_t idx) {
    kira_shader_node_t *n = &cache->nodes[idx];
    if (n->prev != -1) {
        cache->nodes[n->prev].next = n->next;
    } else {
        cache->lru_head = n->next;
    }
    if (n->next != -1) {
        cache->nodes[n->next].prev = n->prev;
    } else {
        cache->lru_tail = n->prev;
    }
    n->prev = -1;
    n->next = -1;
}

/*
 * Contract: lru_push_front
 *   requires:   cache != NULL && 0 <= idx < (int32_t)cache->capacity.
 *   ensures:    inserts node idx at cache->lru_head (MRU).
 *   terminates: always (constant-time).
 *   effects:    mutates LRU pointers in cache and cache->nodes.
 */
static void lru_push_front(kira_shader_cache_t *cache, int32_t idx) {
    kira_shader_node_t *n = &cache->nodes[idx];
    n->prev = -1;
    n->next = cache->lru_head;
    if (cache->lru_head != -1) {
        cache->nodes[cache->lru_head].prev = idx;
    } else {
        cache->lru_tail = idx;
    }
    cache->lru_head = idx;
}

/*
 * Contract: lru_promote
 *   requires:   cache != NULL && 0 <= idx < (int32_t)cache->capacity.
 *   ensures:    moves node idx to cache->lru_head (MRU).
 *   terminates: always (constant-time).
 *   effects:    mutates LRU pointers in cache and cache->nodes.
 */
static void lru_promote(kira_shader_cache_t *cache, int32_t idx) {
    if (cache->lru_head == idx) {
        return;
    }
    lru_unlink(cache, idx);
    lru_push_front(cache, idx);
}

/* ---------- Open-addressing hash table operations ---------- */

/*
 * Contract: rehash_table
 *   requires:   cache != NULL && cache->buckets != NULL && cache->bucket_count > 0.
 *   ensures:    clears tombstones and re-inserts all in-use nodes into buckets.
 *   terminates: always, in O(bucket_count + capacity) steps.
 *   effects:    mutates cache->buckets and cache->tombstones.
 */
static void rehash_table(kira_shader_cache_t *cache) {
    for (size_t i = 0; i < cache->bucket_count; ++i) {
        cache->buckets[i] = KIRA_BUCKET_EMPTY;
    }
    cache->tombstones = 0u;
    size_t mask = cache->bucket_count - 1u;

    for (int32_t idx = cache->lru_head; idx != -1; idx = cache->nodes[idx].next) {
        size_t pos = (size_t)(hash_key(&cache->nodes[idx].entry.key) & mask);
        while (cache->buckets[pos] != KIRA_BUCKET_EMPTY) {
            pos = (pos + 1u) & mask;
        }
        cache->buckets[pos] = idx;
    }
}

/*
 * Contract: find_bucket
 *   requires:   cache != NULL && cache->buckets != NULL && key != NULL.
 *   ensures:    returns node index on match (writing *out_bucket if non-NULL), or -1.
 *   terminates: always, bounded by cache->bucket_count probes.
 *   effects:    writes *out_bucket if non-NULL.
 */
static int32_t find_bucket(const kira_shader_cache_t *cache,
                           const kira_shader_key_t *key,
                           size_t *out_bucket) {
    size_t mask = cache->bucket_count - 1u;
    size_t pos = (size_t)(hash_key(key) & mask);

    for (size_t probe = 0; probe < cache->bucket_count; ++probe) {
        int32_t slot = cache->buckets[pos];
        if (slot == KIRA_BUCKET_EMPTY) {
            return -1;
        }
        if (slot != KIRA_BUCKET_TOMBSTONE &&
            keys_equal(&cache->nodes[slot].entry.key, key)) {
            if (out_bucket) {
                *out_bucket = pos;
            }
            return slot;
        }
        pos = (pos + 1u) & mask;
    }
    return -1;
}

/*
 * Contract: insert_bucket
 *   requires:   cache != NULL && cache->buckets != NULL && 0 <= node_idx < capacity.
 *   ensures:    rehashes if load/tombstones high, then inserts node_idx into open-addressed table.
 *   terminates: always, bounded by cache->bucket_count probes.
 *   effects:    mutates cache->buckets and cache->tombstones.
 */
static void insert_bucket(kira_shader_cache_t *cache,
                          const kira_shader_key_t *key,
                          int32_t node_idx) {
    if (cache->tombstones > cache->bucket_count / 4u) {
        rehash_table(cache);
    }
    size_t mask = cache->bucket_count - 1u;
    size_t pos = (size_t)(hash_key(key) & mask);
    size_t first_tomb = cache->bucket_count;

    for (size_t probe = 0; probe < cache->bucket_count; ++probe) {
        int32_t slot = cache->buckets[pos];
        if (slot == KIRA_BUCKET_EMPTY) {
            size_t target = (first_tomb < cache->bucket_count) ? first_tomb : pos;
            if (target == first_tomb) {
                cache->tombstones--;
            }
            cache->buckets[target] = node_idx;
            return;
        }
        if (slot == KIRA_BUCKET_TOMBSTONE && first_tomb == cache->bucket_count) {
            first_tomb = pos;
        }
        pos = (pos + 1u) & mask;
    }
    if (first_tomb < cache->bucket_count) {
        cache->tombstones--;
        cache->buckets[first_tomb] = node_idx;
    }
}

/*
 * Contract: release_node
 *   requires:   cache != NULL && 0 <= idx < capacity && bucket_pos < bucket_count.
 *   ensures:    marks bucket tombstone, unlinks LRU, decrements counters, and pushes to free list.
 *   terminates: always (constant-time).
 *   effects:    mutates cache->buckets, cache->nodes, and cache counters.
 */
static void release_node(kira_shader_cache_t *cache, int32_t idx, size_t bucket_pos) {
    kira_shader_node_t *n = &cache->nodes[idx];
    cache->buckets[bucket_pos] = KIRA_BUCKET_TOMBSTONE;
    cache->tombstones++;

    lru_unlink(cache, idx);
    if (cache->total_blob_bytes >= n->entry.blob_size) {
        cache->total_blob_bytes -= n->entry.blob_size;
    } else {
        cache->total_blob_bytes = 0u;
    }
    cache->count--;

    n->in_use = false;
    n->free_next = cache->free_head;
    cache->free_head = idx;
}

/*
 * Contract: evict_lru_tail
 *   requires:   cache != NULL.
 *   ensures:    evicts least-recently-used node (skipping protected_idx if needed) and returns true,
 *               or returns false if no evictable node exists.
 *   terminates: always, bounded by 2 node checks and O(bucket_count) lookup.
 *   effects:    mutates cache state and increments stats.evictions on eviction.
 */
static bool evict_lru_tail(kira_shader_cache_t *cache, int32_t protected_idx) {
    int32_t victim = cache->lru_tail;
    if (victim == protected_idx) {
        victim = cache->nodes[victim].prev;
    }
    if (victim == -1) {
        return false;
    }
    size_t bucket_pos = 0u;
    int32_t found = find_bucket(cache, &cache->nodes[victim].entry.key, &bucket_pos);
    if (found != victim) {
        return false;
    }
    release_node(cache, victim, bucket_pos);
    cache->stats.evictions++;
    return true;
}

/*
 * Contract: alloc_node
 *   requires:   cache != NULL.
 *   ensures:    pops a free node index from free_head or returns -1 if empty.
 *   terminates: always (constant-time).
 *   effects:    mutates cache->free_head and popped node's next pointer.
 */
static int32_t alloc_node(kira_shader_cache_t *cache) {
    if (cache->free_head == -1) {
        return -1;
    }
    int32_t idx = cache->free_head;
    cache->free_head = cache->nodes[idx].free_next;
    cache->nodes[idx].free_next = -1;
    cache->nodes[idx].prev = -1;
    cache->nodes[idx].next = -1;
    cache->nodes[idx].in_use = true;
    return idx;
}

/* ---------- Lifecycle API ---------- */

/*
 * Contract: reset_pools
 *   requires:   cache != NULL && cache->nodes != NULL && cache->buckets != NULL.
 *   ensures:    resets all buckets, free list, LRU pointers, and stats to empty state.
 *   terminates: always, in O(bucket_count + capacity) steps.
 *   effects:    mutates *cache.
 */
static void reset_pools(kira_shader_cache_t *cache) {
    for (size_t i = 0; i < cache->capacity; ++i) {
        memset(&cache->nodes[i], 0, sizeof(cache->nodes[i]));
        cache->nodes[i].prev = -1;
        cache->nodes[i].next = -1;
        cache->nodes[i].free_next = (i + 1u < cache->capacity) ? (int32_t)(i + 1u) : -1;
        cache->nodes[i].in_use = false;
    }
    for (size_t i = 0; i < cache->bucket_count; ++i) {
        cache->buckets[i] = KIRA_BUCKET_EMPTY;
    }
    cache->tombstones = 0u;
    cache->count = 0u;
    cache->total_blob_bytes = 0u;
    cache->lru_head = -1;
    cache->lru_tail = -1;
    cache->free_head = (cache->capacity > 0u) ? 0 : -1;
    cache->access_seq = 0u;
    memset(&cache->stats, 0, sizeof(cache->stats));
}

/*
 * Contract: clamp_max_bytes
 *   requires:   none.
 *   ensures:    maps 0 or > KIRA_SHADER_REPLAY_MAX_BYTES to KIRA_SHADER_REPLAY_MAX_BYTES.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static uint64_t clamp_max_bytes(uint64_t max_bytes) {
    if (max_bytes == 0u || max_bytes > KIRA_SHADER_REPLAY_MAX_BYTES) {
        return KIRA_SHADER_REPLAY_MAX_BYTES;
    }
    return max_bytes;
}

/*
 * Contract: kira_shader_validate_spirv_hdr
 *   requires:   buf != NULL with at least len readable bytes.
 *   ensures:    returns 0 iff len >= 20, len % 4 == 0, and LE magic == 0x07230203u;
 *               returns negative error (-1..-4) on NULL/truncated/unaligned/bad magic.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure read-only validation).
 */
int kira_shader_validate_spirv_hdr(const uint8_t *buf, size_t len) {
    if (!buf) {
        return -1;
    }
    if (len < 20u) {
        return -2;
    }
    if ((len % 4u) != 0u) {
        return -3;
    }
    if (get_u32_le(buf) != 0x07230203u) {
        return -4;
    }
    return 0;
}

/*
 * Contract: kira_shader_bytes_to_evict
 *   requires:   true (any uint64_t arguments).
 *   ensures:    returns exact bytes to evict so current_bytes + incoming_bytes fits
 *               within clamped cap_bytes without uint64_t underflow or overflow.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
uint64_t kira_shader_bytes_to_evict(uint64_t current_bytes,
                                    uint64_t incoming_bytes,
                                    uint64_t cap_bytes) {
    uint64_t effective_cap = cap_bytes;
    if (effective_cap == 0u || effective_cap > KIRA_SHADER_MAX_CACHE_BYTES) {
        effective_cap = KIRA_SHADER_MAX_CACHE_BYTES;
    }

    if (current_bytes >= effective_cap) {
        uint64_t excess = current_bytes - effective_cap;
        if (incoming_bytes > UINT64_MAX - excess) {
            return UINT64_MAX;
        }
        return excess + incoming_bytes;
    }

    uint64_t headroom = effective_cap - current_bytes;
    if (incoming_bytes <= headroom) {
        return 0u;
    }
    return incoming_bytes - headroom;
}

/*
 * Contract: kira_shader_replay_policy_validate
 *   requires:   policy != NULL.
 *   ensures:    returns 0 iff memory, timeout, and worker limits are within bounds.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
int kira_shader_replay_policy_validate(const kira_shader_replay_policy_t *policy) {
    if (!policy) {
        return -1;
    }
    if (policy->cgroup_memory_max == 0u ||
        policy->cgroup_memory_max > KIRA_SHADER_REPLAY_MAX_BYTES) {
        return -2;
    }
    if (policy->worker_timeout_ms == 0u ||
        policy->worker_timeout_ms > 60000U) {
        return -3;
    }
    if (policy->max_workers == 0u ||
        policy->max_workers > 16U) {
        return -4;
    }
    return 0;
}

/*
 * Contract: kira_shader_cache_init
 *   requires:   cache != NULL; capacity <= KIRA_SHADER_MAX_CAP (0 uses default).
 *   ensures:    on 0, initializes open-addressed hash table and LRU pool with
 *               clamped max_bytes; returns negative on invalid args or OOM.
 *   terminates: always, in O(capacity + bucket_count) time.
 *   effects:    allocates nodes and buckets on heap and mutates *cache.
 */
int kira_shader_cache_init(kira_shader_cache_t *cache,
                           size_t capacity,
                           uint64_t max_bytes) {
    if (!cache) {
        return -1;
    }
    if (capacity == 0u) {
        capacity = KIRA_SHADER_DEFAULT_CAP;
    }
    if (capacity > KIRA_SHADER_MAX_CAP) {
        return -2;
    }

    memset(cache, 0, sizeof(*cache));
    size_t bcount = next_pow2(capacity * 2u);
    if (capacity > SIZE_MAX / sizeof(kira_shader_node_t) ||
        bcount > SIZE_MAX / sizeof(int32_t)) {
        return -2;
    }

    size_t nodes_bytes = capacity * sizeof(kira_shader_node_t);
    if (!kira_huge_alloc(nodes_bytes, true, &cache->nodes_buf) ||
        !kira_huge_truss_buf_valid(&cache->nodes_buf, nodes_bytes)) {
        kira_huge_free(&cache->nodes_buf);
        return -3;
    }
    size_t buckets_bytes = bcount * sizeof(int32_t);
    if (!kira_huge_alloc(buckets_bytes, false, &cache->buckets_buf) ||
        !kira_huge_truss_buf_valid(&cache->buckets_buf, buckets_bytes)) {
        kira_huge_free(&cache->buckets_buf);
        kira_huge_free(&cache->nodes_buf);
        return -3;
    }

    cache->nodes = (kira_shader_node_t *)cache->nodes_buf.ptr;
    cache->buckets = (int32_t *)cache->buckets_buf.ptr;
    cache->bucket_count = bcount;
    cache->capacity = capacity;
    cache->max_bytes = clamp_max_bytes(max_bytes);
    reset_pools(cache);
    cache->initialized = true;
    return 0;
}

/*
 * Contract: kira_shader_cache_destroy
 *   requires:   none (safe on NULL or zeroed cache).
 *   ensures:    frees nodes and buckets via kira_huge_free and zeroes *cache.
 *   terminates: always (constant-time).
 *   effects:    frees backing memory and mutates *cache.
 */
void kira_shader_cache_destroy(kira_shader_cache_t *cache) {
    if (!cache) {
        return;
    }
    kira_huge_free(&cache->nodes_buf);
    kira_huge_free(&cache->buckets_buf);
    memset(cache, 0, sizeof(*cache));
}

/*
 * Contract: kira_shader_cache_clear
 *   requires:   cache != NULL && cache->initialized (no-op otherwise).
 *   ensures:    clears all cached entries while preserving capacity and max_bytes.
 *   terminates: always, in O(bucket_count + capacity) steps.
 *   effects:    mutates *cache.
 */
void kira_shader_cache_clear(kira_shader_cache_t *cache) {
    if (!cache || !cache->initialized) {
        return;
    }
    reset_pools(cache);
}

/* ---------- Core Cache Operations ---------- */

/*
 * Contract: kira_shader_cache_put
 *   requires:   cache != NULL && cache->initialized && entry != NULL.
 *   ensures:    inserts or updates entry if blob_size <= max_bytes and driver_tag/api
 *               are valid, evicting LRU tail entries as needed to respect caps.
 *   terminates: always, bounded by cache->count evictions and bucket_count probes.
 *   effects:    mutates *cache nodes, buckets, LRU list, and stats.
 */
int kira_shader_cache_put(kira_shader_cache_t *cache,
                          const kira_shader_entry_t *entry) {
    if (!cache || !cache->initialized || !entry) {
        return -1;
    }
    if (cache->max_bytes > 0u && (uint64_t)entry->blob_size > cache->max_bytes) {
        return -2;
    }

    kira_shader_entry_t normalized;
    memset(&normalized, 0, sizeof(normalized));
    normalized = *entry;
    normalized.key.driver_tag[KIRA_SHADER_TAG_MAX - 1u] = '\0';
    normalized.label[KIRA_SHADER_LABEL_MAX - 1u] = '\0';

    if (!is_safe_driver_tag(normalized.key.driver_tag) ||
        !is_valid_shader_api(normalized.api)) {
        return -1;
    }

    size_t bucket_pos = 0u;
    int32_t existing = find_bucket(cache, &normalized.key, &bucket_pos);
    if (existing != -1) {
        uint32_t old_size = cache->nodes[existing].entry.blob_size;
        uint64_t old_hits = cache->nodes[existing].entry.hit_count;
        if (cache->total_blob_bytes >= old_size) {
            cache->total_blob_bytes -= old_size;
        } else {
            cache->total_blob_bytes = 0u;
        }
        if (normalized.blob_size > UINT64_MAX - cache->total_blob_bytes) {
            cache->total_blob_bytes += old_size;
            return -2;
        }
        cache->total_blob_bytes += normalized.blob_size;

        normalized.hit_count = (entry->hit_count > 0u) ? entry->hit_count : old_hits;
        normalized.last_access_seq = ++cache->access_seq;
        cache->nodes[existing].entry = normalized;
        lru_promote(cache, existing);
        cache->stats.updates++;

        if (cache->max_bytes > 0u) {
            while (cache->total_blob_bytes > cache->max_bytes) {
                if (!evict_lru_tail(cache, existing)) {
                    break;
                }
            }
        }
        return 0;
    }

    while (cache->count >= cache->capacity ||
           (cache->max_bytes > 0u &&
            (cache->total_blob_bytes > cache->max_bytes ||
             (uint64_t)normalized.blob_size > cache->max_bytes - cache->total_blob_bytes))) {
        if (!evict_lru_tail(cache, -1)) {
            return -2;
        }
    }

    if (normalized.blob_size > UINT64_MAX - cache->total_blob_bytes) {
        return -2;
    }

    int32_t idx = alloc_node(cache);
    if (idx == -1) {
        return -3;
    }

    normalized.last_access_seq = ++cache->access_seq;
    cache->nodes[idx].entry = normalized;
    lru_push_front(cache, idx);
    insert_bucket(cache, &normalized.key, idx);
    cache->count++;
    cache->total_blob_bytes += normalized.blob_size;
    cache->stats.inserts++;
    return 0;
}

/*
 * Contract: kira_shader_cache_get
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    returns 1 and promotes entry to MRU (writing *out if non-NULL) on hit,
 *               0 on miss, or -1 on invalid arguments.
 *   terminates: always, in at most cache->bucket_count probe steps.
 *   effects:    updates *cache stats, LRU order, and optional *out.
 */
int kira_shader_cache_get(kira_shader_cache_t *cache,
                          const kira_shader_key_t *key,
                          kira_shader_entry_t *out) {
    if (!cache || !cache->initialized || !key || !is_safe_driver_tag(key->driver_tag)) {
        return -1;
    }

    cache->stats.lookups++;
    int32_t idx = find_bucket(cache, key, NULL);
    if (idx == -1) {
        cache->stats.misses++;
        return 0;
    }

    cache->stats.hits++;
    cache->nodes[idx].entry.hit_count++;
    cache->nodes[idx].entry.last_access_seq = ++cache->access_seq;
    lru_promote(cache, idx);

    if (out) {
        *out = cache->nodes[idx].entry;
    }
    return 1;
}

/*
 * Contract: kira_shader_cache_peek
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    returns 1 and copies entry to *out if found, 0 if absent, -1 on invalid args.
 *   terminates: always, in O(bucket_count) worst-case probes.
 *   effects:    writes *out on hit; does not mutate LRU order or stats.
 */
int kira_shader_cache_peek(const kira_shader_cache_t *cache,
                           const kira_shader_key_t *key,
                           kira_shader_entry_t *out) {
    if (!cache || !cache->initialized || !key || !is_safe_driver_tag(key->driver_tag)) {
        return -1;
    }

    int32_t idx = find_bucket(cache, key, NULL);
    if (idx == -1) {
        return 0;
    }
    if (out) {
        *out = cache->nodes[idx].entry;
    }
    return 1;
}

/*
 * Contract: kira_shader_cache_remove
 *   requires:   cache != NULL && cache->initialized && key != NULL.
 *   ensures:    removes matching entry if present (returning 1), 0 if absent, -1 on invalid args.
 *   terminates: always, in O(bucket_count) worst-case probes.
 *   effects:    mutates cache buckets, LRU list, and invalidation counter on hit.
 */
int kira_shader_cache_remove(kira_shader_cache_t *cache,
                             const kira_shader_key_t *key) {
    if (!cache || !cache->initialized || !key || !is_safe_driver_tag(key->driver_tag)) {
        return -1;
    }

    size_t bucket_pos = 0u;
    int32_t idx = find_bucket(cache, key, &bucket_pos);
    if (idx == -1) {
        return 0;
    }
    release_node(cache, idx, bucket_pos);
    cache->stats.invalidations++;
    return 1;
}

/*
 * Contract: kira_shader_cache_invalidate_driver
 *   requires:   cache != NULL && cache->initialized.
 *   ensures:    removes all entries matching vendor_id/driver_tag; returns removed count.
 *   terminates: always, in O(cache->count) iterations.
 *   effects:    mutates cache buckets, LRU list, and invalidation counter.
 */
size_t kira_shader_cache_invalidate_driver(kira_shader_cache_t *cache,
                                           uint32_t vendor_id,
                                           const char *driver_tag) {
    if (!cache || !cache->initialized) {
        return 0u;
    }
    if (driver_tag != NULL && !is_safe_driver_tag(driver_tag)) {
        return 0u;
    }

    size_t removed = 0u;
    int32_t cur = cache->lru_head;
    while (cur != -1) {
        int32_t next = cache->nodes[cur].next;
        const kira_shader_key_t *k = &cache->nodes[cur].entry.key;
        bool vendor_match = (vendor_id == 0u) || (k->vendor_id == vendor_id);
        bool tag_match = (driver_tag == NULL) ||
                         (strncmp(k->driver_tag, driver_tag, KIRA_SHADER_TAG_MAX) == 0);
        if (vendor_match && tag_match) {
            size_t bucket_pos = 0u;
            if (find_bucket(cache, k, &bucket_pos) == cur) {
                release_node(cache, cur, bucket_pos);
                cache->stats.invalidations++;
                removed++;
            }
        }
        cur = next;
    }
    return removed;
}

/*
 * Contract: kira_shader_cache_get_stats
 *   requires:   cache != NULL && cache->initialized && out != NULL.
 *   ensures:    writes live entry/byte counts and hit/miss/eviction counters to *out.
 *   terminates: always (constant-time).
 *   effects:    writes *out.
 */
void kira_shader_cache_get_stats(const kira_shader_cache_t *cache,
                                 kira_shader_stats_t *out) {
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!cache || !cache->initialized) {
        return;
    }
    *out = cache->stats;
    out->total_blob_bytes = cache->total_blob_bytes;
    out->max_bytes = cache->max_bytes;
    out->count = cache->count;
    out->capacity = cache->capacity;
}

/*
 * Contract: kira_shader_cache_hit_rate
 *   requires:   cache != NULL && cache->initialized (returns 0.0 otherwise).
 *   ensures:    returns hits / (hits + misses) in [0.0, 1.0], or 0.0 if total == 0.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
double kira_shader_cache_hit_rate(const kira_shader_cache_t *cache) {
    if (!cache || !cache->initialized || cache->stats.lookups == 0u) {
        return 0.0;
    }
    return (double)cache->stats.hits / (double)cache->stats.lookups;
}

/*
 * Contract: kira_shader_cache_pressure_i8
 *   requires:   none (fail-closed 127 on NULL, uninitialized, or invariant violation).
 *   ensures:    returns deterministic 0-float INT8 Q7 pressure score in [0, 127].
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static int8_t kira_shader_cache_pressure_i8(const kira_shader_cache_t *cache) {
    if (!cache || !cache->initialized || cache->capacity == 0u ||
        cache->count > cache->capacity || cache->total_blob_bytes > cache->max_bytes) {
        return 127;
    }
    uint64_t slot_q7 = ((uint64_t)cache->count * UINT64_C(127)) / (uint64_t)cache->capacity;
    uint64_t byte_q7 = 0u;
    if (cache->max_bytes > 0u) {
        if (cache->total_blob_bytes <= UINT64_MAX / UINT64_C(127)) {
            byte_q7 = (cache->total_blob_bytes * UINT64_C(127)) / cache->max_bytes;
        } else {
            uint64_t step = cache->max_bytes / UINT64_C(127);
            byte_q7 = (step > 0u) ? (cache->total_blob_bytes / step) : UINT64_C(127);
        }
    }
    uint64_t q7 = (slot_q7 > byte_q7) ? slot_q7 : byte_q7;
    return (q7 > UINT64_C(127)) ? (int8_t)127 : (int8_t)q7;
}

/* ---------- Binary Disk Index Persistence ---------- */

/*
 * Contract: serialize_entry
 *   requires:   dst != NULL (KIRA_INDEX_RECORD_SIZE writable bytes) && e != NULL.
 *   ensures:    encodes *e deterministically in little-endian record layout.
 *   terminates: always (constant-time).
 *   effects:    writes dst[0..KIRA_INDEX_RECORD_SIZE-1].
 */
static void serialize_entry(uint8_t *dst, const kira_shader_entry_t *e) {
    memset(dst, 0, KIRA_INDEX_RECORD_SIZE);
    put_u64_le(dst + 0u,  e->key.pipeline_hash);
    put_u32_le(dst + 8u,  e->key.vendor_id);
    put_u32_le(dst + 12u, e->key.driver_version);
    put_u32_le(dst + 16u, (uint32_t)e->api);
    put_u32_le(dst + 20u, e->stage_mask);
    put_u64_le(dst + 24u, e->blob_offset);
    put_u32_le(dst + 32u, e->blob_size);
    put_u32_le(dst + 36u, e->blob_crc32);
    put_u64_le(dst + 40u, e->hit_count);
    put_u64_le(dst + 48u, e->last_access_seq);
    put_u64_le(dst + 56u, e->created_epoch);

    size_t tag_len = bounded_strlen(e->key.driver_tag, KIRA_SHADER_TAG_MAX - 1u);
    memcpy(dst + 64u, e->key.driver_tag, tag_len);

    size_t lbl_len = bounded_strlen(e->label, KIRA_SHADER_LABEL_MAX - 1u);
    memcpy(dst + 128u, e->label, lbl_len);
}

/*
 * Contract: deserialize_entry
 *   requires:   src != NULL (KIRA_INDEX_RECORD_SIZE readable bytes) && e != NULL.
 *   ensures:    decodes little-endian record into *e with NUL-terminated strings.
 *   terminates: always (constant-time).
 *   effects:    writes *e.
 */
static void deserialize_entry(const uint8_t *src, kira_shader_entry_t *e) {
    memset(e, 0, sizeof(*e));
    e->key.pipeline_hash  = get_u64_le(src + 0u);
    e->key.vendor_id      = get_u32_le(src + 8u);
    e->key.driver_version = get_u32_le(src + 12u);
    e->api                = (kira_shader_api_t)get_u32_le(src + 16u);
    e->stage_mask         = get_u32_le(src + 20u);
    e->blob_offset        = get_u64_le(src + 24u);
    e->blob_size          = get_u32_le(src + 32u);
    e->blob_crc32         = get_u32_le(src + 36u);
    e->hit_count          = get_u64_le(src + 40u);
    e->last_access_seq    = get_u64_le(src + 48u);
    e->created_epoch      = get_u64_le(src + 56u);

    memcpy(e->key.driver_tag, src + 64u, KIRA_SHADER_TAG_MAX - 1u);
    e->key.driver_tag[KIRA_SHADER_TAG_MAX - 1u] = '\0';

    memcpy(e->label, src + 128u, KIRA_SHADER_LABEL_MAX - 1u);
    e->label[KIRA_SHADER_LABEL_MAX - 1u] = '\0';
}

/*
 * Contract: kira_shader_cache_save
 *   requires:   cache != NULL && cache->initialized && is_safe_cache_path(path).
 *   ensures:    rejects path traversal (".."), leading '-', and symlinks (O_NOFOLLOW);
 *               writes CRC32-protected binary index atomically when temp path fits.
 *   terminates: always, in O(cache->count) time.
 *   effects:    creates/renames index file at path; temporary heap buffer freed before return.
 */
int kira_shader_cache_save(const kira_shader_cache_t *cache, const char *path) {
    if (!cache || !cache->initialized || !is_safe_cache_path(path)) {
        return -1;
    }

    if (cache->count > SIZE_MAX / KIRA_INDEX_RECORD_SIZE) {
        return -3;
    }
    size_t payload_bytes = cache->count * KIRA_INDEX_RECORD_SIZE;
    kira_huge_buf_t payload_buf = { 0 };
    uint8_t *payload = NULL;
    if (payload_bytes > 0u) {
        if (!kira_huge_alloc(payload_bytes, false, &payload_buf) ||
            !kira_huge_truss_buf_valid(&payload_buf, payload_bytes)) {
            kira_huge_free(&payload_buf);
            return -2;
        }
        payload = (uint8_t *)payload_buf.ptr;
        size_t i = 0u;
        for (int32_t cur = cache->lru_head; cur != -1; cur = cache->nodes[cur].next) {
            if (i >= cache->count) {
                kira_huge_free(&payload_buf);
                return -3;
            }
            serialize_entry(payload + (i * KIRA_INDEX_RECORD_SIZE),
                            &cache->nodes[cur].entry);
            i++;
        }
        if (i != cache->count) {
            kira_huge_free(&payload_buf);
            return -3;
        }
    }

    uint32_t crc = (payload_bytes > 0u) ? kira_shader_crc32(payload, payload_bytes) : 0u;

    uint8_t hdr[KIRA_INDEX_HEADER_SIZE];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr + 0u, KIRA_SHADER_INDEX_MAGIC, 4u);
    put_u32_le(hdr + 4u,  KIRA_SHADER_INDEX_VERSION);
    put_u32_le(hdr + 8u,  (uint32_t)cache->capacity);
    put_u32_le(hdr + 12u, (uint32_t)cache->count);
    put_u64_le(hdr + 16u, cache->max_bytes);
    put_u64_le(hdr + 24u, cache->access_seq);
    put_u64_le(hdr + 32u, cache->stats.hits);
    put_u64_le(hdr + 40u, cache->stats.misses);
    put_u64_le(hdr + 48u, cache->stats.evictions);
    put_u32_le(hdr + 56u, crc);
    put_u32_le(hdr + 60u, 0u);

    struct stat dst_st;
    if (lstat(path, &dst_st) == 0) {
        if (S_ISLNK(dst_st.st_mode) || !S_ISREG(dst_st.st_mode)) {
            kira_huge_free(&payload_buf);
            return -4;
        }
    } else if (errno != ENOENT) {
        kira_huge_free(&payload_buf);
        return -4;
    }

    char tmp_path[1024];
    int fd = -1;
    for (unsigned int attempt = 0u; attempt < 32u; ++attempt) {
        int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.%lu.%u.tmp",
                          path, (unsigned long)getpid(), attempt);
        if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
            kira_huge_free(&payload_buf);
            return -4;
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            kira_huge_free(&payload_buf);
            return -4;
        }
    }
    if (fd < 0) {
        kira_huge_free(&payload_buf);
        return -4;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        (void)unlink(tmp_path);
        kira_huge_free(&payload_buf);
        return -4;
    }

    int rc = 0;
    if (write_all_fd(fd, hdr, sizeof(hdr)) != 0) {
        rc = -5;
    } else if (payload_bytes > 0u &&
               write_all_fd(fd, payload, payload_bytes) != 0) {
        rc = -5;
    } else if (fsync(fd) != 0 && errno != EINVAL && errno != EROFS) {
        rc = -5;
    }

    if (close(fd) != 0 && rc == 0) {
        rc = -6;
    }
    if (rc == 0 && rename(tmp_path, path) != 0) {
        rc = -6;
    }
    if (rc != 0) {
        (void)unlink(tmp_path);
    }
    kira_huge_free(&payload_buf);
    return rc;
}

/*
 * Contract: kira_shader_cache_load
 *   requires:   cache != NULL && is_safe_cache_path(path).
 *   ensures:    opens path with O_NOFOLLOW, validates 64-byte header, exact file size,
 *               and CRC32 before staging; *cache is untouched on any error.
 *   terminates: always, in O(entry_cnt) time.
 *   effects:    reads file at path and replaces *cache on 0.
 */
int kira_shader_cache_load(kira_shader_cache_t *cache, const char *path) {
    if (!cache || !is_safe_cache_path(path)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -2;
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -2;
    }

    uint8_t hdr[KIRA_INDEX_HEADER_SIZE];
    if (read_exact_fd(fd, hdr, sizeof(hdr)) != 0) {
        close(fd);
        return -3;
    }

    if (memcmp(hdr, KIRA_SHADER_INDEX_MAGIC, 4u) != 0) {
        close(fd);
        return -4;
    }

    uint32_t version = get_u32_le(hdr + 4u);
    if (version != KIRA_SHADER_INDEX_VERSION) {
        close(fd);
        return -5;
    }

    uint32_t file_cap   = get_u32_le(hdr + 8u);
    uint32_t entry_cnt  = get_u32_le(hdr + 12u);
    uint64_t max_bytes  = clamp_max_bytes(get_u64_le(hdr + 16u));
    uint64_t access_seq = get_u64_le(hdr + 24u);
    uint64_t hits       = get_u64_le(hdr + 32u);
    uint64_t misses     = get_u64_le(hdr + 40u);
    uint64_t evictions  = get_u64_le(hdr + 48u);
    uint32_t saved_crc  = get_u32_le(hdr + 56u);
    uint32_t reserved   = get_u32_le(hdr + 60u);

    if (file_cap == 0u || file_cap > KIRA_SHADER_MAX_CAP ||
        entry_cnt > file_cap || reserved != 0u) {
        close(fd);
        return -6;
    }

    /* entry_cnt <= KIRA_SHADER_MAX_CAP (16384), so payload_bytes <= 6 MiB */
    size_t payload_bytes = (size_t)entry_cnt * KIRA_INDEX_RECORD_SIZE;
    if (st.st_size < 0 ||
        (uint64_t)st.st_size != (uint64_t)KIRA_INDEX_HEADER_SIZE + (uint64_t)payload_bytes) {
        close(fd);
        return -8;
    }

    kira_huge_buf_t payload_buf = { 0 };
    uint8_t *payload = NULL;
    if (payload_bytes > 0u) {
        if (!kira_huge_alloc(payload_bytes, false, &payload_buf) ||
            !kira_huge_truss_buf_valid(&payload_buf, payload_bytes)) {
            kira_huge_free(&payload_buf);
            close(fd);
            return -7;
        }
        payload = (uint8_t *)payload_buf.ptr;
        if (read_exact_fd(fd, payload, payload_bytes) != 0) {
            kira_huge_free(&payload_buf);
            close(fd);
            return -8;
        }
    }
    close(fd);

    uint32_t calc_crc = (payload_bytes > 0u) ? kira_shader_crc32(payload, payload_bytes) : 0u;
    if (calc_crc != saved_crc) {
        kira_huge_free(&payload_buf);
        return -9;
    }

    /* Build into a staging cache first so failure never corrupts *cache. */
    kira_shader_cache_t staged;
    int irc = kira_shader_cache_init(&staged, file_cap, max_bytes);
    if (irc != 0) {
        kira_huge_free(&payload_buf);
        return -10;
    }

    /* Records are stored MRU -> LRU; insert in reverse (LRU -> MRU) so the
     * resulting LRU chain matches the saved order identically. */
    for (uint32_t rev = entry_cnt; rev > 0u; --rev) {
        kira_shader_entry_t e;
        deserialize_entry(payload + ((size_t)(rev - 1u) * KIRA_INDEX_RECORD_SIZE), &e);
        uint64_t saved_seq = e.last_access_seq;
        if (kira_shader_cache_put(&staged, &e) != 0) {
            kira_shader_cache_destroy(&staged);
            kira_huge_free(&payload_buf);
            return -11;
        }
        /* Restore exact per-entry last_access_seq. */
        int32_t head_idx = staged.lru_head;
        if (head_idx != -1) {
            staged.nodes[head_idx].entry.last_access_seq = saved_seq;
        }
    }

    kira_huge_free(&payload_buf);

    if (staged.count != entry_cnt) {
        kira_shader_cache_destroy(&staged);
        return -11;
    }

    staged.access_seq = access_seq;
    staged.stats.hits = hits;
    staged.stats.misses = misses;
    staged.stats.lookups = (hits > UINT64_MAX - misses) ? UINT64_MAX : (hits + misses);
    staged.stats.evictions = evictions;
    staged.stats.inserts = entry_cnt;
    staged.stats.updates = 0u;
    staged.stats.invalidations = 0u;

    if (cache->initialized) {
        kira_shader_cache_destroy(cache);
    }
    *cache = staged;
    return 0;
}

/* ---------- Multi-API GPU ICD Policy & Merkle Shader Vault ---------- */

/*
 * Contract: sha256_rotr
 *   requires:   0 < n < 32.
 *   ensures:    rotates 32-bit word x right by n bits without UB.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static inline uint32_t sha256_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

/*
 * Contract: sha256_transform
 *   requires:   state != NULL && block != NULL.
 *   ensures:    performs one FIPS 180-4 SHA-256 compression step on state.
 *   terminates: always (64 fixed rounds).
 *   effects:    mutates state[0..7].
 */
static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    for (size_t i = 0u; i < 16u; ++i) {
        w[i] = ((uint32_t)block[i * 4u + 0u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8)  |
               ((uint32_t)block[i * 4u + 3u]);
    }
    for (size_t i = 16u; i < 64u; ++i) {
        uint32_t s0 = sha256_rotr(w[i - 15u], 7u) ^ sha256_rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
        uint32_t s1 = sha256_rotr(w[i - 2u], 17u) ^ sha256_rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];
    uint32_t f = state[5];
    uint32_t g = state[6];
    uint32_t h = state[7];

    for (size_t i = 0u; i < 64u; ++i) {
        uint32_t S1 = sha256_rotr(e, 6u) ^ sha256_rotr(e, 11u) ^ sha256_rotr(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + w[i];
        uint32_t S0 = sha256_rotr(a, 2u) ^ sha256_rotr(a, 13u) ^ sha256_rotr(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

/*
 * Contract: sha256_digest
 *   requires:   out != NULL; data != NULL when len > 0.
 *   ensures:    writes 32-byte SHA-256 digest of data[0..len-1] to out.
 *   terminates: always, in O(len) steps.
 *   effects:    writes out[0..31].
 */
static void sha256_digest(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    size_t off = 0u;
    while (len - off >= 64u) {
        sha256_transform(state, data + off);
        off += 64u;
    }

    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    size_t rem = len - off;
    if (rem > 0u) {
        memcpy(pad, data + off, rem);
    }
    pad[rem] = 0x80u;

    size_t pad_len = (rem < 56u) ? 64u : 128u;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (size_t i = 0u; i < 8u; ++i) {
        pad[pad_len - 1u - i] = (uint8_t)((bit_len >> (i * 8u)) & 0xffu);
    }

    sha256_transform(state, pad);
    if (pad_len == 128u) {
        sha256_transform(state, pad + 64u);
    }

    for (size_t i = 0u; i < 8u; ++i) {
        out[i * 4u + 0u] = (uint8_t)((state[i] >> 24) & 0xffu);
        out[i * 4u + 1u] = (uint8_t)((state[i] >> 16) & 0xffu);
        out[i * 4u + 2u] = (uint8_t)((state[i] >> 8)  & 0xffu);
        out[i * 4u + 3u] = (uint8_t)(state[i] & 0xffu);
    }
}

/*
 * Contract: is_valid_shader_api
 *   requires:   none.
 *   ensures:    returns true iff api is a known kira_shader_api_t enumerator.
 *   terminates: always (constant-time).
 *   effects:    none (pure).
 */
static bool is_valid_shader_api(kira_shader_api_t api) {
    int v = (int)api;
    return v >= (int)KIRA_SHADER_API_VULKAN && v <= (int)KIRA_SHADER_API_ZINK_GL;
}

/*
 * Contract: kira_shader_compute_vault_key
 *   requires:   out_key != NULL (32 writable bytes); api_origin is a valid shader API.
 *   ensures:    writes deterministic domain-separated SHA-256 vault key to out_key.
 *   terminates: always (fixed 48-byte SHA-256 compression).
 *   effects:    writes out_key[0..31] only.
 */
int kira_shader_compute_vault_key(uint32_t capsule_id,
                                  kira_shader_api_t api_origin,
                                  uint32_t vendor_id,
                                  uint32_t driver_ver,
                                  uint64_t spirv_hash,
                                  uint64_t pipeline_hash,
                                  uint8_t out_key[32]) {
    if (!out_key) {
        return -EINVAL;
    }
    memset(out_key, 0, 32u);
    if (!is_valid_shader_api(api_origin)) {
        return -EINVAL;
    }

    /* Domain-separated canonical 48-byte preimage:
     * [0..15]  16-byte domain tag "KIRA-MNSV-N100v1"
     * [16..19] capsule_id (LE)
     * [20..23] api_origin (LE)
     * [24..27] vendor_id (LE)
     * [28..31] driver_ver (LE)
     * [32..39] spirv_hash (LE)
     * [40..47] pipeline_hash (LE)
     */
    static const uint8_t domain_tag[16] = {
        'K', 'I', 'R', 'A', '-', 'M', 'N', 'S',
        'V', '-', 'N', '1', '0', '0', 'v', '1'
    };

    uint8_t preimage[48];
    memcpy(preimage, domain_tag, sizeof(domain_tag));
    put_u32_le(preimage + 16u, capsule_id);
    put_u32_le(preimage + 20u, (uint32_t)api_origin);
    put_u32_le(preimage + 24u, vendor_id);
    put_u32_le(preimage + 28u, driver_ver);
    put_u64_le(preimage + 32u, spirv_hash);
    put_u64_le(preimage + 40u, pipeline_hash);

    sha256_digest(preimage, sizeof(preimage), out_key);
    return 0;
}

/*
 * Contract: kira_shader_icd_policy_check
 *   requires:   pol != NULL with valid api_origin.
 *   ensures:    returns 0 iff software fallback is permitted when is_software_icd is true
 *               and requested_vram_mb <= pol->max_vram_mb; negative errno otherwise.
 *   terminates: always (constant-time, loop-free).
 *   effects:    none (pure).
 */
int kira_shader_icd_policy_check(const kira_icd_policy_t *pol,
                                 bool is_software_icd,
                                 uint32_t requested_vram_mb) {
    if (!pol || !is_valid_shader_api(pol->api_origin)) {
        return -EINVAL;
    }
    if (is_software_icd && !pol->allow_software_fallback) {
        return -EPERM;
    }
    if (requested_vram_mb > pol->max_vram_mb) {
        return -ENOMEM;
    }
    return 0;
}

/*
 * Contract: kira_shader_w32_selftest
 *   requires:   none.
 *   ensures:    returns 0 iff vault key isolation and ICD policy checks pass.
 *   terminates: always (fixed test sequence).
 *   effects:    none (stack-local only).
 */
int kira_shader_w32_selftest(void) {
    const uint32_t vendor_id = 0x1002u;
    const uint32_t driver_ver = 0x00240100u;
    const uint64_t spirv_hash = 0x9e3779b97f4a7c15ULL;
    const uint64_t pipeline_hash = 0xd6e8feb86659fd93ULL;

    uint8_t k_cap1_dxvk[32];
    uint8_t k_cap1_dxvk_dup[32];
    uint8_t k_cap2_dxvk[32];
    uint8_t k_cap1_metal[32];
    uint8_t k_cap1_android[32];
    uint8_t k_cap1_zink[32];

    if (kira_shader_compute_vault_key(1u, KIRA_SHADER_API_DXVK_D3D11, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      NULL) != -EINVAL) {
        return -1;
    }

    if (kira_shader_compute_vault_key(1u, KIRA_SHADER_API_DXVK_D3D11, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap1_dxvk) != 0 ||
        kira_shader_compute_vault_key(1u, KIRA_SHADER_API_DXVK_D3D11, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap1_dxvk_dup) != 0 ||
        kira_shader_compute_vault_key(2u, KIRA_SHADER_API_DXVK_D3D11, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap2_dxvk) != 0 ||
        kira_shader_compute_vault_key(1u, KIRA_SHADER_API_METAL_VK, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap1_metal) != 0 ||
        kira_shader_compute_vault_key(1u, KIRA_SHADER_API_ANDROID_VK, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap1_android) != 0 ||
        kira_shader_compute_vault_key(1u, KIRA_SHADER_API_ZINK_GL, vendor_id,
                                      driver_ver, spirv_hash, pipeline_hash,
                                      k_cap1_zink) != 0) {
        return -2;
    }

    /* Determinism check. */
    if (memcmp(k_cap1_dxvk, k_cap1_dxvk_dup, 32u) != 0) {
        return -3;
    }

    /* Cross-capsule isolation. */
    if (memcmp(k_cap1_dxvk, k_cap2_dxvk, 32u) == 0) {
        return -4;
    }

    /* Cross-API isolation: DXVK vs METAL_VK vs ANDROID_VK vs ZINK_GL. */
    if (memcmp(k_cap1_dxvk, k_cap1_metal, 32u) == 0 ||
        memcmp(k_cap1_dxvk, k_cap1_android, 32u) == 0 ||
        memcmp(k_cap1_metal, k_cap1_android, 32u) == 0 ||
        memcmp(k_cap1_dxvk, k_cap1_zink, 32u) == 0 ||
        memcmp(k_cap1_metal, k_cap1_zink, 32u) == 0 ||
        memcmp(k_cap1_android, k_cap1_zink, 32u) == 0) {
        return -5;
    }

    /* ICD policy enforcement: silent llvmpipe rejection and VRAM cap. */
    if (kira_shader_icd_policy_check(NULL, false, 256u) != -EINVAL) {
        return -6;
    }

    kira_icd_policy_t strict_pol = {
        .capsule_id = 1u,
        .api_origin = KIRA_SHADER_API_DXVK_D3D11,
        .vendor_id = vendor_id,
        .driver_ver = driver_ver,
        .allow_software_fallback = false,
        .max_vram_mb = 2048u
    };

    if (kira_shader_icd_policy_check(&strict_pol, true, 512u) != -EPERM) {
        return -7;
    }
    if (kira_shader_icd_policy_check(&strict_pol, false, 2048u) != 0) {
        return -8;
    }
    if (kira_shader_icd_policy_check(&strict_pol, false, 2049u) != -ENOMEM) {
        return -9;
    }

    kira_icd_policy_t sw_pol = strict_pol;
    sw_pol.allow_software_fallback = true;
    sw_pol.api_origin = KIRA_SHADER_API_ANDROID_VK;
    if (kira_shader_icd_policy_check(&sw_pol, true, 1024u) != 0) {
        return -10;
    }
    if (kira_shader_icd_policy_check(&sw_pol, true, 4096u) != -ENOMEM) {
        return -11;
    }

    if (kira_shader_cache_pressure_i8(NULL) != 127) {
        return -12;
    }

    return 0;
}
