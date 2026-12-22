#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "kira_trie_bind.h"

#include <stdbool.h>
#include <string.h>
#include <sys/mman.h>

/*
 * Contract: kira_trie_bind_module
 *   requires:   non-NULL trie/image buffer, symbol/imports, and output structs.
 *   ensures:    bounds-checked ULEB128/export-trie lookup with cycle detection
 *               and overflow-safe chained fixup rebase/bind patching.
 *   terminates: bounded by KIRA_TRIE_MAX_VISITED_NODES and image_len.
 *   effects:    updates output symbol/stats and caller-provided image_rw only.
 */

#ifndef MAP_ANONYMOUS
#  ifdef MAP_ANON
#    define MAP_ANONYMOUS MAP_ANON
#  else
#    define MAP_ANONYMOUS 0x20
#  endif
#endif

/*
 * Contract: read_le32
 *   requires:   p != NULL and points to >= 4 readable bytes.
 *   ensures:    returns little-endian uint32_t decoded from p[0..3].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/*
 * Contract: read_le64
 *   requires:   p != NULL and points to >= 8 readable bytes.
 *   ensures:    returns little-endian uint64_t decoded from p[0..7].
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4u) << 32);
}

/*
 * Contract: write_le32
 *   requires:   p != NULL and points to >= 4 writable bytes.
 *   ensures:    stores v in little-endian order into p[0..3].
 *   terminates: O(1)
 *   effects:    writes 4 bytes at p.
 */
static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

/*
 * Contract: write_le64
 *   requires:   p != NULL and points to >= 8 writable bytes.
 *   ensures:    stores v in little-endian order into p[0..7].
 *   terminates: O(1)
 *   effects:    writes 8 bytes at p.
 */
static void write_le64(uint8_t *p, uint64_t v) {
    write_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
    write_le32(p + 4u, (uint32_t)(v >> 32));
}

#define KIRA_TRUSS_APPLE_MAGIC 0x4B545241U
#define KIRA_TRUSS_APPLE_VER   1U
#define KIRA_TRUSS_DOM_TRIE    4U

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t domain;
    uint32_t item_count;
    uint64_t flags_mask;
    uint64_t digest_lo;
    uint64_t digest_hi;
} kira_truss_apple_proof_t;

/*
 * Contract: kira_trie_bind_emit_proof
 *   requires:   stats != NULL, out_proof != NULL.
 *   ensures:    emits a deterministic, replayable 128-bit digest proof record binding
 *               load_base, rebased, bound, and rejected fixup counts.
 *   terminates: O(1)
 *   effects:    writes *out_proof.
 */
static int kira_trie_bind_emit_proof(uint64_t load_base,
                                     const kira_chained_fixup_stats_t *stats,
                                     kira_truss_apple_proof_t *out_proof) {
    if (!stats || !out_proof) {
        return KIRA_TRIE_ERR_ARG;
    }
    memset(out_proof, 0, sizeof(*out_proof));
    uint64_t total_items = (uint64_t)stats->rebased + (uint64_t)stats->bound;
    uint64_t h_lo = 0xCBF29CE484222325ULL ^ load_base;
    uint64_t h_hi = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)stats->rebased << 32) ^ (uint64_t)stats->bound;
    h_lo = (h_lo ^ (uint64_t)stats->rebased) * 0x100000001B3ULL;
    h_lo = (h_lo ^ (uint64_t)stats->bound) * 0x100000001B3ULL;
    h_lo = (h_lo ^ (uint64_t)stats->rejected) * 0x100000001B3ULL;
    h_hi = (h_hi ^ h_lo) * 0xBF58476D1CE4E5B9ULL;
    h_hi ^= (h_hi >> 27);

    out_proof->magic      = KIRA_TRUSS_APPLE_MAGIC;
    out_proof->version    = KIRA_TRUSS_APPLE_VER;
    out_proof->domain     = KIRA_TRUSS_DOM_TRIE;
    out_proof->item_count = (total_items > UINT32_MAX) ? UINT32_MAX : (uint32_t)total_items;
    out_proof->flags_mask = ((uint64_t)stats->rejected << 32) | (load_base & 0xFFFFFFFFULL);
    out_proof->digest_lo  = h_lo;
    out_proof->digest_hi  = h_hi;
    return KIRA_TRIE_OK;
}

/*
 * Contract: kira_trie_bind_verify_proof
 *   requires:   stats != NULL, proof != NULL.
 *   ensures:    returns KIRA_TRIE_OK iff proof matches recomputed deterministic digest.
 *   terminates: O(1)
 *   effects:    none (pure)
 */
static int kira_trie_bind_verify_proof(uint64_t load_base,
                                       const kira_chained_fixup_stats_t *stats,
                                       const kira_truss_apple_proof_t *proof) {
    if (!stats || !proof) {
        return KIRA_TRIE_ERR_ARG;
    }
    if (proof->magic != KIRA_TRUSS_APPLE_MAGIC ||
        proof->version != KIRA_TRUSS_APPLE_VER ||
        proof->domain != KIRA_TRUSS_DOM_TRIE) {
        return KIRA_TRIE_ERR_FORMAT;
    }
    kira_truss_apple_proof_t expected;
    int rc = kira_trie_bind_emit_proof(load_base, stats, &expected);
    if (rc != KIRA_TRIE_OK) {
        return rc;
    }
    uint64_t diff = (expected.digest_lo ^ proof->digest_lo) |
                    (expected.digest_hi ^ proof->digest_hi) |
                    (uint64_t)(expected.item_count ^ proof->item_count);
    return (diff == 0ULL) ? KIRA_TRIE_OK : KIRA_TRIE_ERR_FORMAT;
}

/*
 * Contract: kira_trie_read_uleb128
 *   requires:   buf != NULL, pos != NULL, out != NULL.
 *   ensures:    on KIRA_TRIE_OK, *out holds the decoded uint64_t and *pos advances past it;
 *               rejects truncated buffers and >= 64-bit shift overflows.
 *   terminates: bounded by min(10, len - *pos).
 *   effects:    writes *pos and *out.
 */
int kira_trie_read_uleb128(const uint8_t *buf, size_t len, size_t *pos, uint64_t *out) {
    if (!buf || !pos || !out) {
        return KIRA_TRIE_ERR_ARG;
    }
    *out = 0u;
    if (*pos >= len) {
        return KIRA_TRIE_ERR_TRUNCATED;
    }

    size_t cur = *pos;
    uint64_t result = 0u;
    unsigned shift = 0u;

    while (cur < len) {
        uint8_t byte = buf[cur++];
        uint64_t low7 = (uint64_t)(byte & 0x7Fu);

        if (shift >= 64u) {
            return KIRA_TRIE_ERR_OVERFLOW;
        }
        if (shift == 63u && (low7 > 1u || (byte & 0x80u) != 0u)) {
            return KIRA_TRIE_ERR_OVERFLOW;
        }

        result |= (low7 << shift);
        if ((byte & 0x80u) == 0u) {
            *pos = cur;
            *out = result;
            return KIRA_TRIE_OK;
        }
        shift += 7u;
    }

    return KIRA_TRIE_ERR_TRUNCATED;
}

/*
 * Contract: has_visited
 *   requires:   visited != NULL || count == 0.
 *   ensures:    returns true iff offset is in visited[0..count-1].
 *   terminates: O(count) bounded by KIRA_TRIE_MAX_VISITED_NODES.
 *   effects:    none (pure)
 */
static bool has_visited(const size_t *visited, uint32_t count, size_t offset) {
    for (uint32_t i = 0u; i < count; i++) {
        if (visited[i] == offset) {
            return true;
        }
    }
    return false;
}

/*
 * Contract: kira_trie_lookup_symbol
 *   requires:   trie != NULL, symbol != NULL, out != NULL.
 *   ensures:    performs iterative bounded-depth Mach-O export trie lookup, rejecting cycles,
 *               out-of-bounds offsets, and truncated terminal records.
 *   terminates: bounded by KIRA_TRIE_MAX_VISITED_NODES (256) and trie_len.
 *   effects:    writes *out.
 */
int kira_trie_lookup_symbol(const uint8_t *trie, size_t trie_len,
                            const char *symbol, kira_trie_sym_t *out) {
    if (!trie || !symbol || !out) {
        return KIRA_TRIE_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    if (trie_len == 0u) {
        return KIRA_TRIE_ERR_TRUNCATED;
    }

    size_t sym_len = strlen(symbol);
    size_t sym_pos = 0u;
    size_t node_off = 0u;
    _Static_assert(sizeof(size_t) * KIRA_TRIE_MAX_VISITED_NODES < 65536u,
                   "trie visited stack frame must stay under 64 KiB");
    size_t visited[KIRA_TRIE_MAX_VISITED_NODES];
    uint32_t visited_count = 0u;

    for (;;) {
        if (node_off >= trie_len) {
            return KIRA_TRIE_ERR_BOUNDS;
        }
        if (has_visited(visited, visited_count, node_off)) {
            return KIRA_TRIE_ERR_CYCLE;
        }
        if (visited_count >= KIRA_TRIE_MAX_VISITED_NODES) {
            return KIRA_TRIE_ERR_CYCLE;
        }
        visited[visited_count++] = node_off;

        size_t cur = node_off;
        uint64_t term_size = 0u;
        int rc = kira_trie_read_uleb128(trie, trie_len, &cur, &term_size);
        if (rc != KIRA_TRIE_OK) {
            return rc;
        }
        if (term_size > (uint64_t)(trie_len - cur)) {
            return KIRA_TRIE_ERR_TRUNCATED;
        }

        size_t term_start = cur;
        size_t term_end = cur + (size_t)term_size;

        if (sym_pos == sym_len) {
            if (term_size == 0u) {
                out->found = 0;
                return KIRA_TRIE_OK;
            }

            size_t tpos = term_start;
            uint64_t flags = 0u;
            rc = kira_trie_read_uleb128(trie, term_end, &tpos, &flags);
            if (rc != KIRA_TRIE_OK) {
                return rc;
            }

            uint64_t address = 0u;
            uint64_t other = 0u;

            if ((flags & KIRA_TRIE_EXPORT_REEXPORT) != 0u) {
                rc = kira_trie_read_uleb128(trie, term_end, &tpos, &other);
                if (rc != KIRA_TRIE_OK) {
                    return rc;
                }
                if (tpos < term_end) {
                    bool nul_found = false;
                    while (tpos < term_end) {
                        if (trie[tpos++] == 0u) {
                            nul_found = true;
                            break;
                        }
                    }
                    if (!nul_found) {
                        return KIRA_TRIE_ERR_TRUNCATED;
                    }
                }
            } else if ((flags & KIRA_TRIE_EXPORT_STUB_AND_RESOLVER) != 0u) {
                rc = kira_trie_read_uleb128(trie, term_end, &tpos, &address);
                if (rc != KIRA_TRIE_OK) {
                    return rc;
                }
                rc = kira_trie_read_uleb128(trie, term_end, &tpos, &other);
                if (rc != KIRA_TRIE_OK) {
                    return rc;
                }
            } else {
                rc = kira_trie_read_uleb128(trie, term_end, &tpos, &address);
                if (rc != KIRA_TRIE_OK) {
                    return rc;
                }
            }

            out->flags = flags;
            out->address = address;
            out->other = other;
            out->found = 1;
            return KIRA_TRIE_OK;
        }

        cur = term_end;
        if (cur >= trie_len) {
            return KIRA_TRIE_ERR_TRUNCATED;
        }

        uint8_t child_count = trie[cur++];
        bool matched = false;
        size_t next_node = 0u;
        size_t matched_len = 0u;

        for (uint8_t i = 0u; i < child_count; i++) {
            size_t label_start = cur;
            while (cur < trie_len && trie[cur] != 0u) {
                cur++;
            }
            if (cur >= trie_len) {
                return KIRA_TRIE_ERR_TRUNCATED;
            }
            size_t label_len = cur - label_start;
            cur++; /* skip NUL terminator */

            uint64_t child_off = 0u;
            rc = kira_trie_read_uleb128(trie, trie_len, &cur, &child_off);
            if (rc != KIRA_TRIE_OK) {
                return rc;
            }
            if (child_off >= (uint64_t)trie_len) {
                return KIRA_TRIE_ERR_BOUNDS;
            }
            if (label_len == 0u) {
                if (has_visited(visited, visited_count, (size_t)child_off)) {
                    return KIRA_TRIE_ERR_CYCLE;
                }
                return KIRA_TRIE_ERR_FORMAT;
            }

            if (!matched && label_len <= (sym_len - sym_pos) &&
                memcmp(trie + label_start, symbol + sym_pos, label_len) == 0) {
                matched = true;
                next_node = (size_t)child_off;
                matched_len = label_len;
                break;
            }
        }

        if (!matched) {
            out->found = 0;
            return KIRA_TRIE_OK;
        }

        sym_pos += matched_len;
        node_off = next_node;
    }
}

/*
 * Contract: kira_chained_apply_fixups
 * requires: image_rw != NULL && image_len >= 8 && (import_count == 0 || imports != NULL)
 * ensures: walks bounded 4-byte-stride chained fixups from page_start_offset, patching in place or failing closed
 * terminates: strictly bounded by remaining bytes in image_rw (step >= 8 bytes per iteration)
 * effects: mutates 8-byte fixup slots in image_rw and updates *stats if non-NULL
 */
int kira_chained_apply_fixups(uint8_t *image_rw, size_t image_len,
                              uint64_t load_base,
                              const uint64_t *imports, uint32_t import_count,
                              uint32_t page_start_offset,
                              kira_chained_fixup_stats_t *stats) {
    if (stats) {
        memset(stats, 0, sizeof(*stats));
    }
    if (!image_rw || image_len < 8u || (import_count > 0u && !imports)) {
        return KIRA_TRIE_ERR_ARG;
    }
    if ((page_start_offset & 7u) != 0u) {
        if (stats) {
            stats->rejected++;
        }
        return KIRA_TRIE_ERR_ALIGN;
    }
    if ((size_t)page_start_offset > image_len - 8u) {
        if (stats) {
            stats->rejected++;
        }
        return KIRA_TRIE_ERR_BOUNDS;
    }

    size_t off = (size_t)page_start_offset;
    for (;;) {
        uint64_t raw = read_le64(image_rw + off);
        uint64_t is_bind = (raw >> 63) & 1ULL;
        uint64_t next = (raw >> 51) & 0xFFFULL;

        if (is_bind == 0ULL) {
            uint64_t target = raw & 0x0000000FFFFFFFFFULL;
            uint64_t high8 = (raw >> 36) & 0xFFULL;
            uint64_t reserved = (raw >> 44) & 0x7FULL;

            if (reserved != 0ULL) {
                if (stats) {
                    stats->rejected++;
                }
                return KIRA_TRIE_ERR_FORMAT;
            }
            if (load_base > UINT64_MAX - target) {
                if (stats) {
                    stats->rejected++;
                }
                return KIRA_TRIE_ERR_OVERFLOW;
            }

            uint64_t resolved = (load_base + target) | (high8 << 56);
            write_le64(image_rw + off, resolved);
            if (stats) {
                stats->rebased++;
            }
        } else {
            uint64_t ordinal = raw & 0xFFFFFFULL;
            uint64_t addend = (raw >> 24) & 0xFFULL;
            uint64_t reserved = (raw >> 32) & 0x7FFFFULL;

            if (reserved != 0ULL) {
                if (stats) {
                    stats->rejected++;
                }
                return KIRA_TRIE_ERR_FORMAT;
            }
            if (ordinal >= (uint64_t)import_count) {
                if (stats) {
                    stats->rejected++;
                }
                return KIRA_TRIE_ERR_IMPORT;
            }

            uint64_t sym_addr = imports[ordinal];
            if (sym_addr > UINT64_MAX - addend) {
                if (stats) {
                    stats->rejected++;
                }
                return KIRA_TRIE_ERR_OVERFLOW;
            }

            uint64_t resolved = sym_addr + addend;
            write_le64(image_rw + off, resolved);
            if (stats) {
                stats->bound++;
            }
        }

        if (next == 0ULL) {
            break;
        }

        size_t step = (size_t)(next * 4ULL);
        if (step < 8u || (step & 3u) != 0u) {
            if (stats) {
                stats->rejected++;
            }
            return KIRA_TRIE_ERR_ALIGN;
        }
        if (step > image_len - 8u - off) {
            if (stats) {
                stats->rejected++;
            }
            return KIRA_TRIE_ERR_BOUNDS;
        }
        off += step;
    }

    return KIRA_TRIE_OK;
}

/*
 * Contract: kira_trie_bind_selftest
 *   requires:   none
 *   ensures:    returns KIRA_TRIE_OK iff ULEB128, trie lookup, stride-4 chained fixups,
 *               and deterministic proof emit/verify/tamper gates all pass.
 *   terminates: bounded
 *   effects:    allocates and unmaps temporary RW/RO test pages
 */
int kira_trie_bind_selftest(void) {
    /* 1. ULEB128 decode + 64-bit shift overflow gate */
    const uint8_t uleb_ok[3] = { 0xE5u, 0x8Eu, 0x26u }; /* 624485 */
    size_t pos = 0u;
    uint64_t val = 0u;
    if (kira_trie_read_uleb128(uleb_ok, sizeof(uleb_ok), &pos, &val) != KIRA_TRIE_OK ||
        val != 624485ULL || pos != 3u) {
        return -1;
    }

    const uint8_t uleb_ovf[10] = {
        0x80u, 0x80u, 0x80u, 0x80u, 0x80u,
        0x80u, 0x80u, 0x80u, 0x80u, 0x02u
    };
    pos = 0u;
    if (kira_trie_read_uleb128(uleb_ovf, sizeof(uleb_ovf), &pos, &val) != KIRA_TRIE_ERR_OVERFLOW) {
        return -2;
    }

    /* 2. Export trie lookup (valid symbol + missing symbol + cycle rejection) */
    const uint8_t trie[48] = {
        /* [0..4]   Node 0: root -> "_" -> 5 */
        0x00u, 0x01u, '_', '\0', 5u,
        /* [5..18]  Node 1: "_" -> "ma" -> 19, "printf" -> 41 */
        0x00u, 0x02u, 'm', 'a', '\0', 19u, 'p', 'r', 'i', 'n', 't', 'f', '\0', 41u,
        /* [19..30] Node 2: "_ma" -> "in" -> 31, "lloc" -> 36 */
        0x00u, 0x02u, 'i', 'n', '\0', 31u, 'l', 'l', 'o', 'c', '\0', 36u,
        /* [31..35] Node 3: "_main" -> flags=0x00, addr=0x1000 */
        0x03u, 0x00u, 0x80u, 0x20u, 0x00u,
        /* [36..40] Node 4: "_malloc" -> flags=REEXPORT(0x08), ordinal=2, name="" */
        0x03u, 0x08u, 0x02u, 0x00u, 0x00u,
        /* [41..47] Node 5: "_printf" -> flags=STUB_AND_RESOLVER(0x10), stub=0x2000, res=0x2100 */
        0x05u, 0x10u, 0x80u, 0x40u, 0x80u, 0x42u, 0x00u
    };

    kira_trie_sym_t sym;
    if (kira_trie_lookup_symbol(trie, sizeof(trie), "_main", &sym) != KIRA_TRIE_OK ||
        sym.found != 1 || sym.flags != 0ULL || sym.address != 0x1000ULL) {
        return -3;
    }
    if (kira_trie_lookup_symbol(trie, sizeof(trie), "_missing", &sym) != KIRA_TRIE_OK ||
        sym.found != 0) {
        return -4;
    }

    const uint8_t cycle_trie[5] = { 0x00u, 0x01u, 'a', '\0', 0u };
    if (kira_trie_lookup_symbol(cycle_trie, sizeof(cycle_trie), "aa", &sym) != KIRA_TRIE_ERR_CYCLE) {
        return -5;
    }

    /* 3. LIVE Hard Execution Gate: mmap(RW) -> apply chained fixups -> mprotect(RO) -> verify -> munmap */
    const size_t page_sz = 4096u;
    void *page = mmap(NULL, page_sz, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        return KIRA_TRIE_ERR_MMAP;
    }

    uint8_t *img = (uint8_t *)page;
    memset(img, 0, page_sz);

    const uint64_t load_base = 0x100000000ULL;
    const uint64_t imports[2] = { 0x7FFF20001000ULL, 0x7FFF20002000ULL };

    /* Slot 0 @ 0: rebase target=0x1234, high8=0x00, next=2 (8 bytes -> offset 8) */
    write_le64(img + 0u,  KIRA_CHAINED_ENCODE_REBASE(0x1234ULL, 0x00u, 2u));
    /* Slot 1 @ 8: bind ordinal=0, addend=0x10, next=2 (8 bytes -> offset 16) */
    write_le64(img + 8u,  KIRA_CHAINED_ENCODE_BIND(0u, 0x10u, 2u));
    /* Slot 2 @ 16: rebase target=0x5678, high8=0xAB, next=0 (end of chain) */
    write_le64(img + 16u, KIRA_CHAINED_ENCODE_REBASE(0x5678ULL, 0xABu, 0u));

    kira_chained_fixup_stats_t stats;
    int rc = kira_chained_apply_fixups(img, page_sz, load_base, imports, 2u, 0u, &stats);
    if (rc != KIRA_TRIE_OK || stats.rebased != 2u || stats.bound != 1u || stats.rejected != 0u) {
        (void)munmap(page, page_sz);
        return -6;
    }

    if (mprotect(page, page_sz, PROT_READ) != 0) {
        (void)munmap(page, page_sz);
        return KIRA_TRIE_ERR_MMAP;
    }

    const uint8_t *ro = (const uint8_t *)page;
    uint64_t p0 = read_le64(ro + 0u);
    uint64_t p1 = read_le64(ro + 8u);
    uint64_t p2 = read_le64(ro + 16u);

    if (munmap(page, page_sz) != 0) {
        return KIRA_TRIE_ERR_MMAP;
    }

    if (p0 != 0x100001234ULL ||
        p1 != 0x7FFF20001010ULL ||
        p2 != 0xAB00000100005678ULL) {
        return -7;
    }

    /* 4. Stride-4 chained fixup test (next=3 -> 12-byte step) + deterministic proof */
    uint8_t stride4_buf[64];
    memset(stride4_buf, 0, sizeof(stride4_buf));
    write_le64(stride4_buf + 0u,  KIRA_CHAINED_ENCODE_REBASE(0x2000ULL, 0x00u, 3u));
    write_le64(stride4_buf + 12u, KIRA_CHAINED_ENCODE_BIND(1u, 0x04u, 0u));
    kira_chained_fixup_stats_t s4_stats;
    if (kira_chained_apply_fixups(stride4_buf, sizeof(stride4_buf), load_base,
                                  imports, 2u, 0u, &s4_stats) != KIRA_TRIE_OK ||
        s4_stats.rebased != 1u || s4_stats.bound != 1u ||
        read_le64(stride4_buf + 0u) != 0x100002000ULL ||
        read_le64(stride4_buf + 12u) != 0x7FFF20002004ULL) {
        return -8;
    }

    kira_truss_apple_proof_t proof;
    if (kira_trie_bind_emit_proof(load_base, &s4_stats, &proof) != KIRA_TRIE_OK ||
        kira_trie_bind_verify_proof(load_base, &s4_stats, &proof) != KIRA_TRIE_OK) {
        return -9;
    }
    proof.digest_lo ^= 1ULL;
    if (kira_trie_bind_verify_proof(load_base, &s4_stats, &proof) != KIRA_TRIE_ERR_FORMAT) {
        return -10;
    }

    return KIRA_TRIE_OK;
}
