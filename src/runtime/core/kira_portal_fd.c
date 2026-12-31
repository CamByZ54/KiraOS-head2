#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "kira_portal_fd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define KIRA_HAVE_LINUX_OPENAT2_H 1
#endif
#endif

#ifndef KIRA_HAVE_LINUX_OPENAT2_H
struct open_how {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};
#endif

#ifndef RESOLVE_NO_XDEV
#define RESOLVE_NO_XDEV 0x01ULL
#endif

#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02ULL
#endif

#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04ULL
#endif

#ifndef RESOLVE_BENEATH
#define RESOLVE_BENEATH 0x08ULL
#endif

#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#ifndef MSG_CMSG_CLOEXEC
#define MSG_CMSG_CLOEXEC 0x40000000
#endif

#ifndef NAME_MAX
#define NAME_MAX 255
#endif

#define KIRA_PORTAL_WIRE_MAGIC        0x4B504644U /* "KPFD" */
#define KIRA_PICKER_STATE_MAGIC       0x4B504252U /* "KPBR" */
#define KIRA_PORTAL_STACK_FRAME_LIMIT 65536U
#define KIRA_PORTAL_MAX_DEPTH         64U

typedef struct {
    uint32_t magic;
    uint32_t ttl_sec;
    uint8_t  writable;
    uint8_t  reserved[3];
} kira_portal_wire_msg_t;

_Static_assert(sizeof(kira_portal_wire_msg_t) == 12U, "kira_portal_wire_msg_t == 12B");
_Static_assert(sizeof(kira_portal_wire_msg_t) < (size_t)KIRA_PORTAL_STACK_FRAME_LIMIT,
               "wire msg << 64 KiB");
_Static_assert((size_t)(NAME_MAX + 1U) <= 1024U, "path component buffer << 64 KiB");
_Static_assert(sizeof(kira_portal_secctx_req_t) + CMSG_SPACE(sizeof(int) * 4) + 256U <
                   KIRA_PORTAL_STACK_FRAME_LIMIT,
               "secctx stack frame < 64 KiB");
_Static_assert(sizeof(kira_portal_wire_msg_t) <= (size_t)SSIZE_MAX,
               "wire msg fits ssize_t");
_Static_assert(sizeof(kira_portal_secctx_req_t) <= (size_t)SSIZE_MAX,
               "secctx req fits ssize_t");

#define KIRA_L3_BTREE_MAGIC       0x494E4458U /* "INDX" */
#define KIRA_L3_BTREE_ORDER       16U
#define KIRA_L3_FS_ANOMALY_BLOCK  64

typedef struct {
    uint64_t vcn;
    uint64_t lcn;
    uint32_t cluster_count;
    uint32_t cow_flags;
} kira_l3_mcb_run_t;

_Static_assert(sizeof(kira_l3_mcb_run_t) == 24U, "kira_l3_mcb_run_t == 24B");

typedef struct {
    uint32_t          magic;
    uint16_t          level;
    uint16_t          key_count;
    uint64_t          lsn;
    uint32_t          cow_refcnt;
    uint32_t          crc32c;
    kira_l3_mcb_run_t runs[KIRA_L3_BTREE_ORDER];
    uint64_t          children[13];
} kira_l3_btree_node_t;

_Static_assert(sizeof(kira_l3_btree_node_t) == 512U, "kira_l3_btree_node_t == 512B");

typedef struct {
    uint64_t lsn;
    uint64_t timestamp_ns;
    uint64_t file_id;
    uint32_t reason_flags;
    uint32_t page_order_bytes;
    uint32_t uid;
    uint32_t prev_crc32c;
    int8_t   anomaly_i8;
    uint8_t  pad[19];
    uint32_t crc32c;
} kira_l3_usn_event_t;

_Static_assert(sizeof(kira_l3_usn_event_t) == 64U, "kira_l3_usn_event_t == 64B");

typedef struct {
    uint32_t        magic;
    uint32_t        initialized;
    kira_huge_buf_t arena;
    uint64_t        prng_seq;
    uint64_t        usn_seq;
    uint32_t        symlink_hits;
    uint32_t        traversal_hits;
    uint32_t        uid_mismatch_hits;
    uint32_t        tmpfile_failures;
    uint32_t        cmsg_trunc_hits;
} kira_picker_global_state_t;

/* Non-zero initialized so the module contributes 0 B to .bss. */
static kira_picker_global_state_t g_picker_state = {
    .magic = KIRA_PICKER_STATE_MAGIC,
    .initialized = 0U,
    .arena = { NULL, 0U, false },
    .prng_seq = 0x9E3779B97F4A7C15ULL,
    .usn_seq = 1ULL,
    .symlink_hits = 0U,
    .traversal_hits = 0U,
    .uid_mismatch_hits = 0U,
    .tmpfile_failures = 0U,
    .cmsg_trunc_hits = 0U
};

static kira_l3_fs_journal_t g_portal_audit = {
    .node_arena = { NULL, 0U, false },
    .usn_arena = { NULL, 0U, false },
    .node_cap = 0U,
    .node_used = 0U,
    .usn_cap = 0U,
    .usn_head = 0U,
    .next_lsn = 1ULL,
    .page_order_bytes = 4096U,
    .magic = 0U
};

/*
 * Truss contract (0-float INT8 FS anomaly gate):
 *   requires:   true.
 *   ensures:    returns deterministic INT8 anomaly score in [0, 127];
 *               >= 64 triggers fail-closed blocking of broker URI minting.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    reads g_picker_state.cmsg_trunc_hits (no mutation).
 */
static int8_t kira_l3_score_fs_anomaly_i8(uint32_t symlink_hits,
                                          uint32_t traversal_hits,
                                          uint32_t uid_mismatch_hits,
                                          uint32_t tmpfile_failures) {
    uint32_t cmsg_hits = g_picker_state.cmsg_trunc_hits;
    uint32_t s = (symlink_hits > 4U ? 4U : symlink_hits) * 16U +
                 (traversal_hits > 4U ? 4U : traversal_hits) * 16U +
                 (uid_mismatch_hits > 4U ? 4U : uid_mismatch_hits) * 16U +
                 (tmpfile_failures > 4U ? 4U : tmpfile_failures) * 16U +
                 (cmsg_hits > 4U ? 4U : cmsg_hits) * 16U;
    if (s > 127U) {
        s = 127U;
    }
    return (int8_t)s;
}

/*
 * Truss contract (saturating u32 counter increment):
 *   requires:   counter != NULL.
 *   ensures:    increments *counter by 1 if < UINT32_MAX; never wraps.
 *   terminates: always (O(1)).
 *   effects:    mutates *counter.
 */
static inline void kira_l3_sat_inc_u32(uint32_t *counter) {
    if (counter != NULL && *counter < UINT32_MAX) {
        (*counter)++;
    }
}

/*
 * Truss contract (0-float INT8 LSM anomaly block predicate):
 *   requires:   true.
 *   ensures:    returns 1 iff current INT8 FS anomaly score >= KIRA_L3_FS_ANOMALY_BLOCK, else 0.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    reads g_picker_state anomaly counters (no mutation).
 */
static inline int kira_l3_fs_anomaly_blocked(void) {
    return (kira_l3_score_fs_anomaly_i8(g_picker_state.symlink_hits,
                                         g_picker_state.traversal_hits,
                                         g_picker_state.uid_mismatch_hits,
                                         g_picker_state.tmpfile_failures) >=
            KIRA_L3_FS_ANOMALY_BLOCK)
               ? 1
               : 0;
}

/*
 * Truss contract (ISO C11 CRC32C):
 *   requires:   len == 0 || data != NULL.
 *   ensures:    returns Castagnoli CRC32C checksum over data[0..len).
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static uint32_t kira_l3_crc32c(uint32_t seed, const void *data, size_t len) {
    static const uint32_t kCrc32cTable[256] = {
        0x00000000U, 0xF26B8303U, 0xE13B70F7U, 0x1350F3F4U,
        0xC79A971FU, 0x35F1141CU, 0x26A1E7E8U, 0xD4CA64EBU,
        0x8AD958CFU, 0x78B2DBCCU, 0x6BE22838U, 0x9989AB3BU,
        0x4D43CFD0U, 0xBF284CD3U, 0xAC78BF27U, 0x5E133C24U,
        0x105EC76FU, 0xE235446CU, 0xF165B798U, 0x030E349BU,
        0xD7C45070U, 0x25AFD373U, 0x36FF2087U, 0xC494A384U,
        0x9A879FA0U, 0x68EC1CA3U, 0x7BBCEF57U, 0x89D76C54U,
        0x5D1D08BFU, 0xAF768BBCU, 0xBC267848U, 0x4E4DFB4BU,
        0x20BD8EDEU, 0xD2D60DDDU, 0xC186FE29U, 0x33ED7D2AU,
        0xE72719C1U, 0x154C9AC2U, 0x061C6936U, 0xF477EA35U,
        0xAA64D611U, 0x580F5512U, 0x4B5FA6E6U, 0xB93425E5U,
        0x6DFE410EU, 0x9F95C20DU, 0x8CC531F9U, 0x7EAEB2FAU,
        0x30E349B1U, 0xC288CAB2U, 0xD1D83946U, 0x23B3BA45U,
        0xF779DEAEU, 0x05125DADU, 0x1642AE59U, 0xE4292D5AU,
        0xBA3A117EU, 0x4851927DU, 0x5B016189U, 0xA96AE28AU,
        0x7DA08661U, 0x8FCB0562U, 0x9C9BF696U, 0x6EF07595U,
        0x417B1DBCU, 0xB3109EBFU, 0xA0406D4BU, 0x522BEE48U,
        0x86E18AA3U, 0x748A09A0U, 0x67DAFA54U, 0x95B17957U,
        0xCBA24573U, 0x39C9C670U, 0x2A993584U, 0xD8F2B687U,
        0x0C38D26CU, 0xFE53516FU, 0xED03A29BU, 0x1F682198U,
        0x5125DAD3U, 0xA34E59D0U, 0xB01EAA24U, 0x42752927U,
        0x96BF4DCCU, 0x64D4CECFU, 0x77843D3BU, 0x85EFBE38U,
        0xDBFC821CU, 0x2997011FU, 0x3AC7F2EBU, 0xC8AC71E8U,
        0x1C661503U, 0xEE0D9600U, 0xFD5D65F4U, 0x0F36E6F7U,
        0x61C69362U, 0x93AD1061U, 0x80FDE395U, 0x72966096U,
        0xA65C047DU, 0x5437877EU, 0x4767748AU, 0xB50CF789U,
        0xEB1FCBADU, 0x197448AEU, 0x0A24BB5AU, 0xF84F3859U,
        0x2C855CB2U, 0xDEEEDFB1U, 0xCDBE2C45U, 0x3FD5AF46U,
        0x7198540DU, 0x83F3D70EU, 0x90A324FAU, 0x62C8A7F9U,
        0xB602C312U, 0x44694011U, 0x5739B3E5U, 0xA55230E6U,
        0xFB410CC2U, 0x092A8FC1U, 0x1A7A7C35U, 0xE811FF36U,
        0x3CDB9BDDU, 0xCEB018DEU, 0xDDE0EB2AU, 0x2F8B6829U,
        0x82F63B78U, 0x709DB87BU, 0x63CD4B8FU, 0x91A6C88CU,
        0x456CAC67U, 0xB7072F64U, 0xA457DC90U, 0x563C5F93U,
        0x082F63B7U, 0xFA44E0B4U, 0xE9141340U, 0x1B7F9043U,
        0xCFB5F4A8U, 0x3DDE77ABU, 0x2E8E845FU, 0xDCE5075CU,
        0x92A8FC17U, 0x60C37F14U, 0x73938CE0U, 0x81F80FE3U,
        0x55326B08U, 0xA759E80BU, 0xB4091BFFU, 0x466298FCU,
        0x1871A4D8U, 0xEA1A27DBU, 0xF94AD42FU, 0x0B21572CU,
        0xDFEB33C7U, 0x2D80B0C4U, 0x3ED04330U, 0xCCBBC033U,
        0xA24BB5A6U, 0x502036A5U, 0x4370C551U, 0xB11B4652U,
        0x65D122B9U, 0x97BAA1BAU, 0x84EA524EU, 0x7681D14DU,
        0x2892ED69U, 0xDAF96E6AU, 0xC9A99D9EU, 0x3BC21E9DU,
        0xEF087A76U, 0x1D63F975U, 0x0E330A81U, 0xFC588982U,
        0xB21572C9U, 0x407EF1CAU, 0x532E023EU, 0xA145813DU,
        0x758FE5D6U, 0x87E466D5U, 0x94B49521U, 0x66DF1622U,
        0x38CC2A06U, 0xCAA7A905U, 0xD9F75AF1U, 0x2B9CD9F2U,
        0xFF56BD19U, 0x0D3D3E1AU, 0x1E6DCDEEU, 0xEC064EEDU,
        0xC38D26C4U, 0x31E6A5C7U, 0x22B65633U, 0xD0DDD530U,
        0x0417B1DBU, 0xF67C32D8U, 0xE52CC12CU, 0x1747422FU,
        0x49547E0BU, 0xBB3FFD08U, 0xA86F0EFCU, 0x5A048DFFU,
        0x8ECEE914U, 0x7CA56A17U, 0x6FF599E3U, 0x9D9E1AE0U,
        0xD3D3E1ABU, 0x21B862A8U, 0x32E8915CU, 0xC083125FU,
        0x144976B4U, 0xE622F5B7U, 0xF5720643U, 0x07198540U,
        0x590AB964U, 0xAB613A67U, 0xB831C993U, 0x4A5A4A90U,
        0x9E902E7BU, 0x6CFBAD78U, 0x7FAB5E8CU, 0x8DC0DD8FU,
        0xE330A81AU, 0x115B2B19U, 0x020BD8EDU, 0xF0605BEEU,
        0x24AA3F05U, 0xD6C1BC06U, 0xC5914FF2U, 0x37FACCF1U,
        0x69E9F0D5U, 0x9B8273D6U, 0x88D28022U, 0x7AB90321U,
        0xAE7367CAU, 0x5C18E4C9U, 0x4F48173DU, 0xBD23943EU,
        0xF36E6F75U, 0x0105EC76U, 0x12551F82U, 0xE03E9C81U,
        0x34F4F86AU, 0xC69F7B69U, 0xD5CF889DU, 0x27A40B9EU,
        0x79B737BAU, 0x8BDCB4B9U, 0x988C474DU, 0x6AE7C44EU,
        0xBE2DA0A5U, 0x4C4623A6U, 0x5F16D052U, 0xAD7D5351U
    };
    if (len > 0U && data == NULL) {
        return 0U;
    }
    uint32_t crc = ~seed;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0U; i < len; ++i) {
        crc = (crc >> 8) ^ kCrc32cTable[(crc ^ p[i]) & 0xFFU];
    }
    return ~crc;
}

/*
 * Truss contract:
 *   requires:   j != NULL.
 *   ensures:    frees 2 MiB HugePage node_arena and usn_arena and zeroes *j.
 *   terminates: always (O(1)).
 *   effects:    unmaps arenas and clears *j.
 */
void kira_l3_fs_journal_destroy(kira_l3_fs_journal_t *j) {
    if (j == NULL) {
        return;
    }
    kira_huge_free(&j->node_arena);
    kira_huge_free(&j->usn_arena);
    memset(j, 0, sizeof(*j));
}

/*
 * Truss contract:
 *   requires:   j != NULL.
 *   ensures:    allocates >= 2 MiB HugePage node_arena (512 B INDX nodes) and
 *               usn_arena (64 B USN events) with page-order parity and uncapped multi-MiB sizing.
 *   terminates: always (O(1)).
 *   effects:    allocates HugePage arenas and writes *j.
 */
int kira_l3_fs_journal_init(kira_l3_fs_journal_t *j, size_t min_nodes) {
    if (j == NULL) {
        return -EINVAL;
    }
    memset(j, 0, sizeof(*j));
    size_t node_bytes = KIRA_HUGEPAGE_SIZE;
    if (min_nodes > 0U) {
        if (min_nodes > SIZE_MAX / sizeof(kira_l3_btree_node_t)) {
            return -EOVERFLOW;
        }
        size_t req = min_nodes * sizeof(kira_l3_btree_node_t);
        if (req > node_bytes) {
            node_bytes = req;
        }
    }
    if (!kira_huge_alloc_tier(node_bytes, KIRA_HUGE_TIER_2M, true, &j->node_arena) ||
        !kira_huge_truss_buf_valid(&j->node_arena, node_bytes)) {
        kira_l3_fs_journal_destroy(j);
        return -ENOMEM;
    }
    if (!kira_huge_alloc_tier(KIRA_HUGEPAGE_SIZE, KIRA_HUGE_TIER_2M, true, &j->usn_arena) ||
        !kira_huge_truss_buf_valid(&j->usn_arena, KIRA_HUGEPAGE_SIZE)) {
        kira_l3_fs_journal_destroy(j);
        return -ENOMEM;
    }
    long psize = sysconf(_SC_PAGESIZE);
    j->page_order_bytes = (psize > 0 && psize <= (long)UINT32_MAX) ? (uint32_t)psize : 4096U;
    j->node_cap = ((j->node_arena.mapped_len > 0U) ? j->node_arena.mapped_len : node_bytes) /
                  sizeof(kira_l3_btree_node_t);
    j->usn_cap = ((j->usn_arena.mapped_len > 0U) ? j->usn_arena.mapped_len : KIRA_HUGEPAGE_SIZE) /
                 sizeof(kira_l3_usn_event_t);
    if (j->node_cap == 0U || j->usn_cap == 0U) {
        kira_l3_fs_journal_destroy(j);
        return -ENOMEM;
    }
    j->next_lsn = 1ULL;
    j->magic = KIRA_L3_BTREE_MAGIC;
    return 0;
}

/*
 * Truss contract (MCB extent CoW clone):
 *   requires:   src != NULL, dst != NULL, dst_lcn > 0.
 *   ensures:    clones 24 B VCN->LCN run with updated CoW LCN and cow_flags bit 0 set.
 *   terminates: always (O(1)).
 *   effects:    writes *dst.
 */
static int kira_l3_mcb_clone_cow(const kira_l3_mcb_run_t *src,
                                 kira_l3_mcb_run_t *dst,
                                 uint64_t dst_lcn) {
    if (src == NULL || dst == NULL || src->cluster_count == 0U || dst_lcn == 0U) {
        return -EINVAL;
    }
    dst->vcn = src->vcn;
    dst->lcn = dst_lcn;
    dst->cluster_count = src->cluster_count;
    dst->cow_flags = src->cow_flags | 1U;
    return 0;
}

/*
 * Truss contract (USN journal arena pointer validation):
 *   requires:   j may be NULL or a kira_l3_fs_journal_t.
 *   ensures:    returns typed USN event ring pointer iff j is initialized, next_lsn >= 1,
 *               usn_arena.ptr is properly aligned, and usn_cap fits within a non-wrapping
 *               mapped_len when mmap-backed; otherwise returns NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_l3_usn_event_t *journal_usn_ptr(const kira_l3_fs_journal_t *j) {
    if (j == NULL || j->magic != KIRA_L3_BTREE_MAGIC ||
        j->usn_arena.ptr == NULL || j->usn_cap == 0U || j->next_lsn == 0ULL) {
        return NULL;
    }
    if (!kira_huge_truss_is_aligned(j->usn_arena.ptr, _Alignof(kira_l3_usn_event_t))) {
        return NULL;
    }
    if (j->usn_arena.mapped_len > 0U &&
        (!kira_huge_truss_range_valid(j->usn_arena.ptr, j->usn_arena.mapped_len) ||
         j->usn_cap > j->usn_arena.mapped_len / sizeof(kira_l3_usn_event_t))) {
        return NULL;
    }
    return (kira_l3_usn_event_t *)j->usn_arena.ptr;
}

/*
 * Truss contract (USN journal append):
 *   requires:   j != NULL && j->magic == KIRA_L3_BTREE_MAGIC && j->usn_arena.ptr != NULL.
 *   ensures:    appends 64 B CRC32C-chained USN proof event into 2 MiB usn_arena ring.
 *   terminates: always (O(1)).
 *   effects:    mutates j->usn_arena, j->usn_head, and j->next_lsn.
 */
int kira_l3_usn_append(kira_l3_fs_journal_t *j,
                       uint64_t file_id,
                       uint32_t reason_flags,
                       uint32_t uid,
                       uint64_t timestamp_ns) {
    kira_l3_usn_event_t *events = journal_usn_ptr(j);
    if (events == NULL) {
        return -EINVAL;
    }
    if (j->usn_head == SIZE_MAX || j->next_lsn == UINT64_MAX) {
        return -EOVERFLOW;
    }
    uint32_t prev_crc = 0U;
    if (j->usn_head > 0U) {
        prev_crc = events[(j->usn_head - 1U) % j->usn_cap].crc32c;
    }
    kira_l3_usn_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.lsn = j->next_lsn;
    j->next_lsn++;
    ev.timestamp_ns = timestamp_ns;
    ev.file_id = file_id;
    ev.reason_flags = reason_flags;
    ev.page_order_bytes = j->page_order_bytes;
    ev.uid = uid;
    ev.prev_crc32c = prev_crc;
    ev.anomaly_i8 = kira_l3_score_fs_anomaly_i8(g_picker_state.symlink_hits,
                                                g_picker_state.traversal_hits,
                                                g_picker_state.uid_mismatch_hits,
                                                g_picker_state.tmpfile_failures);
    ev.crc32c = kira_l3_crc32c(prev_crc, &ev, offsetof(kira_l3_usn_event_t, crc32c));
    events[j->usn_head % j->usn_cap] = ev;
    j->usn_head++;
    return 0;
}

/*
 * Truss contract (USN journal replay verification):
 *   requires:   j != NULL.
 *   ensures:    verifies monotonic LSNs, prev_crc32c chaining, and per-event CRC32C
 *               across all retained entries in j->usn_arena; sets *out_verified_lsn
 *               (0ULL if empty or invalid) and returns 0 or -EINVAL/-EPROTO/-EBADMSG.
 *   terminates: always (bounded by min(j->usn_head, j->usn_cap)).
 *   effects:    reads j->usn_arena and writes *out_verified_lsn if non-NULL.
 */
int kira_l3_fs_journal_replay_verify(const kira_l3_fs_journal_t *j,
                                     uint64_t *out_verified_lsn) {
    if (out_verified_lsn != NULL) {
        *out_verified_lsn = 0ULL;
    }
    const kira_l3_usn_event_t *events = journal_usn_ptr(j);
    if (events == NULL) {
        return -EINVAL;
    }
    if (j->usn_head == 0U) {
        if (j->next_lsn != 1ULL) {
            return -EPROTO;
        }
        return 0;
    }

    size_t count = (j->usn_head <= j->usn_cap) ? j->usn_head : j->usn_cap;
    size_t start = j->usn_head - count;
    size_t base_idx = start % j->usn_cap;
    uint64_t expected_lsn = 0ULL;
    uint32_t expected_prev_crc = 0U;
    uint64_t last_lsn = 0ULL;

    for (size_t i = 0U; i < count; i++) {
        size_t rem_to_end = j->usn_cap - base_idx;
        size_t slot_idx = (i < rem_to_end) ? (base_idx + i) : (i - rem_to_end);
        const kira_l3_usn_event_t *ev = &events[slot_idx];
        if (i == 0U) {
            if (start == 0U) {
                expected_lsn = 1ULL;
                expected_prev_crc = 0U;
            } else {
                if ((uint64_t)start == UINT64_MAX) {
                    return -EOVERFLOW;
                }
                expected_lsn = (uint64_t)start + 1ULL;
                expected_prev_crc = ev->prev_crc32c;
            }
        }
        if (ev->lsn != expected_lsn || ev->prev_crc32c != expected_prev_crc) {
            return -EBADMSG;
        }
        uint32_t calc = kira_l3_crc32c(ev->prev_crc32c, ev,
                                       offsetof(kira_l3_usn_event_t, crc32c));
        if (ev->crc32c != calc) {
            return -EBADMSG;
        }
        expected_prev_crc = ev->crc32c;
        last_lsn = ev->lsn;
        if (expected_lsn < UINT64_MAX) {
            expected_lsn++;
        }
    }

    if (j->next_lsn < UINT64_MAX && expected_lsn != j->next_lsn) {
        return -EBADMSG;
    }
    if (out_verified_lsn != NULL) {
        *out_verified_lsn = last_lsn;
    }
    return 0;
}

/*
 * Truss contract: validate_rel_path
 *   requires:   rel_path may be NULL or a NUL-terminated string.
 *   ensures:    returns 0 iff rel_path is non-empty, < PATH_MAX, not absolute, contains no empty/'.'/'..'
 *               segments, and contains no ASCII control characters; otherwise returns -EINVAL/-ENAMETOOLONG.
 *   terminates: always (bounded by PATH_MAX).
 *   effects:    none (pure).
 */
static int validate_rel_path(const char *rel_path) {
    if (rel_path == NULL || rel_path[0] == '\0' || rel_path[0] == '/') {
        return -EINVAL;
    }

    size_t total_len = strnlen(rel_path, PATH_MAX);
    if (total_len >= PATH_MAX) {
        return -ENAMETOOLONG;
    }

    for (size_t i = 0; i < total_len; i++) {
        unsigned char c = (unsigned char)rel_path[i];
        if (c < 0x20U || c == 0x7FU) {
            return -EINVAL;
        }
    }

    const char *p = rel_path;
    const char *end = rel_path + total_len;
    while (p < end) {
        size_t rem = (size_t)(end - p);
        const char *slash = (const char *)memchr(p, '/', rem);
        size_t seg_len = (slash != NULL) ? (size_t)(slash - p) : rem;

        if (seg_len == 0U || seg_len > NAME_MAX) {
            return (seg_len == 0U) ? -EINVAL : -ENAMETOOLONG;
        }
        if ((seg_len == 1U && p[0] == '.') ||
            (seg_len == 2U && p[0] == '.' && p[1] == '.')) {
            return -EINVAL;
        }

        if (slash == NULL) {
            break;
        }
        p = slash + 1;
        if (p >= end) {
            return -EINVAL;
        }
    }

    return 0;
}

/*
 * Truss contract: dos_ascii_eq_ci
 *   requires:   a != NULL, b_upper != NULL, both at least len bytes.
 *   ensures:    returns 1 iff ASCII case-insensitive a[0..len) == b_upper[0..len), else 0.
 *   terminates: always (O(len)).
 *   effects:    none (pure).
 */
static int dos_ascii_eq_ci(const char *a, const char *b_upper, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)a[i];
        if (c >= (unsigned char)'a' && c <= (unsigned char)'z') {
            c = (unsigned char)(c - ((unsigned char)'a' - (unsigned char)'A'));
        }
        if (c != (unsigned char)b_upper[i]) {
            return 0;
        }
    }
    return 1;
}

/*
 * Truss contract: is_dos_reserved_device
 *   requires:   seg may be NULL or a buffer of at least seg_len bytes.
 *   ensures:    returns 1 iff seg != NULL and seg[0..seg_len) base name (before first '.') matches
 *               CON, PRN, AUX, NUL, COM1-COM9, or LPT1-LPT9 (case-insensitive), else 0.
 *   terminates: always (O(seg_len)).
 *   effects:    none (pure).
 */
static int is_dos_reserved_device(const char *seg, size_t seg_len) {
    if (seg == NULL || seg_len == 0U) {
        return 0;
    }
    size_t base_len = seg_len;
    for (size_t i = 0U; i < seg_len; i++) {
        if (seg[i] == '.') {
            base_len = i;
            break;
        }
    }
    if (base_len == 3U) {
        if (dos_ascii_eq_ci(seg, "CON", 3U) ||
            dos_ascii_eq_ci(seg, "PRN", 3U) ||
            dos_ascii_eq_ci(seg, "AUX", 3U) ||
            dos_ascii_eq_ci(seg, "NUL", 3U)) {
            return 1;
        }
    } else if (base_len == 4U) {
        if ((dos_ascii_eq_ci(seg, "COM", 3U) ||
             dos_ascii_eq_ci(seg, "LPT", 3U)) &&
            seg[3] >= '1' && seg[3] <= '9') {
            return 1;
        }
    }
    return 0;
}

/*
 * Truss contract: kira_portal_fold_hash_u32
 *   requires:   seg_len == 0 || seg != NULL.
 *   ensures:    returns pure ASCII case-folded 32-bit hash matching NT5
 *               ObpLookupDirectoryEntry mixing: h += (h << 1) + (h >> 1) + upcase(c);
 *               returns 0U if seg == NULL or seg_len == 0.
 *   terminates: always (O(seg_len)).
 *   effects:    none (pure).
 */
static uint32_t kira_portal_fold_hash_u32(const char *seg, size_t seg_len) {
    if (seg == NULL || seg_len == 0U) {
        return 0U;
    }
    uint32_t h = 0U;
    for (size_t i = 0U; i < seg_len; i++) {
        unsigned char c = (unsigned char)seg[i];
        if (c >= (unsigned char)'a' && c <= (unsigned char)'z') {
            c = (unsigned char)(c - ((unsigned char)'a' - (unsigned char)'A'));
        }
        h += (h << 1U) + (h >> 1U) + (uint32_t)c;
    }
    return h;
}

/*
 * Truss contract: kira_portal_validate_dos_nt_rel_path
 *   requires:   rel_path may be NULL or a NUL-terminated string.
 *   ensures:    returns 0 iff rel_path passes validate_rel_path and has no ':', '\\',
 *               '*', '?', '"', '<', '>', or '|', no segment trailing '.' or ' ', and no
 *               MS-DOS reserved device name (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9,
 *               case-insensitive with optional extension); else returns -EINVAL or -ENAMETOOLONG.
 *   terminates: always (bounded by PATH_MAX).
 *   effects:    none (pure).
 */
int kira_portal_validate_dos_nt_rel_path(const char *rel_path) {
    int rc = validate_rel_path(rel_path);
    if (rc < 0) {
        return rc;
    }

    size_t total_len = strnlen(rel_path, PATH_MAX);
    if (total_len == 0U || total_len >= PATH_MAX) {
        return (total_len >= PATH_MAX) ? -ENAMETOOLONG : -EINVAL;
    }

    const char *p = rel_path;
    const char *end = rel_path + total_len;
    while (p < end) {
        size_t rem = (size_t)(end - p);
        const char *slash = (const char *)memchr(p, '/', rem);
        size_t seg_len = (slash != NULL) ? (size_t)(slash - p) : rem;

        for (size_t i = 0U; i < seg_len; i++) {
            char ch = p[i];
            if (ch == ':' || ch == '\\' || ch == '*' || ch == '?' ||
                ch == '"' || ch == '<' || ch == '>' || ch == '|') {
                return -EINVAL;
            }
        }
        if (seg_len > 0U && (p[seg_len - 1U] == '.' || p[seg_len - 1U] == ' ')) {
            return -EINVAL;
        }
        if (is_dos_reserved_device(p, seg_len) != 0) {
            return -EINVAL;
        }

        if (slash == NULL) {
            break;
        }
        p = slash + 1;
    }
    return 0;
}

/*
 * Truss contract: validate_secctx_str
 *   requires:   buf may be NULL; cap is buffer capacity in bytes; allow_empty is 0 or 1.
 *   ensures:    returns string length >= 0 iff buf is NUL-terminated within cap, satisfies non-empty
 *               constraint, and contains no control characters, '/', '\\', or ".."; else returns -EINVAL.
 *   terminates: always (bounded by cap).
 *   effects:    none (pure).
 */
static int validate_secctx_str(const char *buf, size_t cap, int allow_empty) {
    if (buf == NULL || cap == 0U || cap > (size_t)INT_MAX) {
        return -EINVAL;
    }

    size_t len = strnlen(buf, cap);
    if (len == cap) {
        return -EINVAL;
    }
    if (!allow_empty && len == 0U) {
        return -EINVAL;
    }

    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\') {
            return -EINVAL;
        }
        if (c == '.' && i + 1U < len && buf[i + 1U] == '.') {
            return -EINVAL;
        }
    }

    return (int)len;
}

/*
 * Truss contract: validate_dest_name
 *   requires:   dest_name may be NULL or a NUL-terminated single filename component.
 *   ensures:    returns 0 iff dest_name is non-empty, <= NAME_MAX, has no '/'/'\\'/'\x3a',
 *               is not '.' or '..', has no trailing '.' or ' ', is not a DOS reserved device name,
 *               and contains no control characters; otherwise returns -EINVAL/-ENAMETOOLONG.
 *   terminates: always (bounded by NAME_MAX + 1).
 *   effects:    none (pure).
 */
static int validate_dest_name(const char *dest_name) {
    if (dest_name == NULL || dest_name[0] == '\0') {
        return -EINVAL;
    }
    size_t len = strnlen(dest_name, NAME_MAX + 1U);
    if (len > NAME_MAX) {
        return -ENAMETOOLONG;
    }
    if (strcmp(dest_name, ".") == 0 || strcmp(dest_name, "..") == 0) {
        return -EINVAL;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)dest_name[i];
        if (c < 0x20U || c == 0x7FU || c == '/' || c == '\\' || c == ':') {
            return -EINVAL;
        }
    }
    if (dest_name[len - 1U] == '.' || dest_name[len - 1U] == ' ') {
        return -EINVAL;
    }
    if (is_dos_reserved_device(dest_name, len) != 0) {
        return -EINVAL;
    }
    return 0;
}

/*
 * Truss contract: write_all_fd
 *   requires:   fd >= 0 and (len == 0 || data != NULL).
 *   ensures:    writes all len bytes to fd retrying EINTR, returning 0 on complete write or -errno/-EIO.
 *   terminates: always (monotonically advances written up to len, or exits on error).
 *   effects:    writes to fd.
 */
static int write_all_fd(int fd, const void *data, size_t len) {
    if (fd < 0 || (len > 0U && data == NULL)) {
        return -EINVAL;
    }
    const uint8_t *buf = (const uint8_t *)data;
    size_t written = 0;

    while (written < len) {
        size_t chunk = len - written;
        if (chunk > (size_t)SSIZE_MAX) {
            chunk = (size_t)SSIZE_MAX;
        }
        ssize_t n = write(fd, buf + written, chunk);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            return -EIO;
        }
        written += (size_t)n;
    }
    return 0;
}

/*
 * Truss contract: read_all_fd
 *   requires:   fd >= 0 and (max_len == 0 || buf != NULL).
 *   ensures:    reads up to max_len bytes or EOF from fd into buf; writes *out_len if non-NULL; returns 0 or -errno.
 *   terminates: always (monotonically advances total up to max_len, or exits on EOF/error).
 *   effects:    reads from fd and writes to buf and *out_len.
 */
static int read_all_fd(int fd, void *buf, size_t max_len, size_t *out_len) {
    if (out_len != NULL) {
        *out_len = 0U;
    }
    if (fd < 0 || (max_len > 0U && buf == NULL)) {
        return -EINVAL;
    }
    uint8_t *dst = (uint8_t *)buf;
    size_t total = 0;

    while (total < max_len) {
        size_t chunk = max_len - total;
        if (chunk > (size_t)SSIZE_MAX) {
            chunk = (size_t)SSIZE_MAX;
        }
        ssize_t n = read(fd, dst + total, chunk);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (out_len != NULL) {
        *out_len = total;
    }
    return 0;
}

/*
 * Truss contract: open_beneath_fallback
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD) and rel_path validated by kira_portal_validate_dos_nt_rel_path.
 *   ensures:    walks rel_path component-by-component with O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,
 *               enforces st_dev invariance against dirfd (-EXDEV on mount crossing), enforces
 *               KIRA_PORTAL_MAX_DEPTH and (st_dev, st_ino) cycle rejection (-ELOOP), and opens
 *               final component with open_flags|O_NOFOLLOW|O_CLOEXEC; returns fd >= 0 or -errno.
 *   terminates: always (bounded by KIRA_PORTAL_MAX_DEPTH and '/' components in rel_path).
 *   effects:    opens and closes intermediate directory fds; returns final fd on success.
 */
static int open_beneath_fallback(int dirfd, const char *rel_path, int open_flags) {
    if ((dirfd < 0 && dirfd != AT_FDCWD) || rel_path == NULL) {
        return -EINVAL;
    }
    struct stat root_st;
    if (dirfd == AT_FDCWD) {
        if (stat(".", &root_st) < 0) {
            return -errno;
        }
    } else {
        if (fstat(dirfd, &root_st) < 0) {
            return -errno;
        }
    }
    if (!S_ISDIR(root_st.st_mode)) {
        return -ENOTDIR;
    }

    int cur_dir = dirfd;
    int owned_dir = -1;
    const char *p = rel_path;
    char comp[NAME_MAX + 1];
    ino_t seen_ino[KIRA_PORTAL_MAX_DEPTH];
    size_t depth = 0U;
    seen_ino[depth++] = root_st.st_ino;

    for (;;) {
        const char *slash = strchr(p, '/');
        if (slash == NULL) {
            if (p[0] == '\0' || strcmp(p, ".") == 0 || strcmp(p, "..") == 0) {
                if (owned_dir >= 0) {
                    close(owned_dir);
                }
                return -EINVAL;
            }
            int fd = openat(cur_dir, p, open_flags | O_NOFOLLOW | O_CLOEXEC);
            int err = (fd < 0) ? errno : 0;
            if (owned_dir >= 0) {
                close(owned_dir);
            }
            if (fd < 0) {
                return -err;
            }
            struct stat leaf_st;
            if (fstat(fd, &leaf_st) < 0) {
                int ferr = errno;
                close(fd);
                return -ferr;
            }
            if (leaf_st.st_dev != root_st.st_dev) {
                close(fd);
                return -EXDEV;
            }
            for (size_t i = 0U; i < depth; i++) {
                if (leaf_st.st_ino == seen_ino[i]) {
                    close(fd);
                    return -ELOOP;
                }
            }
            return fd;
        }
        size_t clen = (size_t)(slash - p);
        if (clen == 0U || clen >= sizeof(comp) ||
            (clen == 1U && p[0] == '.') ||
            (clen == 2U && p[0] == '.' && p[1] == '.')) {
            if (owned_dir >= 0) {
                close(owned_dir);
            }
            return -EINVAL;
        }
        memcpy(comp, p, clen);
        comp[clen] = '\0';
        int next_dir = openat(cur_dir, comp, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int err = (next_dir < 0) ? errno : 0;
        if (owned_dir >= 0) {
            close(owned_dir);
        }
        if (next_dir < 0) {
            return -err;
        }
        struct stat dir_st;
        if (fstat(next_dir, &dir_st) < 0) {
            int ferr = errno;
            close(next_dir);
            return -ferr;
        }
        if (dir_st.st_dev != root_st.st_dev) {
            close(next_dir);
            return -EXDEV;
        }
        for (size_t i = 0U; i < depth; i++) {
            if (dir_st.st_ino == seen_ino[i]) {
                close(next_dir);
                return -ELOOP;
            }
        }
        if (depth >= KIRA_PORTAL_MAX_DEPTH) {
            close(next_dir);
            return -ELOOP;
        }
        seen_ino[depth++] = dir_st.st_ino;
        cur_dir = next_dir;
        owned_dir = next_dir;
        p = slash + 1;
    }
}

/*
 * Truss contract: kira_portal_open_beneath
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD), safe relative rel_path.
 *   ensures:    checks kira_l3_fs_anomaly_blocked() (-EPERM fail-closed), validates rel_path
 *               against traversal and DOS/NT lexical hazards, opens regular file beneath dirfd
 *               with O_NOFOLLOW|O_CLOEXEC (and openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
 *               RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV when available, or st_dev + seen_ino
 *               cycle/depth checks on fallback); rejects symlinks and non-regular files
 *               (-EISDIR for dirs); returns fd >= 0 or -errno.
 *   terminates: always (bounded by path components and KIRA_PORTAL_MAX_DEPTH).
 *   effects:    opens fd on success; updates anomaly counters on lexical/link/dev denials.
 */
int kira_portal_open_beneath(int dirfd, const char *rel_path, int write_mode) {
    if (dirfd < 0 && dirfd != AT_FDCWD) {
        return -EBADF;
    }

    if (kira_l3_fs_anomaly_blocked() != 0) {
        return -EPERM;
    }

    int rc = kira_portal_validate_dos_nt_rel_path(rel_path);
    if (rc < 0) {
        kira_l3_sat_inc_u32(&g_picker_state.traversal_hits);
        return rc;
    }

    int open_flags = O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (write_mode ? O_RDWR : O_RDONLY);
    int fd = -1;

#ifdef SYS_openat2
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)open_flags;
    how.mode = 0;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
                  RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;

    long sys_ret = syscall(SYS_openat2, dirfd, rel_path, &how, sizeof(how));
    if (sys_ret >= 0) {
        if (sys_ret > (long)INT_MAX) {
            return -EOVERFLOW;
        }
        fd = (int)sys_ret;
    } else if (errno == ENOSYS) {
        fd = open_beneath_fallback(dirfd, rel_path, open_flags);
        if (fd < 0) {
            if (fd == -ELOOP) {
                kira_l3_sat_inc_u32(&g_picker_state.symlink_hits);
            } else if (fd == -EXDEV || fd == -EPERM) {
                kira_l3_sat_inc_u32(&g_picker_state.traversal_hits);
            }
            return fd;
        }
    } else {
        int err = (errno != 0) ? errno : EIO;
        if (err == ELOOP) {
            kira_l3_sat_inc_u32(&g_picker_state.symlink_hits);
        } else if (err == EXDEV || err == EPERM) {
            kira_l3_sat_inc_u32(&g_picker_state.traversal_hits);
        }
        return -err;
    }
#else
    fd = open_beneath_fallback(dirfd, rel_path, open_flags);
    if (fd < 0) {
        if (fd == -ELOOP) {
            kira_l3_sat_inc_u32(&g_picker_state.symlink_hits);
        } else if (fd == -EXDEV || fd == -EPERM) {
            kira_l3_sat_inc_u32(&g_picker_state.traversal_hits);
        }
        return fd;
    }
#endif

    struct stat st;
    if (fstat(fd, &st) < 0) {
        int err = errno;
        close(fd);
        return -err;
    }

    if (S_ISDIR(st.st_mode)) {
        close(fd);
        return -EISDIR;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EACCES;
    }

    int fl = fcntl(fd, F_GETFL);
    int want_acc = write_mode ? O_RDWR : O_RDONLY;
    if (fl < 0 || (fl & O_ACCMODE) != want_acc) {
        close(fd);
        return -EACCES;
    }
    if ((fl & O_NONBLOCK) != 0) {
        if (fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
            int err = errno;
            close(fd);
            return -err;
        }
    }

    int fd_fl = fcntl(fd, F_GETFD);
    if (fd_fl < 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if ((fd_fl & FD_CLOEXEC) == 0) {
        if (fcntl(fd, F_SETFD, fd_fl | FD_CLOEXEC) < 0) {
            int err = errno;
            close(fd);
            return -err;
        }
    }

    return fd;
}

/*
 * Truss contract: portal_verify_unix_peer
 *   requires:   sockfd >= 0.
 *   ensures:    verifies sockfd is an AF_UNIX socket (and SOCK_SEQPACKET when require_seqpacket != 0)
 *               with valid SO_PEERCRED (pid > 0); writes *cred_out if non-NULL; returns 0 or -errno.
 *   terminates: always (O(1) getsockopt).
 *   effects:    writes *cred_out if non-NULL.
 */
static int portal_verify_unix_peer(int sockfd, int require_seqpacket, struct ucred *cred_out) {
    if (sockfd < 0) {
        return -EINVAL;
    }
#ifdef SO_DOMAIN
    int domain = 0;
    socklen_t dlen = (socklen_t)sizeof(domain);
    if (getsockopt(sockfd, SOL_SOCKET, SO_DOMAIN, &domain, &dlen) < 0) {
        return -errno;
    }
    if (dlen != (socklen_t)sizeof(domain) || domain != AF_UNIX) {
        return -EPROTONOSUPPORT;
    }
#endif
    if (require_seqpacket) {
        int stype = 0;
        socklen_t tlen = (socklen_t)sizeof(stype);
        if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &stype, &tlen) < 0) {
            return -errno;
        }
        if (tlen != (socklen_t)sizeof(stype) || stype != SOCK_SEQPACKET) {
            return -EPROTOTYPE;
        }
    }
    struct ucred cred;
    memset(&cred, 0, sizeof(cred));
    socklen_t cred_len = (socklen_t)sizeof(cred);
    if (getsockopt(sockfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0) {
        return -errno;
    }
    if (cred_len != (socklen_t)sizeof(cred) || cred.pid <= 0) {
        return -EPERM;
    }
    if (cred_out != NULL) {
        *cred_out = cred;
    }
    return 0;
}

/*
 * Truss contract: kira_portal_grant_fd
 *   requires:   sock_seqpacket >= 0, fd_to_send >= 0, ttl_sec > 0.
 *   ensures:    sends fd_to_send via SCM_RIGHTS with KPFD header over sock_seqpacket; returns 0 or -errno/-EIO.
 *   terminates: always (O(1) syscall).
 *   effects:    sends SCM_RIGHTS message on sock_seqpacket.
 */
int kira_portal_grant_fd(int sock_seqpacket, int fd_to_send, uint32_t ttl_sec) {
    if (sock_seqpacket < 0 || fd_to_send < 0 || ttl_sec == 0U) {
        return -EINVAL;
    }

    int peer_rc = portal_verify_unix_peer(sock_seqpacket, 1, NULL);
    if (peer_rc < 0) {
        return peer_rc;
    }

    struct stat st;
    if (fstat(fd_to_send, &st) < 0) {
        return -errno;
    }
    if (S_ISDIR(st.st_mode)) {
        return -EISDIR;
    }

    int fl = fcntl(fd_to_send, F_GETFL);
    if (fl < 0) {
        return -errno;
    }
#ifdef O_PATH
    if ((fl & O_PATH) != 0) {
        return -EBADF;
    }
#endif

    int acc = fl & O_ACCMODE;
    kira_portal_wire_msg_t wire;
    memset(&wire, 0, sizeof(wire));
    wire.magic = KIRA_PORTAL_WIRE_MAGIC;
    wire.ttl_sec = ttl_sec;
    wire.writable = (acc == O_WRONLY || acc == O_RDWR) ? 1U : 0U;

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL) {
        return -EINVAL;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    ssize_t sent;
    do {
        sent = sendmsg(sock_seqpacket, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != sizeof(wire)) {
        return -EIO;
    }

    return 0;
}

/*
 * Truss contract: parse_scm_rights_cmsg
 *   requires:   msg != NULL, out_fds != NULL (capacity out_cap), out_total_fds != NULL, out_bad_cmsg != NULL.
 *   ensures:    initializes out_fds[0..out_cap) to -1, validates msg_control/msg_controllen non-wrapping bounds,
 *               extracts up to out_cap valid SCM_RIGHTS FDs (closing any excess valid FDs safely), counts all
 *               valid FDs in *out_total_fds, and sets *out_bad_cmsg = 1 on any malformed/unexpected cmsg.
 *   terminates: always (bounded by msg->msg_controllen).
 *   effects:    closes any valid FDs beyond out_cap; writes out_fds, *out_total_fds, *out_bad_cmsg.
 */
static void parse_scm_rights_cmsg(struct msghdr *msg,
                                  size_t max_ctrl_bytes,
                                  int *out_fds,
                                  size_t out_cap,
                                  size_t *out_total_fds,
                                  int *out_bad_cmsg) {
    if (out_total_fds == NULL || out_bad_cmsg == NULL) {
        return;
    }
    *out_total_fds = 0U;
    *out_bad_cmsg = 0;
    if (out_cap > 0U && out_fds == NULL) {
        *out_bad_cmsg = 1;
        return;
    }
    for (size_t i = 0U; i < out_cap; i++) {
        out_fds[i] = -1;
    }
    if (msg == NULL) {
        *out_bad_cmsg = 1;
        return;
    }
    if (msg->msg_control == NULL) {
        if (msg->msg_controllen != 0U) {
            *out_bad_cmsg = 1;
            msg->msg_controllen = 0U;
        }
        return;
    }
    if ((size_t)msg->msg_controllen > max_ctrl_bytes) {
        *out_bad_cmsg = 1;
        msg->msg_controllen = max_ctrl_bytes;
    }
    if (msg->msg_controllen == 0U) {
        return;
    }
    if (!kira_huge_truss_range_valid(msg->msg_control, (size_t)msg->msg_controllen)) {
        *out_bad_cmsg = 1;
        return;
    }
    const unsigned char *ctrl_start = (const unsigned char *)msg->msg_control;
    const unsigned char *ctrl_end = ctrl_start + (size_t)msg->msg_controllen;

    const uintptr_t ctrl_start_addr = (uintptr_t)ctrl_start;
    const uintptr_t ctrl_end_addr = (uintptr_t)ctrl_end;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(msg, cmsg)) {
        const unsigned char *cmsg_ptr = (const unsigned char *)cmsg;
        const uintptr_t cmsg_addr = (uintptr_t)cmsg_ptr;
        if (cmsg_addr < ctrl_start_addr || cmsg_addr >= ctrl_end_addr ||
            (size_t)(ctrl_end_addr - cmsg_addr) < sizeof(struct cmsghdr)) {
            *out_bad_cmsg = 1;
            break;
        }
        size_t rem_ctrl = (size_t)(ctrl_end_addr - cmsg_addr);
        if (cmsg->cmsg_len < sizeof(struct cmsghdr)) {
            *out_bad_cmsg = 1;
            break;
        }
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) {
            *out_bad_cmsg = 1;
            if ((size_t)cmsg->cmsg_len > rem_ctrl) {
                break;
            }
            continue;
        }
        if (cmsg->cmsg_len < CMSG_LEN(0)) {
            *out_bad_cmsg = 1;
            break;
        }
        const unsigned char *data_ptr = CMSG_DATA(cmsg);
        const uintptr_t data_addr = (uintptr_t)data_ptr;
        if (data_addr < cmsg_addr || data_addr > ctrl_end_addr) {
            *out_bad_cmsg = 1;
            break;
        }
        size_t payload_bytes = (size_t)(cmsg->cmsg_len - CMSG_LEN(0));
        size_t avail_bytes = (size_t)(ctrl_end_addr - data_addr);
        if (payload_bytes > avail_bytes) {
            *out_bad_cmsg = 1;
            payload_bytes = avail_bytes;
        }
        if ((payload_bytes % sizeof(int)) != 0U) {
            *out_bad_cmsg = 1;
        }
        size_t nfds = payload_bytes / sizeof(int);
        for (size_t i = 0U; i < nfds; i++) {
            int candidate = -1;
            memcpy(&candidate, data_ptr + i * sizeof(int), sizeof(int));
            if (candidate >= 0) {
                if (*out_total_fds < out_cap) {
                    out_fds[*out_total_fds] = candidate;
                } else {
                    close(candidate);
                }
                if (*out_total_fds < SIZE_MAX) {
                    (*out_total_fds)++;
                }
            } else {
                *out_bad_cmsg = 1;
            }
        }
    }
}

/*
 * Truss contract: kira_portal_recv_fd
 *   requires:   sock_seqpacket >= 0 && out != NULL.
 *   ensures:    verifies SO_PEERCRED, receives exactly 1 FD and valid KPFD header (closing extra FDs on error),
 *               and checks actual fcntl access mode; writes *out on 0 or returns negative errno.
 *   terminates: always (bounded by received cmsg count).
 *   effects:    receives FD from sock_seqpacket and writes *out.
 */
int kira_portal_recv_fd(int sock_seqpacket, kira_portal_grant_t *out) {
    if (sock_seqpacket < 0 || out == NULL) {
        return -EINVAL;
    }

    out->fd = -1;
    out->grant_ttl_sec = 0U;
    out->writable = 0U;

    int peer_rc = portal_verify_unix_peer(sock_seqpacket, 1, NULL);
    if (peer_rc < 0) {
        return peer_rc;
    }

    kira_portal_wire_msg_t wire;
    memset(&wire, 0, sizeof(wire));

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t recvd;
    do {
        recvd = recvmsg(sock_seqpacket, &msg, MSG_CMSG_CLOEXEC);
    } while (recvd < 0 && errno == EINTR);

    if (recvd < 0) {
        return -errno;
    }

    int got_fds[1] = { -1 };
    size_t total_fds = 0U;
    int bad_cmsg = 0;
    parse_scm_rights_cmsg(&msg, sizeof(cmsg_u.buf), got_fds, 1U, &total_fds, &bad_cmsg);
    int got_fd = got_fds[0];

    if (recvd == 0) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        return -ECONNRESET;
    }

    if ((msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0 || total_fds > 1U) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        kira_l3_sat_inc_u32(&g_picker_state.cmsg_trunc_hits);
        return -EMSGSIZE;
    }

    if (bad_cmsg != 0 ||
        (size_t)recvd != sizeof(wire) ||
        wire.magic != KIRA_PORTAL_WIRE_MAGIC ||
        wire.ttl_sec == 0U ||
        wire.writable > 1U ||
        wire.reserved[0] != 0U || wire.reserved[1] != 0U || wire.reserved[2] != 0U) {
        if (got_fd >= 0) {
            close(got_fd);
        }
        if (bad_cmsg != 0) {
            kira_l3_sat_inc_u32(&g_picker_state.cmsg_trunc_hits);
        }
        return -EPROTO;
    }

    if (got_fd < 0) {
        return -EBADF;
    }

    struct stat st;
    if (fstat(got_fd, &st) < 0) {
        int err = errno;
        close(got_fd);
        return -err;
    }
    if (S_ISDIR(st.st_mode)) {
        close(got_fd);
        return -EISDIR;
    }

    int fl = fcntl(got_fd, F_GETFL);
    if (fl < 0) {
        close(got_fd);
        return -EBADF;
    }
#ifdef O_PATH
    if ((fl & O_PATH) != 0) {
        close(got_fd);
        return -EBADF;
    }
#endif
    int fd_fl = fcntl(got_fd, F_GETFD);
    if (fd_fl < 0 ||
        ((fd_fl & FD_CLOEXEC) == 0 &&
         fcntl(got_fd, F_SETFD, fd_fl | FD_CLOEXEC) < 0)) {
        close(got_fd);
        return -EBADF;
    }

    int acc = fl & O_ACCMODE;
    uint8_t actual_writable = (acc == O_WRONLY || acc == O_RDWR) ? 1U : 0U;

    out->fd = got_fd;
    out->grant_ttl_sec = wire.ttl_sec;
    out->writable = (wire.writable != 0U && actual_writable != 0U) ? 1U : 0U;
    return 0;
}

/*
 * Truss contract: kira_portal_register_secctx
 *   requires:   sockfd >= 0, listen_fd >= 0, close_fd >= 0, req != NULL with valid app_id/sandbox_engine/instance_id.
 *   ensures:    validates req fields/magic/version and sends secctx request and 2 FDs via SCM_RIGHTS; returns 0 or -errno.
 *   terminates: always (O(1) syscall).
 *   effects:    sends SCM_RIGHTS message on sockfd.
 */
int kira_portal_register_secctx(int sockfd, int listen_fd, int close_fd,
                                const kira_portal_secctx_req_t *req) {
    if (sockfd < 0 || listen_fd < 0 || close_fd < 0 || req == NULL) {
        return -EINVAL;
    }
    if ((req->magic != 0U && req->magic != KIRA_PORTAL_SECCTX_MAGIC) ||
        (req->version != 0U && req->version != KIRA_PORTAL_SECCTX_VERSION)) {
        return -EINVAL;
    }
    int peer_rc = portal_verify_unix_peer(sockfd, 0, NULL);
    if (peer_rc < 0) {
        return peer_rc;
    }
    if (fcntl(listen_fd, F_GETFD) < 0 || fcntl(close_fd, F_GETFD) < 0) {
        return -EBADF;
    }

    int app_len = validate_secctx_str(req->app_id, sizeof(req->app_id), 0);
    int eng_len = validate_secctx_str(req->sandbox_engine, sizeof(req->sandbox_engine), 0);
    int inst_len = validate_secctx_str(req->instance_id, sizeof(req->instance_id), 1);
    if (app_len < 0 || eng_len < 0 || inst_len < 0) {
        return -EINVAL;
    }

    kira_portal_secctx_req_t wire;
    memset(&wire, 0, sizeof(wire));
    wire.magic = KIRA_PORTAL_SECCTX_MAGIC;
    wire.version = KIRA_PORTAL_SECCTX_VERSION;
    memcpy(wire.app_id, req->app_id, (size_t)app_len);
    memcpy(wire.sandbox_engine, req->sandbox_engine, (size_t)eng_len);
    memcpy(wire.instance_id, req->instance_id, (size_t)inst_len);
    wire.allow_screencopy = req->allow_screencopy ? 1U : 0U;

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 2)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL) {
        return -EINVAL;
    }
    int fds[2] = { listen_fd, close_fd };
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(fds));
    memcpy(CMSG_DATA(cmsg), fds, sizeof(fds));

    ssize_t sent;
    do {
        sent = sendmsg(sockfd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);

    if (sent < 0) {
        return -errno;
    }
    if ((size_t)sent != sizeof(wire)) {
        return -EIO;
    }

    return 0;
}

/*
 * Truss contract: kira_portal_recv_secctx
 *   requires:   sockfd >= 0, out_req != NULL, out_listen_fd != NULL, out_close_fd != NULL.
 *   ensures:    receives secctx wire message and exactly 2 FDs, validating magic, version, allow_screencopy,
 *               and strings; closes received FDs on any validation failure (-EBADMSG/-ECONNRESET).
 *   terminates: always (bounded by received cmsg count).
 *   effects:    receives FDs from sockfd and writes *out_req, *out_listen_fd, *out_close_fd.
 */
int kira_portal_recv_secctx(int sockfd, kira_portal_secctx_req_t *out_req,
                            int *out_listen_fd, int *out_close_fd) {
    if (sockfd < 0 || out_req == NULL ||
        out_listen_fd == NULL || out_close_fd == NULL) {
        return -EINVAL;
    }

    memset(out_req, 0, sizeof(*out_req));
    *out_listen_fd = -1;
    *out_close_fd = -1;

    int peer_rc = portal_verify_unix_peer(sockfd, 0, NULL);
    if (peer_rc < 0) {
        return peer_rc;
    }

    kira_portal_secctx_req_t wire;
    memset(&wire, 0, sizeof(wire));

    struct iovec iov;
    iov.iov_base = &wire;
    iov.iov_len = sizeof(wire);

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_u;
    memset(&cmsg_u, 0, sizeof(cmsg_u));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_u.buf;
    msg.msg_controllen = sizeof(cmsg_u.buf);

    ssize_t recvd;
    do {
        recvd = recvmsg(sockfd, &msg, MSG_CMSG_CLOEXEC);
    } while (recvd < 0 && errno == EINTR);

    if (recvd < 0) {
        return -errno;
    }

    int got_fds[2] = { -1, -1 };
    size_t total_fds = 0;
    int bad_cmsg = 0;
    parse_scm_rights_cmsg(&msg, sizeof(cmsg_u.buf), got_fds, 2U, &total_fds, &bad_cmsg);

    if (recvd == 0) {
        if (got_fds[0] >= 0) {
            close(got_fds[0]);
        }
        if (got_fds[1] >= 0) {
            close(got_fds[1]);
        }
        return -ECONNRESET;
    }

    if ((msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) != 0 ||
        total_fds > 2U || bad_cmsg != 0) {
        kira_l3_sat_inc_u32(&g_picker_state.cmsg_trunc_hits);
    }
    int app_len = -1;
    int eng_len = -1;
    int inst_len = -1;
    if (bad_cmsg == 0 &&
        (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)) == 0 &&
        (size_t)recvd == sizeof(wire) &&
        wire.magic == KIRA_PORTAL_SECCTX_MAGIC &&
        wire.version == KIRA_PORTAL_SECCTX_VERSION &&
        wire.allow_screencopy <= 1U &&
        wire.pad[0] == 0U && wire.pad[1] == 0U && wire.pad[2] == 0U &&
        total_fds == 2U &&
        got_fds[0] >= 0 && got_fds[1] >= 0) {
        app_len = validate_secctx_str(wire.app_id, sizeof(wire.app_id), 0);
        eng_len = validate_secctx_str(wire.sandbox_engine, sizeof(wire.sandbox_engine), 0);
        inst_len = validate_secctx_str(wire.instance_id, sizeof(wire.instance_id), 1);
    }
    if (app_len < 0 || eng_len < 0 || inst_len < 0) {
        if (got_fds[0] >= 0) {
            close(got_fds[0]);
        }
        if (got_fds[1] >= 0) {
            close(got_fds[1]);
        }
        return -EBADMSG;
    }

    for (size_t k = 0U; k < 2U; k++) {
        int fd_fl = fcntl(got_fds[k], F_GETFD);
        if (fd_fl < 0 ||
            ((fd_fl & FD_CLOEXEC) == 0 &&
             fcntl(got_fds[k], F_SETFD, fd_fl | FD_CLOEXEC) < 0)) {
            close(got_fds[0]);
            close(got_fds[1]);
            return -EBADF;
        }
    }
    memset(out_req, 0, sizeof(*out_req));
    out_req->magic = wire.magic;
    out_req->version = wire.version;
    memcpy(out_req->app_id, wire.app_id, (size_t)app_len);
    memcpy(out_req->sandbox_engine, wire.sandbox_engine, (size_t)eng_len);
    memcpy(out_req->instance_id, wire.instance_id, (size_t)inst_len);
    out_req->allow_screencopy = wire.allow_screencopy;
    *out_listen_fd = got_fds[0];
    *out_close_fd = got_fds[1];
    return 0;
}

static void picker_gen_token(uint8_t out[16]);

/*
 * Truss contract: commit_via_fallback_tmp
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD), validated dest_name, (len == 0 || data != NULL).
 *   ensures:    creates O_EXCL temp file beneath dirfd with randomized nonce, writes & fsyncs data,
 *               links to dest_name, and unlinks temp name; returns 0 or negative errno.
 *   terminates: always (at most 64 temp-name attempts).
 *   effects:    creates, writes, links, and unlinks files beneath dirfd.
 */
static int commit_via_fallback_tmp(int dirfd, const char *dest_name,
                                   const void *data, size_t len) {
    if ((dirfd < 0 && dirfd != AT_FDCWD) || dest_name == NULL ||
        (len > 0U && data == NULL)) {
        return -EINVAL;
    }
    char tmp_name[128];
    int fd = -1;
    pid_t pid = getpid();
    uint8_t tok[16];
    picker_gen_token(tok);
    uint64_t nonce = 0ULL;
    memcpy(&nonce, tok, sizeof(nonce));

    for (unsigned int attempt = 0; attempt < 64U; attempt++) {
        int n = snprintf(tmp_name, sizeof(tmp_name), ".kira_ptmp_%ld_%016llx_%u",
                         (long)pid, (unsigned long long)nonce, attempt);
        if (n <= 0 || (size_t)n >= sizeof(tmp_name)) {
            return -ENAMETOOLONG;
        }
        fd = openat(dirfd, tmp_name,
                    O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return (errno != 0) ? -errno : -EIO;
        }
    }

    if (fd < 0) {
        return -EEXIST;
    }

    int rc = 0;
    if (len > 0) {
        rc = write_all_fd(fd, data, len);
    }
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }
    if (close(fd) < 0 && rc == 0) {
        rc = -errno;
    }
    if (rc != 0) {
        unlinkat(dirfd, tmp_name, 0);
        return rc;
    }

    if (linkat(dirfd, tmp_name, dirfd, dest_name, 0) < 0) {
        int err = errno;
        unlinkat(dirfd, tmp_name, 0);
        return -err;
    }

    unlinkat(dirfd, tmp_name, 0);
    return 0;
}

/*
 * Truss contract: kira_portal_commit_tmpfile
 *   requires:   (dirfd >= 0 || dirfd == AT_FDCWD), valid single-component dest_name, (len == 0 || data != NULL).
 *   ensures:    atomically writes, fsyncs, and links data as dest_name beneath dirfd via O_TMPFILE or fallback;
 *               returns 0 or -errno.
 *   terminates: always (bounded by len and fallback attempts).
 *   effects:    creates and links file beneath dirfd.
 */
int kira_portal_commit_tmpfile(int dirfd, const char *dest_name,
                               const void *data, size_t len) {
    if (dirfd < 0 && dirfd != AT_FDCWD) {
        return -EBADF;
    }
    int name_rc = validate_dest_name(dest_name);
    if (name_rc < 0) {
        return name_rc;
    }
    if (len > 0 && data == NULL) {
        return -EINVAL;
    }

    int fd = openat(dirfd, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) {
        if (errno == EOPNOTSUPP || errno == EISDIR || errno == EINVAL) {
            int fb_rc = commit_via_fallback_tmp(dirfd, dest_name, data, len);
            if (fb_rc == 0) {
                if (g_picker_state.usn_seq < UINT64_MAX) {
                    g_picker_state.usn_seq++;
                }
            } else if (fb_rc != -EEXIST) {
                kira_l3_sat_inc_u32(&g_picker_state.tmpfile_failures);
            }
            return fb_rc;
        }
        return -errno;
    }

    int rc = 0;
    if (len > 0) {
        rc = write_all_fd(fd, data, len);
    }
    if (rc == 0 && fsync(fd) < 0) {
        rc = -errno;
    }

    if (rc == 0) {
        if (linkat(fd, "", dirfd, dest_name, AT_EMPTY_PATH) < 0) {
            int err = errno;
            if (err == ENOENT || err == EPERM || err == EACCES || err == EOPNOTSUPP) {
                char proc_fd_path[64];
                int pn = snprintf(proc_fd_path, sizeof(proc_fd_path), "/proc/self/fd/%d", fd);
                if (pn <= 0 || (size_t)pn >= sizeof(proc_fd_path)) {
                    rc = -ENAMETOOLONG;
                } else if (linkat(AT_FDCWD, proc_fd_path, dirfd, dest_name, AT_SYMLINK_FOLLOW) < 0) {
                    rc = -errno;
                }
            } else {
                rc = -err;
            }
        }
    }

    if (close(fd) < 0 && rc == 0) {
        rc = -errno;
    }
    if (rc == 0) {
        if (g_picker_state.usn_seq < UINT64_MAX) {
            g_picker_state.usn_seq++;
        }
    } else if (rc != -EEXIST) {
        kira_l3_sat_inc_u32(&g_picker_state.tmpfile_failures);
    }

    return rc;
}

/* ============================================================================
 * Scoped URI-FD Media Picker & Hugepage Container Lease Broker
 * 0 B static .bss; supports >= 2 MiB MADV_HUGEPAGE arenas with uncapped scaling.
 * ============================================================================ */

/*
 * Truss contract: picker_now_mono_ns
 *   requires:   true.
 *   ensures:    returns monotonic clock timestamp in nanoseconds, or 0ULL on clock failure.
 *   terminates: always (O(1) syscall).
 *   effects:    none.
 */
static uint64_t picker_now_mono_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0) {
        return 0ULL;
    }
    uint64_t sec = (uint64_t)ts.tv_sec;
    uint64_t nsec = (uint64_t)ts.tv_nsec;
    if (sec > (UINT64_MAX - nsec) / 1000000000ULL) {
        return UINT64_MAX;
    }
    return sec * 1000000000ULL + nsec;
}

/*
 * Truss contract: picker_detect_media
 *   requires:   ro_fd >= 0.
 *   ensures:    reads up to 12 header bytes via pread and returns detected kira_media_kind_t or KIRA_MEDIA_UNKNOWN.
 *   terminates: always (bounded by 12 bytes).
 *   effects:    reads from ro_fd without altering file offset.
 */
static kira_media_kind_t picker_detect_media(int ro_fd) {
    if (ro_fd < 0) {
        return KIRA_MEDIA_UNKNOWN;
    }
    uint8_t hdr[12];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t n = pread(ro_fd, hdr + got, sizeof(hdr) - got, (off_t)got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KIRA_MEDIA_UNKNOWN;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }

    if (got >= 3U && hdr[0] == 0xFFU && hdr[1] == 0xD8U && hdr[2] == 0xFFU) {
        return KIRA_MEDIA_JPEG;
    }
    if (got >= 8U && memcmp(hdr, "\x89PNG\r\n\x1a\n", 8) == 0) {
        return KIRA_MEDIA_PNG;
    }
    if (got >= 12U && memcmp(hdr, "RIFF", 4) == 0 && memcmp(hdr + 8, "WEBP", 4) == 0) {
        return KIRA_MEDIA_WEBP;
    }
    if (got >= 8U && memcmp(hdr + 4, "ftyp", 4) == 0) {
        return KIRA_MEDIA_ISOBMFF;
    }
    return KIRA_MEDIA_UNKNOWN;
}

/*
 * Truss contract: picker_gen_token
 *   requires:   out != NULL with at least 16 writable bytes.
 *   ensures:    fills out[0..15] with random token bytes via getrandom or monotonic/PRNG fallback.
 *   terminates: always (bounded by 16 bytes).
 *   effects:    writes out[0..15] and may advance g_picker_state.prng_seq.
 */
static void picker_gen_token(uint8_t out[16]) {
    if (out == NULL) {
        return;
    }
    size_t got = 0;
#ifdef SYS_getrandom
    while (got < 16U) {
        long r = syscall(SYS_getrandom, out + got, 16U - got, 0U);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (r == 0) {
            break;
        }
        got += (size_t)r;
    }
#endif
    if (got < 16U) {
        uint64_t s0 = picker_now_mono_ns() ^
                      ((uint64_t)(unsigned int)getpid() << 32) ^
                      (++g_picker_state.prng_seq);
        uint64_t s1 = (s0 * 0xBF58476D1CE4E5B9ULL) ^
                      (s0 >> 27) ^
                      (++g_picker_state.prng_seq);
        memcpy(out, &s0, 8);
        memcpy(out + 8, &s1, 8);
    }
}

/*
 * Truss contract: picker_hex_val
 *   requires:   true.
 *   ensures:    returns 0..15 for ASCII hex digit c, or -1 otherwise.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static int picker_hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

/*
 * Truss contract: picker_parse_uri
 *   requires:   uri != NULL, tok_out != NULL (16 bytes).
 *   ensures:    validates exact "kira-media://<32-hex>" format (45 bytes) and decodes into tok_out;
 *               returns 0 on valid URI or -EINVAL otherwise.
 *   terminates: always (O(1)).
 *   effects:    writes tok_out[0..15] on success.
 */
static int picker_parse_uri(const char *uri, uint8_t tok_out[16]) {
    if (uri == NULL || tok_out == NULL) {
        return -EINVAL;
    }
    memset(tok_out, 0, 16U);
    if (strnlen(uri, 46U) != 45U || memcmp(uri, "kira-media://", 13U) != 0) {
        return -EINVAL;
    }
    for (size_t i = 0U; i < 16U; i++) {
        int hi = picker_hex_val(uri[13U + i * 2U]);
        int lo = picker_hex_val(uri[13U + i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            memset(tok_out, 0, 16U);
            return -EINVAL;
        }
        tok_out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/*
 * Truss contract: broker_leases_ptr
 *   requires:   broker != NULL.
 *   ensures:    returns typed lease array pointer iff broker is valid, initialized, and
 *               capacity fits within mapped_len when mmap-backed; else NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_picker_lease_t *broker_leases_ptr(const kira_portal_broker_t *broker) {
    if (broker == NULL || broker->magic != KIRA_PORTAL_BROKER_MAGIC ||
        broker->arena.ptr == NULL || broker->capacity == 0U) {
        return NULL;
    }
    if (!kira_huge_truss_is_aligned(broker->arena.ptr, _Alignof(kira_picker_lease_t))) {
        return NULL;
    }
    if (broker->arena.mapped_len > 0U &&
        (!kira_huge_truss_range_valid(broker->arena.ptr, broker->arena.mapped_len) ||
         broker->capacity > broker->arena.mapped_len / sizeof(kira_picker_lease_t))) {
        return NULL;
    }
    return (kira_picker_lease_t *)broker->arena.ptr;
}

/*
 * Truss contract: broker_sweep_impl
 *   requires:   leases != NULL || capacity == 0.
 *   ensures:    closes and clears all active leases with now_ns >= expires_ns and updates *active_count.
 *   terminates: always (O(capacity)).
 *   effects:    closes expired lease FDs, zeros expired slots, and decrements *active_count.
 */
static void broker_sweep_impl(kira_picker_lease_t *leases, size_t capacity,
                              size_t *active_count, uint64_t now_ns) {
    if (leases == NULL || capacity == 0U) {
        return;
    }
    if (active_count != NULL && *active_count == 0U) {
        return;
    }
    size_t seen = 0U;
    size_t target = (active_count != NULL) ? *active_count : capacity;
    for (size_t i = 0; i < capacity && seen < target; i++) {
        if (leases[i].in_use != 0U) {
            seen++;
            if (now_ns >= leases[i].expires_ns) {
                if (leases[i].ro_fd >= 0) {
                    close(leases[i].ro_fd);
                }
                memset(&leases[i], 0, sizeof(leases[i]));
                if (active_count != NULL && *active_count > 0U) {
                    (*active_count)--;
                }
            }
        }
    }
}

/*
 * Truss contract: broker_mint_impl
 *   requires:   leases != NULL, capacity > 0, root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 *   ensures:    sweeps expired leases, opens regular media file beneath root_dirfd, mints random kira-media://
 *               URI bound to peer_uid, and stores lease; returns 0 or negative errno.
 *   terminates: always (O(capacity)).
 *   effects:    opens media fd, mutates leases and *active_count, writes uri_out and optional *kind_out.
 */
static int broker_mint_impl(kira_picker_lease_t *leases, size_t capacity,
                            size_t *active_count, int root_dirfd,
                            const char *rel_path, uint32_t peer_uid,
                            uint32_t ttl_sec, uint8_t single_shot,
                            char uri_out[64], kira_media_kind_t *kind_out) {
    if (uri_out != NULL) {
        uri_out[0] = '\0';
    }
    if (kind_out != NULL) {
        *kind_out = KIRA_MEDIA_UNKNOWN;
    }
    if (leases == NULL || capacity == 0U || root_dirfd < 0 ||
        rel_path == NULL || ttl_sec < 1U || ttl_sec > 120U || uri_out == NULL) {
        return -EINVAL;
    }
    if (kira_l3_fs_anomaly_blocked() != 0) {
        return -EACCES;
    }

    uint64_t now_ns = picker_now_mono_ns();
    kira_picker_lease_t *slot = NULL;
    size_t seen = 0U;
    size_t target = (active_count != NULL) ? *active_count : capacity;
    for (size_t i = 0; i < capacity; i++) {
        if (leases[i].in_use != 0U) {
            seen++;
            if (now_ns >= leases[i].expires_ns) {
                if (leases[i].ro_fd >= 0) {
                    close(leases[i].ro_fd);
                }
                memset(&leases[i], 0, sizeof(leases[i]));
                if (active_count != NULL && *active_count > 0U) {
                    (*active_count)--;
                }
                if (slot == NULL) {
                    slot = &leases[i];
                }
            }
        } else if (slot == NULL) {
            slot = &leases[i];
        }
        if (slot != NULL && active_count != NULL && seen >= target) {
            break;
        }
    }
    if (slot == NULL) {
        return -ENOSPC;
    }

    int ro_fd = kira_portal_open_beneath(root_dirfd, rel_path, 0);
    if (ro_fd < 0) {
        return ro_fd;
    }

    kira_media_kind_t kind = picker_detect_media(ro_fd);
    if (kind == KIRA_MEDIA_UNKNOWN) {
        close(ro_fd);
        return -EINVAL;
    }

    uint8_t tok[16];
    picker_gen_token(tok);

    static const char kHex[] = "0123456789abcdef";
    memcpy(uri_out, "kira-media://", 13);
    for (size_t i = 0; i < 16U; i++) {
        uri_out[13U + i * 2U] = kHex[(tok[i] >> 4) & 0x0FU];
        uri_out[13U + i * 2U + 1U] = kHex[tok[i] & 0x0FU];
    }
    uri_out[45] = '\0';

    uint64_t ttl_ns = (uint64_t)ttl_sec * 1000000000ULL;
    uint64_t expires_ns = (now_ns <= UINT64_MAX - ttl_ns) ? (now_ns + ttl_ns) : UINT64_MAX;

    memset(slot, 0, sizeof(*slot));
    memcpy(slot->token, tok, sizeof(tok));
    slot->expires_ns = expires_ns;
    slot->ro_fd = ro_fd;
    slot->peer_uid = peer_uid;
    slot->media_kind = (uint8_t)kind;
    slot->single_shot = single_shot ? 1U : 0U;
    slot->in_use = 1U;
    if (active_count != NULL && *active_count < capacity) {
        (*active_count)++;
    }

    if (kind_out != NULL) {
        *kind_out = kind;
    }
    return 0;
}

/*
 * Truss contract: broker_redeem_impl
 *   requires:   leases != NULL, capacity > 0, sock_seqpacket >= 0, uri != NULL.
 *   ensures:    enforces 0-float INT8 anomaly gate (< 64), validates URI, constant-time matches token,
 *               checks SO_PEERCRED uid == lease->peer_uid (-EACCES), verifies O_RDONLY, grants ro_fd
 *               via SCM_RIGHTS, and revokes single-shot leases; returns 0 or -errno.
 *   terminates: always (O(capacity)).
 *   effects:    grants FD on sock_seqpacket and may close/clear single-shot lease.
 */
static int broker_redeem_impl(kira_picker_lease_t *leases, size_t capacity,
                              size_t *active_count, int sock_seqpacket,
                              const char *uri) {
    if (leases == NULL || capacity == 0U || sock_seqpacket < 0 || uri == NULL) {
        return -EINVAL;
    }
    if (kira_l3_fs_anomaly_blocked() != 0) {
        return -EACCES;
    }

    uint8_t want_tok[16];
    int parse_rc = picker_parse_uri(uri, want_tok);
    if (parse_rc < 0) {
        return parse_rc;
    }

    uint64_t now_ns = picker_now_mono_ns();
    broker_sweep_impl(leases, capacity, active_count, now_ns);

    kira_picker_lease_t *lease = NULL;
    size_t seen = 0U;
    size_t target = (active_count != NULL) ? *active_count : capacity;
    for (size_t i = 0; i < capacity && seen < target; i++) {
        if (leases[i].in_use == 0U) {
            continue;
        }
        seen++;
        uint8_t diff = 0U;
        for (size_t j = 0; j < 16U; j++) {
            diff |= (uint8_t)(leases[i].token[j] ^ want_tok[j]);
        }
        if (diff == 0U && lease == NULL) {
            lease = &leases[i];
        }
    }
    if (lease == NULL) {
        return -ENOENT;
    }

    struct ucred cred;
    int peer_rc = portal_verify_unix_peer(sock_seqpacket, 1, &cred);
    if (peer_rc < 0) {
        return peer_rc;
    }
    if (cred.uid != lease->peer_uid) {
        kira_l3_sat_inc_u32(&g_picker_state.uid_mismatch_hits);
        return -EACCES;
    }

    int fl = fcntl(lease->ro_fd, F_GETFL);
    if (fl < 0 || (fl & O_ACCMODE) != O_RDONLY) {
        return -EPERM;
    }

    if (lseek(lease->ro_fd, 0, SEEK_SET) < 0) {
        return -errno;
    }

    uint64_t rem_ns = (lease->expires_ns > now_ns) ? (lease->expires_ns - now_ns) : 0ULL;
    uint64_t ttl_sec_u64 = (rem_ns <= UINT64_MAX - 999999999ULL)
                               ? ((rem_ns + 999999999ULL) / 1000000000ULL)
                               : (rem_ns / 1000000000ULL);
    if (ttl_sec_u64 > UINT32_MAX) {
        ttl_sec_u64 = UINT32_MAX;
    }
    uint32_t ttl_rem = (ttl_sec_u64 == 0ULL) ? 1U : (uint32_t)ttl_sec_u64;

    int rc = kira_portal_grant_fd(sock_seqpacket, lease->ro_fd, ttl_rem);
    if (rc < 0) {
        return rc;
    }

    if (lease->single_shot != 0U) {
        if (lease->ro_fd >= 0) {
            close(lease->ro_fd);
        }
        memset(lease, 0, sizeof(*lease));
        if (active_count != NULL && *active_count > 0U) {
            (*active_count)--;
        }
    }
    return 0;
}

/*
 * Truss contract: picker_default_leases_ptr
 *   requires:   true.
 *   ensures:    returns typed default lease array pointer iff g_picker_state magic is valid,
 *               initialized, arena.ptr is properly aligned, and KIRA_PICKER_MAX_LEASES fits
 *               within a non-wrapping mapped_len when mmap-backed; else returns NULL.
 *   terminates: always (O(1)).
 *   effects:    none (pure).
 */
static kira_picker_lease_t *picker_default_leases_ptr(void) {
    if (g_picker_state.magic != KIRA_PICKER_STATE_MAGIC ||
        g_picker_state.initialized == 0U ||
        g_picker_state.arena.ptr == NULL) {
        return NULL;
    }
    if (!kira_huge_truss_is_aligned(g_picker_state.arena.ptr,
                                    _Alignof(kira_picker_lease_t))) {
        return NULL;
    }
    if (g_picker_state.arena.mapped_len > 0U &&
        (!kira_huge_truss_range_valid(g_picker_state.arena.ptr,
                                      g_picker_state.arena.mapped_len) ||
         (size_t)KIRA_PICKER_MAX_LEASES >
             g_picker_state.arena.mapped_len / sizeof(kira_picker_lease_t))) {
        return NULL;
    }
    return (kira_picker_lease_t *)g_picker_state.arena.ptr;
}

/*
 * Truss contract: picker_ensure_default_arena
 *   requires:   true.
 *   ensures:    returns validated pointer to KIRA_PICKER_MAX_LEASES lease slots in g_picker_state.arena, or NULL on OOM/invalid state.
 *   terminates: always (O(1)).
 *   effects:    may allocate g_picker_state.arena via kira_huge_alloc.
 */
static kira_picker_lease_t *picker_ensure_default_arena(void) {
    if (g_picker_state.magic != KIRA_PICKER_STATE_MAGIC) {
        return NULL;
    }
    if (g_picker_state.initialized != 0U && g_picker_state.arena.ptr != NULL) {
        return picker_default_leases_ptr();
    }
    size_t bytes = (size_t)KIRA_PICKER_MAX_LEASES * sizeof(kira_picker_lease_t);
    if (!kira_huge_alloc(bytes, true, &g_picker_state.arena)) {
        return NULL;
    }
    if (!kira_huge_truss_buf_valid(&g_picker_state.arena, bytes)) {
        kira_huge_free(&g_picker_state.arena);
        return NULL;
    }
    g_picker_state.initialized = 1U;
    return picker_default_leases_ptr();
}

/*
 * Truss contract: kira_portal_broker_init
 *   requires:   broker != NULL.
 *   ensures:    allocates >= 2 MiB MADV_HUGEPAGE lease table via kira_huge_alloc (uncapped) and
 *               initializes broker->capacity and broker->magic; returns 0 or -EINVAL/-EOVERFLOW/-ENOMEM.
 *   terminates: always (O(1) mmap/madvise).
 *   effects:    allocates hugepage arena and writes *broker.
 */
int kira_portal_broker_init(kira_portal_broker_t *broker, size_t min_leases) {
    if (broker == NULL) {
        return -EINVAL;
    }
    memset(broker, 0, sizeof(*broker));

    size_t bytes = KIRA_HUGEPAGE_SIZE;
    if (min_leases > 0U) {
        if (min_leases > (SIZE_MAX / sizeof(kira_picker_lease_t))) {
            return -EOVERFLOW;
        }
        size_t req_bytes = min_leases * sizeof(kira_picker_lease_t);
        if (req_bytes > bytes) {
            bytes = req_bytes;
        }
    }

    if (!kira_huge_alloc(bytes, true, &broker->arena)) {
        return -ENOMEM;
    }
    if (!kira_huge_truss_buf_valid(&broker->arena, bytes)) {
        kira_huge_free(&broker->arena);
        return -ENOMEM;
    }

    size_t total_bytes = (broker->arena.mapped_len > 0U) ? broker->arena.mapped_len : bytes;
    broker->capacity = total_bytes / sizeof(kira_picker_lease_t);
    if (broker->capacity == 0U) {
        kira_huge_free(&broker->arena);
        return -ENOMEM;
    }
    broker->active_count = 0U;
    broker->magic = KIRA_PORTAL_BROKER_MAGIC;
    g_picker_state.symlink_hits = 0U;
    g_picker_state.traversal_hits = 0U;
    g_picker_state.uid_mismatch_hits = 0U;
    g_picker_state.tmpfile_failures = 0U;
    g_picker_state.cmsg_trunc_hits = 0U;
    if (g_portal_audit.magic != KIRA_L3_BTREE_MAGIC) {
        (void)kira_l3_fs_journal_init(&g_portal_audit, 0U);
    }
    return 0;
}

/*
 * Truss contract: kira_portal_broker_destroy
 *   requires:   broker may be NULL or initialized kira_portal_broker_t.
 *   ensures:    closes all active lease FDs, frees hugepage arena via kira_huge_free, and zeros *broker.
 *   terminates: always (O(broker->capacity)).
 *   effects:    closes open lease FDs, unmaps/frees arena, clears *broker.
 */
void kira_portal_broker_destroy(kira_portal_broker_t *broker) {
    if (broker == NULL) {
        return;
    }
    kira_picker_lease_t *leases = broker_leases_ptr(broker);
    if (leases != NULL) {
        for (size_t i = 0; i < broker->capacity; i++) {
            if (leases[i].in_use != 0U && leases[i].ro_fd >= 0) {
                close(leases[i].ro_fd);
            }
        }
    }
    kira_huge_free(&broker->arena);
    memset(broker, 0, sizeof(*broker));
}

/*
 * Truss contract: kira_portal_broker_sweep
 *   requires:   broker may be NULL or initialized kira_portal_broker_t.
 *   ensures:    closes and clears all active leases in broker with now_ns >= expires_ns.
 *   terminates: always (O(broker->capacity)).
 *   effects:    closes expired lease FDs and updates broker->active_count.
 */
void kira_portal_broker_sweep(kira_portal_broker_t *broker, uint64_t now_ns) {
    kira_picker_lease_t *leases = broker_leases_ptr(broker);
    if (leases == NULL) {
        return;
    }
    broker_sweep_impl(leases, broker->capacity, &broker->active_count, now_ns);
}

/*
 * Truss contract: kira_portal_broker_mint_uri
 *   requires:   broker initialized, root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 *   ensures:    mints scoped kira-media:// URI backed by broker's hugepage lease table; returns 0 or -errno.
 *   terminates: always (O(broker->capacity)).
 *   effects:    opens media fd, mutates broker lease table, writes uri_out and optional *kind_out.
 */
int kira_portal_broker_mint_uri(kira_portal_broker_t *broker, int root_dirfd,
                                const char *rel_path, uint32_t peer_uid,
                                uint32_t ttl_sec, uint8_t single_shot,
                                char uri_out[64], kira_media_kind_t *kind_out) {
    kira_picker_lease_t *leases = broker_leases_ptr(broker);
    if (leases == NULL) {
        return -EINVAL;
    }
    int rc = broker_mint_impl(leases, broker->capacity, &broker->active_count,
                              root_dirfd, rel_path, peer_uid, ttl_sec,
                              single_shot, uri_out, kind_out);
    if (rc == 0) {
        if (g_picker_state.usn_seq < UINT64_MAX) {
            g_picker_state.usn_seq++;
        }
        if (g_portal_audit.magic == KIRA_L3_BTREE_MAGIC) {
            (void)kira_l3_usn_append(&g_portal_audit, g_picker_state.usn_seq,
                                     1U, peer_uid, picker_now_mono_ns());
        }
    }
    return rc;
}

/*
 * Truss contract: kira_portal_broker_redeem_fd
 *   requires:   broker initialized, sock_seqpacket >= 0, uri != NULL.
 *   ensures:    validates URI and SO_PEERCRED uid, grants ro_fd via SCM_RIGHTS; returns 0 or negative errno.
 *   terminates: always (O(broker->capacity)).
 *   effects:    grants FD on sock_seqpacket and may revoke single-shot lease.
 */
int kira_portal_broker_redeem_fd(kira_portal_broker_t *broker, int sock_seqpacket,
                                 const char *uri) {
    kira_picker_lease_t *leases = broker_leases_ptr(broker);
    if (leases == NULL) {
        return -EINVAL;
    }
    int rc = broker_redeem_impl(leases, broker->capacity, &broker->active_count,
                                sock_seqpacket, uri);
    if (rc == 0) {
        if (g_picker_state.usn_seq < UINT64_MAX) {
            g_picker_state.usn_seq++;
        }
        if (g_portal_audit.magic == KIRA_L3_BTREE_MAGIC) {
            uint32_t peer_uid = 0U;
            struct ucred cred;
            if (portal_verify_unix_peer(sock_seqpacket, 1, &cred) == 0) {
                peer_uid = (uint32_t)cred.uid;
            }
            (void)kira_l3_usn_append(&g_portal_audit, g_picker_state.usn_seq,
                                     2U, peer_uid, picker_now_mono_ns());
        }
    }
    return rc;
}

/*
 * Truss contract: kira_picker_reset_all
 *   requires:   true.
 *   ensures:    closes all active picker lease FDs and frees default picker arena.
 *   terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 *   effects:    closes open lease FDs and frees g_picker_state.arena.
 */
void kira_picker_reset_all(void) {
    kira_picker_lease_t *leases = picker_default_leases_ptr();
    if (leases != NULL) {
        for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
            if (leases[i].in_use != 0U && leases[i].ro_fd >= 0) {
                close(leases[i].ro_fd);
            }
        }
    }
    if (g_picker_state.arena.ptr != NULL) {
        kira_huge_free(&g_picker_state.arena);
    }
    g_picker_state.initialized = 0U;
    if (g_portal_audit.magic == KIRA_L3_BTREE_MAGIC) {
        kira_l3_fs_journal_destroy(&g_portal_audit);
    }
    g_picker_state.symlink_hits = 0U;
    g_picker_state.traversal_hits = 0U;
    g_picker_state.uid_mismatch_hits = 0U;
    g_picker_state.tmpfile_failures = 0U;
    g_picker_state.cmsg_trunc_hits = 0U;
}

/*
 * Truss contract: kira_picker_sweep_expired
 *   requires:   true.
 *   ensures:    closes and clears all active picker leases with now_ns >= expires_ns.
 *   terminates: always (O(KIRA_PICKER_MAX_LEASES)).
 *   effects:    closes expired lease FDs and mutates default picker arena.
 */
void kira_picker_sweep_expired(uint64_t now_ns) {
    kira_picker_lease_t *leases = picker_default_leases_ptr();
    if (leases == NULL) {
        return;
    }
    broker_sweep_impl(leases, KIRA_PICKER_MAX_LEASES, NULL, now_ns);
}

/*
 * Truss contract: kira_picker_mint_uri
 *   requires:   root_dirfd >= 0, rel_path != NULL, ttl_sec in [1, 120], uri_out != NULL.
 *   ensures:    opens rel_path beneath root_dirfd, verifies known media header, mints random kira-media:// URI
 *               bound to peer_uid, and stores lease in default picker arena; returns 0 or negative errno.
 *   terminates: always (bounded by KIRA_PICKER_MAX_LEASES).
 *   effects:    opens media fd, mutates default picker arena, writes uri_out and optional *kind_out.
 */
int kira_picker_mint_uri(int root_dirfd, const char *rel_path, uint32_t peer_uid,
                         uint32_t ttl_sec, uint8_t single_shot, char uri_out[64],
                         kira_media_kind_t *kind_out) {
    if (root_dirfd < 0 || rel_path == NULL || ttl_sec < 1U || ttl_sec > 120U ||
        uri_out == NULL) {
        return -EINVAL;
    }
    kira_picker_lease_t *leases = picker_ensure_default_arena();
    if (leases == NULL) {
        return -ENOMEM;
    }
    return broker_mint_impl(leases, KIRA_PICKER_MAX_LEASES, NULL,
                            root_dirfd, rel_path, peer_uid, ttl_sec,
                            single_shot, uri_out, kind_out);
}

/*
 * Truss contract: kira_picker_redeem_fd
 *   requires:   sock_seqpacket >= 0, uri != NULL.
 *   ensures:    constant-time matches token, verifies SO_PEERCRED uid == lease->peer_uid (-EACCES),
 *               grants ro_fd via SCM_RIGHTS, and revokes single-shot leases; returns 0 or negative errno.
 *   terminates: always (bounded by KIRA_PICKER_MAX_LEASES).
 *   effects:    grants FD on sock_seqpacket and may close/clear single-shot lease.
 */
int kira_picker_redeem_fd(int sock_seqpacket, const char *uri) {
    if (sock_seqpacket < 0 || uri == NULL) {
        return -EINVAL;
    }
    uint8_t want_tok[16];
    int parse_rc = picker_parse_uri(uri, want_tok);
    if (parse_rc < 0) {
        return parse_rc;
    }
    kira_picker_lease_t *leases = picker_default_leases_ptr();
    if (leases == NULL) {
        return -ENOENT;
    }
    return broker_redeem_impl(leases, KIRA_PICKER_MAX_LEASES, NULL, sock_seqpacket, uri);
}

#define KIRA_PORTAL_AUDIT_RING_MAGIC 0x4B504152U /* "KPAR" */

typedef struct {
    uint64_t seq;
    uint64_t timestamp_ns;
    uint32_t rights_mask;
    uint32_t expected_seal;
    uint32_t actual_seal;
    uint32_t open_flags;
    uint32_t leaked_fd_count;
    uint32_t symlink_escapes;
    int8_t   anomaly_score_i8;
    uint8_t  reserved[19];
    uint32_t crc32c;
} kira_portal_audit_ring_slot_t;

_Static_assert(sizeof(kira_portal_audit_ring_slot_t) == 64U,
               "kira_portal_audit_ring_slot_t == 64B");

typedef struct {
    kira_huge_buf_t arena;
    size_t          slot_cap;
    size_t          slot_head;
    uint64_t        next_seq;
    uint32_t        magic;
} kira_portal_audit_ring_t;

/*
 * Truss contract: kira_portal_lsm_broker_guard_i8
 *   requires:   true.
 *   ensures:    returns 127 (fail-closed) if O_NOFOLLOW is unset, symlink_escapes > 0,
 *               expected_seal != actual_seal, or (rights_mask & ~allowed_rights_mask) != 0;
 *               otherwise returns deterministic INT8 leak score clamped to [0, 126].
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    none (pure).
 */
static int8_t kira_portal_lsm_broker_guard_i8(uint32_t open_flags,
                                              uint32_t symlink_escapes,
                                              uint32_t leaked_fd_count,
                                              uint32_t expected_seal,
                                              uint32_t actual_seal,
                                              uint32_t rights_mask,
                                              uint32_t allowed_rights_mask) {
    if ((open_flags & (uint32_t)O_NOFOLLOW) == 0U ||
        symlink_escapes > 0U ||
        expected_seal != actual_seal ||
        (rights_mask & ~allowed_rights_mask) != 0U) {
        return (int8_t)127;
    }
    uint32_t score = (leaked_fd_count > 15U) ? 126U : (leaked_fd_count * 8U);
    if (score > 126U) {
        score = 126U;
    }
    return (int8_t)score;
}

/*
 * Truss contract: kira_portal_audit_ring_destroy
 *   requires:   ring may be NULL or an initialized/zeroed kira_portal_audit_ring_t.
 *   ensures:    releases ring->arena via kira_huge_free and zeroes *ring.
 *   terminates: always (O(1)).
 *   effects:    unmaps backing arena and clears *ring.
 */
static void kira_portal_audit_ring_destroy(kira_portal_audit_ring_t *ring) {
    if (ring == NULL) {
        return;
    }
    kira_huge_free(&ring->arena);
    memset(ring, 0, sizeof(*ring));
}

/*
 * Truss contract: kira_portal_audit_ring_init
 *   requires:   ring != NULL.
 *   ensures:    allocates a >= 2 MiB MADV_HUGEPAGE staging ring via kira_huge_alloc_tier
 *               with uncapped multi-MiB sizing (no 4 MiB ceiling), sets slot_cap, next_seq = 1,
 *               and magic on success; returns -EINVAL/-EOVERFLOW/-ENOMEM on failure.
 *   terminates: always (O(1)).
 *   effects:    allocates hugepage-tier arena and writes *ring.
 */
static int kira_portal_audit_ring_init(kira_portal_audit_ring_t *ring, size_t min_slots) {
    if (ring == NULL) {
        return -EINVAL;
    }
    memset(ring, 0, sizeof(*ring));
    size_t req_bytes = KIRA_HUGEPAGE_SIZE;
    if (min_slots > 0U) {
        if (min_slots > SIZE_MAX / sizeof(kira_portal_audit_ring_slot_t)) {
            return -EOVERFLOW;
        }
        size_t wanted = min_slots * sizeof(kira_portal_audit_ring_slot_t);
        if (wanted > req_bytes) {
            req_bytes = wanted;
        }
    }
    if (!kira_huge_alloc_tier(req_bytes, KIRA_HUGE_TIER_2M, true, &ring->arena) ||
        !kira_huge_truss_buf_valid(&ring->arena, req_bytes)) {
        kira_portal_audit_ring_destroy(ring);
        return -ENOMEM;
    }
    size_t backing = (ring->arena.mapped_len > 0U) ? ring->arena.mapped_len : req_bytes;
    ring->slot_cap = backing / sizeof(kira_portal_audit_ring_slot_t);
    if (ring->slot_cap == 0U) {
        kira_portal_audit_ring_destroy(ring);
        return -ENOMEM;
    }
    ring->next_seq = 1ULL;
    ring->magic = KIRA_PORTAL_AUDIT_RING_MAGIC;
    return 0;
}

/*
 * Truss contract: kira_portal_audit_ring_push
 *   requires:   ring != NULL, ring initialized with valid aligned arena.
 *   ensures:    records a 64 B CRC32C-sealed lease/audit entry scored by
 *               kira_portal_lsm_broker_guard_i8; returns the INT8 score [0..127]
 *               or negative errno on invalid/overflow state.
 *   terminates: always (O(1), 0 floating-point ops).
 *   effects:    mutates ring->arena, ring->slot_head, and ring->next_seq.
 */
static int kira_portal_audit_ring_push(kira_portal_audit_ring_t *ring,
                                       uint64_t timestamp_ns,
                                       uint32_t open_flags,
                                       uint32_t symlink_escapes,
                                       uint32_t leaked_fd_count,
                                       uint32_t expected_seal,
                                       uint32_t actual_seal,
                                       uint32_t rights_mask,
                                       uint32_t allowed_rights_mask) {
    if (ring == NULL || ring->magic != KIRA_PORTAL_AUDIT_RING_MAGIC ||
        ring->arena.ptr == NULL || ring->slot_cap == 0U || ring->next_seq == 0ULL) {
        return -EINVAL;
    }
    if (!kira_huge_truss_is_aligned(ring->arena.ptr, _Alignof(kira_portal_audit_ring_slot_t))) {
        return -EINVAL;
    }
    if (ring->arena.mapped_len > 0U &&
        (!kira_huge_truss_range_valid(ring->arena.ptr, ring->arena.mapped_len) ||
         ring->slot_cap > ring->arena.mapped_len / sizeof(kira_portal_audit_ring_slot_t))) {
        return -EINVAL;
    }
    if (ring->slot_head == SIZE_MAX || ring->next_seq == UINT64_MAX) {
        return -EOVERFLOW;
    }

    int8_t score = kira_portal_lsm_broker_guard_i8(open_flags, symlink_escapes,
                                                   leaked_fd_count, expected_seal,
                                                   actual_seal, rights_mask,
                                                   allowed_rights_mask);
    kira_portal_audit_ring_slot_t slot;
    memset(&slot, 0, sizeof(slot));
    slot.seq = ring->next_seq;
    ring->next_seq++;
    slot.timestamp_ns = timestamp_ns;
    slot.rights_mask = rights_mask;
    slot.expected_seal = expected_seal;
    slot.actual_seal = actual_seal;
    slot.open_flags = open_flags;
    slot.leaked_fd_count = leaked_fd_count;
    slot.symlink_escapes = symlink_escapes;
    slot.anomaly_score_i8 = score;
    slot.crc32c = kira_l3_crc32c(0U, &slot, offsetof(kira_portal_audit_ring_slot_t, crc32c));

    kira_portal_audit_ring_slot_t *slots = (kira_portal_audit_ring_slot_t *)ring->arena.ptr;
    slots[ring->slot_head % ring->slot_cap] = slot;
    ring->slot_head++;
    return (int)score;
}

/*
 * Truss contract: kira_portal_audit_batch_max_i8
 *   requires:   count == 0 || slots != NULL.
 *   ensures:    returns maximum anomaly_score_i8 across slots[0..count) as uint8_t in [0, 127],
 *               treating negative scores as fail-closed 127U; returns 0U if slots == NULL or count == 0.
 *   terminates: always (O(count), 0 floating-point ops).
 *   effects:    none (pure).
 */
static uint8_t kira_portal_audit_batch_max_i8(const kira_portal_audit_ring_slot_t *slots,
                                              size_t count) {
    if (slots == NULL || count == 0U) {
        return 0U;
    }
    uint8_t max_score = 0U;
    for (size_t i = 0U; i < count; i++) {
        int8_t s = slots[i].anomaly_score_i8;
        uint8_t u = (s < 0) ? 127U : (uint8_t)s;
        if (u > max_score) {
            max_score = u;
            if (max_score == 127U) {
                break;
            }
        }
    }
    return max_score;
}

/*
 * Truss contract: kira_portal_audit_ring_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff 2 MiB and >4 MiB hugepage staging allocation, overflow checks,
 *               CRC32C entry staging, batch max scanner, and INT8 LSM fail-closed guard checks all pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    temporarily allocates and frees hugepage-tier staging rings.
 */
static int kira_portal_audit_ring_selftest(void) {
    kira_portal_audit_ring_t ring;
    if (kira_portal_audit_ring_init(NULL, 0U) != -EINVAL ||
        kira_portal_audit_ring_init(&ring, SIZE_MAX) != -EOVERFLOW) {
        return -EPROTO;
    }
    if (kira_portal_audit_ring_init(&ring, 0U) != 0) {
        return -ENOMEM;
    }
    if (ring.slot_cap < (KIRA_HUGEPAGE_SIZE / sizeof(kira_portal_audit_ring_slot_t)) ||
        !kira_huge_truss_buf_valid(&ring.arena, KIRA_HUGEPAGE_SIZE)) {
        kira_portal_audit_ring_destroy(&ring);
        return -EPROTO;
    }
    const uint32_t allowed = 0x0FU;
    if (kira_portal_audit_ring_push(&ring, 1ULL, (uint32_t)O_NOFOLLOW, 0U, 0U,
                                    0x5AU, 0x5AU, 0x03U, allowed) != 0 ||
        kira_portal_audit_ring_push(&ring, 2ULL, (uint32_t)O_NOFOLLOW, 0U, 3U,
                                    0x5AU, 0x5AU, 0x03U, allowed) != 24 ||
        kira_portal_audit_ring_push(&ring, 3ULL, (uint32_t)O_NOFOLLOW, 0U, 20U,
                                    0x5AU, 0x5AU, 0x03U, allowed) != 126 ||
        kira_portal_audit_ring_push(&ring, 4ULL, 0U, 0U, 0U,
                                    0x5AU, 0x5AU, 0x03U, allowed) != 127 ||
        kira_portal_audit_ring_push(&ring, 5ULL, (uint32_t)O_NOFOLLOW, 1U, 0U,
                                    0x5AU, 0x5AU, 0x03U, allowed) != 127 ||
        kira_portal_audit_ring_push(&ring, 6ULL, (uint32_t)O_NOFOLLOW, 0U, 0U,
                                    0x5AU, 0x5BU, 0x03U, allowed) != 127 ||
        kira_portal_audit_ring_push(&ring, 7ULL, (uint32_t)O_NOFOLLOW, 0U, 0U,
                                    0x5AU, 0x5AU, 0x10U, allowed) != 127) {
        kira_portal_audit_ring_destroy(&ring);
        return -EPROTO;
    }
    const kira_portal_audit_ring_slot_t *slots =
        (const kira_portal_audit_ring_slot_t *)ring.arena.ptr;
    if (kira_portal_audit_batch_max_i8(NULL, 4U) != 0U ||
        kira_portal_audit_batch_max_i8(slots, 0U) != 0U ||
        kira_portal_audit_batch_max_i8(slots, 2U) != 24U ||
        kira_portal_audit_batch_max_i8(slots, 3U) != 126U ||
        kira_portal_audit_batch_max_i8(slots, 7U) != 127U) {
        kira_portal_audit_ring_destroy(&ring);
        return -EPROTO;
    }
    kira_portal_audit_ring_destroy(&ring);

    /* Confirm uncapped multi-MiB allocation beyond 4 MiB succeeds. */
    if (kira_portal_audit_ring_init(&ring, 81920U) != 0) {
        return -ENOMEM;
    }
    int ok = (ring.arena.mapped_len >= 5U * 1024U * 1024U &&
              ring.slot_cap >= 81920U &&
              kira_huge_truss_buf_valid(&ring.arena,
                                        81920U * sizeof(kira_portal_audit_ring_slot_t)));
    kira_portal_audit_ring_destroy(&ring);
    return ok ? 0 : -EPROTO;
}

/*
 * Truss contract: kira_portal_run_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff symlink/dir/traversal rejection, secctx validation & roundtrip,
 *               SCM_RIGHTS grant/recv roundtrip, and O_TMPFILE commit checks pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates and cleans up temporary directory, files, and socketpairs.
 */
int kira_portal_run_selftest(void) {
    char tmpdir[128];
    char *created = NULL;

    struct stat build_st;
    if (stat("./build", &build_st) == 0 && S_ISDIR(build_st.st_mode)) {
        snprintf(tmpdir, sizeof(tmpdir), "./build/kira_portal_st_XXXXXX");
        created = mkdtemp(tmpdir);
    }
    if (created == NULL) {
        snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_portal_st_XXXXXX");
        created = mkdtemp(tmpdir);
    }
    if (created == NULL) {
        return -errno;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        int err = errno;
        rmdir(tmpdir);
        return -err;
    }

    int sp[2] = { -1, -1 };
    int sec_sp[2] = { -1, -1 };
    int rc = 0;
    int opened_fd = -1;
    int commit_fd = -1;
    int rx_listen = -1;
    int rx_close = -1;
    kira_portal_grant_t grant;
    grant.fd = -1;
    grant.grant_ttl_sec = 0;
    grant.writable = 0;

    static const char kSeedPayload[] = "kira-portal-fd-seed-v0.1.0-alpha";
    static const char kCommitPayload[] = "kira-portal-atomic-tmpfile-commit-payload";

    int seed_fd = openat(dirfd, "seed.txt",
                         O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (seed_fd < 0) {
        rc = -errno;
        goto cleanup;
    }
    rc = write_all_fd(seed_fd, kSeedPayload, sizeof(kSeedPayload) - 1U);
    close(seed_fd);
    if (rc < 0) {
        goto cleanup;
    }

    if (mkdirat(dirfd, "subdir", 0700) < 0) {
        rc = -errno;
        goto cleanup;
    }

    if (symlinkat("seed.txt", dirfd, "link_to_seed.txt") < 0) {
        rc = -errno;
        goto cleanup;
    }

    /* 1. Verify symlink rejection. */
    int sym_fd = kira_portal_open_beneath(dirfd, "link_to_seed.txt", 0);
    if (sym_fd >= 0) {
        close(sym_fd);
        rc = -EPERM;
        goto cleanup;
    }

    /* 2. Verify directory FD rejection (S_ISDIR -> -EISDIR). */
    int sub_fd = kira_portal_open_beneath(dirfd, "subdir", 0);
    if (sub_fd >= 0) {
        close(sub_fd);
        rc = -EPERM;
        goto cleanup;
    }
    if (sub_fd != -EISDIR) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 3. Verify path traversal and malformed relative path rejection. */
    static const char *const kBadPaths[] = {
        "/etc/passwd",
        "../seed.txt",
        "subdir/../seed.txt",
        "subdir//seed.txt",
        "seed.txt/",
        ".",
        ""
    };
    for (size_t i = 0; i < sizeof(kBadPaths) / sizeof(kBadPaths[0]); i++) {
        int bad_fd = kira_portal_open_beneath(dirfd, kBadPaths[i], 0);
        if (bad_fd >= 0) {
            close(bad_fd);
            rc = -EPERM;
            goto cleanup;
        }
        if (bad_fd != -EINVAL) {
            rc = -EPROTO;
            goto cleanup;
        }
    }
    if (kira_portal_open_beneath(dirfd, NULL, 0) != -EINVAL) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 3b. Verify DOS/NT lexical hazard rejection and valid relative path acceptance. */
    static const char *const kDosNtHazards[] = {
        "C:seed.txt",
        "seed.txt:Zone.Identifier",
        "seed.txt.",
        "seed.txt ",
        "subdir./seed.txt",
        "subdir /seed.txt",
        "CON",
        "con.txt",
        "PRN",
        "aux.bin",
        "NUL",
        "nul.json",
        "COM1",
        "com9.log",
        "subdir/LPT1",
        "subdir/lpt9.dat",
        "wild*.txt",
        "what?.txt",
        "quot\".txt",
        "lt<.txt",
        "gt>.txt",
        "pipe|.txt"
    };
    for (size_t i = 0; i < sizeof(kDosNtHazards) / sizeof(kDosNtHazards[0]); i++) {
        if (kira_portal_validate_dos_nt_rel_path(kDosNtHazards[i]) != -EINVAL) {
            rc = -EPROTO;
            goto cleanup;
        }
        int haz_fd = kira_portal_open_beneath(dirfd, kDosNtHazards[i], 0);
        if (haz_fd >= 0) {
            close(haz_fd);
            rc = -EPERM;
            goto cleanup;
        }
        if (haz_fd != -EINVAL) {
            rc = -EPROTO;
            goto cleanup;
        }
    }
    static const char *const kValidRelPaths[] = {
        "seed.txt",
        "subdir/seed.txt",
        "console.txt",
        "COM0",
        "COM10",
        "LPT0"
    };
    for (size_t i = 0; i < sizeof(kValidRelPaths) / sizeof(kValidRelPaths[0]); i++) {
        if (kira_portal_validate_dos_nt_rel_path(kValidRelPaths[i]) != 0) {
            rc = -EPROTO;
            goto cleanup;
        }
    }

    /* 3c. Verify ASCII case-fold hash determinism and open-path anomaly fail-closed gate. */
    if (kira_portal_fold_hash_u32(NULL, 4U) != 0U ||
        kira_portal_fold_hash_u32("seed.txt", 0U) != 0U ||
        kira_portal_fold_hash_u32("seed.txt", 8U) !=
            kira_portal_fold_hash_u32("SEED.TXT", 8U) ||
        kira_portal_fold_hash_u32("Seed.Txt", 8U) !=
            kira_portal_fold_hash_u32("seed.txt", 8U) ||
        kira_portal_fold_hash_u32("seed.txt", 8U) ==
            kira_portal_fold_hash_u32("other.tx", 8U)) {
        rc = -EPROTO;
        goto cleanup;
    }
    {
        uint32_t saved_symlink_hits = g_picker_state.symlink_hits;
        g_picker_state.symlink_hits = 4U;
        int blocked_fd = kira_portal_open_beneath(dirfd, "seed.txt", 0);
        g_picker_state.symlink_hits = saved_symlink_hits;
        if (blocked_fd >= 0) {
            close(blocked_fd);
            rc = -EPERM;
            goto cleanup;
        }
        if (blocked_fd != -EPERM) {
            rc = -EPROTO;
            goto cleanup;
        }
    }

    /* 4. Open regular file beneath dirfd and roundtrip via SCM_RIGHTS. */
    opened_fd = kira_portal_open_beneath(dirfd, "seed.txt", 0);
    if (opened_fd < 0) {
        rc = opened_fd;
        goto cleanup;
    }

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp) < 0) {
        rc = -errno;
        goto cleanup;
    }

    rc = kira_portal_grant_fd(sp[0], opened_fd, KIRA_PORTAL_DEFAULT_TTL_SEC);
    if (rc < 0) {
        goto cleanup;
    }

    rc = kira_portal_recv_fd(sp[1], &grant);
    if (rc < 0) {
        goto cleanup;
    }
    if (grant.fd < 0 ||
        grant.grant_ttl_sec != KIRA_PORTAL_DEFAULT_TTL_SEC ||
        grant.writable != 0U) {
        rc = -EPROTO;
        goto cleanup;
    }

    char read_buf[128];
    size_t read_len = 0;
    rc = read_all_fd(grant.fd, read_buf, sizeof(read_buf), &read_len);
    if (rc < 0) {
        goto cleanup;
    }
    if (read_len != (sizeof(kSeedPayload) - 1U) ||
        memcmp(read_buf, kSeedPayload, read_len) != 0) {
        rc = -EIO;
        goto cleanup;
    }

    /* 5. Verify secctx validation and SCM_RIGHTS roundtrip. */
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sec_sp) < 0) {
        rc = -errno;
        goto cleanup;
    }
    kira_portal_secctx_req_t bad_secctx;
    memset(&bad_secctx, 0, sizeof(bad_secctx));
    snprintf(bad_secctx.app_id, sizeof(bad_secctx.app_id), "../bad");
    snprintf(bad_secctx.sandbox_engine, sizeof(bad_secctx.sandbox_engine), "bwrap");
    if (kira_portal_register_secctx(sec_sp[0], opened_fd, grant.fd, &bad_secctx) != -EINVAL) {
        rc = -EPROTO;
        goto cleanup;
    }

    kira_portal_secctx_req_t sec_req;
    memset(&sec_req, 0, sizeof(sec_req));
    sec_req.magic = KIRA_PORTAL_SECCTX_MAGIC;
    sec_req.version = KIRA_PORTAL_SECCTX_VERSION;
    snprintf(sec_req.app_id, sizeof(sec_req.app_id), "org.kiraos.PortalTest");
    snprintf(sec_req.sandbox_engine, sizeof(sec_req.sandbox_engine), "kira-sandbox");
    snprintf(sec_req.instance_id, sizeof(sec_req.instance_id), "inst-01");
    sec_req.allow_screencopy = 0U;

    rc = kira_portal_register_secctx(sec_sp[0], opened_fd, grant.fd, &sec_req);
    if (rc < 0) {
        goto cleanup;
    }
    kira_portal_secctx_req_t rx_sec;
    rc = kira_portal_recv_secctx(sec_sp[1], &rx_sec, &rx_listen, &rx_close);
    if (rc < 0) {
        goto cleanup;
    }
    if (rx_listen < 0 || rx_close < 0 ||
        strcmp(rx_sec.app_id, "org.kiraos.PortalTest") != 0 ||
        strcmp(rx_sec.sandbox_engine, "kira-sandbox") != 0) {
        rc = -EBADMSG;
        goto cleanup;
    }

    /* 6. Verify kira_portal_commit_tmpfile atomic commit + readback. */
    rc = kira_portal_commit_tmpfile(dirfd, "committed.bin",
                                    kCommitPayload, sizeof(kCommitPayload) - 1U);
    if (rc < 0) {
        goto cleanup;
    }

    commit_fd = kira_portal_open_beneath(dirfd, "committed.bin", 0);
    if (commit_fd < 0) {
        rc = commit_fd;
        goto cleanup;
    }

    memset(read_buf, 0, sizeof(read_buf));
    read_len = 0;
    rc = read_all_fd(commit_fd, read_buf, sizeof(read_buf), &read_len);
    if (rc < 0) {
        goto cleanup;
    }
    if (read_len != (sizeof(kCommitPayload) - 1U) ||
        memcmp(read_buf, kCommitPayload, read_len) != 0) {
        rc = -EIO;
        goto cleanup;
    }

    /* 7. Verify 2 MiB HugePage USN journal (multi-MiB scaling), proof-chain replay, tamper rejection, MCB CoW, and INT8 FS anomaly gate */
    {
        kira_l3_fs_journal_t l3j;
        if (kira_l3_fs_journal_init(&l3j, 12288U) != 0) {
            rc = -ENOMEM;
            goto cleanup;
        }
        uint64_t verified_lsn = 99ULL;
        if (kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != 0 ||
            verified_lsn != 0ULL) {
            kira_l3_fs_journal_destroy(&l3j);
            rc = -EPROTO;
            goto cleanup;
        }
        kira_l3_mcb_run_t src_run = { .vcn = 0ULL, .lcn = 100ULL, .cluster_count = 8U, .cow_flags = 0U };
        kira_l3_mcb_run_t dst_run;
        uint32_t self_uid = (uint32_t)getuid();
        if (l3j.node_arena.mapped_len < 6U * 1024U * 1024U ||
            kira_l3_mcb_clone_cow(&src_run, &dst_run, 200ULL) != 0 ||
            dst_run.lcn != 200ULL || (dst_run.cow_flags & 1U) == 0U ||
            kira_l3_usn_append(&l3j, 0x1001ULL, 1U, self_uid, picker_now_mono_ns()) != 0 ||
            kira_l3_usn_append(&l3j, 0x1002ULL, 2U, self_uid, picker_now_mono_ns()) != 0 ||
            kira_l3_usn_append(&l3j, 0x1003ULL, 4U, self_uid, picker_now_mono_ns()) != 0 ||
            l3j.next_lsn != 4ULL ||
            kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != 0 ||
            verified_lsn != 3ULL) {
            kira_l3_fs_journal_destroy(&l3j);
            rc = -EPROTO;
            goto cleanup;
        }
        /* Tamper with retained event payload and confirm replay verification rejects it. */
        kira_l3_usn_event_t *events = (kira_l3_usn_event_t *)l3j.usn_arena.ptr;
        events[1].uid ^= 1U;
        if (kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != -EBADMSG ||
            verified_lsn != 0ULL) {
            kira_l3_fs_journal_destroy(&l3j);
            rc = -EPROTO;
            goto cleanup;
        }
        /* Verify misaligned ptr, zero next_lsn, and oversized usn_cap fail closed. */
        void *orig_ptr = l3j.usn_arena.ptr;
        size_t orig_cap = l3j.usn_cap;
        uint64_t orig_lsn = l3j.next_lsn;
        l3j.usn_arena.ptr = (uint8_t *)orig_ptr + 1U;
        if (kira_l3_usn_append(&l3j, 0x1004ULL, 1U, self_uid, picker_now_mono_ns()) != -EINVAL ||
            kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != -EINVAL) {
            l3j.usn_arena.ptr = orig_ptr;
            kira_l3_fs_journal_destroy(&l3j);
            rc = -EPROTO;
            goto cleanup;
        }
        l3j.usn_arena.ptr = orig_ptr;
        l3j.next_lsn = 0ULL;
        if (kira_l3_usn_append(&l3j, 0x1004ULL, 1U, self_uid, picker_now_mono_ns()) != -EINVAL ||
            kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != -EINVAL) {
            l3j.next_lsn = orig_lsn;
            kira_l3_fs_journal_destroy(&l3j);
            rc = -EPROTO;
            goto cleanup;
        }
        l3j.next_lsn = orig_lsn;
        if (l3j.usn_arena.mapped_len > 0U) {
            l3j.usn_cap = (l3j.usn_arena.mapped_len / sizeof(kira_l3_usn_event_t)) + 1U;
            if (kira_l3_usn_append(&l3j, 0x1004ULL, 1U, self_uid, picker_now_mono_ns()) != -EINVAL ||
                kira_l3_fs_journal_replay_verify(&l3j, &verified_lsn) != -EINVAL) {
                l3j.usn_cap = orig_cap;
                kira_l3_fs_journal_destroy(&l3j);
                rc = -EPROTO;
                goto cleanup;
            }
            l3j.usn_cap = orig_cap;
        }
        kira_l3_fs_journal_destroy(&l3j);
        if (kira_l3_score_fs_anomaly_i8(4U, 0U, 0U, 0U) < KIRA_L3_FS_ANOMALY_BLOCK) {
            rc = -EPROTO;
            goto cleanup;
        }
    }

    /* 8. Negative/regression checks: control bytes, backslash, bad fds, no-overwrite, overflow. */
    {
        int sub_wr_fd = kira_portal_open_beneath(dirfd, "subdir", 1);
        if (sub_wr_fd >= 0) {
            close(sub_wr_fd);
            rc = -EPERM;
            goto cleanup;
        }
        if (sub_wr_fd != -EISDIR) {
            rc = -EPROTO;
            goto cleanup;
        }
    }
    if (kira_portal_validate_dos_nt_rel_path("seed\x01.txt") != -EINVAL ||
        kira_portal_validate_dos_nt_rel_path("seed\x7f.txt") != -EINVAL ||
        kira_portal_validate_dos_nt_rel_path("subdir\\seed.txt") != -EINVAL ||
        kira_portal_open_beneath(-1, "seed.txt", 0) != -EBADF ||
        kira_portal_open_beneath(opened_fd, "seed.txt", 0) >= 0 ||
        kira_portal_commit_tmpfile(-1, "x.bin", kCommitPayload, 1U) != -EBADF ||
        kira_portal_commit_tmpfile(dirfd, "bad/name", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "bad\\name", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "bad:name", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "trail.", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "trail ", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "CON.txt", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "bad\x01name", kCommitPayload, 1U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "dup.bin", NULL, 4U) != -EINVAL ||
        kira_portal_commit_tmpfile(dirfd, "committed.bin", kCommitPayload, 1U) != -EEXIST ||
        kira_portal_grant_fd(sp[0], opened_fd, 0U) != -EINVAL ||
        kira_portal_grant_fd(sp[0], dirfd, 10U) != -EISDIR ||
        kira_portal_recv_fd(sp[1], NULL) != -EINVAL ||
        kira_l3_fs_journal_init(NULL, 0U) != -EINVAL) {
        rc = -EPROTO;
        goto cleanup;
    }
    {
        kira_l3_fs_journal_t ovf_j;
        if (kira_l3_fs_journal_init(&ovf_j, SIZE_MAX) != -EOVERFLOW) {
            rc = -EPROTO;
            goto cleanup;
        }
        kira_portal_secctx_req_t bad_magic = sec_req;
        bad_magic.magic = 0xDEADBEEFU;
        if (kira_portal_register_secctx(sec_sp[0], opened_fd, grant.fd, &bad_magic) != -EINVAL) {
            rc = -EPROTO;
            goto cleanup;
        }
        kira_portal_secctx_req_t bad_ver = sec_req;
        bad_ver.version = 99U;
        if (kira_portal_register_secctx(sec_sp[0], opened_fd, grant.fd, &bad_ver) != -EINVAL) {
            rc = -EPROTO;
            goto cleanup;
        }
        /* Confirm extra-FD secctx SCM_RIGHTS frame fails closed and feeds INT8 anomaly gate. */
        uint32_t saved_cmsg_hits = g_picker_state.cmsg_trunc_hits;
        struct iovec smuggle_iov = { .iov_base = &sec_req, .iov_len = sizeof(sec_req) };
        union {
            char buf[CMSG_SPACE(sizeof(int) * 3)];
            struct cmsghdr align;
        } smuggle_cmsg;
        memset(&smuggle_cmsg, 0, sizeof(smuggle_cmsg));
        struct msghdr smuggle_msg;
        memset(&smuggle_msg, 0, sizeof(smuggle_msg));
        smuggle_msg.msg_iov = &smuggle_iov;
        smuggle_msg.msg_iovlen = 1;
        smuggle_msg.msg_control = smuggle_cmsg.buf;
        smuggle_msg.msg_controllen = sizeof(smuggle_cmsg.buf);
        struct cmsghdr *sc = CMSG_FIRSTHDR(&smuggle_msg);
        int three_fds[3] = { opened_fd, grant.fd, commit_fd };
        if (sc != NULL) {
            sc->cmsg_level = SOL_SOCKET;
            sc->cmsg_type = SCM_RIGHTS;
            sc->cmsg_len = CMSG_LEN(sizeof(three_fds));
            memcpy(CMSG_DATA(sc), three_fds, sizeof(three_fds));
            if (sendmsg(sec_sp[0], &smuggle_msg, MSG_NOSIGNAL) == (ssize_t)sizeof(sec_req)) {
                int s_listen = -1;
                int s_close = -1;
                kira_portal_secctx_req_t s_rx;
                if (kira_portal_recv_secctx(sec_sp[1], &s_rx, &s_listen, &s_close) != -EBADMSG ||
                    s_listen >= 0 || s_close >= 0 ||
                    g_picker_state.cmsg_trunc_hits <= saved_cmsg_hits) {
                    if (s_listen >= 0) {
                        close(s_listen);
                    }
                    if (s_close >= 0) {
                        close(s_close);
                    }
                    g_picker_state.cmsg_trunc_hits = saved_cmsg_hits;
                    rc = -EPROTO;
                    goto cleanup;
                }
            }
        }
        g_picker_state.cmsg_trunc_hits = saved_cmsg_hits;
    }

    rc = kira_portal_audit_ring_selftest();
    if (rc != 0) {
        goto cleanup;
    }

    rc = 0;

cleanup:
    if (rx_listen >= 0) {
        close(rx_listen);
    }
    if (rx_close >= 0) {
        close(rx_close);
    }
    if (commit_fd >= 0) {
        close(commit_fd);
    }
    if (grant.fd >= 0) {
        close(grant.fd);
    }
    if (opened_fd >= 0) {
        close(opened_fd);
    }
    if (sec_sp[0] >= 0) {
        close(sec_sp[0]);
    }
    if (sec_sp[1] >= 0) {
        close(sec_sp[1]);
    }
    if (sp[0] >= 0) {
        close(sp[0]);
    }
    if (sp[1] >= 0) {
        close(sp[1]);
    }

    unlinkat(dirfd, "committed.bin", 0);
    unlinkat(dirfd, "link_to_seed.txt", 0);
    unlinkat(dirfd, "seed.txt", 0);
    unlinkat(dirfd, "subdir", AT_REMOVEDIR);
    close(dirfd);
    rmdir(tmpdir);

    return rc;
}

/*
 * Truss contract: kira_picker_w30_selftest
 *   requires:   true.
 *   ensures:    returns 0 iff mint/redeem, single-shot replay, UID check, symlink/URI rejection,
 *               capacity check, and 2 MiB MADV_HUGEPAGE broker tests pass.
 *   terminates: always (fixed finite sequence).
 *   effects:    creates/cleans temporary files and socketpair; resets default picker arena.
 */
int kira_picker_w30_selftest(void) {
    char tmpdir[128];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/kira_picker_st_XXXXXX");
    if (mkdtemp(tmpdir) == NULL) {
        return -errno;
    }

    int dirfd = open(tmpdir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd < 0) {
        int err = errno;
        rmdir(tmpdir);
        return -err;
    }

    int sv[2] = { -1, -1 };
    int rc = 0;
    kira_portal_grant_t grant = { .fd = -1, .grant_ttl_sec = 0U, .writable = 0U };
    kira_portal_broker_t huge_broker;
    memset(&huge_broker, 0, sizeof(huge_broker));

    uint32_t my_uid = (uint32_t)getuid();
    char uri[64];
    kira_media_kind_t kind = KIRA_MEDIA_UNKNOWN;

    static const uint8_t kJpeg[] = {
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01
    };
    int fd = openat(dirfd, "photo.jpg", O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        rc = -errno;
        goto cleanup;
    }
    rc = write_all_fd(fd, kJpeg, sizeof(kJpeg));
    close(fd);
    if (rc < 0) {
        goto cleanup;
    }
    if (symlinkat("photo.jpg", dirfd, "sym.jpg") < 0) {
        rc = -errno;
        goto cleanup;
    }

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
        rc = -errno;
        goto cleanup;
    }

    kira_picker_reset_all();

    /* 1. Mint + redeem single-shot JPEG lease, verify O_RDONLY */
    rc = kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 1U, uri, &kind);
    if (rc != 0 || kind != KIRA_MEDIA_JPEG) {
        rc = (rc != 0) ? rc : -EPROTO;
        goto cleanup;
    }
    rc = kira_picker_redeem_fd(sv[0], uri);
    if (rc != 0) {
        goto cleanup;
    }
    rc = kira_portal_recv_fd(sv[1], &grant);
    if (rc != 0 || grant.fd < 0 ||
        (fcntl(grant.fd, F_GETFL) & O_ACCMODE) != O_RDONLY) {
        rc = (rc != 0) ? rc : -EPERM;
        goto cleanup;
    }
    close(grant.fd);
    grant.fd = -1;

    /* 2. Single-shot replay must return -ENOENT */
    if (kira_picker_redeem_fd(sv[0], uri) != -ENOENT) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 3. Malformed picker URI rejection */
    if (kira_picker_redeem_fd(sv[0], "http://127.0.0.1/photo.jpg") != -EINVAL ||
        kira_picker_redeem_fd(sv[0], "kira-media://short") != -EINVAL ||
        kira_picker_redeem_fd(sv[0], "kira-media://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz") != -EINVAL) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 4. Wrong-UID SO_PEERCRED must return -EACCES */
    rc = kira_picker_mint_uri(dirfd, "photo.jpg", my_uid + 1U, 60U, 1U, uri, NULL);
    if (rc != 0 || kira_picker_redeem_fd(sv[0], uri) != -EACCES) {
        rc = -EACCES;
        goto cleanup;
    }

    /* 5. Symlink rejection */
    if (kira_picker_mint_uri(dirfd, "sym.jpg", my_uid, 60U, 1U, uri, NULL) >= 0) {
        rc = -EPERM;
        goto cleanup;
    }

    /* 6. 17th lease must return -ENOSPC */
    kira_picker_reset_all();
    for (size_t i = 0; i < KIRA_PICKER_MAX_LEASES; i++) {
        if (kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 0U, uri, NULL) != 0) {
            rc = -ENOSPC;
            goto cleanup;
        }
    }
    if (kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 60U, 0U, uri, NULL) != -ENOSPC) {
        rc = -EPROTO;
        goto cleanup;
    }

    /* 7. 2 MiB MADV_HUGEPAGE large container session broker */
    rc = kira_portal_broker_init(&huge_broker, 0U);
    if (rc != 0 ||
        huge_broker.capacity < (KIRA_HUGEPAGE_SIZE / sizeof(kira_picker_lease_t)) ||
        !kira_huge_truss_buf_valid(&huge_broker.arena, KIRA_HUGEPAGE_SIZE)) {
        rc = (rc != 0) ? rc : -ENOMEM;
        goto cleanup;
    }
    for (size_t i = 0; i < 32U; i++) {
        rc = kira_portal_broker_mint_uri(&huge_broker, dirfd, "photo.jpg",
                                         my_uid, 60U, (i == 31U) ? 1U : 0U,
                                         uri, &kind);
        if (rc != 0 || kind != KIRA_MEDIA_JPEG) {
            rc = (rc != 0) ? rc : -EPROTO;
            goto cleanup;
        }
    }
    if (huge_broker.active_count != 32U) {
        rc = -EPROTO;
        goto cleanup;
    }
    rc = kira_portal_broker_redeem_fd(&huge_broker, sv[0], uri);
    if (rc != 0 || huge_broker.active_count != 31U) {
        rc = (rc != 0) ? rc : -EPROTO;
        goto cleanup;
    }
    rc = kira_portal_recv_fd(sv[1], &grant);
    if (rc != 0 || grant.fd < 0) {
        rc = (rc != 0) ? rc : -EIO;
        goto cleanup;
    }
    close(grant.fd);
    grant.fd = -1;

    kira_portal_broker_sweep(&huge_broker, UINT64_MAX);
    if (huge_broker.active_count != 0U) {
        rc = -EPROTO;
        goto cleanup;
    }
    kira_portal_broker_destroy(&huge_broker);

    /* 8. Multi-MiB 2 MiB MADV_HUGEPAGE broker arena + INT8 FS anomaly fail-closed block */
    rc = kira_portal_broker_init(&huge_broker, 80000U);
    if (rc != 0 ||
        huge_broker.arena.mapped_len < 5U * 1024U * 1024U ||
        huge_broker.capacity < 80000U ||
        !kira_huge_truss_buf_valid(&huge_broker.arena, 80000U * sizeof(kira_picker_lease_t))) {
        rc = (rc != 0) ? rc : -ENOMEM;
        goto cleanup;
    }
    for (size_t i = 0; i < 4U; i++) {
        (void)kira_portal_broker_mint_uri(&huge_broker, dirfd, "sym.jpg",
                                          my_uid, 60U, 1U, uri, NULL);
    }
    if (kira_portal_broker_mint_uri(&huge_broker, dirfd, "photo.jpg",
                                    my_uid, 60U, 1U, uri, NULL) != -EACCES) {
        rc = -EPROTO;
        goto cleanup;
    }
    kira_portal_broker_destroy(&huge_broker);

    /* 9. Negative/regression checks: NULL/overflow broker init and out-of-range TTL. */
    if (kira_portal_broker_init(NULL, 0U) != -EINVAL ||
        kira_portal_broker_init(&huge_broker, SIZE_MAX) != -EOVERFLOW ||
        kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 0U, 1U, uri, NULL) != -EINVAL ||
        kira_picker_mint_uri(dirfd, "photo.jpg", my_uid, 121U, 1U, uri, NULL) != -EINVAL ||
        kira_picker_mint_uri(-1, "photo.jpg", my_uid, 60U, 1U, uri, NULL) != -EINVAL ||
        kira_picker_redeem_fd(-1, "kira-media://00000000000000000000000000000000") != -EINVAL ||
        kira_picker_redeem_fd(sv[0], NULL) != -EINVAL) {
        rc = -EPROTO;
        goto cleanup;
    }

    rc = 0;

cleanup:
    kira_portal_broker_destroy(&huge_broker);
    kira_picker_reset_all();
    if (grant.fd >= 0) {
        close(grant.fd);
    }
    if (sv[0] >= 0) {
        close(sv[0]);
    }
    if (sv[1] >= 0) {
        close(sv[1]);
    }
    unlinkat(dirfd, "sym.jpg", 0);
    unlinkat(dirfd, "photo.jpg", 0);
    close(dirfd);
    rmdir(tmpdir);
    return rc;
}
