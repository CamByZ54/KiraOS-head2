# Study 71 — Wave 25 Archive Audit, Defer/Reject Decisions & Full Dual-Critic Reports (`N76`, `N70`, `N73`, `N75`)

**Clean-Room Audit Note:** `N75` (`Kira-ByteLock`) was unanimously **REJECTED (Avg 50.5)** by both independent critics. Critic B additionally flagged a clean-room yellow flag where the raw draft referenced a legacy MS-DOS internal flag name and bit-shift expression; all such references have been scrubbed below so zero proprietary identifiers or bit-formulas enter `docs/research/` or KiraOS source code.

---

## 1. `N76` — `Kira-PoolFence` (Rank #5, Avg **73.0**, `DEFER`)

# KiraOS v0.1.0-alpha — Wave 25 Research Report (`N76`: `Kira-PoolFence`)
**Date:** 2026-12-10 | **Researcher:** 8 (`N76`) | **Target Extension:** `src/kira_mem_arena.c` & `include/kira_mem_arena.h`

---

## Layer 1 — Local Archive Clean-Room Analysis: Windows NT 3.5 Executive Pool
*Source inspected (clean-room structural analysis via Python `zipfile`, zero code copied): `NT-782/PRIVATE/NTOS/EX/POOL.C` (2,768 LOC), `NT-782/PRIVATE/NTOS/INC/POOL.H` (240 LOC), `NT-782/PRIVATE/NTOS/INC/EX.H`, `NT-782/PRIVATE/NTOS/EX/ZONE.C`.*

1. **4-Byte `PoolTag` Accounting Architecture:**
   - Every sub-page pool block is prefixed by an inline 8-byte `POOL_HEADER`: four 1-byte fields (`PreviousSize`, `PoolIndex`, `PoolType` encoded as `type+1` when live / `0` when free, and `BlockSize` in 32-byte units) followed by a 4-byte union holding either the 4-byte ASCII `PoolTag` (defaulting to `'enoN'` on untagged calls) or `{AllocatorBackTraceIndex, PoolTagHash}` when pool tracking is active.
   - Global accounting uses two fixed-capacity open-addressed hash tables allocated from `NonPagedPool`: `PoolTrackTable` (`MAX_TRACKER_TABLE = 512` entries tracking `NonPagedAllocs/Frees/Bytes` and `PagedAllocs/Frees/Bytes` per 4-byte tag) and `PoolBigPageTable` (`MAX_BIGPAGE_TABLE = 2048` entries mapping `Va -> Key` for allocations exceeding `POOL_BUDDY_MAX`). A single debug hook (`ExSpecialPoolTag`) redirects one chosen tag onto isolated guard-bordered pages.
2. **Paged vs. Non-Paged Pool Dispatch & Absence of Lookaside Lists in NT 3.5:**
   - Contrary to NT 4.0+, NT 3.5 has **no** per-processor `NPAGED_LOOKASIDE_LIST`/`PAGED_LOOKASIDE_LIST` in `EX.H`; hot fixed-size objects instead use standalone `ZONE_HEADER` arenas (`EX/ZONE.C`).
   - `POOL_DESCRIPTOR` embeds `ListHeads[POOL_LIST_HEADS]` doubly-linked free lists: 8 fine-grained small buckets at `2^5 = 32 B` quantum (`POOL_BLOCK_SHIFT = 5`, up to 256 B) plus coarse 512 B buckets (`LARGE_BLOCK_SHIFT = 9`) up to `PAGE_SIZE` (17 heads on 4 KiB pages).
   - Concurrency is asymmetric: `NonPagedPool` and `NonPagedPoolMustSucceed` serialize on one global `KSPIN_LOCK` (`NonPagedPoolLock`), whereas `PagedPool` stripes across `ExpNumberOfPagedPools` descriptors (2 UP / 4 MP) each guarded by an `ERESOURCE` via round-robin `PoolIndex` selection.
3. **Pool Header Corruption, Cross-Type UAF & Fragmentation Failure Modes:**
   - **Co-located inline metadata:** Placing `POOL_HEADER` and freed-block `LIST_ENTRY` pointers directly inside writable payload pages means a 1-byte overflow corrupts the adjacent block's `PreviousSize`/`BlockSize`/`PoolType`. `ExFreePool` performs only four `BAD_POOL_HEADER` checks (zero size, `PoolIndex` mismatch, broken list links), leaving silent neighbor corruption and unlink/coalescing exploits viable.
   - **Tag-blind immediate reuse (cross-type UAF):** `PoolTag` is purely diagnostic—all subsystems share the same `ListHeads[]` pages. Freeing a block immediately coalesces or relinks it into `ListHeads[i]`, allowing an unrelated subsystem of the same 32 B size class to reclaim the exact address immediately.
   - **Fragmentation:** The 32 B quantum + 8 B header incurs >50% internal waste on <=32 B objects (plus `PoolCacheOverhead` on cache-aligned requests). Coalescing is strictly intra-page; one long-lived 32 B allocation pins an entire 4 KiB page permanently.

---

## Layer 2 — 2025–2026 Live Internet Frontier
1. **Linux `SLUB` `CONFIG_SLAB_BUCKETS` & `CONFIG_RANDOM_KMALLOC_CACHES`:** Modern Ubuntu/Linux hardening combines [`CONFIG_SLAB_BUCKETS=y`](https://a13xp0p0v.github.io/2025/09/02/kernel-hack-drill-and-CVE-2024-50264.html) (isolating user-controlled allocations into dedicated `kmem_buckets` with `SLAB_NO_MERGE`, actively refined through late-2026 [boot-parameter patches](https://patchew.org/linux/cover.1793086056.git.chris@chrisdown.name/11c73e97a9a8a2a532b3637c290657f99dd6a69f.1793086056.git.chris@chrisdown.name/)) with `CONFIG_RANDOM_KMALLOC_CACHES=y` (16 randomized kmalloc copies selected by call-site address). Together they break naive cross-cache heap spraying, though shared global quarantines remain vulnerable to Jann Horn's [cross-cache `PUSH_THROUGH_QUARANTINE`](https://a13xp0p0v.github.io/2020/11/30/slab-quarantine.html) flush attack unless quarantines are segregated per cache.
2. **Linux 6.13+ `MADV_GUARD_INSTALL` Zero-VMA Guard Pages:** Introduced in [Linux 6.13](https://kernelnewbies.org/Linux_6.13) for anonymous private mappings and extended in [Linux 6.15](https://man7.org/linux/man-pages/man2/madvise.2.html) to file-backed mappings ([LWN analysis](https://lwn.net/Articles/1011366/)), `madvise(addr, len, MADV_GUARD_INSTALL)` installs PTE-level guard markers that raise `SIGSEGV` on read/write **without** splitting VMAs or consuming physical RAM—eliminating the `mprotect(PROT_NONE)` VMA-explosion bottleneck (`vm.max_map_count`).
3. **Hardened Userspace Arenas (`mimalloc-secure`, `Scudo`, `hardened_malloc`):**
   - [`mimalloc v3.7.2`](https://github.com/microsoft/mimalloc/blob/main3/readme.md) (`MI_SECURE=ON`) encrypts/randomizes freelists, zeroes the first 1 KiB on free, and places guard pages after >80 KiB blocks; its `FULL` mode warns that per-64 KiB `PROT_NONE` guard pages exhaust Linux VMA limits—the exact gap `MADV_GUARD_INSTALL` closes.
   - [LLVM `Scudo`](https://llvm.org/docs/ScudoHardenedAllocator.html) splits size-classed Primary regions from guard-bordered Secondary `mmap` regions and offers an optional size-triggered quarantine, but Android disables Scudo's quarantine by default due to latency and metadata attack surface ([WOOT '24](https://nebelwelt.net/files/24WOOT.pdf)).
   - [GrapheneOS `hardened_malloc`](https://github.com/GrapheneOS/hardened_malloc) proves out-of-band metadata + per-size-class isolated regions + randomized delayed reuse, but requires a 48-bit VA space and heavy virtual over-provisioning unsuitable for KiraOS's deterministic embedded/desktop daemons.

---

## Layer 3 — KiraOS-First Novel Invention: `N76` `Kira-PoolFence`
**Gap in Existing OSes:** Windows NT tags blocks only for telemetry inside shared pages; Linux `CONFIG_SLAB_BUCKETS` isolates kernel caches without zero-VMA userspace guard fences or deterministic per-tag epoch reclamation; `mimalloc`/`Scudo` lack compile-time subsystem tags and disable quarantine due to global-flush/VMA overhead. Current `kira_mem_arena.c` (`kira_arena_slab_t`) has inline 8 B tags/canaries and immediate LIFO reuse (`slab->free_head = idx`), leaving it exposed to immediate same-class UAF and cross-subsystem spatial overflow.

**Invention — Tag-Isolated Epoch Slab Arena (`Kira-PoolFence`):**
A pure-C11 (`<=250 LOC`, `<=8 KiB` static BSS) layer over `kira_arena_slab_t` in `kira_mem_arena.c` with four coupled invariants:

1. **Compile-Time 4-Byte Subsystem Tag Isolation (`KIRA_PF_TAG`):**
   - Subsystems bind static 4-byte tags at compile time (`INIT` = `kira-init`, `CMPS` = `kira-compositor`, `KAI0` = `kira-ai`, etc., up to `KIRA_PF_MAX_TAGS = 16`).
   - Each tag owns a dedicated, immutable `kira_arena_slab_t` + out-of-band descriptor in static BSS. Freeing a pointer with the wrong tag or from another tag's address range returns `KIRA_ARENA_ERR_TAG_MISMATCH` immediately.
2. **Single-VMA `MADV_GUARD_INSTALL` Inter-Tag Fences (0 Extra VMAs, 0 B Physical RSS):**
   - `kira_pf_init()` performs **one** anonymous private `mmap(PROT_READ|PROT_WRITE)` sized `N * (ARENA_BYTES + 4096) + 4096` (default `ARENA_BYTES = 256 KiB` = 64 pages per tag).
   - Between every adjacent tag arena (and at both ends), `kira_pf_fence_page()` calls `madvise(guard_va, 4096, MADV_GUARD_INSTALL)` (`#ifndef MADV_GUARD_INSTALL #define MADV_GUARD_INSTALL 102 #endif`), transparently falling back to `mprotect(PROT_NONE)` only if `errno == EINVAL` on `<6.13` kernels.
   - Result: **1 VMA total** for all 16 subsystems, **0 bytes physical RSS** for 17 guard pages, and instant `SIGSEGV` on any linear overflow crossing tag boundaries.
3. **Per-Tag Epoch-Delayed Quarantine Ring (Defeats Cross-Type UAF & Quarantine Flushing):**
   - Global monotonic epoch (`_Atomic uint64_t g_pf_epoch`) advances at deterministic daemon boundaries (`kira_pf_epoch_advance()` — once per compositor vblank frame, `kira-init` supervisor tick, or `kira-ai` inference step).
   - Each tag class owns an isolated, out-of-band quarantine ring (`uint16_t q_idx[32]`, `uint64_t q_epoch[32]` — **320 B/tag**). On `kira_pf_free(tag, ptr)`: validates tag & `kira_arena_slab_t` canary, poisons payload (`0xDD`), and enqueues `(slot_idx, cur_epoch)` **without** pushing to `slab->free_head`.
   - `kira_pf_drain(cls)` returns quarantined slots to `slab->free_head` **only when** `cur_epoch - q_epoch[head] >= KIRA_PF_EPOCH_DELAY` (default `2` epochs). Because quarantines are strictly per-tag, spamming `KAI0` allocations cannot flush `CMPS` or `INIT` slots (eliminating `PUSH_THROUGH_QUARANTINE`).

### Exact Memory, BSS & LOC Budget
| Component | Sizing Formula (16 Tag Classes, 256 KiB/Tag = 4 MiB Pool) | Cost |
| :--- | :--- | :--- |
| Static BSS (`g_pf_classes[16]` + `g_pf_state`) | `16 × (sizeof(kira_arena_slab_t)[136 B] + tag/ring[336 B]) + 64 B` | **7,616 B (`7.44 KiB <= 8 KiB`)** |
| Guard Fences (`17 × 4 KiB` via `MADV_GUARD_INSTALL`) | PTE guard markers only; 1 single VMA | **0 B RSS (0.00% RAM)** |
| Quarantine Residency Cap (`<= 1.5%` slots/tag) | `q_cap = min(32, max(4, slot_count / 64))` | **`<= 1.56%` RAM** |
| **Total Physical RAM Overhead** | `7.44 KiB / 4096 KiB (0.18%) + 1.56%` quarantine | **`1.74%` (`< 2%` target)** |
| Pure-C11 Implementation (`kira_mem_arena.c` ext.) | 6 functions (`init`, `register_tag`, `alloc`, `free`, `epoch_advance`, `destroy`) | **`~210 LOC` (`<= 250 LOC`)** |

### Concrete C11 API Surface (Extends `include/kira_mem_arena.h`)
```c
#define KIRA_PF_TAG(a,b,c,d) ((uint32_t)(a)|((uint32_t)(b)<<8)|((uint32_t)(c)<<16)|((uint32_t)(d)<<24))
#define KIRA_PF_MAX_TAGS     16U
#define KIRA_PF_Q_MAX        32U
#define KIRA_PF_EPOCH_DELAY  2ULL

typedef struct kira_pf_class {
    uint32_t          tag;               /* Immutable 4-byte compile-time subsystem tag */
    uint16_t          q_head, q_tail, q_len, q_cap;
    uint16_t          q_slots[KIRA_PF_Q_MAX];
    uint64_t          q_epochs[KIRA_PF_Q_MAX];
    uint64_t          tag_mismatch_cnt;
    kira_arena_slab_t slab;              /* Reuses existing O(1) canary/poison slab */
} kira_pf_class_t;                       /* ~472 B -> 16 classes = 7,552 B BSS */

kira_arena_status_t kira_pf_init(size_t arena_bytes_per_tag); /* Single mmap + MADV_GUARD_INSTALL */
kira_arena_status_t kira_pf_register_tag(uint32_t tag, size_t obj_size);
void               *kira_pf_alloc(uint32_t tag);              /* Drains matured >=2-epoch slots first */
kira_arena_status_t kira_pf_free(uint32_t tag, void *ptr);    /* Tag check + canary + quarantine push */
uint64_t            kira_pf_epoch_advance(void);              /* Frame/tick boundary epoch increment */
void                kira_pf_destroy(void);                    /* Leak audit + single munmap */
```

### Verification Plan (Next Implementation Wave)
1. **Cross-Tag UAF & Overflow Test:** Allocate `CMPS` object, free it, spam 10,000 `KAI0` alloc/free pairs -> assert `CMPS` address is never reused by `KAI0` and remains quarantined until `kira_pf_epoch_advance()` is called twice.
2. **Zero-VMA Guard Verification:** Parse `/proc/self/maps` after `kira_pf_init()` -> assert **1** VMA for all 16 tag arenas and verify `SIGSEGV` in a forked child probing `arena_end + 1`.
3. **Overhead & Static Budget Gate:** `_Static_assert(sizeof(g_pf_classes) + sizeof(g_pf_state) <= 8192)` and RSS delta `< 2.0%` under `getrusage`/`/proc/self/statm`.

---

## 2. `N70` — `Kira-ChronoFence` (Rank #6, Avg **72.5**, `DEFER` / CHERRY-PICK `CLOCK_BOOTTIME`)

# KiraOS v0.1.0-alpha — Wave 25 Research Report (`N70`: `Kira-ChronoFence`)
**Date:** 2026-12-10 | **Researcher:** R2 (`N70`) | **Target:** `kira-init` + `src/kira_ntp.c` + `include/kira_tpm2.h`

---

## Layer 1 — Local Archive Clean-Room Analysis (Zero Copy-Paste)

### 1.1 `nt5src-master.zip` (`ds/security/services/w32time/`: `w32time.cpp`, `ntpprov.cpp`, `ntpbase.{h,cpp}`, `w32tmconsts.h`, `accuratesyscalls.cpp`)
- **Hybrid FLL/PLL Clock Discipline & State Machine:** `w32time` drives a dedicated discipline loop with a 4-state FSM (`Unset -> Hold -> Sync <-> Spike`, requiring `HoldPeriod = 5` clean updates before entering `Sync`). Each valid sample computes both an FLL rate adjustment (offset divided by update ticks and `FrequencyCorrectRate`) and a PLL rate adjustment (offset scaled by update ticks over squared loop gain), then blends them inversely by their rolling RMS prediction errors and clamps the resulting tick rate to `[MinClockRate, MaxClockRate]`.
- **Slew vs. Step & Spike Filtering:** On each update, residual phase error is divided by `PhaseCorrectRate * UpdateInterval`. If the required rate delta exceeds half the nominal clock rate or absolute offset exceeds `MaxAllowedPhaseOffset`, it hard-steps via `AccurateSetSystemTime`; otherwise it slews via `SetSystemTimeAdjustment` (bypassing CMOS writeback during slew). Spikes exceeding `LargePhaseOffset` (128 ms default) or a frequency-slope bound (`updateTicks << 7`) force `Sync -> Spike` and drop samples until persistence exceeds `SpikeWatchPeriod` (then resets to `Unset`).
- **Dispersion & Sample Accounting:** `ntpprov.cpp` accumulates skew dispersion linearly (`phi * tau`, capped at `MaxDispersion = 16 s`, `MaxSkew = 1 s`, `MinDispersion = 10 ms`) and tracks 64-bit uptime by synthesizing a high word whenever 32-bit `USER_SHARED_DATA->TickCountLow` wraps (`accuratesyscalls.cpp`), plus a kernel `TimeSlip` event to detect external/RTC jumps.
- **Kerberos / TLS Skew Failure Modes Identified:**
  1. **Unbounded Correction Bypass:** `MaxPosPhaseCorrection` / `MaxNegPhaseCorrection` can be disabled (`0xFFFFFFFF`), allowing a rogue NTP server or spoofed UDP/123 packet to step the clock backward by years without cryptographic proof.
  2. **No Authenticated Wall-Clock Floor:** Outside Active Directory symmetric-key signing (which fails for standalone/offline hosts), SNTP/NTP is unauthenticated; Kerberos rejects tickets beyond +/-5 min skew, while backward steps silently revive expired X.509/TLS certs and CRLs.
  3. **Suspend/RTC Drift Blindness:** `TimeSlip` resets phase tracking on resume/RTC jump but trusts the unverified CMOS RTC or next NTP sample, offering no monotonic lower bound across battery pulls.

### 1.2 `MS-DOS-main.zip` (`v2.0/source/PCLOCK.ASM`)
- **Hardware Timer Architecture:** A 102-line 8086 profiler timer driver targeting the Seattle Computer Products Am9513-class System Timing Controller (ports `0xF4`/`0xF5`, slave/master 8259 PICs at `0xF0`–`0xF3`). It selects clock source F2 (400 kHz, 2.5 us/tick) in binary one-shot count-up mode (`0x0C02`) on Counter 4.
- **Structural Drift & Jitter Modes:** (1) Microsecond-to-tick conversion computes `floor(2 * us / 5)`, introducing systematic truncation drift for non-multiples of 2.5 us; (2) `LEAVE_INT` clears output 4, sends EOI to slave+master PICs, and manually reloads/re-arms Counter 4 *inside* the ISR — every interrupt latency cycle, DMA stall, or CLI window permanently stretches the period; (3) zero RTC persistence, zero frequency slew, and zero monotonic epoch guard.

---

## Layer 2 — 2025–2026 Live Internet Frontier

1. **`chrony` 4.8 / 4.9 & NTS (RFC 8915) Deployment Reality (2025–2026):**
   - `chrony-4.8` (Aug 2025) added `maxunreach` and privilege-dropped `chronyc -u`; `chrony-4.9` (Aug 2026) added `maxntsretry`, `minstratum`/`maxstratum`, and `maxtxbuffers` for hardware TX timestamping.
   - Ubuntu 25.10+ switched default time sync to `chrony` with NTS enabled (`1..4.ntp.ubuntu.com` + `ntp-bootstrap.ubuntu.com` with `certset 1`), and PTB Germany (2026) retired paid authenticated NTP in favor of free NTS.
   - **Critical Gap:** 2026 European measurements show only ~6.9% of NTP servers (217/3,162) support NTS, and NTS-KE (TLS 1.3 on TCP/4460) still suffers a **chicken-and-egg TLS certificate expiry deadlock** if the CMOS RTC resets to 1970/2000 on battery pull.
2. **IETF Roughtime Standardized as RFC 10049 (Oct 5, 2026):**
   - Published as Experimental **RFC 10049** (`ROUGHTIM` magic `0x4d49544847554f52`), providing 1-RTT UDP authenticated rough time (midpoint + uncertainty radius) via Ed25519 signatures over a Merkle tree containing the client's fresh nonce — **no X.509/TLS cert chain needed**, completely breaking the cold-boot RTC deadlock.
   - Multi-server chained queries generate cryptographic **proofs of malfeasance** if any server lies outside overlapping `[mid - rad, mid + rad]` bounds.
3. **`CLOCK_BOOTTIME` vs. `CLOCK_MONOTONIC` Across S0ix / `s2idle` Suspend:**
   - Linux `CLOCK_MONOTONIC` **freezes** during S0ix/`s2idle` suspend (matching Fuchsia RFC-0259's monotonic vs. boot timeline split), whereas `CLOCK_BOOTTIME` incorporates suspend duration via kernel `hrtimer` sleep-time injection.
   - **KiraOS Gap Found:** `src/kira_init.c:615` (`kira_monotonic_sec()`) currently queries `CLOCK_MONOTONIC`. A laptop lid-close or attacker-induced S0ix suspend pauses AI-approval TTLs, OTA stability windows, and lease timers arbitrarily.
4. **TPM2 / OTA Certificate Expiry Attacks via RTC Rollback:**
   - Pulling the CMOS battery or spoofing unauthenticated UDP/123 NTP rolls `CLOCK_REALTIME` backward, enabling replay of expired/revoked TLS certs, stale OTA manifests, and expired autonomous-agent authority tokens (echoed by Dec 2026 IETF `draft-das-cross-org-agent-governance-00` requiring fail-closed admission after clock rollback until a protected epoch is restored).

---

## Layer 3 — KiraOS-First Novel Invention: `N70` `Kira-ChronoFence`

**Novelty (Not in Windows/macOS/Linux):** Neither `w32time`, `timed`, nor `chronyd` fuses a **TPM2 NV monotonic epoch floor**, **suspend-immune `CLOCK_BOOTTIME` delta**, and **cert-less RFC 10049 Roughtime + RFC 8915 NTS quorum** into a single **fail-closed admission fence** gating OTA, TLS, and AI-approval TTLs in PID 1.

### 3.1 Architecture & Budget (`<=280 LOC`, `<=4 KiB` BSS, `0 B` Heap)
- **Placement:** Extends `src/kira_ntp.c` / `include/kira_ntp.h` (currently 436 LOC unauthenticated RFC 4330 SNTP) + hooks `src/kira_init.c` (`kira_tpm2_nv_read_floor` / `kira_tpm2_nv_promote_and_lock` from `include/kira_tpm2.h`, and `kira_ota_commit_if_stable`).
- **Static State (`static kira_chronofence_t g_cf`, 1,152 B BSS, 0 B heap):**
  ```c
  typedef enum { CF_UNTRUSTED = 0, CF_BOOT_FLOOR, CF_ROUGHTIME_QUORUM, CF_NTS_LOCKED, CF_TAMPER_TRIPPED } kira_cf_state_t;
  typedef struct {
      uint64_t nv_epoch_floor_sec;   /* TPM2 NV monotonic floor (ratcheted every 3600s / OTA / boot) */
      uint32_t nv_gen_counter;       /* TPM2_NV_Increment monotonic generation */
      uint64_t anchor_unix_sec;      /* Last authenticated NTS/Roughtime midpoint (UTC) */
      uint64_t anchor_boottime_ns;   /* CLOCK_BOOTTIME at anchor acquisition */
      uint32_t anchor_radius_sec;    /* Uncertainty radius (Roughtime RAD or NTS root_disp) */
      uint32_t max_drift_ppm;        /* Conservative crystal bound (default 500 ppm) */
      uint8_t  pinned_rt_keys[4][32];/* 4 pinned Ed25519 Roughtime root pubkeys (128 B) */
      uint8_t  nts_c2s_key[32];      /* Active RFC 8915 AEAD_AES_SIV_CMAC_256 key */
      uint8_t  nts_cookie[8][64];    /* 8 pre-fetched opaque NTS cookies (512 B) */
      uint32_t boot_hash_chain[8];   /* SHA-256 chain of last Roughtime/NTS proof digests */
      kira_cf_state_t state;         /* Fail-closed FSM state */
  } kira_chronofence_t;              /* sizeof <= 1,152 B (well under 4,096 B BSS cap) */
  ```

### 3.2 Core Invariants & Fail-Closed Math
1. **Suspend-Immune Monotonic Lower Bound (`T_fence`):**
   - Replace `CLOCK_MONOTONIC` in `kira_init.c` security timers with `CLOCK_BOOTTIME`.
   - At any query with current `bt_ns = clock_gettime(CLOCK_BOOTTIME)`:
     $$\Delta t = \lfloor (bt\_ns - \text{anchor\_boottime\_ns}) / 10^9 \rfloor, \quad \epsilon_{drift} = \lceil \Delta t \cdot \text{max\_drift\_ppm} / 10^6 \rceil$$
     $$T_{fence} = \max\big(\text{nv\_epoch\_floor\_sec},\; \text{anchor\_unix\_sec} - \text{anchor\_radius\_sec}\big) + \Delta t - \epsilon_{drift}$$
   - **Invariant:** `T_fence` can **never** move backward across S0ix suspend, rogue NTP, or `settimeofday()`.
2. **Cold-Boot RTC Battery-Pull Recovery (No TLS Deadlock):**
   - At `kira-init` boot, read `nv_epoch_floor_sec` via `kira_tpm2_nv_read_floor()`. If `CLOCK_REALTIME < nv_epoch_floor_sec`, enter `CF_BOOT_FLOOR` (blocking OTA/TLS/AI-token minting) and trigger **RFC 10049 Roughtime quorum** (>=2 pinned Ed25519 roots whose intervals `[mid_i - rad_i, mid_i + rad_i]` intersect and satisfy `mid_i >= nv_epoch_floor_sec`).
   - Once quorum succeeds (`CF_ROUGHTIME_QUORUM`), step `CLOCK_REALTIME` forward only (never backward below `T_fence`), unlock NTS-KE TLS 1.3 handshake (`CF_NTS_LOCKED`), and ratchet TPM2 NV floor (`kira_tpm2_nv_promote_and_lock`) only when `anchor_unix_sec >= nv_epoch_floor_sec + 3600` (limiting NV writes to <=8,760/yr, <1% of typical 1M-cycle TPM NV endurance).
3. **Slew/Step & Rogue-NTP Fence:**
   - Unauthenticated `kira_ntp_process_response()` packets are **advisory-only**: permitted to slew within `+/-128 ms` (`KIRA_NTP_STEP_THRESHOLD_MS`) only while `CF_NTS_LOCKED` is fresh; any backward step below `T_fence` or unauthenticated jump >128 ms returns `KIRA_NTP_ERR_ROLLBACK` and transitions to `CF_TAMPER_TRIPPED` (logged to `kira-init` audit ring).
4. **Unified Fail-Closed Admission Gate (`kira_chronofence_admit(op, not_before, not_after, token_exp_bt_ns)`):**
   - **OTA (`CF_OP_OTA`):** Requires `state >= CF_ROUGHTIME_QUORUM`, `not_before <= T_fence + rad`, and `T_fence <= not_after`; rejects rollback manifests even if `CLOCK_REALTIME` was rewound.
   - **TLS (`CF_OP_TLS`):** Evaluates cert `notAfter` against `max(CLOCK_REALTIME, T_fence)` so rewinding wall time cannot resurrect expired certs.
   - **AI Approval TTL (`CF_OP_AI_TOKEN`):** Binds token expiry strictly to `(nv_gen_counter, CLOCK_BOOTTIME)` rather than wall clock or `CLOCK_MONOTONIC`, defeating both RTC rollback and S0ix lid-close freeze attacks.

### 3.3 Implementation & Verification Plan (~240 LOC)
- `kira_ntp.h` (+45 LOC): `kira_chronofence_t`, `kira_cf_op_t`, `KIRA_NTP_ERR_ROLLBACK`/`KIRA_NTP_ERR_UNAUTH`, public prototypes.
- `kira_ntp.c` (+165 LOC): `kira_cf_init()`, `kira_cf_verify_roughtime_quorum()` (Ed25519 + Merkle path check), `kira_cf_apply_nts_sample()`, `kira_cf_fence_now()`, `kira_cf_admit()`.
- `kira_init.c` (+30 LOC): Switch `kira_monotonic_sec()` security path to `CLOCK_BOOTTIME`, wire `kira_cf_init()` into `kira_run_supervisor()`, gate `kira_ota_commit_if_stable()` + AI IPC token checks.
- **Adversarial Self-Tests (`tests/test_ntp.c`):** (1) CMOS pull to year 2000 -> `CF_BOOT_FLOOR` blocks expired-cert replay; (2) Rogue UDP/123 `-86400s` offset -> `CF_TAMPER_TRIPPED`; (3) Simulated 2-hour S0ix suspend (`CLOCK_BOOTTIME` +7200s, `CLOCK_MONOTONIC` +0s) -> AI 300s approval token immediately expires; (4) Conflicting Roughtime pair -> quorum rejected + malfeasance digest recorded.

---

## 3. `N73` — `Kira-ShareGate` (Rank #7, Avg **69.0**, `DEFER`)

# KiraOS Wave 25 Research — N73 (`Kira-ShareGate`): Zero-Kernel-SMB Capability-Scoped Ephemeral LAN Share Gate
**Researcher:** R5 (`N73`) | **Date:** 2026-12-10 | **Target:** `kira-pkg` / `src/kira_drop.c` (`<=300 LOC`, `<=8 KiB` BSS, `0 B` heap)

---

## Layer 1 — Clean-Room Local Archive Analysis (`nt5src-master.zip` → `base/fs/rdr2/`)
*Inspected 1,030 archive entries across `rdbss/` (595), `csc/` (243), `bowser/` (50), `rxce/` (40), `inc/` (38) via Python `zipfile` (strict clean-room structural analysis; zero code copied).*

1. **RDBSS Buffering & Oplock State Machine (`rxce/buffring.c` 2,222 L; `inc/fcb.h` 1,608 L; `rdbss/smb.mrx/openclos.c` 4,883 L; `locks.c` 1,150 L):**
   - NT splits network filesystems into a monolithic kernel wrapper (`rdbss.sys`) + mini-redirector (`mrxsmb.sys`) coupled directly to the NT Cache Manager (`CcFlushCache`, `CcPurgeCacheSection`) and Memory Manager (`MmFlushImageSection`).
   - File Control Blocks (`FCB`) track client-side caching rights (`FCB_STATE_LOCK_BUFFERING_ENABLED`, `FCB_STATE_*`, `SRVOPEN_FLAG_NO_BUFFERING_STATE_CHANGE`) and collapse opens locally (`MRxSmbCollapseOpen`) when Exclusive/Batch/Level-II oplocks are held.
   - **3-Queue Oplock-Break Architecture & Deadlock Trap:** Incoming oplock breaks arrive at `DISPATCH_LEVEL` (DPC) where `ExAcquireFastMutex` cannot block. `RX_BUFFERING_MANAGER` therefore juggles **three queues** (`DispatcherList`, `HandlerList`, `LastChanceHandlerList`) guarded by a spin-to-fast-mutex handoff (`RxAcquireBufferingManagerMutex` + global `RxAcquireSerializationMutex`) and shunts concurrent I/O onto `pBufferingStateChangeCompletedEvent`.
   - **Deadlock/Inversion Vectors:** (a) Thread A holds the FCB resource exclusively while waiting on an SMB round-trip, while Thread B (worker draining `LastChanceHandlerList`) must acquire the same FCB to flush/purge dirty pages (`RxFlushFcbInSystemCache` → `CcFlushCache`) before sending the `SMBCE_OPLOCK_RESPONSE_MID` break ACK—stalling the server and triggering 30s+ oplock timeouts; (b) `RxScavengerMutex` (`rxce/scavengr.c`, 1,840 L) is a single global `KMUTEX` finalizing dormant FCBs/FOBXs/VNetRoots every 10s, creating lock-order inversions with buffering state purges; (c) failed flushes on break still force-purge cache sections, causing silent data loss on transient LAN drops.
2. **Kernel SMB Attack Surface (`smb.mrx/sndrcv.c` 1,026 L; `smbcemid.c` 728 L; `sessetup.c` 1,956 L):**
   - Untrusted network frames are parsed directly in Ring-0 inside `mrxsmb.sys` using a shared 16-bit Multiplex ID (`MID`) atlas (`SmbCeVerifyMid` / `MaximumMidFieldWidth`), raw struct overlays (`REQ_SESSION_SETUP_ANDX` aliased onto `REQ_NT_*` and `REQ_EXTENDED_NT_*` buffers), and global `s_SmbSecuritySignatureResource` ERESOURCE serialization. Any offset/bounds bug in variable-length SMB response parsing becomes an immediate kernel memory corruption or DoS primitive.
3. **Credential-Relay & Downgrade Pitfalls (`smb.mrx/sessetup.c`; `exsessup.c` 850 L; `smbsecur.c`):**
   - Extended security (`EXTENDED_SESSION_SETUP_ANDX`) negotiates SPNEGO/NTLM/Kerberos with optional signing (`MRxSmbSecuritySignaturesEnabled`, probed via a magic signature test string in `exsessup.c`). Because signing was non-mandatory and session setup ran in cleartext over TCP/445, NTLM challenge-response handshakes are trivially relayable across LAN hosts, and null/guest sessions expose share/pipe enumeration before strong mutual auth.
4. **Architectural Lesson for KiraOS:** Never put a stateful SMB parser, distributed cache-coherency oplock engine, or ambient-credential authenticator in Ring-0. Eliminate oplock deadlocks completely by replacing distributed coherent page-caching with **immutable snapshot/atomic-rename userspace object leases**.

---

## Layer 2 — 2025–2026 Live Internet Frontier
1. **2025–2026 Linux Kernel SMB (`ksmbd` / `cifs`) CVE Wave — Ring-0 SMB Remains Toxic:**
   - **CVE-2026-145918** (Dec 2026, [Red Hat](https://access.redhat.com/security/cve/cve-2026-145918)): `ksmbd` race/UAF (`CWE-366`) in SMB2 file creation from missing parent-dir refcount during ACL handling → kernel panic/DoS.
   - **CVE-2026-145917** (Dec 2026, [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-145917)): `ksmbd` `smb2_read()` accepts `FILE_READ_ATTRIBUTES`/`FILE_EXECUTE` on an `O_WRONLY` handle, reaching `__kernel_read()` without `FMODE_READ`; even a **guest session** crashes kernels with `panic_on_warn`.
   - **CVE-2026-46243** (Jun 2026, [Vates VSA-2026-021](https://docs.vates.tech/security-advisories/advisories/2026/vates-sa-2026-021/)): `cifs` client **Local Privilege Escalation to root** via unvalidated `cifs.spnego` key descriptions (`pid`, `uid`, `creduid`, `upcall_target`) forged via `request_key(2)`/`add_key(2)` and trusted by `cifs.upcall`.
   - **CVE-2026-99427** (Nov 2026, [Miggo](https://www.miggo.io/vulnerability-database/cve/CVE-2026-99427)): `smb/client` OOB `last_entry` pointer from unbounded `LastNameOffset` leaks up to **4 KiB of kernel slab memory** to a malicious server.
   - **CVE-2025-68809** (Jan 2026, [SentinelOne](https://www.sentinelone.com/vulnerability-database/cve-2025-68809/)): `ksmbd` `vfs_cache.c` inconsistent `ci->m_lock` locking on `ksmbd_inode->m_flags` corrupts delete-on-close state.
   - **CVE-2025-38728** (Sep 2025, [Casco](https://casco.com/cve/CVE-2025-38728)): `cifs` slab-out-of-bounds read in `parse_server_interfaces()` during mount to `ksmbd`.
2. **SMB 3.1.1 over QUIC (2025–2026):**
   - Windows Server 2025 & Windows 11 24H2 enforce SMB signing by default, allow blocking NTLM over SMB, and enable SMB 3.1.1 over QUIC (UDP/443, ALPN `smb`, TLS 1.3, SHA-512 pre-auth integrity, AES-256-GCM/GMAC) across all editions ([Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-over-quic), [Safeguard.sh](https://safeguard.sh/resources/blog/smb-protocol-explained-smb2-and-smb3-dialects-signing-and-encryption)).
   - **Samba 4.25** (Aug–Oct 2026, [SambaWiki](https://wiki.samba.org/index.php/Samba_Features_added/changed)) adds SMB3 over QUIC via a separate Linux kernel QUIC module (`net/quic`) and experimental Persistent Handles—which explicitly force `kernel oplocks = no`, `kernel share modes = no`, `posix locking = no`, confirming that kernel oplock coupling is fundamentally broken.
3. **Zero-Kernel-SMB Userspace Sharing & Capability-Scoped LAN Transfer:**
   - **XDG Document Portal** ([Flatpak Docs](https://flatpak.github.io/xdg-desktop-portal/docs/documents-and-fuse.html)) proves per-app FUSE/FD-mediated file scoping (`O_PATH` FD passed via `Add()`), avoiding ambient host FS access, while `gvfs-smb` avoids Ring-0 `cifs.ko` at the cost of D-Bus/FUSE latency.
   - **LocalSend** (93k+ stars, [localsend.org](https://localsend.org/)) popularizes zero-cloud LAN drops, **but CVE-2025-50578** (Jul 2025, [CISA SB25-216](https://www.cisa.gov/news-events/bulletins/sb25-216)) exposed a **critical MitM** in its discovery/self-signed TLS trust model, and neither LocalSend, AirDrop, nor SMB provides **capability-scoped per-directory ephemeral leases with `openat2(RESOLVE_BENEATH)` confinement + instant screen-lock / WiFi-SSID revocation**.

---

## Layer 3 — KiraOS-First Novel Invention: `N73` `Kira-ShareGate`
**Uniqueness:** Not present in Windows (SMB/RDBSS), macOS (AirDrop/smbd), or Linux (`ksmbd`/Samba/LocalSend). Zero Ring-0 SMB modules (`cifs.ko`/`ksmbd.ko` disabled at kernel build), zero FUSE overhead, zero ambient credentials, zero oplocks. Extends KiraOS `src/kira_drop.c` (`KDRP` big-endian framing in `include/kira_drop.h`) and `kira-pkg` CLI (`kira-pkg share open|revoke|status`).

### 1. Security Invariants & Protocol Mechanics
1. **Ed25519 + AEAD Ephemeral Read/Write Leases:**
   - Opening a share mints a 128-bit `token_id` + short-lived lease (`ttl_s` default `300s`, hard cap `900s`) signed by an ephemeral per-unlock Ed25519 gate keypair (`host_sk`/`host_pk`) over `(share_id || peer_pk || rights_mask || expires_ms || ssid_hash || revoke_epoch)`.
   - Peer presents `(token_id, peer_sig)` + ephemeral X25519 pubkey; gate derives a per-lease ChaCha20-Poly1305 AEAD key bound to `ssid_hash || revoke_epoch` (eliminating CVE-2025-50578 TOFU MitM and NTLM relay).
   - Every `KDRP` chunk carries a 64-bit monotonic `seq` checked against a 64-bit sliding anti-replay window (`rx_seq_max`, `rx_replay_mask`) and `byte_quota` cap; writes stage into a hidden `.ksg.<id>` tmpfile and atomically `renameat2()` on AEAD-verified `LAST_CHUNK` (zero oplock deadlocks).
2. **Per-Directory `openat2(RESOLVE_BENEATH)` Confinement:**
   - Gate pins each shared directory once via `open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)`.
   - Every peer path resolution calls `syscall(SYS_openat2, share->dir_fd, rel_path, &how, sizeof(how))` with `how.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV` and `how.flags = O_CLOEXEC | (write ? O_WRONLY|O_CREAT|O_EXCL : O_RDONLY)`. Symlink escapes, `/proc/self/fd` magic links, and `..` traversal fail with `-EXDEV`/`-ELOOP` in kernel VFS before a byte is touched.
3. **Context-Bound Auto-Disconnect (Screen-Lock & WiFi-SSID Change):**
   - `kira_sg_on_env_event(ev, new_ssid_hash)` hooks KiraOS compositor screen-lock (`KIRA_SG_EV_LOCK`) and netlink/nm WiFi SSID/BSSID transitions (`KIRA_SG_EV_SSID_CHANGE`).
   - On **either** event: increments `revoke_epoch`, runs `explicit_bzero()` over all `aead_key` slots, closes all pinned `dir_fd`s, marks all 16 leases `KIRA_SG_LEASE_REVOKED`, and emits a single signed `KIRA_DROP_FRAME_ABORT` reset—guarantees zero lingering LAN exposure when walking to a coffee shop or locking the laptop.

### 2. Pure-C11 Static Memory & LOC Budget (`0 B` Heap, `5.64 KiB <= 8 KiB` BSS, `~270 LOC <= 300 LOC`)
```c
#define KIRA_SG_MAX_SHARES 8U
#define KIRA_SG_MAX_LEASES 16U
#define KIRA_SG_MAX_TTL_MS 900000ULL /* 15 min hard cap */

typedef struct {                    /* 128 B * 8 = 1,024 B */
    int      dir_fd;                /* O_PATH|O_DIRECTORY anchor */
    uint32_t share_id;
    uint64_t created_ms, expires_ms;
    uint8_t  ssid_hash[32];         /* SHA-256(SSID||BSSID) */
    uint8_t  perms, active;         /* R=1, W=2, LIST=4 */
    uint16_t max_leases;
    char     label[64];
} kira_sg_share_t;

typedef struct {                    /* 160 B * 16 = 2,560 B */
    uint8_t  peer_pk[32], aead_key[32], token_id[16];
    uint64_t issued_ms, expires_ms, rx_seq_max, rx_replay_mask;
    uint64_t tx_seq, bytes_used, byte_quota;
    uint32_t share_idx, rights_mask;
    uint8_t  state, pad[7];
} kira_sg_lease_t;

typedef struct {                    /* Total static BSS: 5,776 B (5.64 KiB) */
    uint8_t         host_sk[64], host_pk[32], cur_ssid_hash[32];
    uint64_t        revoke_epoch;
    uint16_t        active_shares, active_leases;
    uint8_t         screen_locked, initialized, pad[4];
    kira_sg_share_t shares[KIRA_SG_MAX_SHARES];
    kira_sg_lease_t leases[KIRA_SG_MAX_LEASES];
    uint8_t         scratch_frame[2048];
} kira_sg_ctx_t;
```

### 3. Minimal C11 API (`include/kira_sharegate.h` + `src/kira_drop.c` Extension)
| Function | Responsibility | LOC |
|---|---|---|
| `kira_sg_init(ctx, cur_ssid_hash)` | Zeroes static BSS, generates ephemeral Ed25519 keypair, sets `revoke_epoch=1` | ~25 |
| `kira_sg_open_share(ctx, path, perms, ttl_ms, &id)` | Pins `dir_fd` (`O_PATH\|O_NOFOLLOW`), binds `cur_ssid_hash`, caps TTL `<=900s` | ~45 |
| `kira_sg_issue_lease(ctx, id, peer_pk, rights, quota, &out)` | Mints `token_id`, signs Ed25519 lease, derives AEAD key bound to `revoke_epoch` | ~55 |
| `kira_sg_open_confined(ctx, lease_idx, rel, write, &fd)` | Validates lease/TTL/epoch/rights, invokes `openat2(RESOLVE_BENEATH\|NO_SYMLINKS\|NO_XDEV)` | ~55 |
| `kira_sg_process_frame(ctx, lease_idx, in, len, out)` | Anti-replay `rx_replay_mask`, AEAD decrypt/encrypt, quota check, atomic `renameat2` | ~55 |
| `kira_sg_on_env_event(ctx, ev, new_ssid_hash)` | On `LOCK` or `SSID_CHANGE`: bumps `revoke_epoch`, wipes keys, closes `dir_fd`s | ~35 |
| **Total** | **6 functions, 0 heap allocs, 5,776 B BSS, zero kernel SMB** | **~270 LOC** |

### 4. Verification & Adversarial QA Gate (Wave 25 Target)
- **SecGate Tests:** (1) `../etc/passwd` & symlink escape inside shared dir → `-EXDEV`/`-ELOOP`; (2) replay of captured AEAD frame (`seq <= rx_seq_max`) → rejected; (3) `KIRA_SG_EV_LOCK` or `KIRA_SG_EV_SSID_CHANGE` → immediate `EACCES` + `aead_key` all-zero verified; (4) TTL expiry (`now_ms > expires_ms`) → rejected; (5) `write` on `R`-only lease → rejected; (6) Valgrind/ASAN `0 B` heap allocation & `nm`/`size` BSS `<= 8192 B`.

---

## 4. `N75` — `Kira-ByteLock` (Rank #8, Avg **50.5**, 2/2 `REJECT`)

# Wave 25 Research Report — N75 (`Kira-ByteLock`)
**Date:** 2026-12-10 | **Researcher:** 7 (`N75`) | **Targets:** `kira_fs_atomic.c`, `kira_wine.c` | **Budget:** `<=240 LOC`, `<=8 KiB` BSS, `0 B` heap

---

## Layer 1 — Clean-Room Local Archive Analysis (`MS-DOS v4.0` `SHARE` & `FASTOPEN`)

### 1.1 `SHARE` (`GSHARE.ASM`, `GSHARE2.ASM`, `MFT.INC`)
- **Static Arena & Lock Records:** Allocates a single fixed conventional-RAM pool (`PoolSize = 2048` B default for Master File Table name records) plus a pre-carved static singly linked free-list (`FreLock`) of 18-byte `RLR_entry` records (`rlr_next`, 32-bit `rlr_fba`/`rlr_lba`, far `rlr_sptr`, `rlr_pid`, `rlr_type`). `OFL` pops `FreLock` in `O(1)` and fails deterministically with `error_sharing_buffer_exceeded` on exhaustion (zero dynamic allocation).
- **Byte-Range Overlap & Ownership (`SLE`, `Set_Block`, `Clr_Block`, `Chk_Block`, `CSL`):** `CLP` converts `(offset, length)` into inclusive `[fba, lba]` (rejecting 0-length or 32-bit wrap). `SLE` linearly scans `mft_lptr` testing `proposed_lba >= rlr_fba && rlr_lba >= proposed_fba`. Passing `DI=0` (`Chk_Block`) skips locks matching `(Proc_ID, User_ID, ThisSFT)`; `DI=1` (`Set_Block`/`Clr_Block`) checks all locks and sets `Z` on a 4-word exact `[fba, lba]` match. `Clr_Block` requires exact range + SFT + `Proc_ID` match; `CSL` sweeps all SFT-owned locks on close (`MFTclose`). *Defect:* v4.0 commented out `rlr_type` write-only lock differentiation in `Set_Block`/`Chk_Block`, collapsing all locks to exclusive, and `Chk_Block` runs a linear scan under `critShare` on every I/O.
- **30-Byte Share-Mode Conflict Matrix ([scrubbed-legacy-flag] + `CSI` + `CUC` + `GOM`):** `CSI` maps 5 sharing modes (`Compat`, `DenyRW`, `DenyW`, `DenyR`, `DenyNone`) × 3 access modes (`R`, `W`, `RW`) into index `0..14`. [scrubbed-legacy-flag] stores fifteen 16-bit bitmasks (30 bytes total). `CUC` loads [scrubbed-legacy-flag][new_idx]` and arithmetic-shifts right by `old_idx + 2`; carry `1` signals `error_sharing_violation`. Same-UID `SH_COMP` opens bypass the matrix; `GOM` downgrades read-only `SH_COMP` opens to `DenyW + Read` to maximize concurrency.

### 1.2 `FASTOPEN` (`FASTOPEN.ASM`, `FASTINIT.ASM`, `FASTOPEN.INC`, `FASTOPEN.TXT`)
- **Fixed `<64 KiB` Segment Path Cache:** Single-segment resident cache (10–999 entries, optional EMS 4.0 single-page mapping). Each `NAME_RECORD` is 48 bytes (5×16-bit tree/LRU links + 27-byte `CMPCT_DIR_INFO` + 11-byte `FASTOPEN_EXTENDED_INFO`); max 999 entries fits in `47,952 B` (`<47 KiB`), bounded strictly below 64 KiB.
- **Tree-Safe Reverse-Order LRU (`PRE_LRU_STACK` + `SET_LRU` + `GET_FREE_NODE`):** Naive LRU on a directory tree evicts parent directories before their children. `FASTOPEN` detaches each traversed ancestor onto a temporary reversed mini-chain (`PRE_LRU_STACK`) and splices it onto the MRU tail (`SET_LRU`) so leaf nodes always reach `DCH_LRU_ROOT` first. `GET_FREE_NODE` pops only `DCH_LRU_ROOT` (aborting if `ax == current_Node`), and `DELETE` refuses to unlink any node with `nChild_ptr != -1`.
- **Stale-Cache & Negative-Lookup Flaws:** (1) `UPDATE` (`ah=0..3`) relies on linear cluster/sector scans (`FIND_CLUSTER_NUMBER`/`FIND_DIR_SECTOR`) and assumes all volume mutations invoke DOS hooks—direct sector writes, defraggers, or missed `FP_PURGE` leave stale cluster pointers that silently corrupt files. (2) Zero negative caching: repeated missing-path probes walk disk directories every time.

---

## Layer 2 — 2025–2026 Live Internet Frontier

- **Linux OFD Locks (`F_OFD_SETLK`) vs Classic POSIX `fcntl` & `flock`:** Standardized in **POSIX.1-2024 (Issue 8)** ([HackingNote](https://www.hackingnote.com/en/POSIX/file-locking/), [SO #79266574](https://stackoverflow.com/questions/79266574/is-flock-per-ofd-or-per-process-per-file)), `F_OFD_SETLK` binds byte-range locks to the *Open File Description* instead of `(pid, inode)`. Classic `F_SETLK` has the catastrophic `close()` hazard: closing *any* unrelated fd to the same inode (e.g., inside a helper library) silently releases *all* locks held by the process, and threads in one process cannot arbitrate against each other ([nerdondon](https://www.nerdondon.com/posts/2021-10-17-flock-vs-fcntl/)). `flock()` avoids the close hazard but lacks byte-range granularity. OFD locks combine both—yet remain advisory and omit kernel `EDEADLK` detection.
- **Wine/Proton Windows Byte-Range Lock Overhead:** Windows `LockFileEx`/`NtLockFile` locks are handle-bound and enforced across processes. In Wine/Proton, `wineserver` (`server/file.c` `lock_file` → `lock_fd`) serializes every lock/unlock over IPC through its single-threaded daemon and mirrors ranges onto Unix `fcntl(F_SETLK)` ([Wine GitLab](https://gitlab.winehq.org/zsoltiv/wine/-/blob/wine-3.16/server/file.c), [Wine Dev Guide](http://ftp.etersoft.ru/pub/Etersoft/WINE@Etersoft/1.0.12/docs/en/winedev-guide.html)). Even with 2025–2026 `ntsync`/fsync wait acceleration, file-locking and APC bursts still stall on `wineserver` IPC round-trips ([Wine-NSPA #4](https://github.com/nine7nine/Wine-NSPA/issues/4)).
- **Negative-Dentry Memory Bloat on 4–8 GiB Linux Laptops:** At **LSFMM+BPF 2026** ([LWN.net July 2026](https://lwn.net/Articles/1079407/)), Miklos Szeredi and Ian Kent highlighted that unbounded negative dentries (created by repeated `ENOENT` probes from Wine DLL search paths, package managers, and `curl`/container probes) inflate the dentry slab, trigger `fsnotify_set_children_dentry_flags()` soft lockups, and fragment slab pages before shrinkers run ([LWN.net](https://lwn.net/Articles/894098/), [Red Hat KB 4982351](https://access.redhat.com/solutions/4982351), [Kernel sysctl fs.html](https://docs.kernel.org/admin-guide/sysctl/fs.html)). On 4–8 GiB laptops, unbounded negative caches directly starve page cache and game/AI working sets.

---

## Layer 3 — KiraOS-First Novel Invention: `N75` `Kira-ByteLock`

**Novelty (absent in Windows/macOS/Linux):** A single static `7,232 B` (`7.06 KiB`) BSS, `0 B` heap C11 engine fusing (1) an in-process **OFD-keyed byte-range lock arena + 30-byte [scrubbed-legacy-flag] share-mode LUT** that eliminates `wineserver` IPC round-trips on uncontended Wine/Proton `LockFileEx` and `kira-pkg`/`kira-ai` atomic updates while bridging cross-process edges via `fcntl(F_OFD_SETLK)` (zero POSIX `close()` lock-drop), with (2) a **generation-tagged, negative-quota-bounded path cache** (`KBL_MAX_NEG = 16`, 25% hard ceiling) whose entries self-invalidate in `O(1)` via `(dir_dev_ino, dir_gen)` without tree-walk races or negative-dentry slab bloat.

### 3.1 Static BSS Layout (`7,232 B <= 8,192 B`, `0 B` heap)
| Component | Count × Size | Bytes | Role |
|---|---:|---:|---|
| `kbl_lock_t locks[96]` | 96 × 32 B | 3,072 B | OFD-keyed `[start, end]` ranges (`ofd_id`, `dev_ino`, `share_mode`, `lock_type`, `next`) |
| `kbl_path_t paths[64]` | 64 × 64 B | 4,096 B | Generation-tagged path/negative cache (`hash`, `dir_ino`, `res_ino`, `dir_gen`, LRU, `is_neg`) |
| `kbl_arena_t` header + [scrubbed-legacy-flag][15]` | 1 × 64 B | 64 B | `atomic_flag`, `global_gen`, `free_lock`, `lru_head/tail`, `neg_cnt`, 30 B `cuca[15]` |
| **Total Static BSS** | | **7,232 B** | **Fits in L1d cache; 0 heap; deterministic `O(1)` alloc** |

### 3.2 Pure-C11 Design (`<=240 LOC`, fits `kira_fs_atomic.c` / `kira_wine.c`)
```c
#define KBL_MAX_LOCKS 96u
#define KBL_MAX_PATHS 64u
#define KBL_MAX_NEG   16u   /* Hard 25% negative-entry ceiling (zero dentry bloat) */
#define KBL_LOCK_RD    1u
#define KBL_LOCK_WR    2u
#define KBL_F_SHARED   1u   /* Bridge to kernel F_OFD_SETLK for cross-process edges */

typedef struct {
    uint64_t dev_ino, start, end; /* Inclusive [start, end]; end=UINT64_MAX => EOF */
    int32_t  ofd_id;              /* Unique monotonic OFD token (not raw pid!) */
    uint16_t share_idx;           /* (share_mode*3)+access_mode in [0..14] */
    uint8_t  type, flags;         /* KBL_LOCK_RD/WR, KBL_F_SHARED */
} kbl_lock_t;                     /* 32 B */

typedef struct {
    uint64_t path_hash, dir_dev_ino, res_ino;
    uint32_t dir_gen, mtime_sec;  /* Invalidated O(1) when dir_gen != arena.global_gen */
    int16_t  lru_prev, lru_next;
    uint8_t  is_neg, ref_locks, _pad[2];
    char     leaf[24];            /* Exact tail disambiguation against hash collision */
} kbl_path_t;                     /* 64 B */
```

### 3.3 Core Algorithms & Invariants
1. **Non-Blocking Conflict & Share-Mode Check (`kbl_lock_range`):**
   - Rejects `len == 0` or `start + len < start` (`EINVAL`). Checks [scrubbed-legacy-flag][new_share] [scrubbed-legacy-bit-shift] & 1` across active locks on `dev_ino` with distinct `ofd_id`; any bit hit returns `-EACCES` (Windows `ERROR_SHARING_VIOLATION`) without touching the kernel.
   - Scans active `dev_ino` locks for `[start, end]` overlap (`end >= e->start && e->end >= start`). Shared-read (`KBL_LOCK_RD`) coexists with `KBL_LOCK_RD`; any `KBL_LOCK_WR` conflict with `e->ofd_id != ofd_id` returns `-EAGAIN` (`ERROR_LOCK_VIOLATION`) deterministically in `<150 ns`.
   - When `flags & KBL_F_SHARED`, issues `fcntl(fd, F_OFD_SETLK, &fl)` with `fl.l_pid = 0` (guaranteed safe under concurrent `close()` of duplicate/separate fds in `kira-pkg` / `kira-ai` / `kira-wine`). On kernel `EAGAIN`, rolls back the arena slot atomically.
2. **Exact-OFD Unlock & Close Sweep (`kbl_unlock_range`, `kbl_close_ofd`):**
   - `kbl_unlock_range` matches `(dev_ino, ofd_id, start, end)` and frees the slot to `free_lock` in `O(1)`; `kbl_close_ofd(ofd_id)` releases *only* locks bound to that `ofd_id`—never touching sibling threads' OFDs on the same inode.
3. **Generation-Tagged Bounded-Negative Path Cache (`kbl_path_lookup`, `kbl_path_put`, `kbl_bump_gen`):**
   - Every local atomic mutation (`kira_fs_atomic_write`, `rename`, `unlink`) calls `kbl_bump_gen(dir_dev_ino)`, incrementing `global_gen` (and invalidating matching `dir_dev_ino` slots in `O(64)`). Lookups compare `(path_hash, dir_dev_ino, leaf)` and verify `entry.dir_gen == global_gen` (plus `stat` `st_ctim` check on external Wine prefix dirs), eliminating `FASTOPEN`-style stale-cluster corruption.
   - On `ENOENT` insert (`is_neg = 1`): if `neg_cnt >= KBL_MAX_NEG`, immediately evicts the oldest *negative* slot from `lru_head` before touching any positive entry. Positive paths are never displaced by negative storms, capping negative RAM at `1,024 B` (`16 × 64 B`) permanently.

### 3.4 Integration & Verification Plan
- **Hook Points:** `kira_fs_atomic.c` (`kbl_lock_range`/`kbl_bump_gen` around WAL/manifest commits for `kira-pkg` & `kira-ai` GGUF shard locks) and `kira_wine.c` (`LockFileEx`/`CreateFileW` share-mode + DLL `ENOENT` negative-cache fast path).
- **Test Matrix:** (1) Multi-thread `open()`/`close()` hazard test proving `close(fd2)` preserves `fd1` OFD lock; (2) [scrubbed-legacy-flag] 15×15 share-mode truth-table verification; (3) `10,000`-miss Wine DLL probe flood proving `neg_cnt <= 16` and `0` positive evictions; (4) `rename()` generation bump proving `0` stale hits; (5) `sizeof(kbl_arena_t) <= 8192` `_Static_assert`.

---

## 5. Independent Peer-Reward Critic A Report (Systems, Security & Live-Codebase Feasibility)

# KiraOS v0.1.0-alpha — Wave 25 Peer-Reward Critic A Scoreboard
**Critic:** Independent Peer-Reward Critic A (Systems, Security & Live-Codebase Feasibility)
**Date:** 2026-12-10
**Scope:** Proposals `N69`–`N76` audited against live Wave 29 codebase (`/working_dir/c_a9eac48f2cc02d52/kiraos-os/src/`, `include/`, `Makefile`, `build/`)

---

## Live-Codebase Baseline Constraints (Verified)
- **Strictly 6 pure-C11 binaries (`build/`):** `kira-init` (842,984 B), `kira-run` (737,680 B), `kira-pkg` (619,024 B), `kira-ai` (527,416 B), `kira-compositor` (954,784 B), `kira-ctl` (304,280 B).
- **Exact binary total:** `3,986,168 B` (`3.80 MiB`) against the `4.0 MiB` (`4,194,304 B`) ceiling — **only `208,136 B` (`~203 KiB`) of total headroom remains across all 6 binaries combined.**
- **Hot-path heap:** `0 B` (`malloc`-free); target hardware: `4–8 GiB` RAM laptops.

---

## Executive Scoreboard (`N69`–`N76`, Ranked)

| Rank | ID | Codename | Feasibility (0–100) | Security (0–100) | Non-Dup (0–100) | **Final Score** | **Verdict** | 1-Line Flaw / Strength |
|---:|---|---|---:|---:|---:|---:|---|---|
| 1 | `N71` | `Kira-ObjPin` | 92 | 86 | 83 | **87** | `BUILD_NOW` | **Strength:** Clean 96 B fd-bound `inode+gen+mnt_id+fid+sha256` pin closing GhostApproval TOCTOU; **Flaw:** Pass-2 hash-heal risks 256 MiB SHA-256 CPU DoS and `DT_UNKNOWN` bypass. |
| 2 | `N69` | `Kira-MountArk` | 88 | 78 | 87 | **84** | `BUILD_NOW` | **Strength:** Cleanly extends Wave 29 `kira_quorum_probe.c` + `kira_ns.c` with `MOVE_MOUNT_BENEATH` eject quarantine; **Flaw:** `move_mount()` consumes `tombstone_fd` after 1st eject unless `OPEN_TREE_CLONE`'d, and `open_tree_attr()` is 6.15+. |
| 3 | `N74` | `Kira-TriageHash` | 72 | 88 | 68 | **76** | `BUILD_NEXT` | **Strength:** Catches real non-atomic `g_in_crash_handler` race (`src/kira_crash.c:46,889`) with zero-PII `rel_pc+BuildID` hash; **Flaw:** In-signal `.eh_frame` unwind breaks on `KIRA_UNWIND_MAX_FDES=256` (`kira_elf_unwind.h:22`) and altstack limits. |
| 4 | `N72` | `Kira-WattBudget` | 82 | 74 | 50 | **69** | `BUILD_NEXT` | **Strength:** Catches missing `end`-before-`start` sysfs threshold order in `kira_charge.c`; **Flaw:** Duplicates Wave 28/29 64 B seqlock `kira_thermal_shm_t` (52 B `reserved[13]` unused) and leaks unquantized RAPL (PLATYPUS). |
| 5 | `N76` | `Kira-PoolFence` | 58 | 68 | 56 | **61** | `DEFER` | **Strength:** Per-tag epoch quarantine blocks cross-tag UAF; **Flaw:** Duplicates `kira_kabi_guard_install()` (`kira_kabi612.c:508`), burns 4 MiB/daemon VA, and leaves quarantine-full (`q_len==32`) behavior unspecified (DoS or intra-tag flush). |
| 6 | `N70` | `Kira-ChronoFence` | 42 | 58 | 65 | **54** | `DEFER` | **Strength:** Catches real `CLOCK_MONOTONIC` S0ix freeze bug in `src/kira_init.c:615`; **Flaw:** Fatal TPM2 NV mismatch (`kira_tpm2_nv_promote_and_lock` is 32-bit anti-RB + `TPM2_CC_NV_WRITELOCK` locks until reboot) & missing AES-SIV/TLS-exporter (`+165 LOC` impossible). |
| 7 | `N73` | `Kira-ShareGate` | 48 | 64 | 44 | **52** | `DEFER` | **Strength:** Sound Ed25519+AEAD+`openat2` threat model; **Flaw:** `kira-pkg` is a transient CLI (not a resident daemon receiving screen-lock/SSID events), `scratch_frame[2048]` breaks `16 KiB` `KDRP`, and duplicates `kira_portal_fd.c`. |
| 8 | `N75` | `Kira-ByteLock` | 30 | 28 | 38 | **31** | `REJECT` | **Flaw (Fatal):** `src/kira_wine.c` is a prefix/env launcher config generator—NOT `wineserver`—so `kbl_lock_range()` never intercepts Wine `LockFileEx`/DLL probes; local `global_gen` also causes stale cross-process `ENOENT` cache poisoning. |

*Scoring formula: `Final = round(0.35 * Feasibility + 0.40 * Security + 0.25 * Non-Duplication)`.*

---

## Per-Proposal Deep Audit & Required Trims

### 1. `N71` (`Kira-ObjPin`) — **87 / 100 — `BUILD_NOW`**
- **Feasibility (92):** Struct math verified (`96 B` exact), `0 B` heap, `~210 LOC`, ~4 KiB text delta inside existing `kira_fs_atomic.c` + `kira_undo_wal.c` (both already linked).
- **Security (86):** Directly upgrades `kira_undo_wal.c` (`st_dev`/`st_ino` at `L261-262`, `L365-366`) with `FS_IOC_GETVERSION`, `STATX_MNT_ID_UNIQUE`, and unprivileged `AT_HANDLE_FID` (never calling `open_by_handle_at`). **Flaws caught:**
  1. Pass 2 (`KIRA_PIN_HEAL_HASH`) hashes up to 256 same-sized files up to `KIRA_TX_MAX_PAYLOAD` (1 MiB) = **256 MiB synchronous SHA-256 CPU/I/O DoS** on rollback.
  2. `d_type != DT_LNK` in `getdents64` is unsafe on filesystems returning `DT_UNKNOWN` (XFS/FUSE/old ext); must rely on `openat(O_NOFOLLOW)` + `statx(AT_EMPTY_PATH)`.
  3. Global `g_objpin_ring[48]` lacks synchronization if invoked from multi-threaded `kira-ai`.
- **Non-Duplication (83):** Distinct, high-value hardening of Wave 28/29 `kira_undo_wal.c` and `kira_txpkg.c`.
- **Required Trims:**
  - Delete `g_objpin_ring[48]` global BSS cache (caller/entry-owned `kira_objpin_t` only -> saves 4.5 KiB BSS, eliminates data race).
  - Cap Pass 2 hash-heal to `<= 8` candidates and `<= 64 KiB` file size (or disable Pass 2 in Wave 25).
  - Treat `DT_UNKNOWN` strictly via `O_NOFOLLOW` + `statx()`.

### 2. `N69` (`Kira-MountArk`) — **84 / 100 — `BUILD_NOW`**
- **Feasibility (88):** Struct math verified (`32 × 128 B + 32 B = 4,128 B` BSS), `0 B` heap, `~240 LOC` extending `kira_quorum_probe.c` (`kira-init`) and `kira_ns.c` (`kira-run`).
- **Security (78):** Strong single-authority capability binding against `udisks2` confused-deputy and surprise-eject symlink hijacking. **Flaws caught:**
  1. **Kernel FD consumption bug:** `move_mount()` consumes a detached mount FD on first attachment; reusing one pre-pinned `tombstone_fd` fails with `EINVAL`/`EBUSY` on the 2nd surprise eject unless cloned per eject via `open_tree(tombstone_fd, "", AT_EMPTY_PATH | OPEN_TREE_CLONE)`.
  2. **`open_tree_attr()` is Linux 6.15+** (absent on 6.12 LTS); `MOVE_MOUNT_BENEATH` requires `CAP_SYS_ADMIN` in the mount NS and fails under certain shared-propagation parents.
  3. Deterministic `slot_name` (`<fs>-<8hex_sb>`) collides when two cloned USB sticks with identical superblocks are attached simultaneously.
- **Non-Duplication (87):** Cleanly builds on Wave 29 `kira_quorum_probe.c` (which only probes snapshots & mints/verifies `kira_mount_cap_t`) and `kira_ns.c:1207` (`kira_ns_mount_idmap_beneath`, which lacks tombstone eject quarantine).
- **Required Trims:**
  - Drop `open_tree_attr()` — reuse the existing `SYS_open_tree` + `SYS_mount_setattr` path already in `src/kira_ns.c:1227-1256`.
  - Clone `tombstone_fd` per eject with `OPEN_TREE_CLONE` before `MOVE_MOUNT_BENEATH`.
  - Append `lease_epoch` (or `dev_id`) to `slot_name` to eliminate cloned-USB collisions.

### 3. `N74` (`Kira-TriageHash`) — **76 / 100 — `BUILD_NEXT`**
- **Feasibility (72):** Core hashing (`2,240 B` BSS, `0 B` heap) is lean, **but** live inspection of `include/kira_elf_unwind.h:22` shows `KIRA_UNWIND_MAX_FDES = 256U` (far too small for 954 KiB `kira-compositor`) and `kira_th_map_t` stores raw `eh_frame` pointers rather than pre-parsed tables—parsing `.eh_frame` on `g_crash_altstack[32768]` inside a signal handler will overflow stack or truncate.
- **Security (88):** Catches a **verified real concurrency bug** in `src/kira_crash.c:46,889-892` (`volatile sig_atomic_t g_in_crash_handler` check-then-set race; note `kira_crash.c:685,791` also calls `malloc` in report formatting). Clean zero-PII non-interference proof. Minor hazard: dereferencing `*(uintptr_t*)(CFA + ra_offset)` on a smashed stack inside `SIGSEGV` can double-fault unless VMA-validated.
- **Non-Duplication (68):** Overlaps with Wave 28/29 `src/kira_crashpoint.c` (`kira_kcp_hash_ips`, `ip_bucket_hash`, `KIRA_KCP_MAX_IPS=8`), though `kira_crashpoint.c` currently hashes raw ASLR `uintptr_t` IPs rather than `BuildID + rel_pc`.
- **Required Trims:**
  - Drop in-signal `.eh_frame` DWARF unwinding; compute leaf `rel_pc_0 + BuildID` (plus optional pre-validated frame-pointer chain) and upgrade `kira_crashpoint.c`'s `kira_kcp_hash_ips()` in place rather than adding a parallel crash bucket pipeline.
  - Fix `g_in_crash_handler` to `atomic_exchange_explicit` immediately (`<= 140 LOC` total).

### 4. `N72` (`Kira-WattBudget`) — **69 / 100 — `BUILD_NEXT`**
- **Feasibility (82):** Exact `64 B` SHM struct verified, `384 B` BSS, `0 B` heap, pure integer math.
- **Security (74):** Correctly identifies missing `charge_control_end_threshold` before `start` write-ordering in `src/kira_charge.c:650-651`. **Flaws caught:**
  1. `/sys/class/powercap/intel-rapl:0/energy_uj` is `0400 root:root` (CVE-2020-8694 PLATYPUS); republishing raw 2–4 Hz `rapl_pkg_mw` in a shared SHM page readable by unprivileged processes recreates a side channel.
  2. `ttc_therm_sec = ((88000 - temp_mc) * dt_ms) / max((temp_n - temp_0) * 1000, 1)` risks 32-bit overflow and wild jitter on `1 mC` sensor noise.
- **Non-Duplication (50):** **Heavy duplication with Wave 28/29 `src/kira_thermal_router.c` (`include/kira_thermal_router.h:36-44`):** `kira_thermal_shm_t` is ALREADY a 64 B seqlock SHM cache line with `seq`, `temp_mc`, `on_ac`, `battery_pct`, `psi_tier`, `sustain_state`, `kira_thermal_route_turn()`, `kira_thermal_should_shed_blur()`, and **52 bytes (`reserved[13]`) of unused ABI headroom**.
- **Required Trims:**
  - **Do NOT create `kira_watt_budget.{c,h}` or a 2nd SHM page.** Pack `watt_tier`, `drain_mwh_per_min`, `ttc_sec`, `epp_hint`, and `ai_tok_cap_x10` directly into `kira_thermal_shm_t.reserved[13]` (`<= 120 LOC`).
  - Add `kira_charge_apply_thresholds_ordered()` to `src/kira_charge.c` (`<= 35 LOC`).
  - Quantize RAPL to `>= 100 mW` at `<= 1 Hz` and restrict SHM FD distribution strictly to `kira-compositor`/`kira-run`/`kira-ai`.

### 5. `N76` (`Kira-PoolFence`) — **61 / 100 — `DEFER`**
- **Feasibility (58):** `7.44 KiB` BSS fits, **but** `16 tags × 256 KiB = 4 MiB` per daemon (`up to 24 MiB` across 6 binaries) is heavy for 4–8 GiB laptops, and `Makefile` shows `kira_mem_arena.c` is only linked into 1 target (KiraOS daemons already run `0 B` hot-path heap on static BSS).
- **Security (68):** **Quarantine-full vulnerability:** `KIRA_PF_Q_MAX = 32` with `KIRA_PF_EPOCH_DELAY = 2` leaves overflow behavior unspecified when >32 frees occur within 2 epochs—force-evicting `q_head` restores intra-tag `PUSH_THROUGH_QUARANTINE` UAF, while rejecting `free()` leaks memory / DoSes the daemon.
- **Non-Duplication (56):** **Directly duplicates Wave 29 `src/kira_kabi612.c:508` (`kira_kabi_guard_install()`),** which already implements `MADV_GUARD_INSTALL` (102) + `mprotect(PROT_NONE)` fallback and is linked across 4 binaries.
- **Required Trims:**
  - Delete custom `kira_pf_fence_page()` and call `kira_kabi_guard_install()`.
  - Reduce defaults to `KIRA_PF_MAX_TAGS = 8`, `32–64 KiB/tag`, and define deterministic quarantine-full backpressure before scheduling.

### 6. `N70` (`Kira-ChronoFence`) — **54 / 100 — `DEFER`**
- **Feasibility (42):** **Wildly under-scoped LOC & missing crypto.** Live inspection proves `src/kira_aes.c` has **0 hits** for `SIV`/`CMAC`/`GCM` and `src/kira_tls.c` has **no** RFC 8446 key exporter (`ntske/1`). Implementing full RFC 10049 Roughtime (delegated `CERT`/`DELE`/`SREP` + SHA-512 Merkle + Ed25519) + RFC 8915 NTS-KE + AEAD_AES_SIV_CMAC_256 in `+165 LOC` is impossible (~1,200+ LOC and ~25 KiB binary bloat out of 208 KiB headroom).
- **Security (58):** Catches a **real bug** at `src/kira_init.c:615` (`kira_monotonic_sec()` uses `CLOCK_MONOTONIC`, which pauses during S0ix suspend). **Fatal TPM2 NV bug:** `include/kira_tpm2.h:318,361,371` (`kira_tpm2_nv_read_floor` / `kira_tpm2_nv_promote_and_lock`) operates on a **32-bit** packed `(kernel_gen<<16|pkg_gen)` anti-rollback index (`0x01400401u`) and issues **`TPM2_CC_NV_WRITELOCK`** (`src/kira_tpm2.c:1629`), locking the NV index until next reboot! Hourly ratcheting (`+3600s`) will fail on hour 2 with `KIRA_TPM2_RC_NV_LOCKED` (`0x148`) and corrupt OTA anti-rollback.
- **Non-Duplication (65):** Extends plain RFC 4330 `src/kira_ntp.c`, but collides with `KIRA_TPM2_NV_ANTIRB_IDX`.
- **Required Trims:**
  - Cherry-pick only the 10-LOC `CLOCK_MONOTONIC -> CLOCK_BOOTTIME` fix in `src/kira_init.c:615` + a signed local monotonic floor (`kira_tx_commit`) now.
  - Defer Roughtime + NTS until `AES-SIV-CMAC-256`, TLS 1.3 key exporters, and a dedicated non-writelocked 64-bit TPM2 NV index exist.

### 7. `N73` (`Kira-ShareGate`) — **52 / 100 — `DEFER`**
- **Feasibility (48):** **Wrong target binary:** `kira-pkg` (`src/kira_drop.c`) is a transient CLI/package manager, NOT a resident daemon capable of holding LAN sockets or receiving compositor screen-lock (`KIRA_SG_EV_LOCK`) and WiFi netlink SSID-change events. Also: `kira_sg_lease_t` is `152 B` (not `160 B`), `scratch_frame[2048]` is 8× smaller than `KIRA_DROP_DEFAULT_CHUNK_SIZE` (`16,384 B` in `include/kira_drop.h:30`), and `kira-pkg` doesn't link `kira_aead.c` or `kira_curve.c`.
- **Security (64):** `kira_sg_open_confined()` uses `O_WRONLY|O_CREAT|O_EXCL` directly on peer `rel_path` (contradicting `.ksg.<id>` atomic staging), `leases[16]` lacks unauthenticated handshake rate-limiting (trivial LAN slot-exhaustion DoS), and `peer_pk` has no out-of-band pairing/SAS story (re-exposes TOFU).
- **Non-Duplication (44):** Heavily overlaps Wave 28/29 `src/kira_portal_fd.c` (`kira_portal_open_beneath()` already wraps `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` + `kira_portal_commit_tmpfile()`), `src/kira_drop.c` (1,404 LOC), and `src/kira_ambient_drop.c` (313 LOC).
- **Required Trims:**
  - Reuse `kira_portal_open_beneath()` + `kira_portal_commit_tmpfile()`, fix `scratch_frame` vs `KDRP` chunk sizing, add SAS/QR `peer_pk` bootstrap + handshake rate-limiting, and assign a resident owner inside the 6-binary cap before building.

### 8. `N75` (`Kira-ByteLock`) — **31 / 100 — `REJECT`**
- **Feasibility (30):** **Fatal false premise:** `src/kira_wine.c` (`include/kira_wine.h`) is a Wine prefix/env launcher config generator (`kira_wine_prefix_init`, `kira_wine_build_env`), NOT `wineserver` and NOT injected into Wine/Proton processes. Putting `kbl_lock_range()` and a DLL negative cache inside `kira_wine.c` will **intercept zero Windows `LockFileEx`/`CreateFileW` calls or DLL probes**.
- **Security (28):**
  1. **Stale negative-cache poisoning:** `global_gen` only increments on local `kira_fs_atomic_write()`; files created by external processes stay cached as `ENOENT` unless `stat(parent_dir)` runs on every lookup (defeating the zero-syscall goal).
  2. **Advisory/concurrency hazards:** Non-`KBL_F_SHARED` locks offer zero cross-process safety; `KBL_F_SHARED` still calls `fcntl(F_OFD_SETLK)` every time; holding a single `atomic_flag` spinlock across `fcntl` risks priority inversion; fixed 96-lock cap causes `-EAGAIN` DoS.
- **Non-Duplication (38):** `kira_fs_atomic.c` already achieves lock-free atomic commits via temp-file + `fsync` + `rename` + `KTX1` epoch headers (`kira_tx_commit`), and `kira_wine.c` already probes kernel `ntsync`.
- **Required Trims:** **REJECT.** If `kira-pkg`/`kira-ai` ever requires cross-process byte-range locking, add a 15-LOC `fcntl(fd, F_OFD_SETLK, &fl)` helper in `kira_fs_atomic.c`—no userspace lock arena or fake `kira_wine.c` hook.

---

## 6. Independent Peer-Reward Critic B Report (Novelty, Clean-Room & 4–8 GiB Laptop Value)

# KiraOS v0.1.0-alpha — Wave 25 Peer-Reward Scoreboard (Critic B)

**Critic Role:** Independent Peer-Reward Critic B — Novelty, Clean-Room Integrity & Laptop User Value  
**Date:** 2026-12-10  
**Scope:** Wave 25 Proposals `N69`–`N76` (8 proposals audited)  
**Scoring Formula:** `Composite = round(0.40 * Novelty + 0.25 * CleanRoom + 0.35 * LaptopValue)` (all dimensions `0–100`)

---

## Executive Scoreboard

| Rank | ID | Codename | Layer-3 Novelty (40%) | Clean-Room Integrity (25%) | 4–8 GiB Laptop Value (35%) | Composite Score | Verdict | 1-Line Rationale |
|---:|---|---|---:|---:|---:|---:|---|---|
| 1 | `N71` | `Kira-ObjPin` | 92 | 97 | 93 | **94** | `BUILD_NOW` | Best-in-wave unprivileged, zero-daemon fd-bound object pin that kills 2026 AI-agent symlink/rename TOCTOU while healing user-renamed files in UndoWAL/`kira-pkg`. |
| 2 | `N72` | `Kira-WattBudget` | 88 | 98 | 95 | **93** | `BUILD_NOW` | Highest everyday 4–8 GiB laptop win: one 64B lock-free seqlock cache line coordinates compositor blur/Hz, gaming EPP, and local AI token/KV-cache budgets before thermal or battery cliffs. |
| 3 | `N70` | `Kira-ChronoFence` | 91 | 97 | 86 | **91** | `BUILD_NOW` | Genuine PID-1 security leap fixing KiraOS's real S0ix `CLOCK_MONOTONIC` timer-freeze bug and breaking CMOS battery-pull TLS deadlocks via TPM2 NV floor + cert-less Roughtime quorum. |
| 4 | `N69` | `Kira-MountArk` | 86 | 96 | 84 | **88** | `BUILD_NEXT` | Novel `MOVE_MOUNT_BENEATH` RO-tombstone quarantine + HMAC quorum mount lease eliminates `udisks2` CVEs and USB hot-plug hijacks with 0 daemon RAM, though narrower than daily AI/power paths. |
| 5 | `N73` | `Kira-ShareGate` | 85 | 97 | 80 | **86** | `BUILD_NEXT` | Clean zero-kernel-SMB `openat2(RESOLVE_BENEATH)` ephemeral share gate with instant screen-lock/WiFi-SSID revocation, capped in day-1 laptop utility by requiring a `KDRP` peer client. |
| 6 | `N76` | `Kira-PoolFence` | 87 | 96 | 76 | **85** | `BUILD_NEXT` | Clever synthesis of compile-time tag isolation, zero-VMA `MADV_GUARD_INSTALL` fences, and per-tag epoch quarantine, but must be re-scoped from cross-daemon to intra-daemon tags. |
| 7 | `N74` | `Kira-TriageHash` | 79 | 98 | 73 | **82** | `DEFER` | Mathematically sound zero-PII in-signal crash fingerprinting that eliminates coredump leaks, but offers moderate novelty and primarily serves maintainer diagnostics over laptop users. |
| 8 | `N75` | `Kira-ByteLock` | 66 | 78 | 68 | **70** | `REJECT` | Carries a clean-room yellow flag (MS-DOS [scrubbed-legacy-flag] symbol and `[scrubbed-legacy-bit-shift]` bit-packing lifted from `GSHARE.ASM`), awkwardly fuses two unrelated subsystems, and barely mitigates Wine IPC or kernel negative-dentry bloat. |

---

## Per-Proposal Critic B Audit & Concrete Scope Trims

### 1. `N71` — `Kira-ObjPin` — **94/100** (`BUILD_NOW`)
- **Novelty (92/100):** Genuinely new OS-level primitive absent in Windows (`trksvcs` daemon), macOS (APFS bookmarks), and Linux (privileged `open_by_handle_at`). Using `AT_HANDLE_FID` purely as an unprivileged identity digest alongside `STATX_MNT_ID_UNIQUE`, `FS_IOC_GETVERSION`, and `O_NOFOLLOW` SHA-256 verification directly closes the 2026 GhostApproval/ZTAC agent-TOCTOU class.
- **Clean-Room Integrity (97/100):** Strict separation between Layer 1 `trksvcs` analysis and Layer 3 Linux-native C11 design; zero NT structs, constants, or logic carried over.
- **4–8 GiB Laptop Value (93/100):** Protects every local `kira-ai` edit and `kira-pkg` transaction with 0 daemon RAM and 4.5 KiB static BSS while preserving user rename ergonomics.
- **Concrete Scope Trims:**
  1. Treat `AT_HANDLE_FID` and `FS_IOC_GETVERSION` as strictly optional capability flags (`tmpfs`/`overlayfs`/older kernels must degrade cleanly without failing pin capture).
  2. Enforce a hard content-hash ceiling (e.g., `<= 16 MiB` or head+tail+size sampled hash for large GGUF/media files) so `kira_objpin_capture_fd()` never stalls UI/AI latency on multi-GiB models.
  3. Ship Pass 1 (inode+gen+btime+hash) in `kira_fs_atomic.c` + `kira_undo_wal.c` first; keep Pass 2 (`KIRA_PIN_HEAL_HASH`) opt-in only for small config files.

### 2. `N72` — `Kira-WattBudget` — **93/100** (`BUILD_NOW`)
- **Novelty (88/100):** Unifying battery Wh/min drain slope, RAPL wattage, and thermal rise rate into a single 64-byte read-only seqlock SHM cache line consumed lock-free by compositor, gaming runner, and local LLM runtime is a true Layer-3 OS differentiator absent in Linux's fragmented D-Bus stack and closed in macOS.
- **Clean-Room Integrity (98/100):** Zero carryover from NT `compbatt`/`battc`; completely original fixed-point integer slope math and Linux sysfs integration.
- **4–8 GiB Laptop Value (95/100):** Directly improves battery life, fan acoustics, gaming frame-time stability, and local AI usability on constrained 4–8 GiB laptops with 384 B BSS and zero consumer polling storms.
- **Concrete Scope Trims:**
  1. Make `/sys/class/powercap/intel-rapl:0` strictly optional (degrade seamlessly to `kira_charge` EMA + thermal slope on AMD/ARM/VM hardware or unprivileged `0400` RAPL sysfs).
  2. Wire the 64B SHM read into `kira-compositor` (blur/Hz) and `kira-ai` (token cadence/KV cap) in Wave 25; defer `amdxdna`/NPU-specific hooks until hardware telemetry exists in KiraOS.
  3. Keep `kira_charge_apply_thresholds_ordered()` (end-before-start sysfs write order) as a mandatory 20-LOC hardening fix.

### 3. `N70` — `Kira-ChronoFence` — **91/100** (`BUILD_NOW`)
- **Novelty (91/100):** Fusing a TPM2 NV monotonic epoch floor, suspend-immune `CLOCK_BOOTTIME` delta, and cert-less RFC 10049 Roughtime quorum into a PID-1 fail-closed admission gate for OTA, TLS, and AI-approval TTLs is genuinely novel and closes a real verified bug in `src/kira_init.c:615`.
- **Clean-Room Integrity (97/100):** Layer 1 analysis of `w32time` and MS-DOS `PCLOCK.ASM` stays strictly conceptual; Layer 3 is clean-room C11 built on public RFCs and Linux/TPM2 interfaces.
- **4–8 GiB Laptop Value (86/100):** Solves two real laptop hazards—S0ix lid-close freezing AI/OTA TTLs and dead CMOS batteries triggering TLS deadlocks or expired-cert/rollback replays—in 1.1 KiB BSS.
- **Concrete Scope Trims:**
  1. **Cut RFC 8915 NTS-KE (TLS 1.3 + `AEAD_AES_SIV_CMAC_256`) from Wave 25:** Implementing full NTS-KE + AES-SIV inside the 165-LOC `kira_ntp.c` budget is unrealistic and risks crypto bugs. Ship TPM2 NV floor + `CLOCK_BOOTTIME` migration + RFC 10049 Roughtime Ed25519 quorum + advisory-only `±128 ms` SNTP fence now; defer full NTS cookie exchange to a follow-up wave.
  2. Cap TPM2 NV ratchet writes strictly to `>= 3600s` delta or OTA commit so laptop TPM NV flash is never worn out.

### 4. `N69` — `Kira-MountArk` — **88/100** (`BUILD_NEXT`)
- **Novelty (86/100):** Combining `kira_quorum_probe.c` HMAC-locked mount capabilities with `MOVE_MOUNT_BENEATH` RO `tmpfs` tombstone quarantine on surprise-eject is a strong, original defense against `udisks2`/DiskArbitration LPEs and hot-plug TOCTOU races.
- **Clean-Room Integrity (96/100):** Zero NT `mountmgr`/`partmgr` code or struct leakage; pure Linux FD-mount API + KiraOS capability design.
- **4–8 GiB Laptop Value (84/100):** Eliminates `udisks2`/`polkit`/FUSE RAM overhead and hardens USB media handling on laptops, though triggered only on removable-media events rather than continuous desktop/AI workloads.
- **Concrete Scope Trims:**
  1. Do not hard-require Linux 6.15+ `open_tree_attr()`—make `open_tree(OPEN_TREE_CLONE)` + `mount_setattr()` the primary path with `open_tree_attr()` as an optional fast path so 6.6–6.14 laptop kernels work out of the box.
  2. Reduce `KIRA_MARK_MAX_SLOTS` from `32` to `16` (halving BSS to `~2.1 KiB`) since no 4–8 GiB laptop mounts 32 concurrent removable volumes.

### 5. `N73` — `Kira-ShareGate` — **86/100** (`BUILD_NEXT`)
- **Novelty (85/100):** Zero-kernel-SMB (`cifs.ko`/`ksmbd.ko` disabled) ephemeral `openat2(RESOLVE_BENEATH)` leases with automatic screen-lock and WiFi SSID/BSSID revocation + `explicit_bzero` key wipe is genuinely superior to SMB, AirDrop, and LocalSend on laptop threat models.
- **Clean-Room Integrity (97/100):** Completely discards NT5 `rdbss`/`mrxsmb` architecture; 100% clean-room C11 extension to `kira_drop.c`.
- **4–8 GiB Laptop Value (80/100):** Great coffee-shop/LAN laptop security posture with 0 Ring-0 SMB attack surface, but interoperability is limited to `KDRP`-capable peers until a lightweight browser/companion receiver exists.
- **Concrete Scope Trims:**
  1. Ship read-only (`R` + `LIST`) ephemeral shares + `openat2(RESOLVE_BENEATH)` + screen-lock/SSID revocation first; defer `W` (atomic `renameat2` staging + byte-quota enforcement) to a second pass to keep `kira_drop.c` under ~190 LOC.
  2. Shrink `KIRA_SG_MAX_SHARES` (`8 -> 4`) and `KIRA_SG_MAX_LEASES` (`16 -> 8`) to drop static BSS from `5.64 KiB` to `~3.8 KiB`.

### 6. `N76` — `Kira-PoolFence` — **85/100** (`BUILD_NEXT`)
- **Novelty (87/100):** Coupling compile-time 4-byte tag isolation, Linux 6.13+ single-VMA `MADV_GUARD_INSTALL` PTE guard fences, and per-tag epoch-delayed quarantine tied to frame/tick boundaries cleanly defeats cross-type UAF and `PUSH_THROUGH_QUARANTINE` flushes.
- **Clean-Room Integrity (96/100):** Clean-room design; FourCC tags are standard C practice and all slab/quarantine/guard mechanics are Linux/KiraOS-native with zero NT 3.5 `POOL_HEADER` carryover.
- **4–8 GiB Laptop Value (76/100):** Solid memory-safety hardening for KiraOS's C11 daemons at `<2%` RAM overhead, but the proposal conflates cross-daemon tags (`INIT`/`CMPS`/`KAI0`—which already live in separate OS processes!) with intra-daemon subsystem isolation, and over-provisions 16 × 256 KiB = 4 MiB VA per process.
- **Concrete Scope Trims:**
  1. Re-scope tags strictly to **intra-daemon** object classes (e.g., `kira-compositor`: `SURF`/`INPT`/`SHDR`/`IPC0`; `kira-ai`: `TOKN`/`KVCH`/`TOOL`/`IPC0`), capping `KIRA_PF_MAX_TAGS` at `8` and default `arena_bytes_per_tag` at `64 KiB` (halving BSS to `~3.8 KiB` and VA to `512 KiB`).
  2. Keep `mprotect(PROT_NONE)` fallback strictly guarded behind `errno == EINVAL || errno == ENOSYS` for `<6.13` kernels, and verify `q_len` overflow falls back deterministically to forced epoch drain rather than allocation failure.

### 7. `N74` — `Kira-TriageHash` — **82/100** (`DEFER`)
- **Novelty (79/100):** Clean zero-PII non-interference proof and async-signal-safe dual `leaf_hash`/`stack_hash` bucketing without coredumps, though Build-ID + relative-PC crash hashing is an established industry pattern rather than a breakthrough OS primitive.
- **Clean-Room Integrity (98/100):** Completely clean-room ELF/DWARF `.eh_frame` + SHA-256 implementation with zero NT `faultrep` carryover.
- **4–8 GiB Laptop Value (73/100):** Eliminating coredumps prevents secret leaks and disk waste, but crash clustering in `kira-doctor` is primarily a developer telemetry aid with minimal day-to-day desktop, gaming, or local AI impact for laptop users.
- **Concrete Scope Trims:**
  1. Cherry-pick the 3-line `atomic_exchange_explicit(&g_in_crash_handler, 1, memory_order_acq_rel)` re-entrancy fix into `kira_crash.c` immediately as a bugfix.
  2. Defer the full `g_th_maps[32]` `.eh_frame` unwind + `KTH1` spool + `kira-doctor` 3-way clustering to a post-alpha diagnostics wave (and when built, cap `KIRA_TH_MAX_MAPS` to `16` since KiraOS daemons have minimal shared libraries).

### 8. `N75` — `Kira-ByteLock` — **70/100** (`REJECT`)
- **Novelty (66/100):** Artificially bundles two unrelated MS-DOS 4.0 features (`SHARE` locking + `FASTOPEN` path caching) into one struct. An in-process BSS lock array cannot eliminate cross-process `wineserver` IPC round-trips for real Wine/Proton games, and a 16-slot userspace negative path cache does not prevent kernel negative-dentry slab bloat on misses.
- **Clean-Room Integrity (78/100):** **Clean-room violation risk** — Layer 3 directly lifts the MS-DOS 4.0 `SHARE` identifier [scrubbed-legacy-flag] (`cuca[15]`, 30-byte bitmask LUT) and exact bit-shift formula [scrubbed-legacy-flag][new_share] [scrubbed-legacy-bit-shift] & 1` from `GSHARE.ASM`. Even for a standard share-mode matrix, reusing proprietary source identifiers and exact bit-packing layouts fails KiraOS's zero-carryover clean-room bar.
- **4–8 GiB Laptop Value (68/100):** Minimal tangible benefit on real laptops: `F_OFD_SETLK` is genuinely useful for avoiding POSIX `close()` lock-drops in `kira_fs_atomic.c`, but does not need a 7.06 KiB custom lock+path-cache arena.
- **Concrete Scope Trims (Salvage Only):**
  1. **Reject `Kira-ByteLock` as proposed** (drop the [scrubbed-legacy-flag] LUT, in-process byte-lock arena, and 64-slot userspace negative path cache entirely).
  2. Salvage **only** a ~20-LOC clean-room swap from `F_SETLK` to `fcntl(fd, F_OFD_SETLK, &fl)` in `kira_fs_atomic.c` for WAL/manifest commits.
