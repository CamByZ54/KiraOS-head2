# Study 138 — Local 2.4 GB Archive + 30-Year Cross-OS Clean-Room Deep Research & Q&A (Part A: Push Locks, VAD Trees, Balance Set Manager, Directory Notify & Read-Only Image FS)

- **Date:** 2026-12-13
- **Scope:** Local Archive Forensics (`nt5src-master`, `win2k-master`, `windows_nt_3_5_source_code-master`) + 30-Year Cross-OS Architecture Comparison (Windows 11, macOS/iOS Darwin/XNU, Android, Linux 6.12–7.0) -> Clean-Room C11 Designs for KiraOS (`v0.1.0-alpha`, 1-Year Flagship + Lifelong Evolution)
- **Clean-Room Policy:** Zero proprietary source code copied. All C11 data structures, lock protocols, and state machines below are original clean-room designs conforming to KiraOS invariants (`0 B` new static `.bss`, GCC 15 + `_FORTIFY_SOURCE=3`, 6 core ELFs `<= 4.000 MiB`).
- **Part A Score (R1–R5):** Mean **85.60 / 100** (Companion Part B: Study 139 `R6–R10` Mean **86.40 / 100**; Combined 10-Agent Mean **86.00 / 100**)

---

## Executive Scoreboard (Part A: R1–R5)

| Agent | Domain | Primary Local Archive Sources Inspected | KiraOS Target Module | Score |
| :--- | :--- | :--- | :--- | :---: |
| **R1** | Push Locks & Lock-Free Handle Tables | `nt5src-master/.../ex/pushlock.c`, `ex/handle.c`, `inc/ex.h` | `src/runtime/core/kira_obj_table.c` | **86/100** |
| **R2** | VAD Tree & VMA Region Management | `nt5src-master/.../mm/vadtree.c` (923 lines), `mi.h`, `addrsup.c` | `src/runtime/core/kira_proto_vm.c` | **86/100** |
| **R3** | Balance Set Manager & Memory Reclaim | `nt5src-master/.../ke/balmgr.c` (975 lines) | `src/common/kira_mglru_psi.c` | **84/100** |
| **R4** | Directory Change Notification & Coalescing | `nt5src-master/.../fsrtl/notify.c` (3,231 lines) | `src/init/kira_fs_inotify.c` | **86/100** |
| **R5** | UDF Read-Only Image FS & Block Caching | `nt5src-master/.../fs/udfs/allocsup.c` (1,689 lines), `cachesup.c` (728 lines) | `src/init/kira_squash.c` | **86/100** |

---

## R1 — Push Locks & Lock-Free Handle Tables (`86/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Single-Word Push Lock (`EX_PUSH_LOCK`):** Packs state into a single pointer-sized word: bit 0 (`Waiting`), bit 1 (`Exclusive`), and upper bits holding either the shared reader count (step `0x4`) or a pointer to a stack-allocated LIFO chain of `EX_PUSH_LOCK_WAIT_BLOCK` waiters. Uncontended acquire/release is a single atomic CAS with zero heap allocation. Cache-aware push locks fan out across `PAGE_SIZE / 128` cacheline-padded slots so readers scale across cores while writers lock all slots.
- **3-Level Radix Handle Table (`HANDLE_TABLE`):** Encodes tree depth (`0..2`) in the bottom 2 bits of `TableCode`. Slot 0 of each level-0 page is reserved for `InfoTable` metadata. Lock-free lookups validate the handle index against `NextHandleNeedingPool` before descending; per-entry synchronization uses bit 0 of the handle entry itself, while table growth/teardown uses a 4-lock array (`HandleTableLock[4]`).

### 2. 30-Year Cross-OS Evolution
| OS Era / Kernel | Reader/Writer Primitive | Handle / FD Table Strategy | Key Trade-Off |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | `EX_PUSH_LOCK` (1-word, LIFO waiters, cache-aware fan-out) | 3-level radix `TableCode`, per-entry bit-0 lock | LIFO waiter chain risks writer starvation under heavy contention |
| **Windows 11** | 4-bit FIFO / auto-expanding push locks (`Waking` + `MultipleShared`) | Dynamic radix table with lock-free lookup + auditing | Fairer wakeup ordering; auto-expands to cache-aware on contention |
| **macOS / Darwin (XNU)** | `os_unfair_lock` (owner PI) & `lck_rw_t` | `fdtable` protected by `proc_fdlock` + Mach IPC port space (`ipc_table`) | Priority inheritance prevents UI/audio inversion |
| **Linux 6.12–7.0** | `qrwlock` / `rw_semaphore` with optimistic spin & handoff | Lockless RCU `files_fdtable()` + `rcu_dereference` | Zero reader cacheline bouncing on hot syscall paths |

### 3. Clean-Room C11 Layer-3 Design (`src/runtime/core/kira_obj_table.c`, `0 B` static `.bss`)
- **`kira_rwlock_t`:** Single `_Atomic uintptr_t` word packing `LOCKED | WAITING | WAKING | WRITER_PENDING` flags plus reader count in upper bits; callers pass stack-local waiter nodes when contending so zero heap allocation occurs on the lock path.
- **3-Level Radix Handle Table:** Caller-owned `kira_obj_table_t` with `_Atomic uintptr_t root_tagged` (`memory_order_acquire` / `memory_order_release`), 64-bit `(gen << 32) | idx` ABA-free freelist, and 16-bit handle generation tags to reject use-after-close handles deterministically.
- **Arithmetic Safety:** All capacity and index calculations use C23 `ckd_mul` / `ckd_add` (or GCC 15 `__builtin_*_overflow`), strictly rejecting wraparound.

### 4. Engineering Q&A
1. **Q: Why does a 1-word push lock beat `pthread_rwlock_t` for per-object locks in KiraOS?**
   **A:** A `pthread_rwlock_t` consumes 56 bytes on x86_64 glibc, bloating dense object tables and thrashing L1d cache. A 1-word `_Atomic uintptr_t` fits inline inside the object header (8 bytes) and keeps uncontended acquire/release to a single CAS.
2. **Q: How do we avoid NT 5.1's LIFO waiter starvation without allocating heap nodes?**
   **A:** Maintain a `WAKING` bit so only one thread traverses the reversed stack-allocated waiter chain to convert it into FIFO wake order while setting `WRITER_PENDING` to stop new readers from barging.
3. **Q: How does the handle table prevent ABA and stale-handle reuse?**
   **A:** Each handle packs a 16-bit generation tag alongside the radix slot index, and the freelist head packs a 32-bit monotonic generation counter with the 32-bit slot index (`(gen << 32) | idx`).

### 5. Self-Audit & Deductions (`86/100`)
- `-6`: Design-only (not yet compiled under TSan/UBSan).
- `-5`: Windows 11 and Darwin internals verified via public technical documentation rather than local source.
- `-3`: Futex-PI priority inheritance integration deferred to kernel/runtime phase.

---

## R2 — VAD Tree & VMA Region Management (`86/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Intrusive Splay Tree (`vadtree.c`, 923 lines):** NT 5.1 tracks process virtual address descriptors (`MMVAD_SHORT`, `MMVAD`, `MMVAD_LONG`) in an intrusive splay tree paired with a `VadHint` last-hit cache.
- **Fail-Closed Quota & Commit Charging:** `MiInsertVad` charges commit/quota *before* committing the region into the tree and refunds cleanly on `STATUS_COMMITMENT_LIMIT`.
- **3-Tier Gap Search:** Combines a 64 KiB `RTL_BITMAP` fast-path, `VadFreeHint`, and tree traversal to locate free virtual address holes for `VirtualAlloc`/DLL mapping.

### 2. 30-Year Cross-OS Evolution
| OS Era / Kernel | Address Space Tree | Locking & Scalability | Hole / Gap Discovery |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | Intrusive Splay Tree (`MMVAD`) | Process `AddressCreationLock` / `WorkingSetMutex` | 64 KiB `RTL_BITMAP` + `VadFreeHint` + tree walk |
| **Windows 11** | `RTL_AVL_TREE` (balanced, no read rotations) | Per-VAD `_EX_PUSH_LOCK` + address space lock | Augmented AVL subtree gap tracking |
| **macOS / Darwin (XNU)** | Red-Black Tree (`vm_map_entry`) | `vm_map_lock` (read/write) | Separate `holes_list` RB-tree of free ranges |
| **Linux 6.12–7.0** | RCU Maple Tree (`mm->mm_mt`, 16-way B-tree) | Per-VMA locks + lockless RCU page-fault lookup | Augmented B-tree `max_gap` in internal nodes |

### 3. Clean-Room C11 Layer-3 Design (`src/runtime/core/kira_proto_vm.c`, `0 B` static `.bss`)
- **Augmented 8-Way Range B-Tree:** Caller-owned `kira_vm_tree_t` storing `[start_page, end_page)` intervals with per-node `max_gap_pages` augmentation for $O(\log_8 N)$ gap allocation and cache-friendly fan-out (zero splay rotations on read).
- **W^X & Sealing:** Enforces `KIRA_VM_SEALED` (immutable permissions/mapping once sealed, inspired by Linux `mseal()`) and strict W^X transitions.
- **Pre-Reserved Split & Coalescing:** Pre-reserves `height + 2` nodes before any split so mid-operation OOM cannot leave half-split ranges; adjacent identical-attribute regions coalesce in place.
- **Concurrency & Bounds:** Odd/even seqlock + epoch-based node reclamation for lockless read lookups; bounded `memmove` and `__builtin_add_overflow` on all page-range arithmetic.

### 4. Engineering Q&A
1. **Q: Why did NT 5.1's splay tree become a scalability bottleneck on modern multi-core CPUs?**
   **A:** Every lookup in a splay tree mutates parent/child pointers to rotate the hit node to the root, forcing an exclusive write lock and invalidating cachelines across cores even for read-only page faults.
2. **Q: Why choose an 8-way augmented B-tree over a classic Red-Black tree for KiraOS?**
   **A:** An 8-way node packs multiple keys and `max_gap_pages` summaries into contiguous cachelines, cutting pointer-chasing depth by ~3x compared to binary RB/AVL trees while matching Linux's Maple Tree locality.
3. **Q: How does pre-reserving `height + 2` nodes guarantee fail-closed `munmap`/`mprotect` splits?**
   **A:** Splitting an interior range can cascade up the tree height; reserving the worst-case node budget upfront ensures the mutation either succeeds atomically or fails cleanly with `ENOMEM` before touching tree state.

### 5. Self-Audit & Deductions (`86/100`)
- `-6`: Design-only (not yet wired into live `kira_proto_vm.c` build).
- `-5`: Windows 11 and XNU comparisons based on public documentation.
- `-3`: `mm/protect.c` not inspected in this pass.

---

## R3 — Balance Set Manager & Memory Reclaim (`84/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **`KeBalanceSetManager` (`balmgr.c`, 975 lines):** Priority-16 system thread waiting on a 1-second `PeriodTimer` and `MmWorkingSetManagerEvent`. On each tick it tunes IRP lookaside depths, scans ready queues to apply starvation boosts to up to 10 threads waiting `>= 300` ticks, and invokes `MmWorkingSetManager()`.
- **Process & Kernel-Stack Swapping:** Every 4 seconds it signals `KeSwapProcessOrStack` (priority 23) to outswap idle kernel stacks (`MAXIMUM_THREAD_STACKS = 5`, guarded by `KiStackProtectTime`) and entire processes, or inswap them when threads become ready.

### 2. 30-Year Cross-OS Evolution
| OS Era / Kernel | Page Aging / Working Set | Pressure Mitigation | Kernel Stack Swapping? |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | 1 s periodic `KeBalanceSetManager` + WS trim | Disk paging + kernel-stack/process outswap | Yes (`KeSwapProcessOrStack`) |
| **Windows 11** | Aging + `SysMain` prefetch | In-RAM `MemCompression` (128 KB regions, B+Tree) | Rarely (compressed store preferred) |
| **macOS / Darwin (XNU)** | `vm_pageout` active/inactive queues | Fast in-RAM WKdm/LZ4 compressor + **Jetsam** priority bands | No (deterministic Jetsam termination) |
| **Linux 6.12–7.0** | **MGLRU** (`CONFIG_LRU_GEN`, 4-gen ring + `min_ttl_ms`) | `zram`/zswap + cgroup v2 **PSI** (`some`/`full`) + `oomd` | No (stack swapping avoided for latency) |

### 3. Clean-Room C11 Layer-3 Design (`src/common/kira_mglru_psi.c`, `0 B` static `.bss`)
- **Caller-Allocated `kira_mglru_psi_ctx_t`:** Tracks a 4-generation LRU ring with dynamic `min_ttl_ms` (default `1000 ms`, clamped under sustained pressure) to protect active working sets from thrashing.
- **3-Tier PSI State Machine:**
  - **Tier 0 (Normal):** Background aging only; zero synchronous stalls.
  - **Tier 1 (Moderate — PSI `some > 10%`):** Trigger fast in-RAM page compression and trim clean file caches.
  - **Tier 2 (Critical — PSI `full > 25%`):** Deterministic Jetsam-style priority-band victim selection (background caches -> idle tabs -> non-critical daemons; foreground compositor/audio protected).
- **No Kernel-Stack Outswap:** Explicitly bans NT 5.1-style kernel-stack swapping to eliminate multi-millisecond wakeup jitter on interactive desktop/gaming frames.

### 4. Engineering Q&A
1. **Q: Why should KiraOS reject NT 5.1's kernel-stack swapping even on low-RAM devices?**
   **A:** Swapping a thread's kernel stack to disk introduces unpredictable disk-I/O latency right in the scheduler wakeup path, causing frame drops and audio glitches; in-RAM compression plus deterministic Jetsam bands reclaim far more memory with bounded latency.
2. **Q: How does `min_ttl_ms` in MGLRU improve on periodic 1-second working-set trimming?**
   **A:** Instead of blindly trimming pages on a fixed timer, `min_ttl_ms` protects any generation accessed within the last `N` milliseconds, preventing thrashing during bursty workloads like shader compilation or browser tab switches.
3. **Q: What makes PSI (`some` vs `full`) better than raw free-RAM thresholds?**
   **A:** Free-RAM watermarks cannot distinguish healthy file-cache usage from genuine thrashing; PSI directly measures the percentage of wall-clock time tasks are stalled waiting on memory reclaim.

### 5. Self-Audit & Deductions (`84/100`)
- `-7`: `MmWorkingSetManager` implementation resides outside `balmgr.c` and was not traced line-by-line.
- `-5`: Windows 11 `MemCompression` details drawn from secondary technical analysis.
- `-4`: Design-only (not yet benchmarked under synthetic memory pressure).

---

## R4 — Directory Change Notification & Coalescing (`86/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Watch Registration & Filtering (`fsrtl/notify.c`, 3,231 lines):** `FsRtlNotifyFilterChangeDirectory` attaches a `NOTIFY_CHANGE` descriptor protected by `NotifySync`. On filesystem mutations, `FsRtlNotifyFilterReportChange` validates path prefix length, `NOTIFY_WATCH_TREE` recursion, path separators, and optional `TraverseCallback` ACL checks.
- **Overflow & Rename Coalescing:** When a user's `FILE_NOTIFY_INFORMATION` buffer overflows, NT frees the kernel buffer and latches `NOTIFY_IMMEDIATE_NOTIFY`, completing the next wait with `STATUS_NOTIFY_ENUM_DIR` so the client rescans cleanly. For renames, `FILE_ACTION_RENAMED_OLD_NAME` sets `NOTIFY_DEFER_NOTIFY` so the old/new name pair arrives atomically in the same completion buffer.

### 2. 30-Year Cross-OS Evolution
| OS Era / Kernel | Primary Watch API | Overflow & Rename Handling | Mount / Subtree Fidelity |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | `ReadDirectoryChangesW` (`fsrtl/notify.c`) | `STATUS_NOTIFY_ENUM_DIR` latch + `NOTIFY_DEFER_NOTIFY` | Path-prefix + `TraverseCallback` |
| **Windows 11** | `ReadDirectoryChangesExW` + persistent USN Journal | Extended metadata (timestamps/IDs) on delete; USN survives reboot | Per-volume journal + directory watches |
| **macOS / Darwin** | `kqueue`/`EVFILT_VNODE` + `FSEvents` | Coalesced directory-level `MustScanSubDirs` on storm | Persistent volume event stream |
| **Linux 6.14–6.15+** | `inotify` + `fanotify` (`FAN_REPORT_FID`, `FAN_PRE_ACCESS`, `FAN_REPORT_MNT`) | `IN_Q_OVERFLOW` / `FAN_Q_OVERFLOW` + rename cookie | Mount-table notifications (`FAN_REPORT_MNT`) |

### 3. Clean-Room C11 Layer-3 Design (`src/init/kira_fs_inotify.c`, `0 B` static `.bss`)
- **Caller-Allocated `kira_fs_notify_ctx`:** Fixed-capacity watch table and power-of-2 event ring buffer passed by the caller (`0 B` static `.bss`).
- **Mount + Inode Identity:** Evaluates `(mount_id, parent_inode)` pairs instead of fragile string-prefix comparisons, emitting `KIRA_EV_MOUNT_CHANGED` when mount namespaces shift.
- **Tail-Window Coalescing (`K = 8`) with Lifecycle Barriers:** Coalesces duplicate idempotent bits (`MODIFY | ATTRIB | ACCESS`) within the last 8 queued events for the same `(mount_id, inode)`, immediately halting coalescing across lifecycle barriers (`CREATE | DELETE | RENAME_OLD | RENAME_NEW`).
- **Bounded Defer & Overflow Latch:** Rename pairs use a `2 ms` `defer_flush` deadline so an unpaired `RENAME_OLD` never stalls delivery indefinitely; buffer exhaustion discards pending entries and latches a single `KIRA_EV_OVERFLOW` sentinel.

### 4. Engineering Q&A
1. **Q: Why must lifecycle events (`CREATE`/`DELETE`/`RENAME`) act as coalescing barriers?**
   **A:** Merging a `MODIFY` before a `DELETE` with a `MODIFY` after a `CREATE` on a reused inode corrupts incremental indexers and build watchers; halting coalescing at lifecycle boundaries preserves causal order while still collapsing write storms.
2. **Q: Why add a 2 ms `defer_flush` deadline to NT's `NOTIFY_DEFER_NOTIFY` rename-pairing trick?**
   **A:** If a rename moves a file *outside* the watched subtree, `RENAME_NEW` never arrives for that watcher; a bounded 2 ms flush ensures the client receives `RENAME_OLD` promptly rather than waiting for an unrelated event.
3. **Q: Why key watches on `(mount_id, parent_inode)` instead of path strings?**
   **A:** Bind mounts, overlayfs layers, and directory renames invalidate string prefixes; keying by `(mount_id, inode)` stays O(1) and immune to path aliasing.

### 5. Self-Audit & Deductions (`86/100`)
- `-6`: Design-only (no compiled ELF stress test yet).
- `-4`: Archive reflects XP SP1 (pre-Vista/Win11 `ReadDirectoryChangesExW` extensions).
- `-4`: Linux 7.0 `fanotify` incremental deltas beyond 6.15 not independently diffed.

---

## R5 — UDF Read-Only Image FS & Block Caching (`86/100`)

### 1. Local Archive Forensic Analysis (`nt5src-master`)
- **Dual Allocation Path (`fs/udfs/allocsup.c`, 1,689 lines):** `UdfLookupAllocation` routes metadata extents through `UdfVmcbVbnToLbn` and file data extents through `FsRtlLookupLargeMcbEntry` plus `SparingMcb` for defect remapping.
- **Integer Wraparound Hazard:** `UdfLookupPsnOfExtent` performs 32-bit unsigned arithmetic on `Lbn` and `Len` pairs; crafted media descriptors can wrap 32-bit bounds and alias out-of-range sectors.
- **Synthetic Metadata Linearization (`cachesup.c`, 728 lines):** `UdfMapMetadataView` maps scattered on-disc metadata extents into a contiguous synthetic `MetadataFcb` stream pinned via `CcMapData`, avoiding per-block cache fragmentation.

### 2. 30-Year Cross-OS Evolution
| OS Era / Kernel | Read-Only Image Format | Integrity / Auth | Compression & Memory Footprint |
| :--- | :--- | :--- | :--- |
| **NT 5.1 (Archive)** | UDF (`udfs.sys`) | Optical ECC only (no crypto seal) | Uncompressed; `CcMapData` synthetic metadata view |
| **macOS / Darwin** | **APFS SSV** + `.dmg` (UDIF) | Signed SHA-256 Merkle root seal | Transparent compression + sealed system volume |
| **Android 15–17** | **EROFS** + AVB / `dm-verity` | Per-4 KiB Merkle tree verified before use | Fixed-size output LZ4/Zstd **in-place decompression** |
| **Linux 6.12–7.0** | **EROFS** (6.12 file-backed, 6.15 48-bit, 6.17 compressed metadata, 7.0 `inode_share`) vs **SquashFS** | `dm-verity` / fs-verity | EROFS avoids SquashFS's multi-page bounce-buffer spikes |

### 3. Clean-Room C11 Layer-3 Design (`src/init/kira_squash.c`, `0 B` static `.bss`)
- **Dual Superblock Dispatch:** Inspects superblock magic to mount both legacy SquashFS images and modern EROFS read-only rootfs/app bundles cleanly.
- **Caller-Owned Metadata LRU Ring (`kira_rofs_ctx_t`):** Replaces global cache managers with a bounded, caller-supplied LRU ring for linearized metadata blocks (`0 B` static `.bss`).
- **64-Bit Checked Extent Math:** Every `(offset, length, cluster_size)` translation uses 64-bit `ckd_add` / `ckd_mul` to permanently eliminate the 32-bit `UdfLookupPsnOfExtent` wraparound class.
- **Verify-Before-Decompress Pipeline:** Verifies each 4 KiB block against an Ed25519-signed SHA-256 Merkle leaf *before* running tail-aligned in-place decompression (capped at `<= 64 KiB` cluster size), blocking crafted decompressor exploits on untrusted images.

### 4. Engineering Q&A
1. **Q: Why must Merkle verification strictly precede decompression on read-only OS images?**
   **A:** Decompressors (LZ4/Zstd/Zlib) parse complex bitstreams; authenticating the raw ciphertext/compressed block against the signed Merkle tree first ensures an attacker cannot feed crafted compressed bytes to the decompressor.
2. **Q: Why is EROFS's fixed-size output compression superior to SquashFS's fixed-size input for KiraOS?**
   **A:** Fixed-size output (4 KiB aligned pclusters) lets the kernel read exact page multiples and decompress tail-aligned *in place* into the target page buffer, cutting RAM spikes under memory pressure compared to SquashFS's large decompressed block caches.
3. **Q: What lesson from NT 5.1's `UdfMapMetadataView` still applies in 2026?**
   **A:** Linearizing small, scattered directory/inode metadata into a bounded LRU view dramatically reduces random I/O amplification during cold boot and app-bundle scanning.

### 5. Self-Audit & Deductions (`86/100`)
- `-6`: Existing `src/init/kira_squash.c` was not diffed line-by-line in this research pass.
- `-5`: macOS `.dmg` UDIF internals covered at architecture level only.
- `-3`: No decompression throughput benchmark or corpus fuzz run executed yet.
